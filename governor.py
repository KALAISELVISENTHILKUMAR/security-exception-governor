"""Evaluate synthetic deployment exceptions without deploying anything."""
import argparse
from collections import defaultdict
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys

TOKEN = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
SCOPE_FIELDS = ("environment", "service", "control")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def record(value, fields, label):
    require(isinstance(value, dict) and set(value) == set(fields), f"invalid {label} fields")
    return value


def token(value):
    require(isinstance(value, str) and TOKEN.fullmatch(value), "invalid ID or wildcard scope")
    return value


def stamp(value):
    require(isinstance(value, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", value),
            "expected UTC timestamp YYYY-MM-DDTHH:MM:SSZ")
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def read(path):
    def object_hook(rows):
        result = {}
        for key, value in rows:
            require(key not in result, f"duplicate JSON key {key}")
            result[key] = value
        return result
    return json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=object_hook)


def index(data, key, label):
    require(isinstance(data, list), f"{label} must be an array")
    result = {}
    for row in data:
        require(isinstance(row, dict), f"{label} records must be objects")
        identity = token(row.get(key))
        require(identity not in result, f"duplicate {label} identity {identity}")
        result[identity] = row
    return result


def scope(row):
    record(row, SCOPE_FIELDS, "exact scope")
    return tuple(token(row[k]) for k in SCOPE_FIELDS)


def normalize_policy(raw):
    record(raw, ("schema", "controls", "people"), "policy")
    require(type(raw["schema"]) is int and raw["schema"] == 1, "unsupported policy schema")
    controls, people = index(raw["controls"], "id", "control"), index(raw["people"], "id", "person")
    require(controls and people, "policy needs controls and people")
    for rule in controls.values():
        record(rule, ("id", "environments", "max_hours", "quorum", "required_roles"), "control")
        env, hours, quorum, roles = (rule[k] for k in ("environments", "max_hours", "quorum", "required_roles"))
        require(isinstance(env, list) and env and isinstance(roles, list), "invalid scope or role list")
        require(len({token(x) for x in env}) == len(env) and len({token(x) for x in roles}) == len(roles),
                "duplicate environment or role")
        require(type(hours) is int and 0 <= hours <= 720 and type(quorum) is int and 1 <= quorum <= 20,
                "invalid lifetime or quorum")
        require(quorum >= len(roles), "quorum must meet role count")
    for person in people.values():
        record(person, ("id", "team", "roles", "active"), "person")
        token(person["team"])
        require(isinstance(person["roles"], list) and type(person["active"]) is bool and
                len({token(x) for x in person["roles"]}) == len(person["roles"]), "invalid person")
    return controls, people


def read_exceptions(data, controls):
    by_scope = defaultdict(list)
    for identity, item in index(data, "id", "exception").items():
        record(item, ("id", "scope", "requester", "issued_at", "expires_at", "revoked_at",
                      "ticket", "votes"), "exception")
        key = scope(item["scope"])
        require(key[2] in controls, f"unknown control in exception {identity}")
        token(item["requester"])
        token(item["ticket"])
        start, end = stamp(item["issued_at"]), stamp(item["expires_at"])
        revoked = None if item["revoked_at"] is None else stamp(item["revoked_at"])
        require(start < end and (revoked is None or revoked >= start), f"invalid lifetime {identity}")
        votes = index(item["votes"], "voter", "vote")
        for vote in votes.values():
            record(vote, ("voter", "decision", "at"), "vote")
            require(vote["decision"] in ("approve", "deny"), "invalid vote")
            stamp(vote["at"])
        by_scope[key].append((identity, item, start, end, revoked, votes))
    return by_scope


def distinct_role_coverage(required, eligible):
    """Find a role-to-person matching, rather than counting one person twice."""
    assignments = {}
    def place(role, visited):
        for identity, person in sorted(eligible.items()):
            if identity in visited or role not in person["roles"]:
                continue
            visited.add(identity)
            current = assignments.get(identity)
            if current is None or place(current, visited):
                assignments[identity] = role
                return True
        return False
    return all(place(role, set()) for role in sorted(required))


def decide_snapshot(policy, exceptions, deployment, now):
    controls, people = normalize_policy(policy)
    by_scope = read_exceptions(exceptions, controls)
    record(deployment, ("id", "environment", "service", "observations"), "deployment")
    dep_id = token(deployment["id"])
    env, service = token(deployment["environment"]), token(deployment["service"])
    observations = index(deployment["observations"], "control", "observation")
    in_scope = {k: c for k, c in controls.items() if env in c["environments"]}
    require(in_scope, "no controls defined for deployment environment")
    require(set(observations) <= set(in_scope), "observations contain unknown or out-of-scope controls")
    for obs in observations.values():
        record(obs, ("control", "status", "evidence_id"), "observation")
        token(obs["evidence_id"])
        require(obs["status"] in ("pass", "fail"), "observation status must be pass or fail")
    results = []
    for cid, rule in sorted(in_scope.items()):
        obs = observations.get(cid)
        if obs is None:
            results.append({"control": cid, "result": "block", "reason": "missing-evidence"})
            continue
        base = {"control": cid, "evidence_id": obs["evidence_id"]}
        if obs["status"] == "pass":
            results.append({**base, "result": "pass"})
            continue
        candidates = by_scope[(env, service, cid)]
        if not candidates:
            results.append({**base, "result": "block", "reason": "no-exact-exception"})
            continue
        active = [e for e in candidates if e[2] <= now < e[3] and (e[4] is None or now < e[4])]
        if len(active) != 1:
            reason = "overlapping-active-exceptions" if active else "no-active-exception"
            results.append({**base, "result": "block", "reason": reason,
                            "exception_ids": sorted(e[0] for e in candidates)})
            continue
        eid, row, start, end, _revoked, votes = active[0]
        base.update(exception_id=eid, ticket=row["ticket"], expires_at=row["expires_at"])
        requester = people.get(row["requester"])
        reasons, approval = [], {}
        if not requester or not requester["active"]:
            reasons.append("invalid-requester")
        if rule["max_hours"] == 0:
            reasons.append("control-not-waivable")
        elif (end-start).total_seconds() > rule["max_hours"] * 3600:
            reasons.append("exception-too-long")
        for identity, vote in sorted(votes.items()):
            voter, cast = people.get(identity), stamp(vote["at"])
            if identity == row["requester"]:
                reasons.append("requester-voted")
            elif not voter or not voter["active"] or "exception-approver" not in voter["roles"]:
                reasons.append("ineligible-voter")
            elif not start <= cast <= now:
                reasons.append("vote-outside-window")
            elif vote["decision"] == "deny":
                reasons.append("approval-veto")
            elif requester and requester["team"] == voter["team"]:
                reasons.append("approver-on-requester-team")
            else:
                approval[identity] = voter
        if len(approval) < rule["quorum"]:
            reasons.append("approval-quorum-not-met")
        if not distinct_role_coverage(rule["required_roles"], approval):
            reasons.append("independent-role-coverage-not-met")
        results.append({**base, "result": "block" if reasons else "exception-allowed",
                        "reasons": sorted(set(reasons)), "qualified_approvers": sorted(approval)})
    return {"deployment": dep_id, "environment": env, "service": service, "dry_run": True,
            "decision": "block" if any(row["result"] == "block" for row in results) else "allow",
            "controls": results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("policy")
    parser.add_argument("exceptions")
    parser.add_argument("deployment")
    parser.add_argument("--as-of", required=True)
    args = parser.parse_args()
    try:
        output = decide_snapshot(read(args.policy), read(args.exceptions), read(args.deployment),
                                 stamp(args.as_of))
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print(f"Invalid evidence: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(output, indent=2, sort_keys=True))
    return int(output["decision"] == "block")


if __name__ == "__main__":
    sys.exit(main())
