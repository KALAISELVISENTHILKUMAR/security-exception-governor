"""Print a repeatable exception policy decision matrix."""
from copy import deepcopy
import json
from pathlib import Path
from governor import decide_snapshot, read, stamp


def matrix():
    root = Path(__file__).resolve().parent
    policy = read(root / "policy.json")
    exceptions = read(root / "exceptions.json")
    deployment = read(root / "deployment.json")
    now = stamp("2026-06-05T11:00:00Z")
    expiry = stamp("2026-06-05T16:00:00Z")
    yield "two-independent-approvers", decide_snapshot(policy, exceptions, deployment, now)
    yield "expiry-boundary", decide_snapshot(policy, exceptions, deployment, expiry)
    mismatch = {**deployment, "service": "storefront-preview"}
    yield "unapproved-service", decide_snapshot(policy, exceptions, mismatch, now)
    missing = {**deployment, "observations": deployment["observations"][:1]}
    yield "missing-evidence", decide_snapshot(policy, exceptions, missing, now)
    own = deepcopy(exceptions)
    own[0]["votes"][1]["voter"] = own[0]["requester"]
    yield "requester-vote", decide_snapshot(policy, own, deployment, now)
    veto = deepcopy(exceptions)
    veto[0]["votes"][1]["decision"] = "deny"
    yield "security-veto", decide_snapshot(policy, veto, deployment, now)


if __name__ == "__main__":
    print(json.dumps(dict(matrix()), indent=2, sort_keys=True))
