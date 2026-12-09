"""Bounded POSIX CI gate: newline-delimited requests and flushed decisions."""
import argparse
import json
import os
import re
import select
import sys
import time

MAX_LINE = 65536
MAX_RECORDS = 128

def pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result

def invalid_constant(value):
    raise ValueError("non-finite JSON number")

def decode(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=invalid_constant)

def load(path):
    with open(path, "rb") as stream:
        data = stream.read(MAX_LINE + 1)
    if len(data) > MAX_LINE:
        raise ValueError("trusted input exceeds 64 KiB")
    return decode(data)

def emit(**row):
    print(json.dumps(row, sort_keys=True), flush=True)

def run(args, evaluate, payload_key, timed=False):
    started = time.monotonic()
    pending = b""
    index = 0
    seen = set()
    watched = {}
    outcome = 0
    while time.monotonic() - started < args.max_seconds:
        for request_id, (payload, previous) in tuple(watched.items()):
            new, report = evaluate(payload)
            if new != previous:
                outcome = max(outcome, int(not new))
                emit(request_id=request_id, event="clock-transition", passed=new, report=report)
                watched[request_id] = (payload, new)
        left = args.max_seconds - (time.monotonic() - started)
        if left <= 0:
            break
        readable, _, _ = select.select([sys.stdin.fileno()], [], [], min(.1, left) if timed else left)
        if not readable:
            continue
        chunk = os.read(sys.stdin.fileno(), 8192)
        if not chunk:
            if pending:
                emit(event="input-error", error="unterminated JSONL record")
                return 2
            return outcome
        pending += chunk
        while b"\n" in pending:
            raw, pending = pending.split(b"\n", 1)
            index += 1
            if index > MAX_RECORDS or len(raw) > MAX_LINE:
                emit(event="input-error", error="stream bounds exceeded")
                return 2
            request_id = None
            try:
                row = decode(raw)
                if not isinstance(row, dict) or set(row) != {"request_id", payload_key}:
                    raise ValueError("wrong request fields")
                request_id = row["request_id"]
                if not isinstance(request_id, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", request_id):
                    request_id = None
                    raise ValueError("invalid request id")
                if request_id in seen:
                    raise ValueError("duplicate request id")
                seen.add(request_id)
                payload = row[payload_key]
                ok, report = evaluate(payload)
                if timed:
                    watched[request_id] = (payload, ok)
                outcome = max(outcome, int(not ok))
                emit(request_id=request_id, event="decision", passed=ok, report=report)
            except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
                emit(request_id=request_id, event="invalid", passed=False, record=index)
                outcome = 2
        if len(pending) > MAX_LINE:
            emit(event="input-error", error="stream bounds exceeded")
            return 2
    emit(event="input-error", error="stream wall deadline reached before EOF")
    return 2

def parser(*names):
    cli = argparse.ArgumentParser(description=__doc__)
    for name in names:
        cli.add_argument(name)
    cli.add_argument("--max-seconds", type=int, choices=range(1, 301), metavar="1..300", default=60)
    return cli

from datetime import datetime, timezone
import governor

def main():
    args = parser("trusted_policy", "trusted_exceptions").parse_args()
    policy, exceptions = load(args.trusted_policy), load(args.trusted_exceptions)
    controls, _ = governor.normalize_policy(policy)
    governor.read_exceptions(exceptions, controls)
    def decide(deployment):
        report = governor.decide_snapshot(policy, exceptions, deployment, datetime.now(timezone.utc))
        return report["decision"] == "allow", report
    return run(args, decide, "deployment", timed=True)

if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError):
        emit(event="configuration-error")
        sys.exit(2)
