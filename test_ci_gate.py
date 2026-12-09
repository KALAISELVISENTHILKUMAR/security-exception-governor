import copy
import json
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import unittest

class StreamTest(unittest.TestCase):
    def payloads(self):
        from datetime import datetime, timedelta, timezone
        valid = json.loads(Path("deployment.json").read_text())
        invalid = copy.deepcopy(valid)
        invalid["service"] = "unapproved"
        rows = json.loads(Path("exceptions.json").read_text())
        now = datetime.now(timezone.utc)
        def utc(delta):
            return (now + timedelta(seconds=delta)).isoformat(timespec="seconds").replace("+00:00", "Z")
        rows[0]["issued_at"] = utc(-30)
        rows[0]["expires_at"] = utc(3)
        for vote in rows[0]["votes"]:
            vote["at"] = utc(-20)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        file = Path(temp.name) / "exceptions.json"
        file.write_text(json.dumps(rows))
        self.args[-1] = str(file)
        return valid, invalid

    def test_stream_decides_before_eof_and_fails_closed(self):
        self.args = ["policy.json","exceptions.json"]
        good, bad = self.payloads()
        with subprocess.Popen([sys.executable, "ci_gate.py", *self.args, "--max-seconds", "12"],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as p:
            try:
                def receive():
                    self.assertTrue(select.select([p.stdout], [], [], 6)[0], "gate did not flush")
                    return json.loads(p.stdout.readline())
                for name, data, passed in (("first", good, True), ("second", bad, False)):
                    p.stdin.write(json.dumps({"request_id":name, "deployment":data}) + "\n")
                    p.stdin.flush()
                    row = receive()
                    self.assertEqual((row["request_id"], row["event"], row["passed"]),
                                     (name, "decision", passed), row)
                row = receive()
                self.assertEqual((row["request_id"], row["event"], row["passed"]),
                                 ("first", "clock-transition", False), row)
                p.stdin.write('{"request_id":"a","request_id":"b"}\n')
                p.stdin.flush()
                self.assertEqual(receive()["event"], "invalid")
                p.stdin.close()
                self.assertEqual(p.wait(timeout=4), 2)
            finally:
                if p.poll() is None:
                    p.kill()
