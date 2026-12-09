from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent


def fixture(name):
    return json.loads((ROOT / name).read_text(encoding="utf-8"))


class CliTests(unittest.TestCase):
    def run_case(self, code, policy=None, exceptions=None, deployment=None,
                 as_of="2026-06-05T11:00:00Z"):
        with tempfile.TemporaryDirectory() as temp:
            args = [sys.executable, "governor.py"]
            for name, data in zip(("policy.json", "exceptions.json", "deployment.json"),
                                  (policy, exceptions, deployment)):
                path = Path(temp) / name
                path.write_text(json.dumps(fixture(name) if data is None else data), encoding="utf-8")
                args.append(str(path))
            p = subprocess.run([*args, "--as-of", as_of], cwd=ROOT, text=True,
                               capture_output=True, timeout=10)
        self.assertEqual(code, p.returncode, p.stderr)
        if code == 2:
            self.assertFalse(p.stdout)
            return p.stderr
        doc = json.loads(p.stdout)
        self.assertTrue(doc["dry_run"])
        return {c["control"]: c for c in doc["controls"]}

    def test_valid_exception_is_narrow_and_has_evidence(self):
        image = self.run_case(0)["image-policy"]
        self.assertEqual(image["result"], "exception-allowed")
        self.assertEqual(image["qualified_approvers"], ["reviewer-security", "reviewer-sre"])
        self.assertEqual(image["evidence_id"], "run-56-image")

    def test_match_exact_service_and_forbid_wildcard(self):
        deployment = fixture("deployment.json")
        deployment["service"] = "storefront-preview"
        self.assertEqual(self.run_case(1, deployment=deployment)["image-policy"]["reason"],
                         "no-exact-exception")
        ex = fixture("exceptions.json")
        ex[0]["scope"]["service"] = "storefront*"
        self.assertIn("wildcard", self.run_case(2, exceptions=ex))

    def test_upper_boundary_and_revocation(self):
        result = self.run_case(1, as_of="2026-06-05T16:00:00Z")
        self.assertEqual(result["image-policy"]["reason"], "no-active-exception")
        ex = fixture("exceptions.json")
        ex[0]["revoked_at"] = "2026-06-05T11:00:00Z"
        self.assertEqual(self.run_case(1, exceptions=ex)["image-policy"]["reason"],
                         "no-active-exception")

    def test_missing_evidence_cannot_be_waived(self):
        deployment = fixture("deployment.json")
        deployment["observations"].pop()
        self.assertEqual(self.run_case(1, deployment=deployment)["image-policy"]["reason"],
                         "missing-evidence")

    def test_self_approval_fails_even_if_role_registry_permits(self):
        policy, ex = fixture("policy.json"), fixture("exceptions.json")
        policy["people"][0]["roles"].extend(["exception-approver", "reliability"])
        ex[0]["votes"][1]["voter"] = ex[0]["requester"]
        result = self.run_case(1, policy=policy, exceptions=ex)["image-policy"]
        self.assertIn("requester-voted", result["reasons"])
        self.assertIn("approval-quorum-not-met", result["reasons"])

    def test_two_roles_need_independent_people(self):
        policy = fixture("policy.json")
        policy["people"][1]["roles"].append("reliability")
        policy["people"][2]["roles"] = ["exception-approver"]
        self.assertEqual(self.run_case(1, policy=policy)["image-policy"]["reasons"],
                         ["independent-role-coverage-not-met"])

    def test_overlap_blocks_instead_of_choosing_favorable_approval(self):
        ex = fixture("exceptions.json")
        ex.append({**deepcopy(ex[0]), "id": "exc-13"})
        self.assertEqual(self.run_case(1, exceptions=ex)["image-policy"]["reason"],
                         "overlapping-active-exceptions")

    def test_nonwaivable_control_cannot_be_overridden(self):
        deployment, ex = fixture("deployment.json"), fixture("exceptions.json")
        deployment["observations"][0]["status"] = "fail"
        new_exc = deepcopy(ex[0])
        new_exc["id"] = "exc-audit"
        new_exc["scope"]["control"] = "audit-evidence"
        ex.append(new_exc)
        self.assertIn("control-not-waivable",
                      self.run_case(1, exceptions=ex, deployment=deployment)["audit-evidence"]["reasons"])

    def test_duplicate_votes_are_invalid(self):
        ex = fixture("exceptions.json")
        ex[0]["votes"].append(ex[0]["votes"][0])
        self.assertIn("duplicate vote", self.run_case(2, exceptions=ex))

    def test_future_votes_do_not_approve(self):
        ex = fixture("exceptions.json")
        ex[0]["votes"][1]["at"] = "2026-06-05T11:01:00Z"
        self.assertIn("vote-outside-window",
                      self.run_case(1, exceptions=ex)["image-policy"]["reasons"])

    def test_demo_has_five_negative_examples_and_one_allow(self):
        demo = subprocess.run([sys.executable, "demo.py"], cwd=ROOT, text=True,
                              capture_output=True, timeout=10, check=True)
        outcomes = json.loads(demo.stdout)
        self.assertEqual(len(outcomes), 6)
        self.assertEqual(sum(report["decision"] == "allow" for report in outcomes.values()), 1)


if __name__ == "__main__":
    unittest.main()
