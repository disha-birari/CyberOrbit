import json
import tempfile
import unittest
from pathlib import Path

from backend.detection.import_sigma_community import import_rules, validate_sigma_rule
from backend.detection.sigma_runner import SigmaRunner

RULES_DIR = Path(__file__).resolve().parent / "sigma_rules"
CASES_FILE = RULES_DIR / "tests" / "rule_cases.json"


class SigmaRuleFilesTests(unittest.TestCase):
    def test_all_repo_sigma_rules_are_valid(self):
        rule_files = sorted(RULES_DIR.glob("*.yml")) + sorted(RULES_DIR.glob("*.yaml"))
        self.assertGreaterEqual(len(rule_files), 4)
        for path in rule_files:
            rule = validate_sigma_rule(path)
            self.assertIn("title", rule, msg=f"{path.name} missing title")
            self.assertIn("id", rule, msg=f"{path.name} missing id")

    def test_all_repo_sigma_rules_pass_fixture_cases(self):
        cases = json.loads(CASES_FILE.read_text(encoding="utf-8"))
        runner = SigmaRunner(rules_dir=RULES_DIR)
        for rule_id, spec in cases.items():
            for ev in spec["positives"]:
                matched = [m.get("rule_id") for m in runner.evaluate_event(ev)]
                self.assertIn(rule_id, matched, msg=f"Expected {rule_id} to match {ev}")
            for ev in spec["negatives"]:
                matched = [m.get("rule_id") for m in runner.evaluate_event(ev)]
                self.assertNotIn(rule_id, matched, msg=f"Expected {rule_id} NOT to match {ev}")

    def test_community_importer_validates_and_skips_bad_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src"
            dst = Path(tmp) / "dst"
            src.mkdir()

            (src / "good.yml").write_text(
                "title: Community Test Rule\n"
                "id: comm-test-001\n"
                "level: high\n"
                "detection:\n"
                "  selection:\n"
                "    payload|contains: mimikatz\n"
                "  condition: selection\n",
                encoding="utf-8",
            )
            (src / "bad_regex.yml").write_text(
                "title: Broken Regex Rule\n"
                "id: comm-bad-001\n"
                "level: medium\n"
                "detection:\n"
                "  selection:\n"
                "    query|re: '[unclosed'\n"
                "  condition: selection\n",
                encoding="utf-8",
            )
            (src / "missing_condition.yml").write_text(
                "title: Incomplete Rule\n"
                "level: low\n"
                "detection:\n"
                "  selection:\n"
                "    payload|contains: test\n",
                encoding="utf-8",
            )

            res = import_rules(src, dst)
            self.assertEqual(res["imported_count"], 1)
            self.assertEqual(res["skipped_invalid_count"], 2)
            self.assertEqual(res["skipped_existing_count"], 0)
            self.assertTrue((dst / "comm-test-001.yml").exists())

            # Second import without overwrite skips duplicate
            res2 = import_rules(src, dst)
            self.assertEqual(res2["imported_count"], 0)
            self.assertEqual(res2["skipped_existing_count"], 1)


if __name__ == "__main__":
    unittest.main()
