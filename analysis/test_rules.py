"""Run from the project root with python3 -B -m unittest discover -s analysis -v."""

import tempfile
import unittest
from pathlib import Path

import yaml

from check_evidence import read_rows
from rule_checks import BASE_RULE, load_rule, matches, verify_ids


class TestBaseRule(unittest.TestCase):
    def setUp(self):
        self.web = read_rows("web-cases.csv")
        self.expected = {row["event_id"] for row in self.web} - {"22e76778cc-6"}

    def test_expected_ids(self):
        self.assertEqual(len(verify_ids(BASE_RULE, self.web, self.expected)), 14)

    def test_wrong_dataset_and_missing_outcome(self):
        rule = load_rule(BASE_RULE)
        self.assertFalse(matches(rule, {"dataset": "unrelated", "outcome": "failure"}))
        self.assertFalse(matches(rule, {"dataset": "soclab"}))

    def test_reversing_the_selection_must_fail(self):
        rule = load_rule(BASE_RULE)
        rule["detection"]["selection"]["event.outcome"] = "success"
        with tempfile.TemporaryDirectory() as temp:
            changed = Path(temp) / "rule.yml"
            changed.write_text(yaml.safe_dump(rule), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "expected 14 matches, got 1"):
                verify_ids(changed, self.web, self.expected)

    def test_wrong_ids_with_same_total_must_fail(self):
        changed = [dict(r) for r in self.web]
        changed[0]["outcome"] = "success"
        next(r for r in changed if r["event_id"] == "22e76778cc-6")["outcome"] = "failure"
        with self.assertRaisesRegex(ValueError, "Missing.*Extra"):
            verify_ids(BASE_RULE, changed, self.expected)

    def test_unsupported_syntax_is_rejected(self):
        rule = load_rule(BASE_RULE)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "future.yml"
            for detection in (
                {"condition": "selection", "selection": {}},
                {"condition": "not selection", "selection": {"event.action": "login"}},
                {"condition": "selection", "selection": {"event.action|contains": "log"}},
                {"condition": "selection", "selection": {"event.action": "lo*"}},
            ):
                with self.subTest(detection=detection):
                    path.write_text(yaml.safe_dump(dict(rule, detection=detection)), encoding="utf-8")
                    with self.assertRaises(ValueError):
                        load_rule(path)
