"""Offline tests for the two draft rules and the cross-run login review."""
import unittest
from datetime import datetime, timedelta, timezone

from check_evidence import read_rows
from login_review import review
from rule_checks import BASE_RULE, ROOT, load_rule, matches, verify_ids

DRAFTS = ROOT / "lab" / "proposed"


class TestDrafts(unittest.TestCase):
    def test_prioritize_missing_approval(self):
        rows = read_rows("web-cases.csv")
        path = DRAFTS / "refund-review.yml"
        verify_ids(path, rows, {"496aa43864-1"})
        rule = load_rule(path)
        self.assertEqual(rule["level"], "medium")
        refund = next(row for row in rows if row["code"] == "A06")
        for key, other in (("code", "A05"), ("dataset", "unrelated"),
                           ("action", "approved"), ("outcome", "success")):
            with self.subTest(key=key):
                self.assertFalse(matches(rule, dict(refund, **{key: other})))

    def test_context_is_not_a_failure_alert(self):
        rows = read_rows("web-cases.csv")
        path = DRAFTS / "login-context.yml"
        verify_ids(path, rows, {"22e76778cc-6"})
        rule = load_rule(path)
        self.assertEqual(rule["level"], "informational")
        success = next(row for row in rows if row["event_id"] == "22e76778cc-6")
        self.assertFalse(matches(load_rule(BASE_RULE), success))
        self.assertFalse(matches(rule, dict(success, action="health-check")))
        self.assertFalse(matches(rule, dict(success, dataset="unrelated")))

    def test_result_on_original_transcript(self):
        hits = review(read_rows("web-cases.csv"))
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["success"], "22e76778cc-6")
        self.assertEqual(hits[0]["failures"], [f"22e76778cc-{n}" for n in range(1, 6)])


class TestLoginReview(unittest.TestCase):
    def setUp(self):
        # Independent IDs make it impossible to group these by a run prefix.
        start = datetime(2026, 12, 18, tzinfo=timezone.utc)
        self.rows = [
            dict(event_id=uid, source_utc=(start + timedelta(seconds=t)).isoformat(),
                 action="login", agent="host1", source_ip="192.0.2.1", actor="test",
                 outcome="success" if t == 60 else "failure")
            for uid, t in zip(("a", "b", "c", "d", "e", "f"), (0, 1, 2, 3, 4, 60))
        ]

    def test_reordered_at_boundary_and_expired(self):
        self.assertEqual(len(review(reversed(self.rows))), 1)
        self.rows[-1]["source_utc"] = "2026-12-18T00:01:01Z"
        self.assertEqual(review(self.rows), [])

    def test_account_host_and_ip_boundaries(self):
        for field in ("actor", "agent", "source_ip"):
            with self.subTest(field=field):
                self.assertEqual(review(self.rows[:5] + [dict(self.rows[-1], **{field: "other"})]), [])

    def test_duplicate_and_conflict(self):
        self.assertEqual(review(self.rows[:4] + [self.rows[3], self.rows[-1]]), [])
        self.assertEqual(len(review(self.rows * 2)), 1)
        with self.assertRaisesRegex(ValueError, "conflicting"):
            review(self.rows + [dict(self.rows[0], outcome="success")])

    def test_success_resets_and_ties_are_conservative(self):
        second = dict(self.rows[-1], event_id="g", source_utc="2026-12-18T00:01:01Z")
        self.assertEqual(len(review(self.rows + [second])), 1)
        early = dict(self.rows[-1], event_id="h", source_utc="2026-12-18T00:00:02.5Z")
        self.assertEqual(review(self.rows + [early]), [])
        self.rows[-1]["source_utc"] = self.rows[-2]["source_utc"]
        self.assertEqual(review(self.rows), [])

    def test_reject_missing_timezone(self):
        self.rows[0]["source_utc"] = "2026-12-18T00:00:00"
        with self.assertRaisesRegex(ValueError, "UTC offset"):
            review(self.rows)
