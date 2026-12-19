"""Reconcile the selected lab records, using Python 3.9+ and no network."""
import csv
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from hashlib import sha256
from pathlib import Path

from rule_checks import BASE_RULE, verify_ids

HERE = Path(__file__).resolve().parent


def read_rows(filename):
    with (HERE / filename).open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


def check(condition, message):
    if not condition:
        raise ValueError(message)


def timestamp(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def sequences(rows):
    """Report a success following five or more failures in 60 s in the same lab run."""
    groups = defaultdict(list)
    for row in rows:
        if row["action"] != "login":
            continue
        run, suffix = row["event_id"].rsplit("-", 1)
        key = (row["agent"], row["source_ip"], row["actor"], run)
        groups[key].append((timestamp(row["source_utc"]), int(suffix), row["outcome"]))
    matches = []
    for key, attempts in groups.items():
        failures = []
        for when, _, result in sorted(attempts):
            failures = [t for t in failures if when - t <= timedelta(seconds=60)]
            if result == "failure":
                failures.append(when)
            elif result == "success":
                if len(failures) >= 5:
                    matches.append((key, len(failures), when - failures[0]))
                failures.clear()
    return matches


def main():
    web = read_rows("web-cases.csv")
    ledger = read_rows("ledger.csv")
    check(len(web) == len({r["event_id"] for r in web}), "Repeated event ID")
    expected = {f"A{i:02}": 6 if i == 7 else 1 for i in range(1, 11)}
    check(Counter(r["code"] for r in web) == expected, "Unexpected exercise mix")
    # The captured A07 success is the sole exception in this particular transcript.
    expected_ids = {r["event_id"] for r in web} - {"22e76778cc-6"}
    check(len(expected_ids) == 14, "Missing the captured A07 success")
    candidates = verify_ids(BASE_RULE, web, expected_ids)
    for r in web:
        live_denial = r["code"] == "A01"
        expected_pair = ("403", "observed") if live_denial else ("200", "synthetic")
        check((r["http_reply"], r["evidence"]) == expected_pair, r["event_id"])
    print(f"Web: {len(expected)} cases, {len(web)} records, {len(candidates)} expected rule matches from rule.yml")
    hits = sequences(web)
    check(len(hits) == 1, "Expected one login sequence")
    key, count, elapsed = hits[0]
    check(key == ("WEB01", "10.77.0.40", "trainee", "22e76778cc") and count == 5, "Check A07")
    check(elapsed == timedelta(microseconds=226), "Check A07 source times")
    print(f"A07: {count} failures followed by success in {elapsed.microseconds} microseconds (synthetic)")
    offsets = [(timestamp(r["source_utc"]) - timestamp(r["dashboard_dubai_ms"])).total_seconds()
               for r in web if r["match_basis"] == "expanded finding ID"]
    check(len(offsets) == 8, "Missing timestamp pair")
    print(f"Clock check: source ahead of dashboard by {min(offsets):.1f} to {max(offsets):.1f} s in eight pairs")
    check([r["state"] for r in ledger] == ["baseline", "changed", "restored"], "Check ledger order")
    for row in ledger:
        content = (row["text"] + "\r\n").encode("ascii")
        check(len(content) == int(row["bytes"]), "Unexpected ledger size")
        check(sha256(content).hexdigest() == row["sha256"], "Unexpected SHA-256")
    first, changed, restored = [r["sha256"] for r in ledger]
    check(first == restored and changed != first, "Restoration mismatch")
    print("WIN01: verified both test values and the return to the baseline SHA-256")


if __name__ == "__main__":
    main()
