"""Review a small, normalized CSV for successful logins after repeated failures."""

import argparse
import csv
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path

REQUIRED = ("event_id", "source_utc", "agent", "source_ip", "actor", "action", "outcome")
WINDOW = timedelta(seconds=60)
THRESHOLD = 5


def review(rows):
    """Group by host, source and account without relying on the generator's run ID."""
    seen = {}
    logins = []
    for number, row in enumerate(rows, 2):
        if any(not (row.get(field) or "").strip() for field in REQUIRED):
            raise ValueError(f"Row {number}: incomplete event")
        key = (row["agent"], row["event_id"])
        event = tuple(row[field] for field in REQUIRED)
        if key in seen:
            if seen[key] != event:
                raise ValueError(f"Row {number}: conflicting event ID for {key}")
            continue
        seen[key] = event
        if row["action"] != "login":
            continue
        if row["outcome"] not in {"failure", "success"}:
            raise ValueError(f"Row {number}: unknown login outcome")
        when = datetime.fromisoformat(row["source_utc"].replace("Z", "+00:00"))
        if when.tzinfo is None:
            raise ValueError(f"Row {number}: timestamp needs a UTC offset")
        group = (row["agent"], row["source_ip"], row["actor"])
        # Sort success before failure on a tie. A simultaneous failure cannot
        # establish that the failure happened before that success.
        logins.append((when.astimezone(timezone.utc), row["outcome"] == "failure",
                       group, row["event_id"]))

    pending = defaultdict(deque)
    matches = []
    for when, failed, group, event_id in sorted(logins):
        history = pending[group]
        while history and when - history[0][0] > WINDOW:
            history.popleft()
        if failed:
            history.append((when, event_id))
            continue
        if len(history) >= THRESHOLD:
            matches.append({
                "group": group,
                "failures": [item[1] for item in history],
                "success": event_id,
                "time": when.isoformat(),
            })
        history.clear()  # A success ends the current sequence for this group.
    return matches


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv_file", type=Path, nargs="?",
                        default=Path(__file__).with_name("web-cases.csv"))
    args = parser.parse_args()
    try:
        with args.csv_file.open(encoding="utf-8-sig", newline="") as stream:
            reader = csv.DictReader(stream)
            if not set(REQUIRED).issubset(reader.fieldnames or []):
                raise ValueError("Expected CSV columns: " + ", ".join(REQUIRED))
            results = review(reader)
    except (ValueError, OSError, csv.Error) as exc:
        parser.error(str(exc))
    print(f"Sequences for review: {len(results)}")
    for result in results:
        host, source, account = result["group"]
        print(f"{result['time']} | {host} | {source} | {account}")
        print("Failures:", ", ".join(result["failures"]))
        print("Success:", result["success"])


if __name__ == "__main__":
    main()
