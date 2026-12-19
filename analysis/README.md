# Evidence and repeatable checks

The two CSVs are field transcriptions from the 18 December 2026 exercises. The selected rows support the report. They are not exports from a live index. Original captures and supporting logs remain private.

## Web records

[web-cases.csv](web-cases.csv) contains one run per category. It excludes repeated exercises, routine health checks and the separate containment test. Every row came from the training client `10.77.0.40`. The application uses one run prefix per click and adds the sequence number to form the event ID.

| Evidence | Basis for the association |
| --- | --- |
| A01 | The training receipt gives the ID, action, status and source time. Discover and Findings align by source, timing and count. The list alone does not prove the finding ID. |
| A07 | All six receipt IDs appear in Discover. [WEB01](../docs/images/15b-web-local.webp) shows the matching source records. Five findings align by time and count. |
| A02–A06, A08–A10 | Each expanded finding contains a normalized `event.id` and matching `uid` in `event.original`. The application timestamp is the original `utc` value. |

The `dashboard_dubai_ms` field is the dashboard time rounded to milliseconds, with Dubai's UTC+4 offset assumed. The original six A07 rows sort by the sequence suffix even when display precision is reduced. Their exact source times remain in `source_utc`.

### Why the timestamps differ

The [Wazuh timestamp reference](https://documentation.wazuh.com/current/user-manual/reference/wazuh-common-schema/how-wazuh-uses-wcs-fields.html) explains that a finding keeps the matched event’s `@timestamp`. It cannot supply an alert creation time. The lab decoder retains the application’s timestamp inside `event.original`.

In eight later WEB01 records the source appears roughly 10½ minutes ahead of the dashboard after timezone conversion. On WIN01 the offset between file time and dashboard time is about 6½ minutes. The cause is unresolved. Compare all relevant clocks in UTC during the same minute before a timed retest. Preserve the original times and correlate by ID or hash.

## Linux service finding

The [T1543 review](../docs/WEB01-T1543.md) records the Linux event fields and the rule mapping from two views of one finding. I preserved the source message next to the normalized action. These fields are separate from both CSV datasets. Original dashboard captures remain outside the repository.

## Ledger

[ledger.csv](ledger.csv) gives the three states of `C:\SOC-Lab\ledger.txt`. Source times are the file modification times visible in Wazuh, to the second. The two findings have dashboard times recorded to the second. There is no separate dashboard finding for initial creation in the review. The content column is the dummy test value without its Windows CRLF line ending.

## Verify the evidence offline

Use a development machine with Python 3.9 or newer. Install PyYAML in a virtual environment before disconnecting. The checks themselves make no network requests. From the project root on macOS or Linux, run the following.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r analysis/requirements.txt
.venv/bin/python -B analysis/check_evidence.py
.venv/bin/python -B -m unittest discover -s analysis -v
```

The [checker](check_evidence.py) loads [the actual baseline YAML](../lab/wazuh/rule.yml) through [a small reader](rule_checks.py). It compares the exact set of matching event IDs with the expected set for this transcript. The sole expected exclusion is the final A07 success, `22e76778cc-6`. Reversing the outcome selection should produce a failed check with one match instead of 14. Swapping a success and a failure also fails, even when the count stays at 14.

The reader supports one named selection with literal string equality on known fields. All fields must match. It rejects unsupported conditions and modifiers. These offline checks use the normalized values transcribed in the CSV. They cannot verify decoder execution, scheduling or the findings emitted by a live Wazuh installation.

The checker also groups login attempts by agent, source, account and run, compares clocks and recalculates the hashes from the dummy strings. The [training fixtures](../lab/README.md) form a separate dataset.

## Additional offline checks

Run `python3 -B analysis/login_review.py` for an independent sequence review across the file. The analysis test command above also runs the two [proposed detection checks](../docs/detection-review.md). They are separate from the 18 December findings.

[Project](../README.md) · [Case index](../docs/owasp-2025/README.md)
