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

## Run offline

From the repository root, use Python 3.9 or newer.

```bash
python3 analysis/check_evidence.py
```

The script checks the 15 rows against the two selection fields in [the rule](../lab/wazuh/rule.yml), groups login attempts by agent, source, account and run, compares clocks, and recalculates the hashes from the dummy strings. It reproduces the arithmetic on the transcripts. Only the Wazuh evidence can establish which findings the detector produced. The [lab fixtures](../lab/README.md) are a separate synthetic dataset.

[Project](../README.md) · [Case index](../docs/owasp-2025/README.md)
