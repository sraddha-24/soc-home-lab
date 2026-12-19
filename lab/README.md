# Reproducing the lab checks

The training application, initial tests and configuration examples came from the companion SOC Home Lab UTM kit. This version adds duplicate handling and regression tests to the offline report. The test data is synthetic. It is separate from the [18 December observations](../analysis/README.md).

## Local checks

Run as an ordinary user with Python 3.9 or newer. From the project root, run the following in a terminal.

```bash
cd lab
python3 -B -m unittest -v
python3 -B lab.py report examples/events.jsonl
```

The tests check the fixed application routes on loopback, the application containment decision, the login correlation boundaries and the included fixtures. The browser test uses a temporary local server and file. No Wazuh connection is needed.

The sample has **16 synthetic records**, including a baseline. It produces **14 rule candidates** and **one login sequence**. The separate investigation transcript contains 15 records because it excludes the baseline. The synthetic sample uses a different date and different run IDs.

## Replayed records and conflicting IDs

The reporter counts each unique `uid` once per file. When the full parsed record repeats, it skips the copy and prints a duplicate count. If two records have the same ID but different fields, it reports both line numbers and stops for review. Source files stay unchanged. The in-memory ID table is intended for small lab logs.

| Test input for one account and run | Unique failures | Sequences |
| --- | ---: | ---: |
| Four failures, a repeated copy of the fourth, then success | 4 | 0 |
| Five failures, then success at exactly 60 seconds | 5 | 1 |
| Five failures, then success at 61 seconds | 5 | 0 |
| Two copies of the same complete six-event run | 5 | 1 |

The report applies this logic locally. Any copy of the original script already running on WEB01 is separate from this repository.

## How the lab rule works

| File | Purpose in the exercise |
| --- | --- |
| [Root decoder](wazuh/root.yml) | Parses the original single-line JSON in the isolated training space. |
| [Web decoder](wazuh/web.yml) | Recognizes `soclabv1`, selects the `soclab` dataset, and maps codes, IDs, outcomes, source and actor. |
| [Training rule](wazuh/rule.yml) | Matches a failure in that dataset. It does not count a sequence. |
| [WEB01 collection block](wazuh/web-agent.xml) | Collects the JSONL file on the web server. |
| [Windows directory](wazuh/windows-fim.xml) | Monitors changes to the disposable ledger’s directory. |
| [Windows event channel](wazuh/windows-powershell.xml) | Requests PowerShell Operational event 4104. The investigation verified that marker locally. |

These XML snippets are partial configuration examples. The root decoder is specific to the training space. Keep the materials in an isolated lab.

## Positive and negative examples

| Offline input | Expected outcome for this rule |
| --- | --- |
| [Synthetic A01](examples/positive.json) | The failure matches. |
| [Synthetic service check](examples/negative.json) | The success stays quiet. |
| [Full fixture](examples/events.jsonl) | The five A07 failures match, and the success remains available for correlation. |

In the live exercise, a scheduled detector evaluated the events. A07 sequence grouping came from the local Python review. A separate correlation alert would need testing with both success and failure events.

[Wazuh detection workflow](https://documentation.wazuh.com/current/user-manual/data-analysis/detection-workflow.html) · [Project](../README.md)
