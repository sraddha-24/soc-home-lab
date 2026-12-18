# Reproducing the lab checks

These files are the fixed training application, unit tests, and configuration examples from the companion SOC Home Lab UTM kit. The test data is synthetic. It is separate from the [18 December observations](../analysis/README.md).

## Local checks

Run as an ordinary user with Python 3.9 or newer. From the project root, run the following in a terminal.

```bash
cd lab
python3 -B -m unittest -v
python3 -B lab.py report examples/events.jsonl
```

The four tests check the fixed application routes on loopback, the application containment decision, the login correlation boundaries and the included fixtures. The browser test uses a temporary local server and file. No Wazuh connection is needed.

The sample has **16 synthetic records**, including a baseline. It produces **14 rule candidates** and **one login sequence**. The separate investigation transcript contains 15 records because it excludes the baseline. The synthetic sample uses a different date and different run IDs.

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
