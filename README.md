# SOC Home Lab | Threat Detection, Investigation & Incident Response

A failure-only rule missed the most useful event in my login exercise. After five simulated failures, the same account succeeded. I matched the six event IDs in Wazuh Discover to the application log and checked why only five met the rule conditions.

**[Four-page investigation report](docs/SOC-Lab-Investigation-Report.pdf)** · [Web evidence](analysis/web-cases.csv) · [File evidence](analysis/ledger.csv) · [Detection tests](docs/detection-review.md)

## My contribution

I built a four-VM lab in UTM, configured Wazuh collection on Ubuntu and Windows, and investigated the events below. When WEB01 lost its address after an adapter change, I [corrected the Netplan interface mapping](docs/environment.md#troubleshooting-a-disconnected-endpoint) and verified both connectivity and agent status.

The companion training kit supplied the web app, initial tests and baseline rule. I used AI assistance with documentation, code review and the follow-up code. The original lab findings and the later offline tests are reported separately.

## Investigation decisions

| Investigation | Evidence | Decision |
| --- | --- | --- |
| [Login sequence](docs/WEB01-case.md) | Six synthetic login events. Five failures matched the rule conditions. The last event was a success. | Close the authorized drill. For an unexplained success, verify the session with the account owner and review device and MFA evidence. |
| [Selective containment](docs/15-containment-and-recovery.md) | During a manual application block, the same health URL returned 403 from Kali and 200 locally. Kali received 200 again after rollback. | The application restriction worked for the tested client. The test did not establish network isolation. |
| [Windows file recovery](docs/WIN01-case.md) | Two Wazuh file changes. The ledger went from 13 to 19 to 13 bytes. The restored SHA-256 matched the baseline. | Close as approved writes. Local PowerShell event 4104 showed the marker but could not identify the file writer. |
| [Linux service review](docs/WEB01-T1543.md) | Wazuh mapped a service event to T1543. The journal said `sysstat-collect` finished. | No evidence of an unauthorized service change. Check the unit, account and timer if the activity recurs unexpectedly. |

[Ten OWASP exercises](docs/owasp-2025/README.md) cover one observed access denial and nine synthetic scenarios. Wazuh collected events from the lab. The [six manual ATT&CK hypotheses](docs/attack-review.md) are separate from the automatic T1543 mapping. The exercise established no compromise.

## Lab architecture

![KALI01 sends HTTP requests to WEB01 on TCP 8080. WEB01 and WIN01 send events to SOC01 on TCP 1517. The Mac uses local port forwarding to reach the Wazuh dashboard.](docs/images/soc-lab-architecture.png)

I ran the web and Windows exercises in separate sessions on a 16 GB Apple silicon Mac. The [setup notes](docs/environment.md) show the network layout and how the events reached Wazuh.

## What changed after the lab

| Problem | Change | Offline result |
| --- | --- | --- |
| A copied log line could count as a fifth failed login. | [Count each event ID once](lab/README.md#replayed-records-and-conflicting-ids) and flag conflicting records. | Four failures plus a duplicate and a success produce zero sequences. |
| A change to the YAML could leave the checks green. | [Read the rule file](analysis/rule_checks.py) and compare matching IDs against the transcript. | The tests catch a reversed rule and a wrong set of IDs with the right total. |
| The baseline gave every failure the same priority and excluded successful logins. | [Compare two proposed rules](docs/detection-review.md) and [review login sequences](analysis/login_review.py) without relying on a simulator run ID. | One refund review, one successful login for context and one login sequence. These results overlap. |

The proposed rules have been tested on transcribed data only. [Live validation](docs/retest.md) remains open.

## Repeat the checks

On macOS or Linux, run these commands from the project root with Python 3.9 or newer. The sequence review and lab tests use the standard library. The YAML checks need PyYAML in a virtual environment.

```bash
python3 -B analysis/login_review.py
(cd lab && python3 -B -m unittest -v)
python3 -m venv .venv
.venv/bin/python -m pip install -r analysis/requirements.txt
.venv/bin/python -B analysis/check_evidence.py
.venv/bin/python -B -m unittest discover -s analysis -v
```

Expected results on the included data are one login sequence, eight application tests and thirteen analysis tests passing, and **14 baseline matches among 15 selected records**. The training fixture separately includes a sixteenth record for a health check.

## Evidence limits and sources

The [evidence tables](analysis/README.md) contain selected field transcriptions. The Wazuh dashboard screenshots and original logs remain private. Clock differences of roughly 6½ to 10½ minutes rule out a reliable latency estimate for the affected records.

The lab follows *SOC Home Lab UTM*, pages 11–15. References include the [OWASP Top 10 for 2025](https://owasp.org/Top10/2025/), [MITRE ATT&CK definitions](docs/attack-review.md) and [Wazuh detection workflow](https://documentation.wazuh.com/current/user-manual/data-analysis/detection-workflow.html).
