# SOC Home Lab | Threat Detection, Investigation & Incident Response

I used a four-VM UTM lab to answer two questions. What would a failure-only alert miss after five unsuccessful logins? How could I verify that a changed Windows file had returned to its original contents?

**[Read the four-page investigation report](docs/SOC-Lab-Investigation-Report.pdf)** · [Review the ten OWASP cases](docs/owasp-2025/README.md) · [Check the evidence](analysis/README.md)

## Results

| Investigation | Evidence | Decision |
| --- | --- | --- |
| [WEB01 · Login review](docs/WEB01-case.md) | Discover held six synthetic login events. The final success was visible alongside five failures. | Close as an authorized simulation. Retain successful events for investigations. |
| [WEB01 · Containment](docs/15-containment-and-recovery.md) | The same health URL returned 403 from Kali and 200 locally. Kali returned to 200 after rollback. | The temporary application policy worked for the tested client. |
| [WIN01 · File integrity](docs/WIN01-case.md) | Wazuh recorded two file changes. The ledger went from 13 to 19 to 13 bytes. | The restored SHA-256 matched the original. Both writes were authorized. |
| [WEB01 · Automatic T1543 mapping](docs/WEB01-T1543.md) | The Linux rule attached two tactics to one informational finding. The journal showed that `sysstat-collect` finished. | I found no evidence of an unauthorized service change. |

A01 was an observed denial. A02 through A10 generated fictional security scenarios. Wazuh collected the lab events. I treated [six MITRE ATT&CK techniques](docs/attack-review.md) as questions for investigation. Separately, I checked the T1543 mapping that Wazuh attached to a Linux service event. The reviewed evidence supports no finding of hostile activity.

## Lab architecture

![KALI01 sends HTTP requests to WEB01 on TCP 8080. WEB01 and WIN01 send events to SOC01 on TCP 1517. The Mac uses local port forwarding to reach the Wazuh dashboard.](docs/images/soc-lab-architecture.png)

I ran the web and Windows exercises in separate sessions on a 16 GB Apple silicon Mac. [Network layout, firewall checks and troubleshooting](docs/environment.md) document the setup and a corrected interface mapping.

## Repeat the checks

On macOS or Linux, run these commands from the repository root with Python 3.9 or newer. The first two commands set up PyYAML. The remaining checks use local data and loopback networking.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r analysis/requirements.txt
.venv/bin/python -B analysis/check_evidence.py
.venv/bin/python -B -m unittest discover -s analysis -v
(cd lab && python3 -B -m unittest -v)
```

The [training rule and decoder](lab/README.md) explain why **14 of 15 selected records** meet the rule conditions. This is a calculated result across selected runs. The dashboard captures cover separate time windows. [Evidence notes](analysis/README.md) explain those boundaries and the clock discrepancy.

## Scope and sources

The lab design and test app follow *SOC Home Lab UTM*, pages 11–15. The [OWASP Top 10 for 2025](https://owasp.org/Top10/2025/) supplies the web categories. The [investigation matrix](docs/attack-review.md) links to the relevant MITRE technique definitions. The project includes reviewed lab captures, selected field transcriptions, and the supplied test code and configuration examples. Wazuh browser captures, personal details and operational credentials are excluded.
