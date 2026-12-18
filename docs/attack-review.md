# MITRE ATT&CK review

## Automatic mapping from Wazuh

I [reviewed one informational T1543 finding on WEB01](WEB01-T1543.md). Wazuh attached Persistence and Privilege Escalation to a service event. The original journal message showed that a data collection task finished. I found no evidence of an unauthorized service change.

## Six hypotheses reviewed manually

[OWASP](https://owasp.org/Top10/2025/) classifies the ten web risks. MITRE ATT&CK helps an analyst ask which adversary behavior might explain a record. The six links below follow the page 15 prompts. The activity on WIN01 was authorized, and the web records in this table were synthetic.

| Evidence | ATT&CK hypothesis | What the lab established | What would support escalation in a real case |
| --- | --- | --- | --- |
| [A03 · Build 42](owasp-2025/A03-Software-Supply-Chain-Failures.md) | [T1195.001 · Compromise Software Dependencies and Development Tools](https://attack.mitre.org/techniques/T1195/001/) | The simulated build rejected a dependency from an unapproved registry. A configuration error remains plausible. | A malicious package or tampered tool is independently verified and tied to a build or release. Check the lockfile, digest and build history. |
| [A05 · Filter event](owasp-2025/A05-Injection.md) | [T1190 · Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) | A mock filter blocked suspected input in a private lab. There was no exposed production app or database query. | Confirm a publicly exposed service and correlate the request with unexpected execution, access or application changes. |
| [A07 · Five failures](owasp-2025/A07-Authentication-Review.md) | [T1110.001 · Password Guessing](https://attack.mitre.org/techniques/T1110/001/) | One training request wrote five failures. The simulator never submitted a password. | Trusted identity logs show abnormal repeated guesses. Compare prior behavior, device and account-owner context before ruling out ordinary retries. |
| [A07 · Final success](WEB01-case.md) | [T1078 · Valid Accounts](https://attack.mitre.org/techniques/T1078/) | A synthetic success ended the sequence. No real session was created. | A verified session is inconsistent with user, device or MFA evidence and there is corroborating account misuse. |
| [WIN01 · Event 4104](images/18-powershell-4104.webp) | [T1059.001 · PowerShell](https://attack.mitre.org/techniques/T1059/001/) | The operator ran an approved PowerShell marker. Event Viewer recorded its text. | A script or process tree outside the approved task correlates with unauthorized actions. Review the user, parent process and script content. |
| [WIN01 · Ledger write](WIN01-case.md) | [T1565.001 · Stored Data Manipulation](https://attack.mitre.org/techniques/T1565/001/) | The exercise deliberately changed and restored a test file. A digest cannot identify a writer. | An unapproved change affects meaningful stored data. Establish who changed it, how it changed and what business process was affected. |

## Why the remaining cases have no assignment

A01 demonstrated a working denial. A02, A04, A06, A08, A09 and A10 each supplied a fixed scenario. The observed evidence does not establish the intent or actions of an adversary. In particular, a heartbeat gap alone cannot demonstrate deliberate log deletion. A timeout alone cannot demonstrate an attack.

[Case index](owasp-2025/README.md) · [WEB01 decision](WEB01-case.md) · [WIN01 decision](WIN01-case.md) · [Project](../README.md)
