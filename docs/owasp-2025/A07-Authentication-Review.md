# A07 · Five failed logins followed by a success

**18 December 2026 · Wazuh 5 · Synthetic training exercise**

I matched six records in Wazuh Discover to the six application records on WEB01 using their event IDs. A filter for failures alone would have hidden the final success. That sixth event changes the investigation question from “Why did these attempts fail?” to “Who obtained the session, if anyone?”

**Decision** — Close the authentication scenario as an authorized simulation. The application generated all six records in a single drill request. No real account was authenticated. The five Wazuh findings at 14:26 align with the five failed logins. The local report grouped the failures and the subsequent success into one sequence.

## Evidence

| Field | Value |
| --- | --- |
| Run | `22e76778cc` |
| Source | KALI01 · `10.77.0.40` |
| Destination | WEB01 · `10.77.0.20` · Wazuh agent `001` |
| Account | `trainee` |
| Application log | `/var/log/soclab/events.jsonl` |
| Detection content | `soclab-review` · `SOC lab control failure` · Low |
| Scope | A07 in the isolated training app. The HTTP 200 describes the drill page response. Each record has its own simulated login outcome. |

### Timeline from the application log

| UTC on 18 December | Event ID | Login result |
| --- | --- | --- |
| 10:25:56.632365 | `22e76778cc-1` | Failure |
| 10:25:56.632496 | `22e76778cc-2` | Failure |
| 10:25:56.632503 | `22e76778cc-3` | Failure |
| 10:25:56.632506 | `22e76778cc-4` | Failure |
| 10:25:56.632508 | `22e76778cc-5` | Failure |
| 10:25:56.632591 | `22e76778cc-6` | Success |

The script generated these entries 226 microseconds apart from first to last. The 60 seconds in the report is the correlation window. The timestamps describe the simulator and cannot establish the speed of a human or automated actor.

## Reproducing the comparison

In Wazuh Discover, I searched the `wazuh-events-v5*` index pattern with this DQL query.

```text
event.dataset:"soclab" AND event.code:"A07" AND source.ip:"10.77.0.40"
```

Discover returned six events. I matched `event.id`, `event.outcome`, `source.ip` and `user.name` to WEB01. The highest sequence number appeared first because the dashboard displayed the newest event first.

On WEB01, I reviewed the last six records and ran the local report. To retrieve this exact run again after more events arrive, I can filter by its ID.

```bash
grep -F '22e76778cc' /var/log/soclab/events.jsonl
python3 "$HOME/lab.py" report
```

| Scope | Measured result | Interpretation |
| --- | --- | --- |
| Entire log at review time | 8 records | 1 health check, 1 observed A01 denial and 6 synthetic A07 logins |
| Local failure count | 6 candidates | 1 A01 denial plus 5 A07 failures |
| Local sequence check | 1 sequence | Five failures followed by success within 60 seconds for the same client, account and run |
| Wazuh Discover | 6 A07 events | All six IDs and outcomes matched the source |
| Wazuh Findings | 6 low-severity findings for WEB01 | 1 at 14:15 and 5 at 14:26, consistent with A01 and A07 respectively |

### Reconciling the six findings

In **Threat Hunting → Findings**, I selected 18 December 2026 from 14:00 to 15:00 Dubai time (10:00 to 11:00 UTC). I used this DQL query to show all WEB01 findings for the lab rule across both exercises.

```text
wazuh.rule.title:"SOC lab control failure" AND wazuh.agent.name:"WEB01"
```

| Dashboard time in Dubai | Findings | Corresponding application activity |
| --- | ---: | --- |
| 14:15:35 | 1 | A01 · WEB01 denied the guest request for `/staff` with HTTP 403. |
| 14:26:05 | 5 | A07 · Five simulated login failures for `trainee` preceded a simulated success. |

The dashboard shows the agent, integration, rule, severity and timestamps. I associated each group with its exercise by matching times and counts to Discover. The findings screenshot does not display individual event IDs.

The rule evaluates each event for `event.dataset = soclab` and `event.outcome = failure`. The health check and the successful login both fall outside that condition. The six A07 events in Discover and the six findings across both exercises therefore cover different sets of records. The local script separately checks the order of login events and identified one sequence.

## Investigation decision

In a real environment, a user correcting a password could explain repeated failures followed by success. I would check the sign-in source, device, multifactor authentication decision, session activity and account owner’s confirmation. I would escalate if independent evidence indicated unauthorized access.

| MITRE ATT&CK hypothesis | Evidence needed before assigning it to a real incident |
| --- | --- |
| [T1110.001 · Password Guessing](https://attack.mitre.org/techniques/T1110/001/) | Corroborated identity logs showing a pattern consistent with repeated guesses and ruling out ordinary retries. |
| [T1078 · Valid Accounts](https://attack.mitre.org/techniques/T1078/) | Evidence that an unauthorized party used a legitimate account, such as an unrecognized session with corroborating activity. |

**Proposed improvement** — Compare failures with subsequent successes for the same identity and source in a short window. Validate the logic against an isolated failure, a different account and a success outside the window. Retain both outcomes for investigation.

## Supporting evidence

[WEB01 source records and local count](../images/15b-web-local.webp) · [Case ticket](../WEB01-case.md) · [Containment and recovery](../15-containment-and-recovery.md)

[Case index](README.md) · [Event transcript](../../analysis/web-cases.csv) · [ATT&CK review](../attack-review.md)
