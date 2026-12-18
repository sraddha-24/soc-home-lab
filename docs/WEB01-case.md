# WEB01 · Login sequence and response decision

**SOC-2026-1218-01 · 18 December 2026 · Closed as an authorized exercise**

| Ticket field | Record |
| --- | --- |
| Analyst | Lab operator |
| Scope | KALI01 `10.77.0.40` to WEB01 `10.77.0.20:8080`, agent `001` |
| Trigger | Five simulated failures followed by a simulated success for `trainee` |
| Detection | `soclab-web` · `SOC lab control failure` · Low |
| Correlation | Run `22e76778cc`, event IDs `22e76778cc-1` through `22e76778cc-6` |
| Raw source | [WEB01 terminal extract](images/15b-web-local.webp) · `/var/log/soclab/events.jsonl` |
| Evidence limit | The filtered list lacks the individual finding document IDs. The IDs above identify application events. |

## Decision

Close as an expected simulation. The single authorized A07 request generated six fixed records. The exercise involved no real credential submission. A success following repeated failures would increase the priority of a real identity review. I found no basis to declare an account compromise in this run.

## Timeline

All times are UTC on 18 December 2026. I used source timestamps to order the application actions.

| UTC | Event and evidence | Interpretation |
| --- | --- | --- |
| 10:13:28 | `13100cdf13-1` returned 200 for `/health`. | The service answered Kali. |
| 10:15:31 | [A01](owasp-2025/A01-Broken-Access-Control.md) returned 403 for the guest’s `/staff` request. | The app refused the protected page. No staff content was returned. |
| 10:25:56 | [A07](owasp-2025/A07-Authentication-Review.md) recorded login failures 1–5, then success 6. | The success is absent from a failure-only filter. |
| 10:43:19 | [Kali check](images/15a-kali-blocked-and-restored.webp) returned 403 during the application restriction. | The training server refused that source. |
| 10:43:53 | [Local check](images/15b-web-local.webp) on WEB01 returned 200 during the same restriction. | A different client could still reach the same URL. |
| 10:45:32 | [Server timeline](images/15c-web01-timeline.webp) and Kali returned to normal operation. | Kali again received 200 after rollback. |

The last three entries document a separate response drill. The operator started containment manually. The lab rule did not initiate it.

## Why the two counts of six differ

Discover showed six A07 records for the same actor, source and run. The filtered findings list for 14:00–15:00 Dubai time had one earlier entry aligned to A01 and five at 14:26 aligned to the A07 failures. The final A07 success failed the rule’s selection condition. I matched those finding groups by time and count. I used the exact event IDs to match all six Discover rows to the application records.

The [local report](images/15b-web-local.webp) counted one sequence in a 60-second window. The six synthetic events actually spanned 226 microseconds. That interval reflects record generation. It says nothing about real typing speed.

## Response and tuning

For a production event, ask the account owner to verify the session. Review trusted sign-in logs, device history, MFA decisions and subsequent session activity. Escalate corroborated unauthorized access. An ordinary correction after mistyped credentials can explain the sequence too.

Keep the complete login stream available for review. Group by source, identity and time. In the lab, also isolate runs to prevent different drills from merging. Test one failure, another identity, another source and a success beyond 60 seconds. The [offline tests](../lab/test_lab.py) cover changed identities, sources, run IDs and the 61-second boundary. An application block alone cannot terminate an existing session.

[Containment record](15-containment-and-recovery.md) · [Hypotheses](attack-review.md) · [Project](../README.md)
