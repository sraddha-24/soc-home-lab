# OWASP Top 10 (2025) · Wazuh investigation notes

**18 December 2026 · WEB01 · Ten exercises reviewed**

The guest request to the staff page returned HTTP 403. The application generated synthetic records for the other nine cases. I closed all ten as expected lab activity. The evidence supports the detection exercise and gives no indication of a real compromise.

## Case index

The table identifies one selected run per case. Each link opens the evidence, decision and proposed follow-up. Source times come from the receipts or the original application records and are shown in UTC to the second.

| Case | Source time | Run | What the evidence supports |
| --- | --- | --- | --- |
| [A01 · Broken access control](A01-Broken-Access-Control.md) | 10:15:31 | `8af6323997` | The guest received a real 403. The application returned no staff content. |
| [A02 · Security misconfiguration](A02-Security-Misconfiguration.md) | 13:11:29 | `cb699c0052` | A mock release profile had debugging enabled. Exposure was unverified. |
| [A03 · Software supply chain failures](A03-Software-Supply-Chain-Failures.md) | 13:18:20 | `bc8ffb14b2` | Build 42 stopped after a dependency came from an unapproved registry. |
| [A04 · Cryptographic failures](A04-Cryptographic-Failures.md) | 13:24:03 | `5aa2a08de7` | A mock payment client rejected an invalid certificate before sending payment. |
| [A05 · Injection](A05-Injection.md) | 13:28:02 | `def84ee2b2` | The simulated filter blocked the input. The drill executed no database query. |
| [A06 · Insecure design](A06-Insecure-Design.md) | 13:31:44 | `496aa43864` | A mock refund bypassed a second approval. |
| [A07 · Authentication failures](A07-Authentication-Review.md) | 10:25:56 | `22e76778cc` | Five simulated failures preceded a success for the same training account. |
| [A08 · Software or data integrity failures](A08-Software-or-Data-Integrity-Failures.md) | 13:35:08 | `9bb59073dd` | The simulated digest mismatch led to quarantine. The reference remained unverified. |
| [A09 · Security logging and alerting failures](A09-Security-Logging-and-Alerting-Failures.md) | 13:39:14 | `c4203d5379` | A single record described missing heartbeats 42 and 43. |
| [A10 · Mishandling of exceptional conditions](A10-Mishandling-of-Exceptional-Conditions.md) | 13:45:28 | `68672457f0` | The mock timeout left the order status unknown. |

## What the rule detected

The training application on WEB01 (`10.77.0.20:8080`) wrote to `/var/log/soclab/events.jsonl`. The client was KALI01 (`10.77.0.40`). The configured low-severity rule, `SOC lab control failure`, selects records with `event.dataset=soclab` and `event.outcome=failure`. The case code and message explain the scenario.

| Selected runs | Application records | Records matching the rule |
| --- | ---: | ---: |
| A01 | 1 | 1 |
| A02–A06 and A08–A10 | 8 | 8 |
| A07 | 6 | 5 |
| **Total** | **15** | **14** |

These counts describe the selected runs, excluding repeat drills, health checks and containment. The expected match count comes from applying the rule conditions to those records. A dashboard total can include other runs. A07’s final success is important when reviewing the sequence in Discover even though the failure rule excludes it.

## Follow-up

The A10 finding demonstrates that another exercise reached Wazuh after A09. The separate health check requested after A09 has no matching receipt in this evidence set. The missing heartbeat numbers belong to a fictional stream.

[Analyst report](../SOC-Lab-Investigation-Report.pdf) · [Transcribed rows](../../analysis/web-cases.csv) · [Scope and limitations](../../analysis/README.md) · [Project](../../README.md)
