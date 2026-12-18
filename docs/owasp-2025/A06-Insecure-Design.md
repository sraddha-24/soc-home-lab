# A06 · Insecure design

**18 December 2026 · WEB01 · Closed as an authorized simulation**

The mock refund completed without a second approval. The review check failed, and Wazuh generated a finding. The design issue is that the simulated workflow allowed the refund to complete before an independent reviewer approved it.

## Was the refund posted?

The training app generates a fixed synthetic event. It performs no payment operation. The record describes a completed mock refund and supplies no amount, transaction reference or ledger entry. There is no evidence of financial loss or fraud.

| Signal | Interpretation |
| --- | --- |
| `http_reply=200` | The training page returned its receipt. |
| `event.action=approval-missing` | The scenario describes a missing second approval. |
| `event.outcome=failure` | The approval check failed. The message separately describes the mock refund as complete. |

## Wazuh evidence

| Field | Value |
| --- | --- |
| Agent and dataset | `WEB01` · `soclab` |
| Training client and actor | `10.77.0.40` · `guest` |
| Event code and category | `A06` · `web` |
| Run and event ID | `496aa43864` · `496aa43864-1` |
| Original record | `mode=live` · `evidence=synthetic` |
| Configured lab rule | `SOC lab control failure` · Low |

The finding’s `event.id` matches the original record’s `uid`. The configured rule matches `event.dataset=soclab` and `event.outcome=failure`. The action and message identify the specific business control that failed. The training actor `guest` gives no evidence about who authorized a real transaction.

## Time check

| Record on 18 December | UTC | Dubai time (UTC+4) |
| --- | --- | --- |
| Wazuh `@timestamp` | 13:21:14.338 | 17:21:14.338 |
| WEB01 `event.original.utc` | 13:31:44.677 | 17:31:44.677 |

Assuming the dashboard displays Dubai time, its timestamp precedes the application timestamp by about 10 minutes 30 seconds. A02 through A05 showed similar offsets. Use the event ID for correlation and compare clocks before estimating detection latency.

## Proposed response and retest

For a real refund, flag the transaction for review. Match the refund ID to its approval history and ledger status. Check whether two distinct, authorized people approved the same transaction before posting. If the ledger shows an unapproved posting, escalate to the transaction owner for investigation.

Require the server to check for an independent second approval before allowing a refund to post. Record the approvers, transaction ID, decision and time.

| Proposed test | Expected result |
| --- | --- |
| Only one approval | Keep the refund pending. |
| The same person approves twice | Reject the duplicate approval and keep the refund pending. |
| A second authorized person approves the same refund | Allow the refund to proceed once and preserve both decisions. |

These are proposed checks. The exercise verified detection. No live refund, change to an approval system or retest took place.

## Locate the evidence

For this run, use 18 December 2026 from 17:15 to 17:40 Dubai time. In Discover, choose `wazuh-events-v5*` and search by event ID.

```text
event.dataset:"soclab" AND event.id:"496aa43864-1"
```

In **Threat Hunting → Findings**, open the matching record and check the event ID in Document Details.

```text
wazuh.agent.name:"WEB01" AND event.code:"A06"
```

[Case index](README.md) · [Event transcript](../../analysis/web-cases.csv) · [ATT&CK review](../attack-review.md)
