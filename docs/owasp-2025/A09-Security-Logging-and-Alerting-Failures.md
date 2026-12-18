# A09 · Security logging and alerting failures

**18 December 2026 · WEB01 · Expected training finding**

The mock collector received heartbeat 44 immediately after 41. The two missing sequence numbers are **42 and 43**. Wazuh received one synthetic report describing this gap. The screenshot gives no evidence that Wazuh dropped any logs.

## What triggered the finding?

The lab application writes one A09 record with `seq=1`. The heartbeat numbers appear in its message. The configured rule checks for `event.dataset=soclab` and `event.outcome=failure`. It does not count heartbeats or detect silence independently.

HTTP 200 means the training request succeeded. The simulated continuity check failed. This explains why the same record contains both values.

## Evidence from Threat Hunting

| Field | Recorded value |
| --- | --- |
| Agent | `WEB01` |
| Client and recorded actor | `10.77.0.40` · `guest` |
| Run and event ID | `c4203d5379` · `c4203d5379-1` |
| Dataset and case | `soclab` · `A09` |
| Action and outcome | `heartbeat-gap` · `failure` |
| Original record | `mode=live` · `evidence=synthetic` · `http_reply=200` |
| Configured rule and level | `SOC lab control failure` · Low |

## Time check

| Record on 18 December | UTC | Dubai time (UTC+4) |
| --- | --- | --- |
| Wazuh `@timestamp` | 13:28:44.565 | 17:28:44.565 |
| WEB01 `event.original.utc` | 13:39:14.009 | 17:39:14.009 |

Assuming the dashboard displays Dubai time, the Wazuh timestamp is about 10 minutes 29 seconds earlier than the source timestamp. A similar discrepancy appears in earlier drills. The finding retains the matched event time. Its creation time is unavailable here. Match records by event ID and check both clocks before measuring delay.

## Locate the finding

Select 18 December 2026 from 17:20 to 17:45 Dubai time. In Discover, choose `wazuh-events-v5*` and search for the event.

```text
event.dataset:"soclab" AND event.id:"c4203d5379-1"
```

In **Threat Hunting → Findings**, open the result and match its event ID to the original `uid`.

```text
wazuh.agent.name:"WEB01" AND event.code:"A09"
```



## Verify fresh delivery

1. On Kali, select **Check service health** once. Copy the new event ID from the receipt.
2. In Discover, select the last hour and run the query below.
3. Match the new ID and confirm `event.outcome=success`. A successful health check should produce no finding under this failure rule.

```text
event.dataset:"soclab" AND event.action:"health-check" AND source.ip:"10.77.0.40"
```

**Status** — Fresh delivery remains unverified in the supplied evidence. This check tests the path from WEB01 to Wazuh. The lab generates no real numbered heartbeat stream to recover.

For a real gap, compare the source and collector records for the same stream, inspect forwarding queues and check for late arrivals. Confirm that subsequent heartbeats arrive in sequence. Track the recovery of records 42 and 43 separately.

[Case index](README.md) · [Event transcript](../../analysis/web-cases.csv) · [ATT&CK review](../attack-review.md)
