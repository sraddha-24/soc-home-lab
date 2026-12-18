# A10 · Mishandling of exceptional conditions

**18 December 2026 · WEB01 · Low severity · Closed as an authorized simulation**

Wazuh recorded a simulated timeout in a mock order handler. The record leaves the order’s status unknown. In a real order system, I would check whether the first request saved an order before allowing a retry. A second request could otherwise create a duplicate.

## What the finding establishes

> A mock order handler recorded an unhandled timeout. Commit status is unknown.

The lab returned HTTP 200 because it served the training receipt successfully. The separate `failure` outcome describes the simulated timeout. The lab code writes a fixed event and performs no order transaction. There was no real order to reverse.

| Field | Recorded value |
| --- | --- |
| Agent and application | `WEB01` · `10.77.0.20:8080/drill/A10` |
| Source and recorded actor | `10.77.0.40` · `guest` |
| Dataset, category and code | `soclab` · `web` · `A10` |
| Action and outcome | `handler-error` · `failure` |
| Run and sequence | `68672457f0` · `1` |
| Event ID and original UID | `68672457f0-1` |
| Original record | `mode=live` · `evidence=synthetic` · `http_reply=200` |
| Configured rule and level | `SOC lab control failure` · Low |

The configured rule matches `event.dataset=soclab` and `event.outcome=failure`. The message supplies the timeout detail. Neither an order ID nor a transaction receipt appears in the record. The event ID identifies the log entry.

## Timeline

| Record on 18 December | UTC | Dubai time (UTC+4) |
| --- | --- | --- |
| Wazuh `@timestamp` | 13:34:54.828 | 17:34:54.828 |
| WEB01 `event.original.utc` | 13:45:28.927 | 17:45:28.927 |

Assuming the dashboard displays Dubai time, its timestamp precedes the application timestamp by about 10 minutes 34 seconds. The cause remains unresolved. I matched `event.id` to the original `uid` and excluded this time difference from detection latency calculations.

## Decision and proposed retest

Close as expected lab activity. No real order, duplicate charge or malicious action is evidenced. The following checks describe how I would handle a comparable incident in an order system.

| Order status after checking the original request | Decision |
| --- | --- |
| A saved order exists | Return the existing order reference. Suppress a second creation. |
| The original transaction rolled back | Follow the approved retry process using the original request identifier. |
| The status remains unknown | Pause automatic retries and ask the service owner to reconcile the transaction. |

In a test environment, simulate a timeout just before saving and again just after saving. Retry each request with the same idempotency key, which identifies repeated submissions of one order. Verify that each scenario ends with at most one saved order and that the logs show the final status. These tests were outside the supplied lab. Refreshing the drill page creates a new simulation.

## Locate the evidence

Select 18 December 2026 from 17:25 to 17:55 Dubai time. In **Discover**, use `wazuh-events-v5*` and search by event ID.

```text
event.dataset:"soclab" AND event.id:"68672457f0-1"
```

In **Threat Hunting → Findings**, open the matching document and verify its event ID.

```text
wazuh.agent.name:"WEB01" AND event.code:"A10"
```

[Case index](README.md) · [Event transcript](../../analysis/web-cases.csv) · [ATT&CK review](../attack-review.md)
