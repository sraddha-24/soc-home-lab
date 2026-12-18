# A05 · Injection

**18 December 2026 · WEB01 · Closed as an authorized simulation**

Wazuh recorded the A05 training event. The message describes a simulated filter blocking suspected injection at a search field. The detection worked as expected. No containment or recovery was needed.

## Did the request reach a database?

The supplied training app handles A05 by generating one predefined record and writing it to the lab log. That path runs no database query. Wazuh matched the record after the application logged it. The exercise therefore verifies collection and detection. It cannot establish how a real search function would handle suspicious input.

## Evidence from Threat Hunting

| Field | Recorded value |
| --- | --- |
| Agent | `WEB01` |
| Client and recorded actor | `10.77.0.40` · `guest` |
| Run and event ID | `def84ee2b2` · `def84ee2b2-1` |
| Dataset and case | `soclab` · `A05` |
| Action and outcome | `input-blocked` · `failure` |
| Original record | `mode=live` · `evidence=synthetic` · `http_reply=200` |
| Configured lab rule | `SOC lab control failure` · Low |

The finding’s `event.id` matches the original record’s `uid`. HTTP 200 describes the successful delivery of the exercise page. The simulated search attempt carries the outcome `failure`. The rule matches `event.dataset=soclab` and `event.outcome=failure`. It does not inspect the search input or classify the injection type.

## Time check

| Record on 18 December | UTC | Dubai time (UTC+4) |
| --- | --- | --- |
| Wazuh `@timestamp` | 13:17:34.154 | 17:17:34.154 |
| WEB01 `event.original.utc` | 13:28:02.146 | 17:28:02.146 |

Assuming the dashboard displays Dubai time, the Wazuh timestamp precedes the application timestamp by about 10 minutes 28 seconds. This pattern also appeared in A02 through A04. The cause remains unresolved. Use the event ID for correlation and compare clocks before estimating detection latency.

## How to investigate a real alert

1. Match the application request ID to its trace. Check where processing stopped and whether the application called the database.
2. Compare that trace with database audit records. Confirm the relevant logging was active before interpreting a missing entry. Check for unauthorized reads or changes.
3. Review how the application builds its queries. Confirm it uses parameterized queries. Test that ordinary searches work and rejected requests stop before database access.

The guide lists MITRE ATT&CK `T1190` as a hypothesis for exploitation of a public-facing application. This private exercise provides no evidence of successful exploitation or data exposure. The checks above are proposed for a real service.

## Locate the evidence

Set the dashboard to 18 December 2026, 17:10–17:35 Dubai time. In Discover, select `wazuh-events-v5*` and search for the original event.

```text
event.dataset:"soclab" AND event.id:"def84ee2b2-1"
```

In **Threat Hunting → Findings**, use the following filter and confirm the event ID in Document Details.

```text
wazuh.agent.name:"WEB01" AND event.code:"A05"
```

[Case index](README.md) · [Event transcript](../../analysis/web-cases.csv) · [ATT&CK review](../attack-review.md)
