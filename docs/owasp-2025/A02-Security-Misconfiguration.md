# A02 · Security misconfiguration

**18 December 2026 · WEB01 · Low severity · Closed as an authorized simulation**

Wazuh detected a failed release check in the training application. The A02 exercise simulated a production profile with debug mode enabled. The finding confirms that the detection rule worked. It gives no evidence that WEB01 exposed debug output or that anyone accessed sensitive information.

## Finding

| Evidence | Recorded value |
| --- | --- |
| Agent and integration | `WEB01` · `soclab-web` |
| Rule | `SOC lab control failure` · Low |
| Run and event ID | `cb699c0052` · `cb699c0052-1` |
| Client and recorded actor | `10.77.0.40` · `guest` |
| Event | `soclab` · `A02` · `debug-setting` · `failure` |
| Original record | `mode=live` · `evidence=synthetic` · `http_reply=200` |

The browser reached the drill page successfully, so it returned HTTP 200. The simulated release check failed, so the event carried `event.outcome=failure`. That outcome and `event.dataset=soclab` satisfied the rule. The `guest` field identifies the exercise actor. It gives no evidence about who configured a system.

The WEB01 results list showed six findings under the same rule. Only the expanded record is confirmed as A02 here. Its `event.id` matches the `uid` in `event.original`.

## Time check

| Record on 18 December | UTC | Dubai time (UTC+4) |
| --- | --- | --- |
| Wazuh `@timestamp` | 13:01:03.238 | 17:01:03.238 |
| WEB01 `event.original.utc` | 13:11:29.202 | 17:11:29.202 |

The dashboard time assumes Dubai time. Both values are rounded to the nearest millisecond. The Wazuh timestamp precedes the application timestamp by about 10 minutes 26 seconds. The cause is unresolved. Use the event ID for correlation and compare UTC on WEB01, SOC01 and the Mac before measuring detection times.

## Decision and proposed retest

Close the training finding as expected. No system change or containment was necessary. The synthetic record alone does not justify attributing an attack technique.

For a real release, first verify the target environment and the effective debug setting in the deployed configuration. If production debugging is enabled, involve the release owner, disable it through the approved deployment process and review logs for exposed diagnostics.

| Proposed release check | Expected result |
| --- | --- |
| Production profile with debug enabled | The check fails and holds the release. |
| Same profile with debug disabled | The check passes and a controlled error returns no internal diagnostic details. |

These are proposed tests. Reopening A02 generates another fixed training record and cannot verify a configuration fix.

## Find this record again

In Wazuh Discover, select `wazuh-events-v5*` and set 18 December 2026 from 16:55 to 17:20 Dubai time. Filter by the exact event ID.

```text
event.dataset:"soclab" AND event.id:"cb699c0052-1"
```

[Case index](README.md) · [Event transcript](../../analysis/web-cases.csv) · [ATT&CK review](../attack-review.md)
