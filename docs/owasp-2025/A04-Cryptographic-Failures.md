# A04 · Cryptographic failures

**18 December 2026 · WEB01 · Closed as an authorized simulation**

The mock payment client rejected an invalid TLS certificate before sending a payment. Wazuh recorded the failed transaction as a finding. The rejection is the expected protective behavior in this exercise.

## Evidence from Threat Hunting

| Field | Recorded value |
| --- | --- |
| Agent | `WEB01` |
| Lab client and actor | `10.77.0.40` · `guest` |
| Run and event ID | `5aa2a08de7` · `5aa2a08de7-1` |
| Dataset and code | `soclab` · `A04` |
| Action and outcome | `transport-rejected` · `failure` |
| Original record | `mode=live` · `evidence=synthetic` · `http_reply=200` |
| Configured rule and level | `SOC lab control failure` · Low |

The finding’s `event.id` matches the original record’s `uid`. The training page returned HTTP 200 because it delivered the exercise successfully. The separate `failure` value describes the mock transaction. That outcome and the `soclab` dataset match the configured rule.

## What the finding establishes

The application generated a fixed scenario. It recorded no real payment, certificate details or TLS handshake. The evidence supports closing the detection exercise. The precise certificate error remains unspecified. An expired certificate, a hostname mismatch and a chain that the client cannot verify are possibilities to investigate.

## Time check

| 18 December 2026 | UTC | Dubai time (UTC+4) |
| --- | --- | --- |
| Wazuh `@timestamp` | 13:13:33.891 | 17:13:33.891 |
| WEB01 `event.original.utc` | 13:24:03.813 | 17:24:03.813 |

Assuming the dashboard displays Dubai time, the Wazuh timestamp precedes the application timestamp by about 10 minutes 30 seconds. A02 and A03 showed similar differences. The cause is unresolved. Use the event ID for correlation and compare UTC clocks on WEB01, SOC01 and the Mac before measuring detection latency. The time difference cannot explain the fixed A04 message.

## Proposed investigation and retest

For an actual certificate rejection, preserve the client’s validation error and identify the intended service hostname. Compare the certificate’s validity period with a verified clock, check its names against the intended hostname and examine the chain to a trusted issuer. Keep verification enabled. Correct the service configuration or reissue the certificate as the evidence warrants.

| Controlled test | Expected behavior |
| --- | --- |
| Invalid certificate | The test client rejects the connection before sending payment data. |
| Valid certificate for the intended service | The test client completes TLS validation. Verify the transaction outcome separately. |

No real certificate was changed and no TLS retest was performed. Repeating the A04 drill would generate another synthetic event.

## Locate the evidence

Use 18 December 2026, 17:05–17:30 Dubai time. In Discover, select `wazuh-events-v5*` and locate the source event by ID.

```text
event.dataset:"soclab" AND event.id:"5aa2a08de7-1"
```

In **Threat Hunting → Findings**, open the A04 result for WEB01 and confirm the same event ID.

```text
wazuh.agent.name:"WEB01" AND event.code:"A04"
```

[Case index](README.md) · [Event transcript](../../analysis/web-cases.csv) · [ATT&CK review](../attack-review.md)
