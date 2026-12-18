# A08 · Software or data integrity failures

**18 December 2026 · WEB01 · Closed as an authorized simulation**

Wazuh recorded a report that a mock update failed its digest comparison and was quarantined. The exercise verified that the lab rule detected the event. The application generated the report from a fixed scenario. It did not download, hash or quarantine a real package.

## Can the reference digest be trusted?

The finding supplies neither the expected digest nor its source. It also omits the measured digest, algorithm and package version. There is no way to reproduce the comparison from this record. In a real investigation, keep the update on hold until the reference can be verified independently for that exact release.

The WIN01 ledger exercise established a baseline from a known file and compared the SHA-256 values before and after restoration. A08 provides only a simulated comparison result. A mismatch alone cannot distinguish a wrong version, a damaged download or deliberate modification.

## Evidence from Threat Hunting

| Field | Recorded value |
| --- | --- |
| Agent | `WEB01` |
| Client and recorded actor | `10.77.0.40` · `guest` |
| Run and event ID | `9bb59073dd` · `9bb59073dd-1` |
| Dataset and case | `soclab` · `A08` |
| Action and outcome | `integrity-mismatch` · `failure` |
| Original record | `mode=live` · `evidence=synthetic` · `http_reply=200` |
| Configured rule and level | `SOC lab control failure` · Low |

The finding’s `event.id` matches the original record’s `uid`. HTTP 200 describes delivery of the training page. The mock integrity check failed, so the record satisfied both conditions of the lab rule, `event.dataset=soclab` and `event.outcome=failure`.

## Time check

| Record on 18 December | UTC | Dubai time (UTC+4) |
| --- | --- | --- |
| Wazuh `@timestamp` | 13:24:34.436 | 17:24:34.436 |
| WEB01 `event.original.utc` | 13:35:08.422 | 17:35:08.422 |

Assuming the dashboard displays Dubai time, its timestamp precedes the application timestamp by about 10 minutes 34 seconds. A02 through A06 showed similar differences. The cause remains unresolved. Use the event ID for correlation and check the clocks before estimating detection latency.

## Proposed response and retest

1. Confirm the package remains on hold and check deployment records for any installations. Preserve its source, version, measured digest and verification log.
2. Obtain the publisher’s release information through a trusted channel. Verify the signed release manifest where available, then compare the package digest with the entry for the exact version and platform.
3. If the mismatch persists or the reference cannot be verified, keep deployment blocked and escalate to the release owner.

| Proposed test | Expected result |
| --- | --- |
| Test package differs from the verified reference | Reject the package and log the mismatch. |
| Package matches a verified release | Pass the integrity check and continue normal release review. |
| Reference is missing or untrusted | Hold the update for review. |

These checks describe a response plan. The lab provided no package to retest.

## Locate the evidence

Select 18 December 2026 from 17:20 to 17:40 Dubai time. In Discover, choose `wazuh-events-v5*` and search by event ID.

```text
event.dataset:"soclab" AND event.id:"9bb59073dd-1"
```

In **Threat Hunting → Findings**, open the matching result and confirm the event ID.

```text
wazuh.agent.name:"WEB01" AND event.code:"A08"
```

[Case index](README.md) · [Event transcript](../../analysis/web-cases.csv) · [ATT&CK review](../attack-review.md)
