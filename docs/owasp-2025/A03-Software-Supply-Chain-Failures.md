# A03 · Software supply chain failures

**18 December 2026 · WEB01 · Closed as an authorized simulation**

The training application reported that Build 42 stopped because a software package came from an unapproved registry. Wazuh collected the event and generated a finding. The exercise tested detection. The application simulated the build decision, and Wazuh recorded it.

## Did the dependency reach a release?

The evidence leaves that question open. The record identifies a source policy violation but gives no package name, version, registry address, digest or release history. A misconfigured registry could explain the warning. The record alone cannot establish that the package was malicious or that anyone deployed it.

## Evidence

| Field | Observation |
| --- | --- |
| Agent and log | `WEB01` · agent `001` · `/var/log/soclab/events.jsonl` |
| Client and actor | `10.77.0.40` · `guest` |
| Run and event ID | `bc8ffb14b2` · `bc8ffb14b2-1` |
| Event | `soclab` · `A03` · `untrusted-dependency` · `failure` |
| Exercise | `mode=live` · `evidence=synthetic` · `http_reply=200` |
| Configured lab rule | `SOC lab control failure` · Low · `soclab-web` |

Discover returned one A03 event for the client. The expanded finding matches its host, case, source and Wazuh timestamp. Within the finding, `event.id` matches the original record’s `uid`. HTTP 200 means the drill page loaded. The simulated build check failed, which satisfied the rule’s conditions of `event.dataset=soclab` and `event.outcome=failure`.

## Time check

| Record on 18 December | UTC | Dubai time (UTC+4) |
| --- | --- | --- |
| Discover and Findings · `@timestamp` | 13:07:53.693 | 17:07:53.693 |
| WEB01 · `event.original.utc` | 13:18:20.301 | 17:18:20.301 |

Assuming the dashboard uses Dubai time, Wazuh’s timestamp precedes the application time by about 10 minutes 27 seconds. The cause remains open. Compare the clocks on WEB01, SOC01 and the Mac before calculating detection latency.

## Response plan for a real build

1. Keep the build on hold. Preserve the build log and dependency lockfile. Identify the package, version, download source and digest.
2. Compare the source and digest with the approved registry. Check release manifests and deployment records for the same package and digest.
3. If a release contains the suspect component, escalate to the release owner for impact review. The lab guide lists MITRE ATT&CK `T1195.001` as a hypothesis. Confirming a compromised dependency would require independent evidence of tampering or malicious content.
4. Retest the policy with a benign test package. An unapproved source should stop the build. The approved source with the verified digest should pass the source check.

These steps are proposed. The exercise supplied a synthetic record, and no real build or release required intervention.

## Reproduce the review

Select 18 December 2026 from 17:00 to 17:25 Dubai time. In Discover, choose `wazuh-events-v5*` and use the event ID to isolate this run.

```text
event.dataset:"soclab" AND event.id:"bc8ffb14b2-1"
```

In **Threat Hunting → Findings**, use the case filter and compare the event ID in Document Details.

```text
wazuh.agent.name:"WEB01" AND event.code:"A03"
```

[Case index](README.md) · [Event transcript](../../analysis/web-cases.csv) · [ATT&CK review](../attack-review.md)
