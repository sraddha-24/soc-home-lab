# A01 · Broken access control

**18 December 2026 · WEB01 · Observed lab request · Closed as expected access denial**

The training application refused a guest request for `/staff` and returned HTTP 403. The response stated that no staff content was returned. This is evidence that the application enforced the restriction for the tested request. There is no evidence of a successful bypass.

## Evidence

| Field | Value |
| --- | --- |
| Client | KALI01 · `10.77.0.40` |
| Destination | WEB01 · `10.77.0.20:8080` · agent `001` |
| Actor | `guest` |
| Application event | `8af6323997-1` · run `8af6323997` |
| Case, action and outcome | `A01` · `access-denied` · `failure` |
| Configured rule and level | `SOC lab control failure` · Low |

## Timeline

| UTC on 18 December | Observation |
| --- | --- |
| 10:13:28.621 | The baseline `/health` request succeeded with HTTP 200. Receipt `13100cdf13-1` records `health-check`. |
| 10:15:31.396 | The same client requested `/staff`. Receipt `8af6323997-1` records the denial and HTTP 403. |
| 10:15:35.069 | Discover shows a second WEB01 event. The low-severity finding at 14:15:35 Dubai time aligns with the denial. |

The dashboard conversion assumes Dubai time. The original findings list shows the rule and time but omits the application event ID. The timing and count support the association. For a direct match, compare the finding’s `event.id` with the receipt.

## Analyst decision

The denied request satisfied the rule’s failure condition. The earlier successful health check established that the application was responding. A successful health check gives no access to staff data.

For a real investigation, check subsequent requests for the same account, session and protected resource. Escalate if a protected read succeeded without authorization. No content exposure or remediation is established by this exercise.

The separate containment test later returned 403 for `/health` on KALI01 while WEB01 could still check its own health. Removing containment restored KALI01’s health check. That test exercised a temporary client restriction, separate from the staff page’s access rule.

## Locate the evidence

Select 18 December 2026 from 14:10 to 14:20 Dubai time. In **Discover**, choose `wazuh-events-v5*`.

```text
event.dataset:"soclab" AND event.id:"8af6323997-1"
```

In **Threat Hunting → Findings**, check the matching document.

```text
wazuh.agent.name:"WEB01" AND event.code:"A01"
```

[Server timeline](../images/15c-web01-timeline.webp) · [Health check comparison](../15-containment-and-recovery.md)

[Case index](README.md) · [Event transcript](../../analysis/web-cases.csv) · [ATT&CK review](../attack-review.md)
