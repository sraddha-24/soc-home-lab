# Live checks to complete in the lab

**Status — planned.** The original lab findings remain unchanged. The tests below would provide fresh evidence for unresolved questions. Keep screenshots, full event text and operational identifiers private. Record only the fields needed for the decision.

## 1. Compare clocks before a new exercise

The [transcribed records](../analysis/README.md) show source times ahead of Wazuh by about 10½ minutes on later WEB01 events and 6½ minutes on WIN01. Those differences do not establish the original cause.

1. Start SOC01 with one endpoint at a time. Keep the private network configuration in place.
2. Record the Mac time immediately before and after recording the VM times. Use `date -u '+%Y-%m-%dT%H:%M:%SZ'` on the Mac and Ubuntu. On Windows PowerShell, use `(Get-Date).ToUniversalTime().ToString('o')`.
3. Compare the UTC readings with the Mac start and end times. Check Ubuntu with `timedatectl status` and Windows with `w32tm /query /status` if a guest falls outside that interval. Check VM resume and host time synchronization settings. Repeat the comparison after any correction.
4. Keep historical timestamps intact. If the clocks still disagree, use event IDs or hashes for matching. Leave any timing claim open.

A current comparison can identify a persistent difference. Wazuh uses the event receipt time for a finding's `@timestamp`. This cannot establish when the detector created the finding. [Wazuh timestamp definitions](https://documentation.wazuh.com/current/user-manual/reference/wazuh-common-schema/how-wazuh-uses-wcs-fields.html)

## 2. Trace a harmless Windows event

The original evidence confirms the PowerShell marker locally and the two file changes in Wazuh. Whether that exact script block reached Wazuh is a separate question.

In Windows PowerShell on WIN01, run the following benign marker once. Choose a new suffix for each retest.

```powershell
Write-Output 'SOC-LAB-PS-RETEST-01'
```

Find event 4104 in the local **Microsoft-Windows-PowerShell/Operational** log. Confirm the script text and note the event time. In Wazuh Discover, use the same lab event index pattern as the earlier investigation and filter on `wazuh.agent.name:"WIN01"`. Include the measured clock difference in the time range. Inspect the source event for the marker and event ID. A hit on the hostname alone is insufficient. A script block may be present in events without triggering a finding.

If it is missing locally, review the PowerShell logging policy and channel. If it appears only on the endpoint, check the [collection filter](../lab/wazuh/windows-powershell.xml), agent status, collection errors, event routing and search window. Record the result even if forwarding remains unverified.

## 3. Validate the proposed detections separately

Use the [sample matrix](detection-review.md#next-validation-in-wazuh) and the Wazuh Test space first. Keep the existing live detector unchanged. Record the matching rule titles and one negative control for each rule. Log test, live indexing and scheduled findings are separate checks.

| Check | Evidence needed | Status |
| --- | --- | --- |
| UTC comparison | Mac start and end readings plus current guest times | Pending |
| Windows event forwarding | Same marker and event ID on WIN01 and in Wazuh | Pending |
| Refund rule | A06 match and A05 negative control in Log test | Pending |
| Login context rule | A07 success match and health check negative control in Log test | Pending |

[Investigation summary](../README.md) · [Original Windows case](WIN01-case.md)
