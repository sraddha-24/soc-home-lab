# WIN01 · Ledger change and recovery

**SOC-2026-1218-02 · 18 December 2026 · Closed as an authorized exercise**

| Ticket field | Record |
| --- | --- |
| Analyst and purpose | Lab operator · confirm that changing and restoring a disposable file produces evidence |
| Endpoint | WIN01 · agent `002` · `10.77.0.30` |
| File | `C:\SOC-Lab\ledger.txt` |
| Trigger | Two medium-severity `modified` findings from `wazuh-fim` |
| Other evidence | [Local PowerShell event 4104](images/18-powershell-4104.webp) with the marker `SOC-LAB-PS-01` |
| Limits | The captures omit the individual Wazuh finding IDs. The selected marker and file owner do not establish the writer’s identity. There is no web run ID for this endpoint exercise. |

## Decision

Both file changes correspond to planned writes in the lab. The operator verified the SHA-256 of the changed contents, restored the approved value and measured the original digest again. The modification and restoration findings are expected detections. The evidence supports closure without escalation.

## Timeline

Times use UTC on 18 December, converted from Windows and dashboard displays using UTC+4 where needed.

| UTC | Observation | Meaning |
| --- | --- | --- |
| 11:11:20 | [Baseline](images/16-ledger-baseline.webp) · `approved-v1`, 13 bytes. | Known reference state. |
| 11:29:45 | The agent logged 6009 and 6012. | Baseline scan completed and real-time monitoring started. |
| 11:41:12 | The local PowerShell Operational log recorded the approved marker. | Script block logging captured the marker. |
| 11:41:19 | [Change](images/17-ledger-change.webp) · 19 bytes with a different hash. | The content changed seven seconds after the marker. |
| 11:57:57 | [Recovery](images/20-ledger-restored.webp) · 13 bytes and the baseline hash. | Wazuh’s second file record and the local digest agree on recovery. |

## Limits and next check

I used the file path, size transitions and full hashes for correlation. The Wazuh event times preceded the file modification times by about six and a half minutes. A timing comparison would be unreliable. Event 4104 was verified locally. This review makes no claim about a separate Wazuh PowerShell alert.

For an unexplained change, check who approved the operation and correlate the exact write with endpoint process and user evidence. A useful retest would compare an approved restore with an unexpected write outside the change window. Keep both on record and route the unexplained change for review.

[Full hash comparison](WIN01-File-Integrity-Review.md) · [Evidence data](../analysis/ledger.csv) · [Hypotheses](attack-review.md) · [Project](../README.md)
