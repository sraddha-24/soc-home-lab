# WIN01 · Verifying a change to a monitored file

**18 December 2026 · Authorized lab exercise · Closed as expected activity**

Wazuh recorded two medium-severity modifications to `C:\SOC-Lab\ledger.txt` on WIN01 (agent `002`). The first recorded the test edit. The second recorded the restoration. The SHA-256 values in Wazuh and Windows PowerShell match for both writes.

**Decision.** Both findings are true positives for authorized activity. The drill verified that monitoring detected both writes. The ledger returned to its original contents. No containment or escalation was needed.

## Comparing the evidence

| File state | Text written by PowerShell | Bytes | SHA-256 |
| --- | --- | ---: | --- |
| Baseline | `approved-v1` | 13 | `432da287ba4d28f0af3308ed9792a61992ca689e811b617040dabb8ba8420ddc` |
| Test change | `changed-for-drill` | 19 | `fdaf3ca41d7f69f7c684fbc683db409c16ed0ba55f548f87209a098ce001f6d6` |

Both file versions include a Windows line ending (CRLF). I compared all 64 hexadecimal characters of each digest. Letter case differs between the Wazuh and PowerShell displays.

## Timeline on 18 December

| UTC | Dubai time (UTC+4) | Observation |
| --- | --- | --- |
| 11:11:20 | 15:11:20 | The Wazuh change record gives this as the previous file modification time. |
| 11:29:45 | 15:29:45 | WIN01 logged completion of its file integrity scan (6009) and the start of real-time monitoring (6012). |
| 11:41:12 | 15:41:12 | PowerShell Operational event 4104 recorded the marker `Write-Output 'SOC-LAB-PS-01'`. |
| 11:41:19 | 15:41:19 | The new `file.mtime` in the finding places the file write seven seconds after the marker. |
| 11:57:57 | 15:57:57 | The recovery finding gives this `file.mtime` for the restored 13-byte file. Its SHA-256 matches the baseline. |
| By 11:58 | By 15:58 | The PowerShell screenshot shows the same restored hash. The taskbar gives the capture minute. |

The selected 4104 event records the marker. The PowerShell console screenshot shows the `Set-Content` command. The path, byte counts and hash transition link the Wazuh finding to the test write. The marker alone cannot identify the process that changed the file.

## Wazuh findings and timestamp discrepancy

The `wazuh-fim` integration reported `modified` twice for the same path on WIN01. Restoring the original text required a second write. The hash transitions identify which write each finding describes.

| Finding | Wazuh `@timestamp` in Dubai | WIN01 `file.mtime` in Dubai | File size | SHA-256 prefix |
| --- | --- | --- | --- | --- |
| Test edit | 15:34:45 | 15:41:19 | 13 → 19 bytes | `432da287` → `fdaf3ca4` |
| Restoration | 15:51:28 | 15:57:57 | 19 → 13 bytes | `fdaf3ca4` → `432da287` |

Times are shown to the second. The Wazuh timestamps precede the corresponding file modification times by approximately 6 minutes 34 seconds and 6 minutes 29 seconds. The reason is unresolved. I used the file hashes to match the events and excluded these times from any detection latency calculation.

Compare UTC on WIN01, SOC01 and the Mac at nearly the same moment before another timed exercise. A current clock comparison can reveal a persistent offset but cannot prove the historical cause.

## Recovery on WIN01

I verified the modified hash immediately before rewriting the disposable ledger. I then restored the original value using the same Windows PowerShell 5.1 session and checked the hash again.

```powershell
Get-FileHash C:\SOC-Lab\ledger.txt | Format-List
Set-Content -Path C:\SOC-Lab\ledger.txt -Value 'approved-v1'
Get-FileHash C:\SOC-Lab\ledger.txt | Format-List
```

**Local recovery passed.** The restored SHA-256 was `432da287ba4d28f0af3308ed9792a61992ca689e811b617040dabb8ba8420ddc`. All 64 characters match the original digest. This verifies the file contents. Its modification time can change when the original text is written back.

**Wazuh recovery passed.** The second finding shows `file.size` of 13 bytes and the complete original digest in `file.hash.sha256`. The previous hash in the change details matches the 19-byte test version. Together these records confirm that Wazuh detected the return to the baseline.

## Investigation limits

The Windows event confirms that the marker ran. Identifying the writer independently would require a record of the actual write with its process and user. The visible file owner alone cannot establish who wrote the file.

The lab guide lists T1059.001 (PowerShell) and T1565.001 (Stored Data Manipulation) as investigation hypotheses. The approved marker and the planned edit explain the activity. For a similar unexplained change, check the change approval, user, parent process and script before deciding whether to escalate.

## Evidence register

| Evidence | What the record shows |
| --- | --- |
| [PowerShell baseline](images/16-ledger-baseline.webp) | Windows PowerShell 5.1 and the original hash. |
| [Test change](images/17-ledger-change.webp) | Monitoring startup, test marker, change command and new hash. |
| [Windows PowerShell event 4104](images/18-powershell-4104.webp) | The approved marker in the local Operational log. |
| [Restoration](images/20-ledger-restored.webp) | A final check of the changed file and restoration to the original hash. |
| [Transcribed file states](../analysis/ledger.csv) | Times, sizes and SHA-256 values from the reviewed Windows and Wazuh records. |

[Case ticket](WIN01-case.md) · [ATT&CK review](attack-review.md)

## Field definitions

- [Wazuh event and receipt timestamps](https://documentation.wazuh.com/current/user-manual/reference/wazuh-common-schema/how-wazuh-uses-wcs-fields.html)
- [Wazuh file integrity fields](https://documentation.wazuh.com/current/user-manual/reference/wazuh-common-schema/wcs-field-reference/state-fim.html)
