# Deciding which events deserve review

**Offline follow-up to the 18 December lab.** The Wazuh run used the [original rule](../lab/wazuh/rule.yml). The two drafts below are experiments on the [15 transcribed records](../analysis/web-cases.csv). Both require validation inside Wazuh before use.

## Which queue would I check first?

The original rule gives both events below the same low severity. Their potential impact is different.

| Case | What the synthetic event describes | Triage decision in a comparable real case |
| --- | --- | --- |
| [A06](owasp-2025/A06-Insecure-Design.md) | A refund completed without a second approval. | Check first. Verify the transaction, amount, approval policy and exception history. If an unauthorized payment was posted, escalate to the payments owner and incident lead. |
| [A05](owasp-2025/A05-Injection.md) | A filter blocked a suspected injection. | Look for a related successful request or unexpected backend activity. Raise priority if either appears. The exercise executed no database query. |

A06 deserves earlier review because the described action completed. A preapproved exception could explain it. The lab provides no transaction reference, ledger entry or evidence of real loss.

## What changes under the proposed rules?

| Rule | Purpose | Matches in this transcript | Expected event IDs |
| --- | --- | ---: | --- |
| [Baseline](../lab/wazuh/rule.yml) · low | Collect failed outcomes in the lab dataset | 14 | Every ID except `22e76778cc-6` |
| [Refund review](../lab/proposed/refund-review.yml) · medium | Prioritize the exact A06 action and failed check | 1 | `496aa43864-1` |
| [Login context](../lab/proposed/login-context.yml) · informational | Identify successful lab logins for sequence review | 1 | `22e76778cc-6` |

The refund record overlaps the baseline. Route by the source event ID to avoid duplicate tickets. A successful login alone needs no page. In a busy environment, review the complete authentication stream first and estimate volume before generating extra findings.

## Testing the login sequence without a lab run ID

The [offline reviewer](../analysis/login_review.py) takes a normalized CSV. It groups logins by agent, source IP and account across the file. It does not use OWASP codes or a simulator run prefix.

1. Check event IDs within each agent. Skip repeated copies with the same review fields and flag conflicting copies.
2. Sort events in UTC. Require five distinct failures in the 60 seconds preceding a success. Include the 60-second boundary and exclude failures tied with the success.
3. Reset the group after each success. Print the supporting event IDs so an analyst can inspect the original records.

Run `python3 -B analysis/login_review.py` from the project root. The included data produces one review candidate on WEB01. The five failures and one success were generated in a single exercise request. A separate test uses six unrelated IDs and deliberately reorders the rows.

To use another small, sanitized export, pass its path as an argument. The required columns are `event_id`, `source_utc` with a UTC offset, `agent`, `source_ip`, `actor`, `action` and `outcome`. Use one source of consistent sign-in records per file, normalized to `login`, `failure` and `success`. The script reads the file into memory. Keep original exports outside this repository.

**Limitations.** Repeated typos can trigger a review. A changing source address can split a sequence. Several sessions behind a shared address using the same account can merge. Check the device, MFA decision and subsequent session activity before deciding whether to escalate.

## Next validation in Wazuh

| Test input from the original [sample](../lab/examples/events.jsonl) | Refund review | Login context |
| --- | --- | --- |
| A06 with missing approval | Match | Quiet |
| A05 blocked input | Quiet | Quiet |
| A07 failed login | Quiet | Quiet |
| A07 final success | Quiet | Match |
| Routine health check | Quiet | Quiet |

Use a separate Draft space for the lab. Keep the original integration and detector intact. Confirm the integration title matches `soclab-web`. Validate the proposed rules with the existing lab decoder in Test using Log test. Paste one sample JSON line at a time. Compare the actual normalized fields and matched rule names with each expectation. Record any mismatch before considering a detector change. A rule match on one sample cannot validate sequence correlation or scheduled delivery.

[Run the automated checks](../analysis/README.md) · [Wazuh rule format](https://documentation.wazuh.com/current/user-manual/data-analysis/rules.html) · [Wazuh detection workflow](https://documentation.wazuh.com/current/user-manual/data-analysis/detection-workflow.html) · [Project](../README.md)
