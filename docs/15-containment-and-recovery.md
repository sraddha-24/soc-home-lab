# Selective containment and recovery on WEB01

**18 December 2026 · Live lab exercise · Recovery verified**

I temporarily blocked KALI01 at the training application. The same health URL returned HTTP 403 to Kali while WEB01 received HTTP 200 locally. When I removed the temporary rule, Kali received HTTP 200 again.

## What I verified

I used the same URL for all three requests, `http://10.77.0.20:8080/health`. The earlier health check from KALI01 had returned HTTP 200 at 10:13:28 UTC. I used that response as the baseline.

| UTC on 18 December | Client | Application mode | HTTP result | Server record | Run ID |
| --- | --- | --- | --- | --- | --- |
| 10:43:19 | KALI01 · `10.77.0.40` | Containment | [403 Forbidden](images/15a-kali-blocked-and-restored.webp) | `HOLD` | `1af949e1a6` |
| 10:43:53 | WEB01 · `10.77.0.20` | Containment | [200 OK](images/15b-web-local.webp) | `OK` | `ebe9c53017` |
| 10:45:32 | KALI01 · `10.77.0.40` | Normal | [200 OK](images/15a-kali-blocked-and-restored.webp) | `OK` | `e36037250d` |

The [WEB01 console](images/15c-web01-timeline.webp) shows the two server starts, UTC times and run IDs. I matched the terminal responses to the console records by request order. The local health check appears at the bottom of the WEB01 terminal, below the earlier synthetic A07 report.

## Test procedure

1. In the WEB01 console I stopped the foreground training server with **Ctrl+C** and ran `python3 lab.py serve --contain` from the directory containing the script.
2. I ran the health check first in KALI01 and then in a second WEB01 shell while containment was active.
3. I stopped the server again, restarted it with `python3 lab.py serve` and repeated the check from KALI01.

```bash
curl -sS -o /dev/null -w '%{http_code}\n' http://10.77.0.20:8080/health
```

## Analyst decision

**Close the exercise.** The local 200 confirms that the application could still answer requests while it denied the Kali client. The final 200 from the same Kali address confirms recovery for that client. These checks establish the behaviour of the training application only. They do not demonstrate network isolation of KALI01 or continuous availability during the restarts.

The application records a deliberate block as `HOLD` with outcome `success` because the policy worked. A rule that selects only failed outcomes would miss this action. To track future blocks, I would check for `event.code = HOLD` in Wazuh Discover and compare the original run ID with the server log.
