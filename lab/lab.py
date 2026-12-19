#!/usr/bin/env python3
"""SOC-Lab. Training only. Python 3.9+, standard library. No outbound requests."""
import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import secrets
import sys

WEB, KALI, LOCAL, PORT = "10.77.0.20", "10.77.0.40", "127.0.0.1", 8080
LIVE_LOG = Path("/var/log/soclab/events.jsonl")
EXAMPLE = Path(__file__).resolve().parent / "examples" / "events.jsonl"
# label, action, short event description. All inputs and outputs are fixed.
CASES = {
    "A01": ("Broken access control", "access-denied",
            "A guest requested the staff page. Access denied and no staff content returned."),
    "A02": ("Security misconfiguration", "debug-setting",
            "A release check found debug mode enabled in a mock production profile."),
    "A03": ("Software supply chain failures", "untrusted-dependency",
            "Build 42 stopped. The training dependency came from a non-approved registry."),
    "A04": ("Cryptographic failures", "transport-rejected",
            "A mock payment client rejected an invalid TLS certificate. No payment was sent."),
    "A05": ("Injection", "input-blocked",
            "A simulated input filter blocked a suspected injection at the search field."),
    "A06": ("Insecure design", "approval-missing",
            "A mock refund completed without a second approval. The review check failed."),
    "A07": ("Authentication failures", "login",
            "A simulated login failed for the training account."),
    "A08": ("Software or data integrity failures", "integrity-mismatch",
            "A mock update failed its digest comparison. The update was quarantined."),
    "A09": ("Logging and alerting failures", "heartbeat-gap",
            "A mock collector observed heartbeat 44 after 41. Records 42 and 43 are missing."),
    "A10": ("Exceptional conditions", "handler-error",
            "A mock order handler recorded an unhandled timeout. Commit status is unknown."),
}
ROUTES = {"/health": "OK", "/staff": "A01"}
ROUTES.update({"/drill/"+code: code for code in CASES if code != "A01"})

def stamp():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")

def events(code, ip, mode="live"):
    """A real denial, health or containment decision, or a fixed replay. No sign-in system."""
    key = secrets.token_hex(5)
    reply = 403 if code in ("A01", "HOLD") else 200
    if code == "OK":
        action, desc = "health-check", "The service answered its health check."
    elif code == "HOLD":
        action, desc = "containment", "The temporary application policy refused this client."
    else:
        _, action, desc = CASES[code]
    kind = "observed" if code in ("OK", "A01", "HOLD") else "synthetic"
    if mode == "replay":
        kind = "synthetic"
    rows = []
    for i in range(1, (6 if code == "A07" else 1) + 1):
        last = code == "A07" and i == 6
        summary = "A simulated login succeeded for the same training account." if last else desc
        outcome = "success" if code in ("OK", "HOLD") or last else "failure"
        rows.append(dict(lab_source="soclabv1", utc=stamp(), run=key, seq=i,
                         uid=f"{key}-{i}", mode=mode, evidence=kind, client=ip,
                         lab_case=code, actor="trainee" if code == "A07" else "guest",
                         action=action, result=outcome, summary=summary,
                         http_reply=reply if mode != "replay" else None))
    return rows

def append_rows(dest, rows):
    # Open in append mode and never erase previous evidence.
    with dest.open("a", encoding="utf-8") as out:
        for item in rows:
            out.write(json.dumps(item, separators=(",", ":"))+"\n")

def report(path):
    """Read this kit's JSONL. Count rule candidates and separately correlate the A07 scenario."""
    groups = defaultdict(list)
    counts = Counter()
    source = Counter()
    matched = 0
    seen = {}
    duplicates = 0
    with path.open(encoding="utf-8") as stream:
        for number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                e = json.loads(line)
                if e.get("lab_source") != "soclabv1":
                    continue
                # A repeated log line is one event. A conflicting copy needs review.
                uid = e.get("uid")
                if not isinstance(uid, str) or not uid.strip():
                    raise ValueError("missing or invalid uid")
                if uid in seen:
                    first_number, first_event = seen[uid]
                    if first_event != e:
                        raise ValueError(f"conflicting uid {uid!r} first seen on row {first_number}")
                    duplicates += 1
                    continue
                seen[uid] = (number, e)
                dt = datetime.fromisoformat(e["utc"].replace("Z", "+00:00"))
                key = (e["client"], e["actor"], e["run"])
                code = e["lab_case"]
                result = e["result"]
                source[(e["mode"],e["evidence"])] += 1
                counts[code] += 1
                matched += result == "failure"
                if e["action"] == "login":
                    groups[key].append((dt, e["seq"], result))
            except (ValueError, TypeError, KeyError, AttributeError) as problem:
                raise ValueError(f"Bad row {number} in {path}: {problem}") from problem
    print("Records", sum(counts.values()), " |  training rule candidates", matched)
    if duplicates:
        print("Duplicate records skipped", duplicates)
    print("By case", "  ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    for key, value in sorted(source.items()):
        print("Mode", *key, value)
    found = 0
    for (ip, user, run), rows in groups.items():
        failures = []
        for t, seq, result in sorted(rows):
            failures = [dt for dt in failures if 0 <= (t-dt).total_seconds() <= 60]
            if result == "failure":
                failures.append(t)
            elif result == "success":
                if len(failures) >= 5:
                    found += 1
                    print(f"Review {run} | {ip} | {user} | {len(failures)} failures then success in 60s")
                failures = []
    print("Correlated training sequences", found)
    print("These counts describe local training data. Verify actual findings in Wazuh.")
    return sum(counts.values()), matched, found

STYLE = """
*{box-sizing:border-box}body{margin:0;background:#f4f7fa;color:#142f46;font:16px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
main{max-width:950px;margin:0 auto;padding:38px 25px 65px}small,.tag,code{font:600 12px/1.55 ui-monospace,monospace;letter-spacing:.04em}
header{display:flex;justify-content:space-between;padding-bottom:13px;border-bottom:1px solid #a7bdce;color:#245a77}
h1{letter-spacing:-.035em;font-size:clamp(28px,5vw,42px);line-height:1.1;margin:29px 0 14px}p{max-width:74ch;color:#405b70}
a{color:#006d67}a:focus-visible{outline:3px solid #d47711;outline-offset:2px}.tag{color:#00635f;text-transform:uppercase}
.banner{background:#12374d;color:#fff;border-radius:10px;display:block;padding:17px 20px;margin:23px 0;text-decoration:none}
.banner:hover{background:#154f64}.banner span{color:#a5e7da;margin-right:18px}
.grid{display:grid;gap:12px;grid-template-columns:repeat(2,minmax(0,1fr))}.card{display:block;padding:15px 18px 18px;background:#fff;border:1px solid #d1dee6;border-radius:9px;color:#153850;text-decoration:none}
.card:hover{border-color:#00817e;box-shadow:0 2px 10px #003b4812}.card strong{display:block;font-size:17px;margin-top:5px;letter-spacing:-.013em}
.card small{float:right;color:#587086;font-weight:500}.event{background:white;padding:13px 18px;margin:11px 0;border-left:4px solid #b55e27}
.event.success{border-color:#00817e}.event p{margin:5px 0}.event code{color:#485e70;overflow-wrap:anywhere}
@media(max-width:680px){.grid{grid-template-columns:1fr}header{gap:8px;flex-wrap:wrap}.banner span{display:block}}
"""

def page(title, content, mode):
    return f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{escape(title)} | SOC Lab</title><style>{STYLE}</style>
<main><header><small>SOC LAB &nbsp; / &nbsp; WEB01</small><small>{mode.upper()} &nbsp; / &nbsp; TRAINING ONLY</small></header>
<h1>{escape(title)}</h1>{content}</main></html>""".encode()

def home(mode):
    cards = []
    for route, code in ROUTES.items():
        if code == "OK":
            continue
        kind = "HTTP 403" if code == "A01" else "6 records" if code == "A07" else "1 record"
        cards.append(f'<a class="card" href="{route}"><small>{kind}</small><span class="tag">{code}</span><strong>{escape(CASES[code][0])}</strong></a>')
    text = """<p>Start with a normal request, then choose one case. A01 returns a real access denial. A02 to A10 write simulated records. No passwords, payments or real application data are involved.</p>
<a class="banner" href="/health"><span>01 &nbsp; / &nbsp; BASELINE</span>Check service health &nbsp; &#8594;</a>
<p class="tag">02 &nbsp; / &nbsp; OWASP Top 10 &nbsp; 2025</p><div class="grid">"""
    return page("Investigate a web event", text+"".join(cards)+"</div>", mode)

def receipt(rows, mode):
    row = rows[0]
    label = CASES[row["lab_case"]][0] if row["lab_case"] in CASES else (
        "Client contained" if row["lab_case"] == "HOLD" else "Service available")
    text = f"""<p class="tag">{row['lab_case']} &nbsp; / &nbsp; HTTP {row['http_reply']} &nbsp; / &nbsp; {row['evidence']} evidence</p>
    <p>Source <b>{row['client']}</b> &nbsp; &middot; &nbsp; Run <b>{row['run']}</b>. The HTTP status describes the training request. The result below describes the event.</p>"""
    for item in rows:
        text += f"""<section class="event {item['result']}"><code>{item['uid']} &nbsp; / &nbsp; {item['result'].upper()} &nbsp; / &nbsp; {item['action']}</code><p>{escape(item['summary'])}</p><code>{item['utc']}</code></section>"""
    if row["lab_case"] != "HOLD":
        text += '<p><a href="/">Back to exercises</a>. Reloading this receipt creates a new run.</p>'
    else:
        text += '<p>The application refused this source. Verify health locally on WEB01.</p>'
    return page(label, text, mode)

def route(path, client, mode, contained=False):
    if path not in ROUTES and path != "/":
        return 404, b"Unknown training page", []
    if contained and client == KALI:
        rows = events("HOLD", client, mode)
    elif path == "/":
        return 200, home(mode), []
    else:
        rows = events(ROUTES[path], client, mode)
    return rows[0]["http_reply"], receipt(rows, mode), rows

class Handler(BaseHTTPRequestHandler):
    server_version = "SocLab"
    sys_version = ""
    def setup(self):
        super().setup()
        self.connection.settimeout(6)

    def do_GET(self):
        host = self.server.server_address[0]
        client = self.client_address[0]
        allowed = {LOCAL} if self.server.mode == "preview" else {KALI, WEB}
        if client not in allowed or self.headers.get("Host") != f"{host}:{self.server.server_port}":
            return self.send_error(403)
        if self.headers.get("Sec-Fetch-Site") in ("cross-site", "same-site"):
            return self.send_error(403)
        status, body, rows = route(self.path, client, self.server.mode, self.server.contained)
        if rows:
            try:
                append_rows(self.server.dest, rows)
            except OSError as err:
                print("Log error:", err, file=sys.stderr)
                return self.send_error(500, "Cannot append training record")
            print(rows[0]["utc"], rows[0]["run"], rows[0]["lab_case"], len(rows), "row(s)", flush=True)
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass

def make_server(mode, dest, contained=False, port=PORT):
    bind = LOCAL if mode == "preview" else WEB
    server = HTTPServer((bind, port), Handler)
    server.mode, server.dest, server.contained = mode, dest, contained
    return server

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("preview", help="Loopback only. Appends preview.jsonl in your current directory.")
    serve = sub.add_parser("serve", help="WEB01 only. Binds only 10.77.0.20:8080.")
    serve.add_argument("--contain", action="store_true", help="Refuse the Kali address within this app only.")
    sub.add_parser("replay", help="Write a labeled synthetic set on WEB01, without network activity.")
    read = sub.add_parser("report", help="Read the training log or a supplied JSONL file.")
    read.add_argument("path", type=Path, nargs="?", default=LIVE_LOG)
    args = parser.parse_args()
    if args.command == "report":
        report(args.path)
        return
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        raise SystemExit("Run the training app as an ordinary user, without sudo.")
    if args.command == "replay":
        rows = [row for case in ("OK", *CASES) for row in events(case, KALI, "replay")]
        append_rows(LIVE_LOG, rows)
        print("Appended", len(rows), "synthetic rows to", LIVE_LOG)
        return
    preview = args.command == "preview"
    mode = "preview" if preview else "live"
    dest = Path.cwd()/"preview.jsonl" if preview else LIVE_LOG
    with dest.open("a", encoding="utf-8"):
        pass
    with make_server(mode, dest, getattr(args, "contain", False)) as server:
        print(f"Open http://{server.server_address[0]}:{PORT}/ | log: {dest} | Ctrl+C to stop", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass

if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as problem:
        raise SystemExit(f"Check the configured address, path or input: {problem}")
