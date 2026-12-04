#!/usr/bin/env python3
"""Build the Quantum Exposure Index (quantum.html, quantum.md, quantum.json, og-quantum.svg) from a
`parole pq scan --json` result. Usage:
    parole --home "$(mktemp -d)" pq scan --json $(python3 site/tools/build_quantum.py --hosts) > site/tools/pq-scan-latest.json
    python3 site/tools/build_quantum.py --where "London, UK"
"""
import html, json, os, sys, datetime, pathlib

ROOT = pathlib.Path(__file__).resolve().parent
PUB = ROOT.parent / "public"
groups = json.loads((ROOT / "hosts.json").read_text())
if "--hosts" in sys.argv:
    print(" ".join(h for g in groups.values() for h in g)); sys.exit()
where = sys.argv[sys.argv.index("--where") + 1] if "--where" in sys.argv else "London, UK"
# Scan history: one file per day, newest wins. The daily job keeps it outside the repo
# (PAROLE_QUANTUM_HISTORY); a manual run uses site/tools/history.
HIST = pathlib.Path(os.environ.get("PAROLE_QUANTUM_HISTORY", ROOT / "history"))
HIST.mkdir(parents=True, exist_ok=True)
latest = ROOT / "pq-scan-latest.json"
if latest.exists():
    snap = json.loads(latest.read_text())
    day_key = max(r["checked_at"] for r in snap if r.get("checked_at"))[:10]
    (HIST / f"{day_key}.json").write_text(json.dumps(snap))
history = []  # [(day, {host: status})]
for f in sorted(HIST.glob("*.json")):
    data = json.loads(f.read_text())
    history.append((f.stem, {r["host"]: ("error" if r.get("error") else ("partial" if r.get("partial") else ("pq" if r["post_quantum"] else "classical"))) for r in data}))
scan = {r["host"]: r for r in json.loads((HIST / f"{history[-1][0]}.json").read_text())}

rows = []
for cat, hosts in groups.items():
    for host, name in hosts.items():
        r = scan.get(host)
        if not r or r.get("error"): continue  # unreachable today: left out rather than guessed
        status = "error" if r.get("error") else ("partial" if r.get("partial") else ("pq" if r["post_quantum"] else "classical"))
        rows.append({"name": name, "host": host, "category": cat, "status": status,
                     "group": r.get("group"), "tls": (r.get("tls_version") or "").replace("TLSv1_", "TLS 1."),
                     "checked_at": r.get("checked_at")})
FAME_ORDER = ["GitHub", "GitHub API", "Stripe", "Microsoft Graph", "Microsoft Entra ID", "Azure Resource Manager", "Slack", "Slack webhooks", "npm", "AWS Bedrock", "AWS Lambda", "Docker Hub", "GitHub Container Registry", "Salesforce", "Plaid", "SendGrid", "Mailgun", "Postmark", "Airtable", "Segment"]
rows.sort(key=lambda x: ({"classical": 0, "partial": 1, "error": 2, "pq": 3}[x["status"]],
                         FAME_ORDER.index(x["name"]) if x["name"] in FAME_ORDER else 99, x["category"], x["name"].lower()))
n = len(rows); pq = sum(r["status"] == "pq" for r in rows); cl = sum(r["status"] == "classical" for r in rows)
mixed = sum(r["status"] == "partial" for r in rows)
when = max(r["checked_at"] for r in rows if r["checked_at"])
day = datetime.datetime.fromisoformat(when.replace("Z", "+00:00")).strftime("%-d %B %Y")
# Best-known brands first for headlines and share text; one entry per brand.
FAME = ["GitHub", "Stripe", "Microsoft Graph", "Slack", "npm", "AWS Bedrock", "Docker Hub", "Azure Resource Manager", "Salesforce", "Plaid", "SendGrid", "Mailgun", "Postmark", "Airtable", "Segment"]
_brands = []
for r in rows:
    if r["status"] != "classical": continue
    b = r["name"].replace(" API", "").replace(" webhooks", "")
    if b not in _brands: _brands.append(b)
classical_names = sorted(_brands, key=lambda b: FAME.index(b) if b in FAME else len(FAME))

# Status changes between consecutive scans (ignoring days a host didn't answer).
names = {h: n for g in groups.values() for h, n in g.items()}
changes = []
last = {}
for hday, st in history:
    for host, hs in st.items():
        if hs == "error" or host not in names: continue
        if host in last and last[host] != hs:
            changes.append({"date": hday, "host": host, "name": names[host], "from": last[host], "to": hs})
        last[host] = hs
changes.sort(key=lambda c: c["date"], reverse=True)
first_day = history[0][0]
(PUB / "quantum-history.json").write_text(json.dumps({
    "first_scan": first_day, "scans": len(history), "changes": changes,
    "daily": [{"date": hd, "post_quantum": sum(v == "pq" for v in st.values()), "classical": sum(v == "classical" for v in st.values())} for hd, st in history]}, indent=1) + "\n")

(PUB / "quantum.json").write_text(json.dumps({
    "title": "Parole Quantum Exposure Index", "url": "https://parole.sh/quantum",
    "checked": when, "vantage_point": where, "method": "TLS 1.3 ClientHello offering X25519MLKEM768 and X25519; the group the server picks is recorded. Each API is checked three times per run; APIs whose servers disagree are marked partial (mixed).",
    "summary": {"scanned": n, "post_quantum": pq, "classical": cl, "mixed": mixed}, "apis": rows,
    "changes": changes[:50], "history": "https://parole.sh/quantum-history.json", "updated": "daily",
    "licence": "CC BY 4.0, credit parole.sh"}, indent=2) + "\n")

def esc(s): return html.escape(str(s))
trs = []
for r in rows:
    label = {"pq": "Quantum-safe", "classical": "Classical", "partial": "Mixed", "error": "No answer"}[r["status"]]
    trs.append(f'<tr class="{r["status"]}"><td><b>{esc(r["name"])}</b><span>{esc(r["host"])}</span></td>'
               f'<td>{esc(r["category"])}</td><td class="st">{label}</td><td><code>{esc(r["group"] or "–")}</code></td><td>{esc(r["tls"])}</td></tr>')
def pretty(sx): return {"pq": "quantum-safe", "classical": "classical", "partial": "mixed"}[sx]
if changes:
    chg = "\n".join(f'<li><time>{esc(datetime.date.fromisoformat(c["date"]).strftime("%-d %b %Y"))}</time> <b>{esc(c["name"])}</b> switched from {pretty(c["from"])} to <span class="{c["to"]}">{pretty(c["to"])}</span></li>' for c in changes[:12])
    changes_html = f'<ul class="qchanges">{chg}</ul>'
else:
    changes_html = f'<p class="sub">No changes yet. We started tracking on {esc(datetime.date.fromisoformat(first_day).strftime("%-d %B %Y"))} and check every API daily; switches will show up here.</p>'
share = ("https://twitter.com/intent/tweet?text=" + __import__("urllib.parse").parse.quote(
    f"{cl} of {n} popular APIs still use key exchange a quantum computer can break, including {', '.join(classical_names[:3])}. "
    "Traffic recorded today can be read later. Check your own keys:") + "&url=https%3A%2F%2Fparole.sh%2Fquantum")

page = (ROOT / "quantum.template.html").read_text()
page = (page.replace("{{N}}", str(n)).replace("{{PQ}}", str(pq)).replace("{{CL}}", str(cl)).replace("{{DAY}}", day)
            .replace("{{WHERE}}", esc(where)).replace("{{WHEN}}", when).replace("{{ROWS}}", "\n".join(trs))
            .replace("{{CLASSICAL_LIST}}", esc(", ".join(classical_names))).replace("{{SHARE}}", esc(share))
            .replace("{{CHANGES}}", changes_html).replace("{{MIXED}}", str(mixed)).replace("{{SCANS}}", str(len(history))))
(PUB / "quantum.html").write_text(page)

md = [f"# Quantum Exposure Index: which APIs are quantum-safe? ({day})", "",
      f"Parole checked {n} APIs that AI coding agents commonly call. **{pq} negotiate post-quantum key exchange (X25519MLKEM768). {cl} still use classical key exchange**: {', '.join(classical_names)}.", "",
      "Traffic encrypted with classical key exchange can be recorded today and decrypted once quantum computers can break it (harvest now, decrypt later). An API key sent over such a connection is exposed for as long as the key stays valid.", "",
      f"Checked {when} from {where}, with a TLS 1.3 ClientHello offering X25519MLKEM768 and X25519; the group each server picked is recorded. Results vary by region and change over time. Run it yourself: `cargo install parole && parole pq scan`. Data: https://parole.sh/quantum.json (CC BY 4.0).", "",
      "| API | Host | Category | Key exchange | TLS |", "|---|---|---|---|---|"]
md += [f"| {r['name']} | {r['host']} | {r['category']} | { {'pq': 'Quantum-safe', 'classical': 'Classical', 'partial': 'Mixed'}.get(r['status'], 'No answer') } ({r['group'] or '-'}) | {r['tls']} |" for r in rows]
if changes:
    md += ["", "## Recent changes", ""] + [f"- {c['date']}: {c['name']} ({c['host']}) switched from {pretty(c['from'])} to {pretty(c['to'])}" for c in changes[:12]]
md += ["", "Updated daily. History: https://parole.sh/quantum-history.json"]
md += ["", "What to do: give keys that cross classical key exchange short lifetimes and rotate them often. `parole pq report` shows which of your own keys are affected, from your agent's real traffic."]
(PUB / "quantum.md").write_text("\n".join(md) + "\n")

svg = f'''<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630">
<defs><linearGradient id="g" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#5c3976"/><stop offset=".33" stop-color="#4e2f6a"/><stop offset=".67" stop-color="#2a1e56"/><stop offset="1" stop-color="#1d164d"/></linearGradient>
<radialGradient id="p" cx=".82" cy=".25" r=".5"><stop offset="0" stop-color="#ff7cc0" stop-opacity=".35"/><stop offset="1" stop-color="#ff7cc0" stop-opacity="0"/></radialGradient></defs>
<rect width="1200" height="630" fill="url(#g)"/><rect width="1200" height="630" fill="url(#p)"/>
{''.join(f'<rect x="{x}" y="0" width="2" height="630" fill="#fff" opacity=".05"/>' for x in range(70,1200,72))}
<text x="80" y="110" font-family="Menlo, monospace" font-size="24" letter-spacing="3" fill="#d9bfff">QUANTUM EXPOSURE INDEX · {day.upper()}</text>
<text x="80" y="250" font-family="Georgia, serif" font-size="96" fill="#f2edf9">{cl} of {n} APIs</text>
<text x="80" y="350" font-family="Georgia, serif" font-style="italic" font-size="72" fill="#d9bfff">aren't quantum-safe.</text>
<text x="80" y="440" font-family="Helvetica, Arial, sans-serif" font-size="34" fill="#c9bedd">{esc(", ".join(classical_names[:5]))}…</text>
<text x="80" y="560" font-family="Helvetica, Arial, sans-serif" font-size="30" font-weight="bold" fill="#f2edf9">parole.sh/quantum</text>
<text x="1120" y="560" text-anchor="end" font-family="Menlo, monospace" font-size="24" fill="#b4a9cb">$ parole pq scan</text>
</svg>'''
(PUB / "og-quantum.svg").write_text(svg)
print(f"{n} APIs: {pq} quantum-safe, {cl} classical ({day})")
