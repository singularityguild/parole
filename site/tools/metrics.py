#!/usr/bin/env python3
"""Daily usage digest for Parole, built only from data outside the product.

Parole itself sends nothing anywhere. This script reads what already exists around it:
  - parole.sh's own daily counters (D1 `counts`: page views, referrers, AI-agent visits,
    DMG downloads, buy clicks, checkouts, sales; no IPs, cookies or user agents)
  - crates.io download counts for `parole` and `parole-core`
  - GitHub stars, forks, watchers and the 14-day traffic API (views, clones, referrers)
  - whether the MCP Registry lists the server
  - downloads per crates.io version, and the state of each listing PR (awesome-lists, directories)
  - unique clones of parole-plugin: adding the plugin marketplace clones it, so this approximates installs

It writes <out>/YYYY-MM-DD.json (a snapshot, so GitHub's 14-day traffic is kept for good) and
<out>/latest.md (a short digest with 1-day and 7-day changes).

Environment:
  CLOUDFLARE_API_TOKEN, CLOUDFLARE_ACCOUNT_ID   read access to the D1 database
  PAROLE_D1_ID                                   D1 database id (default: parole-stats)
  GITHUB_TOKEN                                   push access to the repos (traffic API needs it)
  PAROLE_METRICS_DIR                             output folder (default ~/data/parole/metrics)
"""
import datetime as dt
import json
import os
import pathlib
import sys
import urllib.request

ORG = "singularityguild"
REPOS = ["parole", "parole-plugin", "homebrew-tap"]
CRATES = ["parole", "parole-core"]
MCP_NAME = "sh.parole/parole"
D1_ID = os.environ.get("PAROLE_D1_ID", "db4bd55a-0997-4a15-b6a5-46b209b88f90")
OUT = pathlib.Path(os.environ.get("PAROLE_METRICS_DIR", "~/data/parole/metrics")).expanduser()
UA = "parole-metrics (https://parole.sh)"


def get(url, headers=None, data=None):
    req = urllib.request.Request(url, data=data, headers={"User-Agent": UA, **(headers or {})})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def site_counts(days=30):
    tok, acct = os.environ.get("CLOUDFLARE_API_TOKEN"), os.environ.get("CLOUDFLARE_ACCOUNT_ID")
    if not tok or not acct:
        return {"error": "no Cloudflare credentials"}
    since = (dt.date.today() - dt.timedelta(days=days)).isoformat()
    body = json.dumps({"sql": "SELECT day, event, n FROM counts WHERE day >= ?1 ORDER BY day", "params": [since]}).encode()
    res = get(
        f"https://api.cloudflare.com/client/v4/accounts/{acct}/d1/database/{D1_ID}/query",
        {"Authorization": f"Bearer {tok}", "Content-Type": "application/json"},
        body,
    )
    rows = res["result"][0]["results"]
    by_day = {}
    for r in rows:
        by_day.setdefault(r["day"], {})[r["event"]] = r["n"]
    return by_day


def crates():
    out = {}
    for c in CRATES:
        try:
            d = get(f"https://crates.io/api/v1/crates/{c}")["crate"]
            out[c] = {"downloads": d["downloads"], "recent_90d": d.get("recent_downloads"), "version": d["max_version"]}
            vs = get(f"https://crates.io/api/v1/crates/{c}/versions")["versions"]
            out[c]["by_version"] = {v["num"]: v["downloads"] for v in vs}
        except Exception as e:  # noqa: BLE001
            out[c] = {"error": str(e)}
    return out


def github():
    tok = os.environ.get("GITHUB_TOKEN")
    h = {"Accept": "application/vnd.github+json", **({"Authorization": f"Bearer {tok}"} if tok else {})}
    out = {}
    for r in REPOS:
        base = f"https://api.github.com/repos/{ORG}/{r}"
        try:
            meta = get(base, h)
            info = {"stars": meta["stargazers_count"], "forks": meta["forks_count"], "watchers": meta["subscribers_count"], "open_issues": meta["open_issues_count"]}
            if tok:
                for k in ("views", "clones"):
                    t = get(f"{base}/traffic/{k}", h)
                    info[k] = {x["timestamp"][:10]: {"count": x["count"], "uniques": x["uniques"]} for x in t.get(k, [])}
                info["referrers"] = get(f"{base}/traffic/popular/referrers", h)
            out[r] = info
        except Exception as e:  # noqa: BLE001
            out[r] = {"error": str(e)}
    return out


LISTING_PRS = [  # owner/repo#number for every listing PR we open; add new ones here
    "ottosulin/awesome-ai-security#853",
    "jaywcjlove/awesome-mac#5727",
]


def listing_prs():
    tok = os.environ.get("GITHUB_TOKEN")
    h = {"Accept": "application/vnd.github+json", **({"Authorization": f"Bearer {tok}"} if tok else {})}
    out = {}
    for ref in LISTING_PRS:
        repo, num = ref.split("#")
        try:
            d = get(f"https://api.github.com/repos/{repo}/pulls/{num}", h)
            out[ref] = "merged" if d.get("merged_at") else d["state"]
        except Exception as e:  # noqa: BLE001
            out[ref] = f"error: {e}"
    return out


def mcp_registry():
    try:
        d = get(f"https://registry.modelcontextprotocol.io/v0/servers?search={MCP_NAME}")
        return {"listed": any(s.get("server", s).get("name") == MCP_NAME for s in d.get("servers", []))}
    except Exception as e:  # noqa: BLE001
        return {"error": str(e)}


def total(by_day, event, days, end):
    start = end - dt.timedelta(days=days - 1)
    return sum(v.get(event, 0) for d, v in by_day.items() if start.isoformat() <= d <= end.isoformat())


def prefixed(by_day, prefix, days, end):
    start = end - dt.timedelta(days=days - 1)
    agg = {}
    for d, v in by_day.items():
        if start.isoformat() <= d <= end.isoformat():
            for k, n in v.items():
                if k.startswith(prefix):
                    agg[k[len(prefix):]] = agg.get(k[len(prefix):], 0) + n
    return sorted(agg.items(), key=lambda kv: -kv[1])


def load(day):
    p = OUT / f"{day.isoformat()}.json"
    return json.loads(p.read_text()) if p.exists() else None


def digest(snap, prev, week):
    today = dt.date.fromisoformat(snap["date"])
    yday = today - dt.timedelta(days=1)
    s = snap["site"] if isinstance(snap["site"], dict) and "error" not in snap["site"] else {}
    lines = [f"# Parole usage, {snap['date']}", "", "Measured outside the product: Parole itself sends nothing.", ""]
    lines += ["## parole.sh (yesterday / last 7 days)", "", "| Event | Yesterday | 7 days |", "|---|---|---|"]
    for e, label in [("view", "Home page views"), ("view:quantum", "Quantum index views"), ("download", "DMG downloads"),
                     ("buy_click", "Buy clicks"), ("checkout_created", "Checkouts started"), ("sale", "Sales")]:
        lines.append(f"| {label} | {total(s, e, 1, yday)} | {total(s, e, 7, yday)} |")
    refs = prefixed(s, "ref:", 7, yday)[:8]
    agents = prefixed(s, "ai:", 7, yday)[:8]
    lines += ["", "Top referrers (7 days): " + (", ".join(f"{h} {n}" for h, n in refs) or "none")]
    lines += ["AI agents reading the site (7 days): " + (", ".join(f"{h} {n}" for h, n in agents) or "none")]

    lines += ["", "## Packages and repos", "", "| | Now | Change 1 day | Change 7 days |", "|---|---|---|---|"]

    def pick(sn, *keys):
        try:
            v = sn
            for k in keys:
                v = v[k]
            return v
        except Exception:  # noqa: BLE001
            return None

    def row(label, *keys):
        cur = pick(snap, *keys)
        p1, p7 = pick(prev, *keys) if prev else None, pick(week, *keys) if week else None
        f = lambda a: "" if a is None or cur is None else f"{cur - a:+d}"  # noqa: E731
        lines.append(f"| {label} | {cur if cur is not None else '?'} | {f(p1)} | {f(p7)} |")

    for c in CRATES:
        row(f"crates.io `{c}` downloads", "crates", c, "downloads")
    for r in REPOS:
        row(f"GitHub `{r}` stars", "github", r, "stars")
    row("GitHub `parole` forks", "github", "parole", "forks")
    for r in REPOS:
        gh = pick(snap, "github", r) or {}
        for k in ("views", "clones"):
            day = (gh.get(k) or {}).get(yday.isoformat())
            if day:
                lines.append(f"| `{r}` {k} yesterday (unique) | {day['count']} ({day['uniques']}) | | |")
    gref = pick(snap, "github", "parole", "referrers") or []
    if gref:
        lines += ["", "GitHub referrers (14 days): " + ", ".join(f"{x['referrer']} {x['count']}" for x in gref[:8])]
    for c in CRATES:
        bv = pick(snap, "crates", c, "by_version") or {}
        if bv:
            lines.append(f"`{c}` downloads by version: " + ", ".join(f"{k} {v}" for k, v in sorted(bv.items(), key=lambda kv: [int(x) for x in kv[0].split('.') if x.isdigit()], reverse=True)))
    pc = ((pick(snap, "github", "parole-plugin", "clones") or {}))
    end = today - dt.timedelta(days=1)
    week = [v for d, v in pc.items() if (end - dt.timedelta(days=6)).isoformat() <= d <= end.isoformat()]
    if week:
        lines.append(f"Plugin installs (approx., unique clones of parole-plugin, 7 days): {sum(x['uniques'] for x in week)}")
    prs = snap.get("listing_prs") or {}
    if prs:
        lines += ["", "Listing PRs: " + ", ".join(f"{k} {v}" for k, v in prs.items())]
    lines += ["", f"MCP Registry lists `{MCP_NAME}`: {'yes' if pick(snap, 'mcp_registry', 'listed') else 'no'}"]
    return "\n".join(lines) + "\n"


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    today = dt.date.today()
    snap = {"date": today.isoformat(), "taken_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "site": site_counts(), "crates": crates(), "github": github(), "mcp_registry": mcp_registry(), "listing_prs": listing_prs()}
    (OUT / f"{today.isoformat()}.json").write_text(json.dumps(snap, indent=1, sort_keys=True))
    text = digest(snap, load(today - dt.timedelta(days=1)), load(today - dt.timedelta(days=7)))
    (OUT / "latest.md").write_text(text)
    sys.stdout.write(text)


if __name__ == "__main__":
    main()
