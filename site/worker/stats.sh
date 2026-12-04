#!/usr/bin/env bash
# Show parole.sh's daily counters. Usage: ./stats.sh [days] [--local]   (default 14 days, remote DB)
set -euo pipefail
cd "$(dirname "$0")"
days="${1:-14}"; where="${2:---remote}"
case "$days" in (*[!0-9]*|'') echo "days must be a number" >&2; exit 1;; esac
q() {
  npx --yes wrangler d1 execute parole-stats "$where" --json --command "$1" 2>/dev/null | python3 -c '
import json, sys
rows = json.load(sys.stdin)[0]["results"]
if not rows: print("  (nothing yet)"); sys.exit()
cols = list(rows[0])
w = [max(len(str(c)), *(len(str(r[c])) for r in rows)) for c in cols]
print("  " + "  ".join(str(c).ljust(x) for c, x in zip(cols, w)))
for r in rows: print("  " + "  ".join(str(r[c]).ljust(x) for c, x in zip(cols, w)))'
}
echo "Per day, last $days days"
q "SELECT day,
  SUM(CASE WHEN event='view' THEN n ELSE 0 END) AS views,
  SUM(CASE WHEN event='download' THEN n ELSE 0 END) AS downloads,
  SUM(CASE WHEN event='buy_click' THEN n ELSE 0 END) AS buy_clicks,
  SUM(CASE WHEN event='checkout_created' THEN n ELSE 0 END) AS checkouts,
  SUM(CASE WHEN event='sale' THEN n ELSE 0 END) AS sales
FROM counts WHERE day >= date('now','-$days days') GROUP BY day ORDER BY day DESC"
echo
echo "Where visitors came from, last $days days"
q "SELECT substr(event,5) AS site, SUM(n) AS views FROM counts
WHERE event LIKE 'ref:%' AND day >= date('now','-$days days') GROUP BY site ORDER BY views DESC LIMIT 15"
echo
echo "AI assistants and crawlers that read the site, last $days days"
q "SELECT substr(event,4) AS agent, SUM(n) AS reads FROM counts
WHERE event LIKE 'ai:%' AND day >= date('now','-$days days') GROUP BY agent ORDER BY reads DESC"
