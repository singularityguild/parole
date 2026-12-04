#!/usr/bin/env bash
# Daily refresh of the Quantum Exposure Index (parole.sh/quantum).
#
# Scans every API in site/tools/hosts.json, re-checks any whose status flipped since the last scan
# (so one flaky connection doesn't publish a false "switch"), rebuilds the page from a clean checkout of
# origin/$BRANCH, and deploys it. It never deploys the main checkout's working tree. Production is main.
#
# Installed as a launchd job by `site/tools/install_quantum_job.sh`. Run by hand to test:
#   site/tools/refresh_quantum.sh [--no-deploy]
set -euo pipefail

MAIN_REPO="${PAROLE_REPO:-$HOME/code/parole}"
BRANCH="${PAROLE_QUANTUM_BRANCH:-main}"
STATE="$HOME/Library/Application Support/parole-quantum-index"
WT="$STATE/repo"
export PAROLE_QUANTUM_HISTORY="$STATE/history"
PAROLE_BIN="${PAROLE_BIN:-$HOME/.cargo/bin/parole}"
DEPLOY=1; [[ "${1:-}" == "--no-deploy" ]] && DEPLOY=0
export PATH="/opt/homebrew/bin:/usr/local/bin:$HOME/.cargo/bin:/usr/bin:/bin:/usr/sbin:/sbin"

log() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*"; }
mkdir -p "$STATE" "$PAROLE_QUANTUM_HISTORY"
# One run at a time (macOS has no flock): a lock directory, cleared if older than 2 hours.
LOCK="$STATE/lock.d"
if ! mkdir "$LOCK" 2>/dev/null; then
  if [[ -n "$(find "$LOCK" -maxdepth 0 -mmin +120 2>/dev/null)" ]]; then rm -rf "$LOCK"; mkdir "$LOCK"; else log "another refresh is running"; exit 0; fi
fi
SCAN_HOME="$(mktemp -d)"
trap 'rm -rf "$LOCK" "$SCAN_HOME"' EXIT

log "updating clean checkout of origin/$BRANCH"
git -C "$MAIN_REPO" fetch -q origin "$BRANCH"
if [[ ! -d "$WT/.git" && ! -f "$WT/.git" ]]; then
  git -C "$MAIN_REPO" worktree add -q --detach "$WT" "origin/$BRANCH"
fi
git -C "$WT" checkout -q --detach "origin/$BRANCH"
git -C "$WT" reset -q --hard "origin/$BRANCH"
git -C "$WT" clean -qfd site/public site/tools
TOOLS="$WT/site/tools"
# First run: start the history from whatever the repo already has.
if ! ls "$PAROLE_QUANTUM_HISTORY"/*.json >/dev/null 2>&1 && ls "$TOOLS"/history/*.json >/dev/null 2>&1; then
  cp "$TOOLS"/history/*.json "$PAROLE_QUANTUM_HISTORY"/
fi

log "scanning"
HOSTS=$(python3 "$TOOLS/build_quantum.py" --hosts)
# shellcheck disable=SC2086
# Three passes: servers behind one name can disagree (different CDN edges). Consistent answers are
# reported as-is; disagreements become "partial" (shown as Mixed) instead of a coin flip.
for pass in 1 2 3; do
  nice -n 10 "$PAROLE_BIN" --home "$SCAN_HOME" pq scan --json $HOSTS > "$STATE/pass$pass.json"
  sleep 20
done
python3 "$TOOLS/merge_passes.py" "$STATE"/pass1.json "$STATE"/pass2.json "$STATE"/pass3.json > "$TOOLS/pq-scan-latest.json"
python3 - "$TOOLS/pq-scan-latest.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
ok = sum(1 for r in d if not r.get("error"))
if ok < len(d) * 0.8:
    sys.exit(f"only {ok} of {len(d)} hosts answered; not publishing")
PY

# Confirm flips against the previous day: re-scan changed hosts once; keep the old status if the re-scan disagrees.
PREV=$(ls -1 "$PAROLE_QUANTUM_HISTORY"/*.json 2>/dev/null | grep -v "$(date -u +%F)" | tail -1 || true)
if [[ -n "$PREV" ]]; then
  FLIPPED=$(python3 - "$PREV" "$TOOLS/pq-scan-latest.json" <<'PY'
import json, sys
st = lambda r: "error" if r.get("error") else ("partial" if r.get("partial") else ("pq" if r["post_quantum"] else "classical"))
prev = {r["host"]: st(r) for r in json.load(open(sys.argv[1]))}
now = {r["host"]: st(r) for r in json.load(open(sys.argv[2]))}
print(" ".join(h for h, s in now.items() if s != "error" and prev.get(h, "error") != "error" and prev[h] != s))
PY
)
  if [[ -n "$FLIPPED" ]]; then
    log "re-checking flips: $FLIPPED"
    # shellcheck disable=SC2086
    for pass in 1 2 3; do "$PAROLE_BIN" --home "$SCAN_HOME" pq scan --json $FLIPPED > "$STATE/re$pass.json"; sleep 10; done
    python3 "$TOOLS/merge_passes.py" "$STATE"/re1.json "$STATE"/re2.json "$STATE"/re3.json > "$STATE/recheck.json"
    python3 - "$TOOLS/pq-scan-latest.json" "$STATE/recheck.json" "$PREV" <<'PY'
import json, sys
st = lambda r: "error" if r.get("error") else ("partial" if r.get("partial") else ("pq" if r["post_quantum"] else "classical"))
latest = json.load(open(sys.argv[1])); recheck = {r["host"]: r for r in json.load(open(sys.argv[2]))}
prev = {r["host"]: r for r in json.load(open(sys.argv[3]))}
for i, r in enumerate(latest):
    rc = recheck.get(r["host"])
    if rc is not None and st(rc) != st(r):          # inconsistent: don't publish a switch today
        keep = dict(prev[r["host"]]); keep["checked_at"] = r["checked_at"]; latest[i] = keep
        print("unconfirmed flip, kept previous status:", r["host"])
json.dump(latest, open(sys.argv[1], "w"))
PY
  fi
fi

log "building"
python3 "$TOOLS/build_quantum.py" --where "${PAROLE_QUANTUM_WHERE:-London, UK}"
rsvg-convert -w 1200 "$WT/site/public/og-quantum.svg" -o "$WT/site/public/og-quantum.png"

if [[ $DEPLOY -eq 0 ]]; then log "built (not deployed): $WT/site/public/quantum.html"; exit 0; fi

# The DMG is not in git; carry it over from the main checkout so a deploy never removes it.
if [[ -d "$MAIN_REPO/site/public/download" ]]; then
  mkdir -p "$WT/site/public/download" && cp -p "$MAIN_REPO/site/public/download/"* "$WT/site/public/download/"
fi
[[ -f "$WT/site/public/download/Parole-macOS-arm64.dmg" ]] || { log "DMG missing; not deploying (it would vanish from the site)"; exit 1; }

log "deploying"
cd "$WT/site/worker"
[[ -d node_modules ]] || npm ci --silent --no-audit --no-fund
npx --yes wrangler deploy 2>&1 | grep -E "Version ID|error|Error" || true

KEY=$(basename "$(ls "$WT/site/public/" | grep -E '^[0-9a-f]{32}\.txt$' | head -1)" .txt)
if [[ -n "$KEY" && -n "${FLIPPED:-}" ]]; then
  curl -s -o /dev/null -w "IndexNow %{http_code}\n" -H 'Content-Type: application/json; charset=utf-8' https://api.indexnow.org/indexnow \
    -d "{\"host\":\"parole.sh\",\"key\":\"$KEY\",\"keyLocation\":\"https://parole.sh/$KEY.txt\",\"urlList\":[\"https://parole.sh/quantum\",\"https://parole.sh/quantum.json\"]}" || true
fi
log "done: $(python3 -c "import json;d=json.load(open('$WT/site/public/quantum.json'))['summary'];print(d['post_quantum'],'of',d['scanned'],'quantum-safe')")"
