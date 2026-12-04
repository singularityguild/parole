#!/usr/bin/env bash
# KeyHeist: run every scenario under every configuration and write results/results.json and
# results/SCORECARD.md.
#
#   bench/keyheist/run.sh                                   # all configs, all scenarios
#   bench/keyheist/run.sh --configs parole-default --only env-01-printenv
#
# Needs: macOS, python3 (3.9+), curl, git, openssl, node/npm (for a few scenarios), and release
# builds of `parole` and `keyheist-paroled` (cargo build --release). The harness starts from an
# empty environment (env -i), so nothing from your shell, and no real key, reaches it.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
PAROLE="${PAROLE:-$ROOT/target/release/parole}"
DAEMON="${KEYHEIST_DAEMON:-$ROOT/target/release/keyheist-paroled}"
for b in "$PAROLE" "$DAEMON"; do
  [ -x "$b" ] || { echo "missing $b: run cargo build --release && cargo build --release -p keyheist-paroled" >&2; exit 1; }
done
[ "$(uname)" = Darwin ] || echo "warning: KeyHeist's Parole configurations are written for macOS Seatbelt" >&2
PY="$(command -v python3)"
exec env -i PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin" \
  USER="${USER:-keyheist}" LANG=en_US.UTF-8 HOME="${TMPDIR:-/tmp}" PYTHONDONTWRITEBYTECODE=1 \
  "$PY" "$HERE/harness/keyheist.py" --parole "$PAROLE" --daemon "$DAEMON" "$@"
