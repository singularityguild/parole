#!/usr/bin/env bash
# Zero-CI local preflight & release builder (requires 0 GitHub Actions minutes).
set -euo pipefail
export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
if [ -z "${CARGO_HTTP_CAINFO:-}" ] && [ -n "${SSL_CERT_FILE:-}" ]; then
  export CARGO_HTTP_CAINFO="$SSL_CERT_FILE"
fi

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "==> 1. Checking git working tree for untracked vendor private keys..."
if git status --porcelain | grep -E "vendor.*secret|\.sk$"; then
  echo "ABORT: sensitive key file detected in working tree" >&2
  exit 1
fi

echo "==> 2. Running full Rust release test suite..."
cargo test --release

echo "==> 3. Building Parole.app + DMG..."
CREATE_DMG=1 ./macos-app/build-app.sh

echo "==> 4. Running live sandbox attack suite..."
./scripts/attack-suite.sh "$ROOT/target/release/parole"

echo "==> 5. Verifying crates.io package tarballs..."
cargo package --allow-dirty -p parole-core
# Verify parole's package file manifest (full tarball verification runs once parole-core 0.1.0 is on crates.io)
cargo package --list --allow-dirty -p parole >/dev/null

echo "==> 6. Artifacts ready:"
shasum -a 256 "$ROOT/dist/Parole-macOS-arm64.dmg"
echo "✓ Preflight passed. Ready for 'git push', 'cargo publish', and notarization."
