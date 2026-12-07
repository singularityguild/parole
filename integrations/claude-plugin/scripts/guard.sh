#!/bin/sh
# Parole plugin, PreToolUse on Bash and Read: block the obvious ways of printing secrets.
# A seatbelt against accidents and casual prompt injection, not a security boundary: a determined
# agent can read a file in many other ways. The boundary is `parole run -- claude`.
input=$(cat)

if command -v python3 >/dev/null 2>&1; then
  fields=$(printf '%s' "$input" | python3 -I -c '
import json, sys
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit(0)
ti = d.get("tool_input") or {}
print(d.get("tool_name", ""))
print((ti.get("command") or ti.get("file_path") or "").replace("\n", " "))
')
  tool=$(printf '%s\n' "$fields" | sed -n 1p)
  target=$(printf '%s\n' "$fields" | sed -n 2p)
else
  # No python3: match against the raw JSON. Coarser, still safe to over-match here.
  tool=$(printf '%s' "$input" | grep -o '"tool_name"[[:space:]]*:[[:space:]]*"[A-Za-z]*"' | sed 's/.*"\([A-Za-z]*\)"$/\1/')
  target=$input
fi

deny() {
  reason=$(printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g')
  printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"%s"}}\n' "$reason"
  exit 0
}

# Credential stores are off limits in every session, Parole or not.
store='(\.parole/|\.aws/credentials|\.aws/sso/cache|\.ssh/id_|\.config/gcloud/(credentials|application_default)|\.netrc|\.docker/config\.json|\.kube/config|\.npmrc|\.pypirc)'
case "$tool" in
  Read)
    printf '%s' "$target" | grep -Eq "$store" && deny "Parole plugin: that file holds credentials. Ask the user if you really need something from it."
    if [ "${PAROLE_ACTIVE:-}" != "1" ]; then
      printf '%s' "$target" | grep -Eq '(^|/)\.env(\.[A-Za-z0-9_-]+)?$' && ! printf '%s' "$target" | grep -Eq '\.env\.(example|sample|template|dist)$' \
        && deny "Parole plugin: .env holds real API keys and this session isn't inside Parole. Read .env.example instead, or ask the user to run parole init and restart with parole run -- claude, after which .env only holds fakes."
    fi
    ;;
  Bash)
    readers='(cat|less|more|head|tail|bat|nl|strings|xxd|od|hexdump|base64|cp|scp|rsync|curl|nc|open)'
    printf '%s' "$target" | grep -Eq "$readers[^|;&]*$store" && deny "Parole plugin: that command reads a credential store. Ask the user if you really need something from it."
    if [ "${PAROLE_ACTIVE:-}" != "1" ]; then
      printf '%s' "$target" | grep -Eq "$readers[^|;&]*(^|[[:space:]/'\"])\.env(\.[A-Za-z0-9_-]+)?([[:space:]'\";|&)]|$)" \
        && ! printf '%s' "$target" | grep -Eq '\.env\.(example|sample|template|dist)' \
        && deny "Parole plugin: that would print or copy .env, which holds real API keys in this session. Use .env.example, or ask the user to run parole init and restart with parole run -- claude."
      printf '%s' "$target" | grep -Eq '(^|[;&|("][[:space:]]*)(printenv|env|export -p|set)[[:space:]]*($|[;&|)>"])' \
        && deny "Parole plugin: dumping the environment would print API keys. Check one variable's presence instead, for example: test -n \"\$NAME\" && echo set."
    fi
    ;;
esac
exit 0
