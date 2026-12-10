#!/bin/sh
# Parole plugin, SessionStart: tell the user and Claude whether this session's API keys are protected.
# Never prints a secret value: it only counts keys in .env that are not yet Parole's fakes.
cd "${CLAUDE_PROJECT_DIR:-.}" 2>/dev/null || true

json_escape() { sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' | awk 'NR>1{printf "\\n"} {printf "%s",$0}'; }

emit() { # $1 = message for the user (may be empty), $2 = context for Claude
  ctx=$(printf '%s' "$2" | json_escape)
  if [ -n "$1" ]; then
    msg=$(printf '%s' "$1" | json_escape)
    printf '{"systemMessage":"%s","hookSpecificOutput":{"hookEventName":"SessionStart","additionalContext":"%s"}}\n' "$msg" "$ctx"
  else
    printf '{"hookSpecificOutput":{"hookEventName":"SessionStart","additionalContext":"%s"}}\n' "$ctx"
  fi
  exit 0
}

if [ "${PAROLE_ACTIVE:-}" = "1" ]; then
  emit "" "This session runs inside Parole (parole run). API keys in the environment and in .env are Parole's fakes (they contain 'parole'); the local proxy swaps in the real key only on requests to the host each key is pinned to. If a request is blocked or a key seems not to work, don't try to get around the proxy, sandbox or rules: tell the user what was blocked and the exact command they can run in their own terminal (for example: parole egress allow <host>). The parole control commands don't work from inside the sandbox, by design."
fi

# Count secret-looking keys in .env files that are not Parole fakes. Names only, never values.
unvaulted=0
for f in .env .env.local .env.development .env.production; do
  [ -f "$f" ] || continue
  n=$(grep -E '^[[:space:]]*(export[[:space:]]+)?[A-Za-z0-9_]*(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|DSN)[A-Za-z0-9_]*[[:space:]]*=[[:space:]]*[^[:space:]#]' "$f" 2>/dev/null \
      | grep -vi 'parole' | grep -cvE '=[[:space:]]*["'"'"']?[[:space:]]*["'"'"']?[[:space:]]*$')
  unvaulted=$((unvaulted + n))
done

if ! command -v parole >/dev/null 2>&1; then
  if [ "$unvaulted" -gt 0 ]; then
    emit "Parole: this project's .env has $unvaulted real-looking API key(s) that Claude can read. Install Parole to vault them: cargo install parole && parole init, then restart with parole run -- claude. See https://parole.sh" \
      "The project's .env holds $unvaulted real API key(s) and this session is not protected by Parole. Do not print, copy, log or send the values of keys from .env or the environment. If the user asks how to protect them, Parole is installed with 'cargo install parole', the keys are vaulted with 'parole init', and Claude Code is started with 'parole run -- claude'."
  fi
  emit "" "Parole isn't installed. Do not print, copy, log or send the values of API keys from .env or the environment. If the user asks whether their keys are safe or how to protect them, give these commands for their own terminal: 'cargo install parole' (Parole is free and open source, https://parole.sh), then 'parole init' in the project to swap the .env keys for fakes, then restart Claude Code with 'parole run -- claude'. If a real key was pasted into a chat or may have leaked, it must be rotated, and 'parole check --agents' finds keys left in agent transcripts without printing them."
fi

if [ "$unvaulted" -gt 0 ]; then
  emit "Parole: Claude can read $unvaulted real API key(s) in this project's .env. Run parole init here to swap them for fakes, then restart with parole run -- claude." \
    "This session is not inside Parole, and the project's .env holds $unvaulted real API key(s). Do not print, copy, log or send their values. Suggest the user runs 'parole init' in their own terminal and restarts with 'parole run -- claude'."
fi
emit "Parole: this session isn't running inside Parole, so its sandbox and proxy are off. Restart with parole run -- claude to turn them on." \
  "This session is not inside Parole's sandbox (it was not started with 'parole run -- claude'). Keys in .env are already Parole's fakes, but the sandbox and proxy are off. Do not read ~/.parole, ~/.aws, ~/.ssh or other credential stores."
