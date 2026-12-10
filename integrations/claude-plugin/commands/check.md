---
description: Check whether this session's API keys are protected by Parole
allowed-tools: Bash(test:*), Bash(command:*), Bash(grep:*), Bash(ls:*)
---

Check, without printing any secret value, whether this Claude Code session is protected by Parole, and report in a few lines:

1. Inside Parole? Run `test "$PAROLE_ACTIVE" = 1 && echo inside || echo outside`.
2. Is Parole installed? Run `command -v parole`.
3. Has this project's `.env` been vaulted? Count the lines that look like keys and don't contain `parole`, printing only the count, never a value:
   `grep -E '^[[:space:]]*(export[[:space:]]+)?[A-Za-z0-9_]*(KEY|TOKEN|SECRET|PASSWORD)[A-Za-z0-9_]*=' .env 2>/dev/null | grep -vic parole`

Then say what the user should do, if anything, as commands for their own terminal: `cargo install parole`, `parole init`, and restarting with `parole run -- claude`. If everything is in place, say so in one line.
