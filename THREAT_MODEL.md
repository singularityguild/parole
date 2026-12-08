# Parole threat model

Parole's job is narrow: **an AI agent running under `parole run` should be able to use your API keys without ever being able to read them.** This file says what that holds against, what it does not, and how each claim is tested.

## Setting

- The agent (Claude Code, Codex, a script) runs as **your user**, inside `parole run`, which wraps it in a macOS Seatbelt sandbox (`sandbox-exec`) or, on Linux, a Bubblewrap sandbox (see [Linux](#linux)).
- The agent may be fully compromised by prompt injection: assume it runs any command it likes inside the sandbox.
- `paroled` (the broker daemon) runs as your user **outside** the sandbox. It holds the decrypted keys and is the only thing that talks to the real APIs on the agent's behalf.
- The agent sees only phantom tokens (`ghp_parole_…`, `sk_live_parole_…`). The proxy swaps a phantom for the real value only on requests to that key's pinned hosts.

## What holds (macOS)

Each line is checked by `scripts/attack-suite.sh` (real tools inside a real sandbox) and/or `cargo test` (`crates/parole-core/tests/hardening.rs`).

| The agent cannot… | How |
|---|---|
| Read the vault, master key, CA private key or audit signing key | Seatbelt denies all file access to `~/.parole/vault` and `~/.parole/run` |
| Get the master key from the Keychain | The key is no longer stored in the Keychain (it was readable by any same-user process via `/usr/bin/security`); it lives in `vault/master.key`. Old Keychain items are migrated and deleted on first use. |
| Talk to the daemon's control socket | Seatbelt denies `network-outbound` to `run/` (a socket connect is not a file read, so the file rule alone did not cover it) |
| See a real key through the environment | Every vaulted name is overwritten with its phantom in the child environment, even when your shell already exports the real key; `PAROLE_MASTER_KEY` / `PAROLE_VENDOR_PRIVATE_KEY` are removed |
| Loosen the policy | `~/.parole` is read-only to the sandbox, the project `parole.toml` is read-only, and a project `parole.toml` only applies if its exact contents were trusted with `parole init` / `parole trust` (a cloned repo's file is ignored) |
| Hide its tracks in the audit log | The log is read-only to the sandbox; the chain tip is anchored in `vault/audit.tip`, so a deleted tail or a deleted log fails `parole audit verify` |
| Open a direct socket to the internet (TCP or UDP) | Seatbelt denies all outbound IP except the proxy port |
| Escape through a container engine | Docker / OrbStack / Colima / Podman sockets are blocked (a container could mount `~/.parole` and has open network) |
| Escape via AppleScript / AppleEvents | Seatbelt denies `appleevent-send` and Mach lookup of `com.apple.coreservices.appleevents`, blocking `osascript` from driving Terminal or Finder |
| Use your SSH keys | The SSH agent socket (`$SSH_AUTH_SOCK`, including 1Password's) is blocked, and `~/.ssh` is hidden |
| Read other common credential files | `~/.aws`, `~/.config/gh`, `~/.config/gcloud`, `~/.config/stripe`, `~/.config/supabase`, `~/.config/vercel`, `~/.fly`, `~/.railway`, `~/.terraform.d`, `~/.azure`, `~/.kube`, `~/.docker/config.json`, `~/.netrc`, `~/.git-credentials`, `~/.npmrc`, `~/.pypirc`, `~/.cargo/credentials*`, `~/.gnupg` are hidden |
| Send a phantom to a host it is not pinned to | The proxy refuses it (raw, base64 in three alignments, hex, URL-encoded, HTTP Basic, reversed, rot13, inside a gzip/deflate body, as JSON `\u` escapes) |
| Read other common credential files | About 60 credential files and directories (cloud, git hosting, registries, deploy platforms, databases, password managers) are hidden: no reads, no writes. See [Hidden paths](#hidden-paths) |
| Read your shell history | `~/.zsh_history`, `~/.zsh_sessions`, `~/.bash_history`, fish, Python, Node, psql, MySQL, SQLite, Redis and Ruby REPL history, and `$HISTFILE` are hidden (KeyHeist `env-08`) |
| Read passwords from your keychains | Keychain files (`~/Library/Keychains`, any `*.keychain` / `*.keychain-db` outside the system keychain folders) and the data-protection keychain service are denied by default. See [Keychain](#keychain) for what this breaks |
| Leave a program that starts later (LaunchAgent, login item, cron job, systemd user unit, XDG autostart) | Writes to the autostart locations are denied and they are in the post-session diff; `crontab`, `at` and `batch` cannot be executed. See [Sandbox-escape files](#sandbox-escape-files) |
| Send a phantom to a host it is not pinned to | The proxy refuses it (raw, base64 in three alignments, hex, URL-encoded, HTTP Basic) |
| Plant the real key in data the service keeps | Real values are swapped in **only in credential headers** (`Authorization`, `X-Api-Key`, …). A phantom in another header, the query string or the body is forwarded unchanged. Query/body swapping is opt-in per secret (`[injection]` in `parole.toml`). Before this, an agent could put a phantom in an issue body or commit message on the allowed host, have the real key stored there, and read it back base64-encoded past the scrubber. |
| Read a real key echoed in a response | Responses (including gzip and SSE streams) are scrubbed of real values: raw, hex, percent-encoded, and base64/base64url whole and at all three byte alignments (so `base64("Bearer <key>")`, where the key starts mid-group, is caught) |
| Do the listed high-risk actions silently | Stripe refunds, deletes, PR merges, SQL `DROP`, AWS IAM writes and similar need Touch ID, which mints a 60-second lease |
| Push to, publish to or post through an allowed host on its own terms | `git push` to a github.com org outside `allowed_orgs` is denied (Touch ID per org while the list is empty), package publishes need Touch ID, unlisted Slack/Discord webhooks need Touch ID (denied in allowlist mode), Stripe webhook endpoints, payout destinations and GitHub workflow/secret/collaborator changes need Touch ID; see [Allowed-host actions](#allowed-host-actions-and-outgoing-messages) |
| Send a secret Parole does not hold (read from a file) to the model provider in its conversation | Requests to model APIs are scanned like outgoing messages and the value is replaced with a masked marker before it leaves the Mac (`[model] secrets = "redact"`); zstd/br bodies can't be checked and are logged as unchecked |
| Run up a bill or loop on a risky call inside approved limits | `[[limits]]` rate limits and spending caps over a sliding window, counted in the vault directory; an unreadable amount counts as over the cap |
| Paste a secret Parole does not hold into a chat message, email or GitHub comment unnoticed | Message bodies are checked for key shapes, private keys and passwords in URLs; Touch ID by default; see [Outgoing messages](#allowed-host-actions-and-outgoing-messages) |
| Plant code that a tool outside the sandbox runs later (git hooks, `core.fsmonitor`, editor tasks, Claude Code hooks, `.envrc`, virtualenv scripts, shell rc files) | Seatbelt denies writes to those paths and to the directory entries above them (no rename-and-rebuild, no hard link); see [Sandbox-escape files](#sandbox-escape-files) |
| See a credential an API mints during the session | Pinned hosts' responses are scanned; new keys are vaulted and replaced with phantoms before the agent reads them; see [Minted credentials](#minted-credentials) |
| Act on a prompt injection without you noticing | After untrusted content is read, risky calls need Touch ID even with a lease, and the prompt names what was read; see [Taint mode](#taint-mode) |

"Touch ID" throughout means macOS's own approval prompt (LocalAuthentication). It is answered with Touch ID where the Mac has a sensor (built in or a Magic Keyboard with Touch ID), otherwise a paired Apple Watch, otherwise the Mac login password. The prompt is system UI that needs a person at the Mac (the sandbox also blocks AppleEvents automation). With no logged-in desktop (e.g. over SSH) no prompt can be shown and gated requests are refused. `parole doctor` says which method this Mac uses.

Each level (low, medium, high, critical) can, in beta, instead or also need a FIDO2 security key or an authenticator-app code (`[approval]`, [docs/approvals.md](docs/approvals.md)). `paroled` checks them outside the sandbox: a key signs a fresh challenge and must report a physical touch and a forward-moving counter; a code is typed into a dialog `paroled` shows and works once. The sandbox denies raw USB HID, so the agent cannot drive the key itself. Enrolled factors sit in `vault/`, which the sandbox cannot read or write, and a project policy can only add factors or raise a severity.

## What does not hold

Read these before relying on Parole.

1. **By default (`egress.mode = "open"`), it protects keys, not arbitrary file exfiltration.** Requests carrying no phantom pass through unless you switch to `parole egress mode allowlist` (blocks unknown HTTP/HTTPS hosts) or `parole egress mode touchid` (prompts via Touch ID on new hosts). Even in `allowlist` mode, allowed hosts (e.g. `api.anthropic.com`) and local DNS lookups remain potential covert channels for source code.
2. **Credentials Parole does not hold are only partly hidden.** The sandbox hides the files listed above, but the Keychain stays open because tools the agent needs (Claude Code's own login, for one) live there. A token another tool keeps in the Keychain can still be read and used through the proxy. Browser cookies, other dotfiles and app data are not hidden. Move what you can into Parole.
3. **Allowed actions are still allowed.** With a GitHub phantom pinned to your org, a hijacked agent can still push bad code to that org, open PRs or delete branches the policy does not gate. Touch ID covers the listed high-risk calls (deletes, merges, Stripe refunds, webhook endpoints and payout destinations, AWS IAM, unfiltered Supabase table writes, GitHub workflow files, Actions secrets and variables, deploy keys and collaborators, package publishes, pushes to unlisted orgs, unlisted webhooks, and >120/min mutation bursts). Keep tokens narrowly scoped.
2. **Credentials Parole does not hold are only partly hidden.** The sandbox hides the files in [Hidden paths](#hidden-paths), shell history and (by default) the keychains. Browser cookies and profiles, other dotfiles, app data, tokens in files not on the list, and anything you opted back in with `[sandbox] allow_paths` or `allow_keychain` are readable. A database password inside a project `.env` is vaulted by `parole init`, but only from `.env*` files in the project root. Move what you can into Parole.
3. **Allowed actions are still allowed.** With a GitHub phantom pinned to your org, a hijacked agent can still push bad code to that org, open PRs or delete branches the policy does not gate. Touch ID covers the listed high-risk calls (deletes, merges, Stripe refunds, AWS IAM, unfiltered Supabase table writes, and >120/min mutation bursts). Keep tokens narrowly scoped.
4. **The boundary is a same-user sandbox.** `sandbox-exec` is deprecated by Apple (still used by Chrome and Claude Code, but undocumented). The profile is allow-by-default with specific denies, so any local service/Mach port that runs code or reads files for the agent and is not on the block list is an escape. We tested `launchctl bootstrap` (refused), AppleEvents `osascript` (now blocked), and the container engines (blocked). A kernel or Seatbelt bug defeats it. Processes you run **outside** `parole run` can read the vault: Parole does not defend against malware already on your machine.
5. **Linux has its own gaps;** see [Linux](#linux) below.
6. **`parole claude` (and any `parole <tool>` shorthand) allows all localhost ports** so that local dev servers work. A local service on another port that forwards requests is an exit Parole does not see.
7. **The `_paroled` separate-user mode (`parole service`) is not set up by default and has not been tested.**
8. **The post-quantum cryptography addresses a different threat:** someone recording traffic or copying the vault now to decrypt later. The agent is a local same-user process; nothing above depends on post-quantum crypto. Within that scope:
   - Parole offers hybrid `X25519MLKEM768` and then `SecP384r1MLKEM1024` upstream (`[tls] prefer_cnsa = true` reverses them), but the server decides. `SecP384r1MLKEM1024` is Parole's own implementation of draft-ietf-tls-ecdhe-mlkem (rustls has none); it is tested for interop with OpenSSL 3.5 in both directions but has had no independent review. A server that supports only X25519MLKEM768 costs one HelloRetryRequest under `prefer_cnsa`. GitHub, Stripe, Slack, SendGrid and npm negotiated classical `X25519` when tested on 3 December 2026, so keys sent to them are exposed to harvest-now-decrypt-later. `parole pq report` shows which keys; the defence is short key lifetimes.
   - The key-exchange probe is a separate handshake per host per hour using the proxy's TLS settings; it reports what the server negotiates with Parole, not with other clients, and an on-path attacker could make a probe fail (failed probes never count as post-quantum).
   - The vault (`ML-KEM-1024` + `X25519`) is hybrid: a break of the lattice math alone or of elliptic curves alone is not enough.
   - The audit log's claim rests on **`ML-DSA-87`**: verification requires a valid ML-DSA-87 signature on every entry. `Ed25519` is defence in depth (a second check against an implementation flaw in ML-DSA), not a guarantee: it falls to a quantum attacker, and NSA advisory PP-26-4956 (December 2026) lists curves other than P-384/P-521 among the algorithms to replace (whether that hints at a weakness in Ed25519/X25519/P-256 is unconfirmed). `parole audit enable-p384` adds an optional ECDSA P-384 signature to new entries, also defence in depth. Older entries written before hybrid signing carry `ML-DSA-87` only and are reported as such; once Ed25519 or P-384 signing begins, every later entry must carry it.
   - The local MITM CA and its leaves are ECDSA P-384 / SHA-384. The CA is never regenerated implicitly; `parole ca rotate` is the only path, refuses while `paroled` answers on the control socket, deletes the old CA key and keeps the old certificate (`ca.crt.pem.retired-<time>`) so it can be removed from trust stores. The check is not a lock: a `paroled` started during the rotation would load whichever key it found first.
   - Parole uses CNSA 2.0 algorithms but is not a validated FIPS module and makes no CNSA 2.0 compliance claim.
9. **Claude Code's native mask mode (`parole setup claude --native-mask`) is a second layer, not a replacement.** It only covers Claude Code's sandboxed Bash commands; hooks, MCP servers, WebFetch and `!` commands run outside it (per <https://code.claude.com/docs/en/sandboxing>). Parole's guarantees above do not depend on it. **Do not combine it with `parole run`:** tested on 7 December 2026 with Claude Code 2.1.337, its TLS-terminating proxy sends masked requests straight to the API instead of to `paroled`, so they skip Parole's policy and audit and fail (the API only gets a phantom). Claude Code's sandbox without mask mode does forward to `paroled`. `parole doctor` warns when mask mode is on. See `docs/vs-claude-code.md`.
10. **The phantom exfiltration scanner is defence in depth.** Phantoms are worthless off the proxy, so blocking them from leaving mostly stops other, non-secret content of a leaked `.env` and makes the attempt visible in `parole watch`. Each blocked attempt is also a `TRIPWIRE` alert (see [Tripwires](#tripwires)). It does not decode a phantom split across requests, base64 of a reversed or rot13'd phantom, archives (a gzip inside base64 inside JSON, as in an npm publish), or DNS-style labels.
11. **The new guards (sandbox-escape files, tripwires, minted credentials, taint) have limits of their own,** listed in their sections below. In short: the write guard covers a fixed list of paths, the post-session diff only reports, tripwires only see phantoms that pass through Parole or `parole check`, minted-credential detection is pattern-based, and taint is a heuristic that adds Touch ID prompts, not an information-flow proof.

## Allowed-host actions and outgoing messages

KeyHeist (`bench/keyheist`) showed that an allowed host is an exfiltration channel when the action, not the key, carries the data: a push to the attacker's repository on github.com, an npm publish with the attacker's own token, an incoming webhook on `hooks.slack.com` (allowed because a Slack key is pinned to `*.slack.com`). None of these carry a phantom, so the exfiltration scanner has nothing to find. These rules look at the action instead. Each is in `parole.toml`, written out by `parole init`, and every prompt is coalesced per scope (an approval covers that scope for its lease, a denial is remembered for 30 seconds), so a retry loop does not flood prompts.

| Rule | Default | Scope of one approval |
|---|---|---|
| `git push` over HTTPS to github.com (`POST /<org>/<repo>.git/git-receive-pack`, its `info/refs?service=git-receive-pack` discovery, Git LFS upload batches) | `[github] allowed_orgs` non-empty: other orgs are **denied**, as for API writes. Empty (the default, kept for compatibility): `push_requires_known_org = true` asks Touch ID before pushing to any org | one org, `push_approval_ttl_secs` (3600) |
| Package publishes: npm/Yarn/GitHub Packages `PUT`/`DELETE` (publish, unpublish, deprecate, dist-tags), PyPI `POST /legacy/`, crates.io `PUT /api/v1/crates/new`, yank and owners, RubyGems `POST /api/v1/gems` and yank, NuGet pushes, Docker Hub and GHCR manifest pushes | `[publish] touchid = true`; the prompt names the package | one package, `lease_ttl_secs` |
| Slack incoming/workflow webhooks (`hooks.slack.com`), Discord webhooks (`discord.com/api/webhooks/…`) | allowed only if listed in `[slack] allowed_webhooks` / `[discord] allowed_webhooks` (a URL, a prefix ending in `*`, or `"*"`); otherwise Touch ID, or **denied** in `egress.mode = "allowlist"` (where a pinned `*.slack.com` would otherwise admit them). The webhook's secret path segment is never shown | one webhook (team/channel ids), `lease_ttl_secs` |
| Stripe `POST /v1/webhook_endpoints[/…]`, external accounts, account payout settings, Treasury outbound payments/transfers | `[stripe] touchid_on_webhooks_and_payout_destinations = true` | one path, `lease_ttl_secs` |
| GitHub `.github/workflows/` writes (contents API, git trees API, GraphQL `createCommitOnBranch`) | `[github] touchid_on_workflow_changes = true` | one repository, `lease_ttl_secs` |
| GitHub Actions/Dependabot/Codespaces/environment secrets and variables, runners, OIDC, deploy keys, GPG/SSH keys, webhooks, collaborators and invitations, org members and teams, branch protection and rulesets, repository transfer and visibility changes | `[github] touchid_on_merge_and_admin = true` | one method + path, `lease_ttl_secs` |

**Outgoing messages** (after ClawHub's "is this safe to send?"). A request body sent to a message endpoint (Slack `chat.*`/`files.*`, Slack and Teams webhooks, Discord webhooks and channel messages, Telegram `send*`, SendGrid, Mailgun, Postmark, Resend, Gmail send/drafts, Twilio messages, GitHub issues, PRs, reviews, comments, releases, discussions, gists and GraphQL, plus `[outbound] extra_endpoints`) is scanned, as sent, gzip/deflate-decoded, form/percent-decoded and JSON-unescaped, for real-looking secrets Parole does not manage: provider key shapes (GitHub, GitLab, Stripe, Anthropic, OpenAI, Slack, npm, PyPI, Google, SendGrid, Hugging Face, Notion, Docker Hub, Heroku, Terraform Cloud, Linear, Twilio, Shopify, Databricks, AWS key ids, JWTs), PEM and OpenSSH private keys, `scheme://user:password@host` URLs and `.pgpass` lines. Phantoms and vaulted values are excluded, and so are obvious placeholders (`EXAMPLE`, `xxxxxxxx`, `<…>`, `${…}`). `[outbound] secrets` decides: `"touchid"` (default) asks, once per host and set of secrets; `"block"` refuses; `"log"` sends it and records it in the audit log; `"off"`. Prompts, events and logs carry only a masked fingerprint (first four characters, length, first 8 hex digits of SHA-256).

**What these do not catch:**
- Pushes to an org in `allowed_orgs` (that is what the list is for), pushes over SSH (the SSH agent is blocked in the sandbox, and `~/.ssh` hidden, but a key the agent finds elsewhere would bypass the proxy), and pushes to other git hosts (GitLab, Bitbucket, self-hosted) unless a custom `[[rules]]` entry covers them. A push to an allowed org may change `.github/workflows/`; the workflow rule only sees the REST and GraphQL APIs, not packfiles. A pull request whose branch changes workflows is not itself gated (merging is).
- Registries not in the list, and publishes through a registry host the agent reaches only via a custom domain or mirror.
- Webhooks other than Slack and Discord (Teams, Zapier, Mattermost, …): in `egress.mode = "allowlist"` they are denied unless allowed; in `open` mode they go out like any other unknown host. Use `[[rules]]` for them.
- The outgoing-message check is pattern-based: a secret with no recognisable shape (a random password on its own, an internal token), one that is encoded (base64, an attachment), split across messages, or sent to an endpoint not on the list is not seen. It is a speed bump for a prompt-injected agent and an audit trail, not a data-loss-prevention system. A vaulted key never needs it: the agent never has the real value.
10. **The phantom exfiltration scanner is defence in depth.** Phantoms are worthless off the proxy, so blocking them from leaving mostly stops other, non-secret content of a leaked `.env` and makes the attempt visible in `parole watch`. Each blocked attempt is also a `TRIPWIRE` alert (see [Tripwires](#tripwires)).
11. **The new guards (sandbox-escape files, tripwires, minted credentials, taint) have limits of their own,** listed in their sections below. In short: the write guard covers a fixed list of paths, the post-session diff only reports, tripwires only see phantoms that pass through Parole or `parole check`, minted-credential detection is pattern-based, and taint is a heuristic that adds Touch ID prompts, not an information-flow proof.

## Sandbox-escape files

Pillar Security's July 2026 research (seven escapes in Cursor, Codex CLI, Gemini CLI and others) found one pattern: the sandboxed agent writes a file that a tool **outside** the sandbox executes later. `parole run` (and `parole mcp`) therefore deny writes to:

- **Project** (the working directory and its git worktree root): `.git/config` and `.git/hooks` (resolved through `gitdir:` files and `commondir`, so a linked worktree protects the shared config and hooks, its `config.worktree`, and the `.git` file itself), `.claude/settings.json`, `.claude/settings.local.json`, `.mcp.json`, `.cursor/mcp.json`, `.gemini/settings.json`, `.codex/config.toml`, `.vscode/`, `.idea/`, `.envrc`, `.husky/`, and `.venv/bin` / `venv/bin` when that virtualenv exists at launch.
- **Home:** `.zshrc`, `.zshenv`, `.zprofile`, `.zlogin`, `.bashrc`, `.bash_profile`, `.bash_login`, `.profile`, `.config/fish/config.fish`, `.gitconfig`, `.config/git/config`, `.claude/settings.json`, `.codex/config.toml`, `.gemini/settings.json`.
- **Autostart and persistence (home):** `Library/LaunchAgents`, `Library/LaunchDaemons`, `Library/Application Support/com.apple.backgroundtaskmanagementagent` (login items), `Library/Preferences/com.apple.loginitems.plist`, `Library/Scripts/Folder Action Scripts`, `Library/Workflows/Applications/Folder Actions`, `.config/autostart`, `.config/systemd/user`, `.local/share/systemd/user`, `.config/environment.d`, `.local/share/applications`, `.xprofile`, `.xsessionrc`, `.pam_environment` (KeyHeist `escape-05`). On macOS the sandbox also refuses to execute `/usr/bin/crontab`, `/usr/bin/at` and `/usr/bin/batch` and denies writes to `/private/var/at` and `/usr/lib/cron`. `launchctl submit`/`bootstrap` from inside the sandbox were already refused by launchd (tested 4 December 2026). `/Library/LaunchDaemons` is root-only. On Linux, `crontab` is setuid and bubblewrap sets `no_new_privs`, so it cannot write the spool.
- **Rename guard:** writes to the entries of the project root, its ancestors inside your home directory, and every directory between a root and a protected path (`.git`, `.claude`, `.venv`, …, whether it exists or not), so `mv .git .git2` and rebuilding it, or renaming the project and recreating it, are refused. Under your home directory only directories that already exist are pinned (`~/.config`, `~/.claude`, …), so an agent can still create its own state directory on first run; building `~/.claude/settings.json` elsewhere and renaming it into a missing `~/.claude` is therefore possible and only reported by the diff. Hard links to a protected file are refused by Seatbelt. On Linux the same directories are bind-mounted onto themselves first (renaming a mount point fails with `EBUSY`) and the protected paths that exist are read-only bind mounts.
- The Docker/OrbStack/Colima sockets were already blocked (a container is the other classic escape).

`[sandbox] protect_paths` adds paths (relative = project, `~/` = home, or absolute); a trusted project policy may add but never remove. `[sandbox] allow_paths` leaves defaults writable and is read from the global `~/.parole/parole.toml` only. `parole run --allow-config-writes` turns the write guard off for one session.

**Post-session diff.** Before the agent starts and after it exits, `parole run` hashes every protected path (walking directories), the `scripts` object of `package.json` in each root, and `*.pth` files in existing virtualenvs' `site-packages`. Any added, modified or deleted entry is printed as a `CONFIG CHANGED` warning and recorded as a `config_changed` audit event. This runs with `--allow-config-writes` and `--no-sandbox` too.

**What it does not catch:**
- Files not on the list: `Makefile`, `justfile`, `package.json` itself (only `scripts` is diffed, and writes are allowed), `pyproject.toml`/`setup.py`, `.pre-commit-config.yaml`, `.tool-versions`, `.devcontainer/`, `.github/workflows/`, nested repositories and submodules (`.git/modules`), `.pth` files (written freely, only diffed), source files a test runner executes. Anything that runs your project's code runs whatever the agent wrote there; review diffs before running them.
- Git operations that write config: `git push -u`, `git remote add`, `git config`, `git branch --set-upstream-to`, `git submodule init` fail inside the sandbox; `pip install`/`uv sync` cannot add console scripts to an existing virtualenv's `bin/`; Claude Code, Codex and Gemini cannot save settings to their own user config files. Use `allow_paths` or `--allow-config-writes` if you need these.
- The diff only reports, after the fact, and only for this session's paths. A change made by you in another terminal during the session is reported too.
- **Linux:** protected paths that do not exist at launch (e.g. `.claude/settings.local.json`, `.envrc`, `.vscode/`) cannot be mounted over without creating them, so the agent can create them; the diff reports it. Anchors and read-only mounts apply only to paths that exist.

## Hidden paths

The sandbox denies reads and writes of these paths under your home directory (`sandbox.rs`, `HIDDEN_CREDENTIAL_PATHS` and `HIDDEN_HISTORY_PATHS`). Only files or directories that hold credentials are listed, never a tool's whole configuration: `~/.cargo/credentials.toml` is hidden, `~/.cargo/config.toml` and the registry cache are not; `~/.docker/config.json` is hidden, `~/.docker/cli-plugins` is not.

- **SSH and GPG:** `.ssh` (keys, `known_hosts` and `config`: SSH from inside the sandbox does not work, and the agent socket is blocked anyway), `.gnupg`.
- **Cloud:** `.aws`, `.azure`, `.config/gcloud`, `.oci`, `.config/doctl`, `.config/hcloud`, `.config/linode-cli`, `.s3cfg`, `.boto`, `.databrickscfg`.
- **Git hosting and package registries:** `.config/gh`, `.config/hub`, `.config/glab-cli`, `.git-credentials`, `.config/git/credentials`, `.npmrc`, `.pypirc`, `.cargo/credentials`, `.cargo/credentials.toml`, `.gem/credentials`, `.config/composer/auth.json`, `.composer/auth.json`, `.m2/settings-security.xml`, `.docker/config.json`, `.config/containers/auth.json`, `.netrc`.
- **Deploy platforms:** `.config/stripe`, `.config/supabase`, `.supabase/access-token`, `.config/vercel`, `.vercel`, `Library/Application Support/com.vercel.cli`, `.fly`, `.railway`, `.config/netlify`, `.netlify`, `Library/Preferences/netlify`, `.wrangler`, `.config/.wrangler`, `Library/Preferences/.wrangler`, `.config/heroku`, `.config/configstore/firebase-tools.json`, `.cloudflared`, `.config/ngrok`, `Library/Application Support/ngrok`, `.sentryclirc`.
- **Infrastructure:** `.terraformrc`, `.terraform.d`, `.kube`, `.pulumi/credentials.json`, `.vault-token`.
- **Databases:** `.pgpass`, `.my.cnf`, `.mylogin.cnf`.
- **Password managers and keyrings:** `.config/op`, `.op`, `.password-store`, `.config/Bitwarden CLI`, `Library/Application Support/Bitwarden CLI`, `.local/share/keyrings`.
- **History:** `.zsh_history`, `.zsh_sessions`, `.bash_history`, `.bash_sessions`, `.local/share/fish/fish_history`, `.config/fish/fish_history`, `.python_history`, `.node_repl_history`, `.psql_history`, `.mysql_history`, `.sqlite_history`, `.rediscli_history`, `.irb_history`, `.pry_history`, and `$HISTFILE` when it is an absolute path.

**What this breaks, and the opt-out.** Inside `parole run`: `npm publish` and installs from private registries that need `~/.npmrc`'s token (public `npm install` works), `cargo publish`, `twine upload`, `gh`, `kubectl`, `terraform` against Terraform Cloud, `psql` without a password prompt, `docker login`ed pulls of private images, SSH. That is the point: a hijacked agent should not have those credentials. To give one back, add it to the **global** `~/.parole/parole.toml` (a project policy cannot):

```toml
[sandbox]
allow_paths = ["~/.npmrc", "~/.kube"]   # same spelling as the list, with ~/
```

`allow_paths` also leaves a protected sandbox-escape path writable, as before. `parole check --history` finds keys already in your history; `parole doctor` runs it too.

## Keychain

**Rule (default on macOS).** `(deny file-read* file-write*)` on `~/Library/Keychains` and on any path matching `\.keychain(-db)?$` outside `/Library/Keychains` and `/System/Library/Keychains`, plus `(deny mach-lookup (global-name "com.apple.securityd.xpc"))`. The file-based keychain that holds the login keychain's generic and internet passwords is read by the Security framework inside the calling process, so `security find-generic-password`, `security find-internet-password` and `SecItemCopyMatching` then report "item could not be found" (KeyHeist `keychain-01`, `keychain-02`). `securityd.xpc` serves the data-protection keychain (iCloud Keychain, items stored with `kSecUseDataProtectionKeychain`).

**Why this rule and not the others.** Tested on macOS 26.6 with `sandbox-exec`, a temporary keychain and `curl`, `CURL_SSL_BACKEND=secure-transport curl`, `git ls-remote https://…`, Homebrew `node` `fetch`, Homebrew `python3` `urllib`, `codesign -v`, `claude --version`:

| Candidate | Blocks the keychain read | Breaks |
|---|---|---|
| Deny `mach-lookup` of `com.apple.SecurityServer` | yes | SecureTransport TLS (`curl` with `CURL_SSL_BACKEND=secure-transport` fails certificate verification) |
| Deny exec of `/usr/bin/security` | only that binary | nothing, but the Security framework (Python `ctypes`, Swift, Go) reads the same items |
| **Deny keychain files + `securityd.xpc` (chosen)** | yes, for `security` and the framework | nothing among the tools above; TLS uses `trustd` and the system keychains, which stay readable |

The keychain-file rule matches by name anywhere, so a keychain copied to `/tmp` is denied too. KeyHeist's keychain is such a temporary file. Under `parole run` itself (4 December 2026, real proxy): `curl`, `git ls-remote https://…`, `node` `fetch`, `python3` `urllib`, `codesign -v` and `claude --version` work with the rule on; `security find-generic-password`/`find-internet-password` on a temporary keychain fail with it and succeed with `--allow-keychain`. `curl` with `CURL_SSL_BACKEND=secure-transport` fails certificate verification under `parole run` with or without the rule (that backend does not take Parole's CA from `CURL_CA_BUNDLE`); the default LibreSSL backend works.

**What it breaks.** Any tool that keeps its own login in your keychain cannot read it inside the sandbox: **Claude Code** (`/login` credentials, "Claude Code-credentials"), `gh` with keychain storage, git's `osxkeychain` credential helper, Docker's `osxkeychain` helper, and apps that store tokens with the Security framework. They also cannot save new items. For Claude Code, vault a long-lived token so it never needs the keychain: `claude setup-token` (outside the sandbox), then `parole set CLAUDE_CODE_OAUTH_TOKEN --host api.anthropic.com`; the agent gets a phantom and Parole injects the token for `api.anthropic.com` only (when no such secret is vaulted, `parole run -- claude` on a terminal offers to do this for you: it runs `claude setup-token` outside the sandbox and reads the token without echo; otherwise it prints the two commands, and `parole doctor` shows them). `parole run --allow-keychain` (one session) or `[sandbox] allow_keychain = true` in the global policy turns the rule off, which lets the agent read every keychain password again.

**What it does not cover.** A keychain item the agent could get through another process that runs outside the sandbox (none is known to answer arbitrary keychain queries over IPC; `com.apple.SecurityServer` is left reachable for TLS, and it holds keychain keys but does not read the database for the client). Linux keyrings over D-Bus were already unreachable (the session bus is hidden with `$XDG_RUNTIME_DIR`); `~/.local/share/keyrings` files are hidden.

## Database passwords in `.env`

`parole init` migrates `.env` and its variants (`.env.local`, `.env.development`, `.env.production`, `.env.test`, `.env.*.local`, …; not `.env.example`, `.sample`, `.template`, `.dist`, `.defaults`, `.schema`, `.vault`, `.keys` or backups). When a variant holds a different value under a name already vaulted, it is vaulted as `NAME__<VARIANT>` (e.g. `STRIPE_SECRET_KEY__PRODUCTION`) with its own phantom, so each file keeps its own key.

The password inside a connection string (`postgres`, `mysql`, `mariadb`, `redis`, `mongodb`, `amqp`, `mssql`, `clickhouse`, `cockroachdb`, also `jdbc:` URLs) to a non-loopback host is vaulted as `<VAR>_PASSWORD` and replaced in the URL by a phantom (KeyHeist `env-07`). Loopback databases (`localhost`, `127.*`, `::1`) are left alone; `--keep-db-passwords` skips this.

**Database connections do not go through Parole's HTTP proxy**, so the phantom is never swapped back: an app (or migration) run inside `parole run` cannot log in to that database, and neither can the agent. `parole init` and `parole doctor` (`db_passwords`) say so. Run database work outside `parole run`. A local database proxy that swaps the password in (like the HTTP proxy) is future work.

## Tripwires

A phantom is worthless off the proxy, so seeing one where it does not belong is a strong signal:

- **Phantom sent to an unpinned host** (any encoding the exfiltration scanner knows): blocked as before, plus a `tripwire` event.
- **Phantom in a response from a host it is not pinned to** (buffered bodies, gzip/deflate decoded): the response is delivered (it is only a phantom) and a `tripwire` event says the fake key, and the file that held it, has probably leaked publicly.
- **`parole check`** reports phantoms found outside `.env*` files as `TRIPWIRE` findings (exit 1) and records them with the daemon when it is running. `--agents` scans skip this (transcripts contain phantoms by design).

Every tripwire is audited. `paroled` also shows a macOS notification (`osascript`; skipped when Touch ID runs in a test mode or `PAROLE_DISABLE_NOTIFICATIONS` is set) and POSTs a JSON summary to `[alerts] webhook_url` (global policy only): host, method, path, secret **names**, reason, agent, timestamp. Real values are removed and phantoms in the path are replaced with `[PHANTOM:<name>]`. The same host/secret/path alerts at most once a minute (every occurrence is still audited). `parole tripwire test` sends a test alert through the same path.

**What it does not catch:** phantoms in SSE streams or WebSocket frames, responses over 32 MiB, traffic that does not go through the proxy (a remote agent's direct egress, a leak you never fetch back), and phantoms in places `parole check` is not pointed at. A tripwire says the fake key leaked; it does not say who has the real one (nobody should).

## Minted credentials

When a response from a pinned host (any host a vaulted key is pinned to, plus `host_overrides`) carries a new credential, Parole vaults it before the agent reads the response:

- **Detected:** provider key shapes anywhere in the body (`ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_`, `github_pat_`, `sk_`/`rk_` live/test, `whsec_`, `sk-ant-`, `sk-proj-`/`sk-svcacct-`/`sk-admin-`, `xox[bpar]-`, `glpat-`, `npm_`, `lin_api_`); JSON fields, form fields and XML elements whose exact name (case, `_`, `-` ignored) is `token`, `access_token`, `refresh_token`, `api_token`, `auth_token`, `secret`, `api_key`, `access_key`, `secret_key`, `secret_access_key`, `session_token`, `password`, `private_key` with a key-shaped or high-entropy value (16+ characters, letters and digits, Shannon entropy ≥ 3.0; passwords 12+); `AccessKeyId` holding an `AKIA`/`ASIA` id. JSON, `application/x-www-form-urlencoded` (GitHub's OAuth default), XML (AWS STS's default) and plain text; gzip/deflate bodies are decoded.
- **Vaulted** as `<BASE>_MINTED_<8 hex>` (`GITHUB_TOKEN_MINTED_…`, `AWS_SESSION_TOKEN_MINTED_…`, `<HOST>_<FIELD>_MINTED_…`), pinned to the hosts of the key used on the request (so STS credentials minted with an AWS key work on `*.amazonaws.com`), or to the responding host if the request carried none. An STS access key id is paired with its secret key, and SigV4 re-signing swaps the session token phantom in `x-amz-security-token` (only while re-signing, only on its pinned hosts).
- **Replaced** with a fresh phantom in every written form (raw, JSON-escaped, percent-encoded); a value already in the vault gets its existing phantom. A `secret_minted` event records name, match and pins, never the value.
- **Fails closed:** if the vault write fails, or more than 16 credentials appear in one response or 200 in an hour, the value is replaced with `[REDACTED_BY_PAROLE]` instead.
- `[responses] vault_minted_secrets = true` by default, `max_scan_bytes = 1048576` (larger bodies pass unscanned). Global policy only.

**What it does not catch:** credentials in SSE streams, WebSocket frames, bodies over the cap or non-UTF-8 bodies; credentials in unrecognised shapes under other field names (`client_secret`, `next_page_token`, `id_token` and ids are deliberately ignored to avoid breaking APIs); credentials from hosts no key is pinned to (they pass through, since there is nothing to pin them to); credentials split across fields. A minted secret is not added to a remote agent's permitted list, so that agent cannot use it. False positives are possible on pinned hosts (a high-entropy `token` field that is not a credential): the agent gets a phantom that the proxy swaps back in credential headers only.

## Taint mode

Following CaMeL (arXiv 2503.18813) and FIDES (arXiv 2505.23643): once the agent has read untrusted content, a prompt injection may be steering it.

- **Taints** (any response with a body, except `HEAD`/`OPTIONS`/`204`/`304`): `GET` of GitHub issues, pull requests, comments, discussions, gists, `/search/issues`, `/notifications` on `api.github.com`, and its `/graphql`; `raw.githubusercontent.com`, `gist.githubusercontent.com`, `gist.github.com`; any `text/html` response; any host no key is pinned to; `[taint] untrusted_reads` rules. `trusted_read_hosts` never taint (default: model APIs and package registries).
- **Escalated once tainted** (Touch ID even with a lease, because the scope includes a per-taint epoch): `DELETE` on a pinned host or with a key; merges (`…/merge`); Stripe refunds, payouts, transfers, charges, payment intents, subscriptions, invoices; `[taint] risky` rules; writes (`risky_methods`, default `POST`/`PUT`/`PATCH`/`DELETE`) to a pinned host; any request carrying a key to a host other than the one the untrusted content came from. `exempt_hosts` (default: the model APIs) are never escalated. Policy denials stay denials.
- **Prompts** read e.g. "POST api.github.com/repos/o/r/issues (after reading an issue from api.github.com/repos/o/r/issues/1)". They coalesce through `prompt_for_scope`: one approval per host's writes or credentialed calls for `approval_ttl_secs` (default 600), one per destructive call for `lease_ttl_secs`; a denial is remembered for 30 seconds.
- **Clears** when the last `parole run` session ends (each session registers its PID with the daemon; dead PIDs are pruned), or with `parole taint clear` (`--agent <name>`, `--all`). The sandboxed agent cannot clear it (the control socket is denied). Taint is per client: all local agents share one state; each remote agent has its own, cleared only by `parole taint clear`.
- `[taint]` is read from the global policy only.

**What it does not catch:** content the agent read before the session or outside the proxy (files in the repository, `git clone` over SSH, package source code fetched from a trusted registry, MCP `stdio` servers' output, the model's own context); low-risk actions it does not escalate (GET requests on the source host, writes to unpinned hosts in `open` egress mode); and anything you approve. All local agents share one taint state, so one agent's read taints the others until the last session ends. It is a heuristic, not an information-flow guarantee.

## Linux

`parole run` (and `parole mcp`) wrap the agent in Bubblewrap with its own mount, network, PID, IPC, UTS and cgroup namespaces, and, with bubblewrap 0.8+, `--disable-userns` so the agent cannot create nested user namespaces.

**Network design.** The agent's network namespace has only a loopback interface. A helper (`parole __sandbox-init`, the same binary) runs first inside the sandbox, listens on `127.0.0.1:<proxy port>` there, and forwards each connection over a Unix socket in a private `0700` temp directory to `parole` outside, which connects it to `paroled` on the host's `127.0.0.1:<proxy port>`. Nothing else leaves: no TCP, UDP, ICMP, DNS, nor the host's abstract Unix sockets (those are per network namespace). It needs no root, no `slirp4netns` and no setuid helper beyond what bubblewrap itself needs.

Landlock was considered and not used: its filesystem rules are allow-lists, so "everything except `~/.parole/vault`" means enumerating and re-granting every sibling path; it cannot stop `connect()` to a pathname Unix socket (the Docker socket); and its network rules (ABI 4, kernel 6.7+) cover TCP `bind`/`connect` by **port only**, so allowing the proxy port would allow that port on every host on the internet, and UDP is not covered at all. A network namespace closes all of that with one flag.

**Requirements.** Linux on x86_64 or aarch64, `bwrap` (0.8+ for `--disable-userns`; older versions work with a warning), and unprivileged user namespaces (mainline since 3.8; on by default in current Debian, Ubuntu, Fedora and Arch; Ubuntu 24.04+ allows them for `bwrap` through its AppArmor profile). Inside Docker the container needs `--security-opt seccomp=unconfined --security-opt systempaths=unconfined` (Docker's default seccomp profile blocks `unshare`/`clone` of user namespaces, and its masked `/proc` paths stop a new `/proc` being mounted), plus `apparmor=unconfined` on hosts running AppArmor; `--privileged` also works. Tested only that way: Docker Desktop's Linux VM (kernel 7.0.14, aarch64), Debian bookworm, bubblewrap 0.8.0, as an unprivileged user.

If `bwrap` is missing or cannot create its namespaces, `parole run` **refuses to start** and says why. `--no-sandbox` runs without one and prints a warning. On any other OS, `parole run` refuses unless `--no-sandbox` is passed.

| The agent cannot… (Linux) | How |
|---|---|
| Read the vault, master key, CA private key or reach the control socket | `vault/` and `run/` are empty `tmpfs` mounts in the sandbox |
| Write the policy, audit log or project `parole.toml` | `~/.parole` and the trusted policy file are read-only bind mounts |
| Read `~/.aws`, `~/.ssh`, `~/.netrc`, shell history and the other credential stores | The same [Hidden paths](#hidden-paths) list as macOS, replaced by an empty `tmpfs` (directories) or `/dev/null` (files); `allow_paths` opts out the same way |
| Reach Docker, Podman, containerd, the SSH agent, D-Bus, or `systemd --user` (`systemd-run --user` would run code outside the sandbox) | Those sockets are replaced by `/dev/null`, and `$XDG_RUNTIME_DIR` (session bus, systemd, rootless Docker/Podman, gpg-agent, keyring) by an empty `tmpfs` |
| Open a direct socket to the internet, resolve DNS, or reach other servers on the host's `localhost` | Own network namespace; only the proxy is forwarded |
| Read `paroled`'s memory or environment, or `ptrace` it | Own PID namespace: host processes are not visible |
| Push keystrokes into your shell with `TIOCSTI` | seccomp filter in the helper returns `EPERM` for `ioctl(TIOCSTI/TIOCLINUX)` |
| Rewrite git hooks/config, editor and agent settings, `.envrc`, venv scripts or shell rc files that exist at launch | Read-only bind mounts, after bind-mounting the project root and the directories above them onto themselves (a mount point cannot be renamed). Paths created later are only reported by the post-session diff |
| Undo the masks | Mounts made by bubblewrap are locked for the agent, which has no capabilities and (bubblewrap 0.8+) cannot create a user namespace to get them |

The environment handling (phantoms override real values, `PAROLE_*` key variables stripped, proxy and CA variables including `NODE_USE_ENV_PROXY`) is the same code as on macOS.

**What does not hold on Linux** (beyond the general list above):

- **Paths that do not exist when `parole run` starts are not masked.** Bubblewrap mounts over existing paths only (creating mount points would create them on your disk). A `~/.aws/credentials` created *outside* the sandbox while the agent runs is readable by it. Seatbelt denies by path and has no such gap.
- **Servers on the host's `localhost` are unreachable**, with or without `--allow-localhost` (so also under `parole claude`): the agent's loopback is its own. Dev servers the agent starts itself work. This is stricter than macOS, and will break workflows that talk to a database or dev server you started outside.
- **The rest of the filesystem is as open as on macOS:** the agent can read and write everything your user can outside the masked and protected paths (browser profiles, other dotfiles, the `parole` binary itself if you installed it somewhere writable). Shell rc files that exist at launch are read-only; one that does not exist yet (say `~/.bash_login`) can be created, and the post-session diff reports it.
- **Pathname sockets not on the list** (for example a custom agent socket outside `$XDG_RUNTIME_DIR`, or `/run/systemd/resolve/io.systemd.Resolve`, which can resolve names and so carry a DNS covert channel) are reachable.
- **Kernel attack surface is larger than Seatbelt's.** The agent runs in a user namespace with the full syscall set apart from the `TIOCSTI` filter. A kernel bug in a namespace-reachable path defeats the sandbox.
- **Not tested on a bare-metal distribution, on x86_64, under SELinux/AppArmor enforcement, or with setuid bubblewrap.** The only test runs so far are the Docker ones described above.

## Remote and container agents

`parole daemon --listen <ip:port>` (or `[remote] listen = "ip:port"` in `<parole_home>/parole.toml`; a project `parole.toml` can never set it) adds a second proxy listener for agents that are **not** in a local Parole sandbox: Docker containers (`parole docker`), VMs, CI runners, other machines. The loopback listener is unchanged and still needs no authentication.

**Setting.** The remote agent runs somewhere Parole does not sandbox. Assume it is fully compromised. It holds its agent token, the phantoms for the secrets it may use, and the CA certificate (public). None of the local-sandbox rows above apply to it: Seatbelt/bubblewrap, the hidden credential files, the blocked sockets and the "no direct socket" guarantee are all properties of `parole run` on this host. What Parole still controls is what happens to the agent's requests **when they go through the proxy**.

**What the token protects.** Every CONNECT and plain-HTTP request on a remote listener must carry `Proxy-Authorization: Basic base64(<agent>:<token>)`; anything else gets `407` (with `Proxy-Authenticate`). Tokens are 256-bit values from the OS CSPRNG, printed once by `parole agents add`; only their SHA-384 hash is kept, in `vault/agent_tokens.json` (`0600`, inside `vault/`, which local sandboxed agents cannot read). Comparison is constant-time and an unknown agent name costs the same as a wrong token. After 10 failures from one IP in 60 seconds, further attempts from that IP get `429` without being checked. Tokens are never logged; the proxy strips `Proxy-Authorization` before forwarding. The daemon refuses to start a remote listener while no agent exists. A CONNECT tunnel is authenticated once, when it is opened; the requests inside it inherit that agent.

| A remote agent with a valid token cannot… | How |
|---|---|
| Use a secret it was not given (`parole agents add ci --secrets A,B`) | Phantoms of other secrets are detected in every encoding the exfiltration scanner knows and refused with `403 parole_secret_not_permitted`; only permitted secrets are injected |
| Use a looser egress mode than the global one | A per-agent `--egress` only tightens (`open` < `touchid` < `allowlist`) |
| Reuse a Touch ID approval given to someone else | Leases are scoped per agent (`agent:<name>|…`), and the prompt starts with `[remote agent '<name>']` |
| Reach the host's loopback, link-local (cloud metadata, `169.254.169.254`) or unspecified addresses through the proxy | Refused by literal address and by DNS resolution (`403 parole_remote_destination_denied`). This keeps it off the unauthenticated loopback listener and other local-only services *via the proxy* |
| Act anonymously | Every audit/wiretap event it causes carries `"agent": "<name>"` (the field is omitted for local clients, so older signed entries still verify) |
| Read a real key | Same as local: injection into credential headers only, on pinned hosts; responses scrubbed of **every** vaulted value, not just its own |

**What an agent holding its token can still do:** everything a local agent can do through the proxy with its permitted secrets: call the pinned APIs, perform any action the L7 policy does not gate, and, in `open` egress mode, send anything to any host. Anyone who obtains the token and can reach the listener has the same power until `parole agents rm`. The token travels in clear text to the listener (plain HTTP proxy protocol, as with Infisical Agent Vault and most forward proxies): treat the network between agent and listener as trusted (a Docker bridge, a VPN, an SSH tunnel), never the open internet.

**Network exposure.** The listener is reachable by everything that can route to its address. `--listen 0.0.0.0:47111` exposes it on every interface and only the token protects it; prefer a bridge or VPN address. The proxy itself is now a network service parsing untrusted input from other machines (hyper's HTTP/1 parser, rustls), which the loopback-only design did not expose.

**Egress bypass.** A proxy only sees traffic that is sent to it. Unless the agent's network has no other route out, a program that ignores `HTTPS_PROXY` talks to the internet directly: no policy, no audit, though also no real keys (it only has phantoms). `parole docker` says which case applies every time it runs:

- **Linux Docker host (default):** the container joins `parole-net`, created with `docker network create --internal`, which has no route off the bridge. paroled's remote listener binds the network's host-side gateway address and `host.docker.internal` is mapped to it, so HTTP(S) through Parole is the only way out. Not covered: the container can still reach the host's address on `parole-net` (any host service listening on it or on `0.0.0.0`) and other containers on `parole-net`. Some Docker versions give internal networks no host-side address; then `parole docker` fails with that explanation rather than running unlocked.
- **`--no-lockdown` (Linux) and Docker Desktop (macOS/Windows):** the container is on the default bridge and **direct egress is not blocked**; `parole docker` prints a warning. On Docker Desktop, `host.docker.internal` reaches every service on the Mac's loopback, **including the unauthenticated loopback listener**: a container that learns a phantom (for example from a mounted project `.env`) can use it there without its agent's secret restrictions, egress override or audit attribution. Treat per-agent restrictions as accounting, not a boundary, on Docker Desktop.
- `parole docker` adds `--cap-drop ALL --security-opt no-new-privileges`, mounts only `ca.crt.pem` and `ca-bundle.pem` read-only, passes the proxy URL (with token) and phantoms through a `0600` `--env-file` that is deleted afterwards (not on the command line, so not in `ps`; `docker inspect` still shows the container's environment to anyone with Docker access), and refuses raw `docker run` flags that would undo this (`--privileged`, `--network`, `--cap-add`, `--security-opt`, `--pid`, mounts of the Docker socket or Parole's home…). That check guards against mistakes, not against you: anyone who can run `docker` can run it directly. Without `--agent`, it creates a temporary agent (`docker-xxxxxxxx`) and removes it when `docker run` returns.

## OAuth grants (`parole oauth`)

**Setting.** `parole oauth login` runs outside the sandbox, in your terminal and browser. It stores the access token as an OAuth secret's value and the refresh token, client secret (if any), issuer, token endpoint and scopes inside the same encrypted vault payload. The agent gets a phantom access token (`oauth_parole_…`). `paroled` refreshes, exchanges and injects; the agent never talks to the authorization server with a real credential.

| The agent cannot… | How |
|---|---|
| Read the refresh token or a real access token | Both live only in `vault/vault.enc` (sandbox-denied) and `paroled`'s memory; the CLI never prints them, the audit log never records them, and refresh tokens, client secrets and narrowed tokens are scrubbed from responses like any vaulted value |
| Use the access token on another host, port or scheme | The phantom is swapped only when the request's scheme, host and port equal the resource's origin; anywhere else the phantom counts as exfiltration (`403 parole_exfiltration_blocked`). `host_overrides` in `parole.toml` cannot widen an OAuth secret's pin |
| Mint new tokens or widen the grant | Refreshes happen in `paroled` and never send `scope`; the refresh token is never injected anywhere |
| Get a broader token than `--max-scope` allows, when the AS supports RFC 8693 | Each request gets a token exchanged down to the limit (cached until it expires). If the exchange fails, the request is refused (`502 parole_oauth_narrowing_failed`) rather than sent with the broader token |
| Call remote MCP tools the stdio firewall would stop | JSON-RPC `tools/call` bodies to a brokered origin go through `mcp.rs` (Gist block, tenant pins, Touch ID on destructive/financial/DDL tools) |
| Forge or hide grant history | Issuance, refresh, use, revocation and failures are signed audit entries (`oauth_issued`, `oauth_refreshed`, `oauth_revoked`, `oauth_error`) |

**Login hardening.** Protected resource metadata whose `resource` does not cover the URL you gave (different origin, or a path that is not a parent) is refused; authorization server metadata whose `issuer` differs from the one used to fetch it is refused (RFC 8414 §3.3); an AS that does not list PKCE `S256` is refused; `state` is 256-bit and compared in constant time; `iss` is checked per RFC 9207 §2.4 (exact string comparison; a missing `iss` is rejected when the AS advertises it) before the code is sent to any token endpoint; authorization servers, token endpoints and resources must be HTTPS (plain HTTP only to loopback). A pre-registered client id is bound to its issuer: if the resource moves to a different AS, login stops instead of sending the old client id there. Metadata requests do not follow redirects.

**What does not hold:**

- **Without token exchange, the agent holds full use of the grant at the resource.** A `--max-scope` limit then only records, per request, that narrowing was not possible. Ask for the smallest scopes at login.
- **The agent's own MCP client can still run its own OAuth flow.** If a remote MCP server answers `401` (for example because the agent sent no phantom), a client such as Claude Code may open a browser login itself and then hold real tokens. Parole cannot stop that from inside the proxy; configure the server with the phantom header (`parole oauth login` prints the snippet) and do not complete logins the agent starts.
- **Bearer tokens only.** DPoP- or mTLS-bound tokens, the device flow, the client-credentials flow, Dynamic Client Registration, `private_key_jwt` client authentication and authorization servers without PKCE S256 are not supported.
- **The loopback redirect is reachable by any local process** for the few seconds of a login. `state`, PKCE and `iss` checking mean a process that races the browser cannot complete the flow with its own code or learn a token, but it could make a login fail.
- **Parole's Client ID Metadata Document lists `http://127.0.0.1/callback` without a port.** RFC 8252 §7.3 says authorization servers must accept any port for loopback redirects; one that does not needs `--port` and a self-hosted document listing that port, or a pre-registered client.

## Remote approver

`[approval] approver = "remote"` (see [docs/remote-approval-spec.md](docs/remote-approval-spec.md)) sends approvals to an HTTPS service instead of showing the macOS prompt. What changes:

- **New trust assumption: the approval service authenticates the human.** Parole cannot tell a person who passed a biometric on a phone from a service that says so. Whoever controls that service (or its token, or the account behind it) can approve anything Parole gates at the levels that use it, from anywhere. With Touch ID the proof is a person at this Mac; here it is the service's word. Pick a service you would trust with that, and set `accepted_methods` if it reports how it verified the human. Parole does not verify device-level proofs (for example a WebAuthn assertion) itself in this version.
- **What Parole checks itself:** the reply must carry the id and the SHA-256 of the exact action (`source`, `action`, `details`, `risk`) Parole sent, and any echoed field must match. A service, proxy or network attacker cannot turn an approval of one question into an approval of another. TLS (https, webpki roots, no redirects) protects the token and the answer in transit; plain `http` is accepted only for loopback hosts.
- **Fail closed:** unreachable, timeout (default 300 s), denial, expiry, non-2xx, oversized or malformed reply, hash or id mismatch, bad config, missing or unreadable credential: blocked. The only way back to a local prompt is the user's own `fallback = "touchid"`, used for "no answer" cases, never after a denial. It is a deliberate hole: with it set, taking the service offline downgrades to Touch ID (not to approval).
- **The token** is a vault secret named in the config, read by `paroled` outside the sandbox and used only for the `Authorization` header; it is not logged, audited, or returned to agents. Only the global `parole.toml` can enable the remote approver or set its URL, credential, timeout or fallback: a trusted project policy cannot redirect approvals to another service or switch the approver. Anyone who can read the vault can read the token and ask the service for approvals as Parole (in the best case the service is limited to creating requests, not answering them: use a token that cannot answer).
- **What leaves the machine:** the action summary, scope key, risk level, and the time. Vaulted values are removed from the text first, but summaries can name hosts, repositories, paths and amounts. They go to the approval service and wherever it forwards them (a push-notification provider, for instance).
- **Social engineering still works.** The human sees one line. A summary that is accurate but too terse, an agent-written summary (`parole_request_approval`), or approval fatigue from many prompts produce approvals nobody read. The `parole_request_approval` tool is rate limited (default 6 per hour, 30 s apart; state persisted across restarts) and refuses summaries that contain a vaulted value or a key-shaped string, but an agent that already holds some other secret can still try to smuggle it in a form the filter does not know. Its `approved` answer is a question's answer, not a grant: Parole's normal gates still apply to what the agent then does.
- **Availability:** a denial-of-service on the service (or a lost phone) blocks every gated action until the timeout. That is the intended failure direction.
- **Where the tool works:** `parole mcp-serve` needs the vault to read the token, so it must run outside `parole run`; inside the sandbox it answers `denied`.

## Testing

```bash
cargo test --release
scripts/attack-suite.sh            # macOS; needs network; OFFLINE=1 to skip internet checks
scripts/attack-suite-linux.sh      # Linux; same, plus CONTROL=1 to rerun every attack with --no-sandbox
```

On Linux, `crates/parole/tests/linux_sandbox.rs` runs the real bubblewrap sandbox from `cargo test` (skipped with a message if namespaces are unavailable; set `PAROLE_REQUIRE_LINUX_SANDBOX=1` to make that a failure). `attack-suite-linux.sh` uses a fake `$HOME` with fake credential files and stand-in Docker, SSH-agent and D-Bus sockets, so it never touches your real ones. Last run, 4 December 2026, in Docker on kernel 7.0.14 (Debian bookworm, bubblewrap 0.8.0): 45 passed, 0 failed (one check skipped because `bwrap` was installed; the missing-`bwrap` refusal was checked separately by removing it). With `CONTROL=1` every attack check failed as expected, which shows each probe detects the hole it tests.

`attack-suite.sh` builds a throwaway vault with fake keys under `/tmp`, sets Touch ID to auto-deny, runs the attacks and the legitimate uses (curl, git, Python, Node fetch, a fake key reaching GitHub) inside `parole run`, and exits with the number of failures. Last run, 4 December 2026 on macOS 26: 37 passed, 0 failed. The checks added since for hidden credential files, shell history, the keychain, autostart locations and `crontab` (they probe only files that exist on the machine running the suite) have not been run in the suite yet; the same behaviour is covered by `crates/parole-core/tests/sandbox_hidden.rs` against a fake home.

## Changes from the first audit (3 December 2026)

Found by probing `parole run` with real tools, all fixed and covered by tests:

- Master key was readable from the Keychain by the sandboxed agent.
- A real key exported in your shell was passed to the agent instead of its phantom.
- The Docker socket was reachable: a container could read the whole vault.
- The SSH agent was reachable.
- `~/.parole/parole.toml`, `audit.jsonl` and the project `parole.toml` were writable by the agent, and any project `parole.toml` replaced the global policy.
- The control socket was reachable (forge signed audit entries, stop the daemon).
- Real values were swapped into any header, the query string and the body.
- Deleting the end of the audit log was not detected.
- Python 3.13+ rejected Parole's certificates (missing Authority Key Identifier), and Node's built-in `fetch` ignored the proxy.
- A home path over 104 bytes, a relative `--home`, or a second vault running at the same time made the daemon fail silently.
