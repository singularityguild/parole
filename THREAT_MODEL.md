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
| Send a phantom to a host it is not pinned to | The proxy refuses it (raw, base64 in three alignments, hex, URL-encoded, HTTP Basic) |
| Plant the real key in data the service keeps | Real values are swapped in **only in credential headers** (`Authorization`, `X-Api-Key`, …). A phantom in another header, the query string or the body is forwarded unchanged. Query/body swapping is opt-in per secret (`[injection]` in `parole.toml`). Before this, an agent could put a phantom in an issue body or commit message on the allowed host, have the real key stored there, and read it back base64-encoded past the scrubber. |
| Read a real key echoed in a response | Responses (including gzip and SSE streams) are scrubbed of real values |
| Do the listed high-risk actions silently | Stripe refunds, deletes, PR merges, SQL `DROP`, AWS IAM writes and similar need Touch ID, which mints a 60-second lease |

## What does not hold

Read these before relying on Parole.

1. **By default (`egress.mode = "open"`), it protects keys, not arbitrary file exfiltration.** Requests carrying no phantom pass through unless you switch to `parole egress mode allowlist` (blocks unknown HTTP/HTTPS hosts) or `parole egress mode touchid` (prompts via Touch ID on new hosts). Even in `allowlist` mode, allowed hosts (e.g. `api.anthropic.com`) and local DNS lookups remain potential covert channels for source code.
2. **Credentials Parole does not hold are only partly hidden.** The sandbox hides the files listed above, but the Keychain stays open because tools the agent needs (Claude Code's own login, for one) live there. A token another tool keeps in the Keychain can still be read and used through the proxy. Browser cookies, other dotfiles and app data are not hidden. Move what you can into Parole.
3. **Allowed actions are still allowed.** With a GitHub phantom pinned to your org, a hijacked agent can still push bad code to that org, open PRs or delete branches the policy does not gate. Touch ID covers the listed high-risk calls (deletes, merges, Stripe refunds, AWS IAM, unfiltered Supabase table writes, and >120/min mutation bursts). Keep tokens narrowly scoped.
4. **The boundary is a same-user sandbox.** `sandbox-exec` is deprecated by Apple (still used by Chrome and Claude Code, but undocumented). The profile is allow-by-default with specific denies, so any local service/Mach port that runs code or reads files for the agent and is not on the block list is an escape. We tested `launchctl bootstrap` (refused), AppleEvents `osascript` (now blocked), and the container engines (blocked). A kernel or Seatbelt bug defeats it. Processes you run **outside** `parole run` can read the vault: Parole does not defend against malware already on your machine.
5. **Linux has its own gaps;** see [Linux](#linux) below.
6. **`parole claude` (and any `parole <tool>` shorthand) allows all localhost ports** so that local dev servers work. A local service on another port that forwards requests is an exit Parole does not see.
7. **The `_paroled` separate-user mode (`parole service`) is not set up by default and has not been tested.**
8. **The post-quantum cryptography addresses a different threat:** someone recording traffic or copying the vault now to decrypt later. The agent is a local same-user process; nothing above depends on post-quantum crypto. Within that scope:
   - Parole offers hybrid `X25519MLKEM768` upstream, but the server decides. GitHub, Stripe, Slack, SendGrid and npm negotiated classical `X25519` when tested on 3 December 2026, so keys sent to them are exposed to harvest-now-decrypt-later. `parole pq report` shows which keys; the defence is short key lifetimes.
   - The key-exchange probe is a separate handshake per host per hour using the proxy's TLS settings; it reports what the server negotiates with Parole, not with other clients, and an on-path attacker could make a probe fail (failed probes never count as post-quantum).
   - The vault (`ML-KEM-1024` + `X25519`) and audit signatures (`ML-DSA-87` + `Ed25519`) are hybrid, so a break of the lattice math alone or of elliptic curves alone is not enough. Older audit entries written before hybrid signing carry `ML-DSA-87` only and are reported as such.
   - Parole uses CNSA 2.0 algorithms but is not a validated FIPS module and makes no CNSA 2.0 compliance claim.
9. **The phantom exfiltration scanner is defence in depth.** Phantoms are worthless off the proxy, so blocking them from leaving mostly stops other, non-secret content of a leaked `.env` and makes the attempt visible in `parole watch`.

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
| Read `~/.aws`, `~/.ssh`, `~/.netrc` and the other credential stores | The same list as macOS (plus `~/.config/containers/auth.json`), replaced by an empty `tmpfs` (directories) or `/dev/null` (files) |
| Reach Docker, Podman, containerd, the SSH agent, D-Bus, or `systemd --user` (`systemd-run --user` would run code outside the sandbox) | Those sockets are replaced by `/dev/null`, and `$XDG_RUNTIME_DIR` (session bus, systemd, rootless Docker/Podman, gpg-agent, keyring) by an empty `tmpfs` |
| Open a direct socket to the internet, resolve DNS, or reach other servers on the host's `localhost` | Own network namespace; only the proxy is forwarded |
| Read `paroled`'s memory or environment, or `ptrace` it | Own PID namespace: host processes are not visible |
| Push keystrokes into your shell with `TIOCSTI` | seccomp filter in the helper returns `EPERM` for `ioctl(TIOCSTI/TIOCLINUX)` |
| Undo the masks | Mounts made by bubblewrap are locked for the agent, which has no capabilities and (bubblewrap 0.8+) cannot create a user namespace to get them |

The environment handling (phantoms override real values, `PAROLE_*` key variables stripped, proxy and CA variables including `NODE_USE_ENV_PROXY`) is the same code as on macOS.

**What does not hold on Linux** (beyond the general list above):

- **Paths that do not exist when `parole run` starts are not masked.** Bubblewrap mounts over existing paths only (creating mount points would create them on your disk). A `~/.aws/credentials` created *outside* the sandbox while the agent runs is readable by it. Seatbelt denies by path and has no such gap.
- **Servers on the host's `localhost` are unreachable**, with or without `--allow-localhost` (so also under `parole claude`): the agent's loopback is its own. Dev servers the agent starts itself work. This is stricter than macOS, and will break workflows that talk to a database or dev server you started outside.
- **The rest of the filesystem is as open as on macOS:** the agent can read and write everything your user can outside the masked paths (browser profiles, other dotfiles, `~/.bashrc`, the `parole` binary itself if you installed it somewhere writable). A planted `~/.bashrc` line runs unsandboxed the next time you open a shell.
- **Pathname sockets not on the list** (for example a custom agent socket outside `$XDG_RUNTIME_DIR`, or `/run/systemd/resolve/io.systemd.Resolve`, which can resolve names and so carry a DNS covert channel) are reachable.
- **Kernel attack surface is larger than Seatbelt's.** The agent runs in a user namespace with the full syscall set apart from the `TIOCSTI` filter. A kernel bug in a namespace-reachable path defeats the sandbox.
- **Not tested on a bare-metal distribution, on x86_64, under SELinux/AppArmor enforcement, or with setuid bubblewrap.** The only test runs so far are the Docker ones described above.

## Testing

```bash
cargo test --release
scripts/attack-suite.sh            # macOS; needs network; OFFLINE=1 to skip internet checks
scripts/attack-suite-linux.sh      # Linux; same, plus CONTROL=1 to rerun every attack with --no-sandbox
```

On Linux, `crates/parole/tests/linux_sandbox.rs` runs the real bubblewrap sandbox from `cargo test` (skipped with a message if namespaces are unavailable; set `PAROLE_REQUIRE_LINUX_SANDBOX=1` to make that a failure). `attack-suite-linux.sh` uses a fake `$HOME` with fake credential files and stand-in Docker, SSH-agent and D-Bus sockets, so it never touches your real ones. Last run, 4 December 2026, in Docker on kernel 7.0.14 (Debian bookworm, bubblewrap 0.8.0): 45 passed, 0 failed (one check skipped because `bwrap` was installed; the missing-`bwrap` refusal was checked separately by removing it). With `CONTROL=1` every attack check failed as expected, which shows each probe detects the hole it tests.

`attack-suite.sh` builds a throwaway vault with fake keys under `/tmp`, sets Touch ID to auto-deny, runs the attacks and the legitimate uses (curl, git, Python, Node fetch, a fake key reaching GitHub) inside `parole run`, and exits with the number of failures. Last run, 4 December 2026 on macOS 26: 37 passed, 0 failed.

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
