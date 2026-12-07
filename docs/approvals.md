# Approval levels, security keys and authenticator codes (beta)

> **Beta.** Authenticator codes have been tested by hand. Security-key support has been tested with a software key only; it fails closed (a fault refuses the approval, never grants it). Please report problems with your key model.

Every action Parole pauses has a **severity**, and you choose what an approval needs at each one.
The default is unchanged from earlier releases: every level uses the macOS prompt (Touch ID, then
Apple Watch, then your login password).

> **Remote approver.** `[approval] approver = "remote"` answers the `local` factor through an HTTPS approval service (for example a phone biometric) instead of the macOS prompt: [remote-approval-spec.md](remote-approval-spec.md).

## Severities

| Severity | Built-in examples (scope prefix) |
|---|---|
| critical | GitHub admin changes (`github:admin:`), AWS IAM writes (`aws:iam:`), package publishes (`publish:`), Stripe payout destinations and webhook endpoints |
| high | Stripe refunds, transfers and payouts over the threshold, deletes (`delete:`, `aws:delete:`, `stripe:delete:`), PR merges, workflow-file changes, destructive / SQL DDL / finance MCP tools, unbounded Supabase writes, unmanaged secrets in outgoing messages (`outbound:`) |
| medium | First push to a GitHub org, writes to an unlisted S3 bucket or Slack channel, unlisted webhooks, your own `touchid` rules, mutation bursts, anything not listed |
| low | A host the agent has not used before (`egress:host:`) |

A combined scope takes its highest part. Taint (`taint:…`) and remote-agent (`agent:…`) wrappers
do not change the severity. `parole approval status --scope github:push:acme` shows the level of
any scope.

## Factors

| Factor | Config name | What it takes |
|---|---|---|
| macOS prompt | `local` | Touch ID, Apple Watch or login password |
| Security key | `security_key` | A touch on an enrolled FIDO2 key (YubiKey, SoloKey, Google Titan…) |
| Authenticator code | `totp` | A 6-digit code from 1Password, Google Authenticator, Authy… typed into a dialog Parole shows |
| No prompt | `none` | Approved and logged (still leased and audited) |

A level can need several factors; all must pass.

```toml
# ~/.parole/parole.toml
[approval]
low      = "local"
medium   = "local"
high     = "security_key"
critical = ["security_key", "local"]

[approval.scopes]        # raise a scope's level (never lower it)
"github:push:" = "high"
```

Restart `paroled` (`parole stop`; the next command starts it) after editing.

## Enrolling

Run these in your own terminal, not inside `parole run`:

```bash
parole approval add-key --name yubikey-5c    # touch the key twice: register, then check
parole approval totp-setup                   # scan the QR code, type one code to confirm
parole approval status                       # levels, enrolled factors, anything missing
parole approval test --level critical        # run the prompts for a level
```

Removing a key or the authenticator (`remove-key`, `totp-remove`) needs the macOS prompt plus
every factor your critical level uses that is still enrolled. If you lose your only key, delete
`~/.parole/vault/approval_factors.json` from your own shell and enrol again.

`parole doctor` warns when a level needs a factor that is not enrolled: actions at that level are
refused until you add one.

## When you're away: the agent keeps working

An approval no longer holds the agent's request until you come back. If nobody answers within
`wait_secs` (10 seconds by default), the request gets **HTTP 423** with an approval id and a
message telling the agent to carry on with other work and retry later. The prompt stays on screen.

- **Approve when you're back.** Parole holds your answer for `retry_window_secs` (30 minutes).
  The agent's retry of the same action, with the same scope and amount, goes through with no
  second prompt. An approval held this way covers one retry, after which the normal lease applies.
- **Refuse it.** Retries of that action get a clear 403 ("the user did not approve") for the same
  window. The agent is told to say so in its summary instead of retrying.
- **The agent can check.** Through its proxy, `GET http://approvals.parole.invalid/` lists its
  pending approvals and `GET /<id>?wait=110` waits for an answer. It is read-only: nothing there
  can approve anything, and each agent sees only its own.
- **Missed the prompt, or the key timed out?** `parole approval pending` lists what's waiting, and
  `parole approval retry <id>` shows the prompt again under the same id.
- **Claude Code: no more "done" while stuck.** Add a Stop hook, and Claude can't end its turn while
  an approval is waiting without being told, once, to finish other work, wait, or say which steps
  are blocked. If you approved something while it was working, it's told to retry now:

  ```json
  { "hooks": { "Stop": [ { "hooks": [ { "type": "command", "command": "parole approval agent-check --hook stop" } ] } ] } }
  ```

  (in `.claude/settings.json`; `parole setup claude` prints it).

The same applies to MCP tool calls checked by `paroled` (`parole mcp`): the client gets a JSON-RPC
error `parole_approval_pending` with the same message.

```toml
[approval]
wait_secs = 10            # 0 = hold the request until you answer (the old behaviour)
retry_window_secs = 1800  # how long a late answer is kept for the agent's retry
```

Both are global settings. A project `parole.toml` can shorten `retry_window_secs` but not lengthen
it, and cannot change `wait_secs`.

## How it holds against the agent

- `paroled` checks every factor, outside the sandbox. The agent's request only names an action;
  it cannot answer the prompt.
- **Security key:** each approval signs a fresh random 32-byte challenge. Parole checks the
  relying party (`parole.sh`), the user-presence flag (a physical touch) and the signature against
  the public key stored at enrolment, and that the key's signature counter moved forward. The
  sandbox denies raw USB HID (`IOHIDLibUserClient`), so the agent cannot talk to the key directly.
- **Authenticator code:** the code goes into a system dialog `paroled` shows, never the agent's
  terminal. Each code is accepted once (codes from the current 30-second step or either neighbour,
  newer than the last one used). The shared secret is stored in `vault/`, which the sandbox
  cannot read.
- Enrolled factors live in `~/.parole/vault/approval_factors.json` (0600). The sandbox can neither
  read nor write it.
- A trusted project `parole.toml` can add factors or raise a scope's severity. It cannot remove
  factors, set a level to `none`, or lower a severity.
- **Late answers** are bound to the exact scope the prompt showed (host, action, and amount or
  target where the rule has one), held in `paroled`'s memory only, and used once. A retry for a
  bigger refund or another repo asks again. Approving later is never broader than approving at
  once. Pending approvals do not survive a `paroled` restart; the agent's retry then just asks
  again.

## Limits

- Security keys and code dialogs are macOS only today, like the macOS prompt. With no logged-in
  desktop (SSH), code dialogs cannot be shown and those approvals are refused.
- Keys are used without a PIN (user presence only). A key that insists on a PIN at registration
  asks for it once during `add-key`.
- With more than one FIDO key plugged in, Parole asks you to leave just one.
