# Remote approval protocol (v1)

Parole can ask a human through an HTTPS **approval service** instead of the macOS prompt, for
example a phone app that asks for Face ID or a fingerprint. This is the whole contract; any service
that implements it works. Parole is the **requester**, the service authenticates the human.

Turn it on in the global `~/.parole/parole.toml` (a project `parole.toml` cannot):

```toml
[approval]
approver = "remote"            # "touchid" (default) | "remote"

[approval.remote]
url = "https://approvals.example.com/api/approvals"   # https only (http for loopback hosts)
credential = "APPROVER_TOKEN"  # NAME of a secret in Parole's vault, never the token itself
timeout_secs = 300             # default 300; after that the action is blocked
poll_interval_secs = 3
fallback = "none"              # "none" (default) | "touchid": only when NO answer arrived
# accepted_methods = ["passkey"]   # optional: refuse approvals made by any other method
# source = "parole"
# extra_headers = { X-Example = "1" }   # static, non-secret
# mcp_max_per_hour = 6          # parole_request_approval limits
# mcp_min_interval_secs = 30
```

Store the token once: `parole set APPROVER_TOKEN` (it lives in the vault like any other key).
`approver = "remote"` replaces the macOS prompt (the `local` factor in [approvals.md](approvals.md));
any other factor you require (security key, authenticator code) is still asked in addition.

## Requests

All requests carry `Authorization: Bearer <token>` and `Accept: application/json`. Replies are JSON
objects of at most 64 KB. Redirects are not followed.

### Create: `POST <url>`

```json
{"source": "parole", "action": "Delete bucket prod", "details": "scope: aws:delete:s3:prod",
 "risk": "high", "expires_in": 300, "action_hash": "<sha256 hex>"}
```

* `action`: one line, 1-300 characters. What the human is asked to approve. Every vaulted value is
  removed from it before it leaves the machine.
* `details`: extra text shown to the human (also hashed).
* `risk`: `low`, `medium`, `high` or `critical`.
* `expires_in`: seconds Parole will wait; the service should expire the request by then.

Reply `200` or `201`:

```json
{"id": 17, "status": "pending", "action_hash": "<sha256 hex>"}
```

### Poll: `GET <url>/<id>`

```json
{"id": 17, "status": "pending|approved|denied|expired", "action_hash": "<sha256 hex>",
 "method": "passkey"}
```

`method` (optional) says how the human proved presence. Poll until a final status.

## Binding the answer to the action

`action_hash = lowercase_hex(SHA-256(source + "\n" + action + "\n" + details + "\n" + risk))`, over
the exact strings sent (UTF-8, `details` empty string if none).

Every reply (create and each poll) MUST include `id` and `action_hash`. Parole refuses the reply
(and so the action) unless the `id` is the one it was given, the hash equals the one it computed, and
any of `source`, `action`, `details`, `risk` the service echoes are byte-identical to what was sent.
A service must compute the hash itself from what it stored and shows the human, not copy it from
the request, so a tampered or substituted question cannot be answered "approved".

## What counts as approved

Exactly one thing: a well-formed reply with `status == "approved"` that passed every check above
(and `method` in `accepted_methods` when that is set). Everything else blocks the action:

| Situation | Result |
|---|---|
| `denied` | blocked (never retried locally) |
| `expired`, or no final answer within `timeout_secs` | blocked |
| network error, TLS failure, non-2xx, redirect, reply over 64 KB | blocked (a poll may fail twice in a row; the third consecutive failure blocks) |
| not JSON, unknown `status`, missing `id`/`action_hash`, mismatch | blocked immediately |
| URL not https (non-loopback), missing or unreadable credential, bad config | blocked, nothing sent |

Parole never falls back to approving. With `fallback = "touchid"` it asks the macOS prompt instead,
but only after "no answer" outcomes (unreachable, expired, malformed), never after a denial.

## Audit

Each request writes two entries to the signed audit log: `remote_approval_requested` (risk,
`action_hash`, action text) and `remote_approved` or `remote_denied` (outcome, `action_hash`,
method or failure reason). The token is never written anywhere.

## Agent tool

`parole mcp-serve` offers `parole_request_approval(summary, risk)`. It sends the same request (source
`parole`, details say the agent wrote the text) and returns only `approved`, `denied` or `expired`;
every failure is `denied`. It grants nothing by itself (it is a question, not a lease), refuses
summaries containing a vaulted value or a key-shaped string, and is rate limited
(`mcp_max_per_hour`, `mcp_min_interval_secs`, kept in `remote_approval_rate.json` so a restart does
not reset it). It needs the vault, so register `parole mcp-serve` with your agent client outside
`parole run`; inside the sandbox it answers `denied`.

## Implementing a service

Minimum: authenticate the caller by token, store the question, show `action`, `details` and `risk`
to a human who proves presence (biometric, security key…), recompute `action_hash` from what was
shown, and answer polls. A service that records the human's answer should keep a hash-only audit
trail; a service that can sign its answers to the human's device lets future versions of Parole verify
them too (not part of v1).
