// Approve from your phone: the relay between `parole` on a Mac and the phone page at /approve/.
//
// parole.sh is an UNTRUSTED relay here. Requests arrive sealed (AES-256-GCM) under a key that only
// the Mac and the phone hold; answers are passkey assertions the Mac verifies itself. This Worker
// stores ciphertext, token hashes and a push subscription, sends payload-less Web Push, and passes
// answers along. It cannot read a request or approve one. See docs/approvals.md and THREAT_MODEL.md.
//
// Mac calls:   Authorization: Bearer <pairing id>.<mac token>
// Phone calls: Authorization: Bearer <pairing id>.<phone token>   (derived from K on both ends)
//
//   GET    /api/approve/vapid                 VAPID public key (for PushManager.subscribe)
//   POST   /api/approve/pair                  mac    {phone_token_hash}       start a pairing
//   GET    /api/approve/pair                  mac    -> {status, nonce?, ct?}
//   DELETE /api/approve/pair                  mac    forget pairing + requests
//   POST   /api/approve/req                   mac    {id, nonce, ct, challenge, expires_in}
//   GET    /api/approve/req/<id>              mac    -> {id, status, assertion?}
//   POST   /api/approve/phone/register        phone  {nonce, ct, push?}
//   POST   /api/approve/phone/push            phone  {push}
//   GET    /api/approve/phone/pending         phone  -> {requests: [...]}
//   POST   /api/approve/phone/answer/<id>     phone  {decision, assertion?}
//   POST   /api/approve/phone/unpair          phone

export interface ApproveEnv {
  STATS?: D1Database;
  /** Rate limiters ([[ratelimits]] in wrangler.toml). Missing (local dev): not enforced. */
  APPROVE_RATE?: RateLimit;
  APPROVE_PAIR_RATE?: RateLimit;
  /** VAPID key pair (Worker secrets): public = uncompressed P-256 point, private = 32-byte d, both base64url. */
  VAPID_PUBLIC_KEY?: string;
  VAPID_PRIVATE_KEY?: string;
  VAPID_SUBJECT?: string;
}

const ID_RE = /^[A-Za-z0-9_-]{22}$/;
const TOKEN_RE = /^[A-Za-z0-9_-]{43}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const B64U_RE = /^[A-Za-z0-9_-]*$/;

const MAX_BODY = 16 * 1024;
const MAX_REQ_CT = 8 * 1024; // base64url chars
const MAX_PAIR_CT = 4 * 1024;
const MAX_PENDING = 20;
const WAITING_SECS = 15 * 60;
const PAIRED_SECS = 180 * 24 * 3600;
const MAX_EXPIRES_IN = 3600;
const KEEP_AFTER_EXPIRY = 600;

const PUSH_HOSTS = [
  /^fcm\.googleapis\.com$/,
  /^([a-z0-9-]+\.)*push\.apple\.com$/,
  /^([a-z0-9-]+\.)*push\.services\.mozilla\.com$/,
  /^([a-z0-9-]+\.)*notify\.windows\.com$/,
];

const HEADERS: Record<string, string> = {
  "Content-Type": "application/json",
  "Cache-Control": "no-store",
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
};

function json(obj: unknown, status = 200): Response {
  return new Response(JSON.stringify(obj), { status, headers: HEADERS });
}
const err = (status: number, error: string) => json({ error }, status);
const now = () => Math.floor(Date.now() / 1000);

class HttpError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

async function readJson(request: Request, max = MAX_BODY): Promise<Record<string, unknown>> {
  const declared = Number(request.headers.get("content-length") || "0");
  if (declared > max) throw new HttpError(413, "body too large");
  if (!request.body) throw new HttpError(400, "body required");
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > max) {
      await reader.cancel();
      throw new HttpError(413, "body too large");
    }
    chunks.push(value);
  }
  const buf = new Uint8Array(size);
  let off = 0;
  for (const c of chunks) {
    buf.set(c, off);
    off += c.byteLength;
  }
  let v: unknown;
  try {
    v = JSON.parse(new TextDecoder().decode(buf));
  } catch {
    throw new HttpError(400, "body is not JSON");
  }
  if (!v || typeof v !== "object" || Array.isArray(v)) throw new HttpError(400, "body must be a JSON object");
  return v as Record<string, unknown>;
}

function b64uStr(v: unknown, max: number, what: string, min = 1): string {
  if (typeof v !== "string" || v.length < min || v.length > max || !B64U_RE.test(v)) {
    throw new HttpError(400, `${what} must be base64url (${min}-${max} chars)`);
  }
  return v;
}

function b64uEncode(b: ArrayBuffer | Uint8Array): string {
  const u = b instanceof Uint8Array ? b : new Uint8Array(b);
  let s = "";
  for (const x of u) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64uDecode(s: string): Uint8Array {
  const t = s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4);
  const bin = atob(t);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function sha256Hex(s: string): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)));
  return [...d].map((x) => x.toString(16).padStart(2, "0")).join("");
}

function sameHex(a: string, b: string): boolean {
  const ea = new TextEncoder().encode(a);
  const eb = new TextEncoder().encode(b);
  if (ea.byteLength !== eb.byteLength) return false;
  return crypto.subtle.timingSafeEqual(ea, eb);
}

type Role = "mac" | "phone";

interface PairingRow {
  id: string;
  mac_token_hash: string;
  phone_token_hash: string;
  status: string;
  blob_nonce: string | null;
  blob_ct: string | null;
  push: string | null;
  created_at: number;
  expires_at: number;
}

function bearer(request: Request): { pid: string; token: string } {
  const h = request.headers.get("authorization") || "";
  const m = /^Bearer ([A-Za-z0-9_-]{22})\.([A-Za-z0-9_-]{43})$/.exec(h);
  if (!m) throw new HttpError(401, "missing or malformed bearer token");
  return { pid: m[1], token: m[2] };
}

async function authenticate(db: D1Database, request: Request, role: Role): Promise<PairingRow> {
  const { pid, token } = bearer(request);
  const row = await db.prepare("SELECT * FROM approve_pairings WHERE id = ?1").bind(pid).first<PairingRow>();
  const hash = await sha256Hex(token);
  // Compare even when the row is missing so timing does not reveal which pairing ids exist.
  const want = row ? (role === "mac" ? row.mac_token_hash : row.phone_token_hash) : "0".repeat(64);
  const ok = sameHex(hash, want);
  if (!row || !ok || row.expires_at < now()) throw new HttpError(401, "unknown pairing or wrong token");
  return row;
}

/** Counts the request against the caller's IP and, when given, its pairing. */
async function rateLimit(env: ApproveEnv, request: Request, pairingKey: string | null, limiter?: RateLimit): Promise<void> {
  const l = limiter ?? env.APPROVE_RATE;
  if (!l) return;
  const ip = request.headers.get("cf-connecting-ip") || "unknown";
  const keys = [`ip:${ip}`, ...(pairingKey ? [pairingKey] : [])];
  const outcomes = await Promise.all(keys.map((key) => l.limit({ key })));
  if (outcomes.some((o) => !o.success)) throw new HttpError(429, "too many requests; slow down");
}

function validPush(v: unknown): string | null {
  if (v === null || v === undefined) return null;
  if (typeof v !== "object" || Array.isArray(v)) throw new HttpError(400, "push must be a subscription object");
  const sub = v as { endpoint?: unknown; keys?: unknown };
  if (typeof sub.endpoint !== "string" || sub.endpoint.length > 1024) throw new HttpError(400, "push endpoint missing");
  let u: URL;
  try {
    u = new URL(sub.endpoint);
  } catch {
    throw new HttpError(400, "push endpoint is not a URL");
  }
  // The Worker POSTs to this URL: only real push services, never an arbitrary host.
  if (u.protocol !== "https:" || u.port !== "" || u.username || u.password || !PUSH_HOSTS.some((re) => re.test(u.hostname))) {
    throw new HttpError(400, "push endpoint is not a known push service");
  }
  // No payload is ever sent, so the encryption keys are not needed; keep only the endpoint.
  return JSON.stringify({ endpoint: u.toString() });
}

// ---- Web Push (VAPID, RFC 8292), payload-less ----

async function vapidAuth(env: ApproveEnv, endpoint: string): Promise<string | null> {
  if (!env.VAPID_PUBLIC_KEY || !env.VAPID_PRIVATE_KEY) return null;
  const pub = b64uDecode(env.VAPID_PUBLIC_KEY.trim());
  if (pub.length !== 65 || pub[0] !== 4) return null;
  const key = await crypto.subtle.importKey(
    "jwk",
    { kty: "EC", crv: "P-256", x: b64uEncode(pub.slice(1, 33)), y: b64uEncode(pub.slice(33, 65)), d: env.VAPID_PRIVATE_KEY.trim(), ext: false },
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  );
  const enc = (o: unknown) => b64uEncode(new TextEncoder().encode(JSON.stringify(o)));
  const unsigned = `${enc({ typ: "JWT", alg: "ES256" })}.${enc({
    aud: new URL(endpoint).origin,
    exp: now() + 12 * 3600,
    sub: env.VAPID_SUBJECT || "mailto:support@parole.sh",
  })}`;
  // WebCrypto ECDSA returns r||s (64 bytes), which is exactly the JWS ES256 encoding.
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, new TextEncoder().encode(unsigned));
  return `vapid t=${unsigned}.${b64uEncode(sig)}, k=${env.VAPID_PUBLIC_KEY.trim()}`;
}

async function sendPush(env: ApproveEnv, db: D1Database, pairing: PairingRow): Promise<void> {
  if (!pairing.push) return;
  try {
    const { endpoint } = JSON.parse(pairing.push) as { endpoint: string };
    const auth = await vapidAuth(env, endpoint);
    if (!auth) {
      console.error("approve: VAPID keys are not set; no push sent");
      return;
    }
    const r = await fetch(endpoint, {
      method: "POST",
      headers: { Authorization: auth, TTL: "600", Urgency: "high", "Content-Length": "0" },
      redirect: "manual",
    });
    if (r.status === 404 || r.status === 410) {
      await db.prepare("UPDATE approve_pairings SET push = NULL WHERE id = ?1").bind(pairing.id).run();
    } else if (!r.ok) {
      console.error(`approve: push service answered ${r.status}`);
    }
  } catch (e) {
    console.error("approve: push failed", String(e));
  }
}

// ---- handlers ----

export async function handleApprove(request: Request, url: URL, env: ApproveEnv, ctx: ExecutionContext): Promise<Response> {
  try {
    return await route(request, url, env, ctx);
  } catch (e) {
    if (e instanceof HttpError) return err(e.status, e.message);
    console.error("approve: internal error", String(e));
    return err(500, "internal error");
  }
}

async function route(request: Request, url: URL, env: ApproveEnv, ctx: ExecutionContext): Promise<Response> {
  const path = url.pathname.replace(/^\/api\/approve/, "");
  const m = request.method;

  if (path === "/vapid" && m === "GET") {
    if (!env.VAPID_PUBLIC_KEY) return err(503, "push is not configured");
    return json({ key: env.VAPID_PUBLIC_KEY.trim() });
  }

  const db = env.STATS;
  if (!db) return err(503, "storage is not configured");

  // Mac side
  if (path === "/pair" && m === "POST") return createPairing(request, env, db, ctx);
  if (path === "/pair" && m === "GET") {
    const p = await macAuth(request, env, db);
    if (p.status !== "paired") return json({ status: "waiting" });
    return json({ status: "paired", nonce: p.blob_nonce, ct: p.blob_ct });
  }
  if (path === "/pair" && m === "DELETE") {
    const p = await macAuth(request, env, db);
    await deletePairing(db, p.id);
    return json({ ok: true });
  }
  if (path === "/req" && m === "POST") return createRequest(request, env, db, ctx);
  const reqId = /^\/req\/([A-Za-z0-9_-]{22})$/.exec(path);
  if (reqId && m === "GET") {
    const p = await macAuth(request, env, db);
    const row = await db
      .prepare("SELECT id, status, answer, expires_at FROM approve_requests WHERE pairing_id = ?1 AND id = ?2")
      .bind(p.id, reqId[1])
      .first<{ id: string; status: string; answer: string | null; expires_at: number }>();
    if (!row) return err(404, "no such request");
    const status = row.status === "pending" && row.expires_at <= now() ? "expired" : row.status;
    const out: Record<string, unknown> = { id: row.id, status };
    if (status === "approved" && row.answer) out.assertion = JSON.parse(row.answer);
    return json(out);
  }

  // Phone side
  if (path === "/phone/register" && m === "POST") return registerPhone(request, env, db);
  if (path === "/phone/push" && m === "POST") {
    const p = await phoneAuth(request, env, db);
    const body = await readJson(request, 4096);
    const push = validPush(body.push);
    await db.prepare("UPDATE approve_pairings SET push = ?1 WHERE id = ?2").bind(push, p.id).run();
    return json({ ok: true });
  }
  if (path === "/phone/pending" && m === "GET") {
    const p = await phoneAuth(request, env, db);
    if (p.status !== "paired") return err(409, "not paired yet");
    const rows = await db
      .prepare(
        "SELECT id, nonce, ct, challenge, expires_at FROM approve_requests WHERE pairing_id = ?1 AND status = 'pending' AND expires_at > ?2 ORDER BY created_at LIMIT ?3",
      )
      .bind(p.id, now(), MAX_PENDING)
      .all();
    return json({ requests: rows.results });
  }
  const ans = /^\/phone\/answer\/([A-Za-z0-9_-]{22})$/.exec(path);
  if (ans && m === "POST") return answer(request, env, db, ans[1]);
  if (path === "/phone/unpair" && m === "POST") {
    const p = await phoneAuth(request, env, db);
    await deletePairing(db, p.id);
    return json({ ok: true });
  }
  return err(404, "no such endpoint");
}

async function macAuth(request: Request, env: ApproveEnv, db: D1Database): Promise<PairingRow> {
  const { pid } = bearer(request);
  await rateLimit(env, request, `pair:${pid}`);
  return authenticate(db, request, "mac");
}

async function phoneAuth(request: Request, env: ApproveEnv, db: D1Database): Promise<PairingRow> {
  const { pid } = bearer(request);
  await rateLimit(env, request, `pair:${pid}`);
  return authenticate(db, request, "phone");
}

async function deletePairing(db: D1Database, id: string): Promise<void> {
  await db.batch([
    db.prepare("DELETE FROM approve_requests WHERE pairing_id = ?1").bind(id),
    db.prepare("DELETE FROM approve_pairings WHERE id = ?1").bind(id),
  ]);
}

async function createPairing(request: Request, env: ApproveEnv, db: D1Database, ctx: ExecutionContext): Promise<Response> {
  const { pid, token } = bearer(request);
  await rateLimit(env, request, null, env.APPROVE_PAIR_RATE ?? env.APPROVE_RATE);
  const body = await readJson(request, 1024);
  const phoneHash = body.phone_token_hash;
  if (typeof phoneHash !== "string" || !HEX64_RE.test(phoneHash)) throw new HttpError(400, "phone_token_hash must be 64 hex chars");
  const t = now();
  const res = await db
    .prepare(
      "INSERT OR IGNORE INTO approve_pairings (id, mac_token_hash, phone_token_hash, status, created_at, expires_at) VALUES (?1, ?2, ?3, 'waiting', ?4, ?5)",
    )
    .bind(pid, await sha256Hex(token), phoneHash, t, t + WAITING_SECS)
    .run();
  if (!res.meta.changes) return err(409, "pairing id already in use");
  ctx.waitUntil(cleanup(db));
  return json({ pairing_id: pid, status: "waiting" }, 201);
}

async function registerPhone(request: Request, env: ApproveEnv, db: D1Database): Promise<Response> {
  const p = await phoneAuth(request, env, db);
  const body = await readJson(request, 8192);
  const nonce = b64uStr(body.nonce, 16, "nonce", 16);
  const ct = b64uStr(body.ct, MAX_PAIR_CT, "ct", 24);
  const push = validPush(body.push);
  // Only a waiting pairing can be claimed, once.
  const res = await db
    .prepare(
      "UPDATE approve_pairings SET status = 'paired', blob_nonce = ?1, blob_ct = ?2, push = ?3, expires_at = ?4 WHERE id = ?5 AND status = 'waiting'",
    )
    .bind(nonce, ct, push, now() + PAIRED_SECS, p.id)
    .run();
  if (!res.meta.changes) return err(409, "this pairing is already complete");
  return json({ ok: true });
}

async function createRequest(request: Request, env: ApproveEnv, db: D1Database, ctx: ExecutionContext): Promise<Response> {
  const p = await macAuth(request, env, db);
  if (p.status !== "paired") return err(409, "no phone is paired yet");
  const body = await readJson(request);
  if (typeof body.id !== "string" || !ID_RE.test(body.id)) throw new HttpError(400, "id must be 22 base64url chars");
  const nonce = b64uStr(body.nonce, 16, "nonce", 16);
  const ct = b64uStr(body.ct, MAX_REQ_CT, "ct", 24);
  const challenge = b64uStr(body.challenge, 43, "challenge", 43);
  const expiresIn = Number(body.expires_in);
  if (!Number.isInteger(expiresIn) || expiresIn < 1 || expiresIn > MAX_EXPIRES_IN) {
    throw new HttpError(400, `expires_in must be 1-${MAX_EXPIRES_IN}`);
  }
  const t = now();
  const pending = await db
    .prepare("SELECT COUNT(*) AS n FROM approve_requests WHERE pairing_id = ?1 AND status = 'pending' AND expires_at > ?2")
    .bind(p.id, t)
    .first<{ n: number }>();
  if ((pending?.n ?? 0) >= MAX_PENDING) return err(429, "too many pending requests");
  const res = await db.batch([
    db
      .prepare(
        "INSERT OR IGNORE INTO approve_requests (pairing_id, id, nonce, ct, challenge, status, created_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5, 'pending', ?6, ?7)",
      )
      .bind(p.id, body.id, nonce, ct, challenge, t, t + expiresIn),
    db.prepare("UPDATE approve_pairings SET expires_at = ?1 WHERE id = ?2").bind(t + PAIRED_SECS, p.id),
  ]);
  if (!res[0].meta.changes) return err(409, "request id already in use");
  ctx.waitUntil(sendPush(env, db, p));
  return json({ id: body.id, status: "pending" }, 201);
}

async function answer(request: Request, env: ApproveEnv, db: D1Database, id: string): Promise<Response> {
  const p = await phoneAuth(request, env, db);
  const body = await readJson(request, 12 * 1024);
  let status: "approved" | "denied";
  let stored: string | null = null;
  if (body.decision === "deny") {
    status = "denied";
  } else if (body.decision === "approve") {
    status = "approved";
    const a = body.assertion as Record<string, unknown> | undefined;
    if (!a || typeof a !== "object") throw new HttpError(400, "approve needs a passkey assertion");
    stored = JSON.stringify({
      credential_id: b64uStr(a.credential_id, 1400, "credential_id"),
      authenticator_data: b64uStr(a.authenticator_data, 1400, "authenticator_data", 49),
      client_data_json: b64uStr(a.client_data_json, 4000, "client_data_json"),
      signature: b64uStr(a.signature, 200, "signature"),
    });
  } else {
    throw new HttpError(400, "decision must be approve or deny");
  }
  // First answer wins; nothing changes after expiry.
  const res = await db
    .prepare(
      "UPDATE approve_requests SET status = ?1, answer = ?2 WHERE pairing_id = ?3 AND id = ?4 AND status = 'pending' AND expires_at > ?5",
    )
    .bind(status, stored, p.id, id, now())
    .run();
  if (!res.meta.changes) return err(409, "this request is no longer waiting");
  return json({ ok: true });
}

/** Deletes expired pairings and requests. Called on new pairings and from the cron trigger. */
export async function cleanup(db: D1Database | undefined): Promise<void> {
  if (!db) return;
  const t = now();
  try {
    await db.batch([
      db.prepare("DELETE FROM approve_requests WHERE expires_at < ?1").bind(t - KEEP_AFTER_EXPIRY),
      db.prepare("DELETE FROM approve_requests WHERE pairing_id IN (SELECT id FROM approve_pairings WHERE expires_at < ?1)").bind(t),
      db.prepare("DELETE FROM approve_pairings WHERE expires_at < ?1").bind(t),
    ]);
  } catch (e) {
    console.error("approve: cleanup failed", String(e));
  }
}

/** Headers for the phone page and its service worker. */
export const APPROVE_PAGE_HEADERS: Record<string, string> = {
  "Content-Security-Policy":
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; manifest-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  "Referrer-Policy": "no-referrer",
  "Cross-Origin-Opener-Policy": "same-origin",
  "Permissions-Policy": "publickey-credentials-get=(self), publickey-credentials-create=(self), camera=(), microphone=(), geolocation=()",
  "Cache-Control": "no-cache",
};
