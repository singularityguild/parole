// Crypto shared by the phone page (app.js) and tests. Mirrors crates/parole-core/src/phone_approver.rs.
// No DOM here, so it also runs under Node (>= 19, which has WebCrypto as globalThis.crypto).

export const RP_ID = "parole.sh";
export const ORIGIN = "https://parole.sh";
const enc = new TextEncoder();

export function b64uEncode(buf) {
  const u = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let s = "";
  for (const x of u) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function b64uDecode(s) {
  if (typeof s !== "string" || !/^[A-Za-z0-9_-]*$/.test(s)) throw new Error("not base64url");
  const t = s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4);
  const bin = atob(t);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** Parses "<pairing id>.<K>" (the URL fragment). */
export function parsePairingCode(code) {
  const m = /^([A-Za-z0-9_-]{22})\.([A-Za-z0-9_-]{43})$/.exec((code || "").trim().replace(/^#/, ""));
  if (!m) return null;
  const k = b64uDecode(m[2]);
  return k.length === 32 ? { pid: m[1], k } : null;
}

/** HKDF-SHA-256(K, no salt, "parole-approve/v1/phone-token"), base64url: the phone's bearer token. */
export async function derivePhoneToken(kRaw) {
  const ikm = await crypto.subtle.importKey("raw", kRaw, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: enc.encode("parole-approve/v1/phone-token") },
    ikm,
    256,
  );
  return b64uEncode(bits);
}

/** K as a non-extractable AES-GCM key: script on the page can use it but never read it out. */
export function importK(kRaw) {
  return crypto.subtle.importKey("raw", kRaw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

export const pairAad = (pid) => enc.encode(`parole-approve/v1/pair/${pid}`);
export const reqAad = (pid, rid) => enc.encode(`parole-approve/v1/req/${pid}/${rid}`);

export async function seal(key, aad, plaintext) {
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad }, key, plaintext);
  return { nonce: b64uEncode(nonce), ct: b64uEncode(ct) };
}

export async function open(key, aad, nonceB64, ctB64) {
  const nonce = b64uDecode(nonceB64);
  if (nonce.length !== 12) throw new Error("bad nonce");
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce, additionalData: aad }, key, b64uDecode(ctB64));
  return new Uint8Array(pt);
}

const sha256 = async (b) => new Uint8Array(await crypto.subtle.digest("SHA-256", b));

/** SHA-256(request id ‖ SHA-256(plaintext) ‖ r). */
export async function challengeFor(rid, plaintext, r) {
  const id = enc.encode(rid);
  const h = await sha256(plaintext);
  const buf = new Uint8Array(id.length + 32 + r.length);
  buf.set(id, 0);
  buf.set(h, id.length);
  buf.set(r, id.length + 32);
  return sha256(buf);
}

/**
 * Decrypts a pending request from the relay and recomputes its challenge from what was decrypted,
 * so the passkey signs exactly what the phone shows. Throws if the relay tampered with anything.
 */
export async function openRequest(key, pid, row, nowSecs = Math.floor(Date.now() / 1000)) {
  const pt = await open(key, reqAad(pid, row.id), row.nonce, row.ct);
  const req = JSON.parse(new TextDecoder().decode(pt));
  if (req.v !== 1 || req.id !== row.id) throw new Error("request does not match its id");
  for (const f of ["action", "details", "risk"]) if (typeof req[f] !== "string") throw new Error("request is malformed");
  if (!["low", "medium", "high", "critical"].includes(req.risk)) throw new Error("unknown risk");
  const r = b64uDecode(req.nonce);
  if (r.length !== 32) throw new Error("request is malformed");
  const challenge = await challengeFor(row.id, pt, r);
  if (b64uEncode(challenge) !== row.challenge) throw new Error("the relay changed this request's challenge");
  if (typeof req.expires_at !== "number" || req.expires_at <= nowSecs) throw new Error("request has expired");
  return { req, challenge };
}
