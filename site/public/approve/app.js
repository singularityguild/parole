// Parole approvals: the phone side of `parole approver`. parole.sh only relays: requests arrive
// sealed under K (which never leaves this phone and the Mac), and an approval is a passkey
// signature that the Mac checks itself. Request text is shown with textContent only.
import {
  RP_ID, b64uDecode, b64uEncode, derivePhoneToken, importK, openRequest, pairAad, parsePairingCode, seal,
} from "./core.js";

const $ = (id) => document.getElementById(id);
const enc = new TextEncoder();
const POLL_MS = 5000;

// Passkeys are bound to parole.sh and the Mac only accepts assertions made on https://parole.sh.
if (location.hostname === "www.parole.sh") {
  location.replace("https://parole.sh" + location.pathname + location.hash);
}

// ---- storage (IndexedDB; K is kept as a non-extractable CryptoKey) ----
function idb() {
  return new Promise((resolve, reject) => {
    const r = indexedDB.open("parole-approve", 1);
    r.onupgradeneeded = () => r.result.createObjectStore("kv");
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}
async function kv(mode, fn) {
  const db = await idb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction("kv", mode);
    const req = fn(tx.objectStore("kv"));
    tx.oncomplete = () => resolve(req && req.result);
    tx.onerror = () => reject(tx.error);
  });
}
const getPairing = () => kv("readonly", (s) => s.get("pairing"));
const putPairing = (p) => kv("readwrite", (s) => s.put(p, "pairing"));
const delPairing = () => kv("readwrite", (s) => s.delete("pairing"));

// ---- relay ----
async function api(method, path, p, body) {
  const res = await fetch(path, {
    method,
    headers: {
      Authorization: `Bearer ${p.pid}.${p.phoneToken}`,
      ...(body ? { "Content-Type": "application/json" } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
    cache: "no-store",
    credentials: "omit",
    referrerPolicy: "no-referrer",
  });
  let data = {};
  try { data = await res.json(); } catch {}
  if (!res.ok) throw new Error(data.error || `relay answered ${res.status}`);
  return data;
}

// ---- UI helpers ----
function show(...ids) {
  for (const id of ["pair", "paste", "notify", "inbox", "foot"]) $(id).hidden = !ids.includes(id);
}
function say(title, sub) {
  $("title").textContent = title;
  $("sub").textContent = sub;
}
function error(e) {
  const msg = e && e.name === "NotAllowedError" ? "Cancelled, or the passkey prompt timed out." : String((e && e.message) || e);
  $("err").textContent = msg;
  $("err").hidden = false;
}
const clearError = () => ($("err").hidden = true);

const isIOS = /iP(hone|ad|od)/.test(navigator.userAgent) || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
const standalone = matchMedia("(display-mode: standalone)").matches || navigator.standalone === true;
const pushSupported = "serviceWorker" in navigator && "PushManager" in window && "Notification" in window;

// ---- pairing ----
let pendingCode = null; // { pid, k } from the fragment or a pasted code

function offerPairing(code) {
  pendingCode = code;
  say("Pair this phone", "Approvals from your Mac will come here. Nothing about them can be read by parole.sh.");
  $("step-ios").hidden = !(isIOS && !standalone);
  show("pair");
}

async function pair() {
  clearError();
  if (!pendingCode) return;
  if (!window.PublicKeyCredential) throw new Error("This browser does not support passkeys.");
  const { pid, k } = pendingCode;
  const phoneToken = await derivePhoneToken(k);
  const key = await importK(k);
  const cred = await navigator.credentials.create({
    publicKey: {
      rp: { id: RP_ID, name: "Parole" },
      user: { id: crypto.getRandomValues(new Uint8Array(16)), name: "Parole approvals", displayName: "Parole approvals" },
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      authenticatorSelection: { userVerification: "required", residentKey: "preferred" },
      attestation: "none",
      timeout: 120000,
    },
  });
  if (typeof cred.response.getPublicKey !== "function") throw new Error("This browser is too old for Parole approvals.");
  if (cred.response.getPublicKeyAlgorithm() !== -7) throw new Error("The passkey is not ES256.");
  const reg = { v: 1, alg: -7, credential_id: b64uEncode(cred.rawId), public_key: b64uEncode(cred.response.getPublicKey()) };
  const sealed = await seal(key, pairAad(pid), enc.encode(JSON.stringify(reg)));
  const p = { pid, phoneToken, key, credentialId: reg.credential_id, pairedAt: Date.now() };
  await api("POST", "/api/approve/phone/register", p, { ...sealed, push: null });
  await putPairing(p);
  k.fill(0);
  pendingCode = null;
  await main();
}

async function enableNotifications(p) {
  clearError();
  const perm = await Notification.requestPermission();
  if (perm !== "granted") throw new Error("Notifications are off. You can still open this page to approve.");
  const reg = await navigator.serviceWorker.register("/approve/sw.js", { scope: "/approve/" });
  await navigator.serviceWorker.ready;
  const { key } = await fetch("/api/approve/vapid", { cache: "no-store" }).then((r) => r.json());
  let sub = await reg.pushManager.getSubscription();
  if (!sub) sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: b64uDecode(key) });
  await api("POST", "/api/approve/phone/push", p, { push: { endpoint: sub.endpoint } });
  p.push = true;
  await putPairing(p);
  $("notify").hidden = true;
}

// ---- inbox ----
const answered = new Set();

function left(expiresAt) {
  const s = Math.max(0, expiresAt - Math.floor(Date.now() / 1000));
  return s >= 60 ? `${Math.floor(s / 60)} min left` : `${s} s left`;
}

async function refresh(p) {
  let rows;
  try {
    rows = (await api("GET", "/api/approve/phone/pending", p)).requests || [];
  } catch (e) {
    error(e);
    return;
  }
  const list = $("list");
  list.replaceChildren();
  let shown = 0;
  for (const row of rows) {
    if (answered.has(row.id) || !/^[A-Za-z0-9_-]{22}$/.test(row.id)) continue;
    const card = $("card").content.firstElementChild.cloneNode(true);
    try {
      const { req, challenge } = await openRequest(p.key, p.pid, row);
      card.querySelector(".risk").textContent = req.risk;
      card.querySelector(".risk").classList.add(req.risk);
      card.querySelector(".left").textContent = left(req.expires_at);
      card.querySelector(".req-action").textContent = req.action;
      card.querySelector(".req-details").textContent = req.details;
      card.querySelector(".approve").addEventListener("click", () => decide(p, row.id, challenge, card, true).catch(error));
      card.querySelector(".deny").addEventListener("click", () => decide(p, row.id, null, card, false).catch(error));
    } catch (e) {
      // Could not be opened or did not match its challenge: never offered for approval.
      card.querySelector(".risk").textContent = "refused";
      card.querySelector(".req-action").textContent = "A request that failed its integrity check.";
      card.querySelector(".req-details").textContent = String(e.message || e);
      card.querySelector(".approve").remove();
      card.querySelector(".deny").addEventListener("click", () => decide(p, row.id, null, card, false).catch(error));
    }
    list.append(card);
    shown++;
  }
  $("empty").hidden = shown > 0;
}

async function decide(p, id, challenge, card, approve) {
  clearError();
  let body = { decision: "deny" };
  if (approve) {
    const a = await navigator.credentials.get({
      publicKey: {
        challenge,
        rpId: RP_ID,
        allowCredentials: [{ type: "public-key", id: b64uDecode(p.credentialId) }],
        userVerification: "required",
        timeout: 60000,
      },
    });
    body = {
      decision: "approve",
      assertion: {
        credential_id: b64uEncode(a.rawId),
        authenticator_data: b64uEncode(a.response.authenticatorData),
        client_data_json: b64uEncode(a.response.clientDataJSON),
        signature: b64uEncode(a.response.signature),
      },
    };
  }
  await api("POST", `/api/approve/phone/answer/${id}`, p, body);
  answered.add(id);
  card.classList.add("done");
  card.querySelectorAll("button").forEach((b) => b.remove());
  card.querySelector(".left").textContent = approve ? "approved" : "denied";
}

// ---- start ----
let current = null; // the pairing the inbox shows
const tick = () => current && document.visibilityState === "visible" && refresh(current);
setInterval(tick, POLL_MS);
document.addEventListener("visibilitychange", tick);
if ("serviceWorker" in navigator) navigator.serviceWorker.addEventListener("message", tick);

async function main() {
  clearError();
  const frag = location.hash.slice(1);
  if (frag) history.replaceState(null, "", location.pathname); // keep K out of history
  const fromLink = frag ? parsePairingCode(frag) : null;
  const p = await getPairing();
  current = null;

  if (fromLink && (!p || p.pid !== fromLink.pid)) {
    if (p && !confirm("This phone is already paired with a Mac. Replace that pairing?")) return main();
    return offerPairing(fromLink);
  }
  if (!p) {
    say("Parole approvals", "Approve what your coding agent wants to do, from your phone.");
    show("paste");
    return;
  }
  say("Waiting for you", "Requests from your Mac show up here. Approving asks for Face ID, your fingerprint or PIN.");
  $("who").textContent = `Paired ${new Date(p.pairedAt).toLocaleDateString()}`;
  show("inbox", "foot");
  if (pushSupported && Notification.permission !== "granted") $("notify").hidden = false;
  if (pushSupported && Notification.permission === "granted" && !p.push) enableNotifications(p).catch(() => {});
  $("notify-btn").onclick = () => enableNotifications(p).catch(error);
  current = p;
  await tick();
}

$("pair-btn").addEventListener("click", () => pair().catch(error));
$("paste-btn").addEventListener("click", () => {
  const c = parsePairingCode($("code").value);
  if (!c) return error(new Error("That is not a pairing code. Copy everything after # in the link."));
  offerPairing(c);
});
$("copy-code").addEventListener("click", async (e) => {
  if (!pendingCode) return;
  const code = `${pendingCode.pid}.${b64uEncode(pendingCode.k)}`;
  try { await navigator.clipboard.writeText(code); e.target.textContent = "Copied"; } catch { e.target.textContent = "Copy failed"; }
});
$("forget").addEventListener("click", async () => {
  if (!confirm("Forget this Mac? It will need `parole approver pair` again.")) return;
  const p = await getPairing();
  if (p) await api("POST", "/api/approve/phone/unpair", p).catch(() => {});
  await delPairing();
  current = null;
  main().catch(error);
});
window.addEventListener("hashchange", () => main().catch(error));
main().catch(error);
