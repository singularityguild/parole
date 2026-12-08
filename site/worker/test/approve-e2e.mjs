// End-to-end: real `parole` binary <-> local `wrangler dev` Worker <-> a simulated phone that uses
// the page's own core.js and a WebCrypto P-256 key as its "passkey".
// Nothing here touches ~/.parole or Cloudflare: a temp Parole home and a local Worker.
//
//   cargo build --release
//   cd site/worker
//   npx wrangler d1 migrations apply parole-stats --local --persist-to /tmp/parole-wr
//   npx wrangler dev --local --port 18797 --persist-to /tmp/parole-wr &
//   node test/approve-e2e.mjs "$(git rev-parse --show-toplevel)" http://127.0.0.1:18797
import { spawn } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const [, , wt, relay] = process.argv;
const core = await import(join(wt, "site/public/approve/core.js"));
const bin = join(wt, "target/release/parole");
const home = mkdtempSync(join(process.env.SCRATCH || tmpdir(), "home-"));
const enc = new TextEncoder();

function run(args) {
  const p = spawn(bin, ["--home", home, ...args], { env: { ...process.env, PAROLE_TOUCHID_MODE: "approve" } });
  let out = "";
  p.stdout.on("data", (d) => (out += d));
  p.stderr.on("data", (d) => (out += d));
  const done = new Promise((res) => p.on("exit", (code) => res(code)));
  return { p, done, out: () => out };
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function waitFor(fn, ms = 20000) {
  const t = Date.now();
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() - t > ms) throw new Error("timed out");
    await sleep(200);
  }
}
async function api(method, path, p, body) {
  const r = await fetch(relay + path, {
    method,
    headers: { Authorization: `Bearer ${p.pid}.${p.phoneToken}`, ...(body ? { "Content-Type": "application/json" } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const j = await r.json().catch(() => ({}));
  return { status: r.status, j };
}
function rawToDer(raw) {
  const int = (b) => {
    let i = 0;
    while (i < b.length - 1 && b[i] === 0) i++;
    b = b.slice(i);
    if (b[0] & 0x80) b = Uint8Array.from([0, ...b]);
    return [0x02, b.length, ...b];
  };
  const r = int(raw.slice(0, 32)), s = int(raw.slice(32));
  return Uint8Array.from([0x30, r.length + s.length, ...r, ...s]);
}
const sha256 = async (b) => new Uint8Array(await crypto.subtle.digest("SHA-256", b));

let pass = 0;
const ok = (c, m) => { if (!c) throw new Error("FAIL: " + m); pass++; console.log("ok -", m); };

// 1. pair
const pairProc = run(["approver", "pair", "--relay", relay, "--no-config"]);
const url = await waitFor(() => (pairProc.out().match(/(http\S+\/approve\/#\S+)/) || [])[1]);
const code = core.parsePairingCode(url.split("#")[1]);
ok(code, "pair prints a URL with a pairing code in the fragment");
const phoneToken = await core.derivePhoneToken(code.k);
const key = await core.importK(code.k);
const p = { pid: code.pid, phoneToken };
const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
const spki = new Uint8Array(await crypto.subtle.exportKey("spki", kp.publicKey));
const credId = crypto.getRandomValues(new Uint8Array(16));
const reg = { v: 1, alg: -7, credential_id: core.b64uEncode(credId), public_key: core.b64uEncode(spki) };
const sealed = await core.seal(key, core.pairAad(code.pid), enc.encode(JSON.stringify(reg)));
let r = await api("POST", "/api/approve/phone/register", { pid: code.pid, phoneToken: "x".repeat(43) }, { ...sealed, push: null });
ok(r.status === 401, "wrong phone token is refused");
r = await api("POST", "/api/approve/phone/register", p, { ...sealed, push: { endpoint: "https://evil.example/x" } });
ok(r.status === 400, "push endpoint outside known push services is refused");
r = await api("POST", "/api/approve/phone/register", p, { ...sealed, push: null });
ok(r.status === 200, "phone registers");
r = await api("POST", "/api/approve/phone/register", p, { ...sealed, push: null });
ok(r.status === 409, "pairing can be claimed only once");
ok((await pairProc.done) === 0, "parole approver pair finishes: " + pairProc.out().split("\n").filter((l) => l.includes("paired")).join(" "));

let counter = 0;
async function phoneAnswer(decision, tamper) {
  const rows = await waitFor(async () => {
    const x = await api("GET", "/api/approve/phone/pending", p);
    return x.j.requests && x.j.requests.length ? x.j.requests : null;
  });
  const row = rows[0];
  const { req, challenge } = await core.openRequest(key, code.pid, row);
  if (decision === "deny") return { row, req, res: await api("POST", `/api/approve/phone/answer/${row.id}`, p, { decision: "deny" }) };
  counter++;
  const ch = tamper === "challenge" ? crypto.getRandomValues(new Uint8Array(32)) : challenge;
  const origin = tamper === "origin" ? "https://evil.example" : core.ORIGIN;
  const cdj = enc.encode(JSON.stringify({ type: "webauthn.get", challenge: core.b64uEncode(ch), origin, crossOrigin: false }));
  const ad = new Uint8Array(37);
  ad.set(await sha256(enc.encode(core.RP_ID)), 0);
  ad[32] = tamper === "noUV" ? 0x01 : 0x05;
  new DataView(ad.buffer).setUint32(33, counter);
  const msg = new Uint8Array([...ad, ...(await sha256(cdj))]);
  const sig = rawToDer(new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, kp.privateKey, msg)));
  const assertion = {
    credential_id: core.b64uEncode(credId),
    authenticator_data: core.b64uEncode(ad),
    client_data_json: core.b64uEncode(cdj),
    signature: core.b64uEncode(sig),
  };
  return { row, req, res: await api("POST", `/api/approve/phone/answer/${row.id}`, p, { decision: "approve", assertion }) };
}

// 2. approve
let t = run(["approver", "test"]);
let a = await phoneAnswer("approve");
ok(a.req.action.includes("Test approval"), "phone decrypts the request: " + JSON.stringify(a.req.action));
ok(a.res.status === 200, "phone answer accepted by relay");
ok((await t.done) === 0 && /Approved/.test(t.out()), "Mac verified the passkey assertion: " + t.out().trim().split("\n").pop());
r = await api("POST", `/api/approve/phone/answer/${a.row.id}`, p, { decision: "deny" });
ok(r.status === 409, "an answered request cannot be answered again");

// 3. deny
t = run(["approver", "test"]);
a = await phoneAnswer("deny");
ok((await t.done) === 0 && /Denied/.test(t.out()), "deny reaches the Mac");

// 4. tampered assertions never approve
for (const tamper of ["challenge", "origin", "noUV"]) {
  t = run(["approver", "test"]);
  a = await phoneAnswer("approve", tamper);
  const code = await t.done;
  ok(code !== 0 && /did not verify/.test(t.out()), `tampered (${tamper}) is refused: ` + t.out().trim().split("\n").pop());
}

// 5. relay tampering with the challenge it hands the phone is caught by the phone
t = run(["approver", "test"]);
const rows = await waitFor(async () => (await api("GET", "/api/approve/phone/pending", p)).j.requests?.[0]);
let caught = false;
try { await core.openRequest(key, code.pid, { ...rows, challenge: core.b64uEncode(new Uint8Array(32)) }); } catch (e) { caught = /challenge/.test(e.message); }
ok(caught, "phone refuses a request whose challenge the relay changed");
caught = false;
try { await core.openRequest(key, code.pid, { ...rows, id: "A".repeat(22) }); } catch { caught = true; }
ok(caught, "phone refuses a request moved to another id");
await api("POST", `/api/approve/phone/answer/${rows.id}`, p, { decision: "deny" });
await t.done;

// 6. Mac-side endpoints need the Mac token; phone token is not enough
r = await api("GET", "/api/approve/pair", p);
ok(r.status === 401, "phone token cannot act as the Mac");

// 7. unpair
const u = run(["approver", "unpair"]);
ok((await u.done) === 0, "unpair");
r = await api("GET", "/api/approve/phone/pending", p);
ok(r.status === 401, "relay forgot the pairing");
console.log(`\n${pass} checks passed`);
