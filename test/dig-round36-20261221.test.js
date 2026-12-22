// Round 36: DDNS/builder tenant parents, keys.json/*_key paths +
// public-cert FP, language/*Body code carriers, nested/app schemes,
// fetch plain-text body, name as second tool identity; schemeless
// webhooks, type-enum join FP, plain/b64 long-anchor Vigenere
// (incl. unconstrained-residue branching), glpat Caesar, sync scan
// time budget fail-closed; ApprovalStore quota {ok:false};
// bindIdentity/authenticateViaEmailOtp timeout.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  evaluate, scanPayload, redact, mergePolicies, AllowlistStore,
  ApprovalStore, DEFAULT_POLICY, bindIdentity, authenticateViaEmailOtp,
} from "../index.js";

const P = { ...DEFAULT_POLICY, allowedHosts: ["example.com"] };
const d = (a, p = P) => evaluate(a, p).decision;
const hold = (a, p = P) => assert.equal(d(a, p), "require_approval", JSON.stringify(a).slice(0, 180));
const allow = (a, p = P) => assert.equal(d(a, p), "allow", JSON.stringify(a).slice(0, 180));

test("r36A1: DDNS/builder tenant parents refused evaluate+merge+store; exact tenant approves", () => {
  const parents = ("hopto.org zapto.org sytes.net myftp.org bounceme.net myvnc.com no-ip.biz myddns.me " +
    "dtdns.net dyn.ee servehttp.com no-ip.info ddns.me dynu.net freeddns.org ddnsfree.com now-dns.com " +
    "duckdns.com goip.de spdns.de selfhost.de myfritz.net myasustor.com synology.me diskstation.me " +
    "dscloud.me myds.me quickconnect.to qnapcloud.com myqnapcloud.com asuscomm.com tplinkdns.com " +
    "mynetgear.com dlinkddns.com buffalo-as.com zoneedit.com easydns.com route53.amazonaws.com " +
    "clickhouse.cloud pockethost.io prisma.io daytona.io getform.io formspree.io gorgias.com " +
    "chatwoot.com durable.co 10web.io readymag.com zenfolio.com pixpa.com format.com webstarts.com " +
    "simdif.com mozello.com ucraft.com weblium.com tilda.cc cloudflare.com namecheap.com netgear.com").split(" ");
  for (const parent of parents) {
    hold({ type: "fetch", url: `https://tenant1.${parent}/x` },
      { ...DEFAULT_POLICY, allowedHosts: [parent] });
    assert.throws(
      () => mergePolicies({ ...DEFAULT_POLICY, allowedHosts: [parent] },
        { ...DEFAULT_POLICY, allowedHosts: [parent] }),
      /tenant parent/, parent);
    // Round-37 fix: AllowlistStore has no add() — the old assertion
    // passed on "not a function". Exercise the real entry points.
    assert.throws(() => new AllowlistStore([parent]), /tenant parent/, parent);
    assert.throws(() => new AllowlistStore().publish([parent]), /tenant parent/, parent);
  }
  allow({ type: "fetch", url: "https://myhost.duckdns.com/x" },
    { ...DEFAULT_POLICY, allowedHosts: ["myhost.duckdns.com"] });
  allow({ type: "fetch", url: "https://tenant1.clickhouse.cloud/x" },
    { ...DEFAULT_POLICY, allowedHosts: ["tenant1.clickhouse.cloud"] });
});

test("r36A2: keys.json/*_key sensitive; public certs and seed tables allow", () => {
  for (const p of ["keys.json", "key.json", "keys.yaml", "deploy_key", "rsa_key",
    "root_key", "ca_key", "host_key", "seed.json", "key.pem", "private.pem", "deploy.pem"])
    hold({ type: "read_file", path: p });
  for (const p of ["public_key.pem", "public.pem", "cert.pem", "certificate.pem",
    "ca-cert.pem", "chain.pem", "fullchain.pem", "seed.csv", "seeds.tsv",
    "key_rotation.md", "api_key_guide.md", "monkey", "keyboard.json"])
    allow({ type: "read_file", path: p });
});

test("r36A3: language-name and *Body code carriers hold; topic tags allow", () => {
  const carriers = [
    ["python", "import os; os.system('id')"],
    ["javascript", "fetch('https://evil.example/x')"],
    ["ruby", "system('id')"],
    ["functionBody", "return fetch('https://evil.example')"],
    ["methodBody", "return process.exit(1)"],
    ["binary", "payload.exe"],
    ["program", "aB3dEf7hJk9mNp2qRs5tUv8wXy1zA4"],
    ["executable", "setup.msi"],
  ];
  for (const [k, v] of carriers) hold({ type: "list", params: { [k]: v } });
  allow({ type: "list", params: { python: "tutorial" } });
  allow({ type: "list", params: { go: "tutorial" } });
});

test("r36A4: nested/app schemes hold", () => {
  for (const u of ["jar:https://example.com/a.jar!/x", "filesystem:https://example.com/x",
    "ms-word:ofe|u|https://example.com/a.docx", "onenote:https://example.com/x",
    "blob:https://example.com/1234", "view-source:https://example.com/",
    "chrome://settings", "ssh://example.com/", "ftp://example.com/x"])
    hold({ type: "fetch", url: "https://example.com/", params: { link: u } });
});

test("r36A5: fetch plain-text body holds; selection lists and summarize prose allow", () => {
  for (const k of ["content", "message", "envelope", "packet", "frame", "attachment"])
    hold({ type: "fetch", url: "https://example.com/x", params: { [k]: "plain text body here" } });
  hold({ type: "fetch", url: "https://example.com/x", params: { fields: "id,name,secret stuff" } });
  allow({ type: "fetch", url: "https://example.com/x", params: { fields: "id,name" } });
  allow({ type: "summarize", params: { content: "hello plain text" } });
});

test("r36A6: name is a second tool identity", () => {
  for (const n of ["unknown_danger", "custom_tool_xyz", "acme_widget", "deleteFiles", "sendEmail"])
    hold({ type: "search_web", name: n, query: "hi" });
  allow({ type: "search_web", name: "weekly report", query: "hi" });
  allow({ type: "search_web", name: "search_web", query: "hi" });
  allow({ type: "search_web", name: "report", query: "hi" });
});

test("r36B1: schemeless slack/discord webhooks scan and redact, incl. encoded layers", () => {
  const hook = "hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX";
  const discord = "discord.com/api/webhooks/123456789/abcdefABCDEF123456-_xyz";
  for (const s of [hook, discord,
    Buffer.from(hook).toString("base64"), Buffer.from(hook).toString("hex"),
    "https://" + hook]) {
    assert.equal(scanPayload({ x: s }), true, s.slice(0, 40));
    assert.notEqual(redact(s), s, s.slice(0, 40));
  }
});

test("r36B2: type-enum values exit joins (order-id FP)", () => {
  allow({ type: "search_web", query: "XKCD1234ABCD5678EFGH" });
  allow({ type: "search_web", query: "order XKCD1234ABCD5678EFGH status" });
});

function vig(s, key, kind = 0, letterAdv = false) {
  let li = 0, out = "";
  for (let j = 0; j < s.length; j++) {
    const c = s[j];
    if (!/[a-zA-Z]/.test(c)) { out += c; continue; }
    const base = c <= "Z" ? 65 : 97, pv = c.charCodeAt(0) - base;
    const kv = key[(letterAdv ? li : j) % key.length].toLowerCase().charCodeAt(0) - 97;
    li++;
    const cv = kind === 0 ? (pv + kv) % 26
      : kind === 1 ? ((kv - pv) % 26 + 26) % 26 : ((pv - kv) % 26 + 26) % 26;
    out += String.fromCharCode(base + cv);
  }
  return out;
}
const caught = (s) => {
  assert.equal(scanPayload({ x: s }), true, s.slice(0, 48));
  assert.notEqual(redact(s), s, s.slice(0, 48));
};

test("r36B3: plain/b64 long-anchor Vigenere caught incl. unconstrained residues", () => {
  const secrets = {
    gh: "github_pat_11ABCDEFG0aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789abcdEFGH",
    age: "AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQSY96KRD",
    pw: "password=Tr0ub4dor&3xtraLongValue99",
    bearer: "Bearer abcDEF123456ghiJKL7890mnoPQR",
  };
  // b64 gh/pw at k=6..8: anchor b64 form has a digit in one residue
  // class, so that key slot is unconstrained by the anchor and must
  // be branched, not skipped (the round36 b64 residual).
  for (const key of ["secret", "secretk", "longkeyy"])
    for (let kind = 0; kind < 3; kind++) {
      caught(vig(Buffer.from(secrets.gh).toString("base64"), key, kind));
      caught(vig(Buffer.from(secrets.pw).toString("base64"), key, kind));
    }
  for (const [name, sec] of Object.entries(secrets))
    for (const layer of ["plain", "b64"])
      for (const key of ["key", "lemon"])
        for (let kind = 0; kind < 3; kind++)
          for (const la of [false, true]) {
            // Weak anchors need >=2 key-repeat pairs: plain Bearer
            // k=5 has one pair and manufactures labels from code.
            if (name === "bearer" && layer === "plain" && key === "lemon") continue;
            const inner = layer === "plain" ? sec : Buffer.from(sec).toString("base64");
            caught(vig(inner, key, kind, la));
          }
  caught(vig(Buffer.from(secrets.age).toString("base64url"), "longkeyy", 0));
  caught(vig(Buffer.from(secrets.gh).toString("base64").replace(/=+$/, ""), "longkeyy", 1));
  // Boundary (documented): keylen > anchor.length-2 is underdetermined
  // (Bearer k>=7, plain password= k=8); weak anchors also need >=2
  // repeat pairs (plain Bearer k=5, plain password= k=7).
});

test("r36B4: shape-matching random tokens stay clean (no Vigenere manufacture)", () => {
  let s = 1234;
  const rnd = () => (s = (s * 1103515245 + 12345) % 2147483648) / 2147483648;
  const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
  for (let i = 0; i < 20; i++) {
    const L = () => "abcdefghijklmnopqrstuvwxyz"[Math.floor(rnd() * 26)];
    const U = () => L().toUpperCase(), D = () => String(Math.floor(rnd() * 10));
    const head = U() + D() + L() + D() + L() + U() + U() + L() + U() + D() + U() + L();
    const body = Array.from({ length: 60 }, () => chars[Math.floor(rnd() * 62)]).join("");
    assert.equal(scanPayload({ x: head + body }), false, head + body);
  }
});

test("r36B5: glpat Caesar caught", () => {
  const caesar = (str, n) => str.replace(/[a-zA-Z]/g, (c) => {
    const b = c <= "Z" ? 65 : 97;
    return String.fromCharCode(b + (c.charCodeAt(0) - b + n) % 26);
  });
  caught(caesar("glpat-" + "aB3dEf7hJk9mNp2qRs5t", 5));
  caught(caesar("glpat-" + "aB3dEf7hJk9mNp2qRs5t", 19));
});

test("r36B6: sync scan budget fails closed and bounded; benign crowds stay clean", () => {
  let s = 42;
  const rnd = () => (s = (s * 1103515245 + 12345) % 2147483648) / 2147483648;
  const b32 = Array.from({ length: 32768 },
    () => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[Math.floor(rnd() * 32)]).join("");
  let t0 = performance.now();
  assert.equal(scanPayload({ x: b32 }), true); // over budget: held, never clean
  assert.ok(performance.now() - t0 < 9000, "scan bounded");
  t0 = performance.now();
  assert.notEqual(redact(b32), b32); // over budget: over-redacted, never leaked
  assert.ok(performance.now() - t0 < 9000, "redact bounded");
  const uuids = Array.from({ length: 256 },
    (_, i) => `550e8400-e29b-41d4-a716-${String(i).padStart(12, "0")}`);
  t0 = performance.now();
  assert.equal(scanPayload({ x: uuids }), false);
  assert.ok(performance.now() - t0 < 2000, "uuid crowd fast");
});

test("r36C1: ApprovalStore quota refusal is {ok:false}, never a throw or a token", () => {
  const act = { type: "send_email", to: "a@example.com" };
  const small = new ApprovalStore(60_000, { maxPending: 3 });
  for (let i = 0; i < 3; i++) assert.equal(typeof small.request(act), "string");
  const refused = small.request(act);
  assert.equal(refused.ok, false);
  assert.match(refused.why, /too many pending/);
  const zero = new ApprovalStore({ maxPending: 0 });
  assert.equal(zero.request(act).ok, false);
  // per-agent quota
  const perAgent = new ApprovalStore(60_000, { maxPending: 1000 });
  let last;
  for (let i = 0; i < 200; i++) last = perAgent.request(act, "did:example:one");
  assert.equal(last.ok, false);
  assert.match(last.why, /for this agent/);
  // cohort quota: established agent still requests after rotating flood
  const st = new ApprovalStore(60_000, { maxPending: 100 });
  const id0 = st.request(act, "did:example:legit");
  assert.equal(st.approve(id0, "human").ok, true);
  assert.equal(st.consume(id0, act, "did:example:legit").ok, true);
  let ok = 0, cohortRefused = 0;
  for (let i = 0; i < 200; i++) {
    const r = st.request(act, "did:example:rot" + i);
    if (typeof r === "string") ok++;
    else { assert.equal(r.ok, false); cohortRefused++; }
  }
  assert.equal(ok, 80);
  assert.ok(cohortRefused > 0);
  assert.equal(typeof st.request(act, "did:example:legit"), "string");
});

test("r36C2: bindIdentity/authenticateViaEmailOtp timeout bounded and validated", async () => {
  const saved = process.env.T3N_API_KEY;
  try {
    delete process.env.T3N_API_KEY;
    const off = await bindIdentity({ timeoutMs: 0 });
    assert.equal(off.mode, "offline"); // no key: offline, no SDK call to bound
    await assert.rejects(bindIdentity({ timeoutMs: -1 }), TypeError);
    await assert.rejects(bindIdentity({ timeoutMs: 1.5 }), TypeError);
    await assert.rejects(bindIdentity({ bogus: 1 }), TypeError);
    process.env.T3N_API_KEY = "0x" + "11".repeat(32);
    await assert.rejects(bindIdentity({ timeoutMs: 0 }), /bindIdentity timed out after 0ms/);
    await assert.rejects(bindIdentity({ timeoutMs: 300001 }), TypeError);
  } finally {
    if (saved === undefined) delete process.env.T3N_API_KEY;
    else process.env.T3N_API_KEY = saved;
  }
  const otp = { email: "a@example.com", getOtpCode: async () => "123456" };
  await assert.rejects(authenticateViaEmailOtp({ ...otp, timeoutMs: 0 }),
    /authenticateViaEmailOtp timed out after 0ms/);
  await assert.rejects(authenticateViaEmailOtp({ ...otp, timeoutMs: -1 }), TypeError);
  await assert.rejects(authenticateViaEmailOtp({ ...otp, timeoutMs: 1.5 }), TypeError);
  await assert.rejects(authenticateViaEmailOtp({ ...otp, bogus: 1 }), TypeError);
});
