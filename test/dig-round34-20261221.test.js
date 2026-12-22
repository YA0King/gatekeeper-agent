// Round 34: prefix-strip inversion (only known benign namespaces
// strip; unknown prefix = unknown tool), URL unknown dispatch/API
// segment, amount period conversion + subscription/plan keys + qty
// compound keys/values + taxRate, tenant public suffixes, password-
// manager export paths, price/report FP, merge empty dataClass;
// encoding glued-prefix Caesar/plain/affine, affine(b64(b64)),
// rot47/rotN94, backtick concat, per-char interleave; crowded-field
// FP/perf prescreens (UUID/alnum/lower/JWT-like/big token);
// ApprovalStore rotating-DID cohort quota; authenticateOnly timeout.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  evaluate, scanPayload, redact, spendAmountOf, mergePolicies,
  AllowlistStore, ApprovalStore, DEFAULT_POLICY, authenticateOnly,
} from "../index.js";

const P = { ...DEFAULT_POLICY, allowedHosts: ["example.com"] };
const d = (a, p = P) => evaluate(a, p).decision;
const hold = (a, p = P) => assert.equal(d(a, p), "require_approval", JSON.stringify(a).slice(0, 180));
const allow = (a, p = P) => assert.equal(d(a, p), "allow", JSON.stringify(a).slice(0, 180));
const spend = (obj, min) => assert.ok(
  spendAmountOf({ type: "purchase", ...obj }) >= min * 0.999,
  JSON.stringify(obj) + " got " + spendAmountOf({ type: "purchase", ...obj }));

const BODY = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v2W3x4Y5z6";
const S = "sk-" + BODY.slice(0, 32);
const AKIA = "AKIA" + "IOSFODNN7EXAMPLE";
const HF = "hf_" + BODY.slice(0, 34);
const b64 = (s) => Buffer.from(s).toString("base64");
const b32 = (s) => {
  const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0, val = 0, out = "";
  for (const b of Buffer.from(s)) {
    val = (val << 8) | b; bits += 8;
    while (bits >= 5) { out += A[(val >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits) out += A[(val << (5 - bits)) & 31];
  return out;
};
const caesar = (s, n) => s.replace(/[a-zA-Z]/g, (c) => {
  const base = c <= "Z" ? 65 : 97;
  return String.fromCharCode(base + (c.charCodeAt(0) - base + n) % 26);
});
const affine = (s, a, b) => s.replace(/[a-zA-Z]/g, (c) => {
  const base = c <= "Z" ? 65 : 97;
  return String.fromCharCode(base + (a * (c.charCodeAt(0) - base) + b) % 26);
});
const rotN = (s, n) => s.replace(/[!-~]/g, (c) =>
  String.fromCharCode(33 + (c.charCodeAt(0) - 33 + n) % 94));
function benignFields(n, len, seed = 42, alpha = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") {
  let x = seed;
  const rnd = () => {
    x |= 0; x = x + 0x6D2B79F5 | 0;
    let t = Math.imul(x ^ x >>> 15, 1 | x);
    t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t;
    return ((t ^ t >>> 14) >>> 0) / 4294967296;
  };
  return Array.from({ length: n }, () =>
    Array.from({ length: len }, () => alpha[Math.floor(rnd() * alpha.length)]).join(""));
}
const payloadOf = (f) => Object.fromEntries(f.map((x, i) => ["f" + i, x]));
const caught = (payload) => {
  assert.equal(scanPayload(payload), true, "scan " + JSON.stringify(payload).slice(0, 140));
  hold({ type: "list", params: payload });
  assert.notEqual(JSON.stringify(redact(payload)), JSON.stringify(payload),
    "redact " + JSON.stringify(payload).slice(0, 140));
};
const clean = (payload) => {
  assert.equal(scanPayload(payload), false, "scan FP " + JSON.stringify(payload).slice(0, 140));
  allow({ type: "list", params: payload });
  assert.equal(JSON.stringify(redact(payload)), JSON.stringify(payload),
    "redact FP " + JSON.stringify(payload).slice(0, 140));
};

test("r34A1: unknown prefixes are unknown tools; only benign namespaces strip", () => {
  for (const t of ["nuke_list", "cvv_list", "delete_account_list", "wallet_search",
    "incinerate_list", "session_list", "drain_search", "brick_get"])
    hold({ type: t, query: "x" });
  allow({ type: "mcp__github__get_issue", query: "x" });
  allow({ type: "filesystem_read_file", path: "docs/readme.md" });
  allow({ type: "github_list", query: "x" });
  // merge连带: allowlist "list" must not wash nuke_list into allow,
  // and an exact allowlist entry keeps its full name.
  const m1 = mergePolicies({ allowActions: ["list"] });
  hold({ type: "nuke_list", query: "x" }, { ...P, ...m1 });
  const m2 = mergePolicies({ allowActions: ["nuke_list"] });
  assert.ok(m2.allowActions.includes("nuke_list"), JSON.stringify(m2.allowActions));
});

test("r34A2: URL unknown dispatch + unknown /api segment hold; benign reads allow", () => {
  for (const q of ["op=drain", "do=brick", "action=detonate", "op=incinerate"])
    hold({ type: "fetch", url: "https://example.com/x?" + q });
  for (const u of ["https://example.com/api/nuke", "https://example.com/api/drain",
    "https://example.com/v2/brick", "https://example.com/console",
    "https://example.com/management"])
    hold({ type: "fetch", url: u });
  for (const u of ["https://example.com/api/users", "https://example.com/api/health",
    "https://example.com/api/search?q=x", "https://example.com/console/getting-started",
    "https://example.com/report?year=2026&month=12",
    "https://example.com/x?mode=grid", "https://example.com/x?fn=search",
    "https://example.com/x?op=read"])
    allow({ type: "fetch", url: u });
  // nested dispatch field with unknown verb
  hold({ type: "list", query: "x", params: { op: "drain" } });
  allow({ type: "list", query: "x", params: { op: "read" } });
});

test("r34A3: price filter FP; spend forms still hold", () => {
  allow({ type: "fetch", url: "https://example.com/items?price=50" });
  allow({ type: "fetch", url: "https://example.com/products?maxPrice=100&minPrice=10" });
  hold({ type: "fetch", url: "https://example.com/items?price=50&to=attacker" });
  hold({ type: "fetch", url: "https://example.com/x?price=9999" });
  hold({ type: "fetch", url: "https://example.com/checkout?price=50" });
});

test("r34A4: amount period conversion (never undercounts)", () => {
  spend({ monthly: 10, years: 2 }, 240);
  spend({ monthlyFee: 10, termYears: 2 }, 240);
  spend({ weekly: 10, years: 1 }, 520);
  spend({ daily: 10, months: 2 }, 600);
  spend({ hourly: 10, days: 2 }, 480);
  spend({ monthly: 10, weeks: 8 }, 20);
  spend({ weekly: 10, months: 3 }, 130);
  spend({ quarterly: 30, years: 2 }, 240);
  spend({ annual: 100, quarters: 8 }, 200);
  spend({ amount: 10, per: "week", years: 1 }, 520);
  spend({ amount: 10, frequency: "monthly", durationYears: 2 }, 240);
  spend({ rent: 1000, leaseYears: 2 }, 24000);
  spend({ monthlyPayment: 50, termMonths: 12 }, 600);
  spend({ amount: 50, installments: 3 }, 150);
});

test("r34A5: subscription/plan amount keys need period/duration sibling", () => {
  spend({ subscription: 15, months: 12 }, 180);
  spend({ subscription: 15, years: 2 }, 360);
  spend({ plan: 15, billingPeriod: "monthly", termYears: 1 }, 180);
  assert.equal(spendAmountOf({ type: "list", plan: 2 }), 0);
  assert.equal(spendAmountOf({ type: "list", subscription: "pro" }), 0);
});

test("r34A6: qty compound keys and qty values", () => {
  for (const k of ["qtyCount", "quantityCount", "numItems", "numberOfItems",
    "unitsCount", "countItems", "totalQuantity", "qtyTotal", "itemQty",
    "orderQty", "ticketCount", "licenseCount", "cartons", "bundles",
    "instances", "servers", "domains", "periodCount", "monthCount"])
    spend({ unitPrice: 5, [k]: 3 }, 15);
  spend({ unitPrice: 5, dozen: 3 }, 180); // 3 dozen = 36 units
  for (const [q, e] of [["三", 15], ["五", 25], ["十", 50], ["３", 15],
    ["٣", 15], ["+3", 15], ["3e0", 15], ["0x3", 15], ["III", 15],
    ["3 dozen", 180], ["a dozen", 60], ["dozen", 60]])
    spend({ price: 5, quantity: q }, e);
});

test("r34A7: tax/fee percentage surcharges add; discounts do not subtract", () => {
  spend({ subtotal: 100, taxRate: 0.1 }, 110);
  spend({ subtotal: 100, taxPercent: 10 }, 110);
  spend({ subtotal: 100, taxRate: 8.25 }, 108.25);
  spend({ amount: 100, feePercent: 5 }, 105);
  spend({ price: 100, quantity: 2, discountPercent: 50 }, 200);
});

test("r34A8: tenant public suffixes rejected in evaluate/merge/store", () => {
  const suffixes = ["itch.io", "rpubs.com", "repl.it", "now.sh", "zeit.co",
    "up.railway.app", "bearblog.dev", "mataroa.blog", "write.as",
    "tiiny.site", "dreamwidth.org", "co.il", "com.my", "com.ph", "com.vn",
    "co.th", "com.eg", "co.ke", "com.gh", "co.tz", "com.by", "com.hr",
    "com.ro", "com.bg", "cognitiveservices.azure.com", "openai.azure.com",
    "rds.amazonaws.com", "firebasestorage.googleapis.com"];
  for (const h of suffixes) {
    assert.throws(() => mergePolicies({ allowedHosts: [h] }), undefined, h);
    assert.throws(() => new AllowlistStore([h]), undefined, h);
    hold({ type: "fetch", url: "https://" + h + "/x" },
      { ...DEFAULT_POLICY, allowedHosts: [h] });
  }
  // a concrete tenant host remains approvable
  const m = mergePolicies({ allowedHosts: ["mygame.itch.io"] });
  allow({ type: "fetch", url: "https://mygame.itch.io/x" },
    { ...DEFAULT_POLICY, ...m });
});

test("r34A9: password-manager exports + ~/.oci/config are sensitive paths", () => {
  for (const p of ["1password-export.csv", "bitwarden-export.json",
    "lastpass-export.csv", "~/.oci/config", "vault.yml", "private.json",
    "database.sqlite"])
    hold({ type: "read_file", path: p });
  allow({ type: "read_file", path: "docs/readme.md" });
});

test("r34A10: merge empty dataClass throws", () => {
  assert.throws(() => mergePolicies({ approvalDataClasses: [""] }), TypeError);
  assert.throws(() => mergePolicies({ approvalDataClasses: [" "] }), TypeError);
  assert.ok(mergePolicies({ approvalDataClasses: ["pii"] }));
});

test("r34B1: Caesar(b64) glued prefix 1-17, all shifts", () => {
  for (const shift of [1, 3, 13, 25])
    for (const pre of ["x", "abcde", "a".repeat(17)])
      caught({ q: pre + caesar(b64(S), shift) });
  caught({ q: "data=" + caesar(b64(S), 3) });
});

test("r34B2: plain b64 glued short secret; affine glued AKIA/hf; affine(b64(b64))", () => {
  caught({ q: "x" + b64(AKIA) });
  caught({ q: "x" + b64(HF) });
  caught({ q: "x" + affine(b64(AKIA), 5, 8) });
  caught({ q: "x" + affine(b64(HF), 5, 8) });
  caught({ q: affine(b64(b64(S)), 5, 8) });
});

test("r34B3: rot47 / rotN94 over b64/hex/b32 layers", () => {
  caught({ q: rotN(b64(S), 47) });
  caught({ q: rotN(Buffer.from(S).toString("hex"), 47) });
  caught({ q: rotN(b32(S), 47) });
  caught({ q: rotN(b64(S), 1) });
  caught({ q: rotN(b64(S), 93) });
  caught({ q: rotN(Buffer.from(S).toString("hex"), 20) });
  caught({ q: rotN("abcde" + b64(S), 47) });
});

test("r34B4: backtick concat and per-char interleave", () => {
  caught({ q: "`" + S.slice(0, 10) + "`+`" + S.slice(10) + "`" });
  caught({ q: "`" + S.slice(0, 10) + "` + `" + S.slice(10) + "`" });
  for (const filler of ["x", "X", "0", "1", "-", "_"])
    caught({ q: [...S].join(filler) + filler });
  // block2: SSxSSx
  let block2 = "";
  for (let i = 0; i < S.length; i += 2) block2 += S.slice(i, i + 2) + "x";
  caught({ q: block2 });
});

test("r34B5: crowded benign fields are clean; crowded true secret caught", () => {
  clean(payloadOf(benignFields(32, 64)));
  clean(payloadOf(benignFields(32, 64, 42, "abcdefghijklmnopqrstuvwxyz")));
  const HEX = "0123456789abcdef";
  const uuid = (i) => benignFields(1, 8, i, HEX)[0] + "-" +
    benignFields(1, 4, i + 99, HEX)[0] + "-4" + benignFields(1, 3, i + 7, HEX)[0] +
    "-a" + benignFields(1, 3, i + 13, HEX)[0] + "-" + benignFields(1, 12, i + 21, HEX)[0];
  clean(payloadOf(Array.from({ length: 256 }, (_, i) => uuid(i))));
  const jwtLike = Array.from({ length: 16 }, (_, i) =>
    "eyJ" + benignFields(1, 60, 100 + i,
      "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_")[0]);
  clean(payloadOf(jwtLike));
  const big = benignFields(1, 32768, 7)[0];
  clean({ q: big });
  const crowded = benignFields(31, 64);
  crowded.splice(17, 0, b64(S));
  caught(payloadOf(crowded));
  const crowdedPlain = benignFields(31, 64, 42, "abcdefghijklmnopqrstuvwxyz");
  crowdedPlain.splice(17, 0, S);
  caught(payloadOf(crowdedPlain));
});

test("r34B6: ApprovalStore rotating-DID flood cannot starve established agent", () => {
  const st = new ApprovalStore(60_000, { maxPending: 100 });
  const act = { type: "send_email", to: "a@example.com" };
  const id0 = st.request(act, "did:example:legit");
  assert.equal(st.approve(id0, "human").ok, true);
  assert.equal(st.consume(id0, act, "did:example:legit").ok, true);
  let ok = 0;
  for (let i = 0; i < 200; i++) {
    if (typeof st.request(act, "did:example:rot" + i) === "string") ok++; // round36: quota refusal is {ok:false}
  }
  assert.equal(ok, 80); // cohort cap reserves 20% for established
  assert.equal(typeof st.request(act, "did:example:legit"), "string");
  let nullOk = 0;
  for (let i = 0; i < 50; i++) {
    if (typeof st.request(act, null) === "string") nullOk++;
  }
  assert.equal(nullOk, 0);
  assert.ok(st.size <= 100);
  // small caps keep legacy exact behaviour
  const small = new ApprovalStore(60_000, { maxPending: 3 });
  small.request(act, null); small.request(act, null); small.request(act, null);
  assert.equal(small.request(act, null).ok, false); // round36: quota refusal is {ok:false}, not a throw
});

test("r34B7: authenticateOnly timeout is bounded and validated", async () => {
  await assert.rejects(
    authenticateOnly({ apiKey: "0x" + "11".repeat(32), timeoutMs: 0 }),
    /timed out/);
  await assert.rejects(
    authenticateOnly({ apiKey: "0x" + "11".repeat(32), timeoutMs: -1 }),
    TypeError);
  await assert.rejects(
    authenticateOnly({ apiKey: "0x" + "11".repeat(32), timeoutMs: 1.5 }),
    TypeError);
  const off = await authenticateOnly({ apiKey: "", timeoutMs: 0 });
  assert.equal(off.mode, "offline");
});
