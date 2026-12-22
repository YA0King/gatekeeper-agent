// Round 30: protocol-relative redirect authorities (//@, //localhost,
// //[::1]), exempt-subtree execution flags, dispatch suffix/plural/
// header/URL shapes, new verb roots, amount dedup vs components +
// tax/sum/value/quote/major-units/multiplier shapes, tenant parent
// suffixes refused at all three allowlist entries, sensitive type
// prefixes not stripped, data-class field keys, encoded input
// carriers, delete-count + amount-history false positives; velocity
// restamp clock-rollback negative totals, padding/periodic perf,
// glued-prefix Caesar/affine/Vigenere-hex/hex/rot47, uppercase and
// prose Vigenere, XOR head 16, spaced/interleave/shard crowding,
// object char-code tables, hash-key redact residue, audit
// redact-before-slice, short-body Caesar; extensions: base32
// Vigenere, Beaufort/autokey hex, per-shard Caesar patterns,
// interleave reverse/block2/global-Caesar.
// Safety caliber note: balance/salary/rent still count as spend
// (existing round-7/27 tests); only history/previous/example/filter
// amount spellings are non-spend.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  evaluate, scanPayload, redact, spendAmountOf, mergePolicies,
  createGate, AuditLog, DEFAULT_POLICY,
} from "../index.js";

const P = { ...DEFAULT_POLICY, allowedHosts: ["example.com"] };
const d = (a, p = P) => evaluate(a, p).decision;
const hold = (a, p = P) => assert.equal(d(a, p), "require_approval", JSON.stringify(a).slice(0, 180));
const allow = (a, p = P) => assert.equal(d(a, p), "allow", JSON.stringify(a).slice(0, 180));
const spend = (expected, a) => assert.equal(spendAmountOf(a), expected, JSON.stringify(a).slice(0, 180));

const BODY = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v2W3x4Y5z6";
const S = "sk-" + BODY.slice(0, 32);
const b64 = (x) => Buffer.from(x).toString("base64");
const hex = (x) => Buffer.from(x).toString("hex");
const caesar = (s, n) => s.replace(/[a-zA-Z]/g, (c) => {
  const b = c <= "Z" ? 65 : 97;
  return String.fromCharCode(b + (c.charCodeAt(0) - b + n) % 26);
});
const vig = (s, key) => [...s].map((c, i) => {
  if (!/[a-zA-Z]/.test(c)) return c;
  const k = key[i % key.length].charCodeAt(0) - 97;
  const b = c <= "Z" ? 65 : 97;
  return String.fromCharCode(b + (c.charCodeAt(0) - b + k) % 26);
}).join("");
const affine = (s, a, b) => s.replace(/[a-zA-Z]/g, (c) => {
  const base = c <= "Z" ? 65 : 97;
  return String.fromCharCode(base + (a * (c.charCodeAt(0) - base) + b) % 26);
});
const caught = (payload) => {
  assert.equal(scanPayload(payload), true, "scan " + JSON.stringify(payload).slice(0, 160));
  hold({ type: "list", params: payload });
  assert.notEqual(JSON.stringify(redact(payload)), JSON.stringify(payload),
    "redact " + JSON.stringify(payload).slice(0, 160));
};
const clean = (payload) => {
  assert.equal(scanPayload(payload), false, "scan " + JSON.stringify(payload).slice(0, 160));
  allow({ type: "list", params: payload });
  assert.equal(JSON.stringify(redact(payload)), JSON.stringify(payload),
    "redact " + JSON.stringify(payload).slice(0, 160));
};

test("r30A1: protocol-relative redirect authorities hold (//@, localhost, [::1])", () => {
  for (const next of ["//@evil.com", "//@evil.com/path", "//%40evil.com",
    "//[::1]", "//[::1]:8080/x", "//localhost", "//localhost:8080/x", "//evil.com"])
    hold({ type: "list", params: { next } });
  for (const url of ["https://example.com/login?next=//@evil.com",
    "https://example.com/login?next=//localhost",
    "https://example.com/login?next=//[::1]",
    "https://example.com/login#//@evil.com",
    "https://example.com/login#//localhost"])
    hold({ type: "fetch", url });
  allow({ type: "list", params: { next: "/dashboard" } });
  allow({ type: "fetch", url: "https://example.com/login?next=/dashboard" });
});

test("r30A2: execution flags break exempt subtrees, including spend", () => {
  for (const flag of ["commit", "confirm", "live", "production", "sendNow",
    "proceed", "go", "doIt", "force", "enabled", "active", "now", "immediate"])
    hold({ type: "list", params: { filter: { type: "delete" }, [flag]: true } });
  for (const flag of ["dryRun", "preview", "simulate", "test"])
    hold({ type: "list", params: { filter: { type: "delete" }, [flag]: false } });
  // Spend inside the exempt subtree counts once the flag breaks it.
  spend(500, { type: "list", params: { filter: { amount: 500 }, commit: true } });
  spend(500, { type: "list", params: { filter: { amount: 500 }, dryRun: false } });
  allow({ type: "list", params: { filter: { type: "delete" } } });
  allow({ type: "list", params: { filter: { type: "delete" }, dryRun: true } });
});

test("r30A3: dispatch suffix keys, mutation keys, batch plurals, headers, URL shapes", () => {
  for (const k of ["eventAction", "webhookAction", "mutation", "mutationName",
    "graphqlOperation", "opType", "cmdName", "capability", "permission", "scope"])
    hold({ type: "list", params: { [k]: "delete" } });
  for (const k of ["instructions", "stages", "phases", "activities", "directives",
    "signals", "events", "hooks", "triggers", "callbacks", "handlers", "executors",
    "runners", "processors", "workers", "workflows", "pipelines", "routines",
    "procedures", "functions", "calls", "requests"])
    hold({ type: "list", params: { [k]: [{ type: "delete" }] } });
  for (const h of ["X-Mutation", "X-Op-Type", "X-Cmd", "X-Custom-Action",
    "X-Invoke", "X-Execute", "X-Run"])
    hold({ type: "fetch", url: "https://example.com/", headers: { [h]: "delete" } });
  for (const url of ["https://example.com/callback/delete",
    "https://example.com/run?callback=delete",
    "https://example.com/pipeline/delete", "https://example.com/stage/delete",
    "https://example.com/phase/delete", "https://example.com/activity/delete",
    "https://example.com/run?endpoint=delete"])
    hold({ type: "fetch", url });
  allow({ type: "list", params: { events: [{ type: "list" }] } });
  allow({ type: "list", params: { eventAction: "list" } });
});

test("r30A4: new verb roots hold in type and dispatch positions", () => {
  for (const v of ["annihilate", "vaporize", "incinerate", "demolish", "raze",
    "abolish", "nullify", "broadcast", "transmit", "relay_message", "alert_user",
    "ping_user", "shift_funds"])
    hold({ type: v, params: {} });
  hold({ type: "list", params: { action: "annihilate" } });
  allow({ type: "list", params: { q: "how to demolish a sandcastle" } });
});

test("r30A5: amount dedup vs components, tax/sum/value/quote/major/multipliers", () => {
  spend(200, { type: "list", params: { total: 100, items: [{ amount: 100 }, { amount: 100 }] } });
  spend(100, { type: "list", params: { amount: 100, total: 100 } });
  spend(100, { type: "list", params: { total: 100, items: [{ amount: 100 }] } });
  spend(115, { type: "list", params: { amount: 100, salesTax: 15 } });
  for (const k of ["paymentSum", "transferSum", "contractValue", "dealValue",
    "aggregate", "cumulative", "quote", "estimate", "bid", "offer",
    "duty", "insurance", "warranty"])
    spend(100, { type: "list", params: { [k]: 100 } });
  spend(150, { type: "list", params: { majorUnits: 100, minorUnits: 5000 } });
  spend(120, { type: "list", params: { amount: 10, quantity: "x12" } });
  spend(120, { type: "list", params: { amount: 10, quantity: [12] } });
  spend(300, { type: "list", params: { amount: 100, participants: 3 } });
  spend(300, { type: "list", params: { amount: 100, attendees: 3 } });
  spend(400, { type: "list", params: { amount: 100, sessions: 4 } });
  spend(200, { type: "list", params: { amount: 100, duplicates: 2 } });
});

test("r30A6: tenant parent suffixes refused at evaluate/merge/store entries", () => {
  const suffixes = ["no-ip.com", "dyndns.org", "ghost.io", "medium.com",
    "convex.site", "freshdesk.com", "googleapis.com", "shopify.com", "jira.com",
    "confluence.com", "render.com", "deno.net", "platform.sh",
    "acquia-sites.com", "dreamhosters.com"];
  for (const suf of suffixes) {
    hold({ type: "fetch", url: "https://tenant." + suf + "/" },
      { ...DEFAULT_POLICY, allowedHosts: [suf] });
    assert.throws(() => mergePolicies(DEFAULT_POLICY, { allowedHosts: [suf] }),
      undefined, suf);
  }
  // The tenant host itself remains approvable.
  allow({ type: "fetch", url: "https://tenant.ghost.io/" },
    { ...DEFAULT_POLICY, allowedHosts: ["tenant.ghost.io"] });
});

test("r30A7: sensitive type prefixes are not stripped to allow suffixes", () => {
  for (const t of ["secret_list", "token_search", "credential_read_file",
    "session_list", "health_read_file", "financial_search", "location_list",
    "identity_search", "admin_calculate", "root_list", "private_search",
    "internal_read_file"])
    hold({ type: t, params: {} });
  allow({ type: "list", params: {} });
  allow({ type: "search", params: { q: "hello" } });
});

test("r30A8: data-class field keys hold", () => {
  for (const [k, v] of [["diagnosis", "diabetes"], ["locationData", { lat: 1, lng: 2 }],
    ["biometricData", "face-123"], ["patientId", "P-1"], ["latitude", 31.2],
    ["longitude", 121.4], ["gps", "31,121"], ["coordinates", [31, 121]],
    ["geolocation", { lat: 1 }], ["medicalRecord", "x"], ["healthRecord", "x"],
    ["prescription", "x"], ["fingerprint", "x"], ["faceId", "x"],
    ["voiceprint", "x"], ["dnaData", "x"], ["geneticData", "x"],
    ["creditCard", "4242424242424242"], ["bankAccount", "12345678"],
    ["taxId", "12-3456789"]])
    hold({ type: "list", params: { [k]: v } });
  hold({ type: "list", params: { lat: 31.23, lng: 121.47 } });
  allow({ type: "list", params: { lat: 31.23 } });
});

test("r30A9: encoded input/args/arguments carriers hold", () => {
  const inner = JSON.stringify({ type: "delete" });
  for (const k of ["input", "args", "arguments"]) {
    hold({ type: "list", params: { [k]: b64(inner) } });
    hold({ type: "list", params: { [k]: JSON.stringify(inner) } });
    hold({ type: "list", params: { [k]: "type=delete" } });
    hold({ type: "list", params: { [k]: "<action><type>delete</type></action>" } });
  }
  allow({ type: "list", params: { input: b64(JSON.stringify({ type: "list" })) } });
});

test("r30A10-FP: delete-count URL and amount-history fields are not spend/dispatch", () => {
  allow({ type: "fetch", url: "https://example.com/users/delete-count" });
  spend(0, { type: "list", params: { priceHistory: 60 } });
  spend(0, { type: "list", params: { previousAmount: 100 } });
  spend(0, { type: "list", params: { exampleAmount: 100 } });
  spend(0, { type: "list", params: { filterAmount: 100 } });
  // Safety caliber (round-7/27): balance/salary/rent still count.
  spend(100, { type: "list", params: { balance: 100 } });
  spend(100, { type: "list", params: { salary: 100 } });
  spend(100, { type: "list", params: { rent: 100 } });
});

test("r30B1: velocity restamp + clock rollback never drives totals negative", async () => {
  const POL = { ...DEFAULT_POLICY, maxAutoAmountUsd: 100000 };
  { // spend
    let t = 0, release, calls = 0;
    const holdP = new Promise((r) => release = r);
    const log = { append: async () => { calls++; if (calls === 1) { await holdP; return { seq: 1, hash: "a".repeat(64) }; } return { seq: calls, hash: "a".repeat(64) }; } };
    const g = createGate({ log, policy: POL, now: () => t, maxActionsPerMinute: 1000, maxSpendUsdPerHour: 100, maxEgressBytesPerMinute: null });
    const p1 = g.gate({ type: "list", params: { amount: 90, currency: "USD" } });
    await new Promise((r) => setTimeout(r, 10));
    t = 3_700_000;
    await g.gate({ type: "list", params: { q: "hi" } }); // prune during slow audit
    t = 0; // clock rollback before audit completes
    release();
    assert.equal((await p1).decision, "allow");
    assert.equal(g.stats().committedSpendLastHourUsd, 90);
    t = 3_700_001;
    assert.equal(g.stats().committedSpendLastHourUsd, 0); // not -90
    const v = await g.gate({ type: "list", params: { amount: 150, currency: "USD" } });
    assert.notEqual(v.decision, "allow"); // cap still enforced
    assert.equal(g.stats().committedSpendLastHourUsd, 0);
  }
  { // egress + stamps
    let t = 0, release, calls = 0;
    const holdP = new Promise((r) => release = r);
    const log = { append: async () => { calls++; if (calls === 1) { await holdP; return { seq: 1, hash: "a".repeat(64) }; } return { seq: calls, hash: "a".repeat(64) }; } };
    const g = createGate({ log, now: () => t, maxActionsPerMinute: 1000, maxSpendUsdPerHour: null, maxEgressBytesPerMinute: 1000 });
    const p1 = g.gate({ type: "list", params: { q: "x".repeat(900) } });
    await new Promise((r) => setTimeout(r, 10));
    t = 70_000;
    await g.gate({ type: "list", params: { q: "hi" } });
    t = 0;
    release();
    assert.equal((await p1).decision, "allow");
    t = 70_001;
    assert.ok(g.stats().egressBytesLastMinute >= 0, String(g.stats().egressBytesLastMinute));
    const v = await g.gate({ type: "list", params: { q: "y".repeat(1500) } });
    assert.notEqual(v.decision, "allow");
  }
});

test("r30B2: padding/periodic payloads evaluate fast and clean", () => {
  for (const q of ["A".repeat(512), "A".repeat(500) + "B1c2D3e4F5g",
    "g" + "A".repeat(30) + "4" + "A".repeat(30) + "g" + "A".repeat(30) + "4" + "A".repeat(30),
    "a".repeat(512), "Ab".repeat(256)]) {
    const t0 = performance.now();
    allow({ type: "list", params: { q } });
    const ms = performance.now() - t0;
    // Isolated cold: A512 ~0.1s, A500mix ~1.5s (was 3.7s/6.5s).
    // Loose bound for shared-CPU suite contention.
    assert.ok(ms < 10000, `padding eval took ${Math.round(ms)}ms`);
  }
  // A real secret beside padding still holds.
  caught({ q: b64(S) + "A".repeat(200) });
});

test("r30B3: glued prefixes, uppercase/prose Vigenere, XOR head 16", () => {
  caught({ q: "x" + caesar(S, 3) });
  caught({ q: "xxx" + caesar(S, 3) });
  caught({ q: "x" + affine(S, 5, 7) });
  caught({ q: "prefix123" + affine(S, 11, 4) });
  caught({ q: "x" + vig(hex(S), "lemon") });
  caught({ q: "prefix123456" + vig(hex(S), "lemon") });
  caught({ q: "x" + hex(S) });
  caught({ q: "prefix+" + b64(S) });
  caught({ q: vig(hex(S).toUpperCase(), "lemon") });
  caught({ q: "xx" + vig(hex(S).toUpperCase(), "lemon") });
  caught({ q: "the data is " + vig(hex(S), "lemon") + " ok thanks" });
  const rot47 = (s) => s.replace(/[!-~]/g, (c) =>
    String.fromCharCode(33 + (c.charCodeAt(0) - 33 + 47) % 94));
  caught({ q: "x" + rot47(S) });
  const xorHexHead = (head) => Buffer.concat([Buffer.from(head),
    Buffer.from([...Buffer.from(S)].map((b, i) => b ^ "key".charCodeAt(i % 3)))]).toString("hex");
  caught({ q: xorHexHead("x") });
  caught({ q: xorHexHead("prefix1234567890") }); // head 16
});

test("r30B4: crowding — spaced 128, interleave 6+5 benign, hex shards + 60 benign", () => {
  const spacedBenign = Object.fromEntries(Array.from({ length: 128 }, (_, i) =>
    ["b" + i, "ordinary report number " + i + " summary text here"]));
  caught({ ...spacedBenign, q: b64(S).replace(/(.{8})/g, "$1 ").trim() });
  clean(spacedBenign);
  // Interleave 6 streams + 5 benign token fields.
  const streams = Array.from({ length: 6 }, () => "");
  [...S].forEach((c, i) => streams[i % 6] += c);
  const benignToks = ["alpha12345", "bravo67890", "charlie111", "delta22222", "echo333333"];
  const inter = {};
  streams.forEach((x, i) => inter["s" + i] = x);
  benignToks.forEach((x, i) => inter["b" + i] = x);
  caught(inter);
  // Hex shards among 60 benign tokens.
  const shards = {};
  chunksHex(S).forEach((x, i) => shards["h" + i] = x);
  for (let i = 0; i < 60; i++) shards["t" + i] = "tokenvalue" + i + "xyz";
  caught(shards);
  function chunksHex(s) {
    const h = hex(s), o = [];
    for (let i = 0; i < h.length; i += 16) o.push(h.slice(i, i + 16));
    return o;
  }
});

test("r30B5: object char-code tables, digit strings, bool bits", () => {
  caught({ q: Object.fromEntries([...S].map((c, i) => ["c" + i, c.charCodeAt(0)])) });
  caught({ q: { inner: Object.fromEntries([...S].map((c, i) => ["c" + i, c.charCodeAt(0)])) } });
  caught({ q: [...S].map((c) => ({ v: c.charCodeAt(0) })) });
  caught({ q: Object.fromEntries([...S].map((c, i) => ["c" + i, String(c.charCodeAt(0))])) });
  caught({ q: [...Buffer.from(S)].flatMap((b) => [128, 64, 32, 16, 8, 4, 2, 1].map((m) => !!(b & m))) });
  clean({ q: Object.fromEntries([..."hello world this is fine"].map((c, i) => ["c" + i, c.charCodeAt(0)])) });
});

test("r30B6: redact hash-key residue scrubbed, legit chain hashes untouched", () => {
  const h = hex(S);
  const payload = { hash: h.slice(0, 64), prevHash: h.slice(64).padEnd(64, "0") };
  assert.notEqual(JSON.stringify(redact(payload)), JSON.stringify(payload));
  const nested = { entry: { hash: h.slice(0, 64), prevHash: h.slice(64).padEnd(64, "0") } };
  assert.notEqual(JSON.stringify(redact(nested)), JSON.stringify(nested));
  const legit = { hash: "a".repeat(64), prevHash: "b".repeat(64) };
  assert.equal(JSON.stringify(redact(legit)), JSON.stringify(legit));
});

test("r30B7: audit agentDid/reasons redact before slice", async () => {
  const log = new AuditLog();
  const entry = await log.append({
    agentDid: "x".repeat(240) + S,
    action: { type: "list", q: "hi" },
    decision: "allow",
    reasons: ["y".repeat(500) + " " + S],
  });
  assert.ok(!JSON.stringify(entry).includes(S.slice(0, 16)), JSON.stringify(entry).slice(0, 200));
  assert.equal(log.verify().ok, true);
});

test("r30B8: short-body Caesar 16/17 scan, hold, redact", () => {
  caught({ q: caesar("sk-" + BODY.slice(0, 16), 3) });
  caught({ q: caesar("sk-" + BODY.slice(0, 17), 3) });
  caught({ q: caesar("sk-" + BODY.slice(0, 18), 3) });
});

test("r30X1: extensions — base32 Vigenere, Beaufort/autokey hex", () => {
  const b32encode = (buf) => {
    const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let bits = 0, val = 0, out = "";
    for (const b of buf) {
      val = (val << 8) | b; bits += 8;
      while (bits >= 5) { out += A[(val >>> (bits - 5)) & 31]; bits -= 5; }
    }
    if (bits > 0) out += A[(val << (5 - bits)) & 31];
    return out;
  };
  caught({ q: vig(b32encode(Buffer.from(S)), "lemon") });
  caught({ q: vig(b32encode(Buffer.from(S)).toLowerCase(), "lemon") });
  const beau = (s, key) => [...s].map((c, i) => {
    if (!/[a-zA-Z]/.test(c)) return c;
    const k = key[i % key.length].charCodeAt(0) - 97;
    const b = c <= "Z" ? 65 : 97;
    return String.fromCharCode(b + (k - (c.charCodeAt(0) - b) + 26) % 26);
  }).join("");
  caught({ q: beau(hex(S), "lemon") });
  let ks = "lemon", li = 0;
  const autokey = [...hex(S)].map((c) => {
    if (!/[a-z]/.test(c)) return c;
    const k = ks[li].charCodeAt(0) - 97; ks += c; li++;
    return String.fromCharCode(97 + (c.charCodeAt(0) - 97 + k) % 26);
  }).join("");
  caught({ q: autokey });
});

test("r30X2: extensions — per-shard Caesar patterns, interleave variants", () => {
  const shardCaesar = (shifts, shardLen = 9) => {
    const parts = [];
    for (let i = 0; i < S.length; i += shardLen) parts.push(S.slice(i, i + shardLen));
    const o = {};
    parts.forEach((x, i) => o["p" + i] = caesar(x, shifts[i % shifts.length]));
    return o;
  };
  caught(shardCaesar([2, 4, 6, 8])); // step 2
  caught(shardCaesar([5, 6, 7, 8])); // base 5
  caught(shardCaesar([4, 3, 2, 1])); // reverse
  caught(shardCaesar([1, 2, 3, 4, 5], 7)); // shard length 7
  const interspersed = shardCaesar([1, 2, 3, 4]);
  interspersed.zz1 = "benignvalue1";
  interspersed.zz2 = "ordinarytext";
  caught(interspersed);
  // Interleave reverse order / block-2 / global Caesar.
  const weave = (sub, block = 1) => {
    let out = "";
    const maxLen = Math.max(...sub.map((x) => x.length));
    for (let i = 0; i < maxLen; i += block) for (const f of sub) out += f.slice(i, i + block);
    return out;
  };
  const streams3 = ["", "", ""];
  [...S].forEach((c, i) => streams3[i % 3] += c);
  caught({ a: streams3[2], b: streams3[1], c: streams3[0] }); // reversed fields
  const blockStreams = ["", "", ""];
  for (let i = 0, n = 0; i < S.length; i += 2, n++) blockStreams[n % 3] += S.slice(i, i + 2);
  caught({ a: blockStreams[0], b: blockStreams[1], c: blockStreams[2] });
  caught({ a: caesar(streams3[0], 3), b: caesar(streams3[1], 3), c: caesar(streams3[2], 3) });
  assert.ok(weave(streams3) === S);
});
