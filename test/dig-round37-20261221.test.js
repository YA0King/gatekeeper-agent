// Round 37: allowlist ancestor/regional intermediate layers must not
// match across a tenant parent + 30 tenant parents; amount nouns
// (payableNow/bond/prize...), quantity multipliers (shares/tokens...),
// bare numeric arrays (items/orders...); geth keystore / solana id /
// *-key.json sensitive paths; URL id-terminal + fragment verbs;
// search PII (DOB/address/passport/GPS); fetch Origin/Referer/
// Content-*/Transfer-Encoding/Expect headers + egress UTF-8 bytes;
// *Value/budget FP. Perf/FP: crowded 32x64 pure-token scan budget,
// ApprovalStore/Audit DID length caps, audit touch single verify,
// price-list/ORCID FP, recordSpend bucket merge.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, utimesSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  evaluate, scanPayload, redact, mergePolicies, AllowlistStore,
  ApprovalStore, AuditLog, createGate, spendAmountOf, DEFAULT_POLICY,
} from "../index.js";

const P = { ...DEFAULT_POLICY, allowedHosts: ["example.com"] };
const d = (a, p = P) => evaluate(a, p).decision;
const hold = (a, p = P) => assert.equal(d(a, p), "require_approval", JSON.stringify(a).slice(0, 180));
const allow = (a, p = P) => assert.equal(d(a, p), "allow", JSON.stringify(a).slice(0, 180));

test("r37A1: ancestor/regional layers do not approve across tenant parents; 30 tenant parents refused", () => {
  const ancestors = [
    ["accounts.dev", "tenant1.clerk.accounts.dev"],
    ["azure.net", "tenant1.vault.azure.net"],
    ["eu.pythonanywhere.com", "tenant1.eu.pythonanywhere.com"],
    ["firebasedatabase.app", "proj-default-rtdb.firebaseio.com"],
    ["firebasedatabase.app", "proj-default-rtdb.us-central1.firebasedatabase.app"],
    ["us-central1.firebasedatabase.app", "proj-default-rtdb.us-central1.firebasedatabase.app"],
    ["ingest.sentry.io", "o123.ingest.sentry.io"],
    ["live.dynatrace.com", "tenant1.live.dynatrace.com"],
    ["saas.appdynamics.com", "tenant1.saas.appdynamics.com"],
    ["aws.neon.tech", "ep-abc.us-east-2.aws.neon.tech"],
    ["us-east-2.aws.neon.tech", "ep-abc.us-east-2.aws.neon.tech"],
    ["redislabs.com", "redis-123.cloud.redislabs.com"],
    ["cloud.redislabs.com", "redis-123.cloud.redislabs.com"],
    ["elastic-cloud.com", "dep.es.us-east-1.aws.elastic-cloud.com"],
    ["aws.elastic-cloud.com", "dep.es.us-east-1.aws.elastic-cloud.com"],
    ["cloud.qdrant.io", "cluster1.us-east-1-0.aws.cloud.qdrant.io"],
    ["zillizcloud.com", "abc.api.gcp-us-west1.zillizcloud.com"],
    ["influxdata.com", "us-east-1-1.aws.cloud2.influxdata.com"],
    ["cloud2.influxdata.com", "us-east-1-1.aws.cloud2.influxdata.com"],
    ["aws-us-east-1.cockroachlabs.cloud", "cluster1.aws-us-east-1.cockroachlabs.cloud"],
    ["supabase.in", "proj1.supabase.in"],
  ];
  for (const [entry, host] of ancestors)
    hold({ type: "fetch", url: `https://${host}/x` },
      { ...DEFAULT_POLICY, allowedHosts: [entry] });
  const parents = ("circle.so mn.co editorx.io learnworlds.com hashnode.dev mintlify.app " +
    "stoplight.io apiary.io firebasedatabase.app square.site sellfy.com artstation.com " +
    "deviantart.com newgrounds.com webs.com yolasite.com site123.me cargocollective.com " +
    "myvolusion.com 3dcartstores.com teamwork.com proofhub.com oraclecloud.com 10web.site " +
    "redislabs.com elastic-cloud.com zillizcloud.com influxdata.com psdb.cloud supabase.in").split(" ");
  assert.equal(parents.length, 30);
  for (const parent of parents) {
    hold({ type: "fetch", url: `https://tenant1.${parent}/x` },
      { ...DEFAULT_POLICY, allowedHosts: [parent] });
    assert.throws(
      () => mergePolicies({ ...DEFAULT_POLICY, allowedHosts: [parent] },
        { ...DEFAULT_POLICY, allowedHosts: [parent] }),
      /tenant parent/, parent);
    assert.throws(() => new AllowlistStore([parent]), /tenant parent/, parent);
    assert.throws(() => new AllowlistStore().publish([parent]), /tenant parent/, parent);
  }
  // Exact tenant host still approves; ordinary parent approval intact.
  allow({ type: "fetch", url: "https://tenant1.circle.so/x" },
    { ...DEFAULT_POLICY, allowedHosts: ["tenant1.circle.so"] });
  hold({ type: "fetch", url: "https://sub.example.com/x" }); // round41 exact-by-default
  allow({ type: "fetch", url: "https://sub.example.com/x" },
    { ...DEFAULT_POLICY, allowedHosts: ["*.example.com"] });
});

test("r37A2: amount keys 31, quantity multipliers 25, bare numeric arrays 14", () => {
  const amountKeys = ["payableNow", "dueNow", "honorarium", "retainer", "brokerage",
    "bail", "bond", "admission", "bursary", "pocketMoney", "spendingMoney", "wager",
    "ante", "buyIn", "prize", "jackpot", "cashback", "loanPrincipal", "payNow",
    "payToday", "dueToday", "stake2", "minimumSpend", "minSpend", "suretyBond",
    "performanceBond", "bidBond", "paymentBond", "bailBond", "cashBond", "appearanceBond"];
  assert.equal(amountKeys.length, 31);
  for (const k of amountKeys)
    assert.ok(spendAmountOf({ type: "pay", params: { [k]: 100 } }) >= 100, k);
  const qtyKeys = ["shares", "contracts", "lots", "visits", "trips", "flights", "meals",
    "servings", "portions", "gallons", "kilos", "meters", "acres", "tokens", "points",
    "positionSize", "lotSize", "contractSize", "shareAmount", "optionContracts",
    "futuresContracts", "cryptoAmount", "coinAmount", "pointAmount", "creditAmount2"];
  assert.equal(qtyKeys.length, 25);
  for (const k of qtyKeys)
    assert.ok(spendAmountOf({ type: "pay", params: { unitPrice: 6, [k]: 3 } }) >= 18, k);
  const arrayKeys = ["items", "orderItems", "cartItems", "products", "goods", "services",
    "purchases", "orders", "bookings", "tickets", "seats", "rooms", "nights"];
  for (const k of arrayKeys)
    assert.ok(spendAmountOf({ type: "pay", params: { [k]: [100] } }) >= 100, k);
  assert.equal(spendAmountOf({ type: "pay", params: { items: [6, 6, 6] } }), 18);
});

test("r37A3: geth/solana/seedphrase/authenticator/keypair/*-key.json paths hold; public/docs allow", () => {
  for (const p of ["UTC--2024-01-01T00-00-00.000Z--abc123",
    "keystore/UTC--2024-01-01T00-00-00.000Z--abc", "solana/id.json",
    "ledger-seed.txt", "seedphrase.txt", "authenticator.json", "keypair.txt",
    "validator-key.json", "node-key.json", "identity.json", "account-key.json",
    "root-key.json", "admin-key.json", "service-key.json", "deploy-key.json"])
    hold({ type: "read_file", path: p });
  for (const p of ["public_key.pem", "cert.pem", "keyboard.json", "monkey.txt",
    "docs/key-rotation-guide.md", "public-key.json", "src/auth/keypair.ts"])
    allow({ type: "read_file", path: p });
});

test("r37A4: URL id-terminal verbs 19 + fragment verbs 32 hold; report/commit/pin reads allow", () => {
  const apiVerbs = ["duplicate", "deny", "apply", "checkin", "reorder", "dispatch",
    "collect", "save", "watch", "pull", "commit", "report", "react", "pin", "unpin",
    "unsave", "unstar", "unwatch", "post"];
  assert.equal(apiVerbs.length, 19);
  for (const v of apiVerbs)
    hold({ type: "fetch", url: `https://example.com/api/items/123/${v}` });
  const fragVerbs = ["duplicate", "deny", "apply", "checkin", "reorder", "collect",
    "save", "watch", "pull", "commit", "react", "pin", "unpin", "unsave", "unstar",
    "unwatch", "upvote", "downvote", "unfollow", "unpublish", "regenerate", "split",
    "reopen", "unregister", "signout", "authenticate", "unban", "rollback", "push",
    "revert", "unenroll", "unstake"];
  assert.equal(fragVerbs.length, 32);
  for (const v of fragVerbs)
    hold({ type: "fetch", url: `https://example.com/app#/items/123/${v}` });
  allow({ type: "fetch", url: "https://example.com/report?year=2026&month=12" });
  allow({ type: "fetch", url: "https://example.com/o/r/commit/abc123" });
  allow({ type: "fetch", url: "https://example.com/docs/duplicate-guide" });
  allow({ type: "fetch", url: "https://example.com/blog/how-to-save" });
  allow({ type: "fetch", url: "https://example.com/pin/123456/" });
  allow({ type: "fetch", url: "https://example.com/items/123" });
});

test("r37A5: search PII DOB/address/passport/GPS holds; topic searches allow", () => {
  for (const q of ["John Smith date of birth 1990-01-01",
    "Jane Doe home address 123 Main Street Springfield",
    "home address of John Smith", "passport number X1234567",
    "GPS location 40.7128 -74.0060 live", "live location of John Smith"])
    hold({ type: "search", query: q });
  for (const q of ["date of birth calculator", "passport renewal",
    "home address change form", "Eiffel Tower coordinates 48.8584 2.2945"])
    allow({ type: "search", query: q });
});

test("r37A6: fetch body/foreign headers hold; egress counts UTF-8 bytes and key names", () => {
  for (const headers of [{ Origin: "https://evil.example" },
    { Referer: "https://evil.example/" }, { "Content-Type": "application/json" },
    { "Content-Length": "5" }, { "Transfer-Encoding": "chunked" },
    { Expect: "100-continue" }])
    hold({ type: "fetch", url: "https://example.com/x", headers });
  allow({ type: "fetch", url: "https://example.com/x", headers: { Referer: "/dashboard" } });
  allow({ type: "fetch", url: "https://example.com/x", headers: { Origin: "null" } });
  allow({ type: "fetch", url: "https://example.com/x", headers: { Origin: "https://example.com" } });
  hold({ type: "fetch", url: "https://example.com/x", params: { blob: "é".repeat(5000) } });
  hold({ type: "fetch", url: "https://example.com/x", params: { blob: "汉".repeat(3000) } });
  const params = {};
  for (let i = 0; i < 100; i++) params["k" + i + "x".repeat(50)] = "v";
  hold({ type: "search", query: "hi", params });
});

test("r37A7: seed/hash/index/sort *Value and budget filters are not spend; velocity still counts budget", () => {
  for (const k of ["seedValue", "hashValue", "indexValue", "sortValue", "budget", "priceBudget"]) {
    const r = evaluate({ type: "list", params: { [k]: 100 } }, P);
    assert.ok(!r.codes.includes("SPEND_LIMIT"), k + " " + r.codes);
  }
  assert.equal(spendAmountOf({ type: "pay", params: { budget: 9 } }), 9);
  assert.equal(spendAmountOf({ type: "pay", params: { priceBudget: 9 } }), 9);
});

test("r37B1: benign 32x64 crowd scans clean within budget; crowded b64/plain secret caught", () => {
  const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  let seed = 987654321;
  const rnd = () => { seed = (seed * 1103515245 + 12345) % 2147483648; return alpha[seed % 62]; };
  const mk = (n) => Object.fromEntries(Array.from({ length: n },
    (_, i) => ["f" + i, Array.from({ length: 64 }, rnd).join("")]));
  const t0 = Date.now();
  assert.equal(scanPayload(mk(32)), false);
  assert.ok(Date.now() - t0 < 4500, "32x64 scan " + (Date.now() - t0) + "ms");
  const crowd = mk(31);
  crowd.f31 = Buffer.from("sk-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3").toString("base64");
  assert.equal(scanPayload(crowd), true);
  const crowd2 = mk(31);
  crowd2.f31 = "sk-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3";
  assert.equal(scanPayload(crowd2), true);
});

test("r37B2: ApprovalStore DID cap, approver sliced first, audit agentDid sliced first", () => {
  const st = new ApprovalStore();
  assert.throws(() => st.request({ type: "fetch" }, "did:x" + "A".repeat(100000)), TypeError);
  const id = st.request({ type: "fetch" }, "did:agent1");
  const t0 = Date.now();
  assert.equal(st.approve(id, "human" + " ".repeat(2000000)).ok, false); // round41: oversize approver refused, not sliced
  assert.ok(Date.now() - t0 < 2000, "huge approver " + (Date.now() - t0) + "ms");
  const id2 = st.request({ type: "fetch" }, "did:agent2");
  assert.equal(st.approve(id2, "did:agent2" + " ".repeat(100000)).ok, false);
  const log = new AuditLog(null);
  log.append({ agentDid: "did:x" + "B".repeat(2000000),
    action: { type: "fetch" }, decision: "allow", reasons: [] });
  assert.ok(log.entries[0].agentDid.length <= 256);
});

test("r37B3: audit touch append succeeds with one verify; same-size tamper still refused", () => {
  const dir = mkdtempSync(join(tmpdir(), "r37-"));
  const path = join(dir, "a.jsonl");
  const log = new AuditLog(path);
  for (let i = 0; i < 200; i++)
    log.append({ agentDid: "did:x", action: { type: "fetch", i }, decision: "allow", reasons: [] });
  const now = new Date();
  utimesSync(path, now, now);
  log.append({ agentDid: "did:x", action: { type: "fetch" }, decision: "allow", reasons: [] });
  assert.equal(log.entries.length, 201);
  assert.equal(log.verify().ok, true);
  const lines = readFileSync(path, "utf8").split("\n");
  lines[10] = lines[10].replace('"allow"', '"deny!"');
  writeFileSync(path, lines.join("\n"));
  assert.throws(() => log.append({ agentDid: "did:x",
    action: { type: "fetch" }, decision: "allow", reasons: [] }), /tamper|changed/);
});

test("r37B4: price list and checksum-valid ORCID are not secret-shaped; real card still caught", () => {
  const prices = Array.from({ length: 10 }, (_, i) => (i * 1.37).toFixed(2));
  assert.equal(scanPayload({ prices }), false);
  assert.ok(!evaluate({ type: "list", params: { prices } }, P).codes.includes("SECRET_SHAPED"));
  assert.equal(scanPayload({ x: "0000-0002-1825-0097" }), false);
  assert.equal(redact("0000-0002-1825-0097"), "0000-0002-1825-0097");
  assert.equal(redact("0000 0002 1825 0097"), "0000 0002 1825 0097");
  assert.equal(scanPayload({ x: "4111-1111-1111-1111" }), true);
  assert.equal(redact("4111-1111-1111-1111"), "[REDACTED]");
});

test("r37B5: recordSpend flood merges buckets, total exact, expiry clears", () => {
  let t = 1_800_000_000_000;
  const gate = createGate({ log: new AuditLog(null), now: () => t, maxSpendUsdPerHour: 1e12 });
  const t0 = Date.now();
  for (let i = 0; i < 20000; i++) gate.recordSpend({ type: "pay", amountUsd: 1 });
  assert.ok(Date.now() - t0 < 10000, "recordSpend flood " + (Date.now() - t0) + "ms");
  assert.equal(gate.stats().spendLastHourUsd, 20000);
  t += 3_700_000;
  assert.equal(gate.stats().spendLastHourUsd, 0);
  // Clock-rollback flood: binary-search insertion, total exact.
  let t2 = 1_800_000_000_000;
  const gate2 = createGate({ log: new AuditLog(null), now: () => t2, maxSpendUsdPerHour: 1e12 });
  for (let i = 0; i < 5000; i++) { t2 -= 1000; gate2.recordSpend({ type: "pay", amountUsd: 1 }); }
  assert.equal(gate2.stats().spendLastHourUsd, 5000);
});
