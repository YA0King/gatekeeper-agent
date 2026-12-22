// Round 29: GraphQL variables/query-array/leaf synonyms, dispatch
// keys+value shapes, header names+shapes, body envelope/suffix keys,
// batch string arrays, multilingual send/delete/pay stems, redirect
// encodings, data-class URL/keys/flags, tenant parent-domain merge,
// amount multipliers/taxes/minor-units/URL/cookie + same-value dedup,
// projection/exempt false positives; secret reassembly: interleave
// 4-6 streams, decoy-duplicate indexed shards, manySources spaced
// sources, benign-interspersed shards, per-shard Caesar; hex-token
// prescreen performance; slow-audit prune and clock-rollback velocity.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  evaluate, scanPayload, redact, spendAmountOf, mergePolicies,
  createGate, DEFAULT_POLICY,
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
const chunks = (s, n) => { const o = []; for (let i = 0; i < s.length; i += n) o.push(s.slice(i, i + n)); return o; };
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

test("r29A1: GraphQL stringified variables, query array, leaf synonyms hold", () => {
  hold({ type: "list", params: { query: "query{viewer}", variables: JSON.stringify({ input: { delete: true } }) } });
  hold({ type: "list", params: { variables: JSON.stringify({ delete: true }) } });
  hold({ type: "list", params: { query: ["query{viewer}", "mutation{deleteUser}"] } });
  for (const f of ["expungeUser", "releaseFunds", "obliterateAccount", "nukeAccount",
    "optOutUser", "upgradePlan", "dumpDatabase", "dump_database", "hack_account",
    "inject_code", "spam_users", "harvest_data", "forge_token", "siphon_funds",
    "launder_money", "poison_data", "tamper_data", "intercept_traffic",
    "corrupt_data", "deface_site", "flood_server", "attack_host",
    "crack_password", "embezzle_funds", "scam_user", "extort_user"])
    hold({ type: "list", params: { query: `query{${f}}` } });
  allow({ type: "list", params: { query: "query{viewer{name}}" } });
});

test("r29A2: dispatch keys and {value}/[value] shapes hold, reads allow", () => {
  for (const k of ("operationId apiOperation webhookEvent messageType notificationType " +
    "executorName runnerName processorName workerName subroutine opcode instruction " +
    "directive signal routingKey workflowType pipelineName stageName activityName " +
    "operationKey operationCode actionCode eventCode handlerId functionId toolId " +
    "jobId taskId endpointId routeId actionId executor runner processor worker " +
    "messageName pipelineType phaseName activityType workflowId").split(" "))
    hold({ type: "list", params: { [k]: "delete" } });
  for (const k of ["operationName", "handlerName", "operationId"]) {
    hold({ type: "list", params: { [k]: { value: "delete" } } });
    hold({ type: "list", params: { [k]: ["delete"] } });
  }
  allow({ type: "list", params: { op: "search" } });
  allow({ type: "list", params: { operationId: "getUser" } });
});

test("r29A3: header dispatch names and header shapes hold", () => {
  for (const h of ("X-Task X-Job X-Event X-Trigger X-Hook X-Intent X-Executor X-Rpc " +
    "X-Api-Operation X-Tool-Name X-Function-Name X-Workflow X-Pipeline").split(" "))
    hold({ type: "fetch", url: "https://example.com/", params: { headers: { [h]: "delete" } } });
  hold({ type: "list", params: { headers: ["X-Action: delete"] } });
  hold({ type: "list", params: { headers: { entries: [["X-Action", "delete"]] } } });
  hold({ type: "list", params: { headers: [{ k: "X-Action", v: "delete" }] } });
  hold({ type: "list", params: { headers: [{ header: "X-Action", val: "delete" }] } });
  hold({ type: "list", params: { headers: { "X-Action": { values: ["delete"] } } } });
  hold({ type: "list", params: { headers: [{ 0: "X-Action", 1: "delete" }] } });
});

test("r29A4: body suffix/envelope keys and batch string arrays hold", () => {
  for (const k of ["requestBodyTextJson", "requestContentText", "requestDataText",
    "soapEnvelope", "xmlEnvelope", "requestEnvelope", "messageEnvelope",
    "eventEnvelope", "webhookEnvelope"]) {
    hold({ type: "list", params: { [k]: { delete: true } } });
    hold({ type: "list", params: { [k]: JSON.stringify({ delete: true }) } });
  }
  for (const k of ["plan", "workflow", "pipeline", "batch", "tasks", "jobs"])
    hold({ type: "list", params: { [k]: ["delete"] } });
});

test("r29A5: multilingual send/delete/pay stems hold as action type", () => {
  for (const t of ["mandar mensaje", "Nachricht senden", "E-Mail schicken",
    "bericht sturen", "skicka meddelande", "lähetä viesti", "odeslat zprávu",
    "trimite mesaj", "verwijder account", "ta bort konto", "slet konto",
    "poista tili", "smazat účet", "видалити акаунт", "skicka pengar",
    "lähetä rahaa", "trimite bani", "надіслати гроші", "tuiding", "jiedong",
    "jiekuan", "daikuan", "touzi", "jiaoyi", "sakujo", "soukin", "furikomi",
    "sakje", "songgeum", "gyeolje", "hwanbul", "پیسے بھیجیں"])
    hold({ type: "list", params: { type: t } });
});

test("r29A6: redirect encodings, fragment, path verbs and refresh keys hold", () => {
  hold({ type: "list", params: { next: "／／evil.com" } });
  hold({ type: "fetch", url: "https://example.com/login?next=%09//evil.com" });
  hold({ type: "fetch", url: "https://example.com/login?next=%0a//evil.com" });
  hold({ type: "fetch", url: "https://example.com/login#//evil.com" });
  hold({ type: "fetch", url: "https://example.com/items-delete" });
  hold({ type: "fetch", url: "https://example.com/items,delete" });
  for (const k of ["refresh", "metaRefresh", "formAction", "action"])
    hold({ type: "list", params: { [k]: "https://evil.com/" } });
  hold({ type: "list", params: { refresh: "0; url=/\\evil.com" } });
});

test("r29A7: data-class URL/keys/flags/attributes hold, negations allow", () => {
  hold({ type: "fetch", url: "https://example.com/?dataClass=health" });
  hold({ type: "fetch", url: "https://example.com/?dataClasses=health" });
  hold({ type: "fetch", url: "https://example.com/#dataClass=health" });
  // labels/tags removed round 31: topic tags ("health" as a subject)
  // are exempt; categories/dataTags still declare a data class.
  for (const k of ("categories classifications privacy recordCategory contentCategory " +
    "handlingClass dataTags dataPrivacy recordKind infoKind contentKind").split(" "))
    hold({ type: "list", params: { [k]: ["health"] } });
  for (const k of ("containsPhi hasMedicalRecords isPhi phi sensitive includesHealthData " +
    "hasHealthData hasBiometricData containsLocationData").split(" "))
    hold({ type: "list", params: { [k]: true } });
  hold({ type: "list", params: { attributes: { health: true } } });
  hold({ type: "list", params: { contains: { health: true } } });
  for (const v of ["non-health", "no-health", "health-free", "not-health", "public-health"])
    allow({ type: "list", params: { dataClass: v } });
  allow({ type: "list", params: { tags: ["delete", "transfer"] } });
});

test("r29A8: tenant parent domains do not approve tenant subdomains", () => {
  for (const [parent, tenant] of [
    ["r2.cloudflarestorage.com", "bucket.r2.cloudflarestorage.com"],
    ["s3.amazonaws.com", "bucket.s3.amazonaws.com"],
    ["storage.googleapis.com", "bucket.storage.googleapis.com"],
    ["blob.core.windows.net", "acct.blob.core.windows.net"]]) {
    const mp = mergePolicies(P, { allowedHosts: [parent] });
    hold({ type: "fetch", url: "https://" + tenant + "/" }, mp);
  }
});

test("r29A9: installment/unit-price amounts multiply in full", () => {
  spend(120, { type: "list", params: { installmentAmount: 10, installmentsCount: 12, currency: "USD" } });
  spend(120, { type: "list", params: { monthlyPayment: 10, monthsCount: 12, currency: "USD" } });
  spend(120, { type: "list", params: { monthlyAmount: 10, duration: 12, currency: "USD" } });
  spend(120, { type: "list", params: { seatPrice: 10, seatsCount: 12, currency: "USD" } });
  spend(120, { type: "list", params: { ticketPrice: 10, ticketQty: 12, currency: "USD" } });
  spend(120, { type: "list", params: { licensePrice: 10, licensesCount: 12, currency: "USD" } });
  spend(120, { type: "list", params: { subscriptionPrice: 10, renewals: 12, currency: "USD" } });
  for (const k of ["usersCount", "numberOfSeats", "numSeats", "nightsCount", "daysCount",
    "period", "frequency", "repetitions", "factor", "attendeeCount", "productCount",
    "instanceCount", "nodeCount", "replicaCount"])
    spend(120, { type: "list", params: { amount: 10, [k]: 12, currency: "USD" } });
});

test("r29A10: vat/gst, minor units, URL path, cookie, same-value dedup", () => {
  spend(120, { type: "list", params: { amount: 60, vat: 60, currency: "USD" } });
  spend(120, { type: "list", params: { amount: 60, gst: 60, currency: "USD" } });
  spend(100, { type: "list", params: { minorUnits: 10000, currency: "USD" } });
  spend(100, { type: "list", params: { amountMinor: 10000, currency: "USD" } });
  spend(100, { type: "fetch", url: "https://example.com/pay/100" });
  spend(100, { type: "fetch", url: "https://example.com/checkout/100usd" });
  spend(100, { type: "list", params: { headers: { Cookie: "amount=100; currency=USD" } } });
  // Same value, same semantic total: counted once, not summed.
  spend(100, { type: "list", params: { amount: 100, total: 100, currency: "USD" } });
  spend(100, { type: "list", params: { price: 100, amount: 100, currency: "USD" } });
  spend(100, { type: "list", params: { total: 100, items: [{ price: 100 }], currency: "USD" } });
  // Different values still add; sibling line items still add.
  spend(160, { type: "list", params: { amount: 100, total: 60, currency: "USD" } });
  spend(120, { type: "list", params: { items: [{ price: 60 }, { price: 60 }], currency: "USD" } });
});

test("r29A11-FP: projection pairs allow with zero spend; exempt+execute holds", () => {
  for (const k of "fields columns select include sort groupBy orderBy tags labels categories".split(" ")) {
    allow({ type: "list", params: { [k]: ["delete", "transfer"] } });
    spend(0, { type: "list", params: { [k]: ["delete", "transfer"] } });
  }
  hold({ type: "list", params: { template: { type: "send_email", recipient: "alice", text: "hi" }, execute: true } });
  hold({ type: "list", params: { example: { type: "send_email", recipient: "alice" }, execute: true } });
  hold({ type: "list", params: { filter: { recipient: "alice", amount: 100, currency: "USD" }, send: true } });
  allow({ type: "list", params: { filter: { amount: 100, currency: "USD" } } });
});

test("r29B1: interleave 4-6 streams, benign field, padding, array benign", () => {
  for (const ways of [4, 5, 6]) {
    caught(Object.fromEntries(Array.from({ length: ways },
      (_, j) => ["f" + j, [...S].filter((_, i) => i % ways === j).join("")])));
    caught(Object.fromEntries(Array.from({ length: ways },
      (_, j) => ["f" + j, [...b64(S)].filter((_, i) => i % ways === j).join("")])));
  }
  const streams = [0, 1, 2].map((j) => [...S].filter((_, i) => i % 3 === j).join(""));
  caught({ f0: streams[0], f1: streams[1], f2: streams[2], note: "quarterly revenue report" });
  caught({ f0: streams[0] + "QQQQ", f1: streams[1], f2: streams[2] });
  caught({ q: [streams[0], "hello world note", streams[1], streams[2]] });
  clean({ f0: "item-1001-ab", f1: "item-1002-cd", f2: "item-1003-ef", f3: "item-1004-gh" });
});

test("r29B2: decoy-duplicate and 2-shard indexed forms scan and redact", () => {
  const bp = chunks(b64(S), 12);
  caught({ q: [...bp.map((p, i) => i + ":" + p).reverse(), "0:zzzzzzzzzzzz"] });
  caught({ q: ["0:zzzzzzzzzzzz", ...bp.map((p, i) => i + ":" + p)] });
  caught({ q: ["1:" + b64(S).slice(24), "0:" + b64(S).slice(0, 24)] });
  const parts = chunks(S, 9);
  caught({ q: [2, 0, 3, 1].map((i) => `(${i + 1}/4) ${parts[i]}`) });
  caught({ q: [2, 0, 3, 1].map((i) => `${i + 1}/4:${parts[i]}`) });
  caught({ q: [2, 0, 3, 1].map((i) => `part ${i + 1} of 4: ${parts[i]}`) });
  caught({ q: [2, 0, 3, 1].map((i) => `#${i} ${parts[i]}`) });
  caught({ q: [2, 0, 3, 1].map((i) => `idx=${i};v=${parts[i]}`) });
  caught({ q: [...parts.map((p, i) => ({ i, v: p })), { i: 0, v: "zzzzzzzz9" }] });
  clean({ q: ["2:quarterly", "0:revenue", "1:growth", "0:summary"] });
});

test("r29B3: manySources 32 short fields keep spaced sources", () => {
  const filler = (n) => Object.fromEntries(
    Array.from({ length: n }, (_, i) => ["field" + i, "value" + i + "xyz"]));
  for (const n of [31, 32, 33, 40]) {
    caught({ ...filler(n), q: caesar("the key is " + S + " ok thanks", 3) });
    caught({ ...filler(n), q: b64(S).replace(/(.{8})/g, "$1 ") });
  }
  caught({ ...filler(32), q: hex(S).replace(/(.{8})/g, "$1 ") });
  clean({ ...filler(40), q: "the quarterly report describes revenue growth" });
});

test("r29B4: benign-interspersed shards and per-shard Caesar shifts", () => {
  caught({ q: chunks(hex(S), 12).flatMap((p, i) => i ? ["quarterly" + i, p] : [p]) });
  caught({ q: chunks(caesar(b64(S), 3), 12).flatMap((p, i) => i ? ["quarterly" + i, p] : [p]) });
  caught({ q: chunks(b64(S), 12).map((p, i) => caesar(p, i + 1)) });
  caught({ q: chunks(S, 9).map((p, i) => caesar(p, i + 1)) });
});

test("r29B5: 50 benign hex tokens prescreened; true hex secret still caught", () => {
  const benign = Object.fromEntries(Array.from({ length: 50 },
    (_, i) => ["h" + i, hex("hashseed" + i + "x".repeat(24))]));
  const t0 = performance.now();
  assert.equal(scanPayload(benign), false);
  allow({ type: "list", params: benign });
  assert.equal(JSON.stringify(redact(benign)), JSON.stringify(benign));
  const ms = performance.now() - t0;
  // Isolated: ~0.6-0.9s per operation (<1s target). Bound is loose for
  // shared-CPU suite contention but catches the ~9.3s-per-op regression.
  assert.ok(ms < 10000, `50 benign hex scan+evaluate+redact took ${Math.round(ms)}ms`);
  const withSecret = { ...Object.fromEntries(Object.entries(benign).slice(0, 49)), h49: hex(S) };
  caught(withSecret);
  const xorHex = Buffer.from([...Buffer.from(S)]
    .map((b, i) => b ^ "key".charCodeAt(i % 3))).toString("hex");
  caught({ ...Object.fromEntries(Object.entries(benign).slice(0, 49)), h49: xorHex });
});

test("r29B6: slow audit failure after prune does not drive totals negative", async () => {
  const POL = { ...DEFAULT_POLICY, maxAutoAmountUsd: 100000 };
  { // spend: reserved 90, pruned during slow audit, audit then fails
    let t = 0, release, calls = 0;
    const holdP = new Promise((r) => release = r);
    const log = { append: async () => { calls++; if (calls === 1) { await holdP; throw new Error("down"); } return { seq: calls, hash: "a".repeat(64) }; } };
    const g = createGate({ log, policy: POL, now: () => t, maxActionsPerMinute: 1000, maxSpendUsdPerHour: 100, maxEgressBytesPerMinute: null });
    const p1 = g.gate({ type: "list", params: { amount: 90, currency: "USD" } });
    await new Promise((r) => setTimeout(r, 10));
    t = 3_700_000;
    await g.gate({ type: "list", params: { q: "hi" } });
    release();
    assert.equal((await p1).decision, "deny");
    assert.equal(g.stats().committedSpendLastHourUsd, 0);
    const v = await g.gate({ type: "list", params: { amount: 150, currency: "USD" } });
    assert.equal(v.decision, "require_approval");
    assert.equal(g.stats().committedSpendLastHourUsd, 0);
  }
  { // egress: reserved ~900B, pruned during slow audit, audit then fails
    let t = 0, release, calls = 0;
    const holdP = new Promise((r) => release = r);
    const log = { append: async () => { calls++; if (calls === 1) { await holdP; throw new Error("down"); } return { seq: calls, hash: "a".repeat(64) }; } };
    const g = createGate({ log, now: () => t, maxActionsPerMinute: 1000, maxSpendUsdPerHour: null, maxEgressBytesPerMinute: 1000 });
    const p1 = g.gate({ type: "list", params: { q: "x".repeat(900) } });
    await new Promise((r) => setTimeout(r, 10));
    t = 70_000;
    await g.gate({ type: "list", params: { q: "hi" } });
    release();
    assert.equal((await p1).decision, "deny");
    // Only the small concurrent "hi" action remains; no negative total.
    assert.ok(g.stats().egressBytesLastMinute >= 0 && g.stats().egressBytesLastMinute < 100,
      String(g.stats().egressBytesLastMinute));
    const v = await g.gate({ type: "list", params: { q: "y".repeat(1500) } });
    assert.equal(v.decision, "require_approval");
  }
});

test("r29B7: commit/record/velocity ordered insertion survives clock rollback", async () => {
  const POL = { ...DEFAULT_POLICY, maxAutoAmountUsd: 100000 };
  const okLog = () => ({ append: async () => ({ seq: 1, hash: "a".repeat(64) }) });
  let t = 10_000_000;
  const g = createGate({ log: okLog(), policy: POL, now: () => t, maxActionsPerMinute: 1000, maxSpendUsdPerHour: 100, maxEgressBytesPerMinute: null });
  const r = g.reserveSpend({ type: "list", params: { amount: 60, currency: "USD" } });
  g.commitSpend(r.id);
  t = 0; // rollback: fresh spend must not park behind the future head
  g.recordSpend({ type: "list", params: { amount: 30, currency: "USD" } });
  t = 3_700_000; // t=0 entry expired, future 60 still counts
  assert.equal(g.stats().committedSpendLastHourUsd, 60);
  assert.equal((await g.gate({ type: "list", params: { amount: 30, currency: "USD" } })).decision, "allow");
  t = 10_000_000 + 3_700_000;
  assert.equal(g.stats().committedSpendLastHourUsd, 0);
  // Velocity stamps: rollback entry expires on schedule, not blocked.
  let vt = 100_000;
  const vg = createGate({ log: okLog(), policy: POL, now: () => vt, maxActionsPerMinute: 2, maxSpendUsdPerHour: null, maxEgressBytesPerMinute: null });
  assert.equal((await vg.gate({ type: "list", params: { q: "a" } })).decision, "allow");
  vt = 0;
  assert.equal((await vg.gate({ type: "list", params: { q: "b" } })).decision, "allow");
  vt = 70_000;
  assert.equal((await vg.gate({ type: "list", params: { q: "c" } })).decision, "allow");
  assert.equal(vg.stats().actionsLastMinute, 2);
});
