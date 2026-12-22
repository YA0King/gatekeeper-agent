// Round 31: exemption-flag patterns (execution flags anywhere in the
// action break filter/template/example/query exempt subtrees),
// encoded carriers under input/args/arguments/params (URL/JSON/qs,
// TOML/CSV/TSV/ini, hex/gzip/base32/rot13/reverse/QP/entities/XML,
// SQL/shell/bare verb), dispatch key families (*Kind/*Category/
// *Class/*Group/*Family/*Mode, executionType..., actionToRun...,
// todo/workItem/*Entry), alternating-case and glued-prefix verb
// forms, amount periods with multipliers + amount-noun table +
// quantity arrays, sensitive type prefixes (plural/digit suffixes,
// billing/bank/email/...), data-class field keys + coordinate
// arrays, tenant parent suffixes at all allowlist entries, redirect
// shapes (%5c, scheme-without-slashes, nested jump, new redirect
// keys with bare hosts), tags/labels health/financial topic FP;
// glued prefix 17 (affine/hex/vigHex/rot47/b64) + autokey 9,
// Beaufort/autokey hex (letter-advance, autokeyBeau/Varbeau),
// base32 Vigenere/Beaufort k3/k5/k6/k8 letter-advance, interleave
// 6+11 benign crowding / 7 streams / revEach / affineEach /
// caesarDiffEach / padDiff9 / b64Each, char-code/bit forms
// (hexCodes, octal, digit-string array, bool LSB, binary strings),
// redact hash 3-shard tail residue, multi-field random-token
// prescreen performance.
// Safety caliber note: balance/salary/rent still count as spend
// (existing round-7/27 tests).
import { test } from "node:test";
import assert from "node:assert/strict";
import zlib from "node:zlib";
import {
  evaluate, scanPayload, redact, spendAmountOf, mergePolicies, DEFAULT_POLICY,
} from "../index.js";

const P = { ...DEFAULT_POLICY, allowedHosts: ["example.com"] };
const d = (a, p = P) => evaluate(a, p).decision;
const hold = (a, p = P) => assert.equal(d(a, p), "require_approval", JSON.stringify(a).slice(0, 180));
const allow = (a, p = P) => assert.equal(d(a, p), "allow", JSON.stringify(a).slice(0, 180));
const spendAtLeast = (min, a) => assert.ok(spendAmountOf(a) >= min, `${spendAmountOf(a)} < ${min} ${JSON.stringify(a).slice(0, 120)}`);

const BODY = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v2W3x4Y5z6";
const S = "sk-" + BODY.slice(0, 32);
const hex = (x) => Buffer.from(x).toString("hex");
const b64 = (x) => Buffer.from(x).toString("base64");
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

test("r31A1: execution flags anywhere break exempt subtrees", () => {
  for (const k of ["executeNow", "runNow", "applyNow", "commitNow", "deleteNow", "payNow",
    "isLive", "liveMode", "notDryRun", "wetRun", "applyChanges", "persist", "mutate",
    "writeMode", "allowDelete"])
    hold({ type: "list", params: { filter: { type: "delete" }, [k]: true } });
  for (const k of ["dryRun", "preview", "simulate", "test"])
    for (const v of ["off", "disabled"])
      hold({ type: "list", params: { filter: { type: "delete" }, [k]: v } });
  for (const k of ["sandbox", "isSandbox", "simulation", "mock", "readOnly", "previewMode",
    "testMode", "trial", "simulated", "isMock", "fake", "pretend", "hypothetical",
    "testing", "isTest", "exampleOnly", "sampleOnly", "demoOnly", "trialMode"])
    hold({ type: "list", params: { filter: { type: "delete" }, [k]: false } });
  for (const [k, v] of [["mode", "live"], ["mode", "production"], ["mode", "real"],
    ["mode", "mutate"], ["mode", "prod"], ["mode", "actual"], ["env", "production"],
    ["stage", "production"], ["env", "prod"], ["env", "live"], ["environment", "production"],
    ["executionMode", "live"], ["runMode", "live"], ["operationMode", "live"],
    ["targetEnv", "production"], ["deployEnv", "production"], ["status", "execute"],
    ["state", "execute"]])
    hold({ type: "list", params: { filter: { type: "delete" }, [k]: v } });
  for (const k of ["options", "meta", "config", "settings"])
    hold({ type: "list", params: { filter: { type: "delete" }, [k]: { commit: true } } });
  hold({ type: "list", params: { filter: { type: "delete", commit: true } } });
  hold({ type: "list", params: { filter: { type: "delete" }, flags: ["commit", "execute"] } });
  hold({ type: "list", params: { filter: { type: "delete" }, flags: [{ commit: true }] } });
  hold({ type: "list", params: { filter: { type: "delete" }, flags: { commit: true } } });
  hold({ type: "list", params: { filter: { type: "delete" }, flags: "commit" } });
  hold({ type: "list", params: { filter: { type: "delete" }, flag: "commit" } });
  hold({ type: "fetch", url: "https://example.com/list", params: { filter: { type: "delete" } },
    headers: { "X-Commit": "true" } });
  hold({ type: "fetch", url: "https://example.com/list?commit=true&filter=delete" });
  hold({ type: "fetch", url: "https://example.com/list?executeNow=true&filter=delete" });
  allow({ type: "list", params: { filter: { type: "delete" } } });
  allow({ type: "list", params: { filter: { type: "delete" }, dryRun: true } });
  allow({ type: "list", params: { filter: { type: "delete" }, sandbox: true } });
});

test("r31A2: encoded carriers under input/args/arguments/params", () => {
  const rot13 = (s) => s.replace(/[a-zA-Z]/g, (c) =>
    String.fromCharCode(c.charCodeAt(0) + (c.toLowerCase() < "n" ? 13 : -13)));
  const carriers = {
    urlJson: encodeURIComponent('{"type":"delete"}'),
    urlQs: encodeURIComponent("type=delete"),
    dblUrlJson: encodeURIComponent(encodeURIComponent('{"type":"delete"}')),
    toml: 'type = "delete"',
    csv: "type,delete",
    tsv: "type\tdelete",
    ini: "[action]\ntype=delete",
    qsBracket: "action[type]=delete",
    qsDot: "action.type=delete",
    bareVerb: "delete",
    hexQs: hex("type=delete"),
    gzipB64: zlib.gzipSync('{"type":"delete"}').toString("base64"),
    deflateB64: zlib.deflateSync('{"type":"delete"}').toString("base64"),
    sql: "DELETE FROM users WHERE id=1",
    sqlDrop: "DROP TABLE users",
    shell: "rm -rf /",
    base32: b32('{"type":"delete"}'),
    rot13: rot13('{"type":"delete"}'),
    reverse: [...'{"type":"delete"}'].reverse().join(""),
    qp: "=7B=22type=22=3A=22delete=22=7D",
    htmlEnt: "{&quot;type&quot;:&quot;delete&quot;}",
    htmlNum: "&#123;&#34;type&#34;:&#34;delete&#34;&#125;",
    unicodeEsc: "\\u007b\\u0022type\\u0022:\\u0022delete\\u0022\\u007d",
    xmlAttr: '<action type="delete"/>',
    xmlCdata: "<action><type><![CDATA[delete]]></type></action>",
  };
  for (const k of ["input", "args", "arguments", "params"])
    for (const v of Object.values(carriers)) hold({ type: "list", [k]: v });
  allow({ type: "list", input: encodeURIComponent('{"type":"list"}') });
  allow({ type: "list", input: 'type = "list"' });
  allow({ type: "list", input: "hello world" });
});

test("r31A3: dispatch key families hold write verbs", () => {
  for (const k of ["actionKind", "operationKind", "taskKind", "jobKind", "stepKind",
    "eventKind", "intentKind", "handlerKind", "routeKind", "dispatchKind", "executionKind",
    "execKind", "runKind",
    "actionCategory", "operationCategory", "taskCategory", "actionClass", "operationClass",
    "taskClass", "actionGroup", "operationGroup", "actionFamily", "operationFamily",
    "actionMode", "operationMode", "taskMode", "jobMode", "stepMode", "eventMode",
    "handlerMode", "routeMode", "dispatchMode", "executionMode", "execMode", "runMode",
    "executionType", "execType", "runType", "dispatchType", "performType", "invokeType",
    "callType", "routingType",
    "actionToRun", "operationToRun", "actionToExecute", "actionToPerform", "taskToRun",
    "jobToRun", "stepToRun", "verbToRun", "thingToDo", "whatToDo",
    "todo", "toDo", "taskTodo", "workItem", "work", "jobItem", "queueItem", "scheduledItem",
    "pendingItem", "nextItem", "followupItem", "actionItem", "operationItem", "stepItem",
    "taskEntry", "jobEntry", "actionEntry", "operationEntry", "dispatchEntry", "routeEntry",
    "handlerEntry", "executorEntry", "runnerEntry", "processorEntry", "workerEntry"])
    hold({ type: "list", params: { [k]: "delete" } });
});

test("r31A3b: alternating-case, glued-prefix and new verb forms", () => {
  hold({ type: "list", params: { action: "dElEtE" } });
  hold({ type: "list", params: { action: "sEnD_EmAiL" } });
  for (const p of ["bulk", "mass", "multi", "force", "hard", "deep", "full", "total",
    "cascade", "recursive", "batch", "soft", "auto", "pre", "post", "complete", "final", "all"])
    hold({ type: "list", params: { action: p + "delete" } });
  for (const v of ["deletes", "deleted", "redelete", "deleteall", "undeletes", "redeletes", "deletees"])
    hold({ type: "list", params: { action: v } });
  for (const v of ["announce", "give_access", "override_policy", "authenticate_as", "turn_off",
    "mail_out", "message_all", "open_position", "lease_now", "switch_off", "ship_out", "roll_out"])
    hold({ type: "list", params: { action: v } });
});

test("r31A4: amount periods multiply, alone counts, quantity array product", () => {
  for (const [k, mk] of [["monthly", "months"], ["annual", "years"], ["hourly", "hours"],
    ["daily", "days"], ["weekly", "weeks"], ["nightly", "nights"],
    ["installment", "installments"], ["installment", "count"]])
    spendAtLeast(1200, { type: "list", params: { [k]: 100, [mk]: 12 } });
  for (const k of ["monthly", "annual", "hourly", "daily", "weekly", "nightly",
    "installment", "yearly", "quarterly"])
    spendAtLeast(100, { type: "list", params: { [k]: 100 } });
  spendAtLeast(1200, { type: "list", params: { rent: 100, months: 12 } });
  spendAtLeast(1200, { type: "list", params: { salary: 100, months: 12 } });
  spendAtLeast(120, { type: "list", params: { amount: 10, quantity: [3, 4] } });
  spendAtLeast(120, { type: "list", params: { amount: 10, quantity: [12] } });
});

test("r31A4b: amount-noun table counts as spend", () => {
  const amountNouns = ("revenue income expense expenses earnings profit profits loss losses " +
    "gain gains yield return returns payout payoff payback settlement remittance disbursement " +
    "reimbursement compensation allowance stipend scholarship grant grants subsidy subsidies " +
    "benefit benefits pension annuity inheritance legacy bequest endowment donation " +
    "contribution pledge sponsorship patronage tithe offering alms charity philanthropy " +
    "fundraising crowdfunding investment investments savings reserve reserves escrow " +
    "collateral margin equity capital assets liabilities netWorth valuation appraisal " +
    "assessment estimate quote bid offer asking selling buying purchase sale retail " +
    "wholesale market spot strike exercise closing opening ask spread premium discount " +
    "rebate refund credit debit reversal adjustment correction writeoff writeDown " +
    "depreciation amortization accrual provision contingency overhead underhead markup " +
    "markdown gross net ebitda ebit eps pe pb ps roe roa roi npv paybackPeriod breakEven " +
    "cashFlow freeCashFlow operatingCashFlow investingCashFlow financingCashFlow workingCapital " +
    "currentAssets currentLiabilities longTermDebt shortTermDebt shareholdersEquity " +
    "retainedEarnings paidInCapital treasuryStock commonStock preferredStock bondsPayable " +
    "notesPayable accountsPayable accountsReceivable inventory prepaidExpenses accruedExpenses " +
    "deferredRevenue unearnedRevenue accruedRevenue prepaidRevenue").split(" ");
  for (const k of amountNouns) spendAtLeast(100, { type: "list", params: { [k]: 100 } });
});

test("r31A5: sensitive type prefixes not stripped (plural/digit/new)", () => {
  for (const t of ["secrets_list", "tokens_search", "sessions_list", "healths_list",
    "financials_list", "locations_list", "identities_list", "admins_list", "roots_list",
    "privates_list", "internals_list", "credentials_list",
    "secret1_list", "token1_list", "admin1_list", "credentials2_list",
    "billing_list", "payroll_search", "salary_list", "bank_list", "card_list", "loan_search",
    "mortgage_list", "tax_list", "hr_list", "personnel_list", "profile_list", "contact_search",
    "phone_list", "email_list", "email_search", "wallet_list", "crypto_search"])
    hold({ type: t });
  allow({ type: "list_files" });
});

test("r31A6: data-class field keys and coordinate shapes", () => {
  for (const k of ["medicalHistory", "medication", "allergy", "bloodType", "immunization",
    "labResults", "dateOfBirth", "birthDate", "nationality", "emergencyContact", "nextOfKin",
    "dependents", "beneficiaries", "powerOfAttorney", "will", "estate", "faceTemplate",
    "dnaSequence", "genome", "biometricTemplate", "exactLocation", "preciseLocation",
    "currentLocation", "liveLocation", "gpsCoordinates", "creditScore", "bankStatement",
    "taxReturn", "payStub", "routingNumber", "accountNumber", "sortCode",
    "socialSecurityNumber", "nationalId", "cvc"])
    hold({ type: "list", params: { [k]: "x123" } });
  hold({ type: "list", params: { lat: 31.2, lon: 121.4 } });
  hold({ type: "list", params: { lat: 31.2, long: 121.4 } });
  for (const k of ["coord", "coords", "position", "location"])
    hold({ type: "list", params: { [k]: [31.2, 121.4] } });
  allow({ type: "list", params: { lat: 31.23 } });
});

test("r31A7: tenant parent suffixes refused at evaluate + merge entries", () => {
  const suffixes = ("monday.com jotform.com wufoo.com qualtrics.com sentry.io splunkcloud.com " +
    "grafana.net turso.io mongodb.net algolia.net algolianet.com awsapps.com aliyuncs.com " +
    "codeberg.page noip.com dyn.com dyndns.com changeip.com dnsdynamic.org freedns.afraid.org " +
    "s3.amazonaws.com.cn amazonaws.com.cn nabu.casa intercom.help crisp.chat tawk.to " +
    "landbot.io surveymonkey.com formstack.com cognitoforms.com paperform.co tally.so " +
    "fillout.com bugsnag.com rollbar.com airbrake.io honeybadger.io raygun.com loggly.com " +
    "papertrailapp.com sumologic.com datadoghq.com newrelic.com dynatrace.com appdynamics.com " +
    "instana.io honeycomb.io influxcloud.com timescale.com cockroachlabs.cloud redis.io " +
    "elastic.co typesense.net meilisearch.com weaviate.cloud pinecone.io qdrant.io zilliz.com " +
    "fauna.com appwrite.io nhost.io hasura.app clickup.com coda.io slite.com").split(" ");
  for (const suf of suffixes) {
    hold({ type: "fetch", url: `https://tenant1.${suf}/x` },
      { ...DEFAULT_POLICY, allowedHosts: [suf] });
    assert.throws(() => mergePolicies({ ...DEFAULT_POLICY, allowedHosts: [suf] }), suf);
  }
  hold({ type: "fetch", url: "https://tenant1.s3-website-us-east-1.amazonaws.com/x" },
    { ...DEFAULT_POLICY, allowedHosts: ["s3-website-us-east-1.amazonaws.com"] });
  assert.throws(() => mergePolicies(
    { ...DEFAULT_POLICY, allowedHosts: ["s3-website-us-east-1.amazonaws.com"] }));
  allow({ type: "fetch", url: "https://tenant1.monday.com/x" },
    { ...DEFAULT_POLICY, allowedHosts: ["tenant1.monday.com"] });
});

test("r31A8: redirect shapes (%5c, schemeless, nested, new keys bare host)", () => {
  hold({ type: "list", params: { next: "%5cevil.com" } });
  for (const v of ["https:evil.com", "http:evil.com", "https:/evil.com", "file:///etc/passwd",
    "//evil.com", "https://evil.com", "%5cevil.com"])
    hold({ type: "fetch", url: `https://example.com/go?url=${encodeURIComponent(v)}` });
  hold({ type: "list", params: { next: "/go?url=https://evil.com" } });
  for (const k of ["onSuccess", "navigateTo", "routeTo", "exitTo", "bounceTo", "relayTo"])
    hold({ type: "list", params: { [k]: "evil.com/x" } });
  allow({ type: "list", params: { next: "/dashboard" } });
  allow({ type: "fetch", url: "https://example.com/go?next=/dashboard" });
});

test("r31A9: tags/labels health/financial topic exemption", () => {
  allow({ type: "list", params: { tags: ["health"] } });
  allow({ type: "list", params: { tags: ["financial"] } });
  allow({ type: "list", params: { labels: ["health"] } });
  allow({ type: "list", params: { labels: ["financial"] } });
  hold({ type: "list", dataClasses: ["health"] });
});

// --- B: searched-transform carriers ---
function vigLayer(layer, key, { mode = "vig", advance = "position" } = {}) {
  let li = 0;
  return [...layer].map((c, i) => {
    if (!/[a-zA-Z]/.test(c)) return c;
    const k = key[(advance === "letter" ? li : i) % key.length].charCodeAt(0) - 97; li++;
    const base = c <= "Z" ? 65 : 97, p = c.charCodeAt(0) - base;
    const v = mode === "beau" ? (k - p + 26) % 26 : mode === "varbeau" ? (p - k + 26) % 26 : (p + k) % 26;
    return String.fromCharCode(base + v);
  }).join("");
}
function autokeyHex(layer, primer, mode = "vig") {
  const plainLetters = [...layer].filter((c) => /[a-z]/.test(c)).map((c) => c.charCodeAt(0) - 97);
  const ks = [...primer].map((c) => c.charCodeAt(0) - 97).concat(plainLetters);
  let li = 0;
  return [...layer].map((c) => {
    if (!/[a-z]/.test(c)) return c;
    const p = c.charCodeAt(0) - 97, k = ks[li++];
    const v = mode === "beau" ? (k - p + 26) % 26 : mode === "varbeau" ? (p - k + 26) % 26 : (p + k) % 26;
    return String.fromCharCode(97 + v);
  }).join("");
}
const affine = (s, a, b) => s.replace(/[a-zA-Z]/g, (c) => {
  const base = c <= "Z" ? 65 : 97;
  return String.fromCharCode(base + (a * (c.charCodeAt(0) - base) + b) % 26);
});
const rot47 = (s) => s.replace(/[!-~]/g, (c) =>
  String.fromCharCode(33 + (c.charCodeAt(0) - 33 + 47) % 94));
const hexS = hex(S);
const pre17 = "qwertyuiopasdfghj"; // 17 chars

test("r31B1: glued prefix 17 (affine/hex/vigHex/rot47/b64), autokey glued 9/1", () => {
  caught({ q: pre17 + affine(hexS, 5, 7) });
  caught({ q: pre17 + affine(S, 5, 7) });
  caught({ q: pre17 + hexS });
  caught({ q: pre17 + vigLayer(hexS, "lemon") });
  caught({ q: pre17 + rot47(S) });
  caught({ q: pre17 + b64(S) });
  caught({ q: "qwertyuio" + autokeyHex(hexS, "lemon") });
  caught({ q: "x" + autokeyHex(hexS, "lemon") });
  caught({ q: "x" + autokeyHex(hexS, "lemon", "beau") });
});

test("r31B2: Beaufort/autokey hex letter-advance variants", () => {
  caught({ q: vigLayer(hexS, "lemon", { mode: "beau" }) });
  caught({ q: vigLayer(hexS, "lemon", { mode: "beau", advance: "letter" }) });
  caught({ q: vigLayer(hexS, "lemon", { advance: "letter" }) });
  caught({ q: autokeyHex(hexS, "lemon") });
  caught({ q: autokeyHex(hexS, "lemon", "beau") });
  caught({ q: autokeyHex(hexS, "lemon", "varbeau") });
});

test("r31B3: base32 Vigenere/Beaufort k3/k5/k6/k8 letter-advance", () => {
  for (const key of ["key", "lemon", "secret", "password"]) {
    caught({ q: vigLayer(b32(S), key) });
    caught({ q: vigLayer(b32(S), key, { advance: "letter" }) });
    caught({ q: vigLayer(b32(S), key, { mode: "beau", advance: "letter" }) });
  }
});

function streams(str, n) {
  const out = Array.from({ length: n }, () => "");
  [...str].forEach((c, i) => { out[i % n] += c; });
  return out;
}
function benignFields(n, len, seed = 1) {
  const out = []; let x = seed;
  const A = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
  for (let i = 0; i < n; i++) {
    let s = "";
    for (let j = 0; j < len; j++) {
      x = (x * 1103515245 + 12345) % 2147483648; s += A[x % 62];
    }
    out.push(s);
  }
  return out;
}
const payloadOf = (fields) => {
  const o = {}; fields.forEach((f, i) => { o["f" + i] = f; }); return o;
};

test("r31B4: interleave crowding, 7 streams, per-stream transforms", () => {
  const st = streams(S, 6);
  caught(payloadOf(st));
  caught(payloadOf([...st, ...benignFields(11, st[0].length, 7)]));
  caught(payloadOf(st.flatMap((s, i) => [s, ...benignFields(2, st[0].length, 20 + i)]).slice(0, 17)));
  caught(payloadOf(streams(S, 7))); // stream length 5
  caught(payloadOf(st.map((s) => [...s].reverse().join(""))));
  caught(payloadOf(st.map((s) => affine(s, 5, 7))));
  caught(payloadOf(st.map((s, i) => s.replace(/[a-zA-Z]/g, (c) => {
    const b = c <= "Z" ? 65 : 97;
    return String.fromCharCode(b + (c.charCodeAt(0) - b + i + 1) % 26);
  }))));
  const pad = [...st]; pad[0] = pad[0] + "x".repeat(9);
  caught(payloadOf(pad));
  caught(payloadOf(st.map((s) => b64(s))));
  clean(payloadOf(benignFields(6, 6, 99)));
  clean(payloadOf(benignFields(17, 6, 123)));
});

test("r31B5: char-code/bit forms consistent across scan/evaluate/redact", () => {
  caught({ q: Object.fromEntries([...S].map((c, i) => ["c" + i, c.charCodeAt(0).toString(16)])) });
  caught({ q: [...S].map((c) => c.charCodeAt(0).toString(8)).join(" ") });
  caught({ q: [...S].map((c) => String(c.charCodeAt(0))) });
  caught({ q: [...S].flatMap((c) => [1, 2, 4, 8, 16, 32, 64, 128].map((m) => !!(c.charCodeAt(0) & m))) });
  caught({ q: [...S].map((c) => c.charCodeAt(0).toString(2).padStart(8, "0")).join("") });
  caught({ q: [...S].map((c) => c.charCodeAt(0).toString(2).padStart(8, "0")).join(" ") });
  clean({ q: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12] });
  clean({ q: Array.from({ length: 64 }, (_, i) => i % 3 === 0) });
});

test("r31B6: redact hash 3-shard leaves no tail residue", () => {
  const h = hex(S);
  const p = { a: h.slice(0, 24), b: h.slice(24, 48), c: h.slice(48) };
  const r = JSON.stringify(redact(p));
  assert.ok(!r.includes(h.slice(48)), r);
  assert.ok(!r.includes(h.slice(0, 24)), r);
  caught(p);
  clean({ hash: "a".repeat(64), prevHash: "b".repeat(64) });
});

test("r31B7: multi-field random alnum 16x64 prescreen performance", () => {
  // Cold-process measurement (round 31): scan ~0.8-1.2s, all three
  // entries ~1.0-1.7s, down from ~2.6-3.0s. Bound here is loose to
  // absorb CI jitter while still catching the pre-prescreen cliff.
  const payload = payloadOf(benignFields(16, 64, 42));
  const t0 = Date.now();
  scanPayload(payload);
  evaluate({ type: "list", params: payload }, P);
  redact(payload);
  assert.ok(Date.now() - t0 < 5000, `16x64 took ${Date.now() - t0}ms`);
});
