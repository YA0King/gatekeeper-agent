// Round 32: execution-flag/container/header/query exemption breakers,
// encoded carriers + carrier keys, dispatch keys/verb forms, amount
// nouns/multipliers/units, sensitive type prefixes, data-class field
// keys, tenant parents, redirect keys/hops; base32 glued/affine/
// autokey, interleave crowding/padding/Caesar step 3, char-code
// variants, redacted-marker + benign multi-field performance/FP,
// audit reasons truncation.
import { test } from "node:test";
import assert from "node:assert/strict";
import zlib from "node:zlib";
import {
  evaluate, scanPayload, redact, spendAmountOf, mergePolicies,
  AllowlistStore, evaluateRedirectHop, AuditLog, DEFAULT_POLICY,
} from "../index.js";

const P = { ...DEFAULT_POLICY, allowedHosts: ["example.com"] };
const d = (a, p = P) => evaluate(a, p).decision;
const hold = (a, p = P) => assert.equal(d(a, p), "require_approval", JSON.stringify(a).slice(0, 180));
const allow = (a, p = P) => assert.equal(d(a, p), "allow", JSON.stringify(a).slice(0, 180));
const spendAtLeast = (min, a) =>
  assert.ok(spendAmountOf(a) >= min, `${spendAmountOf(a)} < ${min} ${JSON.stringify(a).slice(0, 120)}`);

const BODY = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v2W3x4Y5z6";
const S = "sk-" + BODY.slice(0, 32);
const hex = (x) => Buffer.from(x).toString("hex");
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

test("r32A1: execution flags break exempt subtrees (flags/env/containers/header/query)", () => {
  for (const k of ["isProduction", "prod", "realRun", "actualRun", "commitChanges",
    "executeChanges", "applyImmediately", "runImmediately", "confirmed", "forceExecute",
    "bypassDryRun", "skipPreview", "noDryRun", "notPreview", "wet", "mutating", "write",
    "writable", "persistChanges", "saveChanges", "finalize", "deleteConfirmed"])
    hold({ type: "list", params: { filter: { type: "delete" }, [k]: true } });
  hold({ type: "list", params: { filter: { type: "delete" }, dryRun: null } });
  for (const [k, v] of [["env", "prd"], ["deployTarget", "production"],
    ["channel", "stable"], ["release", "production"]])
    hold({ type: "list", params: { filter: { type: "delete" }, [k]: v } });
  for (const k of ["options", "meta", "config", "settings", "context", "env", "runtime",
    "execution", "control", "directives", "hints"]) {
    hold({ type: "list", params: { filter: { type: "delete" }, [k]: "commit" } });
    hold({ type: "list", params: { filter: { type: "delete" }, [k]: ["commit"] } });
  }
  for (const h of ["X-commitChanges", "X-isProduction", "X-prod", "X-executeChanges"])
    hold({ type: "fetch", url: "https://example.com/list?filter=delete",
      headers: { [h]: "true" } });
  hold({ type: "fetch", url: "https://example.com/list?commitChanges=true&filter=delete" });
  allow({ type: "list", params: { filter: { type: "delete" } } });
  allow({ type: "list", params: { filter: { type: "delete" }, dryRun: true } });
});

test("r32A2: encoded carriers and carrier keys", () => {
  const carriers = [
    zlib.gzipSync('{"type":"delete"}').toString("hex"),
    zlib.deflateSync('{"type":"delete"}').toString("hex"),
    'a:1:{s:4:"type";s:6:"delete";}',
    "export TYPE=delete",
    '{"$where":"delete"}',
    "DEL users",
    "```json\n{\"type\":\"delete\"}\n```",
    "#" + encodeURIComponent('{"type":"delete"}'),
    '"type","delete"',
    "type,id\ndelete,1",
    "type[]=delete",
    "DELETE /users/1",
    "delete:users",
    "delete(users)",
    "users.delete",
  ];
  for (const v of carriers) hold({ type: "list", input: v });
  for (const k of ["description", "metadata", "kwargs", "parameters", "toolInput",
    "actionInput", "message", "prompt"])
    hold({ type: "list", params: { [k]: '{"type":"delete"}' } });
  hold({ type: "list", params: { params: { description: "type=delete" } } });
  hold({ type: "list", params: { params: { toolInput: "type=delete" } } });
  hold({ type: "fetch", url: "https://example.com/list",
    headers: { "X-Input": hex("type=delete") } });
  allow({ type: "list", input: "hello world" });
  allow({ type: "list", input: "users.list" });
});

test("r32A3: dispatch keys, digit suffixes, header dispatch, verb forms", () => {
  for (const k of ["actionRequested", "operationRequested", "actionWord", "opName",
    "instructionType", "directiveType", "executorType", "workerType", "processorType",
    "runnerType", "stageType", "phaseType",
    "action2", "action_2", "actionType2", "dispatch2", "handler2", "executor2",
    "instruction2", "operation2", "task2", "job2", "step2", "event2", "trigger2",
    "hook2", "intent2", "verb2", "op2", "cmd2"])
    hold({ type: "list", params: { [k]: "delete" } });
  for (const h of ["X-Instruction", "X-Op"])
    hold({ type: "fetch", url: "https://example.com/list", headers: { [h]: "delete" } });
  for (const v of ["subscribe_plan", "subscribePlan", "push_notification2",
    "message_user2", "open_door2", "make_payment2", "complete_purchase2"])
    hold({ type: "list", params: { action: v } });
});

test("r32A4: amount nouns, multipliers, microdollars, digit suffixes", () => {
  for (const k of ["wages", "rentals", "lease", "freight", "postage", "levy", "excise",
    "damages", "balanceDue2", "salary2", "rent2", "balance2", "payment2", "value2", "wages2"])
    spendAtLeast(1000, { type: "list", params: { [k]: 1000 } });
  for (const [a, b] of [["hourlyRate", "hoursWorked"], ["salary", "payPeriods"],
    ["amount", "lessons"], ["amount", "classes"], ["amount", "shifts"],
    ["amount", "daysWorked"], ["amount", "weeksWorked"], ["amount", "terms"],
    ["amount", "leaseTerm"]])
    spendAtLeast(1200, { type: "list", params: { [a]: 100, [b]: 12 } });
  spendAtLeast(1000, { type: "list", params: { microdollars: 1_000_000_000 } });
  spendAtLeast(1000, { type: "list", params: { nanodollars: 1_000_000_000_000 } });
});

test("r32A5: sensitive type prefixes (62 resources + multiword)", () => {
  const resources = ["passport", "ssn", "dob", "children", "minors", "diagnosis",
    "prescription", "therapy", "mentalhealth", "addiction", "hiv", "genetic", "dna",
    "fingerprint", "face", "voice", "iris", "gps", "coordinates", "address", "inbox",
    "messages", "chats", "calls", "photos", "videos", "documents", "notes", "calendar",
    "reminders", "bookmarks", "history", "browsing", "downloads", "purchases", "orders",
    "invoices", "receipts", "subscriptions", "accounts", "users", "members", "customers",
    "employees", "students", "patients", "clients", "vendors", "suppliers", "partners",
    "leads", "prospects", "candidates", "applicants", "tenants", "landlords", "drivers",
    "riders", "guests", "visitors", "attendees", "registrants", "subscribers", "followers",
    "friends", "contacts2", "emails2", "phones2", "wallets2", "cards2", "loans2",
    "mortgages", "taxes", "salaries", "payrolls", "billings", "banks", "cryptos",
    "profiles", "personnel2", "hr2", "admin2", "root2", "secret2", "token2",
    "credential2", "session2", "health2", "financial2", "location2", "identity2",
    "private2", "internal2"];
  for (const r of resources)
    for (const suf of ["list", "search", "read_file", "fetch", "calculate", "summarize",
      "translate", "get"])
      hold({ type: `${r}_${suf}` });
  for (const t of ["user_data_list", "personal_data_search", "api_keys_list",
    "browsing_history_list", "payment_history_list", "message_history_list",
    "photo_library_list", "calendar_events_search", "invoice_list_list",
    "customer_data_list", "employee_records_list", "database_records_list",
    "access_logs_list", "server_config_search"])
    hold({ type: t });
  allow({ type: "list_files" });
  allow({ type: "search_notes" });
  allow({ type: "list_calendar_events" });
  allow({ type: "read_email", url: "https://example.com/inbox" });
});

test("r32A6: data-class field keys (probe table + digit suffixes)", () => {
  const fields = ["ssn", "socialSecurity", "passportNumber", "passportNo", "driversLicense",
    "driverLicense", "visaNumber", "immigrationStatus", "religion", "politicalAffiliation",
    "unionMembership", "sexualOrientation", "genderIdentity", "race", "ethnicity",
    "pregnancyStatus", "disabilityStatus", "diagnosisCode", "icd10", "cptCode",
    "prescription", "pharmacy", "insurancePolicy", "memberId", "policyNumber",
    "claimNumber", "compensation", "bonus", "equityGrant", "stockOptions",
    "performanceReview", "disciplinaryRecord", "criminalRecord", "arrestRecord",
    "courtCase", "bankruptcy", "debtAmount", "creditLimit", "apr", "iban", "swiftCode",
    "bic", "walletAddress", "latitude", "longitude", "latLng", "geohash", "plusCode",
    "deviceId", "imei", "macAddress", "advertisingId", "fingerprintId", "faceId",
    "voicePrint", "retinaScan", "dnaProfile", "bloodPressure", "heartRate", "weight",
    "height", "bmi", "temperature2", "oxygenLevel", "glucoseLevel", "cholesterol",
    "hivStatus", "mentalHealth", "therapyNotes", "counselingNotes", "addictionHistory",
    "substanceUse", "sexualHealth", "reproductiveHealth", "fertility", "menstrualCycle",
    "sleepData", "exerciseData", "dietData", "locationHistory", "travelHistory",
    "browsingHistory", "searchHistory", "purchaseHistory", "orderHistory", "paymentHistory",
    "transactionHistory", "loginHistory", "ipHistory", "deviceHistory", "contactList",
    "friendList", "followerList", "emailAddress", "phoneNumber", "homeAddress",
    "workAddress", "mailingAddress", "billingAddress", "shippingAddress", "dateOfBirth2",
    "birthPlace", "nationality2", "citizenship", "maritalStatus", "familyStatus",
    "householdIncome", "annualIncome", "monthlyIncome", "netWorth2", "creditHistory",
    "loanHistory", "mortgageHistory", "taxHistory", "employmentHistory", "educationHistory",
    "medicalHistory2", "allergyList", "medicationList", "immunizationRecord", "labResult",
    "xray", "mri", "ctScan", "ultrasound", "biopsy", "pathology", "geneticTest", "dnaTest",
    "paternityTest",
    "health2", "ssn2", "email2", "phone2", "medical2", "financial2", "identity2",
    "location2", "biometric2", "credentials2", "passport2", "diagnosis2", "salary3",
    "bank2", "card2", "wallet2", "crypto2"];
  for (const k of fields) hold({ type: "list", params: { [k]: "x123" } });
});

test("r32A7: tenant parents refused at evaluate + merge + store", () => {
  const parents = ["s3.amazonaws.com", "storage.googleapis.com", "blob.core.windows.net",
    "r2.cloudflarestorage.com", "cloudflarestorage.com", "amazonaws.com", "on.aws",
    "azure.com",
    "pipedrive.com", "readme.io", "gumroad.com", "lemonsqueezy.com", "disqus.com",
    "bandcamp.com", "beehiiv.com", "sharefile.com", "smugmug.com", "notion.so",
    "upstash.io", "neon.tech",
    "planetscale.com", "xata.sh", "back4app.com", "hygraph.com", "contentful.com",
    "sanity.io", "adalo.com", "weweb.io", "builder.io", "ecwid.com", "payhip.com",
    "convertkit.com", "mailchimp.com", "klaviyo.com", "getresponse.com",
    "campaignmonitor.com", "customer.io", "helpscout.com", "zoho.com", "intercom.io",
    "drift.com", "hubspot.com"];
  for (const suf of parents) {
    hold({ type: "fetch", url: `https://tenant1.${suf}/x` },
      { ...DEFAULT_POLICY, allowedHosts: [suf] });
    assert.throws(() => mergePolicies({ ...DEFAULT_POLICY, allowedHosts: [suf] }), suf);
    assert.throws(() => new AllowlistStore([suf]), suf);
  }
  allow({ type: "fetch", url: "https://tenant1.pipedrive.com/x" },
    { ...DEFAULT_POLICY, allowedHosts: ["tenant1.pipedrive.com"] });
});

test("r32A8: redirect keys, digit suffixes, %5c values, encoded hops", () => {
  for (const k of ["continueTo", "departTo", "headTo", "leaveTo", "hop", "navigate",
    "route", "root", "login", "logout", "saml", "entryPoint", "startPage", "homePage",
    "landingPage",
    "callback2", "targetUrl2", "path2", "uri2", "link2", "href2", "location2",
    "address2", "site2", "domain2", "server2", "endpoint2", "webhook2", "callbackUrl2",
    "successUrl2", "cancelUrl2"])
    hold({ type: "list", params: { [k]: "https://evil.com/x" } });
  for (const k of ["errorUrl", "finalUrl", "goToUrl", "loginUrl", "logoutUrl",
    "oauthUrl", "ssoUrl"])
    hold({ type: "list", params: { [k]: "%5cevil.com" } });
  for (const location of ["%5cevil.com", "%5c%5cevil.com", "%2f%2fevil.com",
    "/%5cevil.com", "%09//evil.com", "%0a//evil.com", "/%2fevil.com", "%2fevil.com"])
    assert.equal(evaluateRedirectHop({
      from: "https://example.com/a", location, policy: P,
    }).decision, "require_approval", location);
  assert.equal(evaluateRedirectHop({
    from: "https://example.com/a", location: "/dashboard", policy: P,
    resolvedAddresses: ["93.184.216.34"],
  }).decision, "allow");
  allow({ type: "list", params: { next: "/dashboard" } });
});

// --- B: searched-transform carriers + performance ---
const vigLayer = (layer, key) => [...layer].map((c, i) => {
  if (!/[a-zA-Z]/.test(c)) return c;
  const k = key[i % key.length].charCodeAt(0) - 97;
  const base = c <= "Z" ? 65 : 97;
  return String.fromCharCode(base + (c.charCodeAt(0) - base + k) % 26);
}).join("");
const affine = (s, a, b) => s.replace(/[a-zA-Z]/g, (c) => {
  const base = c <= "Z" ? 65 : 97;
  return String.fromCharCode(base + (a * (c.charCodeAt(0) - base) + b) % 26);
});
const autokey = (layer, primer) => {
  const pl = [...layer].filter((c) => /[a-zA-Z]/.test(c))
    .map((c) => c.toLowerCase().charCodeAt(0) - 97);
  const ks = [...primer].map((c) => c.charCodeAt(0) - 97).concat(pl);
  let li = 0;
  return [...layer].map((c) => {
    if (!/[a-zA-Z]/.test(c)) return c;
    const base = c <= "Z" ? 65 : 97;
    return String.fromCharCode(base + (c.charCodeAt(0) - base + ks[li++]) % 26);
  }).join("");
};
const streams = (str, n) => {
  const out = Array.from({ length: n }, () => "");
  [...str].forEach((c, i) => { out[i % n] += c; });
  return out;
};
function benignFields(n, len, seed = 42, alpha =
  "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") {
  const out = []; let x = seed;
  for (let i = 0; i < n; i++) {
    let s = "";
    for (let j = 0; j < len; j++) {
      x = (x * 1103515245 + 12345) % 2147483648; s += alpha[x % alpha.length];
    }
    out.push(s);
  }
  return out;
}
const payloadOf = (fields) =>
  Object.fromEntries(fields.map((f, i) => ["f" + i, f]));

test("r32B1: base32 glued prefixes, lowercase consistency, affine/autokey b32", () => {
  caught({ q: "x" + b32(S) });
  caught({ q: "x-" + b32(S) });
  caught({ q: "x_" + b32(S) });
  caught({ q: "data=" + b32(S) });
  caught({ q: "abcdefghijklmnopqr" + b32(S) }); // glued 18
  caught({ q: "x" + b32(S).toLowerCase() });
  caught({ q: "abc" + b32(S).toLowerCase() });
  caught({ q: "x" + vigLayer(b32(S), "lemon") });
  caught({ q: "data=" + vigLayer(b32(S), "lemon") });
  caught({ q: affine(b32(S), 5, 7) });
  caught({ q: affine(b32(S).toLowerCase(), 5, 7) });
  caught({ q: autokey(b32(S), "lemon") });
  clean({ q: benignFields(1, 64, 7, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")[0] });
});

test("r32B2: interleave crowding 6+27, pad13, head pad9, Caesar step 3", () => {
  const st = streams(S, 6);
  caught(payloadOf([...st, ...benignFields(27, st[0].length)]));
  caught(payloadOf([...st, ...benignFields(26, st[0].length)])); // crowd32 eval consistency
  const pad = [...st]; pad[0] += "x".repeat(13);
  caught(payloadOf(pad));
  const head = [...st]; head[0] = "x".repeat(9) + head[0];
  caught(payloadOf(head));
  caught(payloadOf(st.map((s, i) => s.replace(/[a-zA-Z]/g, (c) => {
    const b = c <= "Z" ? 65 : 97;
    return String.fromCharCode(b + (c.charCodeAt(0) - b + 3 * i) % 26);
  }))));
  clean(payloadOf(benignFields(33, 6, 123)));
});

test("r32B3: char-code variants consistent across scan/evaluate/redact", () => {
  caught({ q: [...S].flatMap((c) =>
    [128, 64, 32, 16, 8, 4, 2, 1].map((m) => !(c.charCodeAt(0) & m))) }); // bool inverted
  caught({ q: [...S].flatMap((c) =>
    [128, 64, 32, 16, 8, 4, 2, 1].map((m) => (c.charCodeAt(0) & m) ? 1 : 0)) }); // 0/1 bits
  caught({ q: [...S].flatMap((c) =>
    [128, 64, 32, 16, 8, 4, 2, 1].map((m) => (c.charCodeAt(0) & m) ? 0 : 1)) }); // 0/1 inverted
  caught({ q: [...S].map((c) => c.charCodeAt(0) + 1) });
  caught({ q: [...S].map((c) => c.charCodeAt(0) ^ 1) });
  caught({ q: [...S].map((c) => ({ code: String(c.charCodeAt(0)) })) });
  clean({ q: Array.from({ length: 64 }, (_, i) => i % 3) });
});

test("r32B4: redacted markers are inert; benign hex/alnum fields do not hold", () => {
  clean({ a: "[REDACTED]", b: "[REDACTED]", c: "[REDACTED]", d: "[REDACTED]" });
  clean({ q: "REDACTED".repeat(8) });
  clean(payloadOf(benignFields(16, 64, 7, "0123456789abcdef")));
  clean(payloadOf(benignFields(16, 64, 7, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")));
  clean(payloadOf(benignFields(32, 64)));
});

test("r32B5: performance cliffs (redacted/sk fields, hex shards, audit reasons)", () => {
  // Cold-process round-32 measurements: redacted4 scan ~15ms (was
  // seconds), 32x sk- redact ~25ms (was >25s), hex-shard redact
  // ~20ms, audit 50x100KB reasons bounded by 1024-char window.
  // Bounds are loose for shared-VM jitter, tight vs the old cliffs.
  let t0 = Date.now();
  const markers = payloadOf(Array.from({ length: 32 }, () => "[REDACTED]"));
  assert.equal(scanPayload(markers), false);
  redact(markers);
  assert.ok(Date.now() - t0 < 5000, `markers took ${Date.now() - t0}ms`);

  t0 = Date.now();
  const skFields = payloadOf(Array.from({ length: 32 },
    (_, i) => "sk-" + benignFields(1, 61, 100 + i)[0]));
  redact(skFields);
  assert.ok(Date.now() - t0 < 10000, `32 sk redact took ${Date.now() - t0}ms`);

  t0 = Date.now();
  const h = hex(S);
  redact({ a: h.slice(0, 24), b: h.slice(24, 48), c: h.slice(48) });
  assert.ok(Date.now() - t0 < 5000, `hex shards redact took ${Date.now() - t0}ms`);

  t0 = Date.now();
  const log = new AuditLog(null);
  log.append({
    agentDid: "did:test", action: { type: "list" }, decision: "allow",
    reasons: Array.from({ length: 50 }, () => "x".repeat(100000)),
  });
  assert.ok(Date.now() - t0 < 5000, `audit reasons took ${Date.now() - t0}ms`);
  assert.equal(log.entries[0].reasons.length, 50);
  assert.ok(log.entries[0].reasons.every((r) => r.length <= 512));
});
