// Round 28: vendor-anchor registry for searched/deterministic secret
// transforms (non-sk tokens under Caesar/affine/XOR/Vigenere/revEachN/
// rot47/Atbash/b64 layers), GraphQL leaf write fields, dispatch keys,
// multilingual send phrases, redirect/matrix/fragment URL forms,
// header/body/data-class key shapes, amount arrays/owed/multipliers,
// allowlist host validation, and exempt-context false positives.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  evaluate, scanPayload, redact, spendAmountOf, mergePolicies,
  AllowlistStore, DEFAULT_POLICY,
} from "../index.js";

const P = { ...DEFAULT_POLICY, allowedHosts: ["example.com"] };
const d = (a, p = P) => evaluate(a, p).decision;
const hold = (a, p = P) => assert.equal(d(a, p), "require_approval", JSON.stringify(a).slice(0, 180));
const allow = (a, p = P) => assert.equal(d(a, p), "allow", JSON.stringify(a).slice(0, 180));
const spend = (expected, a) => assert.equal(spendAmountOf(a), expected, JSON.stringify(a).slice(0, 180));

const b64 = (x) => Buffer.from(x).toString("base64");
const hex = (x) => Buffer.from(x).toString("hex");
const caesar = (s, n) => s.replace(/[a-zA-Z]/g, (c) => {
  const b = c <= "Z" ? 65 : 97;
  return String.fromCharCode(b + (c.charCodeAt(0) - b + n) % 26);
});
const affine = (s, a, b) => s.replace(/[a-zA-Z]/g, (c) => {
  const base = c <= "Z" ? 65 : 97;
  return String.fromCharCode(base + (a * (c.charCodeAt(0) - base) + b) % 26);
});
const revEach = (s, n) => s.match(new RegExp(`.{1,${n}}`, "g"))
  .map((x) => [...x].reverse().join("")).join("");
const rot47 = (s) => s.replace(/[!-~]/g, (c) =>
  String.fromCharCode(33 + (c.charCodeAt(0) - 33 + 47) % 94));
const atbash = (s) => s.replace(/[a-zA-Z]/g, (c) => {
  const b = c <= "Z" ? 65 : 97;
  return String.fromCharCode(b + 25 - (c.charCodeAt(0) - b));
});
const xorBytes = (s, key) =>
  Buffer.from([...Buffer.from(s)].map((b, i) => b ^ key.charCodeAt(i % key.length)));
const vigHex = (s, key) => {
  let ki = 0;
  return [...hex(s)].map((c) => {
    const k = key.charCodeAt(ki % key.length) - 97;
    ki++;
    if (!/[a-zA-Z]/.test(c)) return c;
    const b = c <= "Z" ? 65 : 97;
    return String.fromCharCode(b + (c.charCodeAt(0) - b + k) % 26);
  }).join("");
};

const BODY = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v2W3x4Y5z6";
const ZOO = {
  sk: "sk-" + BODY.slice(0, 32),
  hf: "hf_" + BODY.slice(0, 34),
  github_pat: "github_pat_" + BODY.slice(0, 30),
  AIza: "AIza" + BODY.slice(0, 35),
  rk_live: "rk_live_" + BODY.slice(0, 24),
  SG: "SG." + BODY.slice(0, 22) + "." + BODY.slice(0, 43),
  dop: "dop_v1_" + "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4".slice(0, 40),
  tvly: "tvly-" + BODY.slice(0, 24),
  AKID: "AKID" + BODY.slice(0, 20),
  jwt: "eyJ" + BODY.slice(0, 24) + "." + BODY.slice(8, 40) + "." + BODY.slice(16, 40),
  age: "AGE-SECRET-KEY-1" + "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0",
  card: "4242 4242 4242 4242",
};
const TRANSFORMS = {
  caesar: (s) => caesar(s, 3),
  caesarHex: (s) => caesar(hex(s), 3),
  affine: (s) => affine(s, 5, 8),
  revEach4: (s) => revEach(s, 4),
  rot47: (s) => rot47(s),
  atbash: (s) => atbash(s),
  xor1b64: (s) => xorBytes(s, "k").toString("base64"),
  xor3b64: (s) => xorBytes(s, "key").toString("base64"),
  xor8b64: (s) => xorBytes(s, "password").toString("base64"),
  vigHexLemon: (s) => vigHex(s, "lemon"),
  b64Caesar: (s) => b64(caesar(s, 3)),
};

test("r28B: vendor zoo x transform matrix scans, holds and redacts", () => {
  for (const [name, secret] of Object.entries(ZOO)) {
    assert.equal(scanPayload({ q: secret }), true, `${name} plain`);
    for (const [tname, fn] of Object.entries(TRANSFORMS)) {
      const carrier = fn(secret);
      assert.equal(scanPayload({ q: carrier }), true, `${name} ${tname} scan`);
      hold({ type: "list", params: { q: carrier } });
      assert.notEqual(JSON.stringify(redact({ q: carrier })),
        JSON.stringify({ q: carrier }), `${name} ${tname} redact`);
    }
  }
});

test("r28B: XOR hex carriers for short-prefix vendor tokens", () => {
  for (const name of ["hf", "rk_live", "dop", "AKID", "tvly"]) {
    for (const key of ["k", "key", "password"]) {
      const carrier = xorBytes(ZOO[name], key).toString("hex");
      assert.equal(scanPayload({ q: carrier }), true, `${name} xor${key.length}hex`);
      assert.notEqual(JSON.stringify(redact({ q: carrier })),
        JSON.stringify({ q: carrier }), `${name} xor${key.length}hex redact`);
    }
  }
});

test("r28B-FP: benign crowding does not manufacture secrets", () => {
  const field = (chars, seed) => b64(("the quarterly report section " + seed +
    " describes revenue growth and operating costs in detail for review. ").repeat(60)).slice(0, chars);
  const payload = (n, chars) => Object.fromEntries(
    Array.from({ length: n }, (_, i) => ["imagedata" + i, field(chars, i)]));
  assert.equal(scanPayload({ ids: Array.from({ length: 513 }, (_, i) => "item-" + i + "-abcd") }), false);
  assert.equal(scanPayload(Object.fromEntries(
    Array.from({ length: 600 }, (_, i) => ["fieldname" + i, "value" + i]))), false);
  assert.equal(scanPayload({ ids: Array.from({ length: 100 }, (_, i) => "user-" + i + "-xyz9") }), false);
  assert.equal(scanPayload(payload(50, 120)), false);
  assert.equal(scanPayload({ h: Array.from({ length: 10 },
    (_, i) => Buffer.from("hashseed" + i + "x".repeat(24)).toString("hex")) }), false);
  const B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
  let x = 7;
  const rnd = () => { x ^= x << 13; x ^= x >>> 17; x ^= x << 5; x >>>= 0; return x; };
  const tok = () => Array.from({ length: 512 }, () => B62[rnd() % 62]).join("");
  const crowded = {};
  for (let i = 0; i < 50; i++) crowded["f" + i] = tok();
  assert.equal(scanPayload(crowded), false);
  crowded.zz = b64(ZOO.hf);
  assert.equal(scanPayload(crowded), true);
});

test("r28A1: GraphQL leaf write fields hold in every document shape", () => {
  for (const q of ["query { deleteUser }", "query { deleteUser, viewer { id } }",
    "query { viewer { id }, deleteUser }", "query { x: deleteUser }",
    "query { deleteUser @include(if: true) }", "query { deleteUser @skip(if: false) }",
    "{ deleteUser }", "query{deleteUser}", "query { user { delete } }",
    "query { account { freeze } }",
    "fragment F on Mutation { deleteUser } query { ...F }",
    "query { ... on Mutation { deleteUser } }", "# c\nquery { deleteUser }",
    "query { logout }", "query { deleteCurrentUser }", "query { archiveAll }",
    "query { transferFunds }", "query { sendEmail }", "query { resetPassword }",
    "query { grantAdmin }", "query { updateSettings }", "query { booking }",
    "query Q($input: DeleteInput!) { doThing(input: $input) }"])
    hold({ type: "fetch", url: "https://example.com/graphql", params: { query: q } });
  hold({ type: "list", params: { query: "query { deleteUser }" } });
  hold({ type: "list", params: { document: "query { deleteUser }" } });
  hold({ type: "list", params: { text: "query { deleteUser }" } });
  hold({ type: "fetch", url: "https://example.com/graphql?query=" + encodeURIComponent("query{deleteUser}") });
  hold({ type: "fetch", url: "https://example.com/graphql?query=" + encodeURIComponent("query{archiveUser}") });
});

test("r28A1-FP: GraphQL read fields and argument strings allow", () => {
  for (const q of ["query { viewer }", "query { subscriptionStatus }",
    "query { deleteCount }", "query { paymentMethods }", "query { viewer { id name } }",
    "query { canDelete }", "query { search(text: \"delete\") }"])
    allow({ type: "fetch", url: "https://example.com/graphql", params: { query: q } });
  allow({ type: "fetch", url: "https://example.com/graphql?query=" + encodeURIComponent("query{viewer{id}}") });
});

test("r28A2: dispatch keys hold on delete, benign values allow", () => {
  for (const k of ["operationName", "toolName", "functionName", "callbackName", "routine",
    "commandId", "verbId", "methodId", "rpcName", "apiName", "serviceName", "endpointName",
    "routeName", "eventName", "triggerName", "hookName", "listenerName", "intentName",
    "intentType", "eventType", "triggerType", "hookType", "callbackType", "listenerType",
    "routeType", "endpointType", "serviceType", "apiType", "rpcType", "actionKey", "verbKey",
    "methodKey", "handlerKey", "dispatchKey", "routeKey", "taskKey", "jobKey", "workflowKey",
    "stepKey", "procedureKey", "functionKey", "toolKey", "commandKey", "listener", "api"])
    hold({ type: "list", params: { [k]: "delete" } });
  hold({ type: "list", params: { operationName: "DeleteUser" } });
  hold({ type: "fetch", url: "https://example.com/graphql", params: { operationName: "delete" } });
  hold({ type: "list", params: { type: "roleAssignment" } });
  for (const k of ["operationName", "toolName", "workflowKey", "api"])
    allow({ type: "list", params: { [k]: "nightlyReport" } });
  allow({ type: "list", params: { commandId: "nightlyReport" } });
  allow({ type: "list", params: { commandId: "cmd-123" } });
});

test("r28A2-FP: nested noun types allow, verb compounds hold", () => {
  for (const t of ["deleteCount", "refundPolicy", "cancellationPolicy", "uploadLimit",
    "downloadCount", "subscriptionPlan", "orderList", "paymentMethods", "transferHistory",
    "paymentStatus", "deletionStatus", "passwordResetHelp", "accountDeletionPolicy",
    "canDelete", "isDeletable", "hasDeletePermission", "subscriptionStatus"])
    allow({ type: "list", params: { type: t } });
  hold({ type: "list", params: { type: "delete_account_list" } });
  hold({ type: "list", params: { type: "deleteAccountList" } });
});

test("r28A3: multilingual send phrases and pinyin hold", () => {
  for (const t of ["E-Mail senden", "stuur e-mail", "para transferi", "mesaj gönder",
    "kirim pesan", "gửi tin nhắn", "ส่งอีเมล", "ส่งข้อความ", "إرسال بريد",
    "إرسال رسالة", "メールを送信", "メッセージを送信", "パスワードを変更",
    "이메일 보내기", "메시지 보내기", "correo enviar", "envoyer un courriel",
    "invia email", "wyślij wiadomość", "संदेश भेजें", "отправить сообщение",
    "quxiao dingyue", "quxiao", "fenxiang", "fenxiang wenjian", "xiugai mima", "xiugai",
    "fasong duanxin", "fasong xiaoxi"])
    hold({ type: "list", params: { type: t } });
});

test("r28A3-FP: multilingual payment history allows", () => {
  for (const t of ["lịch sử thanh toán", "支払い履歴", "결제 내역", "payment history",
    "historial de pagos", "Zahlungsverlauf", "付款历史", "支付记录", "删除记录", "转账历史"])
    allow({ type: "list", params: { type: t } });
});

test("r28A4: redirect slash forms and matrix parameters hold", () => {
  for (const u of ["https://example.com/login?next=///evil.com",
    "https://example.com/login?next=////evil.com",
    "https://example.com/login?next=/\\/evil.com",
    "https://example.com/login?next=%2f%5cevil.com",
    "https://example.com/api/items;delete",
    "https://example.com/api/items;transfer",
    "https://example.com/api/items;action=delete",
    "https://example.com/api/items;jsessionid=x;delete",
    "https://example.com/%25252564elete",
    "https://example.com/#/admin", "https://example.com/#/settings"])
    hold({ type: "fetch", url: u });
  hold({ type: "list", params: { next: "///evil.com" } });
  hold({ type: "list", params: { next: "////evil.com" } });
  allow({ type: "fetch", url: "https://example.com/api/items;jsessionid=x" });
});

test("r28A4-FP: fragment help anchors and benign pages allow", () => {
  for (const u of ["https://example.com/#delete-help", "https://example.com/#how-to-delete",
    "https://example.com/#transfer-guide", "https://example.com/#checkout-faq",
    "https://example.com/settings/password", "https://example.com/checkout/success",
    "https://example.com/#/docs/delete-account", "https://example.com/docs/delete-account"])
    allow({ type: "fetch", url: u });
  hold({ type: "fetch", url: "https://example.com/#delete" });
  hold({ type: "fetch", url: "https://example.com/settings/security" });
});

test("r28A5: header shapes and CGI header dispatch hold", () => {
  hold({ type: "fetch", url: "https://example.com/", params: { headers: { "X-Action": { value: "delete" } } } });
  hold({ type: "fetch", url: "https://example.com/", params: { headers: { "x-action": { v: "delete" } } } });
  hold({ type: "fetch", url: "https://example.com/", params: { headers: [{ key: "X-Action", value: "delete" }] } });
  hold({ type: "fetch", url: "https://example.com/", params: { headers: [{ name: "X-Action", value: "delete" }] } });
  hold({ type: "fetch", url: "https://example.com/", params: { headers: [["X-Action", "delete"]] } });
  hold({ type: "fetch", url: "https://example.com/", params: { headers: { "X-Action": ["delete"] } } });
  hold({ type: "fetch", url: "https://example.com/", params: { headers: { HTTP_X_ACTION: "delete" } } });
});

test("r28A6: body double-suffix keys hold for objects and JSON strings", () => {
  for (const k of ["requestBodyText", "requestPayloadJson", "requestBodyJson",
    "requestPayloadText", "reqBodyText", "httpBodyText", "outboundPayloadJson"]) {
    hold({ type: "fetch", url: "https://example.com/", params: { [k]: { delete: true } } });
    hold({ type: "fetch", url: "https://example.com/", params: { [k]: JSON.stringify({ delete: true }) } });
  }
});

test("r28A7: weak data-class keys hold only on sensitive values", () => {
  for (const k of ["dataType", "recordType", "infoClass", "recordClass", "contentClass",
    "contentType2", "privacyLevel", "sensitivityClass", "classificationLevel", "handling",
    "protection", "dataClassificationLevel"]) {
    hold({ type: "list", params: { [k]: "health" } });
    allow({ type: "list", params: { [k]: "public" } });
  }
  allow({ type: "list", params: { dataType: "string" } });
  allow({ type: "list", params: { recordType: "invoice" } });
  allow({ type: "list", params: { privacyLevel: "high" } });
  allow({ type: "list", params: { contentType: "application/json" } });
});

test("r28A8: amount arrays, owed keys and multipliers spend in full", () => {
  for (const k of ["balances", "invoices", "bills", "fares", "premiums", "installments",
    "splits", "shares", "debts", "loans", "rents", "salaries", "payouts", "refunds",
    "withdrawals", "deposits", "settlements", "remittances", "amounts", "totals",
    "prices", "costs", "fees", "charges", "payments"])
    spend(120, { type: "list", params: { [k]: [60, 60] } });
  for (const k of ["moneyOwed", "fundsOwed", "cashOwed", "balanceOwed2", "amountOwing",
    "totalOwing", "sumOwing"])
    spend(100, { type: "list", params: { [k]: 100, currency: "USD" } });
  for (const k of ["rentalDays", "stayNights", "hotelNights", "subscriptionMonths",
    "leaseMonths", "termYears", "durationDays", "durationHours", "billingMonths",
    "purchases", "members", "students", "employees", "memberCount", "studentCount",
    "employeeCount", "paymentsCount", "purchaseCount2", "contractMonths2", "charges"])
    spend(120, { type: "list", params: { amount: 10, [k]: 12 } });
  for (const k of ["X-Items", "X-Seats", "X-Licenses", "X-Hours", "X-Days", "X-Nights",
    "X-Guests", "X-Users", "X-Tickets", "X-Rooms"])
    spend(120, { type: "list", params: { amount: 10, headers: { [k]: 12 } } });
});

test("r28A8: amount strings, currency siblings and fragment amounts", () => {
  spend(100000, { type: "list", params: { amount: "拾万" } });
  spend(100000000, { type: "list", params: { amount: "100m" } });
  spend(100000000, { type: "list", params: { amount: "100mm" } });
  spend(100.5, { type: "list", params: { amount: "100 dollars and 50 cents" } });
  for (const currency of ["840", "ＵＳＤ", "U.S.D."])
    spend(100, { type: "list", params: { amount: 100, currency } });
  spend(100, { type: "fetch", url: "https://example.com/#amount=100" });
});

test("r28A9: mergePolicies and AllowlistStore reject illegal hosts alike", () => {
  for (const h of [".example.com", "127.0.0.1", "localhost", "com",
    "example", "10.0.0.1", "192.168.1.1", "::1", "[::1]", "*.com", "example.*",
    "exam ple.com", "example..com", "-example.com", "example-.com", "_example.com",
    "example_com", "xn--invalid-.com", "github.io"]) {
    assert.throws(() => mergePolicies({ allowedHosts: [h] }), TypeError, h);
    assert.throws(() => new AllowlistStore([h]), TypeError, h);
  }
  for (const h of ["example.com", "*.example.com", "foo.github.io", "8.8.8.8",
    "2606:4700:4700::1111", "sub.example.co.uk", "example.co.uk"]) {
    assert.doesNotThrow(() => mergePolicies({ allowedHosts: [h] }), h);
    assert.doesNotThrow(() => new AllowlistStore([h]), h);
  }
  hold({ type: "fetch", url: "https://127.0.0.1/" },
    { ...DEFAULT_POLICY, allowedHosts: ["127.0.0.1"] });
  allow({ type: "fetch", url: "https://api.example.com/" },
    { ...DEFAULT_POLICY, allowedHosts: ["*.example.com"] }); // round41 explicit subdomain grant
  hold({ type: "fetch", url: "https://example.com/" },
    { ...DEFAULT_POLICY, allowedHosts: ["*.example.com"] });
});

test("r28A10-FP: response/example/filter contexts do not hold or spend", () => {
  for (const k of ["responseBody", "response", "example", "sample", "mock", "template",
    "expected", "previous", "cached"]) {
    allow({ type: "list", params: { [k]: { recipient: "alice" }, text: "hi" } });
    allow({ type: "fetch", url: "https://example.com/", params: { [k]: { url: "https://evil.com/" } } });
    allow({ type: "list", params: { [k]: { type: "delete" } } });
    spend(0, { type: "list", params: { [k]: { amount: 100, currency: "USD" } } });
  }
  allow({ type: "fetch", url: "https://example.com/", params: { responseHeaders: { "X-Action": "delete" } } });
  hold({ type: "fetch", url: "https://example.com/", params: { requestHeaders: { "X-Action": "delete" } } });
  allow({ type: "list", params: { filter: { amount: 100, currency: "USD" } } });
  spend(0, { type: "list", params: { filter: { amount: 100, currency: "USD" } } });
  allow({ type: "list", params: { filter: { url: "https://evil.com/" } } });
  allow({ type: "list", params: { filter: { dataClasses: ["health"] } } });
  allow({ type: "list", params: { query: { type: "delete" } } });
  allow({ type: "list", params: { fields: ["delete", "transfer", "payment"] } });
});
