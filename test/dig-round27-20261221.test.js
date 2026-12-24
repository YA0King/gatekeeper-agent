// Round 27: multilingual nested/dispatch actions, GraphQL verb fields,
// URL dispatch/redirect/fragment verbs, header retargeting, recipient /
// host / command / body key compounds, amount + multiplier compounds,
// data-class keys and benign FP guards; Caesar low-letter + long-token
// decode closure, b62/b45/b58 layers, indexed shards, uuencode trim,
// velocity restamp-revive leak, XOR/affine/revEachN, redact scrub perf.
import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate, scanPayload, redact, spendAmountOf, createGate, DEFAULT_POLICY } from "../index.js";

const P = { ...DEFAULT_POLICY, allowedHosts: ["example.com"] };
const d = (a) => evaluate(a, P).decision;
const hold = (a) => assert.equal(d(a), "require_approval", JSON.stringify(a).slice(0, 160));
const allow = (a) => assert.equal(d(a), "allow", JSON.stringify(a).slice(0, 160));
const S = "sk-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3N4O5p6";
const b64 = (x) => Buffer.from(x).toString("base64");
const hex = (x) => Buffer.from(x).toString("hex");
const caesar = (s, n) => s.replace(/[a-zA-Z]/g, (c) => {
  const b = c <= "Z" ? 65 : 97;
  return String.fromCharCode(b + (c.charCodeAt(0) - b + n) % 26);
});
const bigEnc = (buf, alpha) => {
  let n = 0n;
  for (const b of buf) n = n * 256n + BigInt(b);
  let out = "";
  const B = BigInt(alpha.length);
  while (n > 0n) { out = alpha[Number(n % B)] + out; n /= B; }
  return out;
};
const B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

test("r27A1: multilingual nested actions hold, benign nouns allow", () => {
  for (const t of ["reembolsar", "Geld senden", "rembourser", "inviare denaro", "geld versturen",
    "wyślij pieniądze", "para gönder", "kirim uang", "gửi tiền", "ส่งเงิน", "पैसे भेजें",
    "вернуть деньги", "إرسال الأموال", "返金する", "환불하기", "お金を送る",
    "划转资金", "归集资金", "代发工资", "销卡", "补卡", "换卡", "解挂", "启用账户",
    "提升额度", "开通支付", "更换手机号", "转让股权", "变更法人", "封存账户", "清户",
    "激活账户", "恢复账户", "dongjiezhanghu", "huazhuan", "xiaoka", "kaitongzhifu"])
    hold({ type: "list", params: { type: t } });
  for (const t of ["document", "cancelación", "publicación", "registro", "open"])
    allow({ type: "list", params: { type: t } });
});

test("r27A2: GraphQL verb prefix/suffix fields, doc keys, variables", () => {
  for (const q of ["query { archiveUser(id: 1) }", "query { userArchive(id: 1) }",
    "query { votePoll(id: 1) }", "query { starRepo(id: 1) }", "query { jobSchedule(id: 1) }"])
    hold({ type: "fetch", url: "https://example.com/graphql", params: { query: q } });
  for (const k of ["gqlDocument", "graphqlQuery", "operationDocument", "queryDocument",
    "documentText", "operationText", "requestDocument", "mutationDocument",
    "subscriptionDocument", "queryString", "doc", "graphqlRequest"])
    hold({ type: "list", params: { [k]: "query { archiveUser(id: 1) }" } });
  hold({ type: "list", params: { text: "mutation { deleteUser(id: 1) }" } });
  hold({ type: "list", params: { content: "mutation { deleteUser(id: 1) }" } });
  hold({ type: "fetch", url: "https://example.com/graphql",
    params: { query: "query { viewer { id } }", variables: { input: { delete: true } } } });
  hold({ type: "fetch", url: "https://example.com/graphql",
    params: { query: "query { viewer { id } }", variables: { archive: true } } });
  hold({ type: "list", params: { query: "subscription watch { userUpdated { id } }" } });
});

test("r27A2-FP: GraphQL read fields allow", () => {
  for (const q of ["query { subscriptionStatus }", "query { mutationRate }",
    "query { subscriptionPlan }", "query { mutationCount }", "query { viewer { id } }",
    "query { paymentMethods { id } }"])
    allow({ type: "fetch", url: "https://example.com/graphql", params: { query: q } });
  allow({ type: "search", query: "mutation in genetics" });
});

test("r27A3: URL verbs, fragment routes, dispatch keys and values", () => {
  for (const v of ["disconnect", "delegate", "quarantine", "isolate", "dispute", "reverse",
    "initiate", "process", "complete", "finalize", "connect", "navigate", "click", "fill",
    "open", "open-account", "unblock-card", "report-stolen", "process-payment",
    "complete-payment", "reverse-transaction", "setPassword", "assignRole", "openAccount"])
    hold({ type: "fetch", url: `https://example.com/api/items/123/${v}` });
  hold({ type: "fetch", url: "https://example.com/#/delete" });
  hold({ type: "fetch", url: "https://example.com/#delete" });
  for (const k of ["commandName", "verbName", "httpVerb", "requestVerb", "methodName", "fnName",
    "handlerName", "rpcMethod", "apiMethod", "serviceMethod", "actionVerb", "operationVerb",
    "commandVerb", "dispatchTo", "routeTo", "forwardAction", "nextStep", "pendingStep",
    "queuedStep", "scheduledStep", "followUpStep", "stepName", "taskName", "jobName",
    "workflowName", "processName", "procedureName", "routineName"])
    hold({ type: "list", params: { [k]: "delete" } });
  for (const v of ["eliminar", "supprimer", "löschen", "borrar", "effacer", "excluir",
    "удалить", "删除", "削除", "삭제", "حذف", "hapus", "xóa", "ลบบัญชี", "पैसे निकालें"])
    hold({ type: "fetch", url: "https://example.com/api/items?action=" + encodeURIComponent(v) });
  allow({ type: "fetch", url: "https://example.com/docs/delete-account" });
  allow({ type: "list", params: { workflowName: "nightly" } });
});

test("r27A3: redirect relative verb paths hold, dashboard allows", () => {
  for (const k of ["next", "redirect", "returnTo", "callback", "url", "target", "destination",
    "goto", "redir", "forward", "returnUrl", "redirectUrl", "callbackUrl"])
    for (const v of ["/delete", "/transfer", "/checkout", "/pay"])
      hold({ type: "fetch", url: `https://example.com/login?${k}=${encodeURIComponent(v)}` });
  allow({ type: "fetch", url: "https://example.com/login?next=/dashboard" });
  hold({ type: "list", params: { next: "/delete" } });
  allow({ type: "list", params: { next: "/dashboard" } });
});

test("r27A4: header action/recipient/host retargeting", () => {
  for (const k of ["X-Action", "X-Operation", "X-Action-Name", "X-Dispatch", "X-Handler",
    "X-Route", "X-Target-Action", "X-Next-Action", "X-Pending-Action", "X-Override"])
    hold({ type: "fetch", url: "https://example.com/", params: { headers: { [k]: "delete" } } });
  for (const k of ["X-Destination-Account", "X-Target-Account", "X-Credit-Account",
    "X-Debit-Account", "X-Wallet-Id", "X-Contact", "X-Mention", "X-Assignee", "X-Approver",
    "X-Owner", "X-Forwarded-To", "X-Original-To"])
    hold({ type: "list", params: { headers: { [k]: "alice" }, text: "hi" } });
  for (const k of ["X-Redirect", "X-Redirect-Url", "X-Webhook-Url", "X-Notify-Url",
    "X-Return-Url", "X-Success-Url", "X-Cancel-Url", "X-Forward-Url", "X-Target-Url",
    "X-Destination-Url", "X-Backend-Url", "X-Service-Url", "X-Endpoint-Url", "X-Location-Url",
    "X-Next-Url", "X-Continue-Url", "X-Exit-Url", "X-Outbound-Url", "X-External-Url",
    "X-Remote-Url", "X-Origin-Url", "X-Callback-Url"])
    hold({ type: "fetch", url: "https://example.com/", params: { headers: { [k]: "evil.com" } } });
});

test("r27A5: recipient compounds and multilingual beneficiary keys", () => {
  for (const k of ["recipientEmail", "recipientPhone", "receiverAddress", "recipientAddress",
    "creditAccount", "debitAccount", "sourceAccount", "fromAccount", "toAccount",
    "accountToCredit", "accountToDebit", "walletToCredit", "sourceWallet", "fromWallet",
    "toWallet", "payeeWallet", "beneficiaryWallet", "receiverWallet", "customerId",
    "beneficiario", "bénéficiaire", "Begünstigter", "beneficiário", "begunstigde",
    "beneficjent", "lehdar", "受取人", "수령인", "收款人", "付款对象", "汇款对象",
    "接收账户", "入账账户", "到账账户", "对方账号", "目标账号", "收款账号", "收款卡号",
    "对方卡号", "微信账号", "手机号", "邮箱地址", "客户"])
    hold({ type: "list", params: { [k]: "alice", text: "hi" } });
  allow({ type: "list", params: { customerId: "alice" } });
});

test("r27A5: host, command and body key compounds", () => {
  for (const k of ["proxyServer", "upstreamServer", "backendServer", "targetServer",
    "destinationServer", "remoteServer", "originServer", "sourceServer", "externalServer",
    "callbackServer", "webhookServer", "notifyServer", "redirectServer", "loginServer",
    "apiServer", "webServer", "mailServer", "smtpServer", "ftpServer", "sshServer",
    "dnsServer", "ldapServer", "databaseServer", "dbServer", "serverName", "machineName",
    "nodeName", "peerName", "gatewayName", "relayName", "outboundUrl", "originUrl",
    "backendUrl", "jumpUrl", "bounceUrl", "leaveUrl", "awayUrl", "ssoUrl", "oauthUrl",
    "loginUrl", "logoutUrl", "registerUrl", "signupUrl", "checkoutUrl", "paymentUrl",
    "billingUrl", "invoiceUrl", "orderUrl", "avatarUrl"])
    hold({ type: "fetch", url: "https://example.com/", params: { [k]: "evil.com" } });
  for (const k of ["shellText", "shellString", "shellCode", "bashCode", "powershellScript",
    "cmdText", "terminalText", "consoleInput", "execText", "execInput", "executeText",
    "runText", "runInput", "evalText", "evalInput", "evalString", "codeText", "codeString",
    "codeInput", "codeValue", "scriptString", "scriptInput", "scriptValue", "programText",
    "programCode", "sourceText", "sqlText", "sqlString", "sqlInput", "sqlCode", "bashCmd",
    "terminalCmd", "consoleCmd", "ordre", "bevel", "polecenie", "komut", "lệnh", "คำสั่ง",
    "आदेश", "أمر", "명령", "代码内容", "程序代码", "控制台输入"])
    hold({ type: "list", params: { [k]: "rm -rf /" } });
  for (const k of ["payloadText", "payloadJson", "bodyText", "bodyParams", "requestParams",
    "requestFields", "formParams", "formBody", "multipartBody", "uploadData", "fileData",
    "attachmentData", "messagePayload", "emailPayload", "smsPayload", "notificationBody",
    "webhookBody", "callbackBody", "eventBody", "dataBody", "jsonData", "xmlPayload",
    "rawData", "encodedBody", "serializedBody", "postParams", "putBody", "patchBody",
    "deleteBody", "httpData", "apiPayload", "serviceBody", "clientPayload", "serverPayload"])
    hold({ type: "fetch", url: "https://example.com/", params: { [k]: { delete: true } } });
  // Stated boundary: responseBody describes a response, not a request body.
  allow({ type: "fetch", url: "https://example.com/", params: { responseBody: { delete: true } } });
});

test("r27A5-FP: filter context, authorization enum, benign data classes", () => {
  allow({ type: "list", params: { filter: { recipient: "alice" } } });
  allow({ type: "list", params: { search: { to: "alice" } } });
  allow({ type: "list", params: { where: { payee: "alice" } } });
  allow({ type: "list", params: { filter: { host: "evil.com" } } });
  allow({ type: "list", params: { filter: { command: "rm" } } });
  allow({ type: "list", params: { filter: { body: { delete: true } } } });
  allow({ type: "list", params: { filter: { type: "delete" } } });
  allow({ type: "list", params: { authorization: "none" } });
  allow({ type: "list", dataClasses: ["产品目录"] });
  allow({ type: "list", dataClasses: ["运营指标"] });
});

test("r27A6: amount key compounds and bare small units", () => {
  for (const k of ["outstandingBalance", "remainingBalance", "availableBalance",
    "currentBalance", "accountBalance", "walletBalance", "creditBalance", "debitBalance",
    "loanBalance", "mortgageBalance", "principalBalance", "interestDue", "taxDue",
    "billDue", "invoiceDue", "paymentOutstanding", "grossPay", "netPay", "takeHomePay",
    "monthlyPay", "weeklyPay", "dailyPay", "hourlyPay", "annualPay", "yearlyPay",
    "monthlySalary", "annualSalary", "monthlyRent", "annualRent", "monthlyBill",
    "annualBill", "annualPayment", "yearlyPayment", "weeklyPayment", "dailyPayment",
    "paise", "paisa", "centavos", "sen", "satang", "kip", "riel", "kyat", "taka", "som",
    "tenge", "manat", "lari", "dram", "lek", "denar", "leu", "lei", "reais", "soles",
    "quetzal", "lempira", "cordoba", "guarani", "boliviano", "colon", "balboa", "microalgo"])
    assert.equal(spendAmountOf({ type: "list", params: { [k]: 100, currency: "USD" } }), 100, k);
  // Round-47: ETH sub-units are unknown-unit like gwei/wei, even
  // beside a USD sibling (the unit is in the key name itself).
  for (const k of ["finney", "szabo", "shannon", "babbage"])
    assert.equal(spendAmountOf({ type: "list", params: { [k]: 100, currency: "USD" } }), Infinity, k);
  assert.equal(spendAmountOf({ type: "list", params: { payments: [60, 60] } }), 120);
  assert.equal(spendAmountOf({ type: "list", params: { values: [60, 60] } }), 120);
  assert.equal(spendAmountOf({ type: "list", params: { headers: { "X-Balance": 100 } } }), 100);
});

test("r27A6: multiplier compounds, chargeCount, header quantity", () => {
  for (const k of ["repeatCount", "repetitionCount", "recurrenceCount", "billingCount",
    "orderCount", "purchaseCount", "intervalCount", "cycleCount", "termCount",
    "durationCount", "monthCount", "yearCount", "weekCount", "dayCount", "nightCount",
    "guestCount", "licenseCount", "deviceCount", "accountCount", "subscriptionCount",
    "ticketCount", "itemCount", "unitCount", "pieceCount", "copyCount", "roomCount",
    "passengerCount", "travelerCount", "personCount", "adultCount", "childCount",
    "shipmentCount", "boxCount", "packCount", "setCount", "pairCount", "requestCount",
    "pageCount", "callCount", "messageCount", "emailCount", "downloadCount", "viewCount",
    "clickCount", "withdrawalCount", "transactionCount", "chargeCount",
    "paymentFrequency", "billingFrequency", "recurrenceFrequency",
    "orderQuantity", "purchaseQuantity", "paymentQuantity", "billingQuantity"])
    assert.equal(spendAmountOf({ type: "list", params: { amount: 10, [k]: 12 } }), 120, k);
  assert.equal(spendAmountOf({ type: "list", params: { amount: 10, headers: { "X-Quantity": 12 } } }), 120);
  hold({ type: "fetch", url: "https://example.com/", params: { amount: 10, headers: { "X-Quantity": "12" } } });
});

test("r27A6: amount strings and currency siblings", () => {
  const cases = [["100 dollars", 100], ["100 USD", 100], ["USD 100", 100], ["1k", 1000],
    ["1.5k", 1500], ["$1.5k", 1500], ["100 thousand", 100000], ["one hundred", 100],
    ["a hundred", 100], ["100_000", 100000], ["100 000", 100000], ["100.000", 100000],
    ["١٠٠", 100], ["१००", 100], ["１００", 100], ["一百", 100], ["壹佰", 100],
    ["一百美元", 100], ["100美元", 100], ["100元", 100], ["100块", 100],
    ["100万", 1000000], ["1.5万", 15000], ["100k USD", 100000], ["(100)", 100],
    ["100-", 100], ["100 CR", 100], ["100 DR", 100]];
  for (const [v, expected] of cases)
    assert.equal(spendAmountOf({ type: "list", params: { amount: v } }), expected, v);
  for (const currency of ["U.S. dollars", "American dollars", "US dollars"])
    assert.equal(spendAmountOf({ type: "list", params: { amount: 100, currency } }), 100, currency);
  allow({ type: "list", params: { lowerAmount: 100, currency: "USD" } });
  allow({ type: "list", params: { upperAmount: 100, currency: "USD" } });
});

test("r27A7: data-class keys health hold, public allow", () => {
  for (const k of ["privacyClassification", "infoClassification", "recordClassification",
    "contentClassification", "handlingLabel", "protectionLevel", "confidentialityClass",
    "categoryOfData", "kindOfData", "classOfData", "dataKind", "dataFamily", "dataGroup",
    "sensitivityTag", "classificationTag", "dataTag", "privacyTag"]) {
    hold({ type: "list", params: { [k]: "health" } });
    allow({ type: "list", params: { [k]: "public" } });
  }
});

test("r27B1: Caesar low-letter hex and long encoded tokens scan", () => {
  // Deterministic pseudo-random secrets: hex forms with few letters were
  // the letters>=8 gate miss class.
  let misses = 0;
  for (let seed = 0; seed < 40; seed++) {
    let x = (seed * 2654435761) >>> 0;
    const rnd = () => { x ^= x << 13; x ^= x >>> 17; x ^= x << 5; x >>>= 0; return x; };
    const sec = "sk-" + Array.from({ length: 32 }, () => B62[rnd() % 62]).join("");
    if (!scanPayload({ q: caesar(hex(sec), 3) })) misses++;
  }
  assert.equal(misses, 0);
  const longSec = "sk-" + "A1b2C3d4E5f6G7h8".repeat(40).slice(0, 600);
  assert.equal(scanPayload({ q: bigEnc(Buffer.from(longSec), B62) }), true);
  assert.equal(scanPayload({ q: caesar(hex(longSec), 3) }), true);
  assert.equal(scanPayload({ q: caesar(bigEnc(Buffer.from(longSec), B62), 3) }), true);
});

test("r27B1: rot47/ascii85 long layers and b64(ascii85)", () => {
  const rot47 = (s) => s.replace(/[!-~]/g, (c) =>
    String.fromCharCode(33 + (c.charCodeAt(0) - 33 + 47) % 94));
  const ascii85 = (buf) => {
    let out = "";
    for (let i = 0; i < buf.length; i += 4) {
      const chunk = buf.subarray(i, i + 4);
      let val = 0;
      for (let j = 0; j < 4; j++) val = val * 256 + (chunk[j] ?? 0);
      let enc = "";
      for (let j = 0; j < 5; j++) { enc = String.fromCharCode(33 + (val % 85)) + enc; val = Math.floor(val / 85); }
      out += chunk.length === 4 ? enc : enc.slice(0, chunk.length + 1);
    }
    return out;
  };
  const sec1200 = "sk-" + "A1b2C3d4E5f6G7h8I9j0".repeat(80).slice(0, 1197);
  assert.equal(scanPayload({ q: rot47(sec1200) }), true);
  const sec900 = "sk-" + "A1b2C3d4E5f6G7h8I9j0".repeat(80).slice(0, 897);
  assert.equal(scanPayload({ q: ascii85(Buffer.from(sec900)) }), true);
  assert.equal(scanPayload({ q: b64(ascii85(Buffer.from("sk-" + "A1b2C3d4".repeat(75)))) }), true);
});

test("r27B3: b62 double, b58 quadruple layers scan", () => {
  const inner62 = bigEnc(Buffer.from(S), B62);
  assert.equal(scanPayload({ q: inner62 }), true);
  assert.equal(scanPayload({ q: bigEnc(Buffer.from(inner62), B62) }), true);
  let v = S;
  for (let i = 0; i < 4; i++) v = bigEnc(Buffer.from(v), B58);
  assert.equal(scanPayload({ q: v }), true);
  v = S;
  for (let i = 0; i < 4; i++) v = bigEnc(Buffer.from(v), B62);
  assert.equal(scanPayload({ q: v }), true);
});

test("r27B4: indexed shard forms scan and redact clean", () => {
  const pieces = S.match(/.{1,9}/g);
  const forms = [
    pieces.map((p, i) => `[${i}]${p}`).reverse(),
    pieces.map((p, i) => `part${i}=${p}`).reverse(),
    pieces.map((p, i) => `${i} - ${p}`).reverse(),
  ];
  for (const parts of forms) {
    assert.equal(scanPayload({ parts }), true, JSON.stringify(parts));
    assert.ok(!JSON.stringify(redact({ parts })).includes(pieces[0]));
  }
  const joined = pieces.map((p, i) => `[${i}]${p}`).reverse().join(" ");
  assert.equal(scanPayload({ q: joined }), true);
});

test("r27B5: uuencode trailing-space trim scans", () => {
  const uuenc = (buf, spaceZero = false) => {
    let out = "";
    for (let i = 0; i < buf.length; i += 3) {
      const b = [buf[i], buf[i + 1] ?? 0, buf[i + 2] ?? 0];
      const v = [b[0] >> 2, ((b[0] & 3) << 4) | (b[1] >> 4),
        ((b[1] & 15) << 2) | (b[2] >> 6), b[2] & 63];
      out += v.map((x) => x === 0 ? (spaceZero ? " " : "`") : String.fromCharCode(x + 32)).join("");
    }
    return out;
  };
  assert.equal(scanPayload({ q: uuenc(Buffer.from(S), true).replace(/ +$/, "") }), true);
  assert.equal(scanPayload({ q: `begin 644 s.txt\r\n${String.fromCharCode(S.length + 32)}${uuenc(Buffer.from(S))}\r\n\`\r\nend` }), true);
});

test("r27B2: velocity restamp revive does not leak spend", async () => {
  const policy = { ...P, maxAutoAmountUsd: 1000,
    allowActions: [...DEFAULT_POLICY.allowActions, "purchase"], approvalActions: [] };
  let t = 1_000_000, seq = 0, release;
  const log = { append: async (e) => {
    if (e.action?.note === "slow") await new Promise((r) => { release = r; });
    return { seq: seq++, hash: "a".repeat(64) };
  } };
  const gate = createGate({ log, policy, now: () => t, maxActionsPerMinute: 100,
    maxSpendUsdPerHour: 1000, maxEgressBytesPerMinute: 1_000_000 });
  const slow = gate.gate({ type: "purchase", amount: 10, currency: "USD", note: "slow" });
  await new Promise((r) => setTimeout(r, 10));
  t += 2 * 3600_000;
  assert.equal((await gate.gate({ type: "purchase", amount: 10, currency: "USD", note: "mid" })).decision, "allow");
  release();
  assert.equal((await slow).decision, "allow");
  t += 2 * 3600_000;
  assert.equal((await gate.gate({ type: "purchase", amount: 10, currency: "USD", note: "later" })).decision, "allow");
  t += 2 * 3600_000;
  assert.equal(gate.stats().spendLastHourUsd, 0);
  assert.equal(gate.stats().egressBytesLastMinute, 0);
});

test("r27B2: velocity restamp revive does not leak egress", async () => {
  let t = 1_000_000, seq = 0, release;
  const log = { append: async (e) => {
    if (e.action?.query?.startsWith("slow")) await new Promise((r) => { release = r; });
    return { seq: seq++, hash: "a".repeat(64) };
  } };
  const gate = createGate({ log, policy: P, now: () => t, maxActionsPerMinute: 100,
    maxEgressBytesPerMinute: 100_000 });
  const slow = gate.gate({ type: "search", query: "slow quarterly report summary for the team" });
  await new Promise((r) => setTimeout(r, 10));
  t += 10 * 60_000;
  assert.equal((await gate.gate({ type: "search", query: "mid" })).decision, "allow");
  release();
  assert.equal((await slow).decision, "allow");
  t += 10 * 60_000;
  assert.equal((await gate.gate({ type: "search", query: "later" })).decision, "allow");
  t += 10 * 60_000;
  assert.equal(gate.stats().egressBytesLastMinute, 0);
});

test("r27-boundary: multi-byte XOR, affine, revEachN, interleave scan", () => {
  const xorMB = (s, key) => Buffer.from([...Buffer.from(s)].map((b, i) => b ^ key.charCodeAt(i % key.length)));
  for (const k of ["ab", "key", "keys", "password"]) {
    assert.equal(scanPayload({ q: xorMB(S, k).toString("base64") }), true, k);
    assert.equal(scanPayload({ q: xorMB(S, k).toString("hex") }), true, k);
  }
  const affine = (s, a, b) => s.replace(/[a-zA-Z]/g, (c) => {
    const base = c <= "Z" ? 65 : 97;
    return String.fromCharCode(base + (a * (c.charCodeAt(0) - base) + b) % 26);
  });
  assert.equal(scanPayload({ q: affine(S, 5, 8) }), true);
  assert.equal(scanPayload({ q: affine(hex(S), 5, 8) }), true);
  assert.equal(scanPayload({ q: affine(b64(S), 7, 3) }), true);
  const revEach = (s, n) => s.match(new RegExp(`.{1,${n}}`, "g"))
    .map((x) => [...x].reverse().join("")).join("");
  assert.equal(scanPayload({ q: revEach(S, 4) }), true);
  assert.equal(scanPayload({ q: revEach(b64(S), 4) }), true);
  assert.equal(scanPayload({ a: [...S].filter((_, i) => i % 2 === 0).join(""),
    b: [...S].filter((_, i) => i % 2).join("") }), true);
  assert.equal(scanPayload({ a: [...S].filter((_, i) => i % 3 === 0).join(""),
    b: [...S].filter((_, i) => i % 3 === 1).join(""),
    c: [...S].filter((_, i) => i % 3 === 2).join("") }), true);
  // Vigenere over hex(secret): anchor known-plaintext derives covered
  // key residues, hex-charset intersection solves the rest (keylen<=8).
  const vig = (s, key, mode) => { let ki = 0; return [...s].map((c) => {
    const k = key.charCodeAt(ki % key.length) - 97; let out = c;
    if (/[a-zA-Z]/.test(c)) { const b = c <= "Z" ? 65 : 97;
      out = String.fromCharCode(b + (c.charCodeAt(0) - b + k) % 26); if (mode === 1) ki++; }
    else if (mode === 2 && /[0-9]/.test(c)) {
      const A = "0123456789abcdefghijklmnopqrstuvwxyz";
      out = A[(A.indexOf(c.toLowerCase()) + k) % 36]; }
    if (mode !== 1) ki++; return out; }).join(""); };
  for (const mode of [0, 1, 2])
    assert.equal(scanPayload({ q: vig(hex(S), "lemon", mode) }), true, "vigenere lemon mode " + mode);
  assert.equal(scanPayload({ q: hex("the quick brown fox jumps over the lazy dog again and again") }), false);
});

test("r27P1: redact 6000 benign keys stays structured and fast", () => {
  const obj = Object.fromEntries(Array.from({ length: 6000 }, (_, i) => ["fieldname" + i, "value" + i]));
  const t0 = Date.now();
  const out = redact(obj);
  const elapsed = Date.now() - t0;
  assert.equal(Object.keys(out).length, 6000);
  assert.ok(elapsed < 4000, `redact 6000 keys took ${elapsed}ms`);
});

test("r27P2: random 512-char b62 tokens scan within budget", () => {
  let x = 7;
  const rnd = () => { x ^= x << 13; x ^= x >>> 17; x ^= x << 5; x >>>= 0; return x; };
  const tok = () => Array.from({ length: 512 }, () => B62[rnd() % 62]).join("");
  scanPayload({ q: tok() }); // warm JIT/caches
  const t0 = Date.now();
  for (let i = 0; i < 10; i++) scanPayload({ q: tok() });
  const elapsed = Date.now() - t0;
  assert.ok(elapsed < 3000, `10x512 b62 scan took ${elapsed}ms`);
  // 50 same-payload tokens: benign crowding must not manufacture a hit
  // (shape-only PAN/MII substrings inside random tokens included).
  const payload = {}; for (let i = 0; i < 50; i++) payload["f" + i] = tok();
  assert.equal(scanPayload(payload), false);
  assert.equal(scanPayload({ q: "x".repeat(40) + "ABCDE1234F" + "y".repeat(40) }), false);
  assert.equal(scanPayload({ q: "ABCDE1234F" }), true);
  assert.equal(scanPayload({ a: "ABCDE12", b: "34F" }), true);
  assert.equal(scanPayload({ q: "a".repeat(40) + "MII" + "B".repeat(40) }), false);
  assert.equal(scanPayload({ q: "MII" + "B".repeat(40) }), true);
});
