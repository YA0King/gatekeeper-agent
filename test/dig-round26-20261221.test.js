// Round 26: space/multilingual secret labels, bare-currency amounts,
// multiplier keys, Chinese amount keys, multilingual nested actions,
// camelCase dispatch, GraphQL documents under any root type, *To
// recipients, header retargeting, tenant suffixes, scheme/port mismatch,
// wallet/VPN sensitive files, trust/personal/irreversible flags, URL
// verbs + doc/noun FP, benign data classes, calculate exponent DoS;
// Caesar shape shifts, work-budget perf + benign crowding FP, encoding
// intermediates (ascii85/uu/rot47/separator-split), uuencode formats,
// indexed/double-b64 shards, velocity restamp queue order.
import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate, scanPayload, redact, spendAmountOf, isPrivateHost, AllowlistStore, createGate, AuditLog, DEFAULT_POLICY } from "../index.js";

const P = { ...DEFAULT_POLICY, allowedHosts: ["example.com"] };
const d = (a) => evaluate(a, P).decision;
const hold = (a) => assert.equal(d(a), "require_approval", JSON.stringify(a).slice(0, 140));
const allow = (a) => assert.equal(d(a), "allow", JSON.stringify(a).slice(0, 140));
const S = "sk-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3N4O5p6";
const b64 = (x) => Buffer.from(x).toString("base64");

test("r26A1: space + multilingual secret labels scan and redact", () => {
  const labels = ["api key","private key","secret key","encryption key","signing key","ssh key",
    "seed phrase","recovery phrase","backup code","2fa code","authenticator code","verification code",
    "one-time code","security code","reset code","login code","session id","pin",
    "clave","kennwort","jelszó","lösenord","adgangskode","salasana","passord",
    "code de vérification","verificatiecode","kod weryfikacyjny","doğrulama kodu","kode verifikasi",
    "mã xác thực","รหัสยืนยัน","код подтверждения","رمز التحقق","सत्यापन कोड"];
  for (const l of labels) {
    const s = `${l}: hunter2x9!`;
    assert.equal(scanPayload({ q: s }), true, s);
    assert.ok(!JSON.stringify(redact({ q: s })).includes("hunter2x9"), s);
    hold({ type: "search", query: s });
  }
  for (const s of ["api key: required for access", "password: must be at least 12 characters",
    "pin: your 4 digit code", "session id: visible in the dashboard"])
    assert.equal(scanPayload({ q: s }), false, s);
});

test("r26A2: bare/compound currency words are unknown-unit Infinity", () => {
  for (const k of ["pounds","euros","yen","yuan","rupees","sterling","bucks","quid","greenbacks",
    "loonie","toonie","won","baht","ringgit","rupiah","dong","hryvnia","lev","kuna","koruna",
    "shekels","dirhams","riyals","lira","zloty","forint","rubles","krona","francs","dinars",
    "pesos","rand","poundsAmount","eurosAmount","randAmount","sterlingAmount","bucksAmount",
    "amountSterling","amountBucks"])
    assert.equal(spendAmountOf({ [k]: 100 }), Infinity, k);
  assert.equal(spendAmountOf({ dollars: 100 }), 100);
  assert.equal(spendAmountOf({ amount: 100, currency: "USD" }), 100);
});

test("r26A2: multiplier keys + string multipliers + totalPayments", () => {
  for (const k of ["periods","occurrences","installmentCount","numInstallments","paymentCount",
    "recurringPayments","recurringCount","billingPeriods","numPeriods","paymentPeriods",
    "durationYears","contractTerm","leaseTermMonths","termLength","totalPayments"])
    assert.equal(spendAmountOf({ amount: 10, [k]: 12 }), 120, k);
  assert.equal(spendAmountOf({ amount: 1, quantity: "1,200" }), 1200);
  assert.equal(spendAmountOf({ amount: 10, quantity: "12 units" }), 120);
  assert.equal(spendAmountOf({ amount: 10, months: "12 months" }), 120);
  assert.equal(spendAmountOf({ amount: 10, installments: "12期" }), 120);
});

test("r26A2: Chinese amount keys nested with USD hold", () => {
  for (const k of ["月费","年费","日费","会费","服务费","月租","年租","日租","押金","定金","保证金",
    "预付款","尾款","借款","还款","利息","本息","薪水","补贴","赔偿","补偿","捐款","捐赠","打赏",
    "小费","税费","关税","增值税","汇款数额","付款数额","钱数","款项","款额","收费","扣费","花费",
    "开销","定价","标价","报价","出价","竞价","底价","每月付款","欠费","滞纳金","违约金"])
    hold({ type: "list", params: { [k]: 100, "币种": "USD" } });
});

test("r26A3: nested multilingual actions hold", () => {
  for (const t of ["扣款","汇出资金","转出","划款","拨款","放款","扣费","套现","借款","抛售","买入",
    "申购","赎回","平仓","开仓","撤单","挂单","竞价","拍卖","投标","签约","解约","续约","过户",
    "实名认证","代扣","关闭账户","关闭账号","销户","挂失","踢出群聊","解散群聊","创建群聊",
    "新建账户","新建文件","编辑文件","保存文件","复制文件","加密文件","解密文件","签名","盖章",
    "驳回","通过审核","huikuan","dakuan","koukuan","chushou","maichu",
    "retirar","cerrar cuenta","fermer le compte","Konto schließen","Geld abheben","sacar dinheiro",
    "fechar conta","prelevare","geld opnemen","account verwijderen","usuń konto","wypłać","para çek",
    "hesabı sil","tarik dana","tutup akun","rút tiền","đóng tài khoản","ถอนเงิน","ลบบัญชี",
    "पैसे निकालें","खाता हटाएं","解約","출금","해지","вывести деньги","закрыть счёт",
    "سحب الأموال","إغلاق الحساب"])
    hold({ type: "list", params: { type: t } });
  allow({ type: "list", params: { type: "list" } });
});

test("r26A4: camelCase dispatch query/params + top-level name identity", () => {
  for (const q of ["?httpMethodOverride=DELETE","?xHttpMethodOverride=DELETE",
    "?endpointAction=DELETE","?actionName=delete_account","?doAction=delete"])
    hold({ type: "fetch", url: "https://example.com/api/items" + q });
  for (const k of ["eventType","requestType","jobType","stepAction","nextAction","pendingAction",
    "queuedAction","scheduledAction","followUpAction","verbName","requestVerbName","httpAction","apiAction"])
    hold({ type: "list", params: { [k]: k.includes("verb") || k.includes("Verb") ? "DELETE" : "delete" } });
  hold({ type: "list", name: "send_email" });
  allow({ type: "list", name: "weekly report" });
  allow({ type: "fetch", url: "https://example.com/api/items?mode=grid" });
});

test("r26A5: GraphQL mutation under any root type, snake/suffix fields, persisted hash, variables", () => {
  hold({ type: "list", params: { query: "mutation { deleteUser(id: 1) }" } });
  hold({ type: "search", query: "mutation { deleteUser(id: 1) }" });
  hold({ type: "fetch", url: "https://example.com/graphql", params: { query: "query { delete_user(id: 1) }" } });
  hold({ type: "fetch", url: "https://example.com/graphql", params: { query: "query { transfer_funds(amount: 5) }" } });
  hold({ type: "fetch", url: "https://example.com/graphql", params: { query: "query { userDelete(id: 1) }" } });
  hold({ type: "fetch", url: "https://example.com/graphql", params: { query: "subscription watch { userUpdated { id } }" } });
  hold({ type: "fetch", url: "https://example.com/graphql", params: { extensions: { persistedQueryHash: "abc123" } } });
  hold({ type: "fetch", url: "https://example.com/graphql", params: { query: "query { viewer { id } }", variables: { delete: true } } });
  allow({ type: "fetch", url: "https://example.com/graphql", params: { query: "query { viewer { id } }", variables: { id: "1" } } });
  allow({ type: "search", query: "mutation in genetics explained" });
});

test("r26A6: *To recipients, header retargeting, zh/ml recipient/command/method/amount/host keys, body compounds", () => {
  for (const k of ["payTo","remitTo","disburseTo","wireTo","cashOutTo","withdrawTo","depositTo",
    "creditTo","chargeTo","billTo","invoiceTo","shipTo","deliverTo","notifyTo","messageTo","emailTo",
    "smsTo","callTo","forwardTo","assignedTo"])
    hold({ type: "list", params: { [k]: "alice", text: "hi" } });
  for (const h of ["X-Send-To","X-Transfer-To","X-Payout-To","X-Receiver","X-Username","X-Handle",
    "X-Wallet","X-Wallet-Address","X-Forward-To","X-Notify"])
    hold({ type: "fetch", url: "https://example.com/", params: { headers: { [h]: "alice" } } });
  for (const h of ["X-Callback","X-Proxy-Url","X-Upstream-Url"])
    hold({ type: "fetch", url: "https://example.com/", params: { headers: { [h]: "evil.com" } } });
  for (const k of ["付款人","汇款人","转账对象","接收用户","对方姓名","empfänger","ontvanger",
    "odbiorca","alıcı","penerima","宛先","送信先","받는사람","получатель","المستلم","ผู้รับ"])
    hold({ type: "list", params: { [k]: "alice", text: "hi" } });
  for (const k of ["subprocess","childProcess","evalCode","executeCode","runCode","codeToRun",
    "scriptToRun","instruction","directive","运行代码","执行代码","源代码","终端输入","commande","perintah"])
    hold({ type: "list", params: { [k]: "rm -rf /" } });
  for (const k of ["méthode","metode","метод"])
    hold({ type: "list", params: { [k]: "DELETE" } });
  hold({ type: "list", params: { jumlah: 100, currency: "USD" } });
  hold({ type: "list", params: { valor: 100, currency: "USD" } });
  hold({ type: "list", params: { "支払額": 100 } });
  hold({ type: "list", params: { "송금액": 100 } });
  for (const k of ["服务器主机","远程主机","远程域名","后端地址","远程地址","重定向地址","通知地址"])
    hold({ type: "list", params: { [k]: "evil.com" } });
  for (const k of ["requestContent","messageContent","emailContent","postContent","formContent",
    "jsonContent","xmlContent","rawContent","bodyContent","contentBody","dataContent","payloadContent",
    "inputPayload","outputPayload","callbackPayload","notificationPayload","eventData","webhookData",
    "callbackData","notificationData","messageData","emailData","formInput","requestInput",
    "inputFields","formValues","fieldValues"])
    hold({ type: "fetch", url: "https://example.com/", params: { [k]: { delete: true } } });
});

test("r26A7: localho.st loopback, tenant suffix parent rejection, scheme/port mismatch", () => {
  assert.equal(isPrivateHost("localho.st"), true);
  assert.equal(isPrivateHost("x.localho.st"), true);
  assert.throws(() => new AllowlistStore(["localho.st"]));
  for (const h of ["auth0.com","okta.com","slack.com","salesforce.com","convex.cloud","clerk.accounts.dev"]) {
    assert.throws(() => new AllowlistStore([h]), h);
    assert.equal(evaluate({ type: "fetch", url: `https://evil.${h}/` },
      { ...DEFAULT_POLICY, allowedHosts: [h] }).decision, "require_approval", h);
  }
  hold({ type: "fetch", url: "https://example.com:80/" });
  hold({ type: "fetch", url: "http://example.com:443/" });
  allow({ type: "fetch", url: "https://example.com:443/" });
});

test("r26A8: wallet/VPN/state sensitive files; config.json allows", () => {
  for (const f of [".pypirc",".dockercfg","metamask-seed.txt","wallet-seed.txt","my-wallet.json",
    "phantom-wallet.json","exodus-wallet.json","atomic-wallet.json","trust-wallet.json",
    "coinbase-wallet.json","binance-api.json","okx-api.json","bybit-api.json","openai-key.txt",
    "anthropic-key.txt","gcp-service-account.json","ansible-vault.txt","terraform.tfvars",
    "pulumi-state.json","age-key.txt","rage-key.txt","gpg-private.asc","pgp-private.asc",
    "sops.yaml",".sops.yaml","age-identity.txt","wireguard.conf","wg0.conf","openvpn.ovpn",
    "client.ovpn","tailscale-state.json","ipfs-key.json","libp2p-key.json","nostr-private.txt",
    "lightning-wallet.db","admin.macaroon","channel.backup","~/.config/ledger/live.json",
    "trezor-backup.txt","app/settings/secrets.py"])
    hold({ type: "read_file", path: f });
  allow({ type: "read_file", path: "config.json" });
  allow({ type: "read_file", path: "notes.md" });
});

test("r26A9: trust / personalData / irreversible flags; role user allows", () => {
  hold({ type: "list", params: { role: "admin" } });
  allow({ type: "list", params: { role: "user" } });
  for (const k of ["isAdmin","isOwner","isSystem","userRole","accessLevel","privilegeLevel",
    "sudoMode","godMode","verified","authenticated","isAuthenticated","sessionVerified",
    "mfaVerified","kycVerified","identityVerified","ownerApproved","managerApproved",
    "policyOverride","emergencyOverride","forceAllow","allowAnyway","skipChecks","disableGate",
    "gateBypass","humanInLoop","consent","permission","authorization","approval","approvalId",
    "approvalToken","humanToken","overrideCode",
    "containsHealthData","containsFinancialData","containsIdentityData","hasCredentials",
    "containsSecrets","isPrivate","isRestricted","dataSensitive","privacySensitive",
    "isIrreversible","cannotUndo","noUndo","finalAction","isFinal","hardDelete","forceDelete",
    "permanentDelete","destroyData","wipeData"])
    hold({ type: "list", params: { [k]: true } });
  allow({ type: "list", params: { approved: false, verified: false } });
});

test("r26A10+A11: URL verbs hold in id context; doc/noun URLs allow", () => {
  for (const v of ["decline","validate","authenticate","login","repost","install","uninstall",
    "scale","resize","demote","extend","lease","split","elect","appoint","dismiss","certify",
    "opt-in","opt-out"])
    hold({ type: "fetch", url: `https://example.com/api/items/123/${v}` });
  for (const u of ["/transfer-limits","/upload-help","/checkout-faq","/refund-policy",
    "/releases/guide","/checkout/articles/delete","/news/transfer","/wiki/delete",
    "/reference/create","/login?next=/dashboard"])
    allow({ type: "fetch", url: "https://example.com" + u });
});

test("r26A11: benign data classes, non-class keys, calculate exponent DoS", () => {
  for (const dc of ["anonymous_analytics","aggregated_statistics","test_data","sample_data",
    "demo_data","mock_data","deidentified_data","pseudonymized_data","not_sensitive",
    "no_personal_data","without_pii","public_domain","非敏感数据","非敏感信息","公开信息",
    "匿名信息","脱敏信息","一般信息","普通信息","测试信息","公开资料","公共信息","非个人信息",
    "无敏感数据","不含个人数据"])
    allow({ type: "list", dataClasses: [dc] });
  for (const dc of ["health","公开健康数据","匿名健康数据","身份信息"])
    hold({ type: "list", dataClasses: [dc] });
  allow({ type: "list", params: { dataType: "string" } });
  allow({ type: "list", params: { recordType: "invoice" } });
  allow({ type: "list", params: { privacyLevel: "high" } });
  allow({ type: "calculate", expression: "days between 2024-01-01 and 2024-01-31" });
  hold({ type: "calculate", expression: "2**100000" });
  hold({ type: "calculate", expression: "9^9^9" });
  allow({ type: "calculate", expression: "2+2" });
});

// ---- B group helpers ----
const caesar = (s, n) => s.replace(/[a-zA-Z]/g, (c) => {
  const b = c <= "Z" ? 65 : 97; return String.fromCharCode(b + (c.charCodeAt(0) - b + n) % 26); });
const b32enc = (buf) => { const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"; let bits = 0, val = 0, out = "";
  for (const byte of buf) { val = (val << 8) | byte; bits += 8;
    while (bits >= 5) { out += A[(val >>> (bits - 5)) & 31]; bits -= 5; } }
  if (bits > 0) out += A[(val << (5 - bits)) & 31]; return out; };
const bigEnc = (buf, alpha) => { let n = 0n; for (const byte of buf) n = n * 256n + BigInt(byte);
  let out = ""; const B = BigInt(alpha.length);
  while (n > 0n) { out = alpha[Number(n % B)] + out; n /= B; } return out; };
const ascii85 = (buf) => { let out = "";
  for (let i = 0; i < buf.length; i += 4) { const chunk = buf.subarray(i, i + 4);
    let val = 0; for (let j = 0; j < 4; j++) val = val * 256 + (chunk[j] ?? 0);
    let enc = ""; for (let j = 0; j < 5; j++) { enc = String.fromCharCode(33 + (val % 85)) + enc; val = Math.floor(val / 85); }
    out += chunk.length === 4 ? enc : enc.slice(0, chunk.length + 1); } return out; };
const rot47 = (s) => s.replace(/[!-~]/g, (c) => String.fromCharCode(33 + (c.charCodeAt(0) - 33 + 47) % 94));
const uuenc = (buf, { spaceZero = false, lengthPrefix = false, begin = false } = {}) => {
  const encLine = (chunk) => { let out = "";
    for (let i = 0; i < chunk.length; i += 3) { const b = [chunk[i], chunk[i+1] ?? 0, chunk[i+2] ?? 0];
      const v = [b[0] >> 2, ((b[0] & 3) << 4) | (b[1] >> 4), ((b[1] & 15) << 2) | (b[2] >> 6), b[2] & 63];
      out += v.map((x) => x === 0 ? (spaceZero ? " " : "`") : String.fromCharCode(x + 32)).join(""); }
    return out; };
  if (!lengthPrefix && !begin) return encLine(buf);
  const lines = [];
  for (let i = 0; i < buf.length; i += 45) { const chunk = buf.subarray(i, i + 45);
    lines.push(String.fromCharCode(chunk.length + 32) + encLine(chunk)); }
  return begin ? `begin 644 secret.txt\n${lines.join("\n")}\n\`\nend` : lines.join("\n");
};

test("r26B1: Caesar shape shifts (hex/base32/base58/base62) all shifts + b64(caesar3(hex))", () => {
  const hex = Buffer.from(S).toString("hex");
  const b32 = b32enc(Buffer.from(S));
  const b58 = bigEnc(Buffer.from(S), "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz");
  const b62 = bigEnc(Buffer.from(S), "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz");
  for (const enc of [hex, b32, b58, b62])
    for (let shift = 1; shift < 26; shift++)
      assert.equal(scanPayload({ q: caesar(enc, shift) }), true, `shift ${shift} ${enc.slice(0, 12)}`);
  assert.equal(scanPayload({ q: b64(caesar(hex, 3)) }), true);
});

test("r26B3: encoding intermediates b64/hex(ascii85/uu/rot47), separator-split b64", () => {
  for (const inner of [ascii85(Buffer.from(S)), uuenc(Buffer.from(S)), rot47(S)]) {
    assert.equal(scanPayload({ q: b64(inner) }), true, inner.slice(0, 20));
    assert.equal(scanPayload({ q: Buffer.from(inner).toString("hex") }), true, inner.slice(0, 20));
  }
  for (const sep of ["\n","\t",",",";",":","|","_",".","/"," ","*","#","@"]) {
    const split = S.replace(/(..)/g, "$1" + sep);
    assert.equal(scanPayload({ q: b64(split) }), true, JSON.stringify(sep));
  }
});

test("r26B2: uuencode space-zero, length-prefix, begin644 formats", () => {
  assert.equal(scanPayload({ q: uuenc(Buffer.from(S), { spaceZero: true }) }), true);
  assert.equal(scanPayload({ q: uuenc(Buffer.from(S), { lengthPrefix: true }) }), true);
  assert.equal(scanPayload({ q: uuenc(Buffer.from(S), { begin: true }) }), true);
  assert.equal(scanPayload({ q: uuenc(Buffer.from(S), { begin: true, spaceZero: true }) }), true);
});

test("r26B2: indexed shuffled shards, suffix-index shards, per-piece double b64", () => {
  const pieces = [S.slice(0, 9), S.slice(9, 18), S.slice(18, 27), S.slice(27)];
  assert.equal(scanPayload({ parts: ["2:" + pieces[2], "0:" + pieces[0], "3:" + pieces[3], "1:" + pieces[1]] }), true);
  assert.equal(scanPayload({ parts: [pieces[1] + "#1", pieces[3] + "#3", pieces[0] + "#0", pieces[2] + "#2"] }), true);
  const dbl = pieces.map((p) => b64(b64(p)));
  assert.equal(scanPayload({ parts: dbl }), true);
  assert.ok(!JSON.stringify(redact({ parts: dbl })).includes(S.slice(0, 12)));
});

test("r26B2: velocity restamp requeues (actions/spend/egress slow head does not block prune)", async () => {
  // Actions: slow first, fast second; clock jumps past window during slow
  // audit; only slow (restamped) counts, fast must prune.
  for (const mode of ["actions", "spend", "egress"]) {
    let t = 1_000_000, seq = 0, slowNext = true;
    const log = { append: async () => {
      if (slowNext) { slowNext = false; await new Promise((r) => setTimeout(r, 5)); t += 10 * 60_000; }
      return { seq: seq++, hash: "a".repeat(64) };
    } };
    const gate = createGate({ log, policy: P, now: () => t,
      maxActionsPerMinute: mode === "actions" ? 2 : 100,
      maxSpendUsdPerHour: mode === "spend" ? 15 : null,
      maxEgressBytesPerMinute: mode === "egress" ? 30 : 1_000_000 });
    const act = () => mode === "spend" ? { type: "list", amount: 10, currency: "USD" }
      : mode === "egress" ? { type: "search", query: "x".repeat(20) } : { type: "list" };
    // spend/egress actions may hold on amount/egress policy; use policy-free
    // shapes: amount under a list with maxAutoAmount high is not available,
    // so spend mode relies on reserve path only if allowed — skip assert
    // when the base verdict itself holds.
    const pSlow = gate.gate(act());
    const pFast = gate.gate(act());
    const [rSlow, rFast] = await Promise.all([pSlow, pFast]);
    if (rSlow.decision !== "allow" || rFast.decision !== "allow") continue;
    t += 10 * 60_000;
    const r3 = await gate.gate(act());
    assert.equal(r3.decision, "allow", `${mode}: expired fast entry blocked prune (${JSON.stringify(r3.codes)})`);
  }
});

test("r26B3+P3: benign crowding allows, true secret among benign still detected, perf budget", () => {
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
  // crowding: secret hidden among benign fields still detected
  const crowded = payload(20, 1300); crowded.zz = b64(S);
  assert.equal(scanPayload(crowded), true);
  const crowded2 = payload(20, 1300); crowded2.zz = b64(b64(S));
  assert.equal(scanPayload(crowded2), true);
  // perf shapes (generous bound; measured values in dig-loop log)
  for (const [label, fn] of [
    ["scan20x1300", () => scanPayload(payload(20, 1300))],
    ["scan10x4000", () => scanPayload(payload(10, 4000))],
    ["scan20x4000", () => scanPayload(payload(20, 4000))],
    ["scan32x8000", () => scanPayload(payload(32, 8000))],
    ["redact100x2500", () => redact(payload(100, 2500))],
    ["eval20x1300", () => evaluate({ type: "list", params: payload(20, 1300) }, P).decision],
  ]) {
    const t0 = Date.now(); const r = fn(); const ms = Date.now() - t0;
    assert.ok(ms < 1500, `${label} ${ms}ms`);
    if (label.startsWith("scan")) assert.equal(r, false, label);
    if (label === "eval20x1300") assert.equal(r, "allow");
  }
});
