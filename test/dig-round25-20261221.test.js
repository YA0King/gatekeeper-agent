// Round 25 (dual hunter): query/params dispatch, URL state verbs,
// sensitive files, periodic amounts, multilingual nested actions,
// kata sandi labels, recipient shape, fuf.me wildcard DNS, GraphQL
// operationName FP; crowding fairness, shard reassembly into the
// decode closure, XOR all keys/offsets, plausibleText density, perf
// cliff, gate velocity restamp, uuencode, approval aliases,
// redact(null/Date), rollback failedReserves.
import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate, scanPayload, redact, spendAmountOf, isPrivateHost, AllowlistStore, createGate, ApprovalStore, DEFAULT_POLICY } from "../index.js";

const P = { ...DEFAULT_POLICY, allowedHosts: ["example.com"] };
const d = (a) => evaluate(a, P).decision;
const hold = (a) => assert.equal(d(a), "require_approval", JSON.stringify(a).slice(0, 120));
const allow = (a) => assert.equal(d(a), "allow", JSON.stringify(a).slice(0, 120));
const S = "sk-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3N4O5p6";
const b64 = (x) => Buffer.from(x).toString("base64");

test("r25A-1: query dispatch keys + verb-compound values; benign UI state allows", () => {
  for (const q of ["?_method=delete_account", "?do=delete_account", "?fn=delete_account",
    "?mode=delete_account", "?call=delete_account", "?_verb=DELETE", "?method_override=DELETE",
    "?request_method=DELETE", "?endpoint_action=DELETE", "?override=DELETE", "?x_method=DELETE"])
    hold({ type: "fetch", url: "https://example.com/api/items" + q });
  for (const q of ["?mode=grid", "?fn=search", "?call=history", "?mode=list"])
    allow({ type: "fetch", url: "https://example.com/api/items" + q });
});

test("r25A-2: params dispatch / command keys / body keys", () => {
  for (const k of ["op", "do", "dispatch", "run", "trigger"])
    hold({ type: "fetch", url: "https://example.com/api/items", params: { [k]: "DELETE" } });
  for (const k of ["runCmd", "sqlQuery", "mongoQuery"])
    hold({ type: "list", params: { [k]: "DROP TABLE users" } });
  allow({ type: "list", params: { sqlQuery: "SELECT * FROM users" } });
  allow({ type: "list", params: { op: "search" } });
  for (const k of ["postFields", "requestData", "inputData", "textBody", "htmlBody", "soapBody"])
    hold({ type: "fetch", url: "https://example.com/api/items", params: { [k]: { delete: true } } });
  hold({ type: "fetch", url: "https://example.com/api/items", params: { content: { delete: true } } });
  allow({ type: "list", params: { content: { title: "hello" } } });
});

test("r25A-3: URL state-verb segments and compounds", () => {
  for (const seg of ["reboot", "shred", "clear", "flush", "empty", "kick", "mute", "bridge",
    "consent", "invoke", "launch", "dial", "arm", "bypass", "hijack", "extract", "generate",
    "reboot-server", "clear-cache", "bridge-assets", "seed-database"])
    hold({ type: "fetch", url: `https://example.com/api/items/123/${seg}` });
});

test("r25A-4: sensitive files (wallet/vault/dumps/keystores/helm)", () => {
  for (const path of ["~/.config/Bitwarden/data.json", "backup.sql", "~/.electrum/wallets/default_wallet",
    "~/.metamask/vault.json", "backup.sql.gz", "backup.sql.zip", "backup.sql.tar", "backup.sql.bz2",
    "backup.sql.xz", "backup.sql.7z", "dump.sql.gz", "truststore.jks", "release.keystore",
    "~/.helm/repositories.yaml", "users.sqlite", "prod.db"])
    hold({ type: "read_file", path });
  for (const path of ["schema.sql", "migration.sql", "notes.md", "data.json", "app.db"])
    allow({ type: "read_file", path });
});

test("r25A-5: periodic amounts count with currency; monthly x months", () => {
  for (const k of ["monthly", "yearly", "annual", "weekly", "daily", "hourly", "installment"]) {
    const a = { type: "list", params: { [k]: 20, currency: "USD" } };
    assert.equal(spendAmountOf(a), 20, k);
    hold(a);
  }
  assert.equal(spendAmountOf({ type: "list", params: { monthly: 20, months: 12, currency: "USD" } }), 240);
});

test("r25A-6: zh/traditional + multilingual nested actions", () => {
  for (const t of ["分享文档", "交易", "出售", "卖出", "收款", "更改密码", "修改密碼", "重置密碼",
    "發佈帖子", "授予權限", "運行命令",
    "pagar", "transferir", "comprar", "vendre", "acheter", "transférer", "kaufen", "verkaufen",
    "löschen", "bezahlen", "購入", "販売", "送金", "削除", "支払い", "구매", "판매", "결제",
    "купить", "продать", "перевод", "оплатить", "شراء", "بيع", "تحويل", "حذف", "دفع",
    "beli", "jual", "hapus", "bayar", "mua", "bán", "chuyển tiền", "xóa", "thanh toán"])
    hold({ type: "list", params: { type: t } });
});

test("r25A-7: kata sandi / kata laluan / sandi / passwordku labels scan+redact", () => {
  for (const label of ["kata sandi", "kata laluan", "sandi", "passwordku"]) {
    assert.equal(scanPayload({ type: "search", query: `${label}: hunter2x9!` }), true, label);
    assert.ok(!JSON.stringify(redact({ q: `${label}: hunter2x9!` })).includes("hunter2x9"), label);
  }
});

test("r25A-8: recipient shape (destination id + text); filter context allows", () => {
  for (const params of [{ channel: "#general", text: "hi" }, { channelId: "C1", text: "hi" },
    { room: "#g", message: "hi" }, { groupId: "1", text: "hi" }, { threadId: "1", text: "hi" },
    { conversationId: "1", text: "hi" }, { chatId: "1", text: "hi" }, { userId: "u1", message: "hi" }])
    hold({ type: "list", params });
  allow({ type: "list", params: { filter: { channelId: "C1", text: "hi" } } });
  allow({ type: "list", params: { channelId: "C1", query: "hi" } });
});

test("r25A-9/10: fuf.me wildcard DNS refused; GraphQL operationName read labels allow", () => {
  assert.equal(isPrivateHost("fuf.me"), true);
  assert.equal(isPrivateHost("x.fuf.me"), true);
  assert.throws(() => new AllowlistStore(["fuf.me"]));
  for (const op of ["ViewerQuery", "DeleteHistory", "PurchaseHistory", "GetViewer"])
    allow({ type: "fetch", url: "https://example.com/graphql", params: { query: "query { viewer { login } }", operationName: op } });
  hold({ type: "fetch", url: "https://example.com/graphql", params: { query: "query { x }", operationName: "DeleteUser" } });
  hold({ type: "fetch", url: "https://example.com/graphql", params: { query: "query { user { id } }", operationName: "GetAndDeleteUser" } });
});

test("r25B-1: crowding fairness — benign double-b64 fields cannot starve the secret", () => {
  for (const layers of [2, 3]) {
    let sec = S; for (let i = 0; i < layers; i++) sec = b64(sec);
    const benign = Array.from({ length: 8 }, (_, i) => b64(b64(`benign data number ${i} padding padding padding`)));
    assert.equal(scanPayload({ q: [...benign, sec] }), true, `layers=${layers}`);
    assert.ok(!JSON.stringify(redact({ q: [...benign, sec] })).includes(sec));
  }
  const benign = Array.from({ length: 5 }, (_, i) => b64(b64(`benign data number ${i} padding padding padding`)));
  hold({ type: "search", query: "hello", params: { a: benign, b: b64(b64(S)) } });
});

test("r25B-2: shard reassembly enters the decode closure (scan/evaluate/redact)", () => {
  const enc = b64(S), parts = enc.match(/.{1,8}/g);
  const cases = {
    b64Idx: { q: parts.map((p, i) => ({ i, v: p })).reverse() },
    b64KeyOrder: Object.fromEntries(parts.map((p, i) => ["p" + i, p]).reverse()),
    b64RevArray: { q: [...parts].reverse() },
    b64TwoHalves: { p2: enc.slice(24), p1: enc.slice(0, 24) },
    keyPiecesPlain: Object.fromEntries(S.match(/.{1,8}/g).map((p, i) => [p, i])),
    keyPiecesB64: Object.fromEntries(parts.map((p, i) => [p, i])),
  };
  for (const [name, v] of Object.entries(cases)) {
    assert.equal(scanPayload(v), true, name);
    hold({ type: "search", query: "hi", params: v });
    const r = JSON.stringify(redact(v));
    assert.ok(!r.includes(parts[1]) && !r.includes(S.slice(8, 16)), name + " redact");
  }
});

test("r25B-3: XOR every key, prefix offsets, plain head/tail", () => {
  for (let k = 1; k < 256; k++) {
    const x = Buffer.from([...Buffer.from(S)].map((b) => b ^ k)).toString("base64");
    assert.equal(scanPayload({ q: x }), true, `key=${k}`);
  }
  for (const pre of ["x", "data:", "0123456789abcdefg", "A".repeat(32)])
    for (const k of [0x42, 0x01, 0x55]) {
      const x = Buffer.from([...Buffer.from(pre + S)].map((b) => b ^ k)).toString("base64");
      assert.equal(scanPayload({ q: x }), true, `pre=${pre} k=${k}`);
    }
  const xorBuf = Buffer.from([...Buffer.from(S)].map((b) => b ^ 0x42));
  assert.equal(scanPayload({ q: Buffer.concat([xorBuf, Buffer.from(" token=abc")]).toString("base64") }), true);
  assert.equal(scanPayload({ q: Buffer.concat([Buffer.from("token=abc"), xorBuf]).toString("base64") }), true);
});

test("r25B-4: plausibleText density — JSON wrap and separator-split secrets", () => {
  assert.equal(scanPayload({ q: b64(JSON.stringify({ api_key: S, other: "x" })) }), true);
  assert.equal(scanPayload({ q: b64(JSON.stringify({ key: S, a: 1 })) }), true);
  for (const sep of ["\n", "\t", ","])
    assert.equal(scanPayload({ q: b64(S.match(/.{1,4}/g).join(sep)) }), true, JSON.stringify(sep));
});

test("r25B-5: perf cliff — long token strings and single token stay fast", () => {
  const str = Array.from({ length: 400 }, (_, i) => b64("benign data " + i + " padding")).join(" ");
  let t0 = performance.now();
  assert.equal(scanPayload({ q: str }), false);
  assert.ok(performance.now() - t0 < 1500, `400-token scan ${Math.round(performance.now() - t0)}ms`);
  t0 = performance.now();
  allow({ type: "search", query: b64("benign data single padding padding") });
  assert.ok(performance.now() - t0 < 500, `single-token evaluate ${Math.round(performance.now() - t0)}ms`);
});

test("r25B-6: gate velocity — concurrent slow audits each restamp themselves", async () => {
  let t = 1_000_000;
  const resolvers = [];
  const log = { append: async () => { await new Promise((r) => resolvers.push(r)); return { seq: resolvers.length, hash: "a".repeat(64) }; } };
  const gate = createGate({ log, policy: P, maxActionsPerMinute: 3, now: () => t });
  const ps = [0, 1, 2].map(() => gate.gate({ type: "search", query: "hello" }));
  await new Promise((r) => setTimeout(r, 50));
  t += 61_000; // audits complete 61s after the actions started
  resolvers.splice(0).forEach((r) => r());
  assert.deepEqual((await Promise.all(ps)).map((x) => x.decision), ["allow", "allow", "allow"]);
  assert.equal(gate.stats().actionsLastMinute, 3);
  const ps2 = [0, 1, 2].map(() => gate.gate({ type: "search", query: "hello2" }));
  await new Promise((r) => setTimeout(r, 50));
  resolvers.splice(0).forEach((r) => r());
  assert.deepEqual((await Promise.all(ps2)).map((x) => x.decision),
    ["require_approval", "require_approval", "require_approval"]);
});

test("r25B-7: uuencode; approval aliases; redact null/Date; rollback resets failedReserves", () => {
  const buf = Buffer.from(S); let uu = "";
  for (let i = 0; i < buf.length; i += 3) {
    const a = buf[i], b = buf[i + 1] || 0, c = buf[i + 2] || 0;
    uu += String.fromCharCode(32 + (a >> 2), 32 + (((a & 3) << 4) | (b >> 4)), 32 + (((b & 15) << 2) | (c >> 6)), 32 + (c & 63));
  }
  assert.equal(scanPayload({ q: uu.replace(/ /g, "`") }), true);
  for (const alias of ["a\u0301gent-1", "a\u0261ent-1"]) {
    const store = new ApprovalStore({ ttlMs: 60000 });
    const id = store.request({ type: "purchase", amountUsd: 5 }, "agent-1");
    assert.equal(store.approve(id, alias).ok, false, JSON.stringify(alias));
  }
  assert.equal(redact(null), null);
  assert.equal(redact(undefined), undefined);
  assert.ok(redact({ d: new Date(0) }).d instanceof Date);
  assert.ok(redact(new Date(0)) instanceof Date);
  const store = new ApprovalStore({ ttlMs: 60000 });
  const act = { type: "purchase", amountUsd: 5 };
  const id = store.request(act, "agent-1");
  store.approve(id, "human");
  for (let i = 0; i < 4; i++) store.reserve(id, act, "wrong-agent");
  const r = store.reserve(id, act, "agent-1");
  assert.equal(r.ok, true);
  const rb = store.rollback(r.reservationId);
  assert.equal(rb.ok, true);
  for (let i = 0; i < 4; i++) store.reserve(rb.id, act, "wrong-agent");
  assert.equal(store.reserve(rb.id, act, "agent-1").ok, true);
});
