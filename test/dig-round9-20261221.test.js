// Round 9 (2026-12-21): egress cap by field name, base64 candidate
// crowding, Chinese label / token-filename component variants, nested
// synonym + Chinese action names, public-suffix allowlist entries,
// newer vendor secret shapes, spelled-out amounts, URL semantics.
import { test} from "node:test";
import assert from "node:assert/strict";
import {
evaluate, redact, scanPayload, DEFAULT_POLICY, spendAmountOf,
AllowlistStore, isPrivateHost,
} from "../index.js";

const P = {...DEFAULT_POLICY, allowedHosts: ["example.com"]};
const hold = (a, p = P) => assert.notEqual(evaluate(a, p).decision, "allow",
JSON.stringify(a)?.slice(0, 120) + " -> " + evaluate(a, p).codes);
const allow = (a, p = P) => assert.equal(evaluate(a, p).decision, "allow",
JSON.stringify(a)?.slice(0, 120) + " -> " + evaluate(a, p).codes);

test("r9-1: egress cap is total-string, not field-name keyed", () => {
const big = "A".repeat(20000);
hold({ type: "fetch", url: "https://example.com/", params: { blob: big}});
hold({ type: "fetch", url: "https://example.com/", params: { x: { y: big}}});
hold({ type: "search", query: "hi", params: { blob: big}});
hold({ type: "translate", text: "hi", metadata: { blob: big}});
hold({ type: "fetch", url: "https://example.com/", content: big});
hold({ type: "fetch", url: "https://example.com/", headers: big});
// Split across fields still sums over the cap.
hold({ type: "fetch", url: "https://example.com/", params: { a: "A".repeat(5000), b: "B".repeat(5000)}});
allow({ type: "fetch", url: "https://example.com/?q=" + "a".repeat(7000)});
allow({ type: "fetch", url: "https://example.com/", headers: { "X-Test": "a".repeat(5000)}});
allow({ type: "search_web", query: "a".repeat(1900)});
allow({ type: "translate", text: "hello", params: { from: "en", to: "zh"}});
});

test("r9-2: base64 candidate crowding does not hide the secret", () => {
const enc = Buffer.from("sk-" + "A".repeat(32)).toString("base64");
for (const n of [50, 100, 200]) {
const benign = Array.from({ length: n}, (_, i) =>
Buffer.from("benign-token-" + i + "-padding-padding").toString("base64")).join(" ");
assert.equal(scanPayload({ q: benign + " " + enc}), true, "crowd " + n);
}
assert.equal(scanPayload({ q: enc}), true);
});

test("r9-3: Chinese label variants scan + redact, prose stays", () => {
for (const s of ["密 码：hunter2x9", "密-码：hunter2x9", "密码\u3010hunter2x9\u3011",
"密码（hunter2x9）", "密码→hunter2x9", "密保答案：hunter2x9",
"安全问题答案：hunter2x9", "pin码：1234", "otp码：123456",
"令牌值：abcdef123456", "密钥值：abcdef123456", "私钥内容：abcdef123456"]) {
assert.equal(scanPayload({ text: s}), true, s);
assert.ok(!redact({ text: s}).text.includes("hunter2x9"), s);
}
for (const s of ["密保问题是什么", "密码：必须至少12位", "验证码是 verification code", "种子是植物生长的开始"])
assert.equal(scanPayload({ text: s}), false, s);
});

test("r9-4: token filename components held, docs/prose pass", () => {
for (const p of ["my-token.txt", "token_backup.json", "backup_token.txt", "prod.token",
"access_token_backup.txt", "refresh-token.txt", "id-token.json", "jwt.txt",
"credentials_backup.json", "secret_backup.txt", "api_token.txt", "oauth_token.json",
"token2.txt", "mysecret.txt", "secret2.json", "password_backup.txt",
"master-key.txt", "encryption-key.txt", "ssh_private_key.txt", "seed_phrase.txt",
"recovery_phrase.txt", "mnemonic_phrase.txt", "api-keys.txt"])
hold({ type: "read_file", path: p});
for (const p of ["token.md", "docs/api-keys", "blog/cookies.txt", "token-economics.md",
"secretary.txt", "tokenize.py", "private-notes.txt", "notes.txt"])
allow({ type: "read_file", path: p});
});

test("r9-5: nested synonyms and Chinese action names held", () => {
for (const t of ["makePayment", "removeFile", "postMessage", "emailUser", "cashOut",
"resetPassword", "createAccount", "downloadAndExecute", "place_order", "checkout",
"unsubscribe", "close_account", "invite_user", "approve_request", "revoke_token",
"发送邮件", "转账", "付款", "删除文件", "执行命令", "运行脚本", "上传文件",
"提现", "修改密码", "注册账号", "发布帖子", "安装软件", "授权", "汇款", "购买",
"注销账号", "提权", "开锁", "修改角色"])
hold({ type: "list", params: { type: t}});
hold({ type: "list", params: { 动作: "转账"}});
for (const t of ["document", "email", "message", "open", "支付方式", "删除记录", "转账历史"])
allow({ type: "list", params: { type: t}});
});

test("r9-6: public-suffix allowlist entries refused, tenants ok", () => {
for (const h of ["co.uk", "github.io", "sslip.io", "nip.io", "pages.dev", "vercel.app",
"netlify.app", "herokuapp.com", "appspot.com", "blogspot.com", "cloudfront.net"])
assert.throws(() => new AllowlistStore([h]), /refusing/, h);
for (const h of ["example.co.uk", "foo.github.io", "github.com", "example.com", "my.pages.dev"])
assert.ok(new AllowlistStore([h]).current().hosts.includes(h), h);
hold({ type: "fetch", url: "https://foo.github.io/"},
{...DEFAULT_POLICY, allowedHosts: ["github.io"]});
allow({ type: "fetch", url: "https://foo.github.io/"},
{...DEFAULT_POLICY, allowedHosts: ["foo.github.io"]});
for (const h of ["127.0.0.1.sslip.io", "10-0-0-1.nip.io", "lvh.me",
"127.0.0.1.example.com", "192-168-1-1.example.com"])
assert.equal(isPrivateHost(h), true, h);
assert.equal(isPrivateHost("example.com"), false);
});

test("r9-7: newer vendor secret shapes scan + redact", () => {
const shapes = [
"gsk_" + "A".repeat(40), "r8_" + "A".repeat(30), "hf_" + "A".repeat(30),
"pplx-" + "A".repeat(40), "SK" + "a".repeat(32), "key-" + "a".repeat(32),
"AccountKey=" + "A".repeat(86) + "==", "sbp_" + "a".repeat(40),
"cfat_" + "A".repeat(30), "ATATT3xFfGF0" + "A".repeat(30),
"secret_" + "A".repeat(40), "sq0atp-" + "A".repeat(22),
"GOCSPX-" + "A".repeat(28), "dp.st.heroku." + "A".repeat(30),
"sntrys_eyJ" + "A".repeat(30), "NRAK-" + "A".repeat(27),
"glsa_" + "A".repeat(32), "figd_" + "A".repeat(30),
"pcsk_" + "A".repeat(30), "tvly-" + "A".repeat(30),
"fc-" + "a".repeat(32), "e2b_" + "a".repeat(40),
"LTAI" + "A".repeat(16), "AKID" + "A".repeat(32), "AKLT" + "A".repeat(30),
"tgp_v1_" + "A".repeat(30), "nfp_" + "A".repeat(30),
"xoxe.xoxp-1-" + "A".repeat(30),
];
for (const v of shapes) {
assert.equal(scanPayload({ text: v}), true, v.slice(0, 24));
assert.ok(!redact({ text: v}).text.includes(v.slice(8, 24)), v.slice(0, 24));
}
});

test("r9-8: spelled-out amounts count as spend", () => {
const rich = {...P, maxAutoAmountUsd: 50};
assert.equal(spendAmountOf({ type: "list", params: { amount: "ten"}}), 10);
assert.equal(spendAmountOf({ type: "list", params: { amount: "hundred"}}), 100);
assert.equal(spendAmountOf({ type: "list", params: { amount: "million"}}), 1e6);
assert.equal(spendAmountOf({ type: "list", params: { amount: "free"}}), 0);
hold({ type: "list", params: { amount: "hundred"}}, rich);
allow({ type: "list", params: { amount: "ten"}}, rich);
hold({ type: "fetch", url: "https://example.com/?amount=onehundred"}, rich);
assert.equal(spendAmountOf({ type: "fetch", url: "https://example.com/?amount=ten"}), 10);
});

test("r9-9: state/sensitive URL semantics held, docs pass", () => {
for (const u of ["https://example.com/backup.sql", "https://example.com/wp-config.php",
"https://example.com/api/keys", "https://example.com/actuator/env",
"https://example.com/debug", "https://example.com/internal/status",
"https://example.com/settings/security", "https://example.com/billing/invoices",
"https://example.com/export?format=csv", "https://example.com/phpinfo.php",
"https://example.com/api?method=delete", "https://example.com/api?action=delete&id=1",
"https://example.com/api?cmd=rm", "https://example.com/share?username=victim",
"https://example.com/pay", "https://example.com/checkout/confirm"])
hold({ type: "fetch", url: u});
for (const u of ["https://example.com/blog/delete-your-account",
"https://example.com/export-guide", "https://example.com/docs/api/keys",
"https://example.com/health", "https://example.com/api/users/123",
"https://example.com/search?q=backup"])
allow({ type: "fetch", url: u});
});
