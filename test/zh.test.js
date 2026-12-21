// Chinese (simplified) BIP39 mnemonic detection + Chinese sensitive keys.
// Vectors are public zero/low-entropy test phrases, not real funds.
import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate, redact, scanPayload, containsMnemonic, isSensitiveKey, DEFAULT_POLICY } from "../index.js";
import { BIP39_ZH } from "../src/bip39-zh.js";

const pol = { ...DEFAULT_POLICY, allowedHosts: ["example.com"] };
const ZH12 = "的 的 的 的 的 的 的 的 的 的 的 在"; // zero-entropy 12
const ZH24 = "的".repeat(23) + "性"; // zero-entropy 24, continuous
const ZH15 = "人 罪 秧 派 告 贸 络 家 汉 描 文 碗 展 女 流";

test("zh wordlist: 2048 unique single characters", () => {
  const words = [...BIP39_ZH];
  assert.equal(words.length, 2048);
  assert.equal(new Set(words).size, 2048);
  assert.equal(words[0], "的");
});

test("zh mnemonic: spaced and continuous checksum-valid phrases held and redacted", () => {
  assert.equal(containsMnemonic(ZH12), true);
  assert.equal(containsMnemonic(ZH12.replaceAll(" ", "")), true);
  assert.equal(containsMnemonic(ZH24), true);
  assert.equal(containsMnemonic(ZH15), true);
  assert.equal(containsMnemonic(ZH15.replaceAll(" ", "、")), true);
  assert.equal(scanPayload({ type: "search_web", query: ZH12.replaceAll(" ", "") }), true);
  assert.equal(evaluate({ type: "search_web", query: ZH12 }, pol).decision, "require_approval");
  assert.equal(redact("备份 " + ZH12 + " 结束"), "备份 [REDACTED] 结束");
  assert.equal(redact(ZH24), "[REDACTED]");
  assert.ok(!JSON.stringify(redact({ note: ZH15 })).includes("秧"));
});

test("zh mnemonic: ordinary Chinese prose and bad checksum not flagged", () => {
  assert.equal(containsMnemonic("今天天气很好我们一起去公园散步然后回家吃饭休息"), false);
  assert.equal(containsMnemonic("我的私钥不要告诉任何人也不要截图发送给陌生人"), false);
  assert.equal(containsMnemonic("这个项目的助记词检测功能已经支持中文和英文两种语言了"), false);
  assert.equal(containsMnemonic("的".repeat(12)), false); // valid chars, bad checksum
  assert.equal(containsMnemonic(("的 ").repeat(11) + "的"), false);
  assert.equal(evaluate({ type: "search_web", query: "今天天气很好我们一起去公园散步" }, pol).decision, "allow");
});

test("zh mnemonic: context-labelled phrase caught even with bad checksum", () => {
  assert.equal(containsMnemonic("助记词：" + "的".repeat(12)), true);
  assert.equal(containsMnemonic("种子短语: " + ZH12), true);
  assert.equal(containsMnemonic("恢复短语：" + "的 ".repeat(11) + "的"), true);
  assert.equal(redact("助记词：" + "的".repeat(12)), "助记词：[REDACTED]");
});

test("zh sensitive keys redacted by name", () => {
  for (const k of ["助记词", "私钥", "密码", "验证码", "身份证号", "银行卡号"])
    assert.equal(isSensitiveKey(k), true, k);
  assert.equal(redact({ 助记词: ZH12 }).助记词, "[REDACTED]");
  assert.equal(redact({ 备注: "正常中文说明" }).备注, "正常中文说明");
});
