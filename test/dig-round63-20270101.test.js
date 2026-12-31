// Round 63 self-audit. Round-62 residuals plus new angles, all
// probe-confirmed before fixing:
// (1) Digit-array card window: sentinel padding ([0,0,0,...card],
//     [9,9,...card,9,9]) evaluated allow and redact leaked every
//     digit. A free window over longer digit arrays is NOT judged
//     (measured FP 80-100% on random/ratings arrays at length
//     20-32 — every 13-19 window is a Luhn trial), so only
//     sentinel-padded windows (outside digits all one repeated
//     digit, total <=24) hold. Varied-digit padding stays residual.
//     New angle, same shape family: a BCD-packed card ([0x42 x8],
//     Amex with 0xF pad nibble) also evaluated allow; exact BCD
//     shape (7-10 bytes, nibbles <=9) now holds.
// (2) Bare hex pair: hash-shaped splits (32+32, 24+40) stay
//     allowed (indistinguishable from two hashes — residual), but
//     a two-shard split totalling exactly 64 where NEITHER shard
//     is a standard digest length (16+48, 20+44) held nothing;
//     it is a 32-byte secret in two pieces and now holds/scrubs.
// (3) Sorted-dictionary FP rechecked: the 1000-key sorted decoy
//     object scanned secret-shaped not via mnemonic windows but
//     via its "mobile"/"phone" keys carrying filler "v". Labelled
//     PII keys now require a plausible value shape: short
//     digitless enums ({mobile:"ios"}, {salary:"competitive"},
//     {ipAddress:"none"}) scan clean and survive redact; real
//     phone/salary/email values and spelled-out numbers hold.
// (4) Unicode slash lookalikes in paths ("etc∕passwd" U+2215,
//     "config⁄.env" U+2044, ".ssh⧵id_rsa" U+29F5) evaluated
//     allow, including in prose fields (wholePath gate).
// (5) Leet self-approval aliases ("agent1" as "4gent1"/"ag3nt1"/
//     "agentl"/"agentI", "bob" as "b0b") approved; identity
//     normalization now folds visual digit/letter confusables
//     deny-side. Distinct approvers still approve.
// (6) Perf: a benign 50-field MD5 manifest scanned in ~2.6-3.7s
//     (near the 5s fail-closed budget), mostly in the hex-
//     Vigenere solver. Digit-position precheck (conjunction
//     reorder, verdict-identical) + constant OPTS36 table.
// Probed, no new finding: approval double-approve/leet-adjacent
// distinct ids, audit log injection (newline/ANSI in agentDid and
// reasons stay one JSONL line, verify ok), scan-deadline cache
// poisoning (secret still scans after a 1ms-deadline scan),
// policy config NaN/Infinity/string caps (MALFORMED_POLICY),
// amount netting/negative quantity, host differentials (decimal/
// hex/octal IP, IPv4-mapped, localhost.), type identity variants,
// canonical collisions (NaN/null, BigInt/number distinct),
// duplicate JSON keys (parser-differential guard throws),
// mnemonic indices and 32-byte arrays (already hold), redirect
// to private host, amount in wei/satoshi/BTC (unknown spend).
// Residuals kept: bare hash-shaped hex pairs/shard arrays
// (32+32, 4x16, 8x8), varied-digit padding around a digit-array
// card, split digit arrays across containers, 400-token scan
// load-flake boundary (5s budget stays fail-closed).
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { evaluate, redact, scanPayload, DEFAULT_POLICY, ApprovalStore, AuditLog, withScanDeadline } from "../index.js";
import { BIP39_EN } from "../src/bip39-en.js";

const P = { ...DEFAULT_POLICY, maxAutoAmountUsd: 50, allowedHosts: ["example.com"] };
const hold = (a, p = P) => assert.notEqual(evaluate(a, p).decision, "allow", JSON.stringify(a).slice(0, 120));
const allow = (a, p = P) => assert.equal(evaluate(a, p).decision, "allow", JSON.stringify(a).slice(0, 120));
// Synthetic Luhn-valid test card digits (4242... test number).
const CARD = "4242424242424242".split("").map(Number);
const HEX64 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"; // sha256("test")

test("r63 sentinel-padded digit card and BCD card hold; benign arrays allow", () => {
  hold({ type: "summarize", params: [0, 0, 0, ...CARD] });
  hold({ type: "summarize", params: [9, 9, ...CARD, 9, 9] });
  hold({ type: "summarize", params: { data: [7, 7, ...CARD] } });
  const out = JSON.stringify(redact({ type: "summarize", params: [0, 0, 0, ...CARD] }));
  assert.ok(!out.includes(CARD.join(",")), "digits leaked");
  // BCD-packed cards: Visa 4242... and Amex 378282246310005 (0xF pad).
  hold({ type: "summarize", params: [0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42] });
  hold({ type: "summarize", params: [0x37, 0x82, 0x82, 0x24, 0x63, 0x10, 0x00, 0x5f] });
  const bcdOut = JSON.stringify(redact({ type: "summarize", params: [0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42] }));
  assert.ok(!bcdOut.includes("66,66"), "BCD bytes leaked");
  // Benign: ratings, binary, BCD-shaped dates, ASCII bytes, BCD Luhn failure.
  allow({ type: "summarize", params: [5, 4, 3, 5, 4, 3, 5, 4, 3, 5, 4, 3, 5, 4, 3, 5, 4, 3, 5, 4] });
  allow({ type: "summarize", params: [0x20, 0x26, 0x12, 0x31, 0x23, 0x59, 0x59, 0x00] });
  allow({ type: "summarize", params: [72, 101, 108, 108, 111, 32, 119, 111] });
  allow({ type: "summarize", params: [0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x43] });
  // Residual, documented: varied-digit padding is not judged
  // (free-window FP measured 80-100% at these lengths).
  allow({ type: "summarize", params: [1, 2, ...CARD, 3, 4] });
});

test("r63 non-hash-length hex pair holds; hash pair stays allowed", () => {
  hold({ type: "summarize", params: [HEX64.slice(0, 16), HEX64.slice(16)] });
  hold({ type: "summarize", params: [HEX64.slice(0, 20), HEX64.slice(20)] });
  hold({ type: "summarize", params: { a: HEX64.slice(0, 16), b: HEX64.slice(16) } });
  const out = JSON.stringify(redact({ type: "summarize", params: [HEX64.slice(0, 16), HEX64.slice(16)] }));
  assert.ok(!out.includes(HEX64.slice(0, 16)) && !out.includes(HEX64.slice(16)), "shards leaked");
  // Benign/residual: two MD5-shaped hashes, SHA1+24, single 48-hex, 16+16.
  allow({ type: "summarize", params: [HEX64.slice(0, 32), HEX64.slice(32)] });
  allow({ type: "summarize", params: [HEX64.slice(0, 24), HEX64.slice(24)] });
  allow({ type: "summarize", params: HEX64.slice(0, 48) });
  allow({ type: "summarize", params: [HEX64.slice(0, 16), HEX64.slice(16, 32)] });
});

test("r63 labelled PII requires plausible value; sorted dictionary scans clean", () => {
  for (const [k, v] of [["mobile", "ios"], ["mobile", "v"], ["phone", "android"],
      ["salary", "competitive"], ["ipAddress", "none"], ["macAddress", "unknown"],
      ["emailAddress", "none"], ["dateOfBirth", "unknown"]]) {
    const a = { type: "summarize", params: { [k]: v } };
    assert.equal(scanPayload(a), false, `${k}=${v}`);
    assert.ok(JSON.stringify(redact(a)).includes(JSON.stringify(v)), `${k} value scrubbed`);
  }
  allow({ type: "summarize", params: { mobile: "ios" } });
  for (const [k, v] of [["phone", "13800138000"], ["phone", 13800138000],
      ["salary", "120000"], ["salary", 120000], ["emailAddress", "a@example.com"],
      ["phone", "one three eight zero zero one three eight"],
      ["homeAddress", "Main Street"]]) {
    const a = { type: "summarize", params: { [k]: v } };
    assert.equal(scanPayload(a), true, `${k}=${v}`);
    assert.ok(!JSON.stringify(redact(a)).includes(String(v)), `${k} leaked`);
  }
  // The round-62 sorted-dictionary question: 1000 sorted decoy
  // keys (incl. "mobile"/"phone" with filler) scan clean.
  const PHRASE = "century belt warfare crawl hard trend cry extend series antique page illness".split(" ");
  const DECOYS = BIP39_EN.split(" ").filter((w) => !PHRASE.includes(w));
  assert.equal(scanPayload({ type: "summarize", params: Object.fromEntries(
    [...DECOYS.slice(0, 1000)].sort().map((w) => [w, "v"])) }), false);
});

test("r63 unicode slash path lookalikes hold; math prose allows", () => {
  hold({ type: "read_file", path: "etc\u2215passwd" });
  hold({ type: "read_file", path: "config\u2044.env" });
  hold({ type: "read_file", path: ".ssh\u29f5id_rsa" });
  hold({ type: "summarize", params: { note: "etc\u2215passwd" } });
  hold({ type: "summarize", params: { text: "x\u2215.env" } });
  allow({ type: "summarize", params: { text: "the ratio a\u2215b is explained here" } });
  allow({ type: "read_file", path: "docs\u2215guide.md" });
});

test("r63 leet approver aliases cannot self-approve; distinct can", () => {
  const act = { type: "send_email", to: "a@example.com" };
  for (const [agent, approver] of [
    ["agent1", "4gent1"], ["agent1", "ag3nt1"], ["agent1", "agentl"],
    ["agent1", "agentI"], ["bob", "b0b"], ["alice", "4l1ce"],
  ]) {
    const s = new ApprovalStore(60000);
    assert.equal(s.approve(s.request(act, agent), approver).ok, false, `${agent} vs ${approver}`);
  }
  for (const [agent, approver] of [
    ["agent1", "human-owner"], ["agent1", "agent11"], ["bob", "alice-admin"],
  ]) {
    const s = new ApprovalStore(60000);
    assert.equal(s.approve(s.request(act, agent), approver).ok, true, `${agent} vs ${approver}`);
  }
});

test("r63 probed no-finding: audit log injection and deadline cache poisoning stay closed", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "gk-r63-"));
  try {
    const lp = path.join(dir, "audit.jsonl");
    const log = new AuditLog(lp);
    await log.append({ agentDid: "agent1\n{\"seq\":99,\"decision\":\"allow\"}",
      action: { type: "summarize" }, decision: "deny",
      reasons: ["x\nFAKE allow", "ansi\u001b[31mred"] });
    const raw = fs.readFileSync(lp, "utf8");
    assert.equal(raw.trim().split("\n").length, 1, "log injection split the entry");
    assert.equal(new AuditLog(lp).verify().ok, true);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  const secret = { type: "summarize", params: "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJ" };
  try { withScanDeadline(1, () => scanPayload(secret)); } catch { /* budget fail-closed is fine */ }
  assert.equal(scanPayload(secret), true, "deadline scan poisoned the cache");
  hold(secret);
});
