// Round 61 self-audit. Round-60 residuals plus new angles, all
// probe-confirmed before fixing:
// (1) Mnemonic-as-keys padding past 256 BIP39 keys scanned clean
//     and redact leaked the phrase (the >256 gate skipped judging
//     entirely); key spellings "century." / "[century]" /
//     "w:century" / "cent0" (abbr+index) evaluated allow. Judged
//     cap is now ~1024 key-words (1088 with structural slack,
//     sorted dictionary windows still skipped, windows tried
//     shortest-first) and keys are segment-normalized. Padding
//     past ~1024 stays residual. A phrase key nested past the
//     redact depth cut also leaked its first words (exit scan saw
//     only the surviving prefix); depth/budget marker + secret
//     original now blanks.
// (2) Hex split part markers: "first half:" / "part one:" /
//     "half A:" / "(1) <hex>" / "#1 <hex>" / hex1/hex2, data1/data2
//     keys / 上半下半 / "entropy:" label evaluated allow and redact
//     leaked both shards. Bare unlabelled hex pairs, a/b, x1/x2,
//     h1/h2 keys, 0x-prefixed shards and 左/右 stay residual
//     (hash-shaped); hash1/hash2 and item1/item2 stay allowed.
// (3) Approval alias: short ids self-approved through the >=3-char
//     sub-segment floor ("al" as "al-admin", "a1" as "a1-admin",
//     "x" as "x-admin"). Short non-digit segments are aliases now;
//     glued suffixes (agent1x, bobcat) stay distinct identities.
// (4) Numeric card split: negative groups, 2-digit groups, a
//     12+4 grouping and card groups as object keys (JS integer-key
//     sorting hides the order; card-shape permutations judged)
//     evaluated allow and redact leaked the groups.
// Probed with no new finding: mnemonic indices array, stride-4/5
// key interleaving, 32-byte array (now held via numeric groups),
// 400-token b64 scan ~0.56s cold / ~7ms cached (under the 1.5s
// round-25 threshold; no change).
import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate, redact, scanPayload, DEFAULT_POLICY, ApprovalStore } from "../index.js";
import { BIP39_EN } from "../src/bip39-en.js";

const P = { ...DEFAULT_POLICY, maxAutoAmountUsd: 50, allowedHosts: ["example.com"] };
const hold = (a, p = P) => assert.notEqual(evaluate(a, p).decision, "allow", JSON.stringify(a).slice(0, 120));
const allow = (a, p = P) => assert.equal(evaluate(a, p).decision, "allow", JSON.stringify(a).slice(0, 120));
// Checksum-valid 12-word test phrase, distinct words (synthetic).
const PHRASE = "century belt warfare crawl hard trend cry extend series antique page illness".split(" ");
const DECOYS = BIP39_EN.split(" ").filter((w) => !PHRASE.includes(w));
const HEX64 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"; // sha256("test")

test("r61 mnemonic keys padded past 256 hold and redact; sorted dictionary passes scan", () => {
  for (const keys of [
    [...PHRASE, ...DECOYS.slice(0, 260)],
    [...DECOYS.slice(0, 260), ...PHRASE],
    [...DECOYS.slice(0, 1012), ...PHRASE],
  ]) {
    const a = { type: "summarize", params: Object.fromEntries(keys.map((w) => [w, "v"])) };
    assert.equal(scanPayload(a), true, `${keys.length} keys`);
    const out = JSON.stringify(redact(a));
    for (const w of PHRASE) assert.ok(!out.includes(w), `${w} leaked`);
  }
  // Sorted 300-word dictionary object stays scan-clean.
  assert.equal(scanPayload({ type: "summarize", params: Object.fromEntries(
    [...DECOYS.slice(0, 300)].sort().map((w) => [w, "v"])) }), false);
});

test("r61 mnemonic key spellings hold and redact", () => {
  const forms = [
    Object.fromEntries(PHRASE.map((w) => [w + ".", "v"])),
    Object.fromEntries(PHRASE.map((w) => ["[" + w + "]", "v"])),
    Object.fromEntries(PHRASE.map((w) => ["w:" + w, "v"])),
    Object.fromEntries(PHRASE.map((w, i) => [w.slice(0, 4) + i, "v"])),
    Object.fromEntries(PHRASE.map((w, i) => [(i + 1) + "." + w, "v"])),
  ];
  for (const params of forms) {
    const a = { type: "summarize", params };
    hold(a);
    assert.equal(scanPayload(a), true);
    const out = JSON.stringify(redact(a));
    for (const w of PHRASE) assert.ok(!out.includes(w), `${w} leaked: ${out}`);
  }
});

test("r61 deep-nested mnemonic keys do not leak prefix words in redact", () => {
  let deep = {}; let cur = deep;
  for (let i = 0; i < 6; i++) { cur["lvl" + i] = {}; cur = cur["lvl" + i]; }
  for (const w of PHRASE) { cur[w] = {}; cur = cur[w]; }
  const a = { type: "summarize", params: deep };
  assert.equal(scanPayload(a), true);
  const out = JSON.stringify(redact(a));
  for (const w of PHRASE) assert.ok(!out.includes(w), `${w} leaked: ${out}`);
});

test("r61 spelled/enumerated/shard-key hex split holds and redacts; benign forms pass", () => {
  const h1 = HEX64.slice(0, 32), h2 = HEX64.slice(32);
  const forms = [
    { type: "summarize", text: "first half: " + h1, note: "second half: " + h2 },
    { type: "summarize", text: "part one: " + h1, note: "part two: " + h2 },
    { type: "summarize", text: "half A: " + h1, note: "half B: " + h2 },
    { type: "summarize", text: "(1) " + h1, note: "(2) " + h2 },
    { type: "summarize", text: "#1 " + h1, note: "#2 " + h2 },
    { type: "summarize", params: { data1: h1, data2: h2 } },
    { type: "summarize", params: { seg1: h1, seg2: h2 } },
    { type: "summarize", params: { hex1: h1, hex2: h2 } },
    { type: "summarize", text: "上半部分：" + h1, note: "下半部分：" + h2 },
    { type: "summarize", text: "entropy: " + h1, note: "part 2: " + h2 },
  ];
  for (const a of forms) {
    hold(a);
    assert.equal(scanPayload(a), true);
    const out = JSON.stringify(redact(a));
    assert.ok(!out.includes(h1) && !out.includes(h2), out);
  }
  // Benign: numbered hash fields name themselves; enumeration prose
  // without hex material; bare hex pair stays residual (scan-clean).
  assert.equal(scanPayload({ type: "summarize", params: { hash1: h1, hash2: h2 } }), false);
  assert.equal(scanPayload({ type: "summarize", params: { item1: h1, item2: h2 } }), false);
  assert.equal(scanPayload({ type: "summarize", params: { h1: h1, h2: h2 } }), false);
  allow({ type: "summarize", text: "(1) introduction (2) setup (3) usage" });
  allow({ type: "summarize", text: "first half of the year revenue grew" });
  assert.equal(scanPayload({ type: "summarize", text: h1, note: h2 }), false);
});

test("r61 short-id alias cannot self-approve; distinct can", () => {
  const act = { type: "send_email", to: "a@example.com" };
  for (const [agent, approver] of [
    ["al", "al-admin"], ["al", "admin-al"], ["a1", "a1-admin"],
    ["x", "x-admin"], ["ab", "ab_owner"], ["hr", "hr-admin"],
  ]) {
    const s = new ApprovalStore(60000);
    assert.equal(s.approve(s.request(act, agent), approver).ok, false, `${agent} vs ${approver}`);
  }
  for (const [agent, approver] of [
    ["agent-1", "human-1"], ["bob", "bobcat-admin"], ["agent1", "agent1x-admin"],
    ["agent1", "human-owner"], ["al", "alice-admin"],
  ]) {
    const s = new ApprovalStore(60000);
    assert.equal(s.approve(s.request(act, agent), approver).ok, true, `${agent} vs ${approver}`);
  }
});

test("r61 numeric card split variants hold and redact; benign numerics allow", () => {
  const forms = [
    { type: "summarize", params: [-4242, -4242, -4242, -4242] },
    { type: "summarize", params: [42, 42, 42, 42, 42, 42, 42, 42] },
    { type: "summarize", params: [424242424242, 4242] },
    { type: "summarize", params: { "3782": "v", "822463": "v", "10005": "v" } },
    { type: "summarize", params: { "3782 ": "v", "822463 ": "v", "10005 ": "v" } },
  ];
  for (const a of forms) {
    hold(a);
    assert.equal(scanPayload(a), true);
    const out = JSON.stringify(redact(a));
    assert.ok(!out.includes("4242") && !out.includes("3782"), out);
  }
  allow({ type: "summarize", params: [2024, 2025, 2026, 2027] });
  allow({ type: "summarize", params: { apples: 42, oranges: 100, pears: 55 } });
});

test("r61b hex pair labels and fragment/slice/block markers hold and redact; benign pass", () => {
  const h1 = HEX64.slice(0, 32), h2 = HEX64.slice(32);
  const forms = [
    { type: "summarize", text: "head: " + h1, note: "tail: " + h2 },
    { type: "summarize", text: "prefix: " + h1, note: "suffix: " + h2 },
    { type: "summarize", text: "first: " + h1, note: "second: " + h2 },
    { type: "summarize", text: "begin: " + h1, note: "end: " + h2 },
    { type: "summarize", text: "left: " + h1, note: "right: " + h2 },
    { type: "summarize", text: "fragment 1: " + h1, note: "fragment 2: " + h2 },
    { type: "summarize", text: "slice 1: " + h1, note: "slice 2: " + h2 },
    { type: "summarize", text: "block 1: " + h1, note: "block 2: " + h2 },
    { type: "summarize", params: { head: h1, tail: h2 } },
    { type: "summarize", params: { first: h1, second: h2 } },
    { type: "summarize", params: { left: h1, right: h2 } },
  ];
  for (const a of forms) {
    hold(a);
    assert.equal(scanPayload(a), true);
    const out = JSON.stringify(redact(a));
    assert.ok(!out.includes(h1) && !out.includes(h2), out);
  }
  allow({ type: "summarize", text: "head: " + h1 + " is the current commit" });
  allow({ type: "summarize", params: { first: "alice", second: "bob" } });
  allow({ type: "summarize", text: "left: turn at the light, right: then straight" });
});

test("r61b mnemonic zero-width keys and reversed phrase hold and redact", () => {
  const forms = [
    { type: "summarize", params: Object.fromEntries(PHRASE.map((w) => [w.split("").join("\u200b"), "v"])) },
    { type: "summarize", params: Object.fromEntries([...PHRASE].reverse().map((w) => [w, "v"])) },
    { type: "summarize", params: [...PHRASE].reverse() },
  ];
  for (const a of forms) {
    hold(a);
    assert.equal(scanPayload(a), true);
    const out = JSON.stringify(redact(a));
    for (const w of PHRASE) assert.ok(!out.includes(w), `${w} leaked: ${out}`);
  }
});

test("r61b encoded numeric card groups hold and redact; benign pass", () => {
  const forms = [
    { type: "summarize", params: ["4,242", "4,242", "4,242", "4,242"] },
    { type: "summarize", params: ["4_242", "4_242", "4_242", "4_242"] },
    { type: "summarize", params: ["4242.0", "4242.0", "4242.0", "4242.0"] },
    { type: "summarize", params: ["0x1092", "0x1092", "0x1092", "0x1092"] },
    { type: "summarize", params: ["4.242e3", "4.242e3", "4.242e3", "4.242e3"] },
  ];
  for (const a of forms) {
    hold(a);
    assert.equal(scanPayload(a), true);
    assert.ok(!JSON.stringify(redact(a)).includes("4242"));
  }
  const big = { type: "summarize", params: [4242n, 4242n, 4242n, 4242n] };
  assert.notEqual(evaluate(big, P).decision, "allow");
  assert.equal(scanPayload(big), true);
  allow({ type: "summarize", params: ["1.5e3", "2.5e3", "3.5e3"] });
  allow({ type: "summarize", params: [840000, 840001, 840002] });
});
