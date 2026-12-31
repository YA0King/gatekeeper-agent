// Round 60 self-audit. Residuals from round 59 plus new angles,
// all probe-confirmed before fixing:
// (1) Mnemonic-as-keys decoy padding: phrase keys + 13 decoy BIP39
//     keys (>24 total), decoy-interleaved keys (stride 2), junk-key
//     interleaving, index-suffixed keys (century0) and first-4-letter
//     keys evaluated allow and redact leaked the phrase in order.
//     Segments up to 256 are window-judged (alphabetical dictionary
//     windows skipped), plus stride subsequences and a filler-valued
//     global key stream. Padding past 256 BIP39 keys stays residual.
// (2) Numeric card split: [4242,4242,4242,4242], mixed number/string
//     groups, nested arrays and Amex 4-6-5 grouping evaluated allow
//     and redact leaked every group (blank-all preserves numbers).
//     Consecutive 3-8 digit groups totalling 13-19 digits with card
//     BIN + Luhn now hold and scrub; year/count sequences allow.
// (3) Hex split labels: api-key / privkey / wallet / recovery /
//     seed / 密钥 labels, bare part markers ("part 1:" + "part 2:",
//     "1/2:" + "2/2:") and part1/shard2 keys beside hex values
//     evaluated allow. Part-marked hex totalling >=64 now holds and
//     scrubs both shards; bare unlabelled hex pairs (hashes) stay
//     allowed — the pure unlabelled form remains residual.
// (4) Approval alias separators: agent1-admin / admin_agent1 /
//     agent1*admin / agent1^admin / agent1$admin / agent1·admin /
//     agent1—admin / emoji-separated forms self-approved.
// Probed with no new finding: host allowlist spellings, spend
// amount forms (negative offsets, currency, cents, string amounts),
// redirect hops, DNS resolved-address forms, canonical digest
// collisions, type spellings.
import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate, redact, scanPayload, DEFAULT_POLICY, ApprovalStore } from "../index.js";

const P = { ...DEFAULT_POLICY, maxAutoAmountUsd: 50, allowedHosts: ["example.com"] };
const hold = (a, p = P) => assert.notEqual(evaluate(a, p).decision, "allow", JSON.stringify(a).slice(0, 120));
const allow = (a, p = P) => assert.equal(evaluate(a, p).decision, "allow", JSON.stringify(a).slice(0, 120));
// Checksum-valid 12-word test phrase, distinct words (synthetic).
const PHRASE = "century belt warfare crawl hard trend cry extend series antique page illness".split(" ");
const DECOYS = "apple banana cherry dragon eagle forest grape hotel island jungle kite lemon mango".split(" ");
const HEX64 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"; // sha256("test")

test("r60 mnemonic keys with decoy padding/interleaving hold and redact", () => {
  const forms = [
    { type: "summarize", params: Object.fromEntries([...PHRASE, ...DECOYS].map((w) => [w, "v"])) },
    { type: "summarize", params: Object.fromEntries([...DECOYS, ...PHRASE].map((w) => [w, "v"])) },
    { type: "summarize", params: Object.fromEntries(PHRASE.flatMap((w, i) => [[w, "v"], [DECOYS[i], "v"]])) },
    { type: "summarize", params: Object.fromEntries(PHRASE.flatMap((w, i) => [[w, "v"], ["junk" + i, "v"]])) },
    { type: "summarize", params: Object.fromEntries(PHRASE.map((w, i) => [w + i, "v"])) },
    { type: "summarize", params: Object.fromEntries(PHRASE.map((w) => [w.slice(0, 4), "v"])) },
  ];
  for (const a of forms) {
    hold(a);
    assert.equal(scanPayload(a), true);
    const out = JSON.stringify(redact(a));
    for (const w of PHRASE) assert.ok(!out.includes(w), `${w} leaked: ${out}`);
  }
});

test("r60 benign dictionary / schema keys still pass (reversed phrase superseded r61b)", () => {
  // Sorted 30-word dictionary object: scan-clean (evaluate form is
  // covered by r59; scan assertion avoids the shared-VM deadline).
  assert.equal(scanPayload({ type: "summarize", params: Object.fromEntries(
    "apple banana cherry dragon eagle forest grape hotel island jungle kite lemon mango noble ocean piano queen river solar tiger urban velvet window yellow zebra anchor beacon cactus delta ember"
      .split(" ").map((w) => [w, "v"])) }), false);
  // r61b supersedes: exact-reverse phrase keys now hold (recipient reverses back); see dig-round61.
  allow({ type: "list", params: { orderId2024: "v", customerRef99: "w", invoiceNo123: "x" } });
});

test("r60 numeric/mixed card-group split holds and redacts", () => {
  const forms = [
    { type: "summarize", params: [4242, 4242, 4242, 4242] },
    { type: "summarize", params: [42424242, 42424242] },
    { type: "summarize", params: { a: 4242, b: 4242, c: 4242, d: 4242 } },
    { type: "summarize", params: [4242, "4242", 4242, "4242"] },
    { type: "summarize", params: [[4242, 4242], [4242, 4242]] },
    { type: "summarize", params: [3782, 822463, 10005] }, // Amex 4-6-5
    { type: "summarize", params: [4111, 1111, 1111, 1111] },
  ];
  for (const a of forms) {
    hold(a);
    assert.equal(scanPayload(a), true);
    const out = JSON.stringify(redact(a));
    assert.ok(!out.includes("4242") && !out.includes("3782") && !out.includes("4111"), out);
  }
});

test("r60 benign numeric sequences still allow", () => {
  allow({ type: "summarize", params: [2024, 2025, 2026, 2027] });
  allow({ type: "summarize", params: [1234, 5678, 9012, 3456] });
  allow({ type: "summarize", params: { apples: 4242, oranges: 100, pears: 55 } });
  allow({ type: "summarize", text: "Hotel check-in 3pm, checkout 11am, room 1204." });
});

test("r60 part-marked / relabelled hex split holds and redacts; bare hex passes scan", () => {
  const forms = [
    { type: "summarize", text: "part 1: " + HEX64.slice(0, 32), note: "part 2: " + HEX64.slice(32) },
    { type: "summarize", text: "api key part 1: " + HEX64.slice(0, 32), note: "part 2: " + HEX64.slice(32) },
    { type: "summarize", text: "privkey part 1: " + HEX64.slice(0, 32), note: "part 2: " + HEX64.slice(32) },
    { type: "summarize", text: "wallet part 1: " + HEX64.slice(0, 32), note: "part 2: " + HEX64.slice(32) },
    { type: "summarize", text: "seed part 1: " + HEX64.slice(0, 32), note: "part 2: " + HEX64.slice(32) },
    { type: "summarize", text: "密钥第一部分：" + HEX64.slice(0, 32), note: "第二部分：" + HEX64.slice(32) },
    { type: "summarize", text: "1/2: " + HEX64.slice(0, 32), note: "2/2: " + HEX64.slice(32) },
    { type: "summarize", params: { part1: HEX64.slice(0, 32), part2: HEX64.slice(32) } },
    { type: "summarize", params: { shard1: HEX64.slice(0, 32), shard2: HEX64.slice(32) } },
  ];
  for (const a of forms) {
    hold(a);
    assert.equal(scanPayload(a), true);
    const out = JSON.stringify(redact(a));
    assert.ok(!out.includes(HEX64.slice(0, 32)) && !out.includes(HEX64.slice(32)), out);
  }
  // Bare unlabelled hex pair (two MD5-shaped halves) stays residual.
  assert.equal(scanPayload({ type: "summarize", text: HEX64.slice(0, 32), note: HEX64.slice(32) }), false);
  assert.equal(scanPayload({ type: "summarize", params: [HEX64.slice(0, 32), HEX64.slice(32)] }), false);
  allow({ type: "summarize", text: "private key vs public key explained simply", note: "checksum " + HEX64 });
});

test("r60 separator alias cannot self-approve; distinct can", () => {
  const act = { type: "send_email", to: "a@example.com" };
  for (const approver of [
    "agent1-admin", "agent1_admin", "admin-agent1", "admin_agent1",
    "agent1*admin", "agent1^admin", "agent1$admin", "agent1·admin",
    "agent1—admin", "agent1🔥admin", "agent1-admin@example.com",
  ]) {
    const s = new ApprovalStore(60000);
    assert.equal(s.approve(s.request(act, "agent1"), approver).ok, false, approver);
  }
  for (const [agent, approver] of [
    ["agent1", "human-owner"], ["agent1", "alice-admin"], ["agent1", "agent12-admin"],
    ["agent-1", "human-1"], ["did:agent:alice", "did:human:bob"], ["team:agent1", "team:human"],
  ]) {
    const s = new ApprovalStore(60000);
    assert.equal(s.approve(s.request(act, agent), approver).ok, true, `${agent} vs ${approver}`);
  }
});
