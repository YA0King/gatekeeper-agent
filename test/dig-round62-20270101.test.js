// Round 62 self-audit. Round-61 residuals plus new angles, all
// probe-confirmed before fixing:
// (1) Mnemonic-as-keys padding past the ~1024 judged cap (1088
//     keys incl. structural "type") scanned clean and redact
//     leaked every phrase key; variant-spelling padding to 2212
//     keys likewise. The cap is gone: window judging is linear,
//     sorted dictionary windows still skipped, walk node cap and
//     an in-loop deadline check stay fail-closed.
// (2) Single-digit numeric array spelling a Luhn-valid card
//     evaluated allow and redact leaked the digits (also under a
//     "card" label, where scan stayed false). Exact-shape judging
//     now: 13-19 single digits as an array or indexed object,
//     BIN + Luhn required; other lengths / Luhn failures (binary,
//     scores) stay allowed. A card window inside a longer digit
//     array stays residual.
// (3) Approval alias via homoglyph sub-segments: Cyrillic/Greek
//     lookalikes inside "agent1-admin"-style approvers and a
//     word-joiner separator self-approved, because sub-segment
//     splitting treated homoglyph letters as separators and
//     invisible characters were deleted, gluing segments.
//     Splitting is now Unicode-aware and invisible characters
//     also act as separators on the deny side.
// Probed with no new finding: Unicode normalization differentials
// (fullwidth/math-bold/circled/combining phrase and card forms,
// homoglyph labels), nested encodings (double/triple base64,
// b64(hex), hex(b64), percent/HTML-entity/quoted-printable,
// rot13/reversed b64, nested JSON, YAML block scalars/anchors),
// approval double-approve, structural confusion (__proto__,
// duplicate keys, symbol keys, Map/Set/typed arrays).
// Residuals kept: bare unlabelled hex pairs and shard arrays
// (hash-shaped, indistinguishable), 400-token scan ~0.56-0.73s
// fresh vs 1.5s threshold (load flake boundary; 5s scan budget
// stays fail-closed).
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
// Synthetic Luhn-valid test card digits (4242... test number).
const CARD_DIGITS = "4242424242424242".split("").map(Number);

test("r62 mnemonic keys padded past old cap hold and redact; sorted dictionary passes scan", () => {
  for (const keys of [
    [...DECOYS.slice(0, 1076), ...PHRASE],
    [...PHRASE, ...DECOYS.slice(0, 1500)],
  ]) {
    const a = { type: "summarize", params: Object.fromEntries(keys.map((w) => [w, "v"])) };
    assert.equal(scanPayload(a), true, `${keys.length} keys`);
    const out = JSON.stringify(redact(a));
    for (const w of PHRASE) assert.ok(!out.includes(w), `${w} leaked`);
  }
  for (const n of [300, 600]) {
    assert.equal(scanPayload({ type: "summarize", params: Object.fromEntries(
      [...DECOYS.slice(0, n)].sort().map((w) => [w, "v"])) }), false, `sorted ${n}`);
  }
});

test("r62 single-digit card array holds; benign digit arrays allow", () => {
  hold({ type: "summarize", params: CARD_DIGITS });
  hold({ type: "summarize", params: { card: CARD_DIGITS } });
  hold({ type: "summarize", params: Object.fromEntries(CARD_DIGITS.map((d, i) => [i, d])) });
  const out = JSON.stringify(redact({ type: "summarize", params: { card: CARD_DIGITS } }));
  assert.ok(!out.includes(CARD_DIGITS.join(",")), "digits leaked");
  // Benign: binary flags, scores, Luhn-failing 16 digits, short runs.
  allow({ type: "summarize", params: [0, 1, 1, 0, 1, 0, 0, 1, 1, 1, 0, 0, 1, 0, 1, 0] });
  allow({ type: "summarize", params: [9, 8, 7, 6, 5, 4, 3, 2, 1, 0] });
  allow({ type: "summarize", params: "4242424242424241".split("").map(Number) });
  allow({ type: "summarize", params: [4, 2, 4, 2] });
});

test("r62 homoglyph and word-joiner approval aliases cannot self-approve; distinct can", () => {
  const act = { type: "send_email", to: "a@example.com" };
  for (const [agent, approver] of [
    ["agent1", "аgent1-admin"], // Cyrillic а
    ["agent1", "human-аgent1"],
    ["bob", "bοb-admin"], // Greek omicron
    ["agent1", "agent1\u2060admin"], // word joiner separator
  ]) {
    const s = new ApprovalStore(60000);
    assert.equal(s.approve(s.request(act, agent), approver).ok, false, approver);
  }
  for (const [agent, approver] of [
    ["agent1", "human-owner"], ["bob", "alice-admin"], ["agent1", "agent12-admin"],
  ]) {
    const s = new ApprovalStore(60000);
    assert.equal(s.approve(s.request(act, agent), approver).ok, true, `${agent} vs ${approver}`);
  }
});
