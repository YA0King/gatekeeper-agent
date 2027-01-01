// Round 68 self-audit. Residual-direction variants + policy
// validation consistency, probe-confirmed before fixing
// (synthetic values only):
// (1) Byte-array label variants: {entropyBytes:[32 ints]},
//     {walletBytes:...}, {signingBytes:...}, flat {entropydata:...}
//     evaluated allow and redact leaked every byte — r67 gated
//     the extra labels to the exact joined forms wallet/entropy.
//     The same labels carrying a hex-shard array ({key:[8x8 hex]},
//     {seed:[4x8 hex]}) also evaluated allow and leaked, while
//     {key:[4x16]} held. Wallet/entropy/signing token labels
//     (public/cert/address excluded) now cover byte arrays, and
//     a >=32-hex-total shard array under a sensitive/extra label
//     holds and scrubs. Hash-labelled and unlabelled arrays
//     stay allowed (residual).
// (2) Small hex shards, next spellings: 0x-prefixed leaves
//     (16x"0x9f86") and filler-valued hex-shard KEYS
//     ({"9f":1,"86":1,...} x32) evaluated allow and leaked —
//     r67 judged plain leaves and object values only. The
//     container judge now strips 0x and judges filler-valued
//     key sets; hex keys with descriptive values (opcode /
//     annotation tables) stay allowed.
// (3) Policy validation divergence: the CLI policy loader
//     rejects redirectContract:"bogus" and fractional
//     maxPayloadBytes (exit 2, r10), but library evaluate()
//     allowed both and mergePolicies() laundered them (bogus
//     contract dropped, 10.5 kept). evaluate now holds both
//     as MALFORMED_POLICY and mergePolicies throws; null /
//     "regate-each-hop-v1" and integer caps stay valid.
// Probed, no new finding / residual unchanged: mnemonic
// padding past phrase length in arbitrary-key fields
// (phrase+1 word allow — window judging FP, r67 boundary),
// hash/digest/unlabelled byte arrays, 32+32 hash-shaped hex
// split, decoy-padded card leaves already hold via the
// window judge, policy string fields fail closed (r67).
import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate, redact, scanPayload, mergePolicies, DEFAULT_POLICY } from "../index.js";

const P = { ...DEFAULT_POLICY, maxAutoAmountUsd: 50, allowedHosts: ["example.com"] };
const hold = (a, p = P) => assert.notEqual(evaluate(a, p).decision, "allow", JSON.stringify(a).slice(0, 120));
const allow = (a, p = P) => assert.equal(evaluate(a, p).decision, "allow", JSON.stringify(a).slice(0, 120));
const HEX64 = ["9f86d081", "884c7d65", "9a2feaa0", "c55ad015",
  "a3bf4f1b", "2b0b822c", "d15d6c15", "b0f00a08"].join("");
const KEY_BYTES = Array.from(Buffer.from(HEX64, "hex"));
const PHRASE = ("abandon ".repeat(11) + "about").split(" ");

test("r68 byte/hex arrays under wallet/entropy/signing label variants hold; hash/unlabelled allow", () => {
  for (const k of ["entropyBytes", "walletBytes", "signingBytes", "entropydata", "walletData"]) {
    const a = { type: "summarize", params: { [k]: KEY_BYTES } };
    assert.equal(scanPayload(a), true, k);
    assert.ok(!JSON.stringify(redact(a)).includes("159"), k + " bytes leaked");
    hold(a);
  }
  const hexForms = [
    { type: "summarize", params: { key: HEX64.match(/.{8}/g) } },
    { type: "summarize", params: { seed: HEX64.slice(0, 32).match(/.{8}/g) } },
    { type: "summarize", params: { signingBytes: HEX64.match(/.{8}/g) } },
    { type: "summarize", params: { key: HEX64.match(/.{4}/g).map((h) => "0x" + h) } },
  ];
  for (const a of hexForms) {
    assert.equal(scanPayload(a), true, JSON.stringify(a).slice(0, 80));
    assert.ok(!JSON.stringify(redact(a)).includes("9f86"), "hex shards leaked");
    hold(a);
  }
  allow({ type: "summarize", params: { hash: HEX64.match(/.{8}/g) } });
  allow({ type: "summarize", params: { hash: KEY_BYTES } });
  allow({ type: "summarize", params: KEY_BYTES });
  allow({ type: "summarize", params: { key: ["9f86d081"] } }); // single short shard: key id shape
});

test("r68 0x small hex shards and filler-valued hex keys hold; descriptive hex tables allow", () => {
  const prefixed = { type: "summarize", params: HEX64.match(/.{4}/g).map((h) => "0x" + h) };
  assert.equal(scanPayload(prefixed), true);
  assert.ok(!JSON.stringify(redact(prefixed)).includes("9f86"), "0x shards leaked");
  hold(prefixed);
  const keyShards = Array.from({ length: 32 }, (_, i) => (0xa0 + i).toString(16));
  const keyed = { type: "summarize",
    params: Object.fromEntries(keyShards.map((h) => [h, 1])) };
  assert.equal(scanPayload(keyed), true);
  assert.ok(!JSON.stringify(redact(keyed)).includes('"a0"'), "hex keys leaked");
  hold(keyed);
  allow({ type: "summarize", params: Array.from({ length: 32 }, () => "0xaa") });
  // Hex-key annotation table: descriptive values are not a shard carrier.
  allow({ type: "summarize", params: Object.fromEntries(
    keyShards.map((h, i) => [h, "opcode entry number " + i])) });
});

test("r68 policy validation aligns with CLI: bogus redirectContract / fractional maxPayloadBytes hold", () => {
  const read = { type: "read_page", url: "https://example.com/" };
  for (const bad of [{ redirectContract: "bogus" }, { redirectContract: 123 },
      { redirectContract: {} }, { maxPayloadBytes: 10.5 }, { maxPayloadBytes: 0.5 }]) {
    const v = evaluate(read, { ...P, ...bad });
    assert.notEqual(v.decision, "allow", JSON.stringify(bad));
    assert.ok(v.codes.includes("MALFORMED_POLICY"), JSON.stringify(bad) + " codes " + v.codes);
  }
  allow(read, { ...P, redirectContract: null });
  allow(read, { ...P, redirectContract: "regate-each-hop-v1" });
  allow(read, { ...P, maxPayloadBytes: 65536 });
  assert.throws(() => mergePolicies({ redirectContract: "bogus" }, {}), TypeError);
  assert.throws(() => mergePolicies({ maxPayloadBytes: 10.5 }, {}), TypeError);
  assert.equal(mergePolicies({ redirectContract: "regate-each-hop-v1" },
    { redirectContract: "regate-each-hop-v1" }).redirectContract, "regate-each-hop-v1");
});

test("r68 probed residuals unchanged: mnemonic padding, hash split allow; card decoy holds", () => {
  allow({ type: "summarize", params: Object.fromEntries(
    [...PHRASE, "apple"].map((w, i) => ["f" + i + "x", w])) }); // padding residual (r67)
  allow({ type: "summarize", params: { a: HEX64.slice(0, 32), b: HEX64.slice(32) } }); // 32+32 hash-shaped
  hold({ type: "summarize", params: ["4111", "1111", "1111", "1111", "1234"] }); // decoy-padded card
  allow({ type: "summarize", params: { note: "hello world" } });
});
