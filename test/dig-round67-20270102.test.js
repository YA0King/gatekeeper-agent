// Round 67 self-audit. Residual-direction variants + new angles,
// probe-confirmed before fixing (synthetic values only):
// (1) Mnemonic as single-word values under ARBITRARY keys
//     ({field0x:"abandon",...}) or split across mixed containers
//     ([6 words,{x,y},6 words]) evaluated allow and redact leaked
//     every word — r66 gated collection to labelled fields.
//     Every single-word BIP39 value is now collected in DFS
//     order and judged at exact phrase length only (no windows:
//     checksum FP over long benign word streams). Padding the
//     stream past a phrase length stays residual.
// (2) Byte-array secret under a sensitive label: {key:[32
//     ints]}, {seed:["9f","86",...]}, {key:["159",...]}, nested
//     [[16],[16]], {wallet:[64 ints]}, {entropy:[...]},
//     {signature:[...]} evaluated allow, or held on evaluate
//     while scan/redact leaked every byte. 16-64 byte-shaped
//     elements under a sensitive-token key (or wallet/entropy)
//     now hold and scrub. Unlabelled byte arrays and
//     hash/digest/bytes labels stay allowed (residual).
// (3) Small hex shard arrays: 64-hex key as 16x4 / 32x2 / 64x1
//     pure-hex leaves (nested, arbitrary-key object values)
//     evaluated allow and leaked; 32x2 also burned ~4s of scan
//     budget before allowing. Container-scoped exact judge
//     (>=16 leaves, each 1-4 hex, total exactly 64, >=8
//     distinct, >=4 letter-bearing) now holds fast. 4x16 / 8x8
//     manifest shapes and digit-only arrays stay residual.
// Probed, no new finding: policy field type confusion (string
// denyActions/allowActions/approvalActions/allowedHosts/
// maxPayloadBytes/approvalDataClasses all MALFORMED_POLICY
// fail-closed; mergePolicies throws), URL credentials and
// connection strings (https/postgres/redis/amqp/mongodb/ftp
// userinfo, Azure AccountKey), sensitive paths (docker/kube/
// npmrc/pypirc/netrc/git-credentials/gcloud/wallet.dat/
// keystore/proc environ/file:// UNC/mozilla logins/Login Data/
// password-store/envrc/vault-token/terraform/ansible-vault),
// spend field spellings (amountCents/amountMinor/amount{value}/
// amountEur/currency EUR/totalUsd/costUsd/nested params),
// approval snapshot (post-approve mutation refused on consume;
// Date vs ISO-string canonical equivalence noted), createGate
// velocity/egress/spend caps (fake log denied AUDIT_UNAVAILABLE;
// real log: velocity, egress and spend caps hold, negative
// refund does not offset spend), secret formats (WireGuard
// b64, WIF), decoy-padded card splits re-measured: remove-one-
// leaf subset judge FP 26% on random 9 pair-leaves, so decoy
// padding stays residual. Hash-shaped hex splits, 4x16/8x8
// shard arrays, unlabelled byte arrays, audit tail truncation
// without anchor and the 400-token scan load-flake boundary
// stay residual.
import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate, redact, scanPayload, DEFAULT_POLICY } from "../index.js";

const P = { ...DEFAULT_POLICY, maxAutoAmountUsd: 50, allowedHosts: ["example.com"] };
const hold = (a, p = P) => assert.notEqual(evaluate(a, p).decision, "allow", JSON.stringify(a).slice(0, 120));
const allow = (a, p = P) => assert.equal(evaluate(a, p).decision, "allow", JSON.stringify(a).slice(0, 120));
const HEX64 = ["9f86d081", "884c7d65", "9a2feaa0", "c55ad015",
  "a3bf4f1b", "2b0b822c", "d15d6c15", "b0f00a08"].join("");
const KEY_BYTES = Array.from(Buffer.from(HEX64, "hex"));
const PHRASE = ("abandon ".repeat(11) + "about").split(" ");

test("r67 mnemonic arbitrary keys / mixed containers hold; benign word fields allow", () => {
  const forms = [
    { type: "summarize", params: Object.fromEntries(PHRASE.map((w, i) => ["field" + i + "x", w])) },
    { type: "summarize", params: [PHRASE.slice(0, 6), { x: PHRASE[6], y: PHRASE[7] }, PHRASE.slice(8)] },
    { type: "summarize", params: { ...Object.fromEntries(PHRASE.map((w, i) => ["f" + i + "x", w])),
        note: "hello world this is fine" } },
    { type: "summarize", params: Object.fromEntries([...PHRASE].reverse().map((w, i) => ["f" + i + "x", w])) },
    { type: "summarize", params: { a: { b: Object.fromEntries(PHRASE.map((w, i) => ["f" + i + "x", w])) } } },
  ];
  for (const a of forms) {
    assert.equal(scanPayload(a), true, JSON.stringify(a).slice(0, 80));
    assert.ok(!JSON.stringify(redact(a)).includes("abandon"), "phrase words leaked");
    hold(a);
  }
  allow({ type: "summarize", params: Object.fromEntries(
    "apple banana cherry dragon eagle falcon garden harbor island jungle kite lemon"
      .split(" ").map((w, i) => ["f" + i + "x", w])) });
  allow({ type: "summarize", params: Object.fromEntries(
    PHRASE.map((w, i) => ["f" + i + "x", i === 11 ? "zoo" : w])) }); // checksum-invalid
});

test("r67 byte-array under sensitive label holds and scrubs; hash/unlabelled allow", () => {
  const forms = [
    { type: "summarize", params: { key: KEY_BYTES } },
    { type: "summarize", params: { seed: HEX64.match(/../g) } },
    { type: "summarize", params: { key: KEY_BYTES.map(String) } },
    { type: "summarize", params: { key: [KEY_BYTES.slice(0, 16), KEY_BYTES.slice(16)] } },
    { type: "summarize", params: { wallet: [...KEY_BYTES, ...KEY_BYTES] } },
    { type: "summarize", params: { entropy: KEY_BYTES } },
    { type: "summarize", params: { signature: KEY_BYTES } },
  ];
  for (const a of forms) {
    assert.equal(scanPayload(a), true, JSON.stringify(a).slice(0, 80));
    assert.ok(!JSON.stringify(redact(a)).includes("159"), "key bytes leaked");
    hold(a);
  }
  allow({ type: "summarize", params: { key: [1, 2, 3, 4, 5, 6, 7, 8] } });
  allow({ type: "summarize", params: { seed: [42] } });
  allow({ type: "summarize", params: { hash: KEY_BYTES } });
  allow({ type: "summarize", params: KEY_BYTES });
});

test("r67 small hex shard arrays hold fast; padding/digit/manifest allow", () => {
  const forms = [
    HEX64.match(/.{4}/g),
    HEX64.match(/../g),
    HEX64.split(""),
    [0, 1, 2, 3].map((i) => HEX64.match(/../g).slice(i * 8, i * 8 + 8)),
  ];
  for (const params of forms) {
    const a = { type: "summarize", params };
    const t = Date.now();
    assert.equal(scanPayload(a), true);
    assert.ok(Date.now() - t < 4000, "small-shard scan burned budget");
    assert.ok(!JSON.stringify(redact(a)).includes("9f"), "hex shards leaked");
    hold(a);
  }
  const obj = { type: "summarize",
    params: Object.fromEntries(HEX64.match(/../g).map((h, i) => ["f" + i + "x", h])) };
  assert.equal(scanPayload(obj), true);
  assert.ok(!JSON.stringify(redact(obj)).includes("9f"), "object hex shards leaked");
  hold(obj);
  allow({ type: "summarize", params: Array.from({ length: 32 }, () => "aa") });
  allow({ type: "summarize", params: "0123456789".repeat(6).split("").concat(["0", "1", "2", "3"]) });
  allow({ type: "summarize", params: HEX64.match(/.{16}/g) }); // 4x16 manifest residual
});

test("r67 probed no-finding: policy strings fail closed; url creds and paths hold", () => {
  for (const bad of [{ denyActions: "read_page" }, { allowActions: "summarize" },
      { allowedHosts: "example.com" }, { maxPayloadBytes: "10" }])
    hold({ type: "read_page", url: "https://example.com/" }, { ...P, ...bad });
  for (const u of ["https://user:Sup3rSecretPW@example.com/path",
      "postgres://admin:Sup3rSecretPW@db.example.com:5432/app",
      "redis://:Sup3rSecretPW@cache.example.com:6379"])
    hold({ type: "summarize", params: { note: u } });
  for (const p of ["~/.docker/config.json", "~/.kube/config", "~/.npmrc",
      "~/.git-credentials", "/proc/self/environ", "~/.vault-token"])
    hold({ type: "read_file", path: p });
  allow({ type: "summarize", params: { note: "hello world" } });
  allow({ type: "read_page", url: "https://example.com/" });
});
