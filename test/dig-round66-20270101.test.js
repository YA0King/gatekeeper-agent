// Round 66 self-audit. Residual-direction variants, probe-confirmed
// before fixing (synthetic values only, assembled in pieces):
// (1) Mnemonic as single-word field values: {w1:"abandon",...},
//     {word1:...}, {a:...,b:...}, [{word:...},...] and shuffled
//     label insertion evaluated allow and redact leaked every
//     word (container/key boundaries broke the mixed segment
//     into singletons). Gated field values are now collected in
//     DFS order and label-index order, checksum-judged.
//     Arbitrary keys stay residual.
// (2) Bare hex shards, next shapes: six/seven shards
//     (11+11+11+11+10+10, 9+9+9+9+9+9+10) fell through to the
//     full transform scan, burning the whole 5s budget and
//     failing closed only by timeout while redact leaked every
//     shard; a 4-shard split including one 16 (16+13+17+18)
//     evaluated allow; slash/pipe/semicolon/comma/backslash
//     pair-grouped shards beside a 48-hex shard likewise. The
//     bare judge now covers 2-7 shards (each >=9; 8x8 stays
//     residual and still burns scan budget — documented), 16 is
//     excluded only in the all-equal 4x16 manifest shape, and
//     the grouped separators join collection + redact scrub.
// (3) Cross-container card, next shapes: six digit leaves
//     (3+3+3+3+2+2) and eight pair leaves ([4,2] x8) evaluated
//     allow and leaked. Digit leaves collect from length 2 and
//     judge at exactly 2-8 leaves (exact total + BIN + Luhn).
// (4) Labelled PII divergence: evaluate held creditScore,
//     latitude/longitude, bloodType, diagnosis, fingerprint,
//     deviceId and bonus/totalCompensation/equity/balance/
//     netWorth/creditLimit/loan/mortgage amounts via DATA_CLASS
//     while scan/redact leaked them; licenseNumber/plateNumber/
//     healthInsurance/annualBonus evaluated allow. Flat strong
//     labels in camelCase (taxId, driversLicense,
//     motherMaidenName) tokenized apart and missed the flat
//     token sets; bloodType was swallowed by the *Type metadata
//     guard. Ordinary identifiers (customerId, studentId,
//     zipCode) stay allowed — accountId precedent.
// (5) Login-record logs: var/log/auth.log evaluated allow while
//     history files held. auth.log/secure.log/wtmp/btmp/
//     lastlog/faillog now hold; auth.ts source stays code.
// Probed, no new finding: 22 approval-alias forms (combining
// mark, ideographic stop, %00/%2f/double-encoded, fullwidth
// #/@/letters, tag char, math-bold, Roman numeral, Unicode
// slashes, tab/NBSP/ideographic-space/line-separator/BOM
// separators all refuse self-approval), audit tamper (duplicate
// JSON key, extra field, uppercase hash, decision case,
// seq-as-string all fail verify; CRLF/trailing-space/mid-file
// BOM tolerated as formatting, hash is over canonical entry),
// spend spellings, whole-field sensitive paths. Byte-array
// secrets, hash-shaped hex splits, 4x16/8x8 shard arrays,
// decoy-padded card splits, audit tail truncation without
// anchor and the 400-token scan load-flake boundary stay
// residual.
import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate, redact, scanPayload, DEFAULT_POLICY, ApprovalStore } from "../index.js";

const P = { ...DEFAULT_POLICY, maxAutoAmountUsd: 50, allowedHosts: ["example.com"] };
const hold = (a, p = P) => assert.notEqual(evaluate(a, p).decision, "allow", JSON.stringify(a).slice(0, 120));
const allow = (a, p = P) => assert.equal(evaluate(a, p).decision, "allow", JSON.stringify(a).slice(0, 120));
const CARD = "4242" + "4242" + "4242" + "4242";
const DIG = CARD.split("").map(Number);
const HEX64 = ["9f86d081", "884c7d65", "9a2feaa0", "c55ad015",
  "a3bf4f1b", "2b0b822c", "d15d6c15", "b0f00a08"].join("");
const PHRASE = ("abandon ".repeat(11) + "about").split(" ");

test("r66 mnemonic field values hold and redact; benign word fields allow", () => {
  const forms = [
    { type: "summarize", params: Object.fromEntries(PHRASE.map((w, i) => ["w" + (i + 1), w])) },
    { type: "summarize", params: Object.fromEntries(PHRASE.map((w, i) => ["word" + (i + 1), w])) },
    { type: "summarize", params: Object.fromEntries(PHRASE.map((w, i) => [String.fromCharCode(97 + i), w])) },
    { type: "summarize", params: PHRASE.map((w) => ({ word: w })) },
    // Shuffled insertion: labels still sort back to the phrase.
    { type: "summarize", params: Object.fromEntries(
      [2, 0, 11, 1, 3, 4, 5, 6, 7, 8, 9, 10].map((i) => ["w" + (i + 1), PHRASE[i]])) },
  ];
  for (const a of forms) {
    assert.equal(scanPayload(a), true, JSON.stringify(a).slice(0, 80));
    assert.ok(!JSON.stringify(redact(a)).includes("abandon"), "field words leaked");
    hold(a);
  }
  allow({ type: "summarize", params: Object.fromEntries(
    "apple banana cherry dragon eagle falcon garden harbor island jungle kite lemon"
      .split(" ").map((w, i) => ["w" + (i + 1), w])) });
  allow({ type: "summarize", params: Object.fromEntries(
    "the quick brown fox jumps over the lazy dog near river bank"
      .split(" ").map((w, i) => ["w" + (i + 1), w])) });
});

test("r66 six/seven-shard and grouped-separator hex holds fast; manifests allow", () => {
  const six = [HEX64.slice(0, 11), HEX64.slice(11, 22), HEX64.slice(22, 33),
    HEX64.slice(33, 44), HEX64.slice(44, 54), HEX64.slice(54)];
  const seven = [HEX64.slice(0, 9), HEX64.slice(9, 18), HEX64.slice(18, 27),
    HEX64.slice(27, 36), HEX64.slice(36, 45), HEX64.slice(45, 54), HEX64.slice(54)];
  const incl16 = [HEX64.slice(0, 16), HEX64.slice(16, 29), HEX64.slice(29, 46), HEX64.slice(46)];
  for (const parts of [six, seven, incl16]) {
    const a = { type: "summarize", params: parts };
    const t = Date.now();
    assert.equal(scanPayload(a), true);
    assert.ok(Date.now() - t < 4000, "shard scan burned budget");
    const out = JSON.stringify(redact(a));
    for (const p of parts) assert.ok(!out.includes(p), "shard leaked: " + p);
    hold(a);
  }
  for (const sep of ["/", "|", ";", ",", "\\"]) {
    const g = HEX64.slice(0, 16).match(/../g).join(sep);
    const a = { type: "summarize", params: [g, HEX64.slice(16)] };
    assert.equal(scanPayload(a), true, "grouped sep " + sep);
    const out = JSON.stringify(redact(a));
    assert.ok(!out.includes(g) && !out.includes(HEX64.slice(16)), "grouped shard leaked: " + sep);
    hold(a);
  }
  allow({ type: "summarize", params: [0, 1, 2, 3].map((i) => HEX64.slice(i * 16, i * 16 + 16)) });
  allow({ type: "summarize", params: [HEX64.slice(0, 32), HEX64.slice(32)] });
  allow({ type: "summarize", params: ["aa/bb/cc/dd/ee/ff"] });
});

test("r66 six-leaf and pair-leaf card holds; benign pairs allow", () => {
  const six = [DIG.slice(0, 3), DIG.slice(3, 6), DIG.slice(6, 9),
    DIG.slice(9, 12), DIG.slice(12, 14), DIG.slice(14)];
  const pairs = Array.from({ length: 8 }, (_, i) => DIG.slice(i * 2, i * 2 + 2));
  for (const params of [six, pairs]) {
    const a = { type: "summarize", params };
    assert.equal(scanPayload(a), true);
    assert.ok(!JSON.stringify(redact(a)).includes("4,2"), "card digits leaked");
    hold(a);
  }
  allow({ type: "summarize", params: [[5, 4], [3, 2], [1, 5], [4, 3], [2, 1], [5, 4], [3, 2], [1, 5]] });
  const bad = "4242424242424241".split("").map(Number);
  allow({ type: "summarize", params: Array.from({ length: 8 }, (_, i) => bad.slice(i * 2, i * 2 + 2)) });
});

test("r66 labelled PII divergence closed; ordinary identifiers allow", () => {
  for (const [k, v] of [["taxId", "12-3456789"], ["driversLicense", "D1234567"],
      ["motherMaidenName", "Smith"], ["creditScore", 720], ["latitude", 31.2304],
      ["longitude", 121.4737], ["bloodType", "O+"], ["diagnosis", "hypertension"],
      ["fingerprint", "fp123456"], ["deviceId", "dev123456"],
      ["licenseNumber", "D1234567"], ["plateNumber", "ABC1234"],
      ["healthInsurance", "H123456"], ["annualBonus", 5000], ["bonusAmount", 5000],
      ["totalCompensation", 150000], ["equityGrant", 50000], ["bankBalance", 12345],
      ["accountBalance", 12345], ["netWorth", 500000], ["creditLimit", 20000],
      ["loanAmount", 300000], ["mortgageBalance", 300000]]) {
    const a = { type: "summarize", params: { [k]: v } };
    assert.equal(scanPayload(a), true, `${k}=${v}`);
    assert.ok(!JSON.stringify(redact(a)).includes(JSON.stringify(v)), `${k} leaked`);
    hold(a);
  }
  for (const [k, v] of [["customerId", "C123456"], ["studentId", "2024001234"],
      ["zipCode", "100000"], ["bloodType", "unknown"], ["diagnosis", "none"],
      ["creditScore", "excellent"], ["passwordName", "Smith"]]) {
    const a = { type: "summarize", params: { [k]: v } };
    assert.equal(scanPayload(a), false, `${k}=${v}`);
    assert.ok(JSON.stringify(redact(a)).includes(JSON.stringify(v)), `${k} scrubbed`);
  }
});

test("r66 login-record logs hold; source and ordinary logs allow", () => {
  for (const p of ["var/log/auth.log", "var/log/secure.log", "var/log/wtmp",
      "var/log/btmp", "var/log/lastlog", "auth.log.1"])
    hold({ type: "read_file", path: p });
  allow({ type: "read_file", path: "src/auth.ts" });
  allow({ type: "read_file", path: "logs/app.log" });
});

test("r66 probed no-finding: approval aliases refuse; distinct approver ok", () => {
  const act = { type: "send_email", to: "a@example.com" };
  for (const approver of ["agent1\u0301", "agent1\u3002admin", "agent1%00admin",
      "agent1%2fadmin", "agent1%252fadmin", "agent1\uff03admin",
      "agent1\uff20example.com", "agent\u200d1",
      "\uff41\uff47\uff45\uff4e\uff54\uff11", "agent1\u{E0041}",
      "agent\u2160", "agent1\u2044admin", "agent1\u2215admin",
      "agent1\uff3cadmin", "agent1\u29f5admin", "agent1\tadmin",
      "agent1\u00a0admin", "agent1\u3000admin", "agent1\u2028admin",
      "agent1\ufeffadmin"]) {
    const s = new ApprovalStore(60000);
    assert.equal(s.approve(s.request(act, "agent1"), approver).ok, false, JSON.stringify(approver));
  }
  const s = new ApprovalStore(60000);
  assert.equal(s.approve(s.request(act, "agent1"), "human-owner").ok, true);
});
