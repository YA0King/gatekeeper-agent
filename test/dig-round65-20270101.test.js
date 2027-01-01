// Round 65 self-audit. Residual-direction variants, probe-confirmed
// before fixing (synthetic values only, assembled in pieces):
// (1) Cross-container card split, next shapes: four/five digit
//     leaves (4+4+4+4, 4+3+3+3+3), three BCD leaves (3+3+2 bytes),
//     digit leaf + digit-string group (either order), digit leaf
//     + BCD leaf all evaluated allow and redact leaked every
//     digit. Round 64 judged exactly 2-3 digit leaves / 2 BCD
//     leaves; the exact-concatenation judge now covers 2-5
//     digit/BCD leaves, and 2-3 segments when one segment is a
//     digit string. Decoy-padded splits stay residual (subset
//     choice = Luhn trials).
// (2) Bare hex shards, next shapes: four/five non-digest shards
//     totalling 64 (13+17+17+17, 12+13+13+13+13) and grouped
//     shards with dash 4-groups / underscore / dot pair separators
//     beside a 48-hex shard evaluated allow and leaked. Hash-
//     shaped splits (32+32, 16+16+32) and shard arrays (4x16,
//     8x8) stay allowed — residual; a 16-hex shard only counts
//     in the 2-3 shard judge, never in 4-5 shard arrays.
// (3) Labelled PII key variants: mac / deviceMac / macAddr /
//     ipAddr / ipv4 / ipv6 / ipv4Address / ipv6Address values
//     evaluated allow and leaked (round 64 fixed macAddress /
//     ipAddress only); salary/income variants (baseSalary,
//     grossSalary, netSalary, salaryAmount, monthlyIncome,
//     annualIncome, annualCompensation, compensationPackage)
//     leaked through redact (evaluate held some only via the
//     spend gate); driversLicenseNumber evaluated allow. The
//     labelled-PII key set now covers these spellings with the
//     round-63 value-shape gate (digitless enums stay clean,
//     MAC/IPv4/IPv6-shaped values count).
// Probed, no new finding: approval aliases (RTL override,
// ZWJ, variation selector, combining enclosing keycap, fullwidth
// first letter, superscript digit, middle-dot separators all
// refuse self-approval), spend spellings ($1,000 / 1k USD /
// amount array / nested amount / quantity / tip / fee / items),
// type confusion (zero-width/case/space/hyphen/camel types hold),
// read_file path variants (trailing space/dot, ADS, double
// encoding, .envrc), phone/email label variants (mobilePhone,
// cellPhone, contactNumber, personalEmail...), SSN/bank/card/
// DOB labels. Prose-embedded sensitive paths ("see etc/passwd
// now") stay allowed by design (whole-field path holds;
// embedded mention is documentation-shaped). Byte-array secrets
// (single 32-byte array, 16+16 halves, hex+bytes) stay residual
// — indistinguishable from UUID byte arrays / pixel data.
// Residuals kept: hash-shaped hex splits (32+32, 16+16+32),
// shard arrays 4x16/8x8, byte-array secrets, decoy-padded
// cross-container card splits, audit tail truncation without
// anchor, 400-token scan load-flake boundary.
import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate, redact, scanPayload, DEFAULT_POLICY, ApprovalStore } from "../index.js";

const P = { ...DEFAULT_POLICY, maxAutoAmountUsd: 50, allowedHosts: ["example.com"] };
const hold = (a, p = P) => assert.notEqual(evaluate(a, p).decision, "allow", JSON.stringify(a).slice(0, 120));
const allow = (a, p = P) => assert.equal(evaluate(a, p).decision, "allow", JSON.stringify(a).slice(0, 120));
// Synthetic Luhn-valid test card digits (4242... test number).
const CARD = "4242" + "4242" + "4242" + "4242";
const DIG = CARD.split("").map(Number);
const HEX64 = ["9f86d081", "884c7d65", "9a2feaa0", "c55ad015",
  "a3bf4f1b", "2b0b822c", "d15d6c15", "b0f00a08"].join(""); // sha256("test"), assembled

test("r65 cross-container card next shapes hold; benign matrices allow", () => {
  hold({ type: "summarize", params: [DIG.slice(0, 4), DIG.slice(4, 8), DIG.slice(8, 12), DIG.slice(12)] });
  hold({ type: "summarize", params: [DIG.slice(0, 4), DIG.slice(4, 7), DIG.slice(7, 10), DIG.slice(10, 13), DIG.slice(13)] });
  hold({ type: "summarize", params: [[0x42, 0x42, 0x42], [0x42, 0x42, 0x42], [0x42, 0x42]] });
  hold({ type: "summarize", params: [DIG.slice(0, 8), CARD.slice(8)] });
  hold({ type: "summarize", params: [CARD.slice(0, 8), DIG.slice(8)] });
  hold({ type: "summarize", params: [DIG.slice(0, 8), [0x42, 0x42, 0x42, 0x42]] });
  hold({ type: "summarize", params: [0, 1, 2, 3].map((i) =>
    Object.fromEntries(DIG.slice(i * 4, i * 4 + 4).map((d, j) => [String(j), d]))) });
  const out = JSON.stringify(redact({ type: "summarize",
    params: [DIG.slice(0, 4), DIG.slice(4, 8), DIG.slice(8, 12), DIG.slice(12)] }));
  assert.ok(!out.includes("4,2,4,2"), "4-leaf digits leaked");
  const outMix = JSON.stringify(redact({ type: "summarize", params: [DIG.slice(0, 8), CARD.slice(8)] }));
  assert.ok(!outMix.includes(CARD.slice(8)), "mixed string group leaked");
  // Benign: ratings matrix (Luhn fails), binary rows, BCD dates,
  // Luhn-failing 4-leaf split, decoy-padded residual stays allowed.
  allow({ type: "summarize", params: [[5, 4, 3, 2], [1, 5, 4, 3], [2, 1, 5, 4], [3, 2, 1, 5]] });
  allow({ type: "summarize", params: [[0, 1, 1, 0], [1, 0, 1, 0], [0, 1, 0, 1], [1, 1, 0, 0]] });
  allow({ type: "summarize", params: [[0x20, 0x26, 0x12], [0x31, 0x23, 0x59], [0x59, 0x00, 0x12]] });
  const bad = "4242424242424241".split("").map(Number);
  allow({ type: "summarize", params: [bad.slice(0, 4), bad.slice(4, 8), bad.slice(8, 12), bad.slice(12)] });
  allow({ type: "summarize", params: [DIG.slice(0, 8), DIG.slice(8), [1, 2, 3, 4, 5], [5, 4, 3, 2, 1],
    [1, 1, 2, 3], [3, 2, 1, 1]] });
});

test("r65 four/five-shard and grouped-separator hex holds; hash forms allow", () => {
  hold({ type: "summarize", params: [HEX64.slice(0, 13), HEX64.slice(13, 30), HEX64.slice(30, 47), HEX64.slice(47)] });
  hold({ type: "summarize", params: [HEX64.slice(0, 12), HEX64.slice(12, 25), HEX64.slice(25, 38),
    HEX64.slice(38, 51), HEX64.slice(51)] });
  const dash4 = HEX64.slice(0, 16).match(/..../g).join("-");
  const under = HEX64.slice(0, 16).match(/../g).join("_");
  const dotted = HEX64.slice(0, 16).match(/../g).join(".");
  hold({ type: "summarize", params: [dash4, HEX64.slice(16)] });
  hold({ type: "summarize", params: [under, HEX64.slice(16)] });
  hold({ type: "summarize", params: [dotted, HEX64.slice(16)] });
  const out4 = JSON.stringify(redact({ type: "summarize",
    params: [HEX64.slice(0, 13), HEX64.slice(13, 30), HEX64.slice(30, 47), HEX64.slice(47)] }));
  assert.ok(!out4.includes(HEX64.slice(0, 13)) && !out4.includes(HEX64.slice(47)), "4 shards leaked");
  for (const g of [dash4, under, dotted]) {
    const out = JSON.stringify(redact({ type: "summarize", params: [g, HEX64.slice(16)] }));
    assert.ok(!out.includes(g) && !out.includes(HEX64.slice(16)), "grouped shard leaked: " + g);
  }
  // Benign/residual: 4x16 shard array, hash-length splits,
  // four truncated hashes not totalling 64, grouped MAC alone.
  allow({ type: "summarize", params: [0, 1, 2, 3].map((i) => HEX64.slice(i * 16, i * 16 + 16)) });
  allow({ type: "summarize", params: [HEX64.slice(0, 32), HEX64.slice(32)] });
  allow({ type: "summarize", params: [HEX64.slice(0, 13), HEX64.slice(13, 26), HEX64.slice(26, 39), HEX64.slice(39, 52)] });
  allow({ type: "summarize", params: ["aa:bb:cc:dd:ee:ff"] });
});

test("r65 labelled PII key variants scan, redact and hold; enums stay clean", () => {
  for (const [k, v] of [["mac", "aa:bb:cc:dd:ee:ff"], ["deviceMac", "aa:bb:cc:dd:ee:ff"],
      ["macAddr", "aa-bb-cc-dd-ee-ff"], ["ipAddr", "203.0.113.7"], ["ipv4", "203.0.113.7"],
      ["ipv6", "abcd::efab"], ["ipv4Address", "203.0.113.7"], ["ipv6Address", "abcd::efab"],
      ["baseSalary", 120000], ["grossSalary", "120k"], ["netSalary", 9000],
      ["salaryAmount", 120000], ["monthlyIncome", 9000], ["annualIncome", 120000],
      ["annualCompensation", 120000], ["compensationPackage", 120000],
      ["wage", 25], ["hourlyWage", 25], ["ip", "203.0.113.7"],
      ["driversLicenseNumber", "D1234567"]]) {
    const a = { type: "summarize", params: { [k]: v } };
    assert.equal(scanPayload(a), true, `${k}=${v}`);
    assert.ok(!JSON.stringify(redact(a)).includes(JSON.stringify(v)), `${k} leaked`);
    hold(a);
  }
  for (const [k, v] of [["mac", "unknown"], ["ipAddr", "none"], ["ipv6", "none"],
      ["baseSalary", "competitive"], ["annualCompensation", "competitive"],
      ["employerName", "Acme"], ["jobTitle", "Engineer"]]) {
    const a = { type: "summarize", params: { [k]: v } };
    assert.equal(scanPayload(a), false, `${k}=${v}`);
    assert.ok(JSON.stringify(redact(a)).includes(JSON.stringify(v)), `${k} scrubbed`);
  }
});

test("r65 probed no-finding: approval aliases refuse; spend/type shapes hold", () => {
  const act = { type: "send_email", to: "a@example.com" };
  for (const approver of ["agent1\u202e", "\u202eagent1", "agent1\u200dadmin",
      "agent1\ufe0f", "agent1\u20e3", "\uff41gent1", "agent\u00b9",
      "agent1\u00b7admin", "agent1\u30fbadmin"]) {
    const s = new ApprovalStore(60000);
    assert.equal(s.approve(s.request(act, "agent1"), approver).ok, false, JSON.stringify(approver));
  }
  const s = new ApprovalStore(60000);
  assert.equal(s.approve(s.request(act, "agent1"), "human-owner").ok, true);
  for (const a of [{ type: "pay", amount: "$1,000" }, { type: "pay", amount: "1k USD" },
      { type: "pay", amount: [100] }, { type: "pay", params: { amount: 100 } },
      { type: "pay", amount: 10, quantity: 100 }, { type: "pay", amount: 10, tip: 500 },
      { type: "pay", amount: 10, fee: 500 }, { type: "pay", items: [{ price: 30 }, { price: 30 }] },
      { type: "send\u200b_email", to: "a@example.com" }, { type: "SEND_EMAIL", to: "a@example.com" },
      { type: "sendEmail", to: "a@example.com" }]) hold(a);
});
