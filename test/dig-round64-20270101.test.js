// Round 64 self-audit. Residual-direction variants, probe-confirmed
// before fixing (synthetic values only, assembled in pieces):
// (1) Cross-container digit card: the exact 13-19 digit array held
//     since round 62, but split across two/three sibling containers
//     ([8 digits],[8 digits] / {a:[...],b:[...]} / 6+5+5) evaluated
//     allow and redact leaked every digit; BCD-packed card split
//     4+4 bytes likewise. Judged only when the payload carries
//     exactly 2-3 digit leaves (or 2 BCD leaves) totalling a card —
//     decoy-padded splits stay residual (pairwise windows over many
//     leaves are Luhn trials, same FP logic as round 63).
// (2) Bare hex shards: round 63 held a non-digest-length PAIR
//     totalling 64; a three-shard split (20+20+24, no standard
//     digest length) and a separator-encoded shard (colon/space
//     grouped 16 hex beside 48 hex) evaluated allow and leaked.
// (3) Unicode path lookalikes round 63 missed: fullwidth slash in a
//     prose field (read_file held via NFKC, prose gate did not),
//     Cyrillic homoglyphs in sensitive components (etc/p<cy-a>sswd,
//     .<cy-e>nv), and overlong percent encoding (%c0%af) evaluated
//     allow.
// (4) Labelled MAC divergence: {macAddress:"aa:bb:cc:dd:ee:ff"}
//     (digitless) fell into the round-63 enum exemption — scan
//     false, redact leaked — while evaluate held. A MAC/IPv6-shaped
//     value is plausible PII regardless of digits.
// Probed, no new finding: approval aliases (slash/hash/question/
// colon/semicolon/equals/NBSP/thin-space/combining/fullwidth/
// percent-encoded/DID/trailing-dot/bracket forms all refuse
// self-approval; distinct approvers still approve), mnemonic
// separators (underscore/hyphen/slash/comma/ideographic-space/NBSP/
// pipe/dot, zero-width inside a word, half array + half keys),
// unicode-digit and NBSP/thin-space/zero-width card spellings,
// secret/card as object key, zero-width/fullwidth sensitive labels,
// spend spellings (string amount, EUR, quantity x unitPrice, item
// sums), host differentials (suffix domain, userinfo, Cyrillic
// host), audit tamper (delete-middle/reorder/duplicate/edit/
// forged-append/blank-line all fail verify; tail truncation
// verifies ok without an anchor — documented residual, anchors
// exist for that), JWT/b64 split fields, PII spellings (dashed/
// +86 phone, 120k salary, obfuscated email, IPv6).
// Residuals kept: hash-shaped hex splits (32+32, 16+16+32),
// shard arrays 4x16/8x8, varied-digit padding and decoy-padded
// cross-container card splits, audit tail truncation without
// anchor, 400-token scan load-flake boundary.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { evaluate, redact, scanPayload, DEFAULT_POLICY, ApprovalStore, AuditLog } from "../index.js";

const P = { ...DEFAULT_POLICY, maxAutoAmountUsd: 50, allowedHosts: ["example.com"] };
const hold = (a, p = P) => assert.notEqual(evaluate(a, p).decision, "allow", JSON.stringify(a).slice(0, 120));
const allow = (a, p = P) => assert.equal(evaluate(a, p).decision, "allow", JSON.stringify(a).slice(0, 120));
// Synthetic Luhn-valid test card digits (4242... test number).
const CARD = "4242" + "4242" + "4242" + "4242";
const DIG = CARD.split("").map(Number);
const HEX64 = ["9f86d081", "884c7d65", "9a2feaa0", "c55ad015",
  "a3bf4f1b", "2b0b822c", "d15d6c15", "b0f00a08"].join(""); // sha256("test"), assembled

test("r64 cross-container digit/BCD card split holds; benign splits allow", () => {
  hold({ type: "summarize", params: [DIG.slice(0, 8), DIG.slice(8)] });
  hold({ type: "summarize", params: { a: DIG.slice(0, 8), b: DIG.slice(8) } });
  hold({ type: "summarize", params: [DIG.slice(0, 6), DIG.slice(6, 11), DIG.slice(11)] });
  hold({ type: "summarize", params: { x: { y: DIG.slice(0, 8) }, z: DIG.slice(8) } });
  const out = JSON.stringify(redact({ type: "summarize", params: [DIG.slice(0, 8), DIG.slice(8)] }));
  assert.ok(!out.includes(DIG.slice(0, 8).join(",")), "split digits leaked");
  // BCD-packed card split across two containers.
  hold({ type: "summarize", params: [[0x42, 0x42, 0x42, 0x42], [0x42, 0x42, 0x42, 0x42]] });
  const bcdOut = JSON.stringify(redact({ type: "summarize",
    params: [[0x42, 0x42, 0x42, 0x42], [0x42, 0x42, 0x42, 0x42]] }));
  assert.ok(!bcdOut.includes("66,66"), "split BCD bytes leaked");
  // Benign: ratings rows (Luhn fails), binary flags, BCD dates,
  // Luhn-failing split, short splits.
  allow({ type: "summarize", params: [[5, 4, 3, 2, 1, 5, 4, 3], [2, 1, 5, 4, 3, 2, 1, 5]] });
  allow({ type: "summarize", params: [[0, 1, 1, 0, 1, 0, 0, 1], [1, 0, 1, 0, 1, 1, 0, 0]] });
  allow({ type: "summarize", params: [[0x20, 0x26, 0x12, 0x31], [0x23, 0x59, 0x59, 0x00]] });
  allow({ type: "summarize", params: ["4242424242424241".split("").map(Number).slice(0, 8),
    "4242424242424241".split("").map(Number).slice(8)] });
  allow({ type: "summarize", params: [[4, 2, 4, 2], [4, 2, 4, 2]] });
  // Residual, documented: decoy-padded split (extra digit leaves)
  // is not judged — pairwise windows are Luhn trials.
  allow({ type: "summarize", params: [DIG.slice(0, 8), DIG.slice(8),
    [1, 2, 3, 4, 5], [5, 4, 3, 2, 1]] });
});

test("r64 three-shard and separator-encoded hex split holds; hash forms allow", () => {
  hold({ type: "summarize", params: [HEX64.slice(0, 20), HEX64.slice(20, 40), HEX64.slice(40)] });
  hold({ type: "summarize", params: { a: HEX64.slice(0, 20), b: HEX64.slice(20, 40), c: HEX64.slice(40) } });
  const colon = HEX64.slice(0, 16).match(/../g).join(":");
  const spaced = HEX64.slice(0, 16).match(/..../g).join(" ");
  hold({ type: "summarize", params: [colon, HEX64.slice(16)] });
  hold({ type: "summarize", params: [spaced, HEX64.slice(16)] });
  const out = JSON.stringify(redact({ type: "summarize", params: [colon, HEX64.slice(16)] }));
  assert.ok(!out.includes(colon) && !out.includes(HEX64.slice(16)), "hex shards leaked");
  const out3 = JSON.stringify(redact({ type: "summarize",
    params: [HEX64.slice(0, 20), HEX64.slice(20, 40), HEX64.slice(40)] }));
  assert.ok(!out3.includes(HEX64.slice(0, 20)) && !out3.includes(HEX64.slice(40)), "3 shards leaked");
  // Benign/residual: hash-length splits, MAC alone, MAC + MD5,
  // fingerprint alone, three truncated hashes not totalling 64.
  allow({ type: "summarize", params: [HEX64.slice(0, 32), HEX64.slice(32)] });
  allow({ type: "summarize", params: [HEX64.slice(0, 16), HEX64.slice(16, 32), HEX64.slice(32)] });
  allow({ type: "summarize", params: ["aa:bb:cc:dd:ee:ff"] });
  allow({ type: "summarize", params: ["aa:bb:cc:dd:ee:ff", HEX64.slice(0, 32)] });
  allow({ type: "summarize", params: [HEX64.slice(0, 20), HEX64.slice(20, 40), HEX64.slice(40, 60)] });
});

test("r64 fullwidth-slash prose, homoglyph and overlong paths hold; benign allow", () => {
  hold({ type: "summarize", params: { note: "etc\uff0fpasswd" } });
  hold({ type: "summarize", params: { note: "config\uff0f.env" } });
  hold({ type: "read_file", path: "etc/p\u0430sswd" }); // Cyrillic a
  hold({ type: "read_file", path: ".\u0435nv" }); // Cyrillic e
  hold({ type: "summarize", params: { note: "etc/p\u0430sswd" } });
  hold({ type: "read_file", path: "..%c0%afetc%c0%afpasswd" });
  hold({ type: "read_file", path: "config%c0%af.env" });
  // Benign: fullwidth slash in docs path, Russian filename,
  // overlong-encoded benign name, math prose.
  allow({ type: "read_file", path: "docs\uff0fguide.md" });
  allow({ type: "read_file", path: "docs/\u043f\u0440\u0438\u0432\u0435\u0442.md" });
  allow({ type: "read_file", path: "notes%c0%afguide.md" });
  allow({ type: "summarize", params: { text: "the ratio a\uff0fb is explained here" } });
});

test("r64 digitless MAC/IPv6 labelled PII scans and redacts; enums stay clean", () => {
  for (const [k, v] of [["macAddress", "aa:bb:cc:dd:ee:ff"],
      ["macAddress", "aa-bb-cc-dd-ee-ff"], ["ipAddress", "abcd::efab"]]) {
    const a = { type: "summarize", params: { [k]: v } };
    assert.equal(scanPayload(a), true, `${k}=${v}`);
    assert.ok(!JSON.stringify(redact(a)).includes(v), `${k} leaked`);
    hold(a);
  }
  for (const [k, v] of [["macAddress", "unknown"], ["ipAddress", "none"],
      ["mobile", "ios"], ["salary", "competitive"]]) {
    const a = { type: "summarize", params: { [k]: v } };
    assert.equal(scanPayload(a), false, `${k}=${v}`);
    assert.ok(JSON.stringify(redact(a)).includes(JSON.stringify(v)), `${k} scrubbed`);
  }
});

test("r64 probed no-finding: approval alias forms refuse; distinct approve", () => {
  const act = { type: "send_email", to: "a@example.com" };
  for (const approver of ["agent1/admin", "agent1#admin", "agent1?admin",
      "agent1:admin", "agent1;admin", "agent1=admin", "agent1\u00a0admin",
      "agent1\u2009admin", "agent1\u0301", "\uff41\uff47\uff45\uff4e\uff54\uff11",
      "%61gent1", "did:example:agent1", "agent1.", "agent1\nadmin",
      "agent1(admin)", "agent1[admin]"]) {
    const s = new ApprovalStore(60000);
    assert.equal(s.approve(s.request(act, "agent1"), approver).ok, false, JSON.stringify(approver));
  }
  for (const approver of ["human-owner", "agent11", "agent1x"]) {
    const s = new ApprovalStore(60000);
    assert.equal(s.approve(s.request(act, "agent1"), approver).ok, true, approver);
  }
});

test("r64 probed no-finding: audit tamper fails verify; tail truncation residual", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "gk-r64-"));
  try {
    const lp = path.join(dir, "audit.jsonl");
    const log = new AuditLog(lp);
    await log.append({ agentDid: "agent1", action: { type: "summarize" }, decision: "allow", reasons: [] });
    await log.append({ agentDid: "agent1", action: { type: "pay", amount: 10 }, decision: "deny", reasons: ["x"] });
    await log.append({ agentDid: "agent1", action: { type: "summarize" }, decision: "allow", reasons: [] });
    const lines = fs.readFileSync(lp, "utf8").trim().split("\n");
    const check = (ls) => { fs.writeFileSync(lp, ls.join("\n") + "\n"); return new AuditLog(lp).verify().ok; };
    assert.equal(check(lines), true);
    assert.equal(check([lines[0], lines[2]]), false, "delete middle");
    assert.equal(check([lines[1], lines[0], lines[2]]), false, "reorder");
    assert.equal(check([...lines, lines[2]]), false, "duplicate");
    const edited = JSON.parse(lines[1]); edited.decision = "allow";
    assert.equal(check([lines[0], JSON.stringify(edited), lines[2]]), false, "edit decision");
    // Residual, documented: tail truncation verifies ok without an
    // external anchor (fileAnchorSink exists for that).
    assert.equal(check(lines.slice(0, 2)), true, "tail truncation residual");
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
