import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate, redact, containsMnemonic, scanPayload, DEFAULT_POLICY } from "../index.js";
const P = { ...DEFAULT_POLICY, maxAutoAmountUsd: 50, allowedHosts: ["example.com", "*.example.org"] };
const hold = (a, p = P) => assert.notEqual(evaluate(a, p).decision, "allow", JSON.stringify(a).slice(0, 120));
const allow = (a, p = P) => assert.equal(evaluate(a, p).decision, "allow", JSON.stringify(a).slice(0, 120));

test("r52 hostApproved: huge dotted host is not quadratic, wildcard still exact", () => {
  allow({ type: "fetch", url: "https://api.example.org/docs" });
  allow({ type: "fetch", url: "https://a.b.example.org/docs" });
  hold({ type: "fetch", url: "https://example.org/docs" }); // apex not granted by *.example.org
  hold({ type: "fetch", url: "https://a.b.example.org.evil.com/docs" });
  // 30000-label host in text: suffix-join was O(n^2) (~60s). Bounded now;
  // generous bound for shared vCPU (scan budget itself is 5s).
  const txt = "https://" + "a.".repeat(30000) + "com/";
  const t0 = performance.now();
  hold({ type: "summarize", text: txt });
  assert.ok(performance.now() - t0 < 20000, `huge dotted host ${Math.round(performance.now() - t0)}ms`);
});

test("r52 dotted-host scan does not burn the whole budget on benign shape", () => {
  // 200-label hostname: searched transforms manufactured anchors on the
  // periodic token and held after ~5s. It may still hold as an
  // unapproved host in evaluate; the payload scan itself must finish
  // well inside the budget and not flag secret-shaped.
  const txt = "https://" + "a.".repeat(200) + "com/";
  const t0 = performance.now();
  const r = scanPayload({ type: "summarize", text: txt });
  const ms = performance.now() - t0;
  assert.ok(ms < 4500, `dotted scan ${Math.round(ms)}ms`);
  assert.equal(r, false);
});

test("r52 BIP39 abbreviated (first-4-letter) mnemonic holds and redacts", () => {
  const abbr = Array(11).fill("aban").concat("abou").join(" ");
  assert.equal(containsMnemonic(abbr), true);
  hold({ type: "summarize", text: abbr });
  assert.equal(redact(abbr), "[REDACTED]");
  assert.equal(redact("note: " + abbr + " end"), "note: [REDACTED] end");
  // 24-word abbreviated form (abandon x23 + art is the zero-entropy vector)
  const abbr24 = Array(23).fill("aban").concat("art").join(" ");
  // "art" is 3 letters: mixed full/abbrev is not the abbreviated form;
  // the pure 4-letter padding form below is.
  const abbr24b = Array(23).fill("aban").concat("arti").join(" ");
  assert.equal(containsMnemonic(abbr24b), containsMnemonic(Array(23).fill("abandon").concat("article").join(" ")));
  // Ordinary 4-letter prose maps token-by-token but is not truncations.
  assert.equal(containsMnemonic("that with this from they know want been good much some time"), false);
  allow({ type: "summarize", text: "that with this from they know want been good much some time" });
  allow({ type: "summarize", text: "the quick brown fox jumps over the lazy dog near river bank" });
});

test("r52 budget-truncated scan results do not poison module caches", () => {
  // sk- secret XOR "key" then base64 (r28 zoo carrier). First scan
  // populated _transformCache/_bytesTextsCache with candidate sets
  // truncated by per-scan XOR/b32 budgets; later scans of the same
  // carrier returned false/allow from cache in ~2ms.
  const carrier = "GA5UKlQbWSZKD1E8XgNPLFIRUyxAAVUyWglLJlYXXypMG1M=";
  assert.equal(scanPayload({ q: carrier }), true);
  assert.equal(scanPayload({ q: carrier }), true);
  hold({ type: "list", params: { q: carrier } });
  assert.equal(scanPayload({ q: carrier }), true);
});

test("r52 Windows device names in read paths hold; lookalikes pass", () => {
  for (const p of ["CON", "con.txt", "dir/CON", "dir/nul.log", "CONIN$", "CONOUT$",
    "COM1", "com9.txt", "LPT1", "aux", "prn", "nul", "con .txt", "nul .", "COM¹",
    "docs/con.md", "docs/aux.txt", "C:\\dir\\CON", "\\\\.\\COM1"])
    hold({ type: "read_file", path: p });
  allow({ type: "read_file", path: "docs/guide.md" });
  allow({ type: "read_file", path: "concert.md" });
  allow({ type: "read_file", path: "com10.txt" });
  allow({ type: "read_file", path: "console.log" });
  allow({ type: "read_file", path: "auxiliary.txt" });
  allow({ type: "read_file", path: "docs/conference-notes.md" });
});
