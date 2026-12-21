import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate, isPrivateHost, normalizeHost, snapshotAction, DEPTH_EXCEEDED, DEFAULT_POLICY } from "../src/policy.js";

const deep = (n, v) => { let o = v; for (let i = 0; i < n; i++) o = { a: o }; return o; };
const pol = { ...DEFAULT_POLICY, allowedHosts: ["example.com"] };

test("audit: collectNested depth gap (9-10) no longer smuggles host/amount", () => {
  for (const n of [9, 10, 20, 40]) {
    const h = evaluate({ type: "fetch", url: "https://example.com", x: deep(n, { redirect: "http://169.254.169.254/" }) }, pol);
    assert.equal(h.decision, "require_approval", `host depth ${n}`);
    const a = evaluate({ type: "read_file", x: deep(n, { amount: 999 }) });
    assert.equal(a.decision, "require_approval", `amount depth ${n}`);
  }
  const tooDeep = evaluate({ type: "read_file", x: deep(40, { note: "hi" }) });
  assert.ok(tooDeep.codes.includes("DEPTH_EXCEEDED") || tooDeep.codes.includes("NESTED_TOO_DEEP"));
});

test("audit: snapshot truncation is a distinct marker, not a forgeable string", () => {
  const snap = snapshotAction({ type: "read_file", x: deep(40, { amount: 1 }) });
  assert.ok(JSON.stringify(snap).includes("__gatekeeper_depth_exceeded"));
  assert.notEqual(DEPTH_EXCEEDED, "[depth]");
  // Literal "[depth]" from the agent is ordinary data, not truncation.
  assert.equal(evaluate({ type: "read_file", note: "[depth]" }).decision, "allow");
  // Throwing getter -> SNAPSHOT_ERROR hold, not silent "[error]".
  const evil = { type: "read_file" };
  Object.defineProperty(evil, "x", { enumerable: true, get() { throw new Error("boom"); } });
  assert.ok(evaluate(evil).codes.includes("SNAPSHOT_ERROR"));
});

test("audit: punycode/IDNA canonicalization both directions", () => {
  assert.equal(normalizeHost("β.example.com"), "xn--nxa.example.com");
  assert.equal(normalizeHost("ｅｘａｍｐｌｅ.com"), "example.com");
  assert.equal(normalizeHost("example。com"), "example.com");
  assert.equal(normalizeHost("xn--nxa.example.com"), "xn--nxa.example.com");
  // Unicode allowlist entry matches punycode host and vice versa.
  assert.equal(evaluate({ type: "fetch", host: "xn--nxa.example.com" },
    { ...DEFAULT_POLICY, allowedHosts: ["β.example.com"] }).decision, "allow");
  assert.equal(evaluate({ type: "fetch", host: "β.example.com" },
    { ...DEFAULT_POLICY, allowedHosts: ["xn--nxa.example.com"] }).decision, "allow");
  // Homograph of an allowed host is a different host: held.
  assert.equal(evaluate({ type: "fetch", host: "еxample.com" }, pol).decision, "require_approval");
  // Fullwidth localhost decodes to localhost: private.
  assert.equal(isPrivateHost("ｌｏｃａｌｈｏｓｔ"), true);
  assert.equal(isPrivateHost("foo.home.arpa"), true);
});

test("audit: CGNAT and special-use ranges are private", () => {
  for (const h of ["100.64.0.1", "100.127.255.255", "192.0.0.1", "192.0.2.1",
    "198.18.0.1", "198.51.100.1", "203.0.113.1", "224.0.0.1", "240.0.0.1",
    "255.255.255.255", "0.0.0.0", "127.1", "0x7f.1", "0177.1", "3232235521",
    "0xc0a80101", "::", "::ffff:7f00:1", "::127.0.0.1", "64:ff9b::a9fe:a9fe",
    "2001:db8::1", "2002:7f00:1::", "ff02::1", "100::1"])
    assert.equal(isPrivateHost(h), true, h);
  for (const h of ["100.63.255.255", "100.128.0.1", "8.8.8.8", "example.com", "2606:4700:4700::1111"])
    assert.equal(isPrivateHost(h), false, h);
  // Even if an operator allowlists a CGNAT address, SSRF guard still holds it.
  assert.equal(evaluate({ type: "fetch", url: "http://100.64.1.1/" },
    { ...DEFAULT_POLICY, allowedHosts: ["100.64.1.1"] }).decision, "require_approval");
});
