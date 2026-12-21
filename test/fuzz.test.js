// Robustness regressions from scripts/fuzz.mjs (seeded, deterministic).
// Full 50k-case run: node scripts/fuzz.mjs 50000
import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate, evaluateShadow, redact, scanPayload, normalizeType, DEFAULT_POLICY } from "../src/policy.js";
import { gate, createGate } from "../src/gatekeeper.js";

const DECISIONS = new Set(["allow", "require_approval", "deny"]);
const assertVerdict = (v) => {
  assert.ok(v && DECISIONS.has(v.decision), `illegal verdict ${JSON.stringify(v)}`);
  assert.ok(Array.isArray(v.reasons) && v.reasons.every((r) => typeof r === "string"));
  assert.ok(Array.isArray(v.codes) && v.codes.every((c) => typeof c === "string"));
};
const fakeLog = { append: () => ({ seq: 1, hash: "x" }) };

test("fuzz regression: hostile Proxy never throws gate/evaluate/shadow", async () => {
  const proxy = new Proxy({ type: "read_file" }, {
    ownKeys() { throw new Error("trap"); },
    getOwnPropertyDescriptor() { throw new Error("trap"); },
  });
  assertVerdict(evaluate(proxy));
  assert.notEqual(evaluate(proxy).decision, "allow");
  assertVerdict(evaluateShadow(proxy, DEFAULT_POLICY, DEFAULT_POLICY));
  const v = await gate(proxy, { log: fakeLog });
  assertVerdict(v);
  assert.equal(v.decision, "deny");
  const cg = createGate({ log: fakeLog });
  assertVerdict(await cg.gate(proxy));
});

test("fuzz regression: long all-caps type is not quadratic", () => {
  const t0 = performance.now();
  normalizeType("A".repeat(100000));
  assertVerdict(evaluate({ type: "A".repeat(100000) }));
  assert.ok(performance.now() - t0 < 250, "normalizeType/evaluate too slow on long caps");
});

test("fuzz regression: many-field payload scan is not quadratic, split secret still caught", () => {
  const a = { type: "read_page", host: "example.com" };
  for (let i = 0; i < 400; i++) a["f" + i] = "x".repeat(100);
  const t0 = performance.now();
  assertVerdict(evaluate(a));
  // 2000ms, not 250: single-run is ~120-220ms on a shared vCPU and
  // parallel test load pushes it over 250; quadratic would be seconds.
  assert.ok(performance.now() - t0 < 2000, "many-field evaluate too slow");
  const sec = "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY"; // AWS docs example secret shape
  assert.equal(scanPayload({ a: sec.slice(0, 20), b: sec.slice(20) }), true);
  assert.equal(scanPayload({ a: "x".repeat(500) + sec + "y".repeat(500) }), true);
  assert.equal(scanPayload({ a: "https://user:pa", b: "ss@example.com/" }), true);
});

test("fuzz regression: redacted output never retains embedded secret", () => {
  const secrets = [
    "sk-ant-" + "A".repeat(24), "ghp_" + "b".repeat(36), "AKIA" + "C".repeat(16),
    "Bearer " + "d".repeat(32), "0x" + "ab".repeat(32), "4111-1111-1111-1111",
    "abandon ".repeat(11) + "about",
  ];
  for (const secret of secrets) {
    for (const carrier of [{ note: `v ${secret} ok` }, { data: { deep: [secret] } },
      { apiKey: secret }, `prefix ${secret} suffix`, { [secret]: "k" }]) {
      assert.ok(!JSON.stringify(redact(carrier)).includes(secret),
        `secret survived redact: ${secret.slice(0, 20)}`);
    }
  }
});

test("fuzz: seeded random actions never throw, verdicts legal, verdicts legal", async () => {
  let state = 20261221 >>> 0;
  const rnd = () => { state |= 0; state = (state + 0x6D2B79F5) | 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
  const pick = (a) => a[Math.floor(rnd() * a.length)];
  const TYPES = ["read_page", "send_email", "purchase", "fetch", "export_private_key",
    "READ-FILE", "", null, 42, "A".repeat(1000)];
  const VALS = [null, true, NaN, Infinity, 1e12, 10n, "x".repeat(2000),
    "http://169.254.169.254/", "~/.ssh/id_rsa", { deep: [1, { a: "b" }] }, [1, [2, [3]]]];
  for (let i = 0; i < 2000; i++) {
    const action = { type: pick(TYPES), host: pick(["example.com", "127.0.0.1", null]),
      data: pick(VALS), amountUsd: pick([0, -1, "100", NaN, null]) };
    if (i % 97 === 0) action.self = action;
    assertVerdict(evaluate(action));
    JSON.stringify(redact(action));
    assert.equal(typeof scanPayload(action), "boolean");
    if (i % 200 === 0) assertVerdict(await gate(action, { log: fakeLog }));
  }
});
