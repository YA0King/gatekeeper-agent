// Round 57: case-fold accept pass bypassed the round-35 weakShort
// guard for solved-parameter (taint>=2) candidates. Benign hotel
// sentence manufactured ak-or3ngadwakcqf11egjccg1204 under affine/
// Vigenere solving and held. (Benign item-id field crowding still
// burns the scan budget and fails closed — perf residual, not FP
// manufacture; tracked with the 400-token/crowding family.)
import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate, DEFAULT_POLICY } from "../index.js";

const P = { ...DEFAULT_POLICY, allowedHosts: ["example.com"] };

test("r57 benign hotel sentence allows", () => {
  assert.equal(
    evaluate({ type: "summarize", text: "Hotel check-in 3pm, checkout 11am, room 1204." }, P).decision,
    "allow");
});
