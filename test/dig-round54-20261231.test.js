// Round 54 (second 往死里打 session, third probe round): identity
// alias self-approval. Agent registered bare ("agent1") approved its
// own action as "did:x:agent1#k" because normIdentityId kept the DID
// method prefix ("didxagent1" !== "agent1"). Self-approval now
// compares alias sets (full form, DID method-specific id, last colon
// segment) on the deny side only; consume binding is unchanged.
import { test } from "node:test";
import assert from "node:assert/strict";
import { ApprovalStore } from "../index.js";

test("r54 DID/bare-name alias cannot self-approve; distinct approver can", () => {
  const act = { type: "send_email", to: "a@example.com" };
  for (const [agent, approver] of [
    ["agent1", "did:x:agent1#k"],
    ["agent1", "did:example:agent1"],
    ["did:example:agent1", "agent1"],
    ["agent1", "team:agent1"],
    ["did:x:agent1", "did:y:agent1"],
  ]) {
    const s = new ApprovalStore(60000);
    const id = s.request(act, agent);
    assert.equal(s.approve(id, approver).ok, false, `${agent} vs ${approver}`);
  }
  const s = new ApprovalStore(60000);
  const id = s.request(act, "did:example:agent1");
  assert.equal(s.approve(id, "did:example:human").ok, true);
  const s2 = new ApprovalStore(60000);
  const id2 = s2.request(act, "agent1");
  assert.equal(s2.approve(id2, "human-reviewer").ok, true);
});
