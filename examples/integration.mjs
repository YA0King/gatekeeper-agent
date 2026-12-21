// Minimal integration: gate every proposed action; only execute on allow,
// or after a human approves the exact digest-bound token.
import { gate, evaluate, AuditLog, ApprovalStore, DEFAULT_POLICY } from "../index.js";

const log = new AuditLog("audit.jsonl", { hmacKey: process.env.GATEKEEPER_AUDIT_HMAC_KEY });
const approvals = new ApprovalStore();
const policy = { ...DEFAULT_POLICY, allowedHosts: ["example.com"] };

async function run(action, execute) {
  const verdict = await gate(action, { log, policy });
  console.log(verdict.decision, verdict.codes.join(","), "—", verdict.reasons.join("; "));
  if (verdict.decision === "allow") return execute(action);
  if (verdict.decision === "deny") throw new Error("denied by policy");
  // require_approval: bind a human decision to this exact action
  const id = approvals.request(action, "did:t3n:example-agent");
  console.log("awaiting human approval, token:", id);
  // ... your UI calls approvals.approve(id, "owner@example.com") ...
  return { pending: id, resume: () => {
    const r = approvals.reserve(id, action, "did:t3n:example-agent");
    if (!r.ok) throw new Error(r.why);
    try { const out = execute(action); approvals.commit(r.reservationId); return out; }
    catch (e) { approvals.rollback(r.reservationId); throw e; }
  }};
}

await run({ type: "read_page", host: "example.com" }, () => console.log("  fetched (simulated)"));
await run({ type: "read_file", path: "~/.ssh/id_rsa" }, () => console.log("  SHOULD NOT RUN"));
console.log("chain:", log.verify(), "analytics:", log.analytics());
console.log("sync check:", evaluate({ type: "purchase", amountUsd: 5 }).codes);
