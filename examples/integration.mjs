// ============================================================
// Integration — how to wire gate() into your own agent loop:
// execute only on allow; on require_approval, park the action
// behind a digest-bound approval token and resume via
// reserve()/commit()/rollback() after a human approves.
// Spend is reserved against the hourly cap BEFORE approval is
// requested (reserveSpend), committed after execution
// (commitSpend), released on rejection/failure (releaseSpend) —
// otherwise N held purchases each look affordable and all get
// approved at once, blowing the cap the gate was meant to enforce.
// Run:  node examples/integration.mjs
// Note: appends to ./audit.jsonl, so seq/entry counts grow
//       between runs; decisions and codes stay the same.
// Expected output (first run, abridged):
//   allow ALLOW_READ_ONLY — read-only allowlisted action, no sensitive data, no spend
//     fetched (simulated)
//   require_approval SENSITIVE_PATH — touches sensitive path '~/.ssh/id_rsa'
//   awaiting human approval, token: <8 hex>… (full token never logged)
//   require_approval APPROVAL_ACTION,SPEND_LIMIT — action 'purchase' requires human approval; spend $5 exceeds auto-approve limit $0
//   awaiting human approval, token: <8 hex>… (full token never logged) (spend reserved: $5)
//     purchased (simulated), spend committed: $5
//   chain: { ok: true, entries: <n>, head: '<sha256>', keyed: false }
//   analytics: { totalDecisions: <n>, uniqueAgentDids: 0, ... chainValid: true }
//   sync check: [ 'APPROVAL_ACTION', 'SPEND_LIMIT' ]
// ============================================================
// Minimal integration: gate every proposed action; only execute on allow,
// or after a human approves the exact digest-bound token.
import { createGate, evaluate, AuditLog, ApprovalStore, DEFAULT_POLICY, snapshotAction } from "../index.js";

// env="" must mean "no key configured here", not crash: pass undefined
// (AuditLog itself throws on an explicitly empty key — fail-closed).
const log = new AuditLog("audit.jsonl", { hmacKey: process.env.GATEKEEPER_AUDIT_HMAC_KEY || undefined });
const approvals = new ApprovalStore();
const policy = { ...DEFAULT_POLICY, allowedHosts: ["example.com"] };
// One createGate per agent/process: velocity + spend + egress-byte
// counters are per-instance. maxSpendUsdPerHour is the cap split
// orders cannot dodge — set it, or approval fatigue becomes the cap.
const gated = createGate({ log, policy, maxActionsPerMinute: 60, maxSpendUsdPerHour: 50, maxEgressBytesPerMinute: 262_144 });

async function run(rawAction, execute) {
  const action = snapshotAction(rawAction); // execute THIS frozen copy, never the raw object (getter TOCTOU)
  const verdict = await gated.gate(action);
  console.log(verdict.decision, verdict.codes.join(","), "—", verdict.reasons.join("; "));
  if (verdict.decision === "allow") return execute(action);
  if (verdict.decision === "deny") throw new Error("denied by policy");
  // require_approval: reserve the spend FIRST so pending approvals
  // count against the hourly cap while they wait for a human.
  const spend = gated.reserveSpend(action);
  if (!spend.ok) throw new Error("spend reservation refused: " + spend.why);
  const id = approvals.request(action, "did:t3n:example-agent");
  if (typeof id !== "string") { // hostile/un-digestible action: fail closed
    if (spend.id) gated.releaseSpend(spend.id);
    throw new Error("approval request refused: " + id.why);
  }
  console.log("awaiting human approval, token:", id.slice(0, 8) + "… (full token never logged)", spend.id ? `(spend reserved: $${spend.amt})` : "(no spend)");
  // ... your UI calls approvals.approve(id, "owner@example.com") ...
  // On rejection/expiry your UI must also gated.releaseSpend(spend.id).
  return { pending: id, resume: async () => {
    const r = approvals.reserve(id, action, "did:t3n:example-agent");
    if (!r.ok) { if (spend.id) gated.releaseSpend(spend.id); throw new Error(r.why); }
    try {
      const out = await execute(r.action); // execute the frozen approved copy, never the raw object
      const c = approvals.commit(r.reservationId);
      if (!c.ok) throw new Error("commit failed after execution — reconcile manually: " + c.why);
      if (spend.id) {
        const cs = gated.commitSpend(spend.id);
        if (!cs.ok) throw new Error("spend commit failed after execution — reconcile manually: " + cs.why);
        console.log(`  spend committed: $${cs.amt} (hour total $${gated.stats().spendLastHourUsd})`);
      }
      return out;
    } catch (e) {
      const rb = approvals.rollback(r.reservationId);
      if (!rb.ok) console.error("rollback failed — token burned, reconcile manually:", rb.why);
      if (spend.id) gated.releaseSpend(spend.id); // definite failure: budget back
      throw e;
    }
  }};
}

await run({ type: "read_page", host: "example.com" }, () => console.log("  fetched (simulated)"));
await run({ type: "read_file", path: "~/.ssh/id_rsa" }, () => console.log("  SHOULD NOT RUN"));
const purchase = await run({ type: "purchase", amountUsd: 5 }, () => console.log("  purchased (simulated)"));
if (process.env.GK_DEMO_APPROVE === "1") { // simulated human — never auto-approve by default
  approvals.approve(purchase.pending, "owner@example.com");
  await purchase.resume();
} else console.log("  (set GK_DEMO_APPROVE=1 to simulate the human approval + resume)");
console.log("chain:", log.verify(), "analytics:", log.analytics());
console.log("sync check:", evaluate({ type: "purchase", amountUsd: 5 }).codes);
