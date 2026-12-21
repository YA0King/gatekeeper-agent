// ============================================================
// Quickstart — the 5-minute embed path. No API key needed.
// Run:  npm run quickstart
// Shows: allow (read) / require_approval (email, then human
//        approves the exact action) / deny (private-key export),
//        plus audit-chain verification.
// Expected output:
//   allow             read_page — read-only allowlisted action, no sensitive data, no spend
//   require_approval  send_email — action 'send_email' requires human approval
//     held for human approval (set GK_DEMO_APPROVE=1 to simulate the human in this demo)
//   deny              export_private_key — action 'export_private_key' is on the deny list
//   audit chain valid: true | analytics: { allow: 1, require_approval: 1, deny: 1 }
// ============================================================
// 5-minute quickstart: gate three actions, approve one, verify the chain.
// Run: npm run quickstart   (no API key needed; offline identity mode)
import { createGate, AuditLog, ApprovalStore, DEFAULT_POLICY } from "../index.js";

const log = new AuditLog(null); // in-memory; pass a path to persist
const { gate } = createGate({
  log,
  policy: { ...DEFAULT_POLICY, allowedHosts: ["example.com"] },
  maxActionsPerMinute: 60,
});
const approvals = new ApprovalStore();

const actions = [
  { type: "read_page", host: "example.com" },                    // allow
  { type: "send_email", to: "team@example.com", personalData: true }, // hold
  { type: "export_private_key" },                                // deny
];
for (const action of actions) {
  const v = await gate(action);
  console.log(v.decision.padEnd(17), action.type, "—", v.reasons[0]);
  if (v.decision === "require_approval") {
    const id = approvals.request(action, "did:t3n:my-agent");
    // DEMO ONLY: a real deployment shows the exact action to a human and
    // approves from their authenticated UI — never auto-approve in code.
    if (process.env.GK_DEMO_APPROVE !== "1") { console.log("  held for human approval (set GK_DEMO_APPROVE=1 to simulate the human in this demo)"); continue; }
    approvals.approve(id, "owner");
    const spent = approvals.consume(id, action, "did:t3n:my-agent");
    console.log("  human approved exact action, token spent:", spent.ok);
  }
}
console.log("audit chain valid:", log.verify().ok, "| analytics:", log.analytics().byDecision);
