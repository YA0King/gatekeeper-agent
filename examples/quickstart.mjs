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
    approvals.approve(id, "owner"); // your UI does this after showing the action
    const spent = approvals.consume(id, action, "did:t3n:my-agent");
    console.log("  human approved exact action, token spent:", spent.ok);
  }
}
console.log("audit chain valid:", log.verify().ok, "| analytics:", log.analytics().byDecision);
