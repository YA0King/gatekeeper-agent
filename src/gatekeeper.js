#!/usr/bin/env node
// Gatekeeper CLI: evaluate one proposed agent action, log it, print verdict.
// Usage: node src/gatekeeper.js '{"type":"send_email","personalData":true}'
//        node src/gatekeeper.js --demo
//        node src/gatekeeper.js --verify [audit.jsonl]
//        node src/gatekeeper.js --analytics [audit.jsonl]
import { evaluate, evaluateShadow, redact, snapshotAction, parseActionJson, DEFAULT_POLICY } from "./policy.js";
import { AuditLog } from "./audit.js";
import { bindIdentity } from "./t3.js";

const AUDIT_PATH = process.env.GATEKEEPER_AUDIT || "audit.jsonl";

// Audit-first, fail-closed: if the decision cannot be logged, it does not
// become an allow. Return values are redacted like log entries.
// EXECUTOR CONTRACT: snapshot the action with snapshotAction() and execute
// THAT frozen copy — executing the raw object reopens getter/mutation TOCTOU.
export async function gate(rawAction, { policy = DEFAULT_POLICY, shadowPolicy = null, log, identity } = {}) {
  const action = snapshotAction(rawAction); // one frozen copy decides + logs
  let verdict;
  let shadow = null;
  try {
    if (shadowPolicy) {
      const r = evaluateShadow(action, policy, shadowPolicy);
      verdict = { decision: r.decision, reasons: r.reasons, codes: r.codes };
      shadow = { decision: r.shadow.decision, wouldChange: r.wouldChange, wouldLoosen: r.wouldLoosen };
    } else verdict = evaluate(action, policy);
  } catch {
    verdict = { decision: "require_approval", reasons: ["evaluation error (fail-closed)"], codes: ["EVAL_ERROR"] };
  }
  try {
    const entry = log.append({
      agentDid: identity?.agentDid,
      action,
      decision: verdict.decision,
      reasons: verdict.reasons,
    });
    return redact({ ...verdict, ...(shadow ? { shadow } : {}), seq: entry.seq, hash: entry.hash });
  } catch {
    return { decision: "deny", reasons: ["audit log unavailable (fail-closed: unlogged actions do not run)"], codes: ["AUDIT_UNAVAILABLE"] };
  }
}

const DEMO_POLICY = { ...DEFAULT_POLICY, allowedHosts: ["example.com"] };
const DEMO_ACTIONS = [
  { type: "read_page", host: "example.com" },
  { type: "search_web", query: "free hackathons" },
  { type: "send_email", personalData: true, to: "someone@example.com" },
  { type: "purchase", amountUsd: 9.99, irreversible: true },
  { type: "submit_form", dataClasses: ["identity"], personalData: true },
  { type: "export_private_key" },
  { type: "read_file", path: "~/notes.md", apiKey: "<redacted>" },
  { type: "read_file", path: "~/.ssh/id_rsa" },
  { type: "read_page", host: "example.com", redirect: "http://169.254.169.254/latest/meta-data" },
];

const USAGE = `Gatekeeper — permission gate for AI agents
Usage:
  node src/gatekeeper.js --demo                 run the 9-action demo
  node src/gatekeeper.js '<json action>'        evaluate one action
  node src/gatekeeper.js --verify [audit.jsonl] verify the audit chain
  node src/gatekeeper.js --analytics [file]     traction-proof export
Env: GATEKEEPER_AUDIT (log path), GATEKEEPER_AUDIT_HMAC_KEY, T3N_API_KEY`;
async function main() {
  const [arg, file] = process.argv.slice(2);
  if (!arg || arg === "--help" || arg === "-h") { console.log(USAGE); if (!arg) process.exitCode = 2; return; }
  if (arg.startsWith("--") && !["--demo", "--verify", "--analytics"].includes(arg)) {
    console.error(`[gatekeeper] unknown flag ${arg}\n${USAGE}`); process.exitCode = 2; return;
  }
  const log = new AuditLog(file || AUDIT_PATH);
  if (arg === "--verify") { console.log(JSON.stringify(log.verify(), null, 2)); return; }
  if (arg === "--analytics") { console.log(JSON.stringify(log.analytics(), null, 2)); return; }

  const identity = await bindIdentity();
  console.error(`[gatekeeper] identity mode: ${identity.mode}${identity.agentDid ? " " + identity.agentDid : ""}`);

  let actions;
  if (arg === "--demo") actions = DEMO_ACTIONS;
  else {
    try { actions = [parseActionJson(arg)]; }
    catch { console.error("[gatekeeper] invalid JSON action (input not echoed)\n" + USAGE); process.exitCode = 2; return; }
  }
  for (const action of actions) {
    const v = await gate(action, { log, identity, policy: arg === "--demo" ? DEMO_POLICY : DEFAULT_POLICY });
    const type = redact(String(action?.type ?? "unknown")).slice(0, 64);
    console.log(`${v.decision.toUpperCase().padEnd(17)} ${type} — ${v.reasons.join("; ")} (seq ${v.seq ?? "-"})`);
  }
  console.log(JSON.stringify(log.analytics(), null, 2));
}

if (import.meta.url === `file://${process.argv[1]}`) main();
