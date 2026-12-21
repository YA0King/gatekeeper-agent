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

// Stateful gate with velocity caps: a runaway or prompt-injected agent
// loop is stopped by rate, not just by per-action rules. Caps are
// fail-closed holds (require_approval), counted on every gated action
// regardless of verdict, in a rolling window. Spend cap sums amount-like
// fields of ALLOWED actions only (held/denied spend never executed).
// opts: { policy, shadowPolicy, log, identity, maxActionsPerMinute,
//         maxSpendUsdPerHour, now } — now injectable for tests.
export function createGate(opts = {}) {
  const { maxActionsPerMinute = 60, maxSpendUsdPerHour = null, now = () => Date.now() } = opts;
  const sane = (v, d) => (Number.isFinite(v) && v > 0 ? v : d);
  const perMin = sane(maxActionsPerMinute, 60);
  const spendCap = maxSpendUsdPerHour == null ? null : sane(maxSpendUsdPerHour, null);
  const stamps = []; const spends = [];
  const amountOf = (a) => {
    let total = 0; const seen = new WeakSet();
    const walk = (v, k, d) => {
      if (d > 12 || !v || typeof v !== "object" || seen.has(v)) return;
      seen.add(v);
      for (const [kk, x] of Object.entries(v)) {
        if (/amount|price|total|cost|charge/i.test(kk) && Number.isFinite(Number(x))) total += Math.abs(Number(x));
        walk(x, kk, d + 1);
      }
    };
    walk(a, null, 0); return total;
  };
  return {
    async gate(rawAction) {
      const t = now();
      while (stamps.length && stamps[0] <= t - 60_000) stamps.shift();
      while (spends.length && spends[0].t <= t - 3_600_000) spends.shift();
      if (stamps.length >= perMin) {
        stamps.push(t);
        return { decision: "require_approval", reasons: [`velocity cap: ${perMin} actions/minute exceeded (runaway-loop guard)`], codes: ["VELOCITY_LIMIT"] };
      }
      stamps.push(t);
      const v = await gate(rawAction, opts);
      if (v.decision === "allow" && spendCap != null) {
        const amt = amountOf(rawAction);
        const spent = spends.reduce((s, x) => s + x.amt, 0);
        if (amt > 0 && spent + amt > spendCap)
          return { decision: "require_approval", reasons: [`spend velocity cap: $${spent.toFixed(2)} + $${amt} exceeds $${spendCap}/hour`], codes: ["SPEND_VELOCITY"], seq: v.seq, hash: v.hash };
        if (amt > 0) spends.push({ t, amt });
      }
      return v;
    },
    stats() {
      const t = now();
      return { actionsLastMinute: stamps.filter((s) => s > t - 60_000).length,
        spendLastHourUsd: spends.filter((x) => x.t > t - 3_600_000).reduce((s, x) => s + x.amt, 0) };
    },
  };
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
  node src/gatekeeper.js --stdin [--json]       read JSONL actions from stdin (one per line)
  node src/gatekeeper.js --verify [audit.jsonl] verify the audit chain
  node src/gatekeeper.js --analytics [file]     traction-proof export
  --json                                        machine-readable verdicts (one JSON per line)
Exit codes: 0 = all allow, 3 = some require approval, 4 = some deny, 2 = usage/input error
Env: GATEKEEPER_AUDIT (log path), GATEKEEPER_AUDIT_HMAC_KEY, T3N_API_KEY`;
async function main() {
  const argv = process.argv.slice(2);
  const jsonOut = argv.includes("--json");
  const positional = argv.filter((a) => a !== "--json");
  const [arg, file] = positional;
  if (!arg || arg === "--help" || arg === "-h") { console.log(USAGE); if (!arg) process.exitCode = 2; return; }
  if (arg.startsWith("--") && !["--demo", "--verify", "--analytics", "--stdin"].includes(arg)) {
    console.error(`[gatekeeper] unknown flag ${arg}\n${USAGE}`); process.exitCode = 2; return;
  }
  const log = new AuditLog(file || AUDIT_PATH);
  if (arg === "--verify") { console.log(JSON.stringify(log.verify(), null, 2)); return; }
  if (arg === "--analytics") { console.log(JSON.stringify(log.analytics(), null, 2)); return; }

  const identity = await bindIdentity();
  console.error(`[gatekeeper] identity mode: ${identity.mode}${identity.agentDid ? " " + identity.agentDid : ""}`);

  let actions;
  if (arg === "--demo") actions = DEMO_ACTIONS;
  else if (arg === "--stdin") {
    const text = await new Promise((res) => { let d = ""; process.stdin.setEncoding("utf8");
      process.stdin.on("data", (c) => { d += c; if (d.length > 5_000_000) process.stdin.destroy(); });
      process.stdin.on("end", () => res(d)); process.stdin.on("close", () => res(d)); });
    actions = [];
    for (const line of text.split("\n").filter((l) => l.trim())) {
      try { actions.push(parseActionJson(line)); }
      catch { console.error("[gatekeeper] invalid JSON line (input not echoed)"); process.exitCode = 2; return; }
    }
    if (!actions.length) { console.error("[gatekeeper] no actions on stdin"); process.exitCode = 2; return; }
  }
  else {
    try { actions = [parseActionJson(arg)]; }
    catch { console.error("[gatekeeper] invalid JSON action (input not echoed)\n" + USAGE); process.exitCode = 2; return; }
  }
  let worst = 0;
  for (const action of actions) {
    const v = await gate(action, { log, identity, policy: arg === "--demo" ? DEMO_POLICY : DEFAULT_POLICY });
    if (v.decision === "deny") worst = Math.max(worst, 4);
    else if (v.decision === "require_approval") worst = Math.max(worst, 3);
    const type = redact(String(action?.type ?? "unknown")).slice(0, 64);
    if (jsonOut) console.log(JSON.stringify({ type, decision: v.decision, codes: v.codes, reasons: v.reasons, seq: v.seq ?? null }));
    else console.log(`${v.decision.toUpperCase().padEnd(17)} ${type} — ${v.reasons.join("; ")} (seq ${v.seq ?? "-"})`);
  }
  if (!jsonOut) console.log(JSON.stringify(log.analytics(), null, 2));
  if (worst) process.exitCode = worst;
}

if (import.meta.url === `file://${process.argv[1]}`) main();
