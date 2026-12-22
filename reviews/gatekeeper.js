#!/usr/bin/env node
// Gatekeeper CLI: evaluate one proposed agent action, log it, print verdict.
// Usage: node src/gatekeeper.js '{"type":"send_email","personalData":true}'
//        node src/gatekeeper.js --demo
//        node src/gatekeeper.js --verify [audit.jsonl]
//        node src/gatekeeper.js --analytics [audit.jsonl]
import { existsSync } from "node:fs";
import { evaluate, evaluateShadow, redact, snapshotAction, parseActionJson, spendAmountOf, DEFAULT_POLICY } from "./policy.js";
import { AuditLog } from "./audit.js";
import { authenticateOnly } from "./t3.js";

const AUDIT_PATH = process.env.GATEKEEPER_AUDIT || "audit.jsonl";

// Audit-first, fail-closed: if the decision cannot be logged, it does not
// become an allow. Return values are redacted like log entries.
// EXECUTOR CONTRACT: snapshot the action with snapshotAction() and execute
// THAT frozen copy — executing the raw object reopens getter/mutation TOCTOU.
const GATE_OPTS = new Set(["policy","shadowPolicy","log","identity"]);
const CREATE_GATE_OPTS = new Set([...GATE_OPTS, "maxActionsPerMinute","maxSpendUsdPerHour","now"]);
export async function gate(rawAction, opts = {}) {
  // Typo'd option (polciy, maxSpendUsdPerHou) must not silently fall back
  // to defaults — that is how a spend cap quietly becomes unlimited.
  if (opts != null && (typeof opts !== "object" || Object.keys(opts).some((k) => !GATE_OPTS.has(k))))
    return { decision: "deny", reasons: ["unknown gate option (config fail-closed: check for typos)"], codes: ["MALFORMED_CONFIG"] };
  const { policy = DEFAULT_POLICY, shadowPolicy = null, log, identity } = opts ?? {};
  let action;
  try { action = snapshotAction(rawAction); } // one frozen copy decides + logs
  catch { // hostile Proxy traps etc.: never throw at the caller, never allow
    try { log.append({ agentDid: identity?.agentDid, action: { type: "unknown" }, decision: "deny", reasons: ["action could not be snapshotted (fail-closed)"] }); } catch {}
    return { decision: "deny", reasons: ["action could not be snapshotted (fail-closed)"], codes: ["SNAPSHOT_ERROR"] };
  }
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
  if (!opts || typeof opts !== "object") throw new TypeError("createGate opts must be an object (config fail-closed)");
  for (const k of Object.keys(opts))
    if (!CREATE_GATE_OPTS.has(k)) throw new TypeError(`unknown createGate option '${k.slice(0, 64)}' (config fail-closed: typo'd caps must not vanish)`);
  const gateOpts = { ...opts }; // capture once: flipping getters must not swap policy/log mid-flight
  // Snapshot policy/identity at construction: mutating the caller's
  // policy object afterwards (allowedHosts.push(...)) must not widen a
  // live gate. Reconfigure by creating a new gate, deliberately.
  if (gateOpts.policy) gateOpts.policy = snapshotAction(gateOpts.policy);
  if (gateOpts.shadowPolicy) gateOpts.shadowPolicy = snapshotAction(gateOpts.shadowPolicy);
  if (gateOpts.identity) gateOpts.identity = snapshotAction(gateOpts.identity);
  const { maxActionsPerMinute = 60, maxSpendUsdPerHour = null, now = () => Date.now() } = gateOpts;
  // Explicit 0 is honored (hold everything / any spend); garbage config
  // throws instead of silently disabling the cap it was meant to set.
  const cap = (v, name) => {
    if (typeof v !== "number" || !Number.isFinite(v) || v < 0)
      throw new TypeError(`${name} must be a finite non-negative number (config fail-closed)`);
    return v;
  };
  const perMin = cap(maxActionsPerMinute, "maxActionsPerMinute");
  const spendCap = maxSpendUsdPerHour == null ? null : cap(maxSpendUsdPerHour, "maxSpendUsdPerHour");
  if (typeof now !== "function") throw new TypeError("now must be a function (config fail-closed)");
  const stamps = []; const spends = []; let reserveSeq = 0;
  let velocitySuppressed = 0;
  const prune = (t) => {
    let i = 0; while (i < stamps.length && stamps[i] <= t - 60_000) i++;
    if (i) stamps.splice(0, i);
    let j = 0; while (j < spends.length && spends[j].t <= t - 3_600_000) j++;
    if (j) spends.splice(0, j);
  };
  return {
    async gate(rawAction) {
      const t = now();
      prune(t);
      if (stamps.length >= perMin) {
        // Held actions are audit-logged on cap crossing; a flood beyond
        // that is counted, not logged per-hit (logging the flood would
        // be the disk-fill DoS) and NOT pushed onto stamps (unbounded
        // array + shift() quadratic under flood / clock rollback).
        velocitySuppressed++;
        if (velocitySuppressed === 1) {
          try {
            const entry = gateOpts.log.append({ agentDid: gateOpts.identity?.agentDid,
              action: snapshotAction(rawAction), decision: "require_approval",
              reasons: [`velocity cap: ${perMin} actions/minute exceeded (runaway-loop guard)`] });
            return { decision: "require_approval", reasons: [`velocity cap: ${perMin} actions/minute exceeded (runaway-loop guard)`], codes: ["VELOCITY_LIMIT"], seq: entry.seq, hash: entry.hash };
          } catch {
            return { decision: "deny", reasons: ["audit log unavailable (fail-closed: unlogged actions do not run)"], codes: ["AUDIT_UNAVAILABLE"] };
          }
        }
        return { decision: "require_approval", reasons: [`velocity cap: ${perMin} actions/minute exceeded (runaway-loop guard; ${velocitySuppressed} held since crossing, audit-logged at crossing)`], codes: ["VELOCITY_LIMIT"] };
      }
      velocitySuppressed = 0;
      stamps.push(t);
      // Snapshot once: spend accounting must read the same frozen action
      // the gate decided on, never re-read getters on the raw object.
      let snap;
      try { snap = snapshotAction(rawAction); }
      catch { return { decision: "deny", reasons: ["action could not be snapshotted (fail-closed)"], codes: ["SNAPSHOT_ERROR"] }; }
      const v = await gate(snap, { policy: gateOpts.policy, shadowPolicy: gateOpts.shadowPolicy, log: gateOpts.log, identity: gateOpts.identity });
      if (v.decision === "allow" && spendCap != null) {
        const amt = spendAmountOf(snap); // same extraction as evaluate(): amt/value/fee/$-strings/query amounts all count
        const spent = spends.reduce((sum, x) => sum + x.amt, 0);
        if (amt > 0 && spent + amt > spendCap)
          return { decision: "require_approval", reasons: [`spend velocity cap: $${spent.toFixed(2)} + $${amt} exceeds $${spendCap}/hour`], codes: ["SPEND_VELOCITY"], seq: v.seq, hash: v.hash };
        if (amt > 0) spends.push({ t, amt });
      }
      return v;
    },
    // Pending-approval budget reservation: without it, N held actions can
    // each look affordable, then all be approved at once and blow the cap.
    // reserveSpend() at approval-request time (counts toward the cap
    // immediately), commitSpend(id) after execution, releaseSpend(id) on
    // rejection/expiry. Reservations expire with the rolling hour window.
    reserveSpend(action) {
      const t = now(); prune(t);
      const amt = spendAmountOf(action);
      if (!(amt > 0) || !Number.isFinite(amt))
        return { ok: amt === 0, id: null, amt, why: amt === 0 ? "no spend" : "spend amount unknown/non-USD (fail-closed)" };
      const spent = spends.reduce((sum, x) => sum + x.amt, 0);
      if (spendCap != null && spent + amt > spendCap)
        return { ok: false, id: null, amt, why: `spend cap: $${spent.toFixed(2)} (incl. pending) + $${amt} exceeds $${spendCap}/hour` };
      const id = `rsv-${++reserveSeq}-${t}`;
      spends.push({ t, amt, pending: true, id });
      return { ok: true, id, amt };
    },
    commitSpend(id) {
      const e = spends.find((x) => x.id === id && x.pending);
      if (!e) return { ok: false, why: "unknown or expired spend reservation" };
      e.pending = false; delete e.id;
      return { ok: true, amt: e.amt };
    },
    releaseSpend(id) {
      const i = spends.findIndex((x) => x.id === id && x.pending);
      if (i < 0) return { ok: false, why: "unknown or expired spend reservation" };
      spends.splice(i, 1);
      return { ok: true };
    },
    // Approved spend executes outside gate(), so it would dodge the
    // hourly cap: call this after an approval commit that spent money
    // (prefer reserveSpend/commitSpend so pending approvals count too).
    // Returns ok:false + overCap when the recorded spend busts the cap —
    // the money already moved, so it is recorded truthfully, never hidden.
    recordSpend(action) {
      const amt = spendAmountOf(action);
      if (amt > 0 && Number.isFinite(amt)) spends.push({ t: now(), amt });
      const t = now(); prune(t);
      const total = spends.reduce((sum, x) => sum + x.amt, 0);
      const overCap = spendCap != null && total > spendCap;
      return { ok: !overCap && Number.isFinite(amt), overCap, actionsLastMinute: stamps.length, spendLastHourUsd: total, velocitySuppressed };
    },
    stats() {
      const t = now(); prune(t);
      return { actionsLastMinute: stamps.length,
        spendLastHourUsd: spends.reduce((sum, x) => sum + x.amt, 0),
        pendingSpendLastHourUsd: spends.filter((x) => x.pending).reduce((sum, x) => sum + x.amt, 0),
        velocitySuppressed };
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
  if ((arg === "--verify" || arg === "--analytics") && file && !existsSync(file)) {
    console.error("[gatekeeper] audit file not found (refusing to report an empty log as valid)");
    process.exitCode = 2; return;
  }
  const log = new AuditLog(file || AUDIT_PATH);
  if (arg === "--verify") { const v = log.verify(); console.log(JSON.stringify(v, null, 2)); if (!v.ok) process.exitCode = 4; return; }
  if (arg === "--analytics") { console.log(JSON.stringify(log.analytics(), null, 2)); return; }

  // CLI evaluation must be side-effect free apart from the audit log:
  // authenticateOnly proves the key and reads the DID. bindIdentity()
  // would CREATE org/agent (spending credits, non-idempotent) on every
  // CLI run that lacked ORG_DID/AGENT_DID env — never from a read path.
  let identity;
  try { const a = await authenticateOnly(); identity = { mode: a.mode, agentDid: process.env.AGENT_DID || a.tenantDid }; }
  catch { identity = { mode: "offline", agentDid: null }; console.error("[gatekeeper] identity authentication failed; continuing offline (decisions unchanged)"); }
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
