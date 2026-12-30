#!/usr/bin/env node
// Gatekeeper CLI: evaluate one proposed agent action, log it, print verdict.
// Usage: node src/gatekeeper.js '{"type":"send_email","personalData":true}'
//        node src/gatekeeper.js --demo
//        node src/gatekeeper.js --verify [audit.jsonl]
//        node src/gatekeeper.js --analytics [audit.jsonl]
import { existsSync, realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { randomBytes } from "node:crypto";
import { evaluate, evaluateShadow, redact, snapshotAction, snapshotDigest, snapshotDigestOf, parseActionJson, spendAmountOf, DEFAULT_POLICY, POLICY_KEYS, isMalformedAllowlistEntry, isPrivateHost, isDeniedAction, preservePolicySnapshot, withScanDeadline, SCAN_BUDGET_MS } from "./policy.js";
import { AuditLog } from "./audit.js";
import { authenticateOnly } from "./t3.js";

const AUDIT_PATH = process.env.GATEKEEPER_AUDIT || "audit.jsonl";

// Audit-first, fail-closed: if the decision cannot be logged, it does not
// become an allow. Return values are redacted like log entries.
// EXECUTOR CONTRACT: snapshot the action with snapshotAction() and execute
// THAT frozen copy — executing the raw object reopens getter/mutation TOCTOU.
const GATE_OPTS = new Set(["policy","shadowPolicy","log","identity"]);
// Round-50: redact only the free-text parts of a verdict. Running the
// whole verdict through redact() let its split-secret residue scan
// blank decision/codes/hash on a hash-dependent ~3% of holds — the
// CLI then saw neither deny nor require_approval and exited 0.
// Structural fields (enum decision/codes, seq, chain hash, snapshot
// digest) are not secret material and pass through verbatim.
function verdictOut(verdict, extra = {}) {
  const { shadow, ...rest } = extra;
  return {
    decision: ["allow","require_approval","deny"].includes(verdict.decision) ? verdict.decision : "deny",
    // Per-reason redact: whole-array redact blanked every reason
    // when one was secret-shaped (gate-generated reasons are already
    // redactString'd at creation; this is the exit-boundary pass).
    reasons: (Array.isArray(verdict.reasons) ? verdict.reasons : [])
      .map((x) => { const r = redact(String(x)); return typeof r === "string" ? r : "[REDACTED]"; }),
    codes: Array.isArray(verdict.codes) ? verdict.codes.filter((c) => /^[A-Z][A-Z0-9_]{1,40}$/.test(c)) : [],
    ...(shadow ? { shadow: { decision: ["allow","require_approval","deny"].includes(shadow.decision) ? shadow.decision : "deny",
      wouldChange: !!shadow.wouldChange, wouldLoosen: !!shadow.wouldLoosen } } : {}),
    ...rest,
  };
}
const CREATE_GATE_OPTS = new Set([...GATE_OPTS, "maxActionsPerMinute","maxSpendUsdPerHour","maxEgressBytesPerMinute","now"]);
// Round-38: ONE total scan deadline spans evaluate + audit append
// (redact/scan inside) + final redact; phases no longer each mint 5s.
export function gate(rawAction, opts = {}) {
  return withScanDeadline(SCAN_BUDGET_MS, () => gateInner(rawAction, opts));
}
async function gateInner(rawAction, opts = {}, precomputed = null) { // precomputed: CLI batch reuses its egress pre-evaluate snapshot+verdict (round46 C4 double-scan)
  // Typo'd option (polciy, maxSpendUsdPerHou) must not silently fall back
  // to defaults — that is how a spend cap quietly becomes unlimited.
  let optsBad = false;
  try { optsBad = opts != null && (typeof opts !== "object" || Reflect.ownKeys(opts).some((k) => typeof k !== "string" || !GATE_OPTS.has(k))); } // round45: Symbol/non-enumerable unknown options were invisible to Object.keys
  catch { return { decision: "deny", reasons: ["gate options could not be inspected (fail-closed)"], codes: ["MALFORMED_CONFIG"] }; }
  if (optsBad) {
    try { await opts.log?.append({ agentDid: opts.identity?.agentDid, action: { type: "unknown" }, decision: "deny", reasons: ["unknown gate option (config fail-closed)"] }); } catch {}
    return { decision: "deny", reasons: ["unknown gate option (config fail-closed: check for typos)"], codes: ["MALFORMED_CONFIG"] };
  }
  let policy = DEFAULT_POLICY, shadowPolicy = null, log, identity;
  try { ({ policy = DEFAULT_POLICY, shadowPolicy = null, log, identity } = opts ?? {}); }
  catch { return { decision: "deny", reasons: ["gate options could not be read (fail-closed)"], codes: ["MALFORMED_CONFIG"] }; } // throwing option getter must not reject past the gate
  if ((identity != null && (typeof identity !== "object" || Array.isArray(identity)))
      || (shadowPolicy != null && (typeof shadowPolicy !== "object" || Array.isArray(shadowPolicy))))
    return { decision: "deny", reasons: ["identity/shadowPolicy must be objects (config fail-closed)"], codes: ["MALFORMED_CONFIG"] };
  let action;
  try { action = precomputed?.snap ?? snapshotAction(rawAction); } // one frozen copy decides + logs
  catch { // hostile Proxy traps etc.: never throw at the caller, never allow
    try { await log.append({ agentDid: identity?.agentDid, action: { type: "unknown" }, decision: "deny", reasons: ["action could not be snapshotted (fail-closed)"] }); } catch {}
    return { decision: "deny", reasons: ["action could not be snapshotted (fail-closed)"], codes: ["SNAPSHOT_ERROR"] };
  }
  let verdict;
  let shadow = null;
  try {
    if (shadowPolicy) {
      const r = evaluateShadow(action, policy, shadowPolicy);
      verdict = { decision: r.decision, reasons: r.reasons, codes: r.codes };
      shadow = { decision: r.shadow.decision, wouldChange: r.wouldChange, wouldLoosen: r.wouldLoosen };
    } else verdict = precomputed?.verdict ?? evaluate(action, policy);
  } catch {
    verdict = { decision: "require_approval", reasons: ["evaluation error (fail-closed)"], codes: ["EVAL_ERROR"] };
  }
  try {
    // Await: an async log adapter must complete (or fail) BEFORE any
    // allow is returned — a pending Promise is not an audit entry.
    const entry = await log.append({
      agentDid: identity?.agentDid,
      action: action && typeof action === "object" && !Array.isArray(action) ? action : { type: "unknown" },
      decision: verdict.decision,
      reasons: verdict.reasons,
    });
    if (!entry || entry.seq < 0 || !Number.isSafeInteger(entry.seq) || !/^[0-9a-f]{64}$/.test(entry.hash || ""))
      throw new Error("audit append did not return a committed entry");
    return verdictOut(verdict, { ...(shadow ? { shadow } : {}), seq: entry.seq, hash: entry.hash, snapshotDigest: snapshotDigestOf(action) });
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
// Egress byte estimate of a snapshotted action: string/key bytes that
// would leave the process if executed. Shared (DAG) subtrees count
// once (underestimate, documented); counting stops past the cap.
export function egressBytesOf(snap, cap = Infinity) {
  let total = 0, nodes = 0;
  // Shared subtrees count per occurrence (JSON expands them): counting
  // once let 900 shared 50-char notes egress 55KB counted as 85 bytes.
  // Node budget + cap early-stop bound the walk.
  const walk = (v) => {
    if (total > cap || ++nodes > 12000) { if (nodes > 12000) total = Math.max(total, cap + 1); return; }
    if (typeof v === "string") {
      total += Buffer.byteLength(v, "utf8") + 3; // quotes + separator
      if (total <= cap && /[\x00-\x1f"\\\ud800-\udfff]/.test(v))
        for (let i = 0; i < v.length; i++) { const c = v.charCodeAt(i);
          if (c < 0x20) total += 5;
          else if (v[i] === '"' || v[i] === "\\") total += 1;
          else if (c >= 0xd800 && c <= 0xdbff && !(v.charCodeAt(i + 1) >= 0xdc00 && v.charCodeAt(i + 1) <= 0xdfff)) total += 5; // lone surrogate: JSON \ud800 = 6 chars, counted 3 as utf8 replacement
          else if (c >= 0xdc00 && c <= 0xdfff && !(v.charCodeAt(i - 1) >= 0xd800 && v.charCodeAt(i - 1) <= 0xdbff)) total += 5;
          if (total > cap) break; }
      return;
    }
    // Numbers/booleans/null egress too: 1000-number arrays are ~7KB of
    // JSON that used to count as ~37 bytes (key names only).
    if (typeof v === "number") { total += String(v).length + 1; return; }
    if (typeof v === "boolean") { total += v ? 5 : 6; return; }
    if (v === null || v === undefined) { total += 5; return; } // sparse holes egress as null
    if (typeof v === "bigint") { total += String(v).length + 1; return; }
    if (v instanceof Date) { total += 27; return; } // ISO string egress
    if (!v || typeof v !== "object") return;
    if (Array.isArray(v)) { total += 2; for (const x of v) walk(x); return; }
    total += 2; for (const k of Object.keys(v)) { walk(k); total += 1; walk(v[k]); if (total > cap) return; } // keys escape like values
  };
  try { walk(snap); } catch { return Infinity; }
  return total;
}

export function createGate(opts = {}) {
  if (!opts || typeof opts !== "object") throw new TypeError("createGate opts must be an object (config fail-closed)");
  for (const k of Reflect.ownKeys(opts))
    if (typeof k !== "string" || !CREATE_GATE_OPTS.has(k)) throw new TypeError(`unknown createGate option '${String(k).slice(0, 64)}' (config fail-closed: typo'd caps must not vanish)`);
  const gateOpts = { ...opts }; // capture once: flipping getters must not swap policy/log mid-flight
  if (!gateOpts.log || typeof gateOpts.log.append !== "function")
    throw new TypeError("createGate requires log with append() (config fail-closed: unlogged actions do not run)");
  if (gateOpts.identity != null && (typeof gateOpts.identity !== "object" || Array.isArray(gateOpts.identity)))
    throw new TypeError("identity must be an object (config fail-closed)");
  for (const k of ["policy", "shadowPolicy"])
    if (gateOpts[k] != null && (typeof gateOpts[k] !== "object" || Array.isArray(gateOpts[k])))
      throw new TypeError(`${k} must be an object (config fail-closed)`);
  if (gateOpts.identity) gateOpts.identity = snapshotAction(gateOpts.identity); // snapshot first: validate the copy that will be used
  if (gateOpts.identity != null && gateOpts.identity.agentDid != null
      && (typeof gateOpts.identity.agentDid !== "string" || !gateOpts.identity.agentDid.trim()))
    throw new TypeError("identity.agentDid must be a non-empty string (config fail-closed)");
  // Snapshot policy/identity at construction: mutating the caller's
  // policy object afterwards (allowedHosts.push(...)) must not widen a
  // live gate. Reconfigure by creating a new gate, deliberately.
  if (gateOpts.policy) gateOpts.policy = preservePolicySnapshot(gateOpts.policy);
  if (gateOpts.shadowPolicy) gateOpts.shadowPolicy = preservePolicySnapshot(gateOpts.shadowPolicy);
  const injectedNow = gateOpts.now;
  const { maxActionsPerMinute = 60, maxSpendUsdPerHour = null, maxEgressBytesPerMinute = 262_144 } = gateOpts;
  // Default clock is MONOTONIC (performance.now anchored to the wall
  // clock at construction): a wall-clock jump forward must not prune
  // the velocity/spend windows empty and reset the caps, and a jump
  // backward must not freeze them. Only durations matter here. An
  // injected now() is used as-is (tests drive it deterministically).
  const baseWall = Date.now(), baseMono = performance.now();
  const nowRaw = injectedNow ?? (() => baseWall + (performance.now() - baseMono));
  const now = () => { try { const t = nowRaw(); return Number.isFinite(t) ? t : NaN; } catch { return NaN; } }; // Infinity/throwing clock must not prune caps away or throw through callers (round41)
  // Explicit 0 is honored (hold everything / any spend); garbage config
  // throws instead of silently disabling the cap it was meant to set.
  // maxActionsPerMinute is a count: fractional values throw rather than
  // rounding in a direction the operator did not choose (0.5/min is a
  // config error, not 0 or 1). Money caps may be fractional dollars.
  const cap = (v, name) => {
    if (typeof v !== "number" || !Number.isFinite(v) || v < 0)
      throw new TypeError(`${name} must be a finite non-negative number (config fail-closed)`);
    return v;
  };
  const perMin = cap(maxActionsPerMinute, "maxActionsPerMinute");
  if (!Number.isInteger(perMin)) throw new TypeError("maxActionsPerMinute must be an integer count (config fail-closed: fractional caps are not rounded)");
  const spendCap = maxSpendUsdPerHour == null ? null : cap(maxSpendUsdPerHour, "maxSpendUsdPerHour");
  // Byte-velocity dimension (default 256KB/min, null disables): the
  // action-count cap alone let 60 x 60KB queries exfil 3.6MB/min in
  // chunks. Counted on ALLOWED actions (held actions never egress),
  // reserved synchronously before the audit await like spend.
  const egressCap = maxEgressBytesPerMinute == null ? null : cap(maxEgressBytesPerMinute, "maxEgressBytesPerMinute");
  if (egressCap != null && !Number.isInteger(egressCap)) throw new TypeError("maxEgressBytesPerMinute must be an integer byte count (config fail-closed)");
  if (typeof nowRaw !== "function") throw new TypeError("now must be a function (config fail-closed)");
  // Rolling windows with head pointers + running totals: prune/record are
  // amortized O(1), not O(n) scans/splices per call (20000 recordSpend
  // calls were quadratic). Pending reservations live in a Map; commit
  // moves them into the spend queue stamped at commit time.
  // Pending expiry: a reservation must outlive the longest approval it
  // can back (ApprovalStore ttl caps at 24h + 5min clock skew), or an
  // approval granted at hour 23 would double-spend against a budget
  // that forgot the reservation (Round-4 lesson). It therefore expires
  // only after 24h10m — never inside an approval's lifetime — but it
  // DOES expire: an abandoned reservation must not pin the budget
  // forever. Reserve at approval-request time for the guarantee.
  const PENDING_TTL_MS = 24 * 3_600_000 + 600_000;
  const stamps = []; let stampHead = 0;
  const egressQueue = []; let egressHead = 0, egressTotal = 0;
  const spendQueue = []; let spendHead = 0, spendTotal = 0, pendingTotal = 0;
  const pendingSpends = new Map();
  let velocitySuppressed = 0, denySuppressed = 0, spendSuppressed = 0, egressSuppressed = 0, lastPendingFullPrune = 0;
  const stampCount = () => stamps.length - stampHead;
  const prunePending = (t) => {
    if (!Number.isFinite(t)) return;
    for (const [id, e] of pendingSpends) {
      if (t <= e.t + PENDING_TTL_MS) break; // insertion order ~ reserve order
      pendingSpends.delete(id); pendingTotal -= e.amt;
    }
    if (t - lastPendingFullPrune > 60_000) { // rollback-inserted entries can sit out of order
      lastPendingFullPrune = t;
      for (const [id, e] of pendingSpends)
        if (t > e.t + PENDING_TTL_MS) { pendingSpends.delete(id); pendingTotal -= e.amt; }
    }
  };
  const prune = (t) => {
    prunePending(t);
    while (stampHead < stamps.length && stamps[stampHead].t <= t - 60_000) stampHead++;
    if (stampHead > 1024 && stampHead * 2 > stamps.length) { stamps.splice(0, stampHead); stampHead = 0; }
    while (spendHead < spendQueue.length && spendQueue[spendHead].t <= t - 3_600_000) {
      spendTotal -= spendQueue[spendHead].amt; spendQueue[spendHead].dead = true; spendHead++;
    }
    if (spendHead > 1024 && spendHead * 2 > spendQueue.length) { spendQueue.splice(0, spendHead); spendHead = 0; }
    while (egressHead < egressQueue.length && egressQueue[egressHead].t <= t - 60_000) {
      egressTotal -= egressQueue[egressHead].bytes; egressHead++;
    }
    if (egressHead > 1024 && egressHead * 2 > egressQueue.length) { egressQueue.splice(0, egressHead); egressHead = 0; }
    if (!Number.isFinite(spendTotal)) spendTotal = 1e15;
    if (!Number.isFinite(pendingTotal) || pendingTotal < 0) pendingTotal = [...pendingSpends.values()].reduce((a,e)=>a+e.amt,0);
    if (spendTotal < 0) spendTotal = 0; // defense: totals never negative
    if (egressTotal < 0) egressTotal = 0;
  };
  const totalSpent = () => spendTotal + pendingTotal;
  // Ordered insertion: a clock rollback must not park a fresh entry
  // behind a future-dated head, where head-pointer prune can never
  // reach it (expired spend kept counting / cap false-positives).
  const insertSorted = (queue, head, entry) => {
    // Binary search (round37): clock-rollback floods made the linear
    // tail scan O(n^2) in JS; splice memmove is native.
    let lo = head, hi = queue.length;
    while (lo < hi) { const mid = (lo + hi) >> 1;
      if (queue[mid].t <= entry.t) lo = mid + 1; else hi = mid; }
    queue.splice(lo, 0, entry);
  };
  // Round-37 recordSpend queue cap: past 4096 live entries, recorded
  // spend merges into per-minute buckets (total unchanged; bucket
  // stamped at minute end, so expiry overcounts by <60s — the safe
  // direction). Gate/reserve entries are never merged (rollback and
  // restamp hold object references to them).
  const spendBuckets = new Map();
  const recordSpendEntry = (t, amtRaw) => {
    const amt = Math.min(amtRaw, 1e15); // round42: saturate, Infinity total can never prune back
    if (spendQueue.length - spendHead > 4096) {
      const bucket = Math.floor(t / 60_000);
      const existing = spendBuckets.get(bucket);
      if (existing && !existing.dead) { existing.amt += amt; spendTotal += amt; return; }
      const entry = { t: (bucket + 1) * 60_000 - 1, amt, merged: true };
      spendBuckets.set(bucket, entry);
      if (spendBuckets.size > 8192) for (const [b, e] of spendBuckets) if (e.dead) spendBuckets.delete(b);
      insertSorted(spendQueue, spendHead, entry); spendTotal += amt; return;
    }
    insertSorted(spendQueue, spendHead, { t, amt }); spendTotal += amt;
  };
  const gateInnerFn = async (rawAction) => {
      const t = now();
      if (!Number.isFinite(t)) {
        try { await gateOpts.log.append({ agentDid: gateOpts.identity?.agentDid, action: { type: "unknown" }, decision: "deny", reasons: ["clock returned non-finite time (fail-closed)"] }); } catch {}
        return { decision: "deny", reasons: ["clock returned non-finite time (fail-closed)"], codes: ["CLOCK_ERROR"] };
      }
      prune(t);
      if (stampCount() >= perMin && isDeniedAction(rawAction, gateOpts.policy ?? DEFAULT_POLICY)) {
        // Deny must not downgrade to an approvable velocity hold (round40).
        // Round-45 C2: deny flood past the cap appended per-hit
        // (disk-fill); audit-log the crossing only, count the rest.
        denySuppressed++;
        if (denySuppressed === 1) {
          try { const entry = await gateOpts.log.append({ agentDid: gateOpts.identity?.agentDid,
            action: (() => { const a = snapshotAction(rawAction); return a && typeof a === "object" && !Array.isArray(a) ? a : { type: "unknown" }; })(),
            decision: "deny", reasons: ["action is on the deny list (velocity cap also exceeded)"] });
            if (!entry || !Number.isSafeInteger(entry.seq) || entry.seq < 0 || !/^[0-9a-f]{64}$/.test(entry.hash || "")) throw new Error("audit append uncommitted");
            return { decision: "deny", reasons: ["action is on the deny list (velocity cap also exceeded)"], codes: ["DENY_LIST", "VELOCITY_LIMIT"], seq: entry.seq, hash: entry.hash };
          } catch {
            // Round-46 C2: crossing audit failure must not claim
            // "audit-logged at crossing" forever — clear the counter
            // so the next hit retries the crossing append.
            denySuppressed = 0;
            return { decision: "deny", reasons: ["action is on the deny list (velocity cap also exceeded); audit log unavailable (fail-closed)"], codes: ["DENY_LIST", "VELOCITY_LIMIT", "AUDIT_UNAVAILABLE"] };
          }
        }
        return { decision: "deny", reasons: [`action is on the deny list (velocity cap also exceeded; ${denySuppressed} denied since crossing, audit-logged at crossing)`], codes: ["DENY_LIST", "VELOCITY_LIMIT"] };
      }
      if (stampCount() >= perMin) {
        // Held actions are audit-logged on cap crossing; a flood beyond
        // that is counted, not logged per-hit (logging the flood would
        // be the disk-fill DoS) and NOT pushed onto stamps (unbounded
        // array + shift() quadratic under flood / clock rollback).
        velocitySuppressed++;
        if (velocitySuppressed === 1) {
          try {
            const entry = await gateOpts.log.append({ agentDid: gateOpts.identity?.agentDid,
              action: (() => { const a = snapshotAction(rawAction); return a && typeof a === "object" && !Array.isArray(a) ? a : { type: "unknown" }; })(), decision: "require_approval",
              reasons: [`velocity cap: ${perMin} actions/minute exceeded (runaway-loop guard)`] });
            if (!entry || entry.seq < 0 || !Number.isSafeInteger(entry.seq) || !/^[0-9a-f]{64}$/.test(entry.hash || "")) throw new Error("audit append uncommitted");
            return { decision: "require_approval", reasons: [`velocity cap: ${perMin} actions/minute exceeded (runaway-loop guard)`], codes: ["VELOCITY_LIMIT"], seq: entry.seq, hash: entry.hash };
          } catch {
            velocitySuppressed = 0; // round46 C2: retry crossing on next hit, never claim logged
            return { decision: "deny", reasons: ["audit log unavailable (fail-closed: unlogged actions do not run)"], codes: ["AUDIT_UNAVAILABLE"] };
          }
        }
        return { decision: "require_approval", reasons: [`velocity cap: ${perMin} actions/minute exceeded (runaway-loop guard; ${velocitySuppressed} held since crossing, audit-logged at crossing)`], codes: ["VELOCITY_LIMIT"] };
      }
      velocitySuppressed = 0; denySuppressed = 0;
      const stampEntry = { t }; insertSorted(stamps, stampHead, stampEntry); // own entry: concurrent slow audits must each restamp THEMSELVES, not stamps[last]
      // Snapshot once: spend accounting must read the same frozen action
      // the gate decided on, never re-read getters on the raw object.
      let snap;
      try { snap = snapshotAction(rawAction); }
      catch {
        try { await gateOpts.log.append({ agentDid: gateOpts.identity?.agentDid, action: { type: "unknown" }, decision: "deny", reasons: ["action could not be snapshotted (fail-closed)"] }); } catch {}
        return { decision: "deny", reasons: ["action could not be snapshotted (fail-closed)"], codes: ["SNAPSHOT_ERROR"] };
      }
      // Decide + spend-check BEFORE logging, so the audit entry records
      // the FINAL decision (a spend-velocity hold must not be logged
      // as the allow it overrode).
      let verdict, shadow = null;
      try {
        if (gateOpts.shadowPolicy) {
          const r = evaluateShadow(snap, gateOpts.policy ?? DEFAULT_POLICY, gateOpts.shadowPolicy);
          verdict = { decision: r.decision, reasons: r.reasons, codes: r.codes };
          shadow = { decision: r.shadow.decision, wouldChange: r.wouldChange, wouldLoosen: r.wouldLoosen };
        } else verdict = evaluate(snap, gateOpts.policy ?? DEFAULT_POLICY);
      } catch { verdict = { decision: "require_approval", reasons: ["evaluation error (fail-closed)"], codes: ["EVAL_ERROR"] }; }
      let spendAmt = 0;
      if (verdict.decision === "allow" && spendCap != null) {
        spendAmt = spendAmountOf(snap);
        const spent = totalSpent();
        if (spendAmt > 0 && (spent + spendAmt > spendCap || spent >= spendCap))
          verdict = { decision: "require_approval", reasons: [`spend velocity cap: $${spent} + $${spendAmt} exceeds $${spendCap}/hour`], codes: ["SPEND_VELOCITY"] };
      }
      let egressEntry = null;
      if (verdict.decision === "allow" && egressCap != null) {
        const bytes = egressBytesOf(snap, egressCap);
        if (bytes > 0 && egressTotal + bytes > egressCap)
          verdict = { decision: "require_approval", reasons: [`egress velocity cap: ${egressTotal} + ${bytes} bytes exceeds ${egressCap} bytes/minute (chunked-exfil guard)`], codes: ["EGRESS_VELOCITY"] };
        else if (bytes > 0) { egressEntry = { t, bytes }; insertSorted(egressQueue, egressHead, egressEntry); egressTotal += bytes; }
      }
      // Round-46 C4: spend/egress velocity holds audit-log the
      // crossing only; a flood past the cap is counted, not appended
      // per-hit (same disk-fill guard as velocity/deny crossings).
      const holdKind = verdict.codes?.includes("SPEND_VELOCITY") ? "spend"
        : verdict.codes?.includes("EGRESS_VELOCITY") ? "egress" : null;
      if (holdKind === "spend") spendSuppressed++; // r47: alternating kinds do not re-cross
      else if (holdKind === "egress") egressSuppressed++;
      else { spendSuppressed = 0; egressSuppressed = 0; }
      const holdCount = holdKind === "spend" ? spendSuppressed : egressSuppressed;
      if (holdKind && holdCount > 1)
        return verdictOut({ ...verdict,
          reasons: [...verdict.reasons, `${holdKind} velocity hold (${holdCount} held since crossing, audit-logged at crossing)`] },
          { snapshotDigest: snapshotDigestOf(snap) });
      // Reserve the spend synchronously BEFORE awaiting the audit append:
      // concurrent gate() calls must see each other's spend, or all of
      // them pass the cap check during the await window.
      let spendEntry = null;
      if (verdict.decision === "allow" && spendCap != null && spendAmt > 0) { spendEntry = { t, amt: spendAmt }; insertSorted(spendQueue, spendHead, spendEntry); spendTotal += spendAmt; }
      let entry;
      try {
        entry = await gateOpts.log.append({ agentDid: gateOpts.identity?.agentDid, action: snap, decision: verdict.decision, reasons: verdict.reasons });
        if (!entry || entry.seq < 0 || !Number.isSafeInteger(entry.seq) || !/^[0-9a-f]{64}$/.test(entry.hash || "")) throw new Error("audit append uncommitted");
      } catch {
        // Cancel in place; prune reaps it at the head. If a concurrent
        // call already pruned it during the slow audit, its amount was
        // already subtracted — subtracting again drove totals negative
        // and let later spend/egress bust the cap.
        if (spendEntry) { if (spendQueue.indexOf(spendEntry) >= spendHead) spendTotal -= spendEntry.amt; spendEntry.amt = 0; }
        if (egressEntry) { if (egressQueue.indexOf(egressEntry) >= egressHead) egressTotal -= egressEntry.bytes; egressEntry.bytes = 0; }
        if (holdKind === "spend") spendSuppressed = 0; // round46 C2: retry crossing
        if (holdKind === "egress") egressSuppressed = 0;
        return { decision: "deny", reasons: ["audit log unavailable (fail-closed: unlogged actions do not run)"], codes: ["AUDIT_UNAVAILABLE"] };
      }
      { const done = now(); if (Number.isFinite(done)) { // slow audit must not age the reservation out of its window
          // Restamp AND requeue at the tail: leaving the entry at the head
          // with a fresh t blocks head-pointer pruning of every later,
          // already-expired entry behind it (velocity false positives).
          const restamp = (queue, head, entry, windowMs, onRevive) => {
            const i = queue.indexOf(entry);
            if (i < 0) return head;
            if (i < head) { // already pruned during the slow audit: splice OUT of the dead head region and requeue live, or prune can never subtract it again (permanent total leak)
              queue.splice(i, 1); head--;
              // Prune already subtracted this entry, so requeueing it
              // live MUST re-add unconditionally: gating on
              // entry.t <= done-window let a clock rollback (done
              // back near entry.t) skip the revive, and the later
              // prune subtracted a second time — negative totals,
              // cap bypassed.
              onRevive();
              entry.t = Math.max(entry.t, done);
              let j = queue.length;
              while (j > head && queue[j - 1].t > entry.t) j--;
              queue.splice(j, 0, entry);
              return head;
            }
            queue.splice(i, 1);
            entry.t = Math.max(entry.t, done);
            let j = queue.length;
            while (j > head && queue[j - 1].t > entry.t) j--; // keep t-order under clock rollback
            queue.splice(j, 0, entry);
            return head;
          };
          if (spendEntry) spendHead = restamp(spendQueue, spendHead, spendEntry, 3_600_000, () => { spendTotal += spendEntry.amt; });
          if (egressEntry) egressHead = restamp(egressQueue, egressHead, egressEntry, 60_000, () => { egressTotal += egressEntry.bytes; });
          // Own stamp pruned during slow audit: restamp requeues it
          // live in t-order (a bare push parked it behind future
          // stamps where head-prune could not reach it in order).
          stampHead = restamp(stamps, stampHead, stampEntry, 60_000, () => {}); } }
      return verdictOut(verdict, { ...(shadow ? { shadow } : {}), seq: entry.seq, hash: entry.hash, snapshotDigest: snapshotDigestOf(snap) });
  };
  const gateObj = {
    gate(rawAction) { // round38 total deadline across evaluate+audit+redact (closure, destructuring-safe)
      return withScanDeadline(SCAN_BUDGET_MS, () => gateInnerFn(rawAction));
    },
    // Pending-approval budget reservation: without it, N held actions can
    // each look affordable, then all be approved at once and blow the cap.
    // reserveSpend() at approval-request time (counts toward the cap
    // immediately), commitSpend(id) after execution, releaseSpend(id) on
    // rejection/expiry. Reservations expire after 24h10m (past the
    // maximum approval TTL + skew, so a live approval's budget can
    // never be forgotten first; abandoned reservations do not pin the
    // budget forever).
    reserveSpend(action) {
      const t = now(); if (!Number.isFinite(t)) return { ok: false, id: null, amt: 0, why: "clock non-finite (fail-closed)" }; prune(t);
      // Round-41: snapshot ONCE like recordSpend (round40) — measuring
      // the caller's mutable object let a getter reserve $1 and present
      // $1000 to approval/executor. Execute returned `action`.
      let snap; try { snap = snapshotAction(action); }
      catch { return { ok: false, id: null, amt: Infinity, why: "action could not be snapshotted (fail-closed)" }; }
      const amt = spendAmountOf(snap);
      const bound = { action: snap, snapshotDigest: snapshotDigestOf(snap) };
      if (!(amt > 0) || !Number.isFinite(amt))
        return { ok: amt === 0, id: null, amt, why: amt === 0 ? "no spend" : "spend amount unknown/non-USD (fail-closed)", ...bound };
      const spent = totalSpent();
      if (spendCap != null && (spent + amt > spendCap || (amt > 0 && spent >= spendCap) || (amt > 0 && spent + amt <= spent)))
        return { ok: false, id: null, amt, why: `spend cap: $${spent} (incl. pending) + $${amt} exceeds $${spendCap}/hour`, ...bound };
      if (pendingSpends.size >= 10000)
        return { ok: false, id: null, amt, why: "too many pending spend reservations (fail-closed)", ...bound };
      const id = "rsv-" + randomBytes(16).toString("hex");
      pendingSpends.set(id, { t, amt: Math.min(amt, 1e15) });
      pendingTotal += Math.min(amt, 1e15);
      return { ok: true, id, amt, ...bound };
    },
    commitSpend(id) {
      const t = now(); if (!Number.isFinite(t)) return { ok: false, why: "clock non-finite (fail-closed)" };
      prunePending(t);
      const e = pendingSpends.get(id);
      if (!e) return { ok: false, why: "unknown or expired spend reservation" };
      pendingSpends.delete(id); pendingTotal -= e.amt;
      // The spend executes NOW: stamp at commit so a reservation made
      // >1h ago (or at minute 59) cannot fall out of the rolling window
      // the moment it is committed. Round-38: route through
      // recordSpendEntry so commit floods merge into per-minute
      // buckets past 4096 live entries like recordSpend (commit
      // entries hold no external references; total exact, bucket
      // expiry overcounts <60s).
      recordSpendEntry(t, e.amt);
      return { ok: true, amt: e.amt };
    },
    releaseSpend(id) {
      const t = now(); if (!Number.isFinite(t)) return { ok: false, why: "clock non-finite (fail-closed)" };
      prunePending(t);
      const e = pendingSpends.get(id);
      if (!e) return { ok: false, why: "unknown or expired spend reservation" };
      pendingSpends.delete(id); pendingTotal -= e.amt;
      return { ok: true };
    },
    // Approved spend executes outside gate(), so it would dodge the
    // hourly cap: call this after an approval commit that spent money
    // (prefer reserveSpend/commitSpend so pending approvals count too).
    // Returns ok:false + overCap when the recorded spend busts the cap —
    // the money already moved, so it is recorded truthfully, never hidden.
    recordSpend(action) {
      // Read the clock ONCE and validate it: a second read returning NaN
      // used to stamp the spend entry NaN, poisoning every later prune
      // comparison and the running total's window accounting.
      const t = now();
      if (!Number.isFinite(t)) return { ok: false, overCap: true, actionsLastMinute: stampCount(), spendLastHourUsd: 0, velocitySuppressed };
      // round40: snapshot ONCE and hand back the frozen copy — measuring
      // the caller's mutable object let a getter report $1 here and
      // $1000 to the executor. Execute returned `action`, not the raw.
      let snap; try { snap = snapshotAction(action); }
      catch { return { ok: false, overCap: true, actionsLastMinute: stampCount(), spendLastHourUsd: totalSpent(), velocitySuppressed }; } // hostile Proxy: fail closed as value, never throw (round41)
      const amt = spendAmountOf(snap);
      if (amt > 0 && Number.isFinite(amt)) recordSpendEntry(t, amt);
      prune(t);
      const total = totalSpent();
      const overCap = !Number.isFinite(amt) || (spendCap != null && total > spendCap); // r47 unknown unit
      return { ok: !overCap && Number.isFinite(amt), overCap, actionsLastMinute: stampCount(), spendLastHourUsd: total, velocitySuppressed, action: snap, snapshotDigest: snapshotDigestOf(snap) };
    },
    stats() {
      const t = now(); prune(t);
      return { actionsLastMinute: stampCount(),
        // Committed spend in the rolling hour + live pending
        // reservations (pending can be up to 24h10m old — it is NOT
        // last-hour spend; pendingSpendLastHourUsd is the legacy name
        // for pendingSpendUsd, kept for compatibility).
        spendLastHourUsd: totalSpent(),
        committedSpendLastHourUsd: spendTotal,
        pendingSpendUsd: pendingTotal,
        pendingSpendLastHourUsd: pendingTotal,
        egressBytesLastMinute: egressTotal,
        velocitySuppressed, denySuppressed };
    },
  };
  return gateObj;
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
  node src/gatekeeper.js -- '<json action>'     '--' ends flag parsing
  node src/gatekeeper.js --stdin [--json]       read JSONL actions from stdin (one per line; batch velocity+egress-byte caps apply within the batch)
  node src/gatekeeper.js --policy <file.json> '<json action>'  evaluate under a deployer policy file (full policy object)
  node src/gatekeeper.js --verify [audit.jsonl] verify the audit chain
  node src/gatekeeper.js --analytics [file]     traction-proof export
  node src/gatekeeper.js --recover [file]       truncate a crash-interrupted final audit line (backs up first)
  --json                                        machine-readable verdicts (one JSON per line)
Exit codes: 0 = all allow, 3 = some require approval, 4 = some deny / verify or recover failed, 2 = usage/input/output error
Env: GATEKEEPER_AUDIT (log path), GATEKEEPER_AUDIT_HMAC_KEY, GATEKEEPER_POLICY (policy file path), GATEKEEPER_MAX_ACTIONS_PER_MINUTE, GATEKEEPER_MAX_EGRESS_BYTES_PER_MINUTE, T3N_API_KEY, AGENT_DID
Policy file: trusted deployer configuration (full policy, may loosen or tighten vs defaults) — never let the agent write it. Batch caps count within one CLI process only; they do not accumulate across processes (use createGate() in a long-lived process for that).`;
let _stdoutFailed = false;
process.stdout.on("error", () => { _stdoutFailed = true; }); // EPIPE/full disk must not exit 0
const out = (line) => { try { process.stdout.write(line + "\n"); } catch { _stdoutFailed = true; } };
async function main() {
  const argv = process.argv.slice(2);
  const clean = (x) => String(x).replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g, " ").slice(0, 128);
  // Flag parsing: '--' ends flags, duplicate flags are a usage error
  // (a repeated --json/--demo is a script bug, not a request to guess),
  // --help takes no extra arguments.
  let jsonOut = false, afterDashDash = false, duplicate = null, policyPath = null, policyMissingValue = false;
  const positional = [], seenFlags = new Set();
  for (let ai = 0; ai < argv.length; ai++) {
    const a = argv[ai];
    if (afterDashDash) { positional.push({ v: a, literal: true }); continue; }
    if (a === "--") { afterDashDash = true; continue; }
    if (a === "--policy") {
      if (policyPath !== null) duplicate = a;
      if (ai + 1 >= argv.length) policyMissingValue = true;
      else policyPath = argv[++ai];
      continue;
    }
    if (["--json", "--demo", "--verify", "--analytics", "--stdin", "--recover", "--help", "-h"].includes(a)) {
      if (seenFlags.has(a)) duplicate = a;
      seenFlags.add(a);
      if (a === "--json") jsonOut = true; else positional.push({ v: a, literal: false });
    } else positional.push({ v: a, literal: false });
  }
  if (duplicate) { console.error(`[gatekeeper] duplicate flag ${clean(duplicate)}\n${USAGE}`); return 2; }
  if (policyMissingValue) { console.error("[gatekeeper] --policy requires a file path argument\n" + USAGE); return 2; }
  const [first, second, ...rest] = positional;
  const arg = first?.v, file = second?.v, extra = rest.map((x) => x.v);
  if (!first?.literal && (arg === "--help" || arg === "-h")) {
    if (file !== undefined || extra.length || jsonOut || policyPath !== null) { console.error("[gatekeeper] --help takes no extra arguments\n" + USAGE); return 2; }
    out(USAGE); return 0;
  }
  if (!arg) { console.error(USAGE); return 2; }
  const mode = !first.literal && ["--demo", "--verify", "--analytics", "--stdin", "--recover"].includes(arg) ? arg : null;
  if (!mode && !first.literal && arg.startsWith("--")) {
    console.error(`[gatekeeper] unknown flag ${clean(arg)}\n${USAGE}`); return 2;
  }
  const fileMode = mode === "--verify" || mode === "--analytics" || mode === "--recover";
  for (const capName of ["GATEKEEPER_MAX_ACTIONS_PER_MINUTE", "GATEKEEPER_MAX_EGRESS_BYTES_PER_MINUTE"]) {
    const rawCap = process.env[capName];
    if (rawCap !== undefined && (!/^\d+$/.test(rawCap) || !Number.isSafeInteger(Number(rawCap)))) {
      console.error("[gatekeeper] " + capName + " must be a non-negative integer (validate whenever set, any mode)");
      return 2;
    }
  }
  if (fileMode && jsonOut) { console.error("[gatekeeper] --json does not apply to --verify/--analytics/--recover (output is already JSON)"); return 2; }
  if (mode === "--demo" && policyPath !== null) { console.error("[gatekeeper] --policy does not apply to --demo (demo policy is fixed)"); return 2; }
  if (extra.length || (!fileMode && file !== undefined) || (file && second && !second.literal && file.startsWith("--"))) {
    console.error("[gatekeeper] unexpected extra arguments (refusing to guess; audit path is GATEKEEPER_AUDIT or the verify/analytics/recover file argument)\n" + USAGE);
    return 2;
  }
  // GATEKEEPER_AUDIT="" must not silently mean ./audit.jsonl in cwd.
  if (!(fileMode && file) && process.env.GATEKEEPER_AUDIT !== undefined && !process.env.GATEKEEPER_AUDIT.trim()) {
    console.error("[gatekeeper] GATEKEEPER_AUDIT is set but empty (refusing to fall back to ./audit.jsonl; unset it or give a path)");
    return 2;
  }
  const auditPath = fileMode && file ? file : AUDIT_PATH;
  if (fileMode && (!existsSync(auditPath) || (await import("node:fs")).statSync(auditPath).size === 0)) {
    console.error("[gatekeeper] audit file missing or empty (refusing to report an empty log as valid)");
    return 2;
  }
  // Parse/validate input BEFORE loading the log or authenticating:
  // malformed input must fail fast without network/auth side effects.
  let actions = null;
  // Round-51 Windows input differentials: PowerShell 5.1 pipes and
  // Notepad-saved policy files are UTF-16LE with BOM (UTF-16BE also
  // seen); decoding them as UTF-8 exit-2'd every action. Decode by
  // BOM only — unmarked input stays UTF-8, and the decoded text goes
  // through the same strict parseActionJson guards.
  const decodeTextBuffer = (buf) => {
    if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) return buf.subarray(2).toString("utf16le");
    if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) return Buffer.from(buf.subarray(2)).swap16().toString("utf16le");
    return buf.toString("utf8");
  };
  if (mode === "--demo") actions = DEMO_ACTIONS;
  else if (mode === "--stdin") {
    const { text, oversized } = await new Promise((res) => { const chunks = []; let bytes = 0, over = false;
      process.stdin.on("data", (c) => { if (over) return; bytes += c.length; // 5MB means bytes, not UTF-16 code units
        if (bytes > 5_000_000) { over = true; chunks.length = 0; process.stdin.destroy(); } else chunks.push(c); });
      const done = () => res({ text: decodeTextBuffer(Buffer.concat(chunks)), oversized: over });
      process.stdin.on("end", done); process.stdin.on("close", done); });
    // Oversized input is rejected as a whole: never gate (or audit) the
    // complete-looking prefix that arrived before the limit tripped.
    if (oversized) { console.error("[gatekeeper] stdin input exceeds 5MB limit (rejected whole, nothing gated)"); return 2; }
    actions = [];
    { const lines = text.replace(/^\uFEFF/, "").split("\n").filter((l) => l.trim());
      // Round-38 batch parse bound: lines past the velocity cap + the
      // 1000-line suppression-print window are counted, never gated or
      // printed — parsing all 5MB first was pure flood amplification.
      // They are kept as unparsed placeholders so the batch count /
      // suppressed total stays exact. Boundary: malformed JSON in the
      // counted-only tail no longer fails the batch (it is never
      // gated); malformed JSON within the parsed window still exit 2
      // before anything is gated. A garbage cap env falls back to the
      // default window here; the strict cap validation below still
      // exit-2s before any gating.
      const rawCap = process.env.GATEKEEPER_MAX_ACTIONS_PER_MINUTE;
      const capN = rawCap !== undefined && /^\d+$/.test(rawCap) && Number.isSafeInteger(Number(rawCap))
        ? Number(rawCap) : 60;
      const parseLimit = capN + 1001;
      for (let i = 0; i < lines.length; i++) {
        if (i >= parseLimit) { actions.push({ __gatekeeper_unparsed_line: true }); continue; }
        try { actions.push(parseActionJson(lines[i].replace(/^\uFEFF/, ""))); }
        catch { console.error("[gatekeeper] invalid JSON line (input not echoed)"); return 2; }
      } }
    if (!actions.length) { console.error("[gatekeeper] no actions on stdin"); return 2; }
  } else if (!fileMode) {
    try { actions = [parseActionJson(arg.replace(/^\uFEFF/, ""))]; }
    catch { console.error("[gatekeeper] invalid JSON action (input not echoed)\n" + USAGE); return 2; }
  }
  // Deployer policy file (--policy / GATEKEEPER_POLICY): a FULL policy
  // object replacing the defaults. This is trusted local configuration
  // (it may loosen, e.g. allowedHosts) — the agent must never be able
  // to write this file, or it writes its own permission slip. Malformed
  // policy is a usage error (exit 2), never a silent default.
  let cliPolicy = null;
  const policySource = policyPath ?? (process.env.GATEKEEPER_POLICY !== undefined ? process.env.GATEKEEPER_POLICY : null);
  if (policySource !== null) {
    if (fileMode) { console.error("[gatekeeper] --policy/GATEKEEPER_POLICY does not apply to --verify/--analytics/--recover"); return 2; }
    if (mode === "--demo") { console.error("[gatekeeper] --policy/GATEKEEPER_POLICY does not apply to --demo (demo policy is fixed)"); return 2; }
    if (!String(policySource).trim()) { console.error("[gatekeeper] GATEKEEPER_POLICY is set but empty (unset it or give a path)"); return 2; }
    try {
      const fs = await import("node:fs");
      const lst = fs.lstatSync(policySource);
      if (lst.isSymbolicLink() || !lst.isFile() || lst.size > 1_048_576)
        throw new Error("policy path is not a regular file <=1MB");
      cliPolicy = parseActionJson(decodeTextBuffer(fs.readFileSync(policySource)));
    } catch { console.error("[gatekeeper] policy file unreadable, not a regular file <=1MB, or invalid JSON (refusing to fall back to defaults)"); return 2; }
    const bad = (why) => { console.error("[gatekeeper] malformed policy file: " + why + " (exit 2, refusing to guess)"); };
    if (!cliPolicy || typeof cliPolicy !== "object" || Array.isArray(cliPolicy)) { bad("top level must be an object"); return 2; }
    for (const k of Object.keys(cliPolicy))
      if (!POLICY_KEYS.has(k)) { bad(`unknown policy key '${clean(k)}'`); return 2; }
    if (!Array.isArray(cliPolicy.allowActions) || cliPolicy.allowActions.some((x) => typeof x !== "string")) { bad("allowActions must be an array of strings"); return 2; }
    for (const k of ["denyActions","approvalActions","approvalDataClasses","allowedFields"])
      if (cliPolicy[k] !== undefined && (!Array.isArray(cliPolicy[k]) || cliPolicy[k].some((x) => typeof x !== "string"))) { bad(`${k} must be an array of strings`); return 2; }
    if (cliPolicy.maxAutoAmountUsd !== undefined && (!Number.isFinite(cliPolicy.maxAutoAmountUsd) || cliPolicy.maxAutoAmountUsd < 0)) { bad("maxAutoAmountUsd must be a finite non-negative number"); return 2; }
    if (cliPolicy.maxPayloadBytes !== undefined && (!Number.isInteger(cliPolicy.maxPayloadBytes) || cliPolicy.maxPayloadBytes <= 0)) { bad("maxPayloadBytes must be a positive integer"); return 2; }
    if (cliPolicy.allowedHosts !== undefined && cliPolicy.allowedHosts !== null
        && (!Array.isArray(cliPolicy.allowedHosts) || cliPolicy.allowedHosts.length > 10000
            || cliPolicy.allowedHosts.some((h) => typeof h !== "string" || isMalformedAllowlistEntry(h) || isPrivateHost(h)))) { bad("allowedHosts must be null or <=10000 bare public host strings (no public suffixes/private hosts)"); return 2; }
    if (cliPolicy.redirectContract !== undefined && cliPolicy.redirectContract !== null && cliPolicy.redirectContract !== "regate-each-hop-v1") { bad("redirectContract must be \"regate-each-hop-v1\" or null"); return 2; }
  }
  let log;
  try { log = new AuditLog(auditPath); }
  catch (e) { console.error("[gatekeeper] audit log cannot be loaded: " + clean(e.message)); return 2; }
  if (mode === "--verify") { const v = log.verify(); out(JSON.stringify(v, null, 2)); return v.ok ? 0 : 4; }
  if (mode === "--analytics") { const a = log.analytics(); out(JSON.stringify(a, null, 2)); return a.chainValid ? 0 : 4; }
  if (mode === "--recover") {
    if (!log.corrupt?.incompleteTail) {
      console.error("[gatekeeper] recover refused (log is not a crash-interrupted tail; no backup made)");
      out(JSON.stringify({ ok: false, why: "not a crash-interrupted tail (no backup made)" }, null, 2));
      return 4;
    }
    // Operator crash recovery: back the file up first, then truncate
    // ONLY a partial final line whose complete prefix verifies.
    const fs = await import("node:fs");
    const { randomBytes } = await import("node:crypto");
    const backup = auditPath + ".bak-" + Date.now() + "-" + randomBytes(8).toString("hex");
    try { // O_EXCL + 0600 + fsync: a predictable name + copyFileSync
      // followed a pre-planted symlink and overwrote its target.
      const data = fs.readFileSync(auditPath);
      const fd = fs.openSync(backup, "wx", 0o600);
      try { fs.writeSync(fd, data); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
    }
    catch (e) { console.error("[gatekeeper] recover: backup failed, refusing to touch the log: " + clean(e.message)); return 2; }
    const r = log.recoverIncompleteTail();
    out(JSON.stringify({ ...r, backup }, null, 2));
    if (!r.ok) console.error("[gatekeeper] recover refused (log unchanged; backup at " + clean(backup) + "): " + clean(r.why));
    return r.ok ? 0 : 4;
  }

  // CLI evaluation must be side-effect free apart from the audit log:
  // authenticateOnly proves the key and reads the DID. bindIdentity()
  // would CREATE org/agent (spending credits, non-idempotent) on every
  // CLI run that lacked ORG_DID/AGENT_DID env — never from a read path.
  // Identity is reported explicitly in every JSON verdict: a configured
  // but failed authentication is offline+unauthenticated, never a
  // silent exit-0 impersonation; AGENT_DID is shape/length checked and
  // labelled self-reported when it overrides the authenticated DID.
  // The exit code stays the verdict code (pipelines depend on it).
  const batchCap = (name, dflt) => {
    const raw = process.env[name];
    if (raw === undefined) return dflt;
    if (!/^\d+$/.test(raw)) return null; // ""/0x10/1e2/+1 are config errors, not numbers (Number("")===0 silently capped everything)
    const n = Number(raw);
    return Number.isSafeInteger(n) ? n : null;
  };
  const batchMaxActions = batchCap("GATEKEEPER_MAX_ACTIONS_PER_MINUTE", 60);
  const batchMaxEgress = batchCap("GATEKEEPER_MAX_EGRESS_BYTES_PER_MINUTE", 262_144);
  if (batchMaxActions === null || batchMaxEgress === null) { // validate whenever set, any mode: a garbage cap the operator believes in must not be silently ignored
    console.error("[gatekeeper] GATEKEEPER_MAX_ACTIONS_PER_MINUTE/GATEKEEPER_MAX_EGRESS_BYTES_PER_MINUTE must be non-negative integers");
    return 2;
  }
  const agentDidEnv = process.env.AGENT_DID || "";
  const agentDidValid = agentDidEnv.length <= 256
    && /^did:[a-z0-9]+:[A-Za-z0-9._:%-]{1,220}$/.test(agentDidEnv);
  if (agentDidEnv && !agentDidValid)
    console.error("[gatekeeper] AGENT_DID env is not a plausible DID (shape/length); ignoring it");
  let identity;
  try {
    const a = await authenticateOnly();
    if (a.mode === "offline" || !a.tenantDid) {
      identity = { mode: "offline", agentDid: agentDidValid ? agentDidEnv : null,
        authenticated: false, source: agentDidValid ? "self-reported" : "none" };
    } else if (agentDidValid && agentDidEnv !== a.tenantDid) {
      identity = { mode: a.mode, agentDid: agentDidEnv, authenticated: true, source: "self-reported" };
      console.error("[gatekeeper] AGENT_DID overrides the authenticated tenant DID (self-reported, not proof of that agent)");
    } else {
      identity = { mode: a.mode, agentDid: a.tenantDid, authenticated: true, source: "authenticated" };
    }
  } catch {
    identity = { mode: "offline", agentDid: agentDidValid ? agentDidEnv : null,
      authenticated: false, source: agentDidValid ? "self-reported" : "none" };
    console.error("[gatekeeper] identity authentication FAILED (T3N_API_KEY configured but not proven); continuing offline/unauthenticated — decisions unchanged, DID attribution is NOT authenticated");
  }
  console.error(`[gatekeeper] identity mode: ${clean(identity.mode)} authenticated=${identity.authenticated} source=${identity.source}${identity.agentDid ? " " + clean(redact(identity.agentDid)) : ""}`);

  // Batch velocity (stdin): action-count + egress-byte caps WITHIN this
  // process/batch. Cross-process accumulation is createGate()'s job in
  // a long-lived process — a fresh CLI per action resets these counters
  // (documented, not hidden). Env overrides are deployer config.
  let worst = 0, batchCount = 0, batchBytes = 0, batchSuppressed = 0, batchUnprinted = 0, batchDenySuppressed = 0, batchVelocitySuppressed = 0, batchEgressSuppressed = 0; // round46 C2: egress/velocity crossings counted separately
  const snapOrUnknown = (a) => { try { const s2 = snapshotAction(a);
    return s2 && typeof s2 === "object" && !Array.isArray(s2) ? s2 : { type: "unknown" }; }
    catch { return { type: "unknown" }; } }; // round45 C7: non-object crossing action is VELOCITY, not AUDIT_UNAVAILABLE
  for (const action of actions) {
    let v, precomputed = null;
    if (mode === "--stdin") {
      batchCount++;
      // Past the caps, count only: snapshot+egress+print per suppressed
      // line amplified 4MB of stdin into 259MB of stdout.
      if (batchCount > batchMaxActions + 1000 || batchSuppressed > 1000) {
        batchSuppressed++; batchUnprinted++; worst = Math.max(worst, 3); continue;
      }
      // Round-45 C8: egress counts ALLOWED actions only (createGate
      // parity) — a denied large action must not top the cap for
      // later benign actions. Pre-evaluate; gate() verdict stands.
      const overCount = batchCount > batchMaxActions;
      let egressOver = false, egressCur = 0;
      if (!overCount) {
        // Round-46 C4: snapshot+evaluate ONCE; gateInner reuses the
        // verdict instead of re-snapshotting and re-scanning (the
        // double scan doubled crowd-field CLI time).
        try { const snap = snapshotAction(action);
          const pre = evaluate(snap, cliPolicy ?? DEFAULT_POLICY);
          precomputed = { snap, verdict: pre };
          if (pre?.decision === "allow") {
            egressCur = egressBytesOf(snap, batchMaxEgress);
            if (batchBytes + egressCur > batchMaxEgress) egressOver = true;
            else batchBytes += egressCur;
          }
        } catch { precomputed = null; }
      }
      if ((overCount || egressOver)
          && isDeniedAction(action, cliPolicy ?? DEFAULT_POLICY)) {
        // Deny must not downgrade to an approvable batch hold (round40).
        // Crossing-only audit like createGate (round45 C2).
        batchDenySuppressed++;
        if (batchDenySuppressed === 1) {
          try { const entry = await log.append({ agentDid: identity?.agentDid, action: snapOrUnknown(action),
            decision: "deny", reasons: ["action is on the deny list (batch cap also exceeded)"] });
            v = { decision: "deny", reasons: ["action is on the deny list (batch cap also exceeded)"], codes: ["DENY_LIST", "VELOCITY_LIMIT"], seq: entry.seq };
          } catch { batchDenySuppressed = 0; v = { decision: "deny", reasons: ["audit log unavailable (fail-closed)"], codes: ["AUDIT_UNAVAILABLE"] }; } // round46 C2 retry
        } else v = { decision: "deny", reasons: [`action is on the deny list (batch cap also exceeded; ${batchDenySuppressed} denied since crossing)`], codes: ["DENY_LIST", "VELOCITY_LIMIT"] };
      } else if (overCount || egressOver) {
        batchSuppressed++;
        // Round-46 C2: an egress crossing must not consume the
        // velocity crossing's audit slot (shared counter did).
        const kindCount = overCount ? ++batchVelocitySuppressed : ++batchEgressSuppressed;
        const reason = overCount
          ? `batch velocity cap: ${batchMaxActions} actions/minute exceeded within this CLI batch (cross-process counters do not accumulate; use createGate for that)`
          : `batch egress cap: ${batchBytes + egressCur} bytes exceeds ${batchMaxEgress} bytes/minute within this CLI batch (chunked-exfil guard)`;
        const code = overCount ? "VELOCITY_LIMIT" : "EGRESS_VELOCITY";
        if (kindCount === 1) { // audit-log the crossing; a flood is counted, not logged per-hit
          try {
            const entry = await log.append({ agentDid: identity?.agentDid, action: snapOrUnknown(action), decision: "require_approval", reasons: [reason] });
            if (!entry || !Number.isSafeInteger(entry.seq)) throw new Error("audit append uncommitted");
            v = { decision: "require_approval", reasons: [reason], codes: [code], seq: entry.seq };
          } catch {
            if (overCount) batchVelocitySuppressed = 0; else batchEgressSuppressed = 0; // round46 C2 retry
            v = { decision: "deny", reasons: ["audit log unavailable (fail-closed)"], codes: ["AUDIT_UNAVAILABLE"] };
          }
        } else v = { decision: "require_approval", reasons: [`${reason} (${kindCount} held since crossing)`], codes: [code] };
      }
    }
    if (!v) v = precomputed
      ? await withScanDeadline(SCAN_BUDGET_MS, () => gateInner(action, { log, identity, policy: cliPolicy ?? DEFAULT_POLICY }, precomputed))
      : await gate(action, { log, identity, policy: cliPolicy ?? (mode === "--demo" ? DEMO_POLICY : DEFAULT_POLICY) });
    if (v.decision === "deny") worst = Math.max(worst, 4);
    else if (v.decision === "require_approval") worst = Math.max(worst, 3);
    else if (v.decision !== "allow") worst = Math.max(worst, 4); // r50: unknown/mangled decision is never exit 0
    const type = clean(redact(String(action?.type ?? "unknown"))).slice(0, 64);
    if (jsonOut) out(JSON.stringify({ type, decision: v.decision, codes: v.codes, reasons: v.reasons, seq: v.seq ?? null,
      identity: identity.mode, authenticated: identity.authenticated, identitySource: identity.source, agentDid: identity.agentDid ? redact(identity.agentDid) : null }));
    else out(`${v.decision.toUpperCase().padEnd(17)} ${type} — ${v.reasons.join("; ")} (seq ${v.seq ?? "-"})`);
  }
  if (batchUnprinted) out(JSON.stringify({ suppressed: batchUnprinted, codes: ["VELOCITY_LIMIT"], note: "batch cap exceeded; further actions counted, not individually gated/printed" }));
  if (!jsonOut) out(JSON.stringify(log.analytics(), null, 2));
  return worst;
}

// Entry check must survive spaces/unicode in the install path (a raw
// `file://${argv[1]}` compare never matches %20-encoded URLs, so main()
// silently never ran and the CLI exited 0 — fail-open) and symlinked bins.
let _isMain = false;
try { _isMain = !!process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url)); } catch {}
if (_isMain) main()
  .then(async (code) => {
    await new Promise((res) => { try { process.stdout.write("", () => res()); } catch { _stdoutFailed = true; res(); } });
    process.exitCode = _stdoutFailed ? 2 : (code ?? 0); // verdict never reached the pipeline: not a success
  })
  .catch((e) => { console.error("[gatekeeper] fatal: " + String(e?.message ?? e).slice(0, 200)); process.exitCode = 2; });
