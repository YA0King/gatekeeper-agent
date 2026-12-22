// Human approval bound to the exact action digest: approving action A can
// never execute action B (TOCTOU / bait-and-switch), tokens are single-use
// and expire. The executor must call consume() with the action it will run.
// Optionally bind to an agent identity too, so a token issued for one agent
// cannot be spent by another claiming the same approval.
import { randomBytes } from "node:crypto";
import { actionDigest, digestEqual } from "./audit.js";
import { redact } from "./policy.js";

export class ApprovalStore {
  // opts: { ttlMs, clockSkewMs, reserveTtlMs, now } — now is injectable for
  // tests; clockSkewMs is the tolerance window for node clock drift: a
  // token is usable from issuedAt-skew until expires+skew (UTC epoch ms
  // everywhere, never local-time strings). Skew defaults to 30s and is
  // capped at 5min so it can never quietly become a second TTL.
  constructor(ttlMs = 5 * 60 * 1000, opts = {}) {
    opts = opts ?? {};
    if (ttlMs && typeof ttlMs === "object") { opts = ttlMs; ttlMs = opts.ttlMs ?? 5 * 60 * 1000; }
    if (typeof opts === "object") for (const k of Object.keys(opts))
      if (!["ttlMs","clockSkewMs","reserveTtlMs","maxPending","now"].includes(k))
        throw new TypeError(`unknown ApprovalStore option '${k.slice(0, 64)}' (config fail-closed)`);
    const sane = (v, dflt, cap) => (Number.isFinite(v) && v > 0 ? Math.min(v, cap) : dflt);
    this.ttlMs = sane(ttlMs, 5 * 60 * 1000, 24 * 60 * 60 * 1000);
    this.clockSkewMs = Math.min(Math.max(Number.isFinite(opts.clockSkewMs) ? opts.clockSkewMs : 30_000, 0), 5 * 60 * 1000);
    this.reserveTtlMs = sane(opts.reserveTtlMs, 60_000, 60 * 60 * 1000);
    this.maxPending = sane(opts.maxPending, 10_000, 1_000_000);
    this.now = typeof opts.now === "function" ? opts.now : () => Date.now();
    this.pending = new Map(); this.reserved = new Map();
  }
  // context (optional but recommended): { policyVersion/digest, sessionId,
  // purpose, allowlistVersion... } bound by digest at request time; reserve
  // must present the identical context. An approval granted under one
  // policy/session can never be spent under another.
  request(action, agentDid = null, context = null) {
    // Bound memory: prune expired, refuse beyond cap (approval-flood DoS).
    // Cap counts pending + reserved together. Pruning is front-only
    // (insertion order = expiry order at a fixed TTL): a full Map scan
    // per request made 10k requests quadratic (~6s). A full scan runs
    // at most once/second and only when actually at cap.
    for (const [k, p] of this.pending) { if (this._live(p)) break; this.pending.delete(k); }
    for (const [k, r] of this.reserved) { if (this.now() <= r.deadline + this.clockSkewMs) break; this.reserved.delete(k); }
    if (this.pending.size + this.reserved.size >= this.maxPending
        && this.now() - (this._lastFullPrune || 0) > 1000) {
      this._lastFullPrune = this.now();
      for (const [k, p] of this.pending) if (!this._live(p)) this.pending.delete(k);
      for (const [k, r] of this.reserved) if (this.now() > r.deadline + this.clockSkewMs) this.reserved.delete(k);
    }
    if (this.pending.size + this.reserved.size >= this.maxPending)
      throw new Error("too many pending approvals (fail-closed)");
    if (agentDid !== null && agentDid !== undefined && (typeof agentDid !== "string" || !agentDid.trim()))
      throw new TypeError("agentDid must be a non-empty string when provided");
    const id = randomBytes(16).toString("hex");
    const issuedAt = this.now();
    this.pending.set(id, {
      digest: actionDigest(action), // full-parameter canonical digest
      contextDigest: context == null ? null : actionDigest(context),
      agentDid: agentDid ?? null, rollbacks: 0, failedReserves: 0,
      issuedAt, expires: issuedAt + this.ttlMs, approvedBy: null,
    });
    return id;
  }
  _live(p) { const t = this.now(); return t >= p.issuedAt - this.clockSkewMs && t <= p.expires + this.clockSkewMs; }
  approve(id, approver) {
    const p = this.pending.get(id);
    if (!p || !this._live(p)) return { ok: false, why: "unknown or expired approval" };
    if (p.approvedBy) return { ok: false, why: "already approved (approver cannot be swapped)" };
    if (typeof approver !== "string" || !approver.trim()) return { ok: false, why: "approver identity (string) required" };
    const normId = (x) => String(x).normalize("NFKC").toLowerCase().replace(/[^a-z0-9]/g, "");
    if (p.agentDid && normId(p.agentDid) && normId(p.agentDid) === normId(approver))
      return { ok: false, why: "agent cannot approve its own action (self-approval, alias-normalized)" };
    p.approvedBy = /Bearer\s|sk-|AKIA|gh[pousr]_|xox[baprs]-|-----BEGIN/.test(approver)
      ? "[REDACTED]" : approver.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g, "").trim().slice(0, 200);
    return { ok: true };
  }
  // Atomic single-use: the token is claimed (deleted) synchronously before
  // any validation and there is no await in between, so concurrent consume()
  // calls — even in the same tick via Promise.all — can win at most once,
  // and a failed attempt burns the token instead of allowing retries.
  // Two-phase consumption for partial-success safety: reserve() atomically
  // claims the token (concurrent reserves win at most once) and validates
  // everything; the executor then runs the action and calls commit() on
  // success or rollback() on a definite failure, which returns the token
  // to pending (still bound, still expiring) instead of forcing a fresh
  // human approval for a retry. A reservation that is neither committed
  // nor rolled back within reserveTtlMs burns the token — ambiguity about
  // whether the action ran must never make the token reusable.
  reserve(id, action, agentDid = null, context = null) {
    const p = this.pending.get(id);
    if (!p) return { ok: false, why: "unknown approval" };
    // All validation is synchronous (no await), so validate-then-claim is
    // still atomic in-process. Not-yet-approved / wrong-agent attempts do
    // NOT burn the token (griefing); digest probing DOES burn it.
    if (!this._live(p)) { this.pending.delete(id); return { ok: false, why: "approval expired" }; }
    if (!p.approvedBy) return { ok: false, why: "not approved by a human" };
    // Wrong-agent/context attempts do not burn immediately (griefing),
    // but unlimited probing of the context binding must not be free:
    // 5 failures burn the token.
    const failProbe = (why) => {
      if (++p.failedReserves >= 5) { this.pending.delete(id); return { ok: false, why: why + " (token burned after repeated failed reserves)" }; }
      return { ok: false, why };
    };
    if (p.agentDid && (typeof agentDid !== "string" || !digestEqual(p.agentDid, agentDid)))
      return failProbe("agent identity does not match approval");
    if (p.contextDigest) {
      let cd = null; try { cd = context == null ? null : actionDigest(context); } catch {}
      if (!cd || !digestEqual(cd, p.contextDigest))
        return failProbe("approval context does not match (policy/session/purpose binding)");
    }
    let d;
    try { d = actionDigest(action); } catch { return { ok: false, why: "action digest failed (fail-closed)" }; }
    this.pending.delete(id); // atomic claim
    if (!digestEqual(d, p.digest))
      return { ok: false, why: "action does not match approved digest (token burned)" };
    const reservationId = randomBytes(16).toString("hex");
    this.reserved.set(reservationId, { token: p, deadline: this.now() + this.reserveTtlMs });
    return { ok: true, reservationId, approver: p.approvedBy };
  }
  commit(reservationId) {
    const r = this.reserved.get(reservationId);
    if (!r) return { ok: false, why: "unknown reservation" };
    this.reserved.delete(reservationId);
    if (this.now() > r.deadline + this.clockSkewMs || !this._live(r.token))
      return { ok: false, why: "reservation lapsed or approval expired (token burned; reconcile manually)" };
    return { ok: true, approver: r.token.approvedBy };
  }
  rollback(reservationId) {
    const r = this.reserved.get(reservationId);
    if (!r) return { ok: false, why: "unknown reservation" };
    this.reserved.delete(reservationId);
    if (this.now() > r.deadline + this.clockSkewMs || !this._live(r.token))
      return { ok: false, why: "reservation lapsed or approval expired (token burned)" };
    if ((r.token.rollbacks = (r.token.rollbacks || 0) + 1) > 3)
      return { ok: false, why: "rollback limit exceeded (token burned)" };
    // Re-issue under a fresh id so a leaked old id stays dead.
    const id = randomBytes(16).toString("hex");
    this.pending.set(id, r.token);
    return { ok: true, id };
  }
  // One-shot convenience: reserve + commit. A failed validation burns the
  // token exactly as before.
  consume(id, action, agentDid = null, context = null) {
    const r = this.reserve(id, action, agentDid, context);
    if (!r.ok) return r;
    return this.commit(r.reservationId);
  }
}
