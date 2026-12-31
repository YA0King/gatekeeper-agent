// Human approval bound to the exact action digest: approving action A can
// never execute action B (TOCTOU / bait-and-switch), tokens are single-use
// and expire. The executor must call consume()/reserve() and execute the
// frozen result.action copy, never its own mutable original.
// Optionally bind to an agent identity too, so a token issued for one agent
// cannot be spent by another claiming the same approval.
import { randomBytes } from "node:crypto";
import { actionDigest, digestEqual } from "./audit.js";
import { redact, snapshotAction, skeleton, DEPTH_EXCEEDED, SNAPSHOT_ERROR } from "./policy.js";

// Approval digest binds the JSON-semantic form of the SNAPSHOT, on both
// sides. Request used to digest the raw action while reserve digested
// the snapshot: depth>32 (snapshot truncation marker), shared refs
// (canonical $ref vs JSON-expanded copies) and undefined keys (dropped
// by JSON transport between request and reserve) all burned the token
// for the identical action. Normalizing snapshot -> JSON form (drop
// undefined props, undefined/NaN/Infinity array+value -> null, expand
// shared refs, Date -> ISO string) makes request/reserve/JSON-roundtrip
// agree, while every JSON-distinguishable difference still changes the
// digest. BigInt keeps its canonical tag (JSON transport of a BigInt
// is impossible, so a presented number/string must NOT match it).
function jsonNormalize(v, ancestors = new Set(), budget = { n: 0 }) {
  // DAG expansion budget: snapshot keeps shared refs shared, but JSON
  // form expands them per path — depth-22 shared refs expanded to
  // 4M nodes / 655MB. Past budget, approvalDigest falls back to the
  // canonical $ref digest (bounded, same on both sides).
  if (++budget.n > 12000) throw new TypeError("json expansion budget exceeded");
  if (v === undefined) return null;
  if (typeof v === "number") return Number.isFinite(v) ? (Object.is(v, -0) ? 0 : v) : null;
  if (v === null || typeof v !== "object") return v; // string/bool/bigint
  if (v instanceof Date) return v.toISOString();
  if (ancestors.has(v)) throw new TypeError("cyclic snapshot");
  ancestors.add(v);
  try {
    if (Array.isArray(v)) return Array.from({ length: v.length }, (_, i) => jsonNormalize(v[i], ancestors, budget));
    const out = {};
    for (const k of Object.keys(v)) if (v[k] !== undefined) out[k] = jsonNormalize(v[k], ancestors, budget);
    return out;
  } finally { ancestors.delete(v); }
}
function hasMarker(v, seen = new WeakSet()) {
  if (v === DEPTH_EXCEEDED || v === SNAPSHOT_ERROR) return true;
  if (!v || typeof v !== "object" || seen.has(v)) return false;
  seen.add(v);
  if (Object.hasOwn(v, "__gatekeeper_budget_exceeded")) return true;
  if (v.__gatekeeper_oversized_string === true) return true; // round38: capped string is not executable as approved
  return Object.values(v).some((x) => hasMarker(x, seen));
}
function approvalDigest(value) {
  const bound = snapshotAction(value);
  // Marker/truncated snapshots collide across different actions (Map
  // contents, functions, depth>32 leaves): refuse to bind an approval
  // to a form that does not distinguish the action.
  if (hasMarker(bound)) throw new TypeError("action contains un-snapshotable/truncated content (fail-closed)");
  let digest, execBound = bound;
  try {
    const normalized = jsonNormalize(bound);
    digest = actionDigest(normalized);
    // Round-45 B2: the digest bound the JSON-normalized form but the
    // executor received the raw snapshot — approve {amount:null},
    // present {amount:NaN}, execute NaN. Return the frozen
    // normalized form so executed == approved, byte for byte.
    const freezeDeep = (v, seen = new WeakSet()) => {
      if (!v || typeof v !== "object" || seen.has(v)) return v;
      seen.add(v);
      for (const x of Object.values(v)) freezeDeep(x, seen);
      return Object.freeze(v);
    };
    execBound = freezeDeep(normalized);
  } catch {
    digest = actionDigest(bound); // cyclic/expansion: canonical $ref digest distinguishes NaN/null
    // Round-46 B-obs: the fallback bound was the RAW snapshot —
    // approve {amount:null} cyclic, present {amount:NaN} cyclic
    // variants executed un-normalized values. Normalize with a memo
    // (cycles/shared refs preserved, no DAG expansion): NaN/Infinity
    // -> null, -0 -> 0, undefined props dropped, then freeze.
    const memo = new WeakMap();
    const normCyc = (v) => {
      if (v === undefined) return null;
      if (typeof v === "number") return Number.isFinite(v) ? (Object.is(v, -0) ? 0 : v) : null;
      if (v === null || typeof v !== "object") return v;
      if (v instanceof Date) return Number.isNaN(v.getTime()) ? null : v.toISOString();
      if (memo.has(v)) return memo.get(v);
      if (Array.isArray(v)) { const out = []; memo.set(v, out);
        for (let i = 0; i < v.length; i++) out.push(normCyc(v[i])); return out; }
      const out = {}; memo.set(v, out);
      for (const k of Object.keys(v)) if (v[k] !== undefined) out[k] = normCyc(v[k]);
      return out;
    };
    const freezeCyc = (v, seen = new WeakSet()) => {
      if (!v || typeof v !== "object" || seen.has(v)) return v;
      seen.add(v);
      for (const x of Object.values(v)) freezeCyc(x, seen);
      return Object.freeze(v);
    };
    execBound = freezeCyc(normCyc(bound));
  }
  return { bound: execBound, digest };
}

// Identity normalization shared by self-approval and per-agent quota
// (r49 case, r50 percent-encoding / DID-URL suffix / tag chars):
// every spelling of the same DID must land in one bucket.
function decodedIdentityId(x, invisibleAsSep = false) {
  let s = String(x).trim();
  // Decode to a fixed point (r50 round-2 mutations: double-encoded
  // agent%2531, fullwidth ％31, encoded suffix agent1%23key1 all
  // self-approved when decoding ran once, after suffix splitting).
  for (let i = 0; i < 4; i++) {
    const before = s;
    s = s.normalize("NFKC")
      .replace(/[\u{E0000}-\u{E0FFF}\u200b-\u200f\u2060-\u206f\ufeff\u00ad\u034f\u061c]/gu,
        invisibleAsSep ? "-" : "");
    try { s = decodeURIComponent(s); }
    catch { s = s.replace(/%([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16))); }
    if (s === before) break;
  }
  s = s.split(/[#?;]/)[0]; // DID-URL fragment/query/params name the same DID
  if (/^did:/i.test(s)) s = s.replace(/^(did:[^:]+:[^/]+)\/.*$/i, "$1").replace(/\/$/, "");
  return s;
}
function normIdentityId(x) {
  // Round-63: leet spellings self-approved ("agent1" as "4gent1"
  // / "ag3nt1" / "agentl" / "agentI", "bob" as "b0b"). Fold the
  // visual digit/letter confusables deny-side (self-approval and
  // quota bucket only; consume binding still compares the exact
  // stored DID): 4->a, 3->e, 1/i->l, 0->o, 5->s, 7->t, 8->b,
  // 6/9->g, 2->z. Distinct ids that differ only by a folded
  // character cannot approve each other — refusal, never the
  // reverse.
  return skeleton(decodedIdentityId(x).normalize("NFD").replace(/[\u0300-\u036f]/g, "").normalize("NFKC")).toLowerCase().replace(/[^a-z0-9]/g, "")
    .replace(/[4310578692i]/g, (c) => ({ 4: "a", 3: "e", 1: "l", i: "l", 0: "o", 5: "s", 7: "t", 8: "b", 6: "g", 9: "g", 2: "z" }[c] || c));
}
// Round-52: agent registered bare ("agent1") self-approved as
// "did:x:agent1#k" — the DID method-specific id IS the bare id in
// deployments that register agents by local name. Self-approval
// (deny-side only; consume binding unchanged) compares alias sets:
// full normalized form, DID method-specific id, last colon segment.
function identityAliases(x) {
  const s = decodedIdentityId(x);
  const out = new Set();
  const add = (v) => { const n = normIdentityId(v); if (n) out.add(n); };
  add(s);
  const did = /^did:[^:]+:(.+)$/i.exec(s);
  if (did) add(did[1]);
  if (s.includes(":")) add(s.split(":").pop());
  // Round-58: the same local id also arrives path/email/dot-shaped —
  // agent "agent1" self-approved as "users/agent1",
  // "agent1@example.com", "org.agent1", "agent1:extra",
  // "agent1\admin", "https://example.com/users/agent1". Segments of
  // the core id (DID method-specific part, never scheme/method, so
  // did:agent:alice vs did:human:bob stay distinct) are aliases on
  // the deny side; structural labels (users/team/example/com...)
  // are not identities and never alias.
  const GENERIC_SEG = new Set(["http","https","mailto","urn","www","api","auth",
    "user","users","team","org","organization","account","accounts","profile",
    "profiles","member","members","group","groups","tenant","tenants",
    "workspace","workspaces","example","com","net","io","co"]);
  const core = did ? did[1] : s;
  // Round-59: plus-addressing and display-name/delimiter forms were
  // still self-approval aliases — "agent1+owner@example.com" (same
  // mailbox as agent1@), "Human <agent1@example.com>", "\"agent1\"
  // <human@example.com>", "agent1 (admin)", "agent1|admin" /
  // ",admin" / "~admin" / "&role=admin" all approved. Every
  // non-identity delimiter separates alias segments on the deny side
  // (percent-decoding above already turns %20/%2B into space/plus).
  for (const seg of core.split(/[/\\@.:+|,~&<>()[\]{}'"`=!\s]+/))
    if (seg && !GENERIC_SEG.has(seg.toLowerCase())) add(seg);
  // Round-62: invisible/format characters used as the separator
  // ("agent1\u2060admin") were stripped by decoding, gluing the
  // id to its suffix so no segment matched. Re-decode with
  // invisibles as separators and segment that form too (deny-side
  // only; the glued full form above still aliases "ag\u200bent1").
  const sepCore = (() => {
    const s2 = decodedIdentityId(x, true);
    const d2 = /^did:[^:]+:(.+)$/i.exec(s2);
    return d2 ? d2[1] : s2;
  })();
  // Round-60: hyphen/underscore/star/caret/dollar/middle-dot/
  // em-dash/emoji separators still self-approved ("agent1-admin",
  // "admin_agent1", "agent1🔥admin"). Sub-segments split on any
  // non-alphanumeric run are aliases too, but only when not pure
  // digits — "agent-1" vs "human-1" must stay distinct (shared
  // "1" is not an identity), and a bare numeric id keeps its
  // full-form alias above. Round-61: the >=3-char floor let short
  // ids self-approve ("al" as "al-admin", "a1" as "a1-admin",
  // "x" as "x-admin"); short non-digit segments are aliases too.
  // Deny-side only: a distinct approver sharing a 1-2 char segment
  // ("hr" vs "hr-admin") is refused, never the reverse.
  // Round-62: the sub-segment split was ASCII-only, so a homoglyph
  // inside the id segment ("аgent1-admin", Cyrillic а) acted as a
  // separator and the segment arrived as "gent1" — self-approval
  // through the skeleton the full form already applied. Split on
  // non-letter/non-number (Unicode-aware) so homoglyph letters
  // stay in their segment and add() skeleton-normalizes them.
  for (const seg of core.split(/[^\p{L}\p{N}]+/u))
    if (seg && !/^\d+$/.test(seg) && !GENERIC_SEG.has(seg.toLowerCase())) add(seg);
  for (const seg of sepCore.split(/[^\p{L}\p{N}]+/u))
    if (seg && !/^\d+$/.test(seg) && !GENERIC_SEG.has(seg.toLowerCase())) add(seg);
  return out;
}

export class ApprovalStore {
  // opts: { ttlMs, clockSkewMs, reserveTtlMs, now } — now is injectable for
  // tests; clockSkewMs is the tolerance window for node clock drift: a
  // token is usable from issuedAt-skew until expires+skew (UTC epoch ms
  // everywhere, never local-time strings). Skew defaults to 30s and is
  // capped at 5min so it can never quietly become a second TTL.
  constructor(ttlMs = 5 * 60 * 1000, opts = {}) {
    opts = opts ?? {};
    if (ttlMs && typeof ttlMs === "object") { opts = { ...ttlMs, ...opts }; ttlMs = opts.ttlMs ?? 5 * 60 * 1000; }
    if (typeof opts !== "object" || Array.isArray(opts)) throw new TypeError("ApprovalStore opts must be an object (config fail-closed)");
    if (!Number.isFinite(ttlMs) || ttlMs <= 0) throw new TypeError("ttlMs must be a positive finite number (config fail-closed)");
    if (opts.now !== undefined && typeof opts.now !== "function") throw new TypeError("now must be a function (config fail-closed)");
    for (const k of ["clockSkewMs","reserveTtlMs","maxPending"])
      if (opts[k] !== undefined && (!Number.isFinite(opts[k]) || opts[k] < 0)) throw new TypeError(k + " must be a non-negative finite number");
    // Counts/durations are integers: fractional config throws instead of
    // rounding in an unchosen direction. Upper bounds below are CAPS,
    // documented rather than thrown (existing contract): ttlMs caps at
    // 24h, clockSkewMs at 5min, reserveTtlMs at 1h, maxPending at 1e6 —
    // a larger value is clamped to the cap, never widened past it.
    for (const [k, v] of [["ttlMs", ttlMs], ["clockSkewMs", opts.clockSkewMs], ["reserveTtlMs", opts.reserveTtlMs], ["maxPending", opts.maxPending]])
      if (v !== undefined && !Number.isInteger(v)) throw new TypeError(k + " must be an integer (config fail-closed: fractional values are not rounded)");
    if (typeof opts === "object") for (const k of Object.keys(opts))
      if (!["ttlMs","clockSkewMs","reserveTtlMs","maxPending","now"].includes(k))
        throw new TypeError(`unknown ApprovalStore option '${k.slice(0, 64)}' (config fail-closed)`);
    const sane = (v, dflt, cap) => (Number.isFinite(v) && v > 0 ? Math.min(v, cap) : dflt);
    this.ttlMs = sane(ttlMs, 5 * 60 * 1000, 24 * 60 * 60 * 1000);
    this.clockSkewMs = Math.min(Math.max(Number.isFinite(opts.clockSkewMs) ? opts.clockSkewMs : 30_000, 0), 5 * 60 * 1000);
    // Explicit zero is honored, never silently widened to the default:
    // maxPending 0 = no pending approvals accepted; reserveTtlMs 0 =
    // reservation lapses immediately (past clock-skew tolerance).
    this.reserveTtlMs = opts.reserveTtlMs === 0 ? 0 : sane(opts.reserveTtlMs, 60_000, 60 * 60 * 1000);
    this.maxPending = opts.maxPending === 0 ? 0 : sane(opts.maxPending, 10_000, 1_000_000);
    const rawNow = typeof opts.now === "function" ? opts.now : () => Date.now();
    // A string/Infinity/NaN clock silently made tokens immortal or
    // unapprovable and unprunable: validate every reading, fail closed.
    this.now = () => { const t = rawNow(); if (!Number.isFinite(t)) throw new TypeError("ApprovalStore clock returned non-finite time (fail-closed)"); return t; };
    this.pending = new Map(); this.reserved = new Map();
    this._perAgent = new Map(); // pending+reserved count per agentDid (quota check is O(1), not a full scan)
    // Round-34 anti-starvation: rotating fresh DIDs (or null-agent
    // requests) each stay under the per-agent quota yet fill the
    // global cap. Unestablished identities (never approved/committed
    // in this store) share a cohort cap that reserves ~20% of a
    // large maxPending for established agents. Small caps keep the
    // legacy exact behaviour. A first-seen legitimate DID during a
    // flood is indistinguishable from rotation — documented boundary.
    this._established = new Map(); // agentDid -> seq, bounded LRU
    this._cohortCount = 0;
  }
  _quotaKey(agentDid) { return normIdentityId(agentDid); }
  _countAgent(agentDid, delta) {
    if (!agentDid) return;
    const k = this._quotaKey(agentDid);
    const n = (this._perAgent.get(k) || 0) + delta;
    if (n <= 0) this._perAgent.delete(k); else this._perAgent.set(k, n);
  }
  _delPending(id) { const p = this.pending.get(id); if (p) { this.pending.delete(id); this._countAgent(p.agentDid, -1); if (p.cohort) this._cohortCount--; } }
  _delReserved(id) { const r = this.reserved.get(id); if (r) { this.reserved.delete(id); this._countAgent(r.token.agentDid, -1); if (r.token.cohort) this._cohortCount--; } }
  _markEstablished(agentDid) {
    if (!agentDid) return;
    this._established.delete(agentDid);
    this._established.set(agentDid, 1);
    if (this._established.size > 4096) this._established.delete(this._established.keys().next().value);
  }
  _cohortCap() {
    // No established agent to protect yet: full capacity stays usable
    // (legacy flood-capacity contract). Once an agent is established,
    // the reserve binds rotating/null floods.
    if (this.maxPending < 20 || this._established.size === 0) return this.maxPending;
    return this.maxPending - Math.max(2, Math.ceil(this.maxPending * 0.2));
  }
  // Opportunistic expiry (M3): reads also clean up, not only request().
  // Front-prune is amortized (insertion order ~ expiry order); a throttled
  // full prune catches rollback-reinserted tokens out of order.
  _pruneExpired(t = null) {
    if (t === null) { try { t = this.now(); } catch { return; } }
    // Only EXPIRED tokens prune. A not-yet-valid token (clock rolled
    // back past issuedAt-skew) is kept: deleting it would let a clock
    // jump destroy live approvals, and it becomes usable again once
    // the clock is corrected.
    for (const [k, p] of this.pending) { if (!this._expired(p, t)) break; this._delPending(k); }
    for (const [k, r] of this.reserved) { if (t <= r.deadline + this.clockSkewMs) break; this._delReserved(k); }
    if (t - (this._lastFullPrune || 0) > 1000) {
      this._lastFullPrune = t;
      for (const [k, p] of this.pending) if (this._expired(p, t)) this._delPending(k);
      for (const [k, r] of this.reserved) if (t > r.deadline + this.clockSkewMs) this._delReserved(k);
    }
  }
  get size() { this._pruneExpired(); return this.pending.size + this.reserved.size; }
  pendingCount() { this._pruneExpired(); return this.pending.size; }
  // context (optional but recommended): { policyVersion/digest, sessionId,
  // purpose, allowlistVersion... } bound by digest at request time; reserve
  // must present the identical context. An approval granted under one
  // policy/session can never be spent under another.
  request(action, agentDid = null, context = null) {
    if (agentDid !== null && agentDid !== undefined && (typeof agentDid !== "string" || agentDid.length > 512 || !agentDid.trim()))
      throw new TypeError("agentDid must be a non-empty string of at most 512 chars when provided"); // round37: a 5MB DID was stored whole per pending approval (heap flood)
    // Round-38 quota PRECHECK before snapshot/digest: a full store
    // refuses a flood without paying snapshot+hash per request (and
    // without running action getters). The post-digest quota recheck
    // below still binds: getters that recursively request() during
    // digest cannot sneak past the cap.
    this._pruneExpired();
    const storedDid = typeof agentDid === "string" ? agentDid.trim() : null; // store trimmed: " did:x " and "did:x" are one agent for quota/binding
    const cohort = !storedDid || !this._established.has(storedDid);
    // Quota refusal is a value, not a throw (round36): like the
    // snapshot failure below, callers checking typeof id === "string"
    // see the refusal and never a token; a flood must not crash the
    // gate loop that is trying to hold actions for a human.
    const quotaWhy = () => {
      if (this.pending.size + this.reserved.size >= this.maxPending)
        return "too many pending approvals (fail-closed)";
      if (cohort && this._cohortCount >= this._cohortCap())
        return "too many pending approvals from unestablished agents (fail-closed; established-agent reserve)";
      if (storedDid && (this._perAgent.get(this._quotaKey(storedDid)) || 0) >= Math.max(10, Math.ceil(this.maxPending / 10)))
        return "too many pending approvals for this agent (fail-closed)";
      return null;
    };
    { const why = quotaWhy(); if (why) return { ok: false, why }; }
    // Snapshot-then-digest, same form reserve() computes (see above).
    // A hostile Proxy (throwing ownKeys/getPrototypeOf traps) must not
    // throw through the caller: fail closed as {ok:false} (callers
    // checking typeof id === "string" see the refusal, never a token).
    let digest, contextDigest;
    try {
      digest = approvalDigest(action).digest;
      contextDigest = (context == null || (typeof context === "number" && !Number.isFinite(context))) ? null : approvalDigest(context).digest; // round46 B-obs: NaN context == no context, both sides
    } catch { return { ok: false, why: "action could not be snapshotted/digested (fail-closed)" }; }
    this._pruneExpired();
    { const why = quotaWhy(); if (why) return { ok: false, why }; }
    const id = randomBytes(16).toString("hex");
    let issuedAt; try { issuedAt = this.now(); } catch { return { ok: false, why: "clock returned non-finite time (fail-closed)", retryable: true }; }
    if (!Number.isFinite(issuedAt)) return { ok: false, why: "clock returned non-finite time (fail-closed)", retryable: true };
    // caller clock may re-enter request(): recheck quota after it
    { const why = quotaWhy(); if (why) return { ok: false, why }; }
    this.pending.set(id, {
      digest, contextDigest,
      agentDid: storedDid, rollbacks: 0, failedReserves: 0, cohort,
      issuedAt, expires: issuedAt + this.ttlMs, approvedBy: null,
    });
    this._countAgent(storedDid, 1);
    if (cohort) this._cohortCount++;
    return id;
  }
  _live(p, t = null) { if (t === null) t = this.now(); return t >= p.issuedAt - this.clockSkewMs && t <= p.expires + this.clockSkewMs; }
  _expired(p, t = null) { return (t === null ? this.now() : t) > p.expires + this.clockSkewMs; }
  _notYetValid(p, t = null) { return (t === null ? this.now() : t) < p.issuedAt - this.clockSkewMs; }
  approve(id, approver) {
    let tNow; try { tNow = this.now(); } catch { return { ok: false, why: "clock returned non-finite time (fail-closed)", retryable: true }; }
    const p = this.pending.get(id);
    if (p && this._notYetValid(p, tNow)) return { ok: false, why: "approval not yet valid (clock skew — retry after clock sync)", retryable: true };
    if (!p || !this._live(p, tNow)) return { ok: false, why: "unknown or expired approval" };
    if (p.approvedBy) return { ok: false, why: "already approved (approver cannot be swapped)" };
    if (typeof approver !== "string") return { ok: false, why: "approver identity (string) required" };
    // Round-41: an approver past the window is refused outright.
    // Slicing first (round37) let whitespace/control padding push the
    // real identity past 4096 so the truncated head ("did:ag") dodged
    // the self-approval check and approved. Stored identity caps at
    // 200 chars; no legitimate approver needs >4096.
    if (approver.length > 4096) return { ok: false, why: "approver identity too long (fail-closed)" };
    const approverB = approver;
    if (!approverB.trim()) return { ok: false, why: "approver identity (string) required" };
    // NFD + strip combining marks BEFORE skeleton/NFKC: "a\u0301gent"
    // NFKC-composes to "\u00e1gent" and the mark survives as a letter
    // that [^a-z0-9] then deletes, dodging the self-approval check.
    if (p.agentDid && (p.agentDid === approverB.trim()
        || [...identityAliases(p.agentDid)].some((a) => identityAliases(approverB).has(a))))
      return { ok: false, why: "agent cannot approve its own action (self-approval, alias-normalized)" };
    const cleaned = approverB.replace(/[\u0000-\u001f\u007f-\u009f\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u2028\u2029\u202a-\u202e\u2060-\u206f\u2800\u3164\ufe00-\ufe0f\ufeff\uffa0]|[\u{E0000}-\u{E0FFF}]/gu, "").trim(); // round46 B4 full invisible set
    if (!cleaned) return { ok: false, why: "approver identity empty after control-character cleaning" };
    p.approvedBy = redact(approverB.slice(0, 512)) !== approverB.slice(0, 512) ? "[REDACTED]" : cleaned.slice(0, 200); // redact window covering stored 200, not 64KB identity (round33)
    this._markEstablished(p.agentDid);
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
    let tNow; try { tNow = this.now(); } catch { return { ok: false, why: "clock returned non-finite time (fail-closed)", retryable: true }; }
    const p = this.pending.get(id);
    if (!p) return { ok: false, why: "unknown approval" };
    // All validation is synchronous (no await), so validate-then-claim is
    // still atomic in-process. Not-yet-approved / wrong-agent attempts do
    // NOT burn the token (griefing); digest probing DOES burn it.
    // Clock rollback (not-yet-valid) must NOT delete the token: report a
    // retryable clock-skew error and keep it for when the clock is fixed.
    if (this._notYetValid(p, tNow)) return { ok: false, why: "approval not yet valid (clock skew — retry after clock sync)", retryable: true };
    if (!this._live(p, tNow)) { this._delPending(id); return { ok: false, why: "approval expired" }; }
    if (!p.approvedBy) return { ok: false, why: "not approved by a human" };
    // Wrong-agent/context attempts do not burn immediately (griefing),
    // but unlimited probing of the context binding must not be free:
    // 5 failures burn the token.
    const failProbe = (why) => {
      if (++p.failedReserves >= 5) { this._delPending(id); return { ok: false, why: why + " (token burned after repeated failed reserves)" }; }
      return { ok: false, why };
    };
    if (p.agentDid && (typeof agentDid !== "string" || agentDid.length > 4096 || !digestEqual(p.agentDid, agentDid.trim()))) // stored DID <=512; oversized presenter fails closed without a 20MB trim
      return failProbe("agent identity does not match approval");
    // Getter reentrancy: context/action getters run below, BEFORE the
    // claim. A getter that re-enters reserve() for the same token used
    // to complete a full inner reservation, after which the outer call
    // claimed again — two reservations, two commits, one approval.
    // The in-flight flag refuses the inner call (without burning the
    // token or counting a probe), and the pending-identity recheck
    // after snapshotting catches any other claim path.
    if (p._reserving) return { ok: false, why: "reserve reentrancy refused (fail-closed)" };
    p._reserving = true;
    try {
      if (p.contextDigest) {
        let cd = null; try { cd = (context == null || (typeof context === "number" && !Number.isFinite(context))) ? null : approvalDigest(context).digest; } catch {}
        if (!cd || !digestEqual(cd, p.contextDigest))
          return failProbe("approval context does not match (policy/session/purpose binding)");
      }
      // Snapshot FIRST (getters run once), digest the snapshot, and hand
      // back that frozen copy: the executor must run result.action, so
      // mutating the caller's original after approval cannot reopen
      // TOCTOU even when ApprovalStore is used standalone.
      let bound, d;
      try { ({ bound, digest: d } = approvalDigest(action)); }
      catch { return failProbe("action digest failed (fail-closed)"); } // r47 F5: probing burns
      if (this.pending.get(id) !== p)
        return { ok: false, why: "approval already claimed (fail-closed)" };
      // Getter side effects may have advanced the clock past expiry
      // during snapshotting: re-read and re-judge liveness before
      // issuing a reservation the executor would run on.
      let t2; try { t2 = this.now(); } catch { return { ok: false, why: "clock returned non-finite time (fail-closed)", retryable: true }; }
      if (!Number.isFinite(t2)) return { ok: false, why: "clock returned non-finite time (fail-closed)", retryable: true };
      if (this._notYetValid(p, t2)) return { ok: false, why: "approval not yet valid (clock skew — retry after clock sync)", retryable: true };
      if (!this._live(p, t2)) { this._delPending(id); return { ok: false, why: "approval expired" }; }
      tNow = t2;
      let deadline;
      try { deadline = tNow + this.reserveTtlMs; }
      catch { return { ok: false, why: "clock returned non-finite time (fail-closed)", retryable: true }; }
      this.pending.delete(id); // atomic claim (count carries over to reserved)
      if (!digestEqual(d, p.digest)) { this._countAgent(p.agentDid, -1); if (p.cohort) this._cohortCount--;
        return { ok: false, why: "action does not match approved digest (token burned)" }; }
      const reservationId = randomBytes(16).toString("hex");
      this.reserved.set(reservationId, { token: p, deadline, action: bound });
      return { ok: true, reservationId, approver: p.approvedBy, action: bound };
    } finally { p._reserving = false; }
  }
  commit(reservationId) {
    const r = this.reserved.get(reservationId);
    if (!r) return { ok: false, why: "unknown reservation" };
    // now() is caller-supplied: a reentrant commit/rollback from inside
    // the clock callback used to settle the same reservation twice
    // (double ok / two re-issued ids). The settling flag refuses the
    // inner call; the outer call remains the single settler.
    if (r._settling) return { ok: false, why: "commit/rollback reentrancy refused (fail-closed)" };
    r._settling = true;
    try {
      let tNow; try { tNow = this.now(); } catch { return { ok: false, why: "clock returned non-finite time (fail-closed)", retryable: true }; }
      if (this._notYetValid(r.token, tNow)) return { ok: false, why: "approval not yet valid (clock skew — retry after clock sync)", retryable: true }; // keep the reservation
      const lapsed = tNow > r.deadline + this.clockSkewMs || !this._live(r.token, tNow);
      this._delReserved(reservationId);
      if (lapsed)
        return { ok: false, why: "reservation lapsed or approval expired (token burned; reconcile manually)" };
      this._markEstablished(r.token.agentDid);
      return { ok: true, approver: r.token.approvedBy, action: r.action };
    } finally { r._settling = false; }
  }
  rollback(reservationId) {
    const r = this.reserved.get(reservationId);
    if (!r) return { ok: false, why: "unknown reservation" };
    if (r._settling) return { ok: false, why: "commit/rollback reentrancy refused (fail-closed)" };
    r._settling = true;
    try {
      let tNow; try { tNow = this.now(); } catch { return { ok: false, why: "clock returned non-finite time (fail-closed)", retryable: true }; }
      if (this._notYetValid(r.token, tNow)) return { ok: false, why: "approval not yet valid (clock skew — retry after clock sync)", retryable: true }; // keep the reservation
      const lapsed = tNow > r.deadline + this.clockSkewMs || !this._live(r.token, tNow);
      this.reserved.delete(reservationId); // count carries back to pending on re-issue
      if (lapsed) { this._countAgent(r.token.agentDid, -1); if (r.token.cohort) this._cohortCount--;
        return { ok: false, why: "reservation lapsed or approval expired (token burned)" }; }
      if ((r.token.rollbacks = (r.token.rollbacks || 0) + 1) > 3) { this._countAgent(r.token.agentDid, -1); if (r.token.cohort) this._cohortCount--;
        return { ok: false, why: "rollback limit exceeded (token burned)" }; }
      if (this.pending.size + this.reserved.size >= this.maxPending) { this._countAgent(r.token.agentDid, -1); if (r.token.cohort) this._cohortCount--;
        return { ok: false, why: "pending approval cap reached during rollback (token burned)" }; }
      // A successful reserve proved identity/context; probe failures
      // from before it must not burn the re-issued token.
      r.token.failedReserves = 0;
      // Re-issue under a fresh id so a leaked old id stays dead.
      const id = randomBytes(16).toString("hex");
      this.pending.set(id, r.token);
      return { ok: true, id };
    } finally { r._settling = false; }
  }
  // One-shot convenience: reserve + commit. A failed validation burns the
  // token exactly as before.
  consume(id, action, agentDid = null, context = null) {
    const r = this.reserve(id, action, agentDid, context);
    if (!r.ok) return r;
    return this.commit(r.reservationId);
  }
}
