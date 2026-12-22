// Tamper-evident, hash-chained audit log for agent actions.
// With an HMAC key (option or GATEKEEPER_AUDIT_HMAC_KEY) each entry also
// carries a keyed MAC: rewriting the whole chain then requires the key,
// not just recomputing SHA-256. Without a key the chain is tamper-evident
// only against edits that don't recompute — export checkpoints either way.
import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { appendFileSync, readFileSync, existsSync, fsyncSync, openSync, closeSync, writeSync, statSync, readSync, unlinkSync, truncateSync } from "node:fs";
import { redact } from "./policy.js";

const GENESIS = "0".repeat(64);

// Full-parameter canonical form: every field counts, key order doesn't.
// Strings/keys are NFC-normalized, -0 collapses to 0, and values JSON
// would silently drop or merge (undefined, BigInt, NaN, functions,
// circular refs, Dates) get explicit tags so distinct actions can never
// share a digest by serialization accident.
export function canonical(v, seen = new Map(), depth = 0) {
  if (depth > 64) throw new TypeError("canonical: too deep (fail-closed)");
  if (v === undefined) return '["$undefined"]';
  if (v === null) return "null";
  const t = typeof v;
  if (t === "string") return JSON.stringify(v); // exact bytes: no NFC merging
  if (t === "number") return Number.isFinite(v) ? JSON.stringify(Object.is(v, -0) ? 0 : v) : `["$number",${JSON.stringify(String(v))}]`;
  if (t === "bigint") return `["$bigint",${JSON.stringify(v.toString())}]`;
  if (t === "boolean") return JSON.stringify(v);
  if (t === "function" || t === "symbol") throw new TypeError(`canonical: ${t} not digestible (fail-closed)`);
  if (v instanceof Date) {
    if (Object.getOwnPropertyNames(v).length || Object.getOwnPropertySymbols(v).length)
      throw new TypeError("canonical: Date with own properties (fail-closed)");
    if (Number.isNaN(v.getTime())) throw new TypeError("canonical: invalid Date (fail-closed)");
    return `["$date",${JSON.stringify(v.toISOString())}]`;
  }
  // Only plain objects and arrays are digestible. Map/Set/RegExp/typed
  // arrays/wrappers/Promise etc. must never silently collapse to {}.
  const proto = Object.getPrototypeOf(v);
  if (!Array.isArray(v) && proto !== Object.prototype && proto !== null)
    throw new TypeError("canonical: non-plain object not digestible (fail-closed)");
  if (Object.getOwnPropertySymbols(v).length) throw new TypeError("canonical: symbol keys not digestible (fail-closed)");
  if (!(seen instanceof Map)) seen = new Map();
  if (seen.has(v)) return `["$ref",${seen.get(v)}]`;
  seen.set(v, seen.size);
  try {
    if (Array.isArray(v)) {
      if (v.length > 100000) throw new TypeError("canonical: array too large (fail-closed)");
      const extra = Object.keys(v).filter((k) => !/^(0|[1-9]\d*)$/.test(k) || Number(k) >= v.length);
      if (extra.length || Object.getOwnPropertyNames(v).length !== Object.keys(v).length + 1)
        throw new TypeError("canonical: array extra/hidden properties not digestible (fail-closed)");
      const items = [];
      for (let i = 0; i < v.length; i++)
        items.push(Object.prototype.hasOwnProperty.call(v, i) ? canonical(v[i], seen, depth + 1) : '["$hole"]');
      return '["$array",[' + items.join(",") + "]]";
    }
    const parts = [];
    for (const k of Object.keys(v).sort()) {
      const desc = Object.getOwnPropertyDescriptor(v, k);
      if (!desc?.enumerable) throw new TypeError("canonical: non-enumerable property (fail-closed)");
      let val;
      try { val = v[k]; } catch { throw new TypeError("canonical: throwing getter (fail-closed)"); }
      parts.push("[" + JSON.stringify(k) + "," + canonical(val, seen, depth + 1) + "]");
    }
    // Non-enumerable own props would be invisible to digest: refuse.
    if (Object.getOwnPropertyNames(v).length !== Object.keys(v).length)
      throw new TypeError("canonical: non-enumerable properties present (fail-closed)");
    return '["$object",[' + parts.join(",") + "]]";
  } finally { /* keep id: shared refs encode as $ref, cycles terminate */ }
}
const hash = (s) => createHash("sha256").update(s).digest("hex");
// Exact action: a redacted digest would let alice->attacker swap pass.
export const actionDigest = (action) => hash(canonical(action));

// Constant-time equality for fixed-length hex digests/MACs. Both sides are
// hashed first so length differences leak nothing and timingSafeEqual
// always sees equal-length buffers.
export function digestEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || !a || !b) return false; // null!=="null", 123!=="123"
  const ha = createHash("sha256").update(a, "utf16le").digest(); // utf8 would merge lone surrogates into U+FFFD
  const hb = createHash("sha256").update(b, "utf16le").digest();
  return timingSafeEqual(ha, hb);
}

const DECISIONS = new Set(["allow", "require_approval", "deny"]);

export class AuditLog {
  // opts: { hmacKey } — or pass the key string directly as 2nd arg.
  constructor(path = null, opts = {}) {
    this.path = path; this.entries = []; this.lastHash = GENESIS; this.corrupt = null; this.fileSize = null;
    opts = opts ?? {};
    if (typeof opts === "object") for (const k of Object.keys(opts))
      if (!["hmacKey","maxFileBytes"].includes(k))
        throw new TypeError(`unknown AuditLog option '${k.slice(0, 64)}' (config fail-closed)`);
    const key = typeof opts === "string" ? opts : opts?.hmacKey;
    this.maxFileBytes = typeof opts === "object" && opts.maxFileBytes != null ? opts.maxFileBytes : null;
    if (this.maxFileBytes !== null && (!Number.isFinite(this.maxFileBytes) || this.maxFileBytes <= 0))
      throw new TypeError("maxFileBytes must be a positive number (config fail-closed)");
    if (key !== undefined && key !== null && typeof key !== "string") throw new TypeError("hmacKey must be a string");
    if (key === "") throw new TypeError("hmacKey must not be empty (config fail-closed: empty key must not silently downgrade to unkeyed)");
    this.hmacKey = key || process.env.GATEKEEPER_AUDIT_HMAC_KEY || null;
    if (path && existsSync(path)) {
      const st = statSync(path);
      if (!st.isFile()) throw new Error("audit path is not a regular file (fail-closed: refusing device/FIFO/directory)");
      const loadCap = this.maxFileBytes ?? 268_435_456;
      if (st.size > loadCap) throw new Error("audit file exceeds load cap — rotate/anchor before loading (fail-closed)");
      const raw = readFileSync(path, "utf8");
      const lines = raw.split("\n").filter((l) => l.trim());
      this.fileSize = statSync(path).size;
      lines.forEach((line, i) => {
        try { const e = JSON.parse(line); this.entries.push(e); this.lastHash = e?.hash; }
        catch { this.corrupt = { line: i, why: "unparseable entry",
          // Crash mid-append leaves a partial last line with no newline:
          // recoverable ONLY via explicit recoverIncompleteTail().
          incompleteTail: i === lines.length - 1 && !raw.endsWith("\n") }; }
      });
      if (!this.corrupt && this.entries.length) {
        const v = this.verify();
        if (!v.ok) this.corrupt = { line: v.at ?? 0, why: "chain verification failed on load: " + v.why };
      }
    }
  }
  // Explicit operator recovery for a crash-interrupted append: truncates
  // ONLY a partial final line (no trailing newline) after the complete
  // prefix verifies. Never automatic — silently dropping a tail could
  // hide a truncated deny; the operator decides, and should anchor first.
  // Any other corruption (mid-file, newline-terminated garbage, bad chain)
  // refuses.
  recoverIncompleteTail() {
    if (!this.path || !this.corrupt?.incompleteTail)
      return { ok: false, why: "no incomplete tail to recover (fail-closed)" };
    const v = this.verifyPrefix();
    if (!v.ok) return { ok: false, why: "complete prefix does not verify: " + v.why };
    const raw = readFileSync(this.path, "utf8");
    const cut = raw.lastIndexOf("\n") + 1; // keep through last complete line
    truncateSync(this.path, Buffer.byteLength(raw.slice(0, cut), "utf8"));
    this.fileSize = statSync(this.path).size;
    const dropped = raw.length - cut;
    this.corrupt = null;
    return { ok: true, droppedChars: dropped, entries: this.entries.length, head: this.lastHash };
  }
  verifyPrefix() { // verify complete entries ignoring corrupt tail marker
    const saved = this.corrupt; this.corrupt = null;
    try { return this.verify(); } finally { this.corrupt = saved; }
  }
  macFor(entry) {
    return createHmac("sha256", this.hmacKey)
      .update(canonical({ seq: entry.seq, prev: entry.prev, hash: entry.hash }))
      .digest("hex");
  }
  append({ agentDid, action, decision, reasons, approver = null }) {
    if (this.corrupt) throw new Error("audit log corrupt (" + this.corrupt.why + ") — refusing to append (fail-closed)");
    const entry = {
      seq: this.entries.length, ts: new Date().toISOString(),
      agentDid: typeof agentDid === "string" && agentDid ? redact(agentDid.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g, "")) : "offline:no-did",
      action: redact(action), actionDigest: actionDigest(action),
      decision: DECISIONS.has(decision) ? decision : "require_approval",
      reasons: redact(Array.isArray(reasons) ? reasons : []),
      approver: typeof approver === "string"
        ? (/Bearer\s|sk-|AKIA|gh[pousr]_|xox[baprs]-|-----BEGIN/.test(approver) ? "[REDACTED]"
          : approver.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g, "").slice(0, 200)) : null,
      prev: this.lastHash,
    };
    entry.hash = hash(canonical(entry));
    if (this.hmacKey) entry.mac = this.macFor(entry);
    if (this.path) {
      // Cross-process lock (O_EXCL lockfile, bounded spin) + external-change
      // guard: concurrent appenders serialize instead of forking the chain.
      const lockPath = this.path + ".lock";
      let lockFd = null;
      const deadline = Date.now() + 5000;
      while (lockFd === null) {
        try { lockFd = openSync(lockPath, "wx"); }
        catch (e) {
          if (e.code !== "EEXIST") throw new Error("audit lock unavailable (fail-closed)");
          // A lock older than 30s belongs to a crashed appender (append
          // holds it for milliseconds); steal it instead of bricking the
          // log forever. Fresh locks still serialize / fail closed.
          try { if (Date.now() - statSync(lockPath).mtimeMs > 30_000) { unlinkSync(lockPath); continue; } } catch {}
          if (Date.now() > deadline) throw new Error("audit lock unavailable (fail-closed)");
          Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5);
        }
      }
      try {
        const cur = existsSync(this.path) ? statSync(this.path).size : 0;
        if (this.fileSize === null && cur > 0)
          throw new Error("audit file created externally since load — refusing to fork chain");
        if (this.fileSize !== null && cur !== this.fileSize)
          throw new Error("audit file changed externally (concurrent writer or truncation) — refusing to fork chain");
        if (this.maxFileBytes !== null && cur >= this.maxFileBytes)
          throw new Error("audit file reached maxFileBytes — rotate: anchor a checkpoint, start a new log, keep the old file (fail-closed, never silently truncate)");
        if (cur > 0) {
          // Same-size tamper check: tail entry must match our head/seq.
          // Read only the tail chunk (whole-file read per append is
          // O(n^2) IO on a long-lived log); expand only if the last
          // line itself is longer than the chunk.
          let tail = null;
          for (let chunk = 65_536; ; chunk *= 4) {
            const start = Math.max(0, cur - chunk);
            const fd = openSync(this.path, "r");
            let text;
            try { const b = Buffer.alloc(cur - start); readSync(fd, b, 0, b.length, start); text = b.toString("utf8"); }
            finally { closeSync(fd); }
            const lines = text.split("\n").filter((l) => l.trim());
            try { tail = JSON.parse(lines.at(-1)); break; }
            catch { if (start === 0) throw new Error("audit tail unparseable (fail-closed)"); }
          }
          if (tail.seq !== this.entries.length - 1 || tail.hash !== this.lastHash)
            throw new Error("audit file head changed externally — refusing to fork chain");
          // Same-size edit of the tail entry itself (decision flipped,
          // hash field untouched) must also refuse: recompute its hash.
          const { hash: th, mac: tm, ...trest } = tail;
          if (!digestEqual(hash(canonical(trest)), th)
              || (this.hmacKey && (!tm || !digestEqual(this.macFor(tail), tm))))
            throw new Error("audit tail entry tampered externally — refusing to fork chain");
        }
        let prefix = "";
        if (cur > 0) {
          const tailFd = openSync(this.path, "r");
          try { const b = Buffer.alloc(1); readSync(tailFd, b, 0, 1, cur - 1); if (b[0] !== 10) prefix = "\n"; }
          finally { closeSync(tailFd); }
        }
        const line = prefix + JSON.stringify(entry) + "\n";
        const fd = openSync(this.path, "a", 0o600); // audit metadata is owner-only
        try { writeSync(fd, line); fsyncSync(fd); } finally { closeSync(fd); }
        this.fileSize = cur + Buffer.byteLength(line);
      } finally { closeSync(lockFd); try { unlinkSync(lockPath); } catch {} }
    }
    this.entries.push(entry); this.lastHash = entry.hash;
    return entry;
  }
  // expectedHead: a previously exported checkpoint hash. Without it, tail
  // truncation is undetectable by ANY hash chain — export checkpoints.
  // Keyed logs verify only with the key: a MAC'd entry checked without
  // (or with the wrong) key fails closed instead of silently downgrading.
  verify(expectedHead = null) {
    if (this.corrupt) return { ok: false, at: this.corrupt.line, why: this.corrupt.why };
    let prev = GENESIS;
    for (let i = 0; i < this.entries.length; i++) {
      const e = this.entries[i];
      if (!e || typeof e !== "object") return { ok: false, at: i, why: "entry is not an object" };
      if (e.seq !== i) return { ok: false, at: i, why: `seq mismatch (got ${e.seq}) — entry removed/reordered` };
      const ALLOWED = new Set(["seq","ts","agentDid","action","actionDigest","decision","reasons","approver","prev","hash","mac"]);
      if (Object.keys(e).some((k) => !ALLOWED.has(k))) return { ok: false, at: i, why: "unexpected entry field" };
      if (typeof e.ts !== "string" || typeof e.agentDid !== "string" || !DECISIONS.has(e.decision)
        || !/^[0-9a-f]{64}$/.test(e.actionDigest ?? "") || !/^[0-9a-f]{64}$/.test(e.prev ?? "")
        || !/^[0-9a-f]{64}$/.test(e.hash ?? "") || !Array.isArray(e.reasons)
        || !(e.approver === null || typeof e.approver === "string"))
        return { ok: false, at: i, why: "entry field types invalid" };
      if (!digestEqual(e.prev, prev)) return { ok: false, at: e.seq, why: "prev-hash mismatch" };
      const { hash: h, mac, ...rest } = e;
      if (!digestEqual(hash(canonical(rest)), h)) return { ok: false, at: e.seq, why: "entry hash mismatch (tampered)" };
      if (mac !== undefined || this.hmacKey) {
        if (!this.hmacKey) return { ok: false, at: e.seq, why: "entry is HMAC-keyed but no key supplied (fail-closed)" };
        if (!mac || !digestEqual(this.macFor(e), mac)) return { ok: false, at: e.seq, why: "entry MAC mismatch (rewritten without key?)" };
      }
      prev = h;
    }
    if (expectedHead && !digestEqual(prev, expectedHead)) return { ok: false, why: "head mismatch — log truncated or extended since checkpoint", head: prev };
    return { ok: true, entries: this.entries.length, head: prev, keyed: Boolean(this.hmacKey) };
  }
  checkpoint() {
    if (this.corrupt) throw new Error("audit log corrupt — refusing checkpoint (fail-closed)");
    const cp = { entries: this.entries.length, head: this.lastHash, keyed: Boolean(this.hmacKey), exportedAt: new Date().toISOString() };
    if (this.hmacKey) cp.headMac = createHmac("sha256", this.hmacKey)
      .update(canonical({ entries: cp.entries, head: cp.head, exportedAt: cp.exportedAt })).digest("hex");
    return cp;
  }
  // External anchoring: hand the checkpoint to a sink outside this
  // process's trust domain (append-only file on another volume, WORM
  // bucket, a second service, a public timestamping log). The sink is any
  // function(cp) or object with put(cp)/append(cp); it may be async.
  // Anchoring is what turns "tail truncation is detectable if you kept
  // the checkpoint" into "truncation is detectable, period" — provided
  // the sink itself is append-only and separately permissioned, which is
  // a deployment property this code cannot grant itself.
  async anchor(sink) {
    const cp = this.checkpoint();
    const put = typeof sink === "function" ? sink : sink?.put ?? sink?.append;
    if (typeof put !== "function") throw new Error("anchor sink must be a function or {put|append}");
    await put.call(sink, cp);
    return cp;
  }
  // Verify the current log against a previously anchored checkpoint:
  // the anchored head must appear as a prefix of the current chain
  // (log may have grown since), and keyed checkpoints must carry a
  // valid headMac. Any shrink/rewrite across the anchor fails.
  verifyAgainstAnchor(cp) {
    if (!cp || typeof cp.head !== "string" || !Number.isInteger(cp.entries) || cp.entries < 0)
      return { ok: false, why: "malformed anchor checkpoint" };
    if (this.hmacKey || cp.keyed || cp.headMac !== undefined) {
      // Keyed log: anchor MUST carry a valid MAC — no downgrade to unkeyed.
      if (!this.hmacKey) return { ok: false, why: "anchor is HMAC-keyed but no key supplied (fail-closed)" };
      const expect = createHmac("sha256", this.hmacKey)
        .update(canonical({ entries: cp.entries, head: cp.head, exportedAt: cp.exportedAt })).digest("hex");
      if (!cp.headMac || !digestEqual(expect, cp.headMac)) return { ok: false, why: "anchor headMac invalid (forged anchor?)" };
    }
    if (cp.entries > this.entries.length)
      return { ok: false, why: "log shorter than anchor — tail truncated since anchoring" };
    const prefixHead = cp.entries === 0 ? GENESIS : this.entries[cp.entries - 1]?.hash;
    if (!prefixHead || !digestEqual(prefixHead, cp.head))
      return { ok: false, why: "anchored head not a prefix of current chain — history rewritten" };
    const v = this.verify();
    return v.ok ? { ok: true, anchoredEntries: cp.entries, entries: this.entries.length, head: v.head } : v;
  }
  analytics() {
    const dids = new Set(this.entries.map((e) => e.agentDid)
      .filter((d) => typeof d === "string" && /^did:[a-z0-9]+:[^\s\u0000-\u001f]+$/i.test(d.trim())));
    const counts = new Map();
    for (const e of this.entries) if (DECISIONS.has(e.decision)) counts.set(e.decision, (counts.get(e.decision) || 0) + 1);
    const byDecision = Object.fromEntries(counts);
    return { totalDecisions: this.entries.length, uniqueAgentDids: dids.size, didAttribution: "self-reported, unverified (shape-checked only; not proof of distinct users)", byDecision,
      chainValid: this.verify().ok, keyed: Boolean(this.hmacKey), head: this.lastHash, generatedAt: new Date().toISOString() };
  }
}

// Append-only JSONL file sink for anchor(): each checkpoint is one line,
// fsynced. Point it at storage the agent process cannot rewrite (separate
// volume/account) or it is only a second copy, not an anchor.
export function fileAnchorSink(path) {
  return {
    put(cp) {
      appendFileSync(path, JSON.stringify(cp) + "\n");
      const fd = openSync(path, "r"); try { fsyncSync(fd); } catch {} closeSync(fd);
    },
  };
}
export function readAnchors(path) {
  if (!existsSync(path)) return [];
  const st = statSync(path);
  if (!st.isFile() || st.size > 268_435_456) throw new Error("anchor path is not a regular file within load cap (fail-closed)");
  // Strict: silently dropping a corrupt/truncated anchor line would
  // hide exactly the tail-loss anchoring exists to detect.
  return readFileSync(path, "utf8").split("\n").filter((l) => l.trim())
    .map((l, i) => {
      let x; try { x = JSON.parse(l); } catch { throw new Error(`anchor file corrupt at line ${i + 1} (fail-closed)`); }
      if (!x || typeof x.head !== "string" || !Number.isInteger(x.entries) || x.entries < 0)
        throw new Error(`anchor file malformed at line ${i + 1} (fail-closed)`);
      return x;
    });
}
