// Tamper-evident, hash-chained audit log for agent actions.
// With an HMAC key (option or GATEKEEPER_AUDIT_HMAC_KEY) each entry also
// carries a keyed MAC: rewriting the whole chain then requires the key,
// not just recomputing SHA-256. Without a key the chain is tamper-evident
// only against edits that don't recompute — export checkpoints either way.
import { createHash, createHmac, timingSafeEqual, randomBytes } from "node:crypto";
import { appendFileSync, readFileSync, existsSync, fsyncSync, openSync, closeSync, writeSync, statSync, lstatSync, fchmodSync, readSync, unlinkSync, truncateSync, ftruncateSync, renameSync, fstatSync, constants as fsConstants } from "node:fs";
import { redact, scanPayload, parseActionJson, snapshotAction, streamingStringDigest } from "./policy.js";
import { dirname } from "node:path";
// Round-44: fsync parent directory after creating a file, else a
// crash can lose the directory entry and a vanished audit log reads
// as a valid empty chain.
function fsyncDirSync(filePath) {
  try { const fd = openSync(dirname(filePath) || ".", fsConstants.O_RDONLY | (fsConstants.O_DIRECTORY || 0));
    try { fsyncSync(fd); } finally { closeSync(fd); } } catch {}
}
function acquireAnchorLock(lockPath) {
  const token = process.pid + ":" + randomBytes(8).toString("hex");
  const deadline = Date.now() + 5000;
  for (;;) {
    try { const fd = openSync(lockPath, "wx", 0o600); writeSync(fd, token); fsyncDirSync(lockPath);
      return { fd, lockPath, token }; }
    catch (e) {
      if (e.code !== "EEXIST") throw new Error("anchor lock unavailable (fail-closed)");
      try { const age = Date.now() - lstatSync(lockPath).mtimeMs;
        if (age > 30_000 || age < -60_000) {
          const trash = lockPath + ".stale." + randomBytes(6).toString("hex");
          renameSync(lockPath, trash);
          const trashAge = Date.now() - lstatSync(trash).mtimeMs;
          if (trashAge <= 30_000 && trashAge >= -60_000) {
            try { if (!existsSync(lockPath)) renameSync(trash, lockPath); else unlinkSync(trash); } catch {}
          } else { try { unlinkSync(trash); } catch {} }
          continue;
        } } catch {}
      if (Date.now() > deadline) throw new Error("anchor lock unavailable (fail-closed): held over 5s");
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5);
    }
  }
}
function releaseAnchorLock(lock) {
  try { closeSync(lock.fd); } catch {}
  try { const trash = lock.lockPath + ".rel." + randomBytes(6).toString("hex");
    renameSync(lock.lockPath, trash);
    if (readRegularSync(trash, 4096) === lock.token) unlinkSync(trash);
    else if (!existsSync(lock.lockPath)) renameSync(trash, lock.lockPath);
  } catch {}
}

// Round-50 Windows path differentials: an audit/anchor path naming a
// reserved device (NUL/CON/PRN/AUX/COM1-9/LPT1-9, any extension), an
// NTFS alternate data stream (audit.jsonl:hidden — the chain lands in
// a stream the operator's plain file view shows as empty), or a
// segment with trailing dots/spaces (Win32 strips them, so
// "audit.jsonl " and "audit.jsonl" are one file but two lock names)
// must refuse on every platform, not just Windows.
// Round-51 mutations: CONIN$/CONOUT$ and COM0/LPT0/superscript
// COM¹²³/LPT¹²³ are reserved too (Microsoft naming rules); a colon in
// ANY segment is an ADS/device-stream (dir:stream/audit.jsonl,
// CON:stream/x slipped past the final-segment-only check); the stem
// check must strip trailing spaces/dots first ("con .txt" is CON);
// a final "." / ".." segment names a directory, not the log file,
// and its lock name ("audit.jsonl/..lock") can never be created.
export function assertSafeStorePath(path, label = "audit") {
  const segs = String(path).split(/[\\/]+/).filter(Boolean);
  for (let i = 0; i < segs.length; i++) {
    const seg = segs[i];
    if (/[. ]$/.test(seg) && seg !== "." && seg !== "..")
      throw new TypeError(`${label} path segment '${seg.slice(0, 64)}' has a trailing dot/space (Windows strips it; fail-closed)`);
    const stem = seg.split(/[.:\/\\]/)[0].replace(/[. ]+$/, "").toUpperCase();
    if (["CON","PRN","AUX","NUL","CONIN$","CONOUT$"].includes(stem)
        || /^(COM|LPT)([0-9]|[¹²³])$/.test(stem))
      throw new TypeError(`${label} path names a Windows reserved device '${seg.slice(0, 64)}' (fail-closed)`);
    if (seg.includes(":") && !(i === 0 && /^[a-zA-Z]:$/.test(seg)))
      throw new TypeError(`${label} path segment '${seg.slice(0, 64)}' contains ':' (NTFS alternate data stream; fail-closed)`);
  }
  const last = segs.at(-1) || "";
  if (last === "." || last === "..")
    throw new TypeError(`${label} path ends in '${last}' (names a directory, not a log file; fail-closed)`);
}
const GENESIS = "0".repeat(64);
// Round-46 B4: stored identity/reason/type fields strip the full
// invisible/bidi set (LRM/RLM/ALM, deprecated format controls,
// ZWSP/WJ/BOM, soft hyphen, CGJ, Mongolian vowel separator, Hangul
// filler, Braille blank, variation selectors, tag characters) —
// the round45 subset left visual-spoofing characters in the chain.
const AUDIT_INVISIBLE_RE = /[\u0000-\u001f\u007f-\u009f\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u2028\u2029\u202a-\u202e\u2060-\u206f\u2800\u3164\ufe00-\ufe0f\ufeff\uffa0]|[\u{E0000}-\u{E0FFF}]/gu;
const stripAuditInvisible = (v) => String(v).replace(AUDIT_INVISIBLE_RE, "");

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
  if (t === "string") return v.length > 65_536 // round38: bounded streaming-hash token, never a giant JSON string
    ? `["$bigstring",${v.length},${JSON.stringify(streamingStringDigest(v))}]`
    : JSON.stringify(v); // exact bytes: no NFC merging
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

// Open only a regular file, never blocking on a FIFO/device and never
// following a symlink swapped in after a path check: O_NONBLOCK makes
// the open itself return immediately for FIFOs, O_NOFOLLOW refuses
// symlinks, and fstat on the opened fd (not the path) proves regular.
function openRegularSync(path, flags, mode) {
  const fd = openSync(path, flags | (fsConstants.O_NOFOLLOW || 0) | (fsConstants.O_NONBLOCK || 0), mode);
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) throw new Error("path is not a regular file (fail-closed: refusing device/FIFO/directory)");
    if (st.nlink > 1) throw new Error("path is a hardlink (fail-closed: writing would modify the linked file)");
  } catch (e) { try { closeSync(fd); } catch {} throw e; }
  return fd;
}
function readRegularSync(path, cap = 268_435_456) {
  const fd = openRegularSync(path, fsConstants.O_RDONLY);
  try {
    const st = fstatSync(fd);
    if (st.size > cap) throw new Error("file exceeds load cap (fail-closed)");
    const buf = Buffer.alloc(st.size);
    let off = 0;
    while (off < buf.length) { const n = readSync(fd, buf, off, buf.length - off, off); if (n <= 0) break; off += n; }
    return buf.subarray(0, off).toString("utf8");
  } finally { closeSync(fd); }
}

function readRegularBufferSync(path, cap = 268_435_456) {
  const fd = openRegularSync(path, fsConstants.O_RDONLY);
  try { const st = fstatSync(fd); if (st.size > cap) throw new Error("file exceeds load cap (fail-closed)");
    const buf = Buffer.alloc(st.size); let off = 0;
    while (off < buf.length) { const n = readSync(fd, buf, off, buf.length - off, off); if (n <= 0) break; off += n; }
    return buf.subarray(0, off); } finally { closeSync(fd); }
}
export class AuditLog {
  // opts: { hmacKey } — or pass the key string directly as 2nd arg.
  constructor(path = null, opts = {}) {
    this.path = path; this.entries = []; this.lastHash = GENESIS; this.corrupt = null; this.fileSize = null; this._verifyCache = null; this._fileHasher = createHash("sha256"); // round44: exact known file bytes
    if (path !== null && path !== undefined && typeof path !== "string") throw new TypeError("audit path must be a string or null");
    if (typeof path === "string" && !path.trim())
      throw new TypeError("audit path must not be empty/whitespace (config fail-closed: pass null for the in-memory log, never a silent one)");
    if (typeof path === "string") assertSafeStorePath(path, "audit");
    opts = opts ?? {};
    if (typeof opts !== "object" && typeof opts !== "string") throw new TypeError("AuditLog opts must be an object or key string (config fail-closed)");
    if (Array.isArray(opts)) throw new TypeError("AuditLog opts must be an object or key string (config fail-closed)");
    if (typeof opts === "object") for (const k of Object.keys(opts))
      if (!["hmacKey","maxFileBytes"].includes(k))
        throw new TypeError(`unknown AuditLog option '${k.slice(0, 64)}' (config fail-closed)`);
    const key = typeof opts === "string" ? opts : (opts && "hmacKey" in opts ? opts.hmacKey : undefined);
    this.maxFileBytes = typeof opts === "object" && opts.maxFileBytes != null ? opts.maxFileBytes : null;
    if (this.maxFileBytes !== null && (!Number.isInteger(this.maxFileBytes) || this.maxFileBytes <= 0))
      throw new TypeError("maxFileBytes must be a positive integer byte count (config fail-closed: fractional caps are not rounded)");
    if (key !== undefined && key !== null && typeof key !== "string") throw new TypeError("hmacKey must be a string");
    if (typeof key === "string" && !key.trim())
      throw new TypeError("hmacKey must not be empty/whitespace (config fail-closed: empty key must not silently downgrade to unkeyed)");
    // Env key follows the same rule: GATEKEEPER_AUDIT_HMAC_KEY="" (or
    // whitespace) is a config error, never a silent downgrade to an
    // unkeyed chain. Unset env = unkeyed. Explicitly passing
    // {hmacKey: undefined} or {hmacKey: null} is the deliberate opt-out
    // (examples pass `process.env... || undefined`); omitting the option
    // entirely is what consults the env.
    const keyProvided = typeof opts === "string" || (opts && "hmacKey" in opts);
    const envKey = process.env.GATEKEEPER_AUDIT_HMAC_KEY;
    if (!keyProvided && envKey !== undefined && !envKey.trim())
      throw new TypeError("GATEKEEPER_AUDIT_HMAC_KEY is set but empty/whitespace (config fail-closed: unset it for an unkeyed log, or set a real key)");
    this.hmacKey = keyProvided ? (key ?? null) : (envKey || null);
    if (path && existsSync(path)) {
      if (lstatSync(path).isSymbolicLink()) throw new Error("audit path is a symlink (fail-closed: refusing to follow)");
      const st = statSync(path);
      if (!st.isFile()) throw new Error("audit path is not a regular file (fail-closed: refusing device/FIFO/directory)");
      const loadCap = 268_435_456; // maxFileBytes is the APPEND/rotate cap; read-only verify must still load an over-cap chain
      if (st.size > loadCap) throw new Error("audit file exceeds load cap — rotate/anchor before loading (fail-closed)");
      const rawBuf = readRegularBufferSync(path, loadCap); this._fileHasher.update(rawBuf);
      const raw = rawBuf.toString("utf8").replace(/^\uFEFF/, "");
      const rawLines = raw.split("\n");
      if (raw.endsWith("\n")) rawLines.pop(); // the trailing delimiter, not a blank record
      // Blank lines BETWEEN entries are tamper; trailing blank/CRLF
      // padding is tolerated (hunt2 contract).
      const lastEntryAt = rawLines.reduce((acc, l, i) => l.trim() ? i : acc, -1);
      const blankAt = rawLines.findIndex((l, i) => i < lastEntryAt && !l.trim());
      const lines = rawLines.filter((l) => l.trim());
      if (st.size > 0 && !lines.length) // BOM-only too: verify-ok but append-bricked otherwise
        this.corrupt = { line: 0, why: "whitespace-only audit file (not a valid empty chain)", incompleteTail: true };
      else if (blankAt >= 0) // round40: inserted blank lines are undetected tampering if filtered
        this.corrupt = { line: blankAt, why: `blank line at line ${blankAt + 1} (malformed audit file, fail-closed)` };
      this.fileSize = rawBuf.length;
      // Record EVERY unparseable line: a garbage line in the middle plus
      // a partial tail must not collapse into "incomplete tail" — the
      // tail marker overwriting the middle corruption let recover()
      // truncate the tail, clear corrupt, and append onto a file that
      // stayed permanently corrupt in the middle.
      const badLines = [];
      lines.forEach((line, i) => {
        // Strict parse: a duplicate-key line is a parser differential
        // (gate reads last value, another reader may read first) —
        // corrupt, never verify-ok.
        try { const e = parseActionJson(line); this.entries.push(e); this.lastHash = e?.hash; }
        catch { badLines.push(i); }
      });
      this._badLines = badLines;
      if (badLines.length && !this.corrupt) {
        const onlyTail = badLines.length === 1 && badLines[0] === lines.length - 1 && !raw.endsWith("\n");
        this.corrupt = { line: badLines[0],
          why: onlyTail ? "unparseable entry" : `unparseable entry at line ${badLines[0] + 1} (${badLines.length} bad line${badLines.length > 1 ? "s" : ""})`,
          // Crash mid-append leaves a partial last line with no newline:
          // recoverable ONLY via explicit recoverIncompleteTail(), and
          // only when it is the SOLE corruption.
          incompleteTail: onlyTail };
      }
      if (!this.corrupt && this.entries.length) {
        let v; try { v = this._verifyMemory(); } catch { v = { ok: false, at: 0, why: "verification error (deep/malformed entry)" }; }
        if (!v.ok) this.corrupt = { line: v.at ?? 0, why: "chain verification failed on load: " + v.why };
        else this._cacheVerify(true);
      }
    }
  }
  // Explicit operator recovery for a crash-interrupted append: truncates
  // ONLY a partial final line (no trailing newline) after the complete
  // prefix verifies. Never automatic — silently dropping a tail could
  // hide a truncated deny; the operator decides, and should anchor first.
  // Any other corruption (mid-file, newline-terminated garbage, bad chain)
  // refuses.
  #acquireLock() {
    const lockPath = this.path + ".lock";
    const token = process.pid + ":" + randomBytes(8).toString("hex");
    const deadline = Date.now() + 2000;
    for (;;) {
      try {
        const fd = openSync(lockPath, "wx", 0o600);
        writeSync(fd, token);
        return { fd, lockPath, token };
      } catch (e) {
        if (e.code !== "EEXIST") throw new Error(`audit lock unavailable (fail-closed): cannot create ${lockPath}`);
        // Stale lock: steal atomically via rename — only one stealer wins,
        // the loser must not delete the winner's fresh lock.
        try {
          const lockAge = Date.now() - lstatSync(lockPath).mtimeMs;
          if (lockAge > 30_000 || lockAge < -60_000) { // future-mtime lock would DoS forever
            const before = (() => { try { return readRegularSync(lockPath, 4096); } catch { return null; } })();
            const trash = lockPath + ".stale." + randomBytes(6).toString("hex");
            renameSync(lockPath, trash);
            const stolen = (() => { try { return readRegularSync(trash, 4096); } catch { return null; } })();
            const trashAge = (() => { try { return Date.now() - lstatSync(trash).mtimeMs; } catch { return 0; } })();
            if ((before !== null && stolen !== before) || (trashAge <= 30_000 && trashAge >= -60_000)) {
              // Round-43: stale lock may have been released and replaced
              // by a fresh one before we read `before` (tokens match);
              // the renamed lock's own mtime proves freshness.
              // Round-42: we renamed a FRESH lock, not the stale one.
              try { if (!existsSync(lockPath)) renameSync(trash, lockPath); else unlinkSync(trash); } catch {}
            } else { try { unlinkSync(trash); } catch {} }
            continue;
          }
        } catch {}
        if (Date.now() > deadline)
          throw new Error(`audit lock unavailable (fail-closed): ${lockPath} held for over 2s by another writer; wait for it to finish — a lock older than 30s is auto-stolen as stale, and only remove it manually after confirming no writer process is running`);
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5);
      }
    }
  }
  #assertLock(lock) {
    let cur = null; try { cur = readRegularSync(lock.lockPath, 4096); } catch {}
    if (cur !== lock.token) throw new Error("audit lock lost (stolen as stale) — refusing to write (fail-closed fencing)");
  }
  #releaseLock(lock) {
    try { closeSync(lock.fd); } catch {}
    try {
      const trash = lock.lockPath + ".rel." + randomBytes(6).toString("hex");
      renameSync(lock.lockPath, trash);
      if (readRegularSync(trash, 4096) === lock.token) unlinkSync(trash);
      else if (!existsSync(lock.lockPath)) renameSync(trash, lock.lockPath); // was someone else's fresh lock: restore
      else { /* round43: third lock exists; deleting trash would kill
        the second holder's lock record — leave it for stale-steal */ }
    } catch {}
  }
  recoverIncompleteTail() {
    if (!this.path || !this.corrupt?.incompleteTail)
      return { ok: false, why: "no incomplete tail to recover (fail-closed)" };
    const v = this.verifyPrefix();
    if (!v.ok) return { ok: false, why: "complete prefix does not verify: " + v.why };
    let lock;
    try { lock = this.#acquireLock(); } catch { return { ok: false, why: "audit lock unavailable (fail-closed)" }; }
    try {
      // Re-read the WHOLE file under the lock and prove the on-disk
      // prefix is exactly the in-memory chain with the partial tail as
      // the ONLY bad line. A size check alone missed same-size
      // replacement (middle garbage + partial tail, or a swapped
      // prefix): truncating then reported success over a file that
      // stayed corrupt / no longer matched memory.
      let rawBuf;
      try { rawBuf = readRegularBufferSync(this.path, 268_435_456); } catch { return { ok: false, why: "audit file unreadable/not a regular file (fail-closed)" }; }
      const raw = rawBuf.toString("utf8");
      try { raw; }
      catch { return { ok: false, why: "audit file unreadable/not a regular file (fail-closed)" }; }
      if (raw.trim() === "" && this.entries.length === 0) {
        this.#assertLock(lock);
        const fd0 = openRegularSync(this.path, fsConstants.O_RDWR);
        try { ftruncateSync(fd0, 0); fsyncSync(fd0); } finally { closeSync(fd0); }
        this.corrupt = null; this.fileSize = 0; this._badLines = []; this._fileHasher = createHash("sha256");
        return { ok: true, droppedChars: raw.length, entries: 0, head: this.lastHash };
      }
      if (raw.endsWith("\n")) return { ok: false, why: "no incomplete tail on disk (fail-closed)" };
      const cut = raw.lastIndexOf("\n") + 1;
      const prefixLines = raw.slice(0, cut).split("\n").filter((l) => l.trim());
      if (prefixLines.length !== this.entries.length)
        return { ok: false, why: "audit file prefix length differs from loaded chain — reload before recovering (fail-closed)" };
      for (let i = 0; i < prefixLines.length; i++) {
        let e; try { e = parseActionJson(prefixLines[i].replace(/^\uFEFF/, "")); } // BOM: ctor strips it, recover must too (round40)
        catch { return { ok: false, why: `audit file has another unparseable line (${i + 1}) besides the tail — refusing to recover (fail-closed)` }; }
        let same = false;
        try { same = canonical(e) === canonical(this.entries[i]); } catch { same = false; }
        if (!same)
          return { ok: false, why: "audit file prefix differs from loaded chain (same-size replacement?) — reload before recovering (fail-closed)" };
      }
      this.#assertLock(lock); // fencing before destructive truncate
      const cutBytes = rawBuf.lastIndexOf(10) + 1; // round42: byte offset, not decoded-string length (invalid UTF-8)
      const fdR = openRegularSync(this.path, fsConstants.O_RDWR); // O_NOFOLLOW: swapped symlink refused
      try { ftruncateSync(fdR, cutBytes); fsyncSync(fdR); } finally { closeSync(fdR); }
      // Reload and verify what is actually on disk before clearing
      // corrupt: success is only reported for a chain that verifies.
      let fresh;
      try { fresh = new AuditLog(this.path, this.hmacKey ? { hmacKey: this.hmacKey, maxFileBytes: this.maxFileBytes ?? undefined } : { hmacKey: null, maxFileBytes: this.maxFileBytes ?? undefined }); }
      catch { return { ok: false, why: "post-recovery reload failed (fail-closed; corrupt state retained)" }; }
      // Fresh ctor already verified the chain (corrupt set on
      // failure); a second verify() doubled recovery cost (round37).
      if (fresh.corrupt || fresh.entries.length !== this.entries.length || fresh.lastHash !== this.lastHash)
        return { ok: false, why: "post-recovery verification failed (fail-closed; corrupt state retained)" };
      this.entries = fresh.entries; this.lastHash = fresh.lastHash;
      this.fileSize = fresh.fileSize; this._badLines = []; this._fileHasher = fresh._fileHasher?.copy() ?? null;
      const dropped = raw.length - cut;
      this.corrupt = null;
      this._cacheVerify(true);
      return { ok: true, droppedChars: dropped, entries: this.entries.length, head: this.lastHash };
    } finally { this.#releaseLock(lock); }
  }
  verifyPrefix() { // verify complete entries ignoring corrupt tail marker
    const saved = this.corrupt; this.corrupt = null;
    try { return this._verifyMemory(); } finally { this.corrupt = saved; }
  }
  macFor(entry) {
    return createHmac("sha256", this.hmacKey)
      .update(canonical({ seq: entry.seq, prev: entry.prev, hash: entry.hash }))
      .digest("hex");
  }
  // Full on-disk verification against the in-memory chain (head+length
  // commit to the whole history). Used when the file stamp changed
  // under us: a same-size middle tamper is invisible to the tail check
  // and to in-memory verify(), and appending over it would launder the
  // tampered file into a "valid" chain (analytics cache refreshed).
  _diskMatchesMemory() {
    try {
      const fresh = new AuditLog(this.path, this.hmacKey ? { hmacKey: this.hmacKey, maxFileBytes: this.maxFileBytes ?? undefined } : { hmacKey: null, maxFileBytes: this.maxFileBytes ?? undefined });
      // Ctor verified the on-disk chain and set corrupt on failure;
      // verify() again here doubled the touch-append cost (round37).
      return !fresh.corrupt
        && fresh.entries.length === this.entries.length
        && fresh.lastHash === this.lastHash;
    } catch { return false; }
  }
  append(entryIn) {
    if (this._appending) throw new Error("audit append reentrancy refused (fail-closed)");
    this._appending = true; // before ANY getter runs: agentDid/action getters re-entering append used to invert seq order
    try {
      if (!entryIn || typeof entryIn !== "object" || !("action" in entryIn) || !("decision" in entryIn))
        throw new TypeError("audit append requires {action, decision} (fail-closed)");
      for (const k of Object.keys(entryIn))
        if (!["agentDid","action","decision","reasons","approver"].includes(k))
          throw new TypeError(`unknown audit entry field '${k.slice(0, 64)}' (fail-closed: silently dropped fields hide caller bugs)`);
      const { agentDid, action, decision, reasons, approver = null } = entryIn;
      // Snapshot ONCE: redact + digest must describe the same action.
      // A flipping getter used to log action A with digest of B, and
      // verify() still passed because it never re-digests the action.
      const snap = snapshotAction(action);
      // A non-object action / non-string reasons entry would be stored
      // verbatim and then fail verify()'s own field-type check forever
      // (one畸形 input bricks the chain). Refuse at append.
      if (!snap || typeof snap !== "object" || Array.isArray(snap))
        throw new TypeError("audit action must be an object (fail-closed)");
      if (reasons !== undefined && (!Array.isArray(reasons) || reasons.some((r) => typeof r !== "string")))
        throw new TypeError("audit reasons must be an array of strings (fail-closed)");
      return this.#appendInner(agentDid, snap, decision, reasons, approver);
    } finally { this._appending = false; }
  }
  #appendInner(agentDid, action, decision, reasons, approver) {
    if (this.corrupt) throw new Error("audit log corrupt (" + this.corrupt.why + ") — refusing to append (fail-closed)");
    // JSON-normalize stored fields BEFORE hashing: canonical() tags
    // NaN/undefined distinctly, but JSON.stringify on disk turns them
    // into null/drops keys — the reloaded chain then failed its own
    // hash and one畸形 action permanently poisoned the audit file.
    const jsonSafe = (v, depth = 0) => {
      if (depth > 64) return null;
      if (v === undefined || (typeof v === "number" && !Number.isFinite(v))) return null;
      if (v === null || typeof v !== "object") return typeof v === "bigint" ? String(v) : v;
      if (v instanceof Date) return Number.isNaN(v.getTime()) ? null : v.toISOString();
      if (Array.isArray(v)) return v.map((x) => jsonSafe(x, depth + 1));
      const out = {};
      for (const k of Object.keys(v)) if (v[k] !== undefined) out[k] = jsonSafe(v[k], depth + 1);
      return out;
    };
    const entry = {
      seq: this.entries.length, ts: new Date().toISOString(),
      // Stored form is 256 chars: redact a 512-char window covering
      // it (a secret crossing the 256 boundary is still recognized
      // whole) instead of redacting a 64KB identity string (round33).
      agentDid: typeof agentDid === "string" && agentDid ? redact(stripAuditInvisible(agentDid.slice(0, 512))).slice(0, 256) : "offline:no-did", // slice BEFORE regex (round37: 20MB DID fully processed)
      action: (() => { let r = jsonSafe(redact(action));
        if (r && typeof r === "object" && !Array.isArray(r) && typeof r.type === "string")
          r = { ...r, type: stripAuditInvisible(r.type) }; // round46 B4
        const j = JSON.stringify(r) ?? "";
        // Round-38: deadline-expired redact can return a bare string;
        // storing it would brick verify()'s action-object check.
        return (!r || typeof r !== "object" || Array.isArray(r) || Buffer.byteLength(j, "utf8") > 65_536)
          ? { __gatekeeper_truncated: true, bytes: Buffer.byteLength(j, "utf8"), type: typeof r?.type === "string" ? stripAuditInvisible(r.type).slice(0, 64) : "unknown" } : r; })(),
      actionDigest: actionDigest(action),
      decision: DECISIONS.has(decision) ? decision : "require_approval",
      // Reasons are judged as a WHOLE array too (round35): a secret
      // sharded across reason strings ("sk-A","b3dE",...) survived
      // per-item redaction verbatim in the audit file.
      reasons: jsonSafe((() => { const rs = (Array.isArray(reasons) ? reasons : []).slice(0, 50)
          .map((r) => stripAuditInvisible(String(r)).slice(0, 1024)); // round45 B3 + round46 B4: bidi/invisible never stored
        if (rs.length > 1 && scanPayload(rs)) {
          const whole = redact(rs);
          if (Array.isArray(whole)) return whole.map((r) => String(r).slice(0, 512));
          return rs.map(() => "[REDACTED]");
        }
        return rs.map((r) => redact(r).slice(0, 512)); })()), // stored form is 512 chars: redact a bounded window covering it (50x100KB reasons DoS)
      approver: typeof approver === "string"
        ? (redact(approver.slice(0, 512)) !== approver.slice(0, 512) ? "[REDACTED]" // window covers stored 200 (round33)
          : stripAuditInvisible(approver).slice(0, 200)) : null,
      prev: this.lastHash,
    };
    // Round-40 cross-field shard: a secret split across action fields /
    // reasons / approver survived per-field redaction and landed in the
    // audit file reconstructable. Judge the joined leaves as a whole;
    // on a hit, blank the stored payload (hash still binds the entry).
    {
      // Round-45 B1: leaves missed agentDid, approver >64, action
      // KEYS, and prev reasons/agentDid/approver — a secret split
      // agentDid+action.data (or prev-reasons+this-entry) landed
      // verbatim reconstructable. All stored attacker-controlled
      // fields join, both orders scanned, agentDid blanked on hit.
      // Hash/prev/digest fields stay out (digests, not shards).
      const leaves = []; // {s, frag} frag = counts for prefix-less shard rule
      // Round-46 B1: leaf-budget overflow was silent — marker head +
      // 4100 filler fields + tail stored the tail verbatim because
      // the walk stopped before reaching it. Overflow blanks the
      // payload (fail-closed), never truncates the scan quietly.
      let leavesOverflow = false;
      const walk = (v, d = 0, frag = true) => {
        if (leaves.length > 4096) { leavesOverflow = true; return; }
        if (d > 32) { if (typeof v === "string" ? v.length > 0 : (v && typeof v === "object" && Object.keys(v).length > 0)) leavesOverflow = true; return; }
        if (typeof v === "string") leaves.push({ s: v, frag });
        else if (Array.isArray(v)) v.forEach((x) => walk(x, d + 1, frag));
        else if (v && typeof v === "object")
          for (const [k, x] of Object.entries(v)) { leaves.push({ s: k, frag: false, key: true }); walk(x, d + 1, frag); } };
      const entryLeaves = (e) => {
        const before = leaves.length;
        // Synthetic placeholder is not attacker-controlled; joining it
        // with keys manufactured a false secret (round50 r11-2).
        if (typeof e.agentDid === "string" && e.agentDid !== "offline:no-did") leaves.push({ s: e.agentDid, frag: false });
        walk(e.action); walk(e.reasons);
        if (typeof e.approver === "string") leaves.push({ s: e.approver, frag: false });
        return leaves.slice(before);
      };
      const cur = entryLeaves(entry);
      const curOverflow = leavesOverflow;
      const joined = cur.map((x) => x.s).join("");
      const joinedRev = [...cur].reverse().map((x) => x.s).join("");
      // Prefix-less windows: two+ mixed-case/digit alnum fragments
      // totalling 32+ chars are a sharded secret body even when the
      // known prefix (sk-proj- etc.) was never stored. Identity
      // leaves (agentDid/approver/keys) do not count as fragments.
      const frags = cur.filter((x) => x.frag && /^[A-Za-z0-9_-]{12,}$/.test(x.s)
        && /[a-z]/.test(x.s) && /[A-Z]/.test(x.s) && /[0-9]/.test(x.s));
      // r48: short chunks (6-11), lowercase+digit bodies, and
      // secret-as-keys all leaked verbatim. Token-like leaves
      // (values or keys, >=6 alnum, digit or mixed-case, not a
      // plain word/hex digest) totalling 32+ across 2+ leaves are
      // a sharded body. Identity leaves agentDid/approver excluded
      // via frag flag on values; keys carry frag:false but are
      // attacker-controlled, so include key leaves by shape only
      // when they are not ordinary identifiers (digit+mixed).
      const tokenLeaf = (x) => /^[A-Za-z0-9_-]{6,}$/.test(x.s)
        && !/^[0-9a-f]{32,}$/i.test(x.s)
        && ((/[0-9]/.test(x.s) && /[a-zA-Z]/.test(x.s))
            || (/[a-z]/.test(x.s) && /[A-Z]/.test(x.s) && x.s.length >= 8));
      const frags48 = cur.filter((x) => tokenLeaf(x)
        && (x.frag || (x.key && /[0-9]/.test(x.s) && /[a-z]/.test(x.s) && /[A-Z]/.test(x.s))));
      const sharded = (frags.length >= 2
        && frags.reduce((a, x) => a + x.s.length, 0) >= 32)
        || (frags48.length >= 2
          && frags48.reduce((a, x) => a + x.s.length, 0) >= 32
          && frags48.some((x) => x.s.length >= 8));
      const prev = [];
      for (const pe of this.entries.slice(-8)) prev.push(...entryLeaves(pe));
      const prevJoined = prev.map((x) => x.s).join("").slice(-16384); // round43: cap cross-entry scan tax
      const curHit = joined.length >= 16
        && (scanPayload([joined]) || scanPayload([joinedRev]));
      const crossEntry = !curHit && joined.length >= 4 && prevJoined.length > 0
        && (scanPayload([prevJoined + joined]) || scanPayload([joined + prevJoined])
          // Round-47 F1: frag-only joins — identity/key leaves between
          // the two halves kept them from ever being adjacent.
          || (() => { const pf = prev.filter((x) => x.frag).map((x) => x.s).join("").slice(-4096);
              const cf = cur.filter((x) => x.frag).map((x) => x.s).join("");
              return pf && cf && (scanPayload([pf + cf]) || scanPayload([cf + pf])
                || prev.filter((x) => x.frag).some((x) => cur.filter((y) => y.frag)
                    .some((y) => scanPayload([x.s + y.s]) || scanPayload([y.s + x.s])))); })());
      // Head shard already per-field redacted to a marker (agentDid/
      // reasons/approver half of a secret): the verbatim tail token
      // in this entry is partial credential disclosure. Marker in
      // this or a recent entry + token/digit tail here blanks.
      const hasMarker = cur.some((x) => x.s.includes("[REDACTED]"))
        || prev.some((x) => x.s.includes("[REDACTED]"));
      const tailFrag = cur.some((x) => x.frag
        && ((/^[A-Za-z0-9_-]{16,}$/.test(x.s) && /[a-z]/.test(x.s) && /[0-9]/.test(x.s))
          || /^\d{8,}$/.test(x.s)));
      // Round-46 B2: marker memory does not expire after 8 entries —
      // a strong high-entropy tail blanks whenever any earlier entry
      // carried a redaction marker (cached scan, not per-append O(n)).
      if (this._seenMarker === undefined)
        this._seenMarker = this.entries.some((e) => JSON.stringify(e).includes("[REDACTED]"));
      const strongTail = cur.some((x) => x.frag
        && ((/^[A-Za-z0-9_-]{20,}$/.test(x.s) && /[a-z]/.test(x.s) && /[A-Z]/.test(x.s) && /[0-9]/.test(x.s)
             && !/^[0-9a-f]{64}$/i.test(x.s))
          || /^\d{12,}$/.test(x.s)));
      const crossSharded48 = (() => {
        const pf = prev.filter((x) => tokenLeaf(x) && x.frag);
        const cf = cur.filter((x) => tokenLeaf(x) && x.frag);
        if (!pf.length || !cf.length) return false;
        const tot = [...pf.slice(-4), ...cf].reduce((a, x) => a + x.s.length, 0);
        return tot >= 32 && cf.some((x) => x.s.length >= 8)
          && pf.slice(-4).some((x) => x.s.length >= 6);
      })();
      if (curOverflow || sharded || crossEntry || crossSharded48 || curHit || (hasMarker && tailFrag)
          || (this._seenMarker && strongTail)) {
        entry.action = { __gatekeeper_truncated: true, bytes: Buffer.byteLength(JSON.stringify(entry.action) ?? "", "utf8"),
          type: typeof entry.action?.type === "string" ? stripAuditInvisible(entry.action.type).slice(0, 64) : "unknown" };
        entry.reasons = entry.reasons.map(() => "[REDACTED]");
        if (entry.approver) entry.approver = "[REDACTED]";
        entry.agentDid = "[REDACTED]";
      }
      if (hasMarker || curOverflow) this._seenMarker = true;
    }
    entry.hash = hash(canonical(entry));
    if (this.hmacKey) entry.mac = this.macFor(entry);
    let diskVerified = false;
    // Round-37: verify the on-disk chain BEFORE taking the lock when
    // the stamp moved (touch/same-size edit); inside the lock, an
    // unchanged stamp skips the re-verify, so lock hold time stays
    // O(append) instead of O(chain). A stamp that moves again
    // between pre-verify and lock still re-verifies under the lock.
    let preVerifiedStamp = null;
    if (this.path && (this.fileSize ?? 0) > 0
        && (!this._verifyCache || !this._verifyCache.ok || this._verifyCache.stamp !== this._fileStamp())) {
      const stampBefore = this._fileStamp();
      try { if (existsSync(this.path) && statSync(this.path).size === this.fileSize
          && this._diskMatchesMemory() && this._fileStamp() === stampBefore)
        preVerifiedStamp = stampBefore; } catch {}
    }
    // Round-38: size-change (external append) reload+verify OUTSIDE
    // the lock; inside, an unchanged stamp adopts the pre-verified
    // chain, so lock hold stays O(append) instead of O(chain). A stamp
    // that moves again before the lock falls back to in-lock reload.
    let preAdopt = null;
    if (this.path) {
      try {
        const curSize = existsSync(this.path) ? statSync(this.path).size : 0;
        if (curSize !== (this.fileSize ?? 0)) {
          const stampBefore = this._fileStamp();
          const fresh = this._trySuffixAdopt(curSize)
            || new AuditLog(this.path, this.hmacKey ? { hmacKey: this.hmacKey, maxFileBytes: this.maxFileBytes ?? undefined } : { hmacKey: null, maxFileBytes: this.maxFileBytes ?? undefined });
          const extendsUs = fresh.entries.length >= this.entries.length
            && (this.entries.length === 0 || fresh.entries[this.entries.length - 1]?.hash === this.lastHash);
          if (!fresh.corrupt && extendsUs && this._fileStamp() === stampBefore)
            preAdopt = { fresh, stamp: stampBefore };
        }
      } catch {}
    }
    if (this.path) {
      // Cross-process lock (O_EXCL lockfile, bounded spin) + external-change
      // guard: concurrent appenders serialize instead of forking the chain.
      const lock = this.#acquireLock();
      try {
        if (existsSync(this.path)) {
          const lst = lstatSync(this.path);
          if (lst.isSymbolicLink() || !lst.isFile())
            throw new Error("audit path is not a regular file (fail-closed: refusing symlink/device/FIFO)");
        }
        let cur = existsSync(this.path) ? statSync(this.path).size : 0;
        if (cur !== (this.fileSize ?? 0)) {
          // Another writer appended (or the file was truncated): reload
          // and adopt only a verified chain that extends our head
          // (round38: pre-verified outside the lock when stamp held).
          const fresh = (preAdopt && preAdopt.stamp === this._fileStamp()) ? preAdopt.fresh
            : (this._trySuffixAdopt(cur)
              || new AuditLog(this.path, this.hmacKey ? { hmacKey: this.hmacKey, maxFileBytes: this.maxFileBytes ?? undefined } : { hmacKey: null, maxFileBytes: this.maxFileBytes ?? undefined }));
          const extendsUs = fresh.entries.length >= this.entries.length
            && (this.entries.length === 0 || fresh.entries[this.entries.length - 1]?.hash === this.lastHash);
          if (fresh.corrupt || !extendsUs)
            throw new Error("audit file changed externally and does not extend our chain — refusing to fork");
          this.entries = fresh.entries; this.lastHash = fresh.lastHash; this.fileSize = fresh.fileSize; this._fileHasher = fresh._fileHasher?.copy() ?? null;
          diskVerified = true; // fresh ctor already verified the on-disk chain; _diskMatchesMemory would re-verify it all again under the lock
          this._cacheVerify(true);
          entry.seq = this.entries.length; entry.prev = this.lastHash;
          entry.hash = hash(canonical((({ hash: _h, mac: _m, ...rest }) => rest)(entry)));
          if (this.hmacKey) entry.mac = this.macFor(entry);
          cur = this.fileSize ?? cur;
        }
        if (this.maxFileBytes !== null && cur >= this.maxFileBytes)
          throw new Error("audit file reached maxFileBytes — rotate: anchor a checkpoint, start a new log, keep the old file (fail-closed, never silently truncate)");
        // Stamp changed since the cache was recorded (or no cache):
        // fully verify the on-disk chain before appending. Appending
        // first and refreshing the cache after would turn chainValid
        // back to true over a same-size tampered middle entry.
        if (cur > 0 && !diskVerified && !(preVerifiedStamp && preVerifiedStamp === this._fileStamp())
            && (!this._verifyCache || !this._verifyCache.ok || this._verifyCache.stamp !== this._fileStamp())) {
          if (!this._diskMatchesMemory()) {
            this.corrupt = { line: 0, why: "audit file changed externally and does not match the loaded chain (tamper?)" };
            this._cacheVerify(false);
            throw new Error("audit file tampered externally — refusing to append over it (fail-closed)");
          }
          diskVerified = true;
        }
        if (preVerifiedStamp && preVerifiedStamp === this._fileStamp()) diskVerified = true;
        if (cur > 0) {
          // Same-size tamper check: tail entry must match our head/seq.
          // Read only the tail chunk (whole-file read per append is
          // O(n^2) IO on a long-lived log); expand only if the last
          // line itself is longer than the chunk.
          let tail = null;
          for (let chunk = 65_536; ; chunk *= 4) {
            const start = Math.max(0, cur - chunk);
            const fd = openRegularSync(this.path, fsConstants.O_RDONLY);
            let text;
            try { const b = Buffer.alloc(cur - start); readSync(fd, b, 0, b.length, start); text = b.toString("utf8"); }
            finally { closeSync(fd); }
            const lines = text.split("\n").filter((l) => l.trim());
            try { tail = parseActionJson(lines.at(-1).replace(/^\uFEFF/, "")); break; } // round43 BOM single-entry
            catch { if (start === 0) throw new Error("audit tail unparseable (fail-closed)"); }
          }
          if (tail.seq !== this.entries.length - 1 || tail.hash !== this.lastHash)
            throw new Error("audit file head changed externally — refusing to fork chain");
          // Same-size edit of the tail entry itself (decision flipped,
          // hash field untouched) must also refuse: recompute its hash.
          const { hash: th, mac: tm, ...trest } = tail;
          let tailOk = false;
          try { tailOk = digestEqual(hash(canonical(trest)), th)
              && (!this.hmacKey || (tm && digestEqual(this.macFor(tail), tm))); } catch { tailOk = false; }
          if (!tailOk)
            throw new Error("audit tail entry tampered externally — refusing to fork chain");
        }
        // Round-43: trailing blank lines/whitespace are tolerated on
        // load, but appending after them turned them into a corrupt
        // MIDDLE blank line (permanent brick). Normalize the tail
        // under the lock: truncate to the last entry byte.
        if (cur > 0 && this.entries.length) {
          let end = cur;
          outer: while (end > 0) {
            const start = Math.max(0, end - 65536);
            const fdT = openRegularSync(this.path, fsConstants.O_RDONLY);
            let b; try { b = Buffer.alloc(end - start); readSync(fdT, b, 0, b.length, start); }
            finally { closeSync(fdT); }
            for (let i = b.length - 1; i >= 0; i--) {
              if (![9, 10, 13, 32].includes(b[i])) { end = start + i + 1; break outer; }
            }
            end = start;
          }
          if (end > 0 && end < cur) {
            this.#assertLock(lock);
            const fdW = openRegularSync(this.path, fsConstants.O_RDWR);
            try { ftruncateSync(fdW, end); fsyncSync(fdW); } finally { closeSync(fdW); }
            cur = end; this.fileSize = end; this._fileHasher = null; // truncated: known-bytes hash no longer describes file
          }
        }
        let prefix = "";
        if (cur > 0) {
          const tailFd = openRegularSync(this.path, fsConstants.O_RDONLY);
          try { const b = Buffer.alloc(1); readSync(tailFd, b, 0, 1, cur - 1); if (b[0] !== 10) prefix = "\n"; }
          finally { closeSync(tailFd); }
        }
        const line = prefix + JSON.stringify(entry) + "\n";
        const lineBytes = Buffer.byteLength(line);
        this.#assertLock(lock); // round42 fencing: stolen lock must not write
        const curNow = existsSync(this.path) ? statSync(this.path).size : 0;
        if (curNow !== cur) throw new Error("audit file changed under lock — refusing to fork chain (fail-closed)");
        if (this.maxFileBytes !== null && curNow + lineBytes > this.maxFileBytes)
          throw new Error("audit append would exceed maxFileBytes — rotate: anchor a checkpoint, start a new log (fail-closed)");
        const auditExisted = existsSync(this.path);
        const fd = openRegularSync(this.path, fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_APPEND, 0o600); // audit metadata is owner-only; never follow a swapped-in symlink, never block on a FIFO
        if (!auditExisted) fsyncDirSync(this.path);
        try {
          try { fchmodSync(fd, 0o600); } catch {} // tighten pre-existing 0644 files too
          const buf = Buffer.from(line);
          let off = 0;
          while (off < buf.length) { const n = writeSync(fd, buf, off, buf.length - off); if (n <= 0) throw new Error("audit write made no progress (fail-closed)"); off += n; }
          fsyncSync(fd);
        } finally { closeSync(fd); }
        if (this._fileHasher && (this.fileSize ?? 0) === curNow) this._fileHasher.update(Buffer.from(line)); else if ((this.fileSize ?? 0) !== curNow) this._fileHasher = null;
        this.fileSize = curNow + lineBytes;
      } finally { this.#releaseLock(lock); }
    }
    const cacheWasValid = this._verifyCache?.ok && this._verifyCache.entries === this.entries.length && this._verifyCache.head === this.lastHash;
    this.entries.push(entry); this.lastHash = entry.hash;
    if (cacheWasValid || diskVerified) this._cacheVerify(true);
    else this._verifyCache = null;
    return entry;
  }
  // expectedHead: a previously exported checkpoint hash. Without it, tail
  // truncation is undetectable by ANY hash chain — export checkpoints.
  // Keyed logs verify only with the key: a MAC'd entry checked without
  // (or with the wrong) key fails closed instead of silently downgrading.
  // round40 (GPT-6 + Sol): verify() must check the backing FILE, not only
  // stale in-memory entries — a same-size edit after load was invisible.
  // Round-43 incremental adopt: alternating writers made every append
  // reload+verify the whole chain (O(n^2)). If the file only grew,
  // read the suffix from our known size and verify just those entries
  // link to our head (seq/prev/hash/MAC). Any doubt -> full reload.
  _trySuffixAdopt(curSize) {
    try {
      const base = this.fileSize ?? 0;
      if (!this.path || base <= 0 || curSize <= base || this.corrupt || !this._fileHasher) return null;
      if (curSize > 268_435_456 || curSize - base > 16_777_216) return null; // round44: unbounded suffix alloc DoS; full reload enforces cap
      const fd = openRegularSync(this.path, fsConstants.O_RDONLY);
      let text, suffixBuf;
      try {
        // Round-44 (r38B4): suffix-only verification adopted a chain
        // whose PREFIX was same-size tampered (allow->deny!) while
        // another writer appended. Prove prefix bytes are exactly
        // the bytes we loaded/wrote before trusting the suffix.
        const prefixHasher = createHash("sha256");
        for (let off = 0; off < base;) {
          const b = Buffer.alloc(Math.min(1_048_576, base - off));
          const n = readSync(fd, b, 0, b.length, off);
          if (n <= 0) return null;
          prefixHasher.update(b.subarray(0, n)); off += n;
        }
        if (!digestEqual(prefixHasher.digest("hex"), this._fileHasher.copy().digest("hex"))) return null;
        suffixBuf = Buffer.alloc(curSize - base);
        let off = 0; while (off < suffixBuf.length) { const n = readSync(fd, suffixBuf, off, suffixBuf.length - off, base + off); if (n <= 0) break; off += n; }
        if (off !== suffixBuf.length) return null;
        text = suffixBuf.toString("utf8");
      } finally { closeSync(fd); }
      // Blank lines in the suffix would become corrupt middle blanks;
      // a leading newline after a newline-terminated prefix likewise.
      // Anything but clean entry lines -> full reload decides.
      if (!/^[^\n]+\n([^\n]+\n)*$/.test(text) && !/^[^\n]+$/.test(text)) return null;
      const lines = text.split("\n").filter((l) => l.trim());
      if (!lines.length) return null;
      const added = [];
      let prev = this.lastHash;
      for (let i = 0; i < lines.length; i++) {
        const e = parseActionJson(lines[i].replace(/^\uFEFF/, ""));
        if (!e || e.seq !== this.entries.length + i || e.prev !== prev) return null;
        const ALLOWED = new Set(["seq","ts","agentDid","action","actionDigest","decision","reasons","approver","prev","hash","mac"]);
        if (Object.keys(e).some((k) => !ALLOWED.has(k))) return null;
        if (typeof e.ts !== "string" || Number.isNaN(Date.parse(e.ts)) || typeof e.agentDid !== "string"
          || !e.action || typeof e.action !== "object" || Array.isArray(e.action) || !DECISIONS.has(e.decision)
          || !Array.isArray(e.reasons) || e.reasons.some((r) => typeof r !== "string")
          || !/^[0-9a-f]{64}$/.test(e.actionDigest ?? "") || !/^[0-9a-f]{64}$/.test(e.prev ?? "")
          || !/^[0-9a-f]{64}$/.test(e.hash ?? "")
          || !(e.approver === null || typeof e.approver === "string")) return null;
        const { hash: h, mac, ...rest } = e;
        if (!digestEqual(hash(canonical(rest)), h)) return null;
        if (mac !== undefined || this.hmacKey) {
          if (!this.hmacKey || !mac || !digestEqual(this.macFor(e), mac)) return null;
        }
        added.push(e); prev = h;
      }
      const h = this._fileHasher.copy(); h.update(suffixBuf);
      return { entries: [...this.entries, ...added], lastHash: prev, fileSize: curSize, corrupt: null, _fileHasher: h };
    } catch { return null; }
  }
  verify(expectedHead = null) {
    if (this.corrupt) return { ok: false, at: this.corrupt.line, why: this.corrupt.why };
    if (this.path) {
      let fresh;
      try { fresh = new AuditLog(this.path, this.hmacKey ? { hmacKey: this.hmacKey, maxFileBytes: this.maxFileBytes ?? undefined } : { hmacKey: null, maxFileBytes: this.maxFileBytes ?? undefined }); }
      catch { return { ok: false, why: "audit file unreadable/not a regular file (fail-closed)" }; }
      if (fresh.corrupt) return { ok: false, at: fresh.corrupt.line, why: "on-disk chain corrupt: " + fresh.corrupt.why };
      if (fresh.entries.length < this.entries.length
          || (this.entries.length > 0 && fresh.entries[this.entries.length - 1]?.hash !== this.lastHash))
        return { ok: false, why: "on-disk chain diverged from loaded chain (truncated/rewritten since load, fail-closed)" };
      if (fresh.entries.length > this.entries.length) { // external append: adopt disk truth
        this.entries = fresh.entries; this.lastHash = fresh.lastHash; this.fileSize = fresh.fileSize; this._fileHasher = fresh._fileHasher?.copy() ?? null; this._stale = false;
      }
      // Round-43: fresh ctor already verified the disk chain; a second
      // _verifyMemory pass doubled verify cost.
      if (expectedHead !== null && expectedHead !== undefined && !digestEqual(this.lastHash, expectedHead))
        return { ok: false, why: "head mismatch — log truncated or extended since checkpoint", head: this.lastHash };
      this._cacheVerify(true);
      return { ok: true, entries: this.entries.length, head: this.lastHash, keyed: Boolean(this.hmacKey) };
    }
    return this._verifyMemory(expectedHead);
  }
  _verifyMemory(expectedHead = null) {
    if (this.corrupt) return { ok: false, at: this.corrupt.line, why: this.corrupt.why };
    let prev = GENESIS;
    for (let i = 0; i < this.entries.length; i++) {
      const e = this.entries[i];
      if (!e || typeof e !== "object") return { ok: false, at: i, why: "entry is not an object" };
      if (e.seq !== i) return { ok: false, at: i, why: `seq mismatch (got ${e.seq}) — entry removed/reordered` };
      const ALLOWED = new Set(["seq","ts","agentDid","action","actionDigest","decision","reasons","approver","prev","hash","mac"]);
      if (Object.keys(e).some((k) => !ALLOWED.has(k))) return { ok: false, at: i, why: "unexpected entry field" };
      if (typeof e.ts !== "string" || Number.isNaN(Date.parse(e.ts)) || typeof e.agentDid !== "string" || !e.action || typeof e.action !== "object" || Array.isArray(e.action) || !DECISIONS.has(e.decision)
        || !Array.isArray(e.reasons) || e.reasons.some((r) => typeof r !== "string")
        || !/^[0-9a-f]{64}$/.test(e.actionDigest ?? "") || !/^[0-9a-f]{64}$/.test(e.prev ?? "")
        || !/^[0-9a-f]{64}$/.test(e.hash ?? "") || !Array.isArray(e.reasons)
        || !(e.approver === null || typeof e.approver === "string"))
        return { ok: false, at: i, why: "entry field types invalid" };
      if (!digestEqual(e.prev, prev)) return { ok: false, at: e.seq, why: "prev-hash mismatch" };
      const { hash: h, mac, ...rest } = e;
      // Deep/malformed entries (canonical depth cap) are a verification
      // FAILURE verdict, never a thrown TypeError: verify()/analytics()/
      // CLI --verify must report ok:false / exit 4, not crash.
      let entryHash; try { entryHash = hash(canonical(rest)); }
      catch { return { ok: false, at: e.seq, why: "entry not canonicalizable (deep/malformed entry, fail-closed)" }; }
      if (!digestEqual(entryHash, h)) return { ok: false, at: e.seq, why: "entry hash mismatch (tampered)" };
      if (mac !== undefined || this.hmacKey) {
        if (!this.hmacKey) return { ok: false, at: e.seq, why: "entry is HMAC-keyed but no key supplied (fail-closed)" };
        let macOk = false; try { macOk = !!mac && digestEqual(this.macFor(e), mac); } catch { macOk = false; }
        if (!macOk) return { ok: false, at: e.seq, why: "entry MAC mismatch (rewritten without key?)" };
      }
      prev = h;
    }
    if (expectedHead !== null && expectedHead !== undefined && !digestEqual(prev, expectedHead)) return { ok: false, why: "head mismatch — log truncated or extended since checkpoint", head: prev };
    return { ok: true, entries: this.entries.length, head: prev, keyed: Boolean(this.hmacKey) };
  }
  checkpoint() {
    if (this.corrupt) throw new Error("audit log corrupt — refusing checkpoint (fail-closed)");
    // Round-43: never export a head the disk no longer holds
    // (external truncation/tamper); verify() adopts external appends.
    if (this.path) { const v = this.verify();
      if (!v.ok) throw new Error("audit log diverged from disk — refusing checkpoint (fail-closed): " + v.why); }
    const cp = { entries: this.entries.length, head: this.lastHash, keyed: Boolean(this.hmacKey), exportedAt: new Date().toISOString() };
    if (this.hmacKey) cp.headMac = createHmac("sha256", this.hmacKey)
      .update(canonical({ entries: cp.entries, head: cp.head, exportedAt: cp.exportedAt })).digest("hex");
    return Object.freeze(cp); // round45 B3: checkpoint is immutable evidence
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
    await put.call(sink, { ...cp }); // sink gets its own copy: it cannot rewrite the caller's checkpoint (round45 B3)
    return Object.freeze({ ...cp });
  }
  // Verify the current log against a previously anchored checkpoint:
  // the anchored head must appear as a prefix of the current chain
  // (log may have grown since), and keyed checkpoints must carry a
  // valid headMac. Any shrink/rewrite across the anchor fails.
  verifyAgainstAnchor(cpRaw) {
    // Round-41: whitelist-snapshot once — flipping getters let the MAC
    // verify entries=1 while the anchored conclusion read entries=2.
    let cp; try {
      if (!cpRaw || typeof cpRaw !== "object") return { ok: false, why: "malformed anchor checkpoint" };
      if (Object.keys(cpRaw).some((k) => !["entries","head","keyed","exportedAt","headMac"].includes(k)))
        return { ok: false, why: "malformed anchor checkpoint" };
      cp = { entries: cpRaw.entries, head: cpRaw.head, keyed: cpRaw.keyed,
        exportedAt: cpRaw.exportedAt, headMac: cpRaw.headMac };
    } catch { return { ok: false, why: "malformed anchor checkpoint" }; }
    if (typeof cp.head !== "string" || !/^[0-9a-f]{64}$/.test(cp.head) || !Number.isInteger(cp.entries) || cp.entries < 0
        || (cp.exportedAt !== undefined && Number.isNaN(Date.parse(cp.exportedAt)))
        || Object.keys(cp).some((k) => !["entries","head","keyed","exportedAt","headMac"].includes(k)))
      return { ok: false, why: "malformed anchor checkpoint" };
    if (this.hmacKey || cp.keyed || cp.headMac !== undefined) {
      // Keyed log: anchor MUST carry a valid MAC — no downgrade to unkeyed.
      if (!this.hmacKey) return { ok: false, why: "anchor is HMAC-keyed but no key supplied (fail-closed)" };
      let expect; try { expect = createHmac("sha256", this.hmacKey)
        .update(canonical({ entries: cp.entries, head: cp.head, exportedAt: cp.exportedAt })).digest("hex"); }
      catch { return { ok: false, why: "anchor checkpoint not canonicalizable (fail-closed)" }; }
      if (!cp.headMac || !digestEqual(expect, cp.headMac)) return { ok: false, why: "anchor headMac invalid (forged anchor?)" };
    }
    const v = this.verify(); // disk-aware first: reloads external appends, rejects tamper
    if (!v.ok) return v;
    if (cp.entries > this.entries.length)
      return { ok: false, why: "log shorter than anchor — tail truncated since anchoring" };
    const prefixHead = cp.entries === 0 ? GENESIS : this.entries[cp.entries - 1]?.hash;
    if (!prefixHead || !digestEqual(prefixHead, cp.head))
      return { ok: false, why: "anchored head not a prefix of current chain — history rewritten" };
    return { ok: true, anchoredEntries: cp.entries, entries: this.entries.length, head: v.head };
  }
  // analytics() must not re-verify the whole chain on every call (M1):
  // the chain is verified on load and append maintains the head, so a
  // cached verdict is reused while entries/head and the backing file's
  // size+mtime are unchanged. Any external file change re-verifies.
  // verify() itself always does the full check. Boundary: in-memory
  // tampering with this.entries that preserves length+head is only
  // caught by an explicit verify(), not by analytics().
  _fileStamp() {
    if (!this.path) return null;
    // ino+ctime cannot be restored with utime (ctime) or same-size
    // rewrite+rename (ino): size+mtime alone let a same-size tamper
    // with restored mtime pass analytics/append as valid.
    try { const st = statSync(this.path); return st.ino + ":" + st.size + ":" + st.mtimeMs + ":" + st.ctimeMs; } catch { return "missing"; }
  }
  _cacheVerify(ok) {
    this._verifyCache = { ok, entries: this.entries.length, head: this.lastHash, stamp: this._fileStamp() };
  }
  _chainValidCached() {
    if (this.corrupt) return false;
    const c = this._verifyCache;
    if (c && c.entries === this.entries.length && c.head === this.lastHash && c.stamp === this._fileStamp())
      return c.ok;
    let ok = false;
    try { ok = this.verify().ok; } catch { ok = false; } // round43: verify() is disk-aware+adopting; no second fresh pass
    if (!ok) this._stale = true; else this._stale = false;
    this._cacheVerify(ok);
    return ok;
  }
  analytics() {
    const chainValid = this._chainValidCached(); // first: may reload external appends
    const dids = new Set(this.entries.map((e) => typeof e.agentDid === "string" ? e.agentDid.trim().toLowerCase() : e.agentDid)
      .filter((d) => typeof d === "string" && /^did:[a-z0-9]+:[^\s\u0000-\u001f]+$/.test(d)));
    const counts = new Map();
    for (const e of this.entries) if (DECISIONS.has(e.decision)) counts.set(e.decision, (counts.get(e.decision) || 0) + 1);
    const byDecision = Object.fromEntries(counts);
    return { totalDecisions: this.entries.length, uniqueAgentDids: dids.size, didAttribution: "self-reported, unverified (shape-checked only; not proof of distinct users)", byDecision,
      chainValid, stale: Boolean(this._stale), keyed: Boolean(this.hmacKey), head: this.lastHash, generatedAt: new Date().toISOString() };
  }
}

// Append-only JSONL file sink for anchor(): each checkpoint is one line,
// fsynced. Point it at storage the agent process cannot rewrite (separate
// volume/account) or it is only a second copy, not an anchor.
export function fileAnchorSink(path) {
  if (typeof path !== "string" || !path) throw new TypeError("anchor path must be a non-empty string");
  assertSafeStorePath(path, "anchor");
  return {
    put(cpIn) {
      // Whitelist + snapshot once: extra fields / flipping getters /
      // toJSON must not write secrets into a possibly-public anchor log.
      const cp = {};
      if (cpIn && typeof cpIn === "object") for (const k of ["head","entries","headMac","exportedAt","keyed"])
        if (k in cpIn) cp[k] = cpIn[k];
      // Round-46 B3: typeof first — an object head/headMac passed the
      // regex via toString() coercion, then toJSON() wrote a secret
      // into the anchor and poisoned readAnchors.
      if (typeof cp.head !== "string" || !/^[0-9a-f]{64}$/.test(cp.head) || !Number.isSafeInteger(cp.entries) || cp.entries < 0
          || (cp.headMac !== undefined && (typeof cp.headMac !== "string" || !/^[0-9a-f]{64}$/.test(cp.headMac)))
          || (cp.exportedAt !== undefined && (typeof cp.exportedAt !== "string" || cp.exportedAt.length > 64 || Number.isNaN(Date.parse(cp.exportedAt))))
          || (cp.keyed !== undefined && typeof cp.keyed !== "boolean"))
        throw new TypeError("anchor checkpoint malformed (refusing to write)");
      const lock = acquireAnchorLock(path + ".lock"); // round44: concurrent put truncated peers' anchors
      try {
      if (existsSync(path)) {
        const lst = lstatSync(path);
        if (lst.isSymbolicLink() || !lst.isFile())
          throw new Error("anchor path is not a regular file (fail-closed: refusing symlink/device/FIFO)");
      }
      // Round-42: crash partial tail must not brick the sink forever:
      // truncate an unparseable non-newline-terminated final line.
      let anchorPrefix = "";
      try { const rawB = readRegularBufferSync(path);
        if (rawB.length && rawB[rawB.length - 1] !== 10) {
          const cutB = rawB.lastIndexOf(10) + 1;
          let tailOk = false;
          try { const x = parseActionJson(rawB.subarray(cutB).toString("utf8").replace(/^\uFEFF/, ""));
            tailOk = !!x && typeof x.head === "string" && /^[0-9a-f]{64}$/.test(x.head)
              && (x.headMac === undefined || (typeof x.headMac === "string" && /^[0-9a-f]{64}$/.test(x.headMac)))
              && Number.isSafeInteger(x.entries) && x.entries >= 0; } catch {}
          if (!tailOk) { const fdT = openRegularSync(path, fsConstants.O_RDWR);
            try { ftruncateSync(fdT, cutB); fsyncSync(fdT); } finally { closeSync(fdT); } }
          else anchorPrefix = "\n"; // round43: complete tail w/o newline must not be concatenated
        } } catch (e) { if (!existsSync(path)) {} else throw e; }
      // Round-44: anchors are monotonic. Replaying an old checkpoint
      // (or rolling back) must not mask tail truncation.
      if (existsSync(path)) {
        const existing = readAnchors(path);
        const max = existing.reduce((a, x) => Math.max(a, x.entries), -1);
        if (cp.entries < max) throw new Error("anchor checkpoint rollback refused (entries below existing anchor, fail-closed)");
        const same = existing.find((x) => x.entries === cp.entries);
        if (same && same.head !== cp.head) throw new Error("anchor checkpoint fork refused (same entries, different head, fail-closed)");
      }
      // r49 fencing: a holder paused >30s (GC/VM suspend) had its
      // lock stolen, then wrote a rollback anchor over the stealer's
      // newer one and bricked the file non-monotonic. Assert we
      // still own the lock and the file did not grow since the
      // monotonic check before writing.
      { let cur = null; try { cur = readRegularSync(lock.lockPath, 4096); } catch {}
        if (cur !== lock.token) throw new Error("anchor lock lost (stolen as stale) — refusing to write (fail-closed fencing)"); }
      const anchorExisted = existsSync(path);
      const fd = openRegularSync(path, fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_APPEND, 0o600);
      if (!anchorExisted) fsyncDirSync(path);
      try {
        try { fchmodSync(fd, 0o600); } catch {}
        const buf = Buffer.from(anchorPrefix + JSON.stringify(cp) + "\n");
        let off = 0;
        while (off < buf.length) { const n = writeSync(fd, buf, off, buf.length - off); if (n <= 0) throw new Error("anchor write made no progress (fail-closed)"); off += n; }
        fsyncSync(fd); // durability failure must surface, never report a saved checkpoint that is not
      } finally { closeSync(fd); }
      } finally { releaseAnchorLock(lock); }
    },
  };
}
export function readAnchors(path) {
  if (typeof path !== "string" || !path) throw new TypeError("anchor path must be a non-empty string");
  assertSafeStorePath(path, "anchor");
  if (!existsSync(path)) return [];
  // Same symlink rule as the sink: readAnchors must not follow a link
  // the sink would refuse to write through.
  const lst = lstatSync(path);
  if (lst.isSymbolicLink() || !lst.isFile() || lst.size > 268_435_456)
    throw new Error("anchor path is not a regular file within load cap (fail-closed: refusing symlink/device/FIFO)");
  // Strict: silently dropping a corrupt/truncated anchor line would
  // hide exactly the tail-loss anchoring exists to detect.
  const rawLines = readRegularSync(path).replace(/^\uFEFF/, "").split("\n");
  if (rawLines.length && rawLines[rawLines.length - 1] === "") rawLines.pop();
  const lastNonBlank = rawLines.reduce((a, l, i) => l.trim() ? i : a, -1);
  if (rawLines.some((l, i) => i < lastNonBlank && !l.trim()))
    throw new Error("anchor file has a blank line between anchors (deleted anchor? fail-closed)");
  const anchors = rawLines.filter((l) => l.trim())
    .map((l, i) => {
      let x; try { x = parseActionJson(l); } catch { throw new Error(`anchor file corrupt at line ${i + 1} (fail-closed)`); }
      if (!x || typeof x.head !== "string" || !/^[0-9a-f]{64}$/.test(x.head) || !Number.isSafeInteger(x.entries) || x.entries < 0
          || (x.headMac !== undefined && (typeof x.headMac !== "string" || !/^[0-9a-f]{64}$/.test(x.headMac)))
          || (x.exportedAt !== undefined && typeof x.exportedAt !== "string")
          || (x.keyed !== undefined && typeof x.keyed !== "boolean"))
        throw new Error(`anchor file malformed at line ${i + 1} (fail-closed)`);
      const clean = {}; for (const k of ["head","entries","headMac","exportedAt","keyed"]) if (k in x) clean[k] = x[k];
      return clean;
    });
  for (let i = 1; i < anchors.length; i++) {
    if (anchors[i].entries < anchors[i - 1].entries)
      throw new Error("anchor file is non-monotonic (replayed/rolled-back anchor, fail-closed)");
    if (anchors[i].entries === anchors[i - 1].entries && anchors[i].head !== anchors[i - 1].head)
      throw new Error("anchor file forks at same entries (fail-closed)");
  }
  return anchors;
}
