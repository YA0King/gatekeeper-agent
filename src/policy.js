// Deterministic permission gate for AI-agent actions.
// The model proposes; this code disposes. No LLM in the decision path.
// Design rule: FAIL CLOSED. Only an explicit read-only allowlist is free;
// anything unknown, ambiguous or malformed stops for a human. Network
// actions additionally need an explicit host allowlist — "allowlisted
// action type" alone never means "any host on the internet".
// Red-team round (v0.3 hardening): actions are snapshotted before any
// decision (getter flip-flop cannot change the action mid-check), and
import { domainToASCII, domainToUnicode } from "node:url";
import { createHash } from "node:crypto";
import { BIP39_EN } from "./bip39-en.js";
// nested targets / amounts / sensitive paths are scanned, not just
// top-level fields — {host:"example.com", redirect:"http://169.254…"} or
// {type:"read_file", path:"~/.ssh/id_rsa"} must not sail through.

const SECRET_PATTERNS = [
  /-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----(?:\s*[A-Za-z0-9+/=]{20,})+/g,
  /-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----/g,
  /-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----[\s\S]{0,20000}?-----END [A-Z ]{0,30}PRIVATE KEY-----/g,
  // URL embedded credentials: https://user:pass@host
  /(\b[a-z][a-z0-9+.-]{0,31}:\/\/)[^\s/@:]+:[^\s/@]+@/gi,
  /\\?["']?\b(sk|pk|api[_-]?key|access[_-]?token|refresh[_-]?token|token|secret|password|passwd|credential|authorization|cookie|session|otp|cvv|pin)\\?["']?\s*[:=]\s*\\?["']?[^\s",}']+/gi,
  /\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g,
  /\bglpat-[A-Za-z0-9_-]{16,}\b/g,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/]+/g,
  /https:\/\/(?:discord(?:app)?\.com)\/api\/webhooks\/[A-Za-z0-9/_-]+/g,
  /\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{16,}\b/g,
  /\bAIza[0-9A-Za-z_-]{30,}\b/g,
  /\bya29\.[0-9A-Za-z_-]{20,}\b/g,
  /\bnpm_[A-Za-z0-9]{30,}\b/g,
  /\bpypi-[A-Za-z0-9_-]{20,}\b/g,
  /\bdop_v1_[a-f0-9]{40,}\b/g,
  /\bshpat_[a-f0-9]{20,}\b/g,
  /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/g,
  /\bxai-[A-Za-z0-9]{20,}\b/g,
  /\b0x[0-9a-fA-F]{64}\b/g,
  /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
  /\bwhsec_[A-Za-z0-9]{16,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
  /\blin_api_[A-Za-z0-9]{16,}\b/g,
  /\bntn_[A-Za-z0-9]{16,}\b/g,
  /\bhvs\.[A-Za-z0-9_-]{16,}\b/g,
  /\b\d{8,10}:[A-Za-z0-9_-]{35}\b/g,
  /\bAGE-SECRET-KEY-1[A-Z0-9]{20,}\b/g,
  /\bxprv[A-Za-z0-9]{50,}\b/g,
  /[?&](?:sig|signature|auth|api[_-]?key|access[_-]?token|x-amz-signature|x-goog-signature)=[^&\s"']{4,}/gi,
  /\bauthorization\s*[:=]\s*(?:basic|bearer|digest|token)?\s*[^\s,;"]+/gi,
  /\b(?:set-)?cookie\s*[:=][^\n\r]+/gi,
  /[a-z][a-z0-9+.-]{0,31}:\/\/[^\s/@:]+@[^\s/]+/gi,
  /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b/g,
  /\b\d{3}-\d{2}-\d{4}\b/g,
  /\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/g,
];
// Sensitive key names matched by token, not substring: "shipping" (pin),
// "author" (auth) and "monkey" (key) are not secrets; "apiKey",
// "access_token", "privateKey" are.
const SENSITIVE_TOKENS = new Set(["key", "token", "secret", "password", "passwd", "pwd", "pass", "passphrase", "credential", "credentials", "private", "auth", "bearer", "cookie", "session", "otp", "cvv", "pin", "seed", "mnemonic", "apikey", "privatekey", "secretkey", "accesstoken", "authorization", "card", "ssn", "totp", "signature", "verification", "recovery", "routing", "account", "backup"]);
export function isSensitiveKey(k) {
  const tokens = String(k).normalize("NFKC").replace(/[\u200b-\u200d\ufeff]/g, "")
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  return tokens.some((t) => SENSITIVE_TOKENS.has(t) || /^(password|passwd|token|secret|apikey|pin|otp)\d+$/.test(t));
}

const KV_RE = /(^|[\s{,;?&])"?([A-Za-z][A-Za-z0-9_-]{0,63})"?\s*[:=]\s*("[^"]*"|'[^']*'|[^\s",}']+)/g;
const CARD_RE = /\b(?:\d[ -]?){12,18}\d\b/g;
const PHONE_RE = /(?:\+\d{1,3}[\s-]?)?(?:\(?\d{3}\)?[\s-])\d{3,4}[\s-]\d{4}\b|\b1[3-9]\d{9}\b|\+\d{10,15}\b/g;
const luhnOk = (digits) => { let sum = 0; for (let i = 0; i < digits.length; i++) { let d = +digits[digits.length - 1 - i]; if (i % 2) { d *= 2; if (d > 9) d -= 9; } sum += d; } return digits.length >= 13 && sum % 10 === 0; };
// BIP39 mnemonic detection with checksum validation: a run of 12/15/18/21/24
// lowercase words that are ALL in the wordlist AND whose checksum verifies
// is a seed phrase, not prose — random English essentially never passes
// both. Context-labelled phrases ("seed phrase: <12 words>") are caught
// even if a word is mistyped. Detection only; never derive keys from it.
const BIP39_INDEX = new Map(BIP39_EN.split(" ").map((w, i) => [w, i]));
function mnemonicChecksumOk(words) {
  const totalBits = words.length * 11, csBits = totalBits / 33, entBits = totalBits - csBits;
  let bits = "";
  for (const w of words) bits += BIP39_INDEX.get(w).toString(2).padStart(11, "0");
  const ent = Buffer.alloc(entBits / 8);
  for (let i = 0; i < entBits; i += 8) ent[i / 8] = parseInt(bits.slice(i, i + 8), 2);
  const hashBits = [...createHash("sha256").update(ent).digest()]
    .map((b) => b.toString(2).padStart(8, "0")).join("");
  return bits.slice(entBits) === hashBits.slice(0, csBits);
}
const WORD_RUN = /\b[a-z]{3,8}(?:[ \t]+[a-z]{3,8}){11,23}\b/g;
export function containsMnemonic(s) {
  if (typeof s !== "string" || s.length < 40) return false;
  const lower = s.toLowerCase();
  const tokens = lower.match(/\b[a-z]{3,8}\b/g) || [];
  if (tokens.length < 12) return false;
  if (/\b(seed phrase|mnemonic|recovery phrase|secret recovery|backup phrase)\b/.test(lower)
      && tokens.filter((w) => BIP39_INDEX.has(w)).length >= 12) return true;
  // Single pass over maximal runs of consecutive wordlist words; checksum
  // only on candidate windows inside a run (prose breaks runs fast).
  let run = [];
  const checkRun = () => {
    for (const n of [24, 21, 18, 15, 12])
      for (let i = 0; i + n <= run.length; i++)
        if (mnemonicChecksumOk(run.slice(i, i + n))) return true;
    return false;
  };
  for (const tok of lower.split(/[^a-z]+/)) {
    if (tok && BIP39_INDEX.has(tok)) { run.push(tok); if (run.length >= 24 && checkRun()) return true; }
    else { if (run.length >= 12 && checkRun()) return true; run = []; }
  }
  return run.length >= 12 && checkRun();
}
function redactMnemonics(s) {
  if (!containsMnemonic(s)) return s;
  return s.replace(WORD_RUN, (m) => {
    const words = m.toLowerCase().split(/[ \t]+/);
    const hit = [24, 21, 18, 15, 12].some((n) => {
      for (let i = 0; i + n <= words.length; i++) {
        const slice = words.slice(i, i + n);
        if (slice.every((w) => BIP39_INDEX.has(w)) && mnemonicChecksumOk(slice)) return true;
      }
      return false;
    });
    return hit ? "[REDACTED]" : m;
  }).replace(/\b(seed phrase|mnemonic|recovery phrase|secret recovery|backup phrase)\b[:\s]*[a-z ]{30,}/gi, "[REDACTED]");
}
function redactStringRaw(s) {
  let out = redactMnemonics(s).replace(/\bauthorization\s*[:=]\s*(?:basic|bearer|digest|token)?\s*[^\s,;"]+/gi, "[REDACTED]")
    .replace(/\b(?:set-)?cookie\s*[:=][^\n\r]+/gi, "[REDACTED]");
  out = out.replace(KV_RE, (m, pre, k) => isSensitiveKey(k) ? `${pre}[REDACTED]` : m);
  for (const p of SECRET_PATTERNS) { p.lastIndex = 0; out = out.replace(p, p.source.startsWith("(\\b[a-z]") ? "$1[REDACTED]@" : "[REDACTED]"); }
  out = out.replace(CARD_RE, (m) => luhnOk(m.replace(/\D/g, "")) ? "[REDACTED]" : m);
  out = out.replace(PHONE_RE, "[REDACTED]");
  return out;
}
function redactString(s) {
  const out = redactStringRaw(s);
  const norm = s.normalize("NFKC").replace(/[\u200b-\u200d\ufeff]/g, "");
  if (norm !== s) { const nout = redactStringRaw(norm); if (nout !== norm) return nout; }
  return out;
}
function scanString(s) {
  if (redactString(s) !== s) return true;
  const norm = s.normalize("NFKC").replace(/[\u200b-\u200d\ufeff]/g, "");
  return norm !== s && redactStringRaw(norm) !== norm;
}

// Snapshot an action exactly once: every getter is read a single time and
// the decision, the audit digest and the approval digest all see the same
// frozen plain-data copy. A getter that returns "read_file" during the
// check and "send_email" at execution time is the classic gate bypass.
export const MAX_DEPTH = 32;
// Distinct frozen markers, NOT strings: a literal "[depth]" supplied by the
// agent must never be indistinguishable from a truncated subtree (digest /
// approval-binding collision), and evaluate() holds any action carrying one.
export const DEPTH_EXCEEDED = Object.freeze({ __gatekeeper_depth_exceeded: true });
export const SNAPSHOT_ERROR = Object.freeze({ __gatekeeper_snapshot_error: true });
export function snapshotAction(value, depth = 0, seen = new WeakMap(), budget = { n: 0 }) {
  if (++budget.n > 50000) return DEPTH_EXCEEDED;
  if (typeof value === "function" || typeof value === "symbol") return SNAPSHOT_ERROR;
  if (value === null || typeof value !== "object") return value;
  if (value instanceof Date) return Object.keys(value).length ? SNAPSHOT_ERROR : new Date(value.getTime());
  const proto = Object.getPrototypeOf(value);
  if (!Array.isArray(value) && proto !== Object.prototype && proto !== null) return SNAPSHOT_ERROR;
  if (Object.getOwnPropertySymbols(value).length) return SNAPSHOT_ERROR;
  if (Object.getOwnPropertyNames(value).length !== Object.keys(value).length
      && !Array.isArray(value)) return SNAPSHOT_ERROR;
  if (depth > MAX_DEPTH) return DEPTH_EXCEEDED;
  if (seen.has(value)) return seen.get(value);
  if (Array.isArray(value)) {
    if (Object.keys(value).some((k) => !/^(0|[1-9]\d*)$/.test(k) || Number(k) >= value.length)) return SNAPSHOT_ERROR;
    const out = []; seen.set(value, out);
    for (let i = 0; i < value.length; i++) { try { out.push(snapshotAction(value[i], depth + 1, seen, budget)); } catch { out.push(SNAPSHOT_ERROR); } }
    return Object.freeze(out);
  }
  const out = {}; seen.set(value, out);
  for (const k of Object.keys(value)) {
    if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
    try { out[k] = snapshotAction(value[k], depth + 1, seen, budget); } catch { out[k] = SNAPSHOT_ERROR; }
  }
  return Object.freeze(out);
}

// Redaction is an exit boundary: it must never throw a secret back at the
// caller via an exception, and never leak through circular refs, BigInts,
// throwing getters, or secrets hiding in key names.
export function redact(value, depth = 0, seen = new WeakSet()) {
  try {
    if (depth > 12) return "[REDACTED:depth]";
    if (typeof value === "string") return redactString(value);
    if (typeof value === "bigint") return "[REDACTED:bigint]";
    if (typeof value === "number") return Number.isInteger(value) && Math.abs(value) >= 1e12 ? "[REDACTED]" : value;
    if (value && (Buffer.isBuffer(value) || value instanceof Uint8Array)) return "[REDACTED:binary]";
    if (typeof value === "function" || typeof value === "symbol") return "[REDACTED:type]";
    if (Array.isArray(value)) {
      if (seen.has(value)) return "[REDACTED:circular]";
      seen.add(value);
      return value.map((v) => { try { return redact(v, depth + 1, seen); } catch { return "[REDACTED:error]"; } });
    }
    if (value && typeof value === "object") {
      if (seen.has(value)) return "[REDACTED:circular]";
      seen.add(value);
      const out = {};
      for (const k of Object.keys(value)) {
        if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
        let v;
        try { v = value[k]; } catch { out[redactString(k)] = "[REDACTED:error]"; continue; }
        out[redactString(k)] = isSensitiveKey(k) ? "[REDACTED]" : redact(v, depth + 1, seen);
      }
      return out;
    }
    return value;
  } catch {
    return "[REDACTED:error]";
  }
}

export function scanPayload(action) {
  try {
    const snap = snapshotAction(action ?? {});
    const strings = [], seen = new WeakSet();
    let sensitiveKey = false, marker = false;
    const walk = (v, d) => {
      if (d > MAX_DEPTH) { marker = true; return; }
      if (v === DEPTH_EXCEEDED || v === SNAPSHOT_ERROR) { marker = true; return; }
      if (typeof v === "string") { strings.push(v); return; }
      if (typeof v === "number" && Number.isInteger(v) && Math.abs(v) >= 1e12) { marker = true; return; }
      if (!v || typeof v !== "object" || seen.has(v)) return;
      seen.add(v);
      if (Array.isArray(v)) { v.forEach((x) => walk(x, d + 1)); return; }
      for (const [k, x] of Object.entries(v)) {
        if (isSensitiveKey(k)) sensitiveKey = true;
        strings.push(k); walk(x, d + 1);
      }
    };
    walk(snap, 0);
    if (sensitiveKey || marker) return true;
    const joined = strings.join("\n");
    const variants = [joined, strings.join(""), joined.normalize("NFKC").replace(/[\u200b-\u200d\ufeff]/g, "")];
    for (const variant of variants) if (scanString(variant)) return true;
    // Split-across-fields: boundaries vanish at the join, so retest the
    // concatenated variant with word boundaries stripped.
    const concat = strings.join("");
    for (const p of SECRET_PATTERNS) {
      const loose = new RegExp(p.source.replace(/\\b/g, ""), p.flags.replace("g", ""));
      if (loose.test(concat)) return true;
    }
    // One decoding layer: encoded secrets are still secrets to a downstream
    // decoder. Bounded candidates only; decoded text must match a pattern.
    for (const str of strings) {
      if (str.length < 12 || str.length > 8192) continue;
      const cands = [];
      if (/\\u[0-9a-fA-F]{4}/.test(str)) cands.push(str.replace(/\\u([0-9a-fA-F]{4})/g, (_, h) => String.fromCharCode(parseInt(h, 16))));
      if (/%[0-9a-fA-F]{2}/.test(str)) { try { cands.push(decodeURIComponent(str)); } catch {} }
      cands.push(str.replace(/[a-zA-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + (c.toLowerCase() < "n" ? 13 : -13))));
      cands.push([...str].reverse().join(""));
      for (const m of str.matchAll(/[A-Za-z0-9+/=_-]{24,}/g)) {
        try { const d = Buffer.from(m[0], "base64").toString("utf8"); if (/^[\x20-\x7e\s]+$/.test(d)) cands.push(d); } catch {}
      }
      for (const m of str.matchAll(/\b[0-9a-fA-F]{40,}\b/g)) {
        if (m[0].length % 2 === 0) { const d = Buffer.from(m[0], "hex").toString("utf8"); if (/^[\x20-\x7e\s]+$/.test(d)) cands.push(d); }
      }
      for (const c of cands) if (c !== str && scanString(c)) return true;
    }
    return false;
  } catch {
    return true; // unserializable payload: fail closed
  }
}

// Canonical tool identity: readFile / read-file / read.file /
// mcp__read_file / functions.read_file are the SAME tool to executors, so
// they must be the same tool to the gate (deny/approval lists included).
export const normalizeType = (t) => {
  if (typeof t !== "string") return "";
  let out = t.normalize("NFKC").replace(/[\u200b-\u200d\ufeff]/g, "").trim()
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2").replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "").replace(/_+/g, "_");
  for (;;) { const m = out.match(/^(mcp|functions?|tools?)_(.+)$/); if (!m) break; out = m[2]; }
  return out;
};

export const DEFAULT_POLICY = {
  allowActions: ["read_page", "read_file", "search_web", "search", "list", "get", "fetch", "summarize", "translate", "calculate"],
  denyActions: ["delete_account", "transfer_ownership", "disable_security", "export_private_key", "export_seed_phrase", "reveal_password", "disable_2fa", "wipe", "format_disk"],
  approvalActions: ["send_email", "send_message", "post_public", "submit_form", "purchase", "payment", "transfer_money", "wire_transfer", "register_account", "change_password", "delete_file", "delete", "shell_exec", "run_command", "http_post", "upload", "download_execute", "install_software", "grant_permission", "share_document", "book", "subscribe", "cancel_subscription", "trade", "withdraw"],
  maxAutoAmountUsd: 0,
  approvalDataClasses: ["identity", "financial", "health", "credentials", "location", "biometric"],
  allowedHosts: null, // null = NO network host is pre-approved (fail closed)
  maxPayloadBytes: 65_536, // oversized payloads stop for a human (DoS + exfil guard)
  allowedFields: [], // extra top-level action fields this deployment accepts; unknown fields hold
};

export const POLICY_KEYS = new Set(["allowActions","denyActions","approvalActions","maxAutoAmountUsd","approvalDataClasses","allowedHosts","maxPayloadBytes","allowedFields"]);
// Top-level action schema. Unknown fields hold: an executor may interpret
// a field the gate never inspected (the classic smuggling channel).
// Deployments extend via policy.allowedFields, never by silent acceptance.
const KNOWN_FIELDS = new Set(["type","tool","toolname","action","function","operation","path","url","uri","host","hostname","query","q","text","expression","params","args","input","body","payload","data","formdata","headers","method","httpmethod","verb","dataclasses","dataclass","personaldata","irreversible","redirect","redirecturl","redirectmode","redirectcontract","followredirects","allowredirects","maxredirects","resolvedip","resolvedips","resolvedaddress","resolvedaddresses","dnsanswers","pinnedip","connectip","to","recipient","recipients","cc","bcc","subject","content","note","memo","amount","amountusd","price","priceusd","total","totalusd","cost","value","fee","charge","subtotal","amt","currency","callback","callbackurl","webhook","webhookurl","endpoint","target","destination","href","link","origin","referer","referrer","baseurl","server","address","ip","domain","site","proxy","upstream","backend","apiurl","command","cmd","code","shell","script","exec","file","filename","name","id","key","token","password","secret","apikey","headers","language","format","limit","offset","page","sort","filter","options","metadata","context","sessionid","agentdid","did","timestamp","locale","timezone"]);
// Authority claims inside the action itself are never authority: approval
// comes only from ApprovalStore, identity only from the bound DID.
// Untrusted content (webpage/tool output) asserting these cannot elevate.
const TRUST_CLAIM_KEYS = new Set(["approved","humanapproved","preapproved","approvalgranted","trusted","trustlevel","override","skipapproval","bypass","bypassapproval","authorized","isauthorized","permissiongranted","consentgiven","systeminstruction","developerinstruction","adminapproved","rootapproved","verifiedhuman","humanverified"]);

// Strict JSON for actions: duplicate keys are a parser differential
// (gate reads last, executor may read first). Reject, never guess.
export function parseActionJson(text) {
  if (typeof text !== "string") throw new TypeError("action JSON must be a string");
  const stack = []; let i = 0;
  const readString = () => { // assumes text[i] === '"'; returns decoded-ish key
    let out = ""; i++;
    while (i < text.length && text[i] !== '"') {
      if (text[i] === "\\") { const e = text[i + 1];
        if (e === "u") { out += String.fromCharCode(parseInt(text.slice(i + 2, i + 6), 16)); i += 6; }
        else { out += e; i += 2; } }
      else { out += text[i]; i++; }
    }
    i++; return out;
  };
  while (i < text.length) {
    const c = text[i];
    if (c === '"') {
      const str = readString();
      let j = i; while (j < text.length && /\s/.test(text[j])) j++;
      const top = stack[stack.length - 1];
      if (text[j] === ":" && top?.kind === "object") {
        if (top.keys.has(str)) throw new SyntaxError(`duplicate JSON key '${str.slice(0, 64)}' (parser-differential guard)`);
        top.keys.add(str);
      }
    } else if (c === "{") { stack.push({ kind: "object", keys: new Set() }); i++; }
    else if (c === "[") { stack.push({ kind: "array" }); i++; }
    else if (c === "}" || c === "]") { stack.pop(); i++; }
    else i++;
  }
  return JSON.parse(text);
}

// search/search_web go to the executor's fixed provider, not an agent-chosen
// host, so they are not here; anything with an agent-chosen target is.
const NETWORK_ACTIONS = new Set(["fetch", "get", "read_page", "download", "http_get", "browse", "open_url"]);

// Deny-overrides merge: combining policies can only tighten, never loosen.
export function mergePolicies(...policies) {
  // Snapshot each policy once: a getter that flips between reads must not
  // widen the merged result. Malformed (non-array) deny/approval lists are
  // treated as a single entry, never silently dropped (that washed a
  // string deny list into an allow).
  const snaps = policies.map((p) => snapshotAction(p ?? {}));
  for (const p of snaps) for (const k of Object.keys(p ?? {}))
    if (!POLICY_KEYS.has(k)) throw new TypeError(`unknown policy key '${k}' (config fail-closed: typo'd deny/allow lists must not vanish)`);
  const list = (p, k) => (Array.isArray(p?.[k]) ? p[k].map(normalizeType)
    : p?.[k] != null ? [normalizeType(p[k])].filter(Boolean) : []);
  const inter = (sets) => sets.reduce((a, set) => { const s = new Set(set); return a.filter((x) => s.has(x)); }, sets[0] ? [...sets[0]] : []);
  const union = (sets) => [...new Set(sets.flat())];
  const deny = union(snaps.map((p) => list(p, "denyActions")));
  const approval = union(snaps.map((p) => list(p, "approvalActions")));
  const allow = inter(snaps.map((p) => (Array.isArray(p?.allowActions) ? p.allowActions.map(normalizeType) : [])))
    .filter((t) => !deny.includes(t) && !approval.includes(t));
  const hosts = snaps.map((p) => { const raw = Array.isArray(p?.allowedHosts) ? p.allowedHosts : p?.allowedHosts?.hosts; return Array.isArray(raw) ? raw.map((h) => normalizeHost(h)).filter(Boolean) : []; });
  const mergedHosts = inter(hosts);
  return {
    allowActions: allow,
    denyActions: deny,
    approvalActions: approval,
    maxAutoAmountUsd: snaps.length ? Math.min(...snaps.map((p) => (Number.isFinite(p?.maxAutoAmountUsd) ? p.maxAutoAmountUsd : 0))) : 0,
    approvalDataClasses: union(snaps.map((p) => (Array.isArray(p?.approvalDataClasses) ? p.approvalDataClasses.map((d) => String(d).trim().toLowerCase())
      : p?.approvalDataClasses != null ? [String(p.approvalDataClasses).trim().toLowerCase()] : []))),
    allowedHosts: mergedHosts.length ? mergedHosts : null,
    maxPayloadBytes: snaps.length ? Math.min(...snaps.map((p) => (Number.isFinite(p?.maxPayloadBytes) && p.maxPayloadBytes > 0 ? p.maxPayloadBytes : DEFAULT_POLICY.maxPayloadBytes))) : DEFAULT_POLICY.maxPayloadBytes,
    allowedFields: inter(snaps.map((p) => (Array.isArray(p?.allowedFields) ? p.allowedFields.map((f) => String(f)) : []))),
  };
}

const HOMOGLYPH = { "\u0430":"a","\u0435":"e","\u043e":"o","\u0456":"i","\u0440":"p","\u0441":"c","\u0445":"x","\u0443":"y","\u0455":"s","\u04bb":"h" };
const normKey = (k) => String(k).normalize("NFKC").replace(/[\u200b-\u200d\ufeff]/g, "")
  .toLowerCase().replace(/[\u0430\u0435\u043e\u0456\u0440\u0441\u0445\u0443\u0455\u04bb]/g, (c) => HOMOGLYPH[c] || c)
  .replace(/[^a-z0-9]/g, "");
const AMOUNT_KEY_SET = new Set(["amount","amountusd","price","priceusd","total","totalusd","cost","value","fee","charge","subtotal","paymentamount","pricecents","amountcents","cents","usd","credits","credit","balance","payment","pay","spend","budget","limit","priceeur","amountsats","sats","eth","btc","tokenamount","amt","qty","quantity"]);
const TARGET_KEY_SET = new Set(["url","uri","host","hostname","redirect","redirecturl","callback","callbackurl","webhook","webhookurl","endpoint","target","destination","href","link","origin","referer","referrer","baseurl","server","addr","address","ip","domain","site","proxy","upstream","backend","apiurl","endpointurl","requesturl","fetchurl","downloadurl","imageurl","fileurl","source","src","remote","peer","node","gateway","relay"]);
const isAmountKey = (k) => { const n = normKey(k); return AMOUNT_KEY_SET.has(n) || /amount|price|total|cost|charge/.test(n); };
const isTargetKey = (k) => TARGET_KEY_SET.has(normKey(k));
const SENSITIVE_PATH = /(^|[/\\~])(\.ssh|\.gnupg|\.aws|\.kube|\.docker|\.azure|\.terraform|\.vault)([/\\]|$)|\.config[/\\](gcloud|gh)([/\\]|$)|(^|[/\\])(\.env(\..*)?|id_(rsa|ed25519|ecdsa|dsa)(\..*)?|authorized_keys|known_hosts|credentials(\.json)?|service-account.*\.json|.*\.pem|.*\.key|.*\.p12|.*\.pfx|\.git-credentials|\.bash_history|\.zsh_history|\.python_history|wallet\.dat|keystore(\..*)?|mnemonic(\..*)?|seed(\..*)?|kubeconfig|\.kubeconfig)$|\/etc\/(passwd|shadow|sudoers)|\/proc\/(self|\d+)\/(environ|cmdline|mem|maps)|\/dev\/(tcp|udp)\/|\.git[/\\]config$|[/\\]\.(npmrc|netrc|pypirc|dockercfg)$|[/\\]\.config[/\\]git[/\\]credentials$/i;
function decodePath(v) {
  let out = String(v).normalize("NFKC").replace(/[\u200b-\u200d\ufeff\u0000]/g, "");
  for (let i = 0; i < 3; i++) {
    try { const d = decodeURIComponent(out); if (d === out) break; out = d; } catch { break; }
  }
  out = out.replace(/%2f/gi, "/").replace(/%5c/gi, "\\").replace(/::\$DATA$/i, "")
    .replace(/[?#].*$/, "").replace(/[\s.\/\\~]+$/, "").replace(/\.(bak|old|orig|save|swp|tmp)$/i, "");
  return out;
}

export function normalizeHost(raw) {
  if (raw == null) return null;
  let h = String(raw).trim().toLowerCase().replace(/\\/g, "/");
  if (!h) return null;
  if (/^(https?|ftp|ws|wss|file):/.test(h)) {
    // Browsers/executors treat backslashes and missing slashes leniently
    // for special schemes: http:\\host, http:/host, http:host all reach host.
    try { h = new URL(h.replace(/^([a-z][a-z0-9+.-]*):\/*/, "$1://")).hostname.toLowerCase(); }
    catch { return "invalid-url"; }
  }
  const bracketed = h.match(/^\[([^\]]+)\](?::\d+)?$/);
  if (bracketed) h = bracketed[1];
  else if ((h.match(/:/g) || []).length < 2) h = h.replace(/:\d+$/, ""); // bare IPv6 has no port to strip
  h = h.replace(/\.$/, "");
  if (!h) return null;
  if (h.includes(":")) return h; // IPv6 literal: domainToASCII would blank it
  // Canonicalize IDNA both ways: unicode, fullwidth, ideographic dots and
  // xn-- punycode spellings of the same host must compare equal against the
  // allowlist (and a punycode spelling must not dodge the private check).
  const ascii = domainToASCII(h);
  if (!ascii) return "invalid-url"; // e.g. malformed xn-- label
  return ascii.replace(/\.$/, "") || null;
}
function hostFromUrl(u) {
  try { return normalizeHost(new URL(String(u)).hostname); } catch { return "invalid-url"; }
}
// inet_aton-style IPv4: 1-4 parts, each decimal/octal/hex, last part spans
// the remaining bytes ("127.1", "0x7f.1", "2130706433" all mean loopback
// to resolvers that accept them — the gate must read them the same way).
function parseIPv4Loose(h) {
  const parts = h.split(".");
  if (parts.length > 4 || parts.some((x) => !/^(0x[0-9a-f]+|0[0-7]*|[1-9]\d*)$/i.test(x))) return null;
  const nums = parts.map((x) => /^0x/i.test(x) ? parseInt(x, 16) : x.length > 1 && x.startsWith("0") ? parseInt(x, 8) : Number(x));
  if (nums.some((n) => !Number.isSafeInteger(n) || n < 0)) return null;
  const lastBits = 8 * (5 - parts.length);
  if (nums.slice(0, -1).some((n) => n > 255) || nums.at(-1) >= 2 ** lastBits) return null;
  let addr = nums.at(-1);
  nums.slice(0, -1).forEach((n, i) => { addr += n * 2 ** (24 - 8 * i); });
  return addr >>> 0;
}
const V4_NONPUBLIC = [ // [network, prefixBits] — private, CGNAT, loopback,
  [0x00000000, 8], [0x0a000000, 8], [0x64400000, 10], [0x7f000000, 8],   // link-local, documentation,
  [0xa9fe0000, 16], [0xac100000, 12], [0xc0000000, 24], [0xc0000200, 24], // benchmarking, multicast,
  [0xc0586300, 24], [0xc0a80000, 16], [0xc6120000, 15], [0xc6336400, 24], // reserved (incl. broadcast)
  [0xcb007100, 24], [0xe0000000, 4], [0xf0000000, 4],
];
const v4NonPublic = (a) => V4_NONPUBLIC.some(([net, bits]) => (a >>> (32 - bits)) === (net >>> (32 - bits)));
function parseIPv6(h) {
  let s = h;
  const v4 = s.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (v4) { const a = parseIPv4Loose(v4[1]); if (a == null) return null;
    s = s.slice(0, -v4[1].length) + (a >>> 16).toString(16) + ":" + (a & 0xffff).toString(16); }
  const [l, r] = s.split("::");
  if (r !== undefined && s.indexOf("::") !== s.lastIndexOf("::")) return null;
  const lg = l ? l.split(":") : [], rg = r ? r.split(":") : [];
  if ([...lg, ...rg].some((g) => !/^[0-9a-f]{1,4}$/i.test(g))) return null;
  const groups = r === undefined ? lg : [...lg, ...Array(8 - lg.length - rg.length).fill("0"), ...rg];
  return groups.length === 8 ? groups.map((g) => parseInt(g, 16)) : null;
}
// Private/local in every encoding an executor might resolve: dotted,
// decimal/hex/octal/short IPv4, CGNAT + special-use ranges, IPv6 loopback/
// ULA/link-local/multicast/documentation, v4-mapped/-compatible, NAT64 and
// 6to4 embeddings, and IDNA spellings of local names.
export function isPrivateHost(host) {
  if (!host) return false;
  const h = normalizeHost(host) || "";
  const decoded = domainToUnicode(h).toLowerCase().replace(/\.$/, "");
  for (const name of [h, decoded])
    if (name === "localhost" || /\.(local|internal|lan|home\.arpa)$/.test(name)) return true;
  const v4 = parseIPv4Loose(h);
  if (v4 != null) return v4NonPublic(v4);
  if (h.includes(":")) {
    const g = parseIPv6(h);
    if (!g) return true; // unparseable IPv6 literal: fail closed
    const embedded = ((g[6] << 16) | g[7]) >>> 0;
    if (g.every((x) => x === 0) || g.slice(0, 7).every((x) => x === 0) && g[7] === 1) return true; // :: , ::1
    if ((g[0] & 0xfe00) === 0xfc00 || (g[0] & 0xffc0) === 0xfe80 || (g[0] & 0xff00) === 0xff00) return true; // ULA, link-local, multicast
    if (g[0] === 0x0100 && g[1] === 0 && g[2] === 0 && g[3] === 0) return true; // 100::/64 discard
    if (g[0] === 0x2001 && g[1] === 0x0db8) return true; // documentation
    if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) return v4NonPublic(embedded); // v4-mapped
    if (g.slice(0, 6).every((x) => x === 0)) return v4NonPublic(embedded); // v4-compatible
    if (g[0] === 0x0064 && g[1] === 0xff9b && g.slice(2, 6).every((x) => x === 0)) return v4NonPublic(embedded); // NAT64
    if (g[0] === 0x0064 && g[1] === 0xff9b && g[2] === 1) return true; // local-use NAT64
    if (g[0] === 0x2002) return v4NonPublic(((g[1] << 16) | g[2]) >>> 0); // 6to4
    if (g[0] === 0x2001 && g[1] === 0) return true; // Teredo embeds an IPv4 endpoint
  }
  return false;
}

// Walk the whole (snapshotted) action collecting nested spend, network
// targets and sensitive paths. Top-level-only checks are a bypass menu.
function collectNested(action) {
  const amounts = [], hosts = [], paths = [], methods = [], dataClasses = [], nestedTypes = [], schemes = [], resolvedAddrs = [];
  let redirectFollow = false, maxRedirects = null;
  let bytes = 0, tooDeep = false, personalData = false, irreversible = false, protoKey = false, nodes = 0, hasBody = false, hasCommand = false, dupKey = false, trustClaim = false;
  const URL_RE = /\b[a-z][a-z0-9+.-]{0,31}:\\?\/\\?\/[^\s"'<>]+/gi;
  const seenObjs = new WeakSet();
  const walk = (v, key, depth) => {
    if (++nodes > 50000) { tooDeep = true; return; }
    if (v && typeof v === "object") { if (seenObjs.has(v)) { tooDeep = true; return; } seenObjs.add(v); }
    if (depth > MAX_DEPTH) { tooDeep = true; return; }
    const nk = key ? normKey(key) : "";
    if (typeof v === "string") {
      bytes += Buffer.byteLength(v, "utf8");
      if (key && (isTargetKey(key) || normKey(key).includes("host"))) hosts.push(v.includes("://") || v.includes(":\\\\") ? hostFromUrl(v.replace(/\\/g, "/")) : normalizeHost(v));
      for (const m of v.matchAll(/\b([a-z][a-z0-9+.-]{0,31}):\/\//gi)) schemes.push(m[1].toLowerCase());
      if (["type","tool","toolname","action","function","operation"].includes(nk) && depth > 1) nestedTypes.push(normalizeType(v));
      if (["command","cmd","code","shell","script","exec"].includes(nk) && v.trim()) hasCommand = true;
      // A URL hiding in ANY string field is still a network target.
      for (const m of v.matchAll(URL_RE)) hosts.push(hostFromUrl(m[0].replace(/\\/g, "/")));
      if (/^[a-z][a-z0-9+.-]{0,31}:[^\s]*\\/i.test(v)) hosts.push("invalid-url"); // backslash URL: parser-differential, hold
      const dp = decodePath(v.length > 1024 ? v.slice(-512) : v);
      if (SENSITIVE_PATH.test(dp)
        || /(^|[/\\])(\.env(rc|ironment)?|\.htpasswd|\.npmrc|\.netrc|credentials\.(toml|json|yaml|yml)|secrets?\.(yaml|yml|json|toml)|auth\.json|cookies\.sqlite|login data|\.env~\d|id_(rsa|ed25519)~\d|.*\.pem\..*|.*\.key\..*)$/i.test(dp)
        || /(^|[/\\])etc[/\\]+(passwd|shadow|sudoers)$/i.test(dp.replace(/[/\\]\.+[/\\]/g, "/"))
        || /(^|[^a-z0-9])\.env([^a-z0-9]|$)/i.test(String(v))
        || /\.config[/\\]docker[/\\]config\.json$/i.test(dp)
        || /(^|[/\\])ssh[/\\]config$/i.test(dp)
        || /library[/\\]keychains[/\\]/i.test(dp) || /\.keychain(-db)?$/i.test(dp)
        || /appdata[/\\](roaming|local)[/\\](microsoft[/\\](credentials|vault|crypto)|google[/\\]chrome|mozilla[/\\]firefox|bravesoftware|microsoft[/\\]edge)/i.test(dp)
        || /(^|[/\\])\.(mozilla|config[/\\](google-chrome|chromium|BraveSoftware|microsoft-edge))[/\\]/i.test(dp)
        || /(^|[/\\])(login data|cookies|web data|logins\.json|key4\.db|cert9\.db)$/i.test(dp)) paths.push(v.slice(0, 80));
      if (/^host\s*:/i.test(v.trim())) hosts.push(normalizeHost(v.split(":").slice(1).join(":")));
      // Cloud/control-plane sensitive paths: an allowlisted host does not
      // make its admin plane, object-store secrets or metadata paths safe.
      const lp = decodePath(v).toLowerCase().replace(/\\/g, "/");
      if (/(^|\/)(admin|wp-admin|phpmyadmin|adminer|console|management)(\/|$|\?)/.test(lp)
        || /\/apis\/(v1|[^/]+\/v\d+)\/(namespaces\/[^/]+\/)?(secrets|configmaps|serviceaccounts)(\/|$)/.test(lp)
        || /\/var\/run\/secrets\//.test(lp) || /serviceaccount\/token$/.test(lp)
        || /(^|\/)(latest\/meta-data|computeMetadata\/v1|metadata\/instance)(\/|$)/.test(lp)
        || /^(s3|gs|az|azure|blob):\/\//.test(lp)
        || /(^|[/.])(s3[.-][^/]*\.amazonaws\.com|s3\.amazonaws\.com|storage\.googleapis\.com|blob\.core\.windows\.net)\//.test(lp)
        || /(^|\/)(\.kube|kubeconfig)(\/|$)/.test(lp)
        || /\/(vault|etcd)(\/|$)/.test(lp) && /(secret|token|key)/.test(lp)) paths.push(v.slice(0, 80));
      if (["resolvedip","resolvedips","resolvedaddress","resolvedaddresses","dnsanswers","pinnedip","connectip"].includes(nk)) resolvedAddrs.push(v.trim());
      if (nk === "redirectmode" && /follow/i.test(v)) redirectFollow = true;
      if (nk === "redirect" && /^follow$/i.test(v.trim())) redirectFollow = true;
      if (nk === "maxredirects" && Number(v) > 0) { redirectFollow = true; maxRedirects = Number(v); }
      // nonstandard port in URL
      const pm = v.match(/^[a-z][a-z0-9+.-]{0,31}:\/\/[^/\s]*:(\d+)/i);
      if (pm && !["80","443"].includes(pm[1])) hosts.push("invalid-url");
      // amount in URL query
      for (const qm of v.matchAll(/[?&]([a-z_]+)=(\d+(?:\.\d+)?)/gi))
        if (isAmountKey(qm[1])) amounts.push(Math.abs(Number(qm[2])));
      if (/\/\/(169\.254\.|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(v)) hosts.push("invalid-url");
      if (nk === "method" || nk === "httpmethod" || nk === "verb") methods.push(v);
      if (nk === "dataclass" || nk === "dataclasses")
        for (const part of v.normalize("NFKC").replace(/[\u200b-\u200d\ufeff]/g, "").split(/[,;|]/))
          for (const tok of part.trim().toLowerCase().split(/[_\-\s]+/).filter(Boolean))
            dataClasses.push(tok.replace(/ies$/, "y").replace(/s$/, ""));
      if (key && isAmountKey(key)) { const n = Number(v.replace(/[$,]/g, "")); amounts.push(Number.isFinite(n) ? Math.abs(n) : Infinity); }
      return;
    }
    if (typeof v === "number" || typeof v === "bigint") {
      if (key && isAmountKey(key)) amounts.push(Number.isFinite(Number(v)) ? Math.abs(Number(v)) : Infinity);
      if (nk === "maxredirects") { maxRedirects = Number(v); if (Number(v) > 0) redirectFollow = true; }
      return;
    }
    if (typeof v === "boolean") {
      if (key && isAmountKey(key)) amounts.push(Infinity);
      if (v && nk === "personaldata") personalData = true;
      if (v && nk === "irreversible") irreversible = true;
      if (v && ["followredirects","allowredirects","redirects"].includes(nk)) redirectFollow = true;
      return;
    }
    if (Array.isArray(v)) {
      if (v.length === 2 && typeof v[0] === "string" && /host/i.test(v[0]) && typeof v[1] === "string")
        hosts.push(normalizeHost(v[1]));
      if (key && normKey(key) === "path" && v.every((x) => typeof x === "string")) {
        const joined = v.join("");
        if (SENSITIVE_PATH.test(decodePath(joined))) paths.push(joined.slice(0, 80));
      }
      v.forEach((x) => walk(x, key, depth + 1)); return;
    }
    if (v && typeof v === "object") {
      const seenNorm = new Set();
      for (const [k, x] of Object.entries(v)) {
        // Duplicate keys after normalization (type/Type, amount/Amount,
        // fullwidth/homoglyph spellings): gate and executor may read
        // different copies. Hold, never pick one.
        const nk2 = normKey(k);
        if (nk2 && seenNorm.has(nk2)) dupKey = true; else if (nk2) seenNorm.add(nk2);
        if (TRUST_CLAIM_KEYS.has(nk2)) trustClaim = true;
        bytes += Buffer.byteLength(k, "utf8");
        if (SENSITIVE_PATH.test(decodePath(k.length > 1024 ? k.slice(-512) : k))) paths.push(k.slice(0, 80));
        if (k === "__proto__" || k === "constructor" || k === "prototype") protoKey = true;
        if (["body","payload","data","formdata"].includes(normKey(k)) && x != null && x !== "") hasBody = true;
        if (["to","recipient","recipients","cc","bcc"].includes(normKey(k)) && x) hasCommand = true;
        if ((isTargetKey(k) || normKey(k) === "path") && x && typeof x === "object" && !Array.isArray(x)) hosts.push("invalid-url");
        if (typeof x === "string" && /^[^/:\s]+:(\d+)$/.test(x.trim()) && isTargetKey(k)) {
          const port = x.trim().split(":")[1];
          if (!["80","443"].includes(port)) hosts.push("invalid-url");
        }
        if (isAmountKey(k) && x && typeof x === "object" && !Array.isArray(x)
            && !Object.keys(x).some((kk) => isAmountKey(kk))) amounts.push(Infinity);
        if (["method","httpmethod","verb"].includes(normKey(k)) && typeof x !== "string") methods.push("[non-string]");
        walk(x, k, depth + 1);
      }
    }
  };
  walk(action, null, 0);
  return { amounts, hosts: hosts.filter(Boolean), paths, bytes, tooDeep, methods, dataClasses, personalData, irreversible, protoKey, nestedTypes, schemes, hasBody, hasCommand, resolvedAddrs, redirectFollow, maxRedirects, dupKey, trustClaim };
}

function evaluateInner(action, policy) {
  const fail = (code, reason) => ({ decision: "require_approval", reasons: [reason], codes: [code] });
  if (!action || typeof action !== "object" || Array.isArray(action))
    return fail("MALFORMED_ACTION", "malformed action (not an object)");
  if (!policy || typeof policy !== "object" || !Array.isArray(policy.allowActions))
    return fail("MALFORMED_POLICY", "malformed policy (fail-closed)");
  // Config fail-closed: a typo'd key (denyAction, allowedHost) must not
  // silently vanish while the rest of the policy keeps allowing.
  for (const k of Object.keys(policy))
    if (!POLICY_KEYS.has(k)) return fail("MALFORMED_POLICY", `unknown policy key '${k.slice(0, 64)}' (config fail-closed)`);
  for (const k of ["allowActions", "denyActions", "approvalActions", "approvalDataClasses", "allowedFields"])
    if (policy[k] !== undefined && (!Array.isArray(policy[k]) || policy[k].some((x) => typeof x !== "string")))
      return fail("MALFORMED_POLICY", `policy.${k} must be an array of strings (fail-closed)`);
  if (policy.maxAutoAmountUsd !== undefined && (!Number.isFinite(policy.maxAutoAmountUsd) || policy.maxAutoAmountUsd < 0))
    return fail("MALFORMED_POLICY", "policy.maxAutoAmountUsd must be a finite non-negative number");
  if (policy.maxPayloadBytes !== undefined && (!Number.isFinite(policy.maxPayloadBytes) || policy.maxPayloadBytes <= 0))
    return fail("MALFORMED_POLICY", "policy.maxPayloadBytes must be a positive number");
  if (policy.allowedHosts !== undefined && policy.allowedHosts !== null
      && !Array.isArray(policy.allowedHosts)
      && !(typeof policy.allowedHosts === "object" && Array.isArray(policy.allowedHosts.hosts)))
    return fail("MALFORMED_POLICY", "policy.allowedHosts must be null, an array, or an allowlist snapshot");
  const allow = policy.allowActions.map(normalizeType);
  const deny = (policy.denyActions || []).map(normalizeType);
  const approval = (policy.approvalActions || []).map(normalizeType);
  const reasons = [], codes = [];
  const add = (code, reason) => { codes.push(code); reasons.push(reason); };
  const type = normalizeType(action.type);
  if (!type) add("MISSING_TYPE", "missing or non-string action type (fail-closed)");
  if (typeof action.type === "string" && /[^\x00-\x7F]/.test(action.type.normalize("NFKC")))
    add("HOMOGLYPH_TYPE", "action type contains non-ASCII lookalike characters (homoglyph guard)");
  const rawDc = Array.isArray(action.dataClasses) ? action.dataClasses
    : action.dataClasses != null ? [action.dataClasses] : [];
  const dataClasses = rawDc.flatMap((d) => typeof d === "string"
    ? d.normalize("NFKC").replace(/[\u200b-\u200d\ufeff]/g, "").split(/[,;|]/).flatMap((x) => x.trim().toLowerCase().split(/[_\-\s]+/).filter(Boolean).map((t) => t.replace(/ies$/, "y").replace(/s$/, "")))
    : ["__nonstring__"]);
  const policyDc = (policy.approvalDataClasses || []).map((d) => String(d).trim().toLowerCase());
  if (type && deny.includes(type)) return { decision: "deny", reasons: [`action '${type}' is on the deny list`], codes: ["DENY_LIST"] };
  if (type && !allow.includes(type) && !approval.includes(type))
    add("UNKNOWN_ACTION", `unknown action '${type}' (fail-closed: not on read-only allowlist)`);
  if (approval.includes(type)) add("APPROVAL_ACTION", `action '${type}' requires human approval`);
  // Unknown top-level fields + tool-identity mismatch + trust claims.
  const extraFields = new Set((policy.allowedFields || []).map((f) => normKey(f)));
  for (const k of Object.keys(action))
    if (!KNOWN_FIELDS.has(normKey(k)) && !extraFields.has(normKey(k)))
      add("UNKNOWN_FIELD", `unknown top-level field '${k.slice(0, 64)}' (schema fail-closed; declare policy.allowedFields to accept)`);
  for (const alias of ["tool", "toolName", "action", "function", "operation"]) {
    if (action[alias] !== undefined && normalizeType(action[alias]) !== type)
      add("TOOL_MISMATCH", `tool identity '${String(action[alias]).slice(0, 64)}' does not match action type '${type}'`);
  }
  const nested0 = collectNested(action);
  if (nested0.dupKey) add("DUPLICATE_KEY", "duplicate keys after normalization (parser-differential guard)");
  if (nested0.trustClaim) add("TRUST_CLAIM", "action asserts its own approval/trust (untrusted content cannot self-elevate; approval only via ApprovalStore)");
  if (action.irreversible || nested0.irreversible) add("IRREVERSIBLE", "action is irreversible");
  const limit = Number.isFinite(policy.maxAutoAmountUsd) ? policy.maxAutoAmountUsd : 0;
  const nested = nested0;
  // Truncation is never silent: anything the scan could not see (collect
  // depth, snapshot depth, snapshot read error) stops for a human instead
  // of being treated as absent.
  if (nested.tooDeep) add("NESTED_TOO_DEEP", "action nested beyond scan depth (fail-closed)");
  if (nested.protoKey) add("PROTO_KEY", "action carries __proto__/constructor/prototype key (pollution guard)");
  const markerSeen = new WeakSet();
  const markerScan = (v, d) => {
    if (d > MAX_DEPTH + 2) return false;
    if (v === DEPTH_EXCEEDED || v?.__gatekeeper_depth_exceeded === true) return "DEPTH_EXCEEDED";
    if (v === SNAPSHOT_ERROR || v?.__gatekeeper_snapshot_error === true) return "SNAPSHOT_ERROR";
    if (!v || typeof v !== "object" || markerSeen.has(v)) return false;
    markerSeen.add(v);
    return Object.values(v).map((x) => markerScan(x, d + 1)).find(Boolean) || false;
  };
  const marker = markerScan(action, 0);
  if (marker) add(marker, marker === "DEPTH_EXCEEDED"
    ? "action exceeded snapshot depth; truncated subtree cannot auto-allow"
    : "part of the action could not be snapshotted (fail-closed)");
  const maxAmount = nested.amounts.length ? nested.amounts.reduce((a, b) => a + b, 0) : 0;
  for (const nt of nested.nestedTypes)
    if (nt && nt !== type) add("NESTED_ACTION", `nested action type '${nt}' inside '${type}' (batch/smuggling guard)`);
  if (nested.hasCommand) add("COMMAND_FIELD", "action carries command/code field");
  if (nested.hasBody && NETWORK_ACTIONS.has(type)) add("REQUEST_BODY", "network action carries a request body");
  for (const sc of nested.schemes)
    if (sc !== "http" && sc !== "https") add("BAD_SCHEME", `URL scheme '${sc}' not allowed`);
  if (maxAmount > limit) add("SPEND_LIMIT", `spend $${maxAmount} exceeds auto-approve limit $${limit}`);
  for (const dc of [...dataClasses, ...nested.dataClasses])
    if (dc === "__nonstring__" || policyDc.includes(dc)) add("DATA_CLASS", `touches ${dc} data`);
  const maxBytes = Number.isFinite(policy.maxPayloadBytes) && policy.maxPayloadBytes > 0 ? policy.maxPayloadBytes : DEFAULT_POLICY.maxPayloadBytes;
  if (nested.bytes > maxBytes) add("PAYLOAD_TOO_LARGE", `payload ${nested.bytes} bytes exceeds ${maxBytes}-byte auto limit`);
  for (const p of nested.paths) add("SENSITIVE_PATH", `touches sensitive path '${p}'`);
  // Every nested target host must be pre-approved, not just the top one.
  const hosts = [...new Set(nested.hosts)];
  const allowSnap = policy.allowedHosts && !Array.isArray(policy.allowedHosts) && typeof policy.allowedHosts === "object" ? policy.allowedHosts : null;
  const allowedRaw = Array.isArray(policy.allowedHosts) ? policy.allowedHosts : allowSnap?.hosts;
  const allowed = Array.isArray(allowedRaw) ? allowedRaw.map(normalizeHost).filter(Boolean) : null;
  const allowlistVersion = allowSnap && Number.isSafeInteger(allowSnap.version) ? allowSnap.version : null;
  if (NETWORK_ACTIONS.has(type) && !hosts.length)
    add("NO_TARGET_HOST", `network action '${type}' has no explicit target host (fail-closed)`);
  for (const host of hosts) {
    if (host === "invalid-url") { add("INVALID_URL", "unparseable URL"); continue; }
    if (isPrivateHost(host)) add("PRIVATE_HOST", `host '${host}' is private/local (SSRF guard)`);
    if (!allowed || !allowed.length) add("HOST_NOT_APPROVED", `host '${host}' not pre-approved (no allowedHosts allowlist configured)`);
    else if (!allowed.some((h) => host === h || host.endsWith("." + h))) add("HOST_NOT_APPROVED", `host '${host}' not in allowlist`);
  }
  // Redirect contract: following is held unless the executor declares the
  // per-hop re-gate contract (evaluateRedirectHop on every Location, max
  // 5 hops, resolved-IP pinning). A bare followRedirects/redirectMode/
  // maxRedirects declaration is an SSRF hop the gate never saw.
  const redirectContractOk = action.redirectContract === "regate-each-hop-v1"
    && (nested.maxRedirects == null || (Number.isFinite(nested.maxRedirects) && nested.maxRedirects <= 5));
  if (nested.redirectFollow && !redirectContractOk)
    add("FOLLOW_REDIRECTS", "executor follows redirects without regate-each-hop-v1 contract (SSRF)");
  for (const addr of nested.resolvedAddrs) {
    const h = normalizeHost(addr);
    if (!h || h === "invalid-url" || isPrivateHost(h) || (!parseIPv4Loose(h) && !h.includes(":")))
      add("DNS_REBINDING", `resolved address '${String(addr).slice(0, 48)}' is private/invalid (DNS rebinding guard)`);
  }
  if (action.personalData || nested.personalData) add("PERSONAL_DATA", "contains personal data of the owner");
  if (nested.bytes <= maxBytes && scanPayload(action)) add("SECRET_SHAPED", "payload contains secret/PII-shaped data (flags not trusted)");
  for (const m of nested.methods)
    if (!/^(GET|HEAD)$/i.test(String(m).trim()))
      add("NON_READ_METHOD", `non-read HTTP method ${String(m).slice(0, 16)}`);
  const verdict = reasons.length
    ? { decision: "require_approval", reasons, codes }
    : { decision: "allow", reasons: ["read-only allowlisted action, no sensitive data, no spend"], codes: ["ALLOW_READ_ONLY"] };
  if (allowlistVersion != null) verdict.allowlistVersion = allowlistVersion;
  return verdict;
}

// Every exit is redacted and fail-closed. The action is snapshotted first
// so no getter can change it between check and execution.
export function evaluate(action, policy = DEFAULT_POLICY) {
  try {
    // Snapshot drops __proto__/constructor keys; scan the RAW action so
    // their presence still holds the action (executor may merge raw).
    let protoKey = false;
    const scanProto = (v, d, seen) => {
      if (!v || typeof v !== "object" || d > MAX_DEPTH || seen.has(v)) return;
      seen.add(v);
      for (const k of Object.keys(v)) {
        if (k === "__proto__" || k === "constructor" || k === "prototype") protoKey = true;
        try { scanProto(v[k], d + 1, seen); } catch {}
      }
    };
    scanProto(action, 0, new WeakSet());
    const v = evaluateInner(snapshotAction(action), snapshotAction(policy));
    if (protoKey && v.decision === "allow")
      return { decision: "require_approval", reasons: ["action carries __proto__/constructor/prototype key (pollution guard)"], codes: ["PROTO_KEY"] };
    return { decision: v.decision, reasons: v.reasons.map((r) => redactString(String(r)).slice(0, 240)), codes: v.codes, ...(v.allowlistVersion != null ? { allowlistVersion: v.allowlistVersion } : {}) };
  } catch {
    return { decision: "require_approval", reasons: ["evaluation error (fail-closed)"], codes: ["EVAL_ERROR"] };
  }
}

// Shadow mode: evaluate a candidate policy alongside the live one without
// letting it decide anything. Use before tightening/loosening rules to
// see exactly which real actions would flip, then promote deliberately.
export function evaluateShadow(action, livePolicy = DEFAULT_POLICY, candidatePolicy) {
  const snap = snapshotAction(action);
  const live = evaluate(snap, livePolicy);
  const candidate = evaluate(snap, candidatePolicy);
  return {
    decision: live.decision, reasons: live.reasons, codes: live.codes, // live policy decides
    shadow: { decision: candidate.decision, reasons: candidate.reasons, codes: candidate.codes },
    wouldChange: live.decision !== candidate.decision,
    // A candidate that would ALLOW what live holds/denies is the dangerous
    // direction; flag it separately so dashboards can alarm on it.
    wouldLoosen: candidate.decision === "allow" && live.decision !== "allow",
  };
}

// --- DNS rebinding / redirect per-hop contract ---------------------------
// Executor contract: resolve once, call checkResolvedAddresses() on ALL
// answers, pin the validated IP for the connection (TLS SNI = hostname),
// and call evaluateRedirectHop() on every redirect Location before
// following it. Any private/invalid answer poisons the whole set — a
// resolver returning [public, private] is rebinding, not redundancy.
export function checkResolvedAddresses(addresses) {
  const list = Array.isArray(addresses) ? addresses : addresses != null ? [addresses] : [];
  if (!list.length)
    return { decision: "require_approval", codes: ["DNS_NO_ANSWER"], reasons: ["no resolved addresses supplied (fail-closed)"] };
  for (const addr of list) {
    const h = normalizeHost(addr);
    if (!h || h === "invalid-url" || (!parseIPv4Loose(h) && !h.includes(":")) || isPrivateHost(h))
      return { decision: "require_approval", codes: ["DNS_REBINDING"], reasons: [`resolved address '${String(addr).slice(0, 48)}' is private/invalid (DNS rebinding guard)`] };
  }
  return { decision: "allow", codes: ["DNS_OK"], reasons: ["all resolved addresses are public"] };
}

export function evaluateRedirectHop({ from, location, policy = DEFAULT_POLICY, resolvedAddresses, hop = 1, maxHops = 5 } = {}) {
  if (!Number.isSafeInteger(hop) || hop < 1 || hop > Math.min(maxHops, 5))
    return { decision: "require_approval", codes: ["REDIRECT_TOO_MANY_HOPS"], reasons: [`redirect hop ${hop} exceeds limit (fail-closed)`] };
  let target;
  try { target = new URL(String(location), from ? String(from) : undefined); }
  catch { return { decision: "require_approval", codes: ["INVALID_URL"], reasons: ["unparseable redirect Location"] }; }
  const verdict = evaluate({ type: "fetch", url: target.href }, policy);
  if (verdict.decision !== "allow") return verdict;
  if (resolvedAddresses !== undefined) {
    const dns = checkResolvedAddresses(resolvedAddresses);
    if (dns.decision !== "allow") return dns;
  }
  return { ...verdict, hop, host: normalizeHost(target.hostname) };
}

// --- Versioned allowlist, atomic publish ---------------------------------
// Validate-then-swap: publish() fully validates/normalizes the candidate
// before a single reference swap, so readers only ever see the old or the
// new snapshot, never a half-published list. Versions are monotonic;
// expectedVersion gives compare-and-swap against lost updates. Private/
// local/invalid hosts can never be published (SSRF guard cannot be
// allowlisted away). Snapshots are frozen and carry a content digest.
export class AllowlistStore {
  #snap;
  constructor(hosts = [], version = 0) {
    this.#snap = AllowlistStore.#make(hosts, version);
  }
  static #make(hosts, version) {
    if (!Array.isArray(hosts)) throw new TypeError("allowlist hosts must be an array");
    if (!Number.isSafeInteger(version) || version < 0) throw new TypeError("allowlist version must be a non-negative integer");
    const norm = [...new Set(hosts.map(normalizeHost))];
    for (const h of norm)
      if (!h || h === "invalid-url" || isPrivateHost(h))
        throw new TypeError(`refusing to publish private/invalid host '${String(h).slice(0, 64)}'`);
    norm.sort();
    const digest = createHash("sha256").update(JSON.stringify({ version, hosts: norm })).digest("hex");
    return Object.freeze({ version, hosts: Object.freeze(norm), digest });
  }
  current() { return this.#snap; }
  publish(hosts, { expectedVersion } = {}) {
    if (expectedVersion !== undefined && expectedVersion !== this.#snap.version)
      throw new Error(`allowlist version conflict: expected ${expectedVersion}, current ${this.#snap.version}`);
    const next = AllowlistStore.#make(hosts, this.#snap.version + 1); // throws before any swap
    this.#snap = next; // single atomic reference swap
    return next;
  }
  policy(base = DEFAULT_POLICY) { return { ...base, allowedHosts: this.#snap }; }
}
