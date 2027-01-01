// Deterministic permission gate for AI-agent actions.
// The model proposes; this code disposes. No LLM in the decision path.
// Design rule: FAIL CLOSED. Only an explicit read-only allowlist is free;
// anything unknown, ambiguous or malformed stops for a human. Network
// actions additionally need an explicit host allowlist — "allowlisted
// action type" alone never means "any host on the internet".
// Red-team round (v0.3 hardening): actions are snapshotted before any
// decision (getter flip-flop cannot change the action mid-check), and
import { domainToASCII, domainToUnicode } from "node:url";
import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { AsyncLocalStorage } from "node:async_hooks";
import { gunzipSync, inflateSync, inflateRawSync, brotliDecompressSync } from "node:zlib";
import * as zlibNs from "node:zlib";
const zstdDecompressSync = zlibNs.zstdDecompressSync ?? null;
import { BIP39_EN } from "./bip39-en.js";
import { BIP39_ZH } from "./bip39-zh.js";
// nested targets / amounts / sensitive paths are scanned, not just
// top-level fields — {host:"example.com", redirect:"http://169.254…"} or
// {type:"read_file", path:"~/.ssh/id_rsa"} must not sail through.

// Invisible/format characters (soft hyphen, variation selectors, bidi
// controls, word joiner, tag chars...) and hyphen lookalikes split a
// secret for the scanner while downstream decoders/humans read it whole.
const INVISIBLE_RE = /[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufe00-\ufe0f\ufeff\ufff9-\ufffb\u2800\u0300-\u036f]/gu;
// Bounded memo for pure string->string helpers: the same candidate is
// normalized/skeletonized/redacted through several scan paths, and
// non-ASCII garbage candidates paid NFKC + the full pattern suite
// per path. Pure functions only; verdicts are unchanged.
const memoStr = (fn) => {
  const cache = new Map(); let bytes = 0;
  return (x) => {
    if (typeof x !== "string" || x.length > 65536) return fn(x);
    const hit = cache.get(x); if (hit !== undefined) return hit;
    const out = fn(x);
    if (cache.size > 32768 || bytes > 8_388_608) { cache.clear(); bytes = 0; }
    cache.set(x, out); bytes += x.length + (typeof out === "string" ? out.length : 0);
    return out;
  };
};
const stripInvisible = memoStr((x) => { x = String(x)
    .replace(/[\u{1f1e6}-\u{1f1ff}]/gu, (c) => String.fromCharCode(97 + c.codePointAt(0) - 0x1f1e6))
    .replace(/[ᴀʙᴄᴅᴇꜰɢʜɪᴊᴋʟᴍɴᴏᴘꞯʀꜱᴛᴜᴠᴡxʏᴢ]/g, (c) => "abcdefghijklmnopqrstuvwxyz"["ᴀʙᴄᴅᴇꜰɢʜɪᴊᴋʟᴍɴᴏᴘꞯʀꜱᴛᴜᴠᴡxʏᴢ".indexOf(c)] || c);
  if (!/[^\x00-\x7f]/.test(x)) return x; // ASCII: NFKC/invisible/hyphen-variant passes are all identity
  return x.normalize("NFKC")
  .replace(/[\u{E0001}-\u{E007F}]/gu, (c) => String.fromCodePoint(c.codePointAt(0) - 0xE0000)) // tag-encoded ASCII is still ASCII
  .replace(/[\u0660-\u0669]/g, (c) => String(c.charCodeAt(0) - 0x660))
  .replace(/[\u06f0-\u06f9]/g, (c) => String(c.charCodeAt(0) - 0x6f0))
  .replace(/[\u07c0-\u07c9\u0966-\u096f\u09e6-\u09ef\u0a66-\u0a6f\u0ae6-\u0aef\u0b66-\u0b6f\u0be6-\u0bef\u0c66-\u0c6f\u0ce6-\u0cef\u0d66-\u0d6f\u0de6-\u0def\u0e50-\u0e59\u0ed0-\u0ed9\u0f20-\u0f29\u1040-\u1049\u1090-\u1099\u17e0-\u17e9\u1810-\u1819\u1946-\u194f\u19d0-\u19d9\u1a80-\u1a89\u1a90-\u1a99\u1b50-\u1b59\u1bb0-\u1bb9\u1c40-\u1c49\u1c50-\u1c59\ua620-\ua629\ua8d0-\ua8d9\ua900-\ua909\ua9d0-\ua9d9\ua9f0-\ua9f9\uaa50-\uaa59\uabf0-\uabf9\uff10-\uff19]/g,
    (c) => { const n = c.charCodeAt(0);
      const bases = [0x7c0,0x966,0x9e6,0xa66,0xae6,0xb66,0xbe6,0xc66,0xce6,0xd66,0xde6,0xe50,0xed0,0xf20,0x1040,0x1090,0x17e0,0x1810,0x1946,0x19d0,0x1a80,0x1a90,0x1b50,0x1bb0,0x1c40,0x1c50,0xa620,0xa8d0,0xa900,0xa9d0,0xa9f0,0xaa50,0xabf0,0xff10];
      const b = bases.find((x) => n >= x && n <= x + 9);
      return b === undefined ? c : String(n - b); })
  .replace(INVISIBLE_RE, "").replace(/[\u2010-\u2015\u2212\ufe58\ufe63\uff0d]/g, "-"); });
// Confusable skeleton: Cyrillic/Greek/Armenian lookalikes read as Latin
// to humans and some executors; value scanning needs the same mapping
// key-name scanning already had.
const CONFUSABLES = { "\u03c3":"s","\u03c2":"s","\u03a3":"S","\U0001f182":"S","\U0001f17a":"K","\U0001f188":"S","\u2c63":"s","\u2c55":"k","\u13da":"S","\u13e6":"K", "\u0430":"a","\u0435":"e","\u043e":"o","\u0440":"p","\u0441":"c","\u0445":"x","\u0443":"y","\u0455":"s","\u0456":"i","\u0458":"j","\u04bb":"h","\u043a":"k","\u043c":"m","\u043d":"h","\u0442":"t","\u0432":"b","\u0410":"A","\u0412":"B","\u0415":"E","\u041a":"K","\u041c":"M","\u041d":"H","\u041e":"O","\u0420":"P","\u0421":"C","\u0422":"T","\u0425":"X","\u03b1":"a","\u03b5":"e","\u03bf":"o","\u03c1":"p","\u03c4":"t","\u03bd":"v","\u03ba":"k","\u03c7":"x","\u0454":"e","\u0561":"a","\u0585":"o","\u0578":"n","\u057d":"u","\u13aa":"A","\u13ac":"E","\u13b7":"H","\u13df":"I","\u13d2":"K","\u13a0":"M","\u13a9":"O","\u13a2":"P","\u13d5":"T","\u13b3":"W","\u13a1":"X","\u13c0":"Y","\u13c2":"Z","\u0261":"g","\u0262":"G","\u0131":"i","\u0251":"a","\u0254":"o","\u0259":"e","\u0269":"i","\u014b":"n","\u0280":"R","\u028f":"Y","\u0299":"B","\u029c":"H","\u028d":"w" };
export const skeleton = memoStr((x) => /[^\x00-\x7f]/.test(x)
  ? [...stripInvisible(x)].map((c) => CONFUSABLES[c] || c).join("") : x);
// HTML entity decoding (numeric decimal/hex, with or without semicolon,
// plus the named entities that matter for secret shapes).
const NAMED_ENTITIES = { Tab:"\t", NewLine:"\n", sopf:"s", kopf:"k", hyphen:"-", amp:"&", lt:"<", gt:">", quot:'"', apos:"'", nbsp:" ", sol:"/", colon:":", semi:";", equals:"=", plus:"+", hyphen:"-", period:".", commat:"@", dollar:"$", percnt:"%", num:"#", quest:"?", excl:"!", lpar:"(", rpar:")", lsqb:"[", rsqb:"]", lcub:"{", rcub:"}", verbar:"|", bsol:"\\", lowbar:"_", grave:"`", tilde:"~", ast:"*", Hat:"^" };
const decodeEntities = (x) => x
  .replace(/&#[xX]([0-9a-fA-F]{1,6});?/g, (_, h) => { const n = parseInt(h, 16); return n > 0 && n < 0x110000 ? String.fromCodePoint(n) : _; })
  .replace(/&#(\d{1,7});?/g, (_, d) => { const n = Number(d); return n > 0 && n < 0x110000 ? String.fromCodePoint(n) : _; })
  .replace(/&([A-Za-z]+);/g, (m, name) => NAMED_ENTITIES[name] ?? m);
const SECRET_PATTERNS = [
  /-----BEGIN (?:PGP )?[A-Z ]{0,30}(?:PRIVATE|SECRET) KEY(?: BLOCK)?-----/g,
  /\bMII[A-Za-z0-9+/=]{24,}\b/g, // DER private-key/cert body even without PEM header
  /(?<![A-Za-z0-9+/])(?=[A-Za-z0-9+/]{40}(?![A-Za-z0-9+/]))(?=[A-Za-z0-9+/]{0,39}[/+])(?=[A-Za-z0-9+/]{0,39}[a-z])(?=[A-Za-z0-9+/]{0,39}[A-Z])(?=[A-Za-z0-9+/]{0,39}\d)[A-Za-z0-9+/]{40}(?![A-Za-z0-9+/])/g, // AWS-secret-shaped 40-char b64 (bounded lookaheads: unbounded ones are quadratic on slash runs)
  /\bsk-\s*(?:[A-Za-z0-9]{4,} )+[A-Za-z0-9]{4,}\b/g, // sk- key split by spaces
  /\b(?:cvv|cvc)\s*[:=]?\s*\d{3,4}\b/gi,
  /-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----(?:\s*[A-Za-z0-9+/=]{20,})+/g,
  /-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----/g,
  /-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----[\s\S]{0,20000}?-----END [A-Z ]{0,30}PRIVATE KEY-----/g,
  // URL embedded credentials: https://user:pass@host
  /(\b[a-z][a-z0-9+.-]{0,31}:\/\/)[^\s/@:]*:[^/@]+@/gi,
  /\\?["']?\b(sk|pk|[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}|api[_-]?key|access[_-]?token|refresh[_-]?token|token|secret|password|passwd|credential|authorization|cookie|otp|cvv|contraseña|mot de passe|パスワード|비밀번호|пароль|كلمة المرور|parola d'ordine|hasło|şifre|mật khẩu|รหัสผ่าน|पासवर्ड|código de verificación|bestätigungscode|認証番号|인증번호|passwort|wachtwoord|senha|kata\s+sandi|kata\s+laluan|passwordku|sandi)\\?["']?\s*[:=]\s*\\?["']?[^\s",}']+/gi,
  /\bsession(?:[_-]?id)?\s*[:=]\s*["']?[A-Za-z0-9._~+/=-]{16,}/gi, // session label + long value only ("Session: started" is prose)
  /\bpin\s*[:=]\s*\d{4,8}\b/gi,
  /\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b/g,
  /\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/g,
  /\b[5KL][1-9A-HJ-NP-Za-km-z]{50,51}\b/g, // BTC WIF private key
  /\b(?:connect\.sid|PHPSESSID|JSESSIONID|ASP\.NET_SessionId)\s*=\s*[^\s;,]+/g,
  /\bBasic\s+[A-Za-z0-9+/]{8,}={0,2}\b/g,
  /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g,
  /\bglpat-[A-Za-z0-9_-]{16,}\b/g,
  /\b(?:xoxe\.)?xox[baprse]-[A-Za-z0-9-]{10,}\b/g,
  /(?:https:\/\/)?hooks\.slack\.com\/services\/[A-Za-z0-9/]+/g, // round36: schemeless webhook is the same secret (b64/hex layers decode to it)
  /(?:https:\/\/)?(?:discord(?:app)?\.com)\/api\/webhooks\/[A-Za-z0-9/_-]+/g,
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
  /\b\d{8,10}:[A-Za-z0-9_-]{30,}\b/g,
  /\bAGE-SECRET-KEY-1[A-Z0-9]{20,}\b/g,
  /\bxprv[A-Za-z0-9]{50,}\b/g,
  /[?&](?:sig|signature|auth|api[_-]?key|access[_-]?token|x-amz-signature|x-goog-signature)=[^&\s"']{4,}/gi,
  /\bauthorization\s*[:=]\s*(?:basic|bearer|digest|token)?\s*[^\s,;"]+/gi,
  /\b(?:set-)?cookie\s*[:=][^\n\r]+/gi,
  /[a-z][a-z0-9+.-]{0,31}:\/\/[^\s/@:]*:[^/@]+@[^\s/]+/gi,
  /\b[A-Za-z0-9_%+-]{1,64}(?:\.[A-Za-z0-9_%+-]+)*@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*\.[A-Za-z]{2,24}\b/g,
  /(?<![A-Za-z0-9])(?<!\d[-. ])\d{3}[-. ]\d{2}[-. ]\d{4}(?![A-Za-z0-9])(?![-. ]\d)/g,
  /\b[A-Za-z]{2}\d{2}[A-Za-z0-9]{11,30}\b/g,
  // Vendor token prefixes (round 9): each requires a long body so the
  // bare prefix in prose ("hf_ model", "fc- club") never matches.
  /\b(?:django-insecure-|phc_|sdk-|sub-c-|fo1_|pa-)[A-Za-z0-9_-]{20,}\b/g, // r49 Django/PostHog/LaunchDarkly/PubNub/Fly/Voyage
  /\bgsk_[A-Za-z0-9]{20,}\b/g, // Groq
  /\br8_[A-Za-z0-9]{20,}\b/g, // Replicate
  /\bhf_[A-Za-z0-9]{20,}\b/g, // Hugging Face
  /\bpplx-[A-Za-z0-9]{20,}\b/g, // Perplexity
  /\btgp_v1_[A-Za-z0-9_-]{20,}\b/g, // Together
  /\bSK[0-9a-f]{32}\b/g, // Twilio API key SID
  /\bkey-[0-9a-f]{32}\b/g, // Mailgun
  /\bAccountKey=[A-Za-z0-9+/]{40,}={0,2}/g, // Azure storage connection string
  /\bSharedAccessKey=[A-Za-z0-9+/]{20,}={0,2}/g, // Azure Service Bus / Event Hubs
  /\bsbp_[A-Za-z0-9]{20,}\b/g, // Supabase
  /\bsb_secret_[A-Za-z0-9_-]{16,}\b/g,
  /\bcfat_[A-Za-z0-9_-]{20,}\b/g, // Cloudflare
  /\bcfut_[A-Za-z0-9_-]{20,}\b/g,
  /\bATATT3xFfGF0[A-Za-z0-9_-]{20,}\b/g, // Atlassian
  /\bATCTT3xFfGN0[A-Za-z0-9_-]{20,}\b/g,
  /\bsecret_[A-Za-z0-9]{32,}\b/g, // Notion (legacy)
  /\bpat[A-Za-z0-9]{14,}\.[0-9a-f]{32,}\b/g, // Airtable
  /\bsq0(?:atp|csp)-[A-Za-z0-9_-]{16,}\b/g, // Square
  /\bGOCSPX-[A-Za-z0-9_-]{20,}\b/g, // Google OAuth client secret
  /\bdp\.(?:st|sa|ct|scim|audit|config)(?:\.[A-Za-z0-9_-]+)?\.[A-Za-z0-9_-]{16,}\b/g, // Doppler (dp.st.<env>.<token>)
  /\bsntrys_[A-Za-z0-9_-]{20,}\b/g, // Sentry
  /\bNRA[LK]-[A-Za-z0-9_-]{20,}\b/g, // New Relic
  /\bglsa_[A-Za-z0-9_-]{20,}\b/g, // Grafana
  /\bPMAK-[0-9a-f]{16,}-[0-9a-f]{16,}\b/g, // Postman
  /\bfigd_[A-Za-z0-9_-]{20,}\b/g, // Figma
  /\bCFPAT-[A-Za-z0-9_-]{20,}\b/g, // Contentful
  /\bpcsk_[A-Za-z0-9_-]{20,}\b/g, // Pinecone
  /\blsv2_(?:pt|sk)_[A-Za-z0-9_-]{20,}\b/g, // LangSmith
  /\btvly-[A-Za-z0-9_-]{20,}\b/g, // Tavily
  /\bfc-[0-9a-f]{32,}\b/g, // Firecrawl
  /\be2b_[0-9a-f]{32,}\b/g, // E2B
  /\bak-[A-Za-z0-9_-]{20,}\b/g, // Modal
  /\brpa_[A-Za-z0-9_-]{20,}\b/g, // RunPod
  /\bnfp_[A-Za-z0-9_-]{20,}\b/g, // Netlify
  /\bLTAI[A-Za-z0-9]{12,}\b/g, // Alibaba Cloud AccessKey ID
  /\bAKID[A-Za-z0-9]{16,}\b/g, // Tencent Cloud SecretId
  /\bAKLT[A-Za-z0-9_-]{16,}\b/g, // Volcengine
  /\bxoxe(?:\.xox[bp])?-[A-Za-z0-9-]{10,}\b/g, // Slack config/refresh tokens
  /\b1\/\/[A-Za-z0-9_-]{30,}\b/g, // Google OAuth refresh token
  /\b[MN][A-Za-z0-9_-]{23,}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}\b/g, // Discord bot token

  /\bre_(?=[A-Za-z0-9]*\d)(?=[A-Za-z0-9]*[A-Z])(?=[A-Za-z0-9]*[a-z])[A-Za-z0-9]{24,}\b/g, // Resend
  /\bfw_(?=[A-Za-z0-9]*\d)(?=[A-Za-z0-9]*[A-Z])(?=[A-Za-z0-9]*[a-z])[A-Za-z0-9]{24,}\b/g, // Fireworks
  /\bcsk-[A-Za-z0-9_-]{20,}\b/g, // Cerebras
  /\bdckr_pat_[A-Za-z0-9_-]{20,}\b/g, // Docker
  /\bpscale_(?:tkn|pw)_[A-Za-z0-9_-]{20,}\b/g, // PlanetScale
  /\bshp(?:ss|pa|ca)_[a-f0-9]{20,}\b/g, // Shopify shared/public/custom
  /\b(?:ck|cs)_[0-9a-f]{40}\b/g, // WooCommerce
  /\b[0-9a-f]{32}-us\d{1,2}\b/g, // Mailchimp
  /\bsk_[A-Za-z0-9]{32,}\b/g, // generic sk_ long (WorkOS etc; live/test above)
  /\bops_eyJ[A-Za-z0-9_-]{20,}\b/g, // 1Password service account
  /\bsgp_[A-Za-z0-9]{20,}\b/g, // Sourcegraph
  /\bpolar_oat_[A-Za-z0-9_-]{20,}\b/g,
  /\bpdl_live_apikey_[A-Za-z0-9_-]{20,}\b/g,
  /\bas-[A-Za-z0-9_-]{32,}\b/g, // Modal token secret
  /\bABSK[A-Za-z0-9+/=]{20,}\b/g, // Bedrock
  /-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----/g,
  /\bPuTTY-User-Key-File-\d/g,
  /\bbc1[ac-hj-np-z02-9]{25,60}\b/g, // BTC bech32 address (PII/financial)
  /\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b/g, // BTC legacy address
  /\b0x[0-9a-fA-F]{40}\b/g, // ETH address
  /\b[xyz]pub[A-Za-z0-9]{50,}\b/g, // extended public key
  /(?<!\d[ .-])\b\d{4} \d{4} \d{4}\b(?![ .-]\d)/g, // Aadhaar grouping (not a sub-group of a longer run)
  /\b[A-Z]{5}\d{4}[A-Z]\b/g, // India PAN
  /\b[A-Z]{2}\d{6}[A-D]\b/g, // UK NI
  /\b\d{3}\.\d{3}\.\d{3}-\d{2}\b/g, // Brazil CPF
  /\b\d{17}[\dXx]\b/g, // CN resident ID (checksum-validated below)
  /\b[\w.+-]{1,64}\s*(?:\[at\]|\(at\))\s*[\w-]+\s*(?:\[dot\]|\(dot\)|\.)\s*[A-Za-z]{2,24}\b/gi, // obfuscated email
  /\b(?:ssn|social[ _-]?security(?:[ _-]?number)?)\s*[:=]?\s*\d{9}\b/gi,
  /\b(?:routing|account)\s+\d{8,}\b/gi,
  // Round-47 C1: prefix case/separator one-char variants are the same
  // credential (SK-proj-, sk_proj_, sk.proj., sk proj , skproj<body>,
  // lowercase AKIA/AIza, uppercase XOXB-, lowercase PEM header).
  /\bsk[-_. ](?:ant[-_. ]?|proj[-_. ]?)?[A-Za-z0-9_-]{16,}\b/gi,
  /\bsk(?:ant|proj)[A-Za-z0-9_-]{16,}\b/gi,
  /\b(?:akia|asia|abia|acca)[0-9a-z]{16}\b/gi,
  /\baiza[0-9a-z_-]{30,}\b/gi,
  /\bxox[baprse][-_. ][a-z0-9-]{10,}\b/gi,
  /-----begin [a-z ]{0,30}private key-----/gi,
  /\bgh[pousr][-_. ][A-Za-z0-9]{20,}\b/gi,
  /\bglpat[-_. ][A-Za-z0-9_-]{16,}\b/gi,
  /\bhf[-_. ][A-Za-z0-9]{20,}\b/gi,
];
// Boundary-stripped variants for split-across-fields scanning, compiled
// once (scanPayload used to recompile ~45 regexes on every call).
const LOOSE_SECRET_PATTERNS = SECRET_PATTERNS.map((p) =>
  new RegExp(p.source.includes("passwd|credential")
    ? p.source.replace(/\\b/g, "(?<![A-Za-z])")
    : p.source.replace(/\\b/g, ""), p.flags.replace("g", "")));
// Necessary-condition anchors per pattern (same order): a pattern cannot
// match a string containing none of its literal anchors, so the regex
// never runs. null = always run (shape-only patterns). Anchors are
// checked against the exact string being scanned (split-across-fields
// targets are already joined), so coverage is unchanged — this only
// skips provably-impossible matches on long prose (60KB mnemonic-shaped
// text ran ~45 regexes x 4 variants).
const PATTERN_ANCHORS = [
  ["begin"], ["mii"], null, ["sk-"], ["cvv", "cvc"], ["begin"], ["begin"], ["begin"],
  ["://"], ["sk", "pk", "api", "token", "secret", "password", "passwd", "credential", "authorization", "cookie", "otp", "cvv", "contraseña", "passe", "パスワード", "비밀번호", "пароль", "المرور", "ordine", "hasło", "şifre", "khẩu", "รหัสผ่าน", "पासवर्ड", "verificación", "bestätigungscode", "認証番号", "인증번호", "passwort", "wachtwoord", "senha", "sandi", "laluan", "passwordku"],
  ["session"], ["pin"], ["bearer"], ["eyj"], ["akia", "asia", "abia", "acca"], null,
  ["connect.sid", "phpsessid", "jsessionid", "asp.net_sessionid"], ["basic"],
  ["gh"], ["glpat-"], ["xox"], ["slack"], ["discord"], ["sk-"], ["aiza"], ["ya29."],
  ["npm_"], ["pypi-"], ["dop_v1_"], ["shpat_"], ["sg."], ["xai-"], ["0x"],
  ["sk_", "rk_"], ["whsec_"], ["github_pat_"], ["lin_api_"], ["ntn_"], ["hvs."],
  null, ["age-secret"], ["xprv"], ["sig", "signature", "auth", "api", "token"],
  ["authorization"], ["cookie"], ["://"], ["@"], null, null,
  ["django-insecure-","phc_","sdk-","sub-c-","fo1_","pa-"], ["gsk_"], ["r8_"], ["hf_"], ["pplx-"], ["tgp_"], ["sk"], ["key-"],
  ["accountkey="], ["sharedaccesskey="], ["sbp_"], ["sb_secret_"],
  ["cfat_"], ["cfut_"], ["atatt"], ["atctt"], ["secret_"], ["pat"],
  ["sq0"], ["gocspx-"], ["dp."], ["sntrys_"], ["nra"], ["glsa_"],
  ["pmak-"], ["figd_"], ["cfpat-"], ["pcsk_"], ["lsv2_"], ["tvly-"],
  ["fc-"], ["e2b_"], ["ak-"], ["rpa_"], ["nfp_"], ["ltai"], ["akid"],
  ["aklt"], ["xoxe"], ["1//"], null,
  ["re_"],["fw_"],["csk-"],["dckr_pat_"],["pscale_"],["shp"],["ck_","cs_"],["-us"],["sk_"],["ops_"],["sgp_"],["polar_oat_"],["pdl_"],["as-"],["absk"],["begin"],["putty"],["bc1"],null,["0x"],["pub"],null,null,null,null,null,["[at]","(at)"],["ssn","social"],["routing","account"],
  ["sk"],["sk"],["akia","asia","abia","acca"],["aiza"],["xox"],["begin"],["gh"],["glpat"],["hf"],
];
// Aho-Corasick over all anchors: patternMayMatch used to run ~150
// includes() scans over the full text per redact/scan variant.
const _anchorTrie = (() => {
  const nodes = [{ next: new Map(), fail: 0, out: [] }];
  const anchors = [...new Set(PATTERN_ANCHORS.flatMap((a) => a || []))];
  for (const a of anchors) {
    let v = 0;
    for (const ch of a) {
      if (!nodes[v].next.has(ch)) { nodes[v].next.set(ch, nodes.length); nodes.push({ next: new Map(), fail: 0, out: [] }); }
      v = nodes[v].next.get(ch);
    }
    nodes[v].out.push(a);
  }
  const queue = [];
  for (const [, v] of nodes[0].next) queue.push(v);
  while (queue.length) {
    const v = queue.shift();
    for (const [ch, u] of nodes[v].next) {
      let f = nodes[v].fail;
      while (f && !nodes[f].next.has(ch)) f = nodes[f].fail;
      nodes[u].fail = nodes[f].next.get(ch) || 0;
      nodes[u].out.push(...nodes[nodes[u].fail].out);
      queue.push(u);
    }
  }
  return nodes;
})();
let _anchorCacheLower = null, _anchorCacheSet = null;
// Regex alternation over the anchor registry (5x faster than the
// Aho-Corasick Map trie on token-shaped strings); lastIndex=index+1
// keeps overlapping matches, prefix map restores same-start anchors
// (secret inside secret_).
const _anchorList = [...new Set(PATTERN_ANCHORS.flatMap((a) => a || []))];
const _anchorPrefixOf = new Map();
for (const a of _anchorList) {
  const pres = _anchorList.filter((b) => b !== a && a.startsWith(b));
  if (pres.length) _anchorPrefixOf.set(a, pres);
}
const _anchorScanRe = new RegExp(
  _anchorList.slice().sort((a, b) => b.length - a.length)
    .map((a) => a.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|"), "g");
const anchorPresence = (lower) => {
  if (lower === _anchorCacheLower) return _anchorCacheSet;
  const found = new Set();
  _anchorScanRe.lastIndex = 0;
  let m;
  while ((m = _anchorScanRe.exec(lower))) {
    found.add(m[0]);
    const pres = _anchorPrefixOf.get(m[0]);
    if (pres) for (const x of pres) found.add(x);
    _anchorScanRe.lastIndex = m.index + 1;
  }
  _anchorCacheLower = lower; _anchorCacheSet = found;
  return found;
};
const _PATTERN_GATES = SECRET_PATTERNS.map((p) => ({
  colonEq: p.source.includes("[:=]") && !p.source.includes("[:=]?"), // cvv/ssn label separator is optional
  aws40: p.source.includes("{40}") && p.source.includes("(?="),
  discord: p.source.includes("[MN]"),
  shapeFree: p.source.includes("[MN]") || p.source.includes("[5KL]"),
}));
let _gateCacheLower = null, _gateCache = null;
const patternMayMatch = (i, lower) => {
  if (lower !== _gateCacheLower) {
    _gateCacheLower = lower;
    _gateCache = { colonEq: lower.includes(":") || lower.includes("="),
      slashPlus: lower.includes("/") || lower.includes("+"),
      dot: lower.includes("."), digit: /\d/.test(lower) };
  }
  const g = _PATTERN_GATES[i];
  if (g.colonEq && !_gateCache.colonEq) return false;
  if (g.aws40 && !_gateCache.slashPlus) return false;
  if (g.discord && !_gateCache.dot) return false;
  const a = PATTERN_ANCHORS[i];
  if (!a) return g.shapeFree || _gateCache.digit;
  const found = anchorPresence(lower);
  return a.some((x) => found.has(x));
};
// Sensitive key names matched by token, not substring: "shipping" (pin),
// "author" (auth) and "monkey" (key) are not secrets; "apiKey",
// "access_token", "privateKey" are.
const SENSITIVE_TOKENS = new Set(["key", "token", "secret", "password", "passwd", "pwd", "pass", "passphrase", "credential", "credentials", "private", "auth", "bearer", "cookie", "session", "otp", "cvv", "pin", "seed", "mnemonic", "apikey", "privatekey", "secretkey", "accesstoken", "authorization", "card", "ssn", "totp", "signature", "verification", "recovery", "routing", "account", "backup", "authkey","clientsecret","masterkey","encryptionkey","signingkey","sshkey","sessiontoken","refreshtoken","authtoken","appsecret","sharedsecret","passwordhash","passport","passportnumber","dateofbirth","dob","nationalid","taxid","driverslicense","driverlicense","aadhaar","pan","cpf","sin","iban","bankaccount","sortcode","jwt","psk","presharedkey","apisecret","placeofbirth","birthplace","nhsnumber","socialinsurancenumber","taxfilenumber","driverslicencenumber","driverlicence","curp","dni","fingerprinttemplate","shengri","zhuzhi","mothermaidenname","mothersmaidenname","maidenname","homeaddress","voiceprint","emergencycontact"]);
// Broad tokens (session/account/card/private/backup/verification/key/seed/
// pin/signature/recovery/routing) are ordinary metadata words: sessionId,
// accountId, cardType, verificationStatus, backupEnabled, private:true must
// not be held/redacted on name alone. They count only with a secret-shaped
// value (long/high-entropy/digit-string). Strong tokens (password/token/
// secret/...) count with any non-empty value. No value supplied (exported
// isSensitiveKey(k) contract) keeps the name-only answer.
const STRONG_TOKENS = new Set(["token","secret","password","passwd","pwd","pass","passphrase","credential","credentials","auth","bearer","cookie","otp","cvv","mnemonic","apikey","privatekey","secretkey","accesstoken","authorization","ssn","totp","authkey","clientsecret","masterkey","encryptionkey","signingkey","sshkey","sessiontoken","refreshtoken","authtoken","appsecret","sharedsecret","passwordhash","passport","passportnumber","dateofbirth","dob","nationalid","taxid","driverslicense","driverlicense","aadhaar","cpf","iban","bankaccount","jwt","psk","presharedkey","apisecret","placeofbirth","birthplace","nhsnumber","socialinsurancenumber","taxfilenumber","driverslicencenumber","driverlicence","curp","dni","fingerprinttemplate","shengri","zhuzhi","mothermaidenname","mothersmaidenname","maidenname","homeaddress","voiceprint","emergencycontact"]);
function keyTokens(k) {
  return skeleton(stripInvisible(k))
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
}
// Unambiguous recovery-code key combos (backupCode, recoveryKey,
// verificationCode, backupCodes...): the key name alone says the value is
// a credential, so short code shapes count — a 6-digit backup code or a
// grouped ABCD-1234 recovery code must not pass as "metadata" just
// because it is shorter than a session token. backupEnabled /
// verificationStatus carry no code/key token and stay metadata.
const isRecoveryCodeKey = (tokens) =>
  (tokens.includes("backup") || tokens.includes("recovery") || tokens.includes("verification"))
  && (tokens.includes("code") || tokens.includes("codes") || tokens.includes("key") || tokens.includes("keys"));
function recoveryCodeShaped(v) {
  if (Array.isArray(v)) return v.some(recoveryCodeShaped);
  if (typeof v === "number" || typeof v === "bigint")
    return /^\d{6,}$/.test(String(v).replace(/\D/g, "")) && String(v).replace(/\D/g, "").length === String(v).replace(/^-/, "").length;
  if (typeof v !== "string") return false;
  const t = v.trim().replace(/^["']|["']$/g, "");
  if (!t || /^(true|false|yes|no|on|off|enabled|disabled|verified|unverified|pending|none|null)$/i.test(t)) return false;
  if (/^\d{6,}$/.test(t.replace(/[\s-]/g, "")) && /^[\d\s-]+$/.test(t)) return true; // >=6-digit code
  if (/^[A-Za-z0-9]{6,}$/.test(t) && /[A-Za-z]/.test(t) && /\d/.test(t)) return true; // alnum-mixed code (A1B2C3)
  if (t.length >= 6 && /[A-Za-z]/.test(t) && /\d/.test(t) && !/\s/.test(t)) return true; // hunter2x9! under backup/verification code
  // Grouped code: ABCD-1234-EFGH (groups of >=3, total >=6 alnum, with a
  // digit or all-caps groups — "well-known-thing" prose does not match).
  if (/^[A-Za-z0-9]{3,}(?:[-_ ][A-Za-z0-9]{3,})+$/.test(t)) {
    const alnum = t.replace(/[^A-Za-z0-9]/g, "");
    if (alnum.length >= 6 && (/\d/.test(t) || t === t.toUpperCase())) return true;
  }
  return false;
}
// Round-67: byte-array secret under a sensitive label —
// {key:[159,134,...x32]}, {seed:["9f","86",...]},
// {key:["159","134",...]}, nested [[16],[16]] evaluated allow
// (or held on evaluate via DATA_CLASS/SECRET_SHAPED while
// scan/redact leaked every byte: key/seed/signature/wallet/
// entropy labels). A flat/nested array of 16-64 byte-shaped
// elements (int 0-255, decimal string, or 2-hex string) under a
// sensitive-token key (or wallet/entropy) is key material in
// list form. Unlabelled byte arrays and hash/digest/bytes
// labels stay allowed — indistinguishable from hashes/image
// data (residual); short arrays (<16) stay metadata.
function byteArrayShaped(v, d = 0) {
  if (!Array.isArray(v) || d > 2) return false;
  const flat = [];
  for (const x of v) {
    if (Array.isArray(x)) { if (d >= 2) return false; flat.push(...x); }
    else flat.push(x);
  }
  if (flat.length < 16 || flat.length > 64) return false;
  return flat.every((x) =>
    (typeof x === "number" && Number.isInteger(x) && x >= 0 && x <= 255)
    || (typeof x === "string" && (/^[0-9a-fA-F]{2}$/.test(x.trim())
        || (/^\d{1,3}$/.test(x.trim()) && Number(x) <= 255))));
}
// Round-68: the same labelled key material spelled as a hex-shard
// array — {key:["9f86d081",...x8]}, {seed:[4x8 hex]} evaluated
// allow and redact leaked every shard, while {key:[4x16]} held
// via the per-leaf secret shape. >=2 pure-hex shards (0x prefix
// allowed) totalling >=32 hex (16 bytes, the byte-array floor)
// under a sensitive/extra label is a key in pieces. A single
// short shard stays a key-id shape; hash/unlabelled arrays are
// judged by the caller gate, not here.
function hexShardArrayShaped(v, d = 0) {
  if (!Array.isArray(v) || d > 2) return false;
  const flat = [];
  for (const x of v) {
    if (Array.isArray(x)) { if (d >= 2) return false; flat.push(...x); }
    else flat.push(x);
  }
  if (flat.length < 2 || flat.length > 64) return false;
  let total = 0, letter = false;
  for (const x of flat) {
    if (typeof x !== "string") return false;
    const m = /^(?:0[xX])?([0-9a-fA-F]{2,64})$/.exec(x.trim());
    if (!m) return false;
    total += m[1].length;
    if (/[a-fA-F]/.test(m[1])) letter = true;
  }
  return total >= 32 && total <= 256 && letter;
}
function secretShapedValue(tokens, v) {
  if (v == null || typeof v === "boolean") return false;
  if (Array.isArray(v)) return v.some((x) => secretShapedValue(tokens, x)); // key/seed: ["hunter2hunter2"] is the same credential in a list
  if (isRecoveryCodeKey(tokens)) return recoveryCodeShaped(v);
  if (typeof v === "number" || typeof v === "bigint") {
    const d = String(v).replace(/\D/g, "");
    if (tokens.includes("card") && d.length >= 13) return true;
    if ((tokens.includes("pin") || tokens.includes("otp") || tokens.includes("cvv")) && d.length >= 3) return true;
    if (tokens.includes("routing") && d.length >= 8) return true;
    if (tokens.includes("account") && !tokens.includes("id") && d.length >= 8) return true; // accountId is an identifier, accountNumber is a credential
    if (tokens.includes("verification") && d.length >= 4 && d.length <= 8) return true;
    if (tokens.some((x) => ["seed","key","session"].includes(x)) && d.length >= 12) return true; // round46 A7 numeric form
    return false;
  }
  if (typeof v !== "string") return false; // nested object: leaves are judged themselves
  const t = v.trim().replace(/^["']|["']$/g, "");
  if (!t || /^(true|false|yes|no|on|off|enabled|disabled|verified|unverified|pending|none|null|visa|mastercard|amex|discover)$/i.test(t)) return false;
  const digits = t.replace(/[\s._-]/g, "");
  if (/^\d+$/.test(digits)) {
    if (tokens.includes("card")) return digits.length >= 13;
    if (tokens.includes("pin") || tokens.includes("otp") || tokens.includes("cvv")) return digits.length >= 3;
    if (tokens.includes("routing")) return digits.length >= 8;
    if (tokens.includes("account")) return !tokens.includes("id") && digits.length >= 8; // accountId:"12345678" is an id (card regex still backstops Luhn numbers)
    if (tokens.includes("verification")) return digits.length >= 4;
    if (tokens.includes("sin") || tokens.includes("pan")) return digits.length >= 9; // SIN is 9 digits
    // Round-46 A7: seed/key/sessionId carrying a 12-digit number is a
    // credential value, not an id (abc123 / 8-digit ids stay metadata).
    if (tokens.some((x) => ["seed","key","session"].includes(x))) return digits.length >= 12;
    return digits.length >= 16;
  }
  if (tokens.includes("pin") && t.length >= 6 && /[A-Za-z]/.test(t) && /\d/.test(t)) return true; // pin: hunter2x9! is a credential, pin: "abc" is a label
  if (tokens.some((x) => ["pan","sin","session","seed","signature","private","key"].includes(x))
      && t.length >= 10 && !/\s/.test(t) && /[A-Za-z]/.test(t) && /\d/.test(t)) return true; // round45 A7: pan/sessionId/seed/signature/private/key: "hunter2hunter2" is a credential, "abc123" is an id
  if (tokens.includes("session") && /^[0-9a-f]{16,}$/i.test(t)) return true; // 16-hex session id is a bearer value, not metadata
  if (t.length >= 20 && /[A-Za-z]/.test(t) && (/[0-9]/.test(t) || /[._~+/=-]/.test(t))) return true; // long token-shaped
  if (t.length >= 32 && /^[A-Za-z0-9+/=_-]+$/.test(t)) return true;
  // backup:"correct horse battery staple" — a passphrase stored under the
  // bare backup key. >=4 plain words; backup:"enabled"/"daily snapshot"
  // stay metadata. (seed/recovery phrases keep the >=12-word bar: the
  // mnemonic scanner judges those, and short seed prose is common.)
  if (tokens.includes("backup") && tokens.length === 1)
    return t.split(/\s+/).length >= 4 && /^[a-z]+(?:\s+[a-z]+)+$/i.test(t);
  if (tokens.includes("seed") || tokens.includes("recovery") || tokens.includes("backup"))
    return t.split(/\s+/).length >= 12; // phrase-shaped; mnemonic scan judges checksum
  return false;
}
function normKeyLoose(k) { return skeleton(stripInvisible(k)).toLowerCase().replace(/[^a-z0-9]/g, ""); }
const PINYIN_SENSITIVE_KEYS = new Set(["mima", "siyao", "yanzhengma", "zhujici", "pingzheng", "pingju", "zhangmi", "yinhangka", "shenfenzheng", "miyao", "lingpai", "kouling", "anquanma", "shouquanma", "huifuma", "beifenma", "dongtaima", "tongxingma", "anhao", "huzhaohao", "huzhao", "zhongzi"]);
export function isSensitiveKey(k, value) { try { k = typeof k === 'string' ? k : String(k); } catch { return true; }
  if (normKeyLoose(k) === "credentials" && typeof value === "string"
      && ["omit","include","sameorigin"].includes(normKeyLoose(value))) return false; // fetch() option, not a credential
  if (/(助记词|种子短语|恢复短语|私钥|密码|验证码|身份证|银行卡|账密|凭证|凭据|密钥|秘钥|秘鑰|信用卡号|银行卡号|身份证号|备份短语|備份短語|令牌|口令|安全码|授权码|恢复码|备份码|动态码|通行码|暗号|护照号|种子|密保|安全答案|提示答案|助記詞|種子短語|恢復短語|私鑰|密碼|驗證碼|身份證|銀行卡|賬密|憑證|憑據|密鑰|安全碼|授權碼|恢復碼|備份碼|動態碼|通行碼|暗號|護照號|種子)/.test(stripInvisible(k).replace(/[\s\-_·]/g, ""))
      || PINYIN_SENSITIVE_KEYS.has(normKeyLoose(k)) || /(mima|siyao|yanzhengma|lingpai|miyao|kouling|zhujici)$/.test(normKeyLoose(k)) || ["contrasena","passwort","senha","parol","motdepasse","wachtwoord","haslo","heslo","jelszo","sifre","parola","lozinka","geslo","clave","kennwort","losenord","adgangskode","salasana","passord"].includes(normKeyLoose(k)) || /(пароль|パスワード|비밀번호|암호|รหัสผ่าน|mậtkhẩu)/.test(k))
    return value === undefined || secretShapedValue(["password"], value) || (typeof value === "string" && value.trim().length >= 4) || typeof value === "number";
  const tokens = keyTokens(k);
  const joined0 = tokens.join("");
  // Round-66: bloodType/creditLimit are labelled-PII keys, not
  // *Type/*Limit enum metadata keys — the guard below swallowed
  // "O+" and the numeric credit limit.
  if (!["bloodtype", "creditlimit"].includes(joined0)
      && tokens.some((t) => ["count","length","limit","provider","method","policy","type"].includes(t))
      && (typeof value === "number" || (typeof value === "string" && value.length <= 16))) return false;
  if (tokens.includes("token") && tokens.some((t) => ["page","next","cursor","continuation","sync","delta"].includes(t))
      && typeof value === "string" && value.length < 64) return false; // pagination token
  if (/(client|consumer|developer|license|activation|product|serial)key$/.test(joined0)
      || ["passcode","securitycode","accesscode","logincode","resetcode","confirmationcode","securityanswer","recoveryanswer","verificationcode","authenticatorcode","onetimecode","backupcode","2facode","totpcode","otpcode","seedphrase","recoveryphrase","imsi","vin","medicalrecordnumber","licenseplate","faceembedding","voiceembedding","maidenname","what3words","ein","employeridentificationnumber","federaltaxid","taxidnumber","vatnumber","medicareid","medicarenumber","healthinsuranceid","insurancepolicynumber","retinalscan","irisscan","palmprint","gaitsignature","keystrokedynamics","voterid","voterregistrationnumber","citizenshipstatus","greencardnumber","alienregistrationnumber","militaryid","servicenumber","vafilenumber","swiftbic","abanumber","ifsc","bsb","clabe","upiid"].includes(joined0))
    return !(value == null || typeof value === "boolean" || (typeof value === "string" && !value.trim()));
  // Round-46 A7: plural / digit-suffixed / flat-compound spellings are
  // the same key (keys, key2, passwords, tokens, seeds, signatures,
  // sessions, passphrases, cookies, sessionid, accountnumber,
  // backupPhrase, cred/creds all walked past the singular token set).
  const expandTok = (t) => {
    const flat = { sessionid: ["session","id"], accountnumber: ["account","number"],
      backupphrase: ["backup","phrase"], cred: ["credential"], creds: ["credential"],
      passcode: ["passcode"], sortcode: ["sortcode"] }[t];
    if (flat) return flat;
    const stem = t.replace(/\d+$/, "");
    const sing = stem.length > 3 && stem.endsWith("s") ? stem.slice(0, -1) : stem;
    return [...new Set([t, stem, sing])];
  };
  const etoks = [...new Set(tokens.flatMap(expandTok))];
  // Round-65: key variants of the same labels evaluated allow /
  // leaked through redact — mac/deviceMac/macAddr, ip/ipAddr/
  // ipv4/ipv6/ipv4Address/ipv6Address, base/gross/net salary,
  // salaryAmount, monthly/annual income, annualCompensation,
  // compensationPackage, wage/hourlyWage, driversLicenseNumber
  // (token split drivers+license+number missed the flat token).
  // Round-66: evaluate held these via DATA_CLASS but scan/redact
  // leaked them (creditScore, latitude/longitude, bloodType,
  // diagnosis, fingerprint, deviceId, bonus/totalCompensation/
  // equity/balance/netWorth/creditLimit/loan/mortgage amounts),
  // and licenseNumber/plateNumber/healthInsurance/annualBonus
  // evaluated allow outright. Ordinary identifiers (customerId,
  // studentId, zipCode) stay allowed — accountId precedent.
  if (["phone","phonenumber","mobile","mobilenumber","telephone","telephonenumber","macaddress","mac","devicemac","macaddr","ipaddress","ip","ipaddr","ipv4","ipv6","ipv4address","ipv6address","salary","annualsalary","monthlysalary","basesalary","grosssalary","netsalary","salaryamount","income","monthlyincome","annualincome","compensation","annualcompensation","compensationpackage","wage","hourlywage","driverslicensenumber","driverlicensenumber","dateofbirth","birthdate","homeaddress","emailaddress","creditscore","latitude","longitude","bloodtype","diagnosis","fingerprint","deviceid","licensenumber","platenumber","healthinsurance","annualbonus","bonusamount","totalcompensation","equitygrant","bankbalance","accountbalance","networth","creditlimit","loanamount","mortgagebalance"].includes(joined0)
      && !(value == null || typeof value === "boolean" || (typeof value === "string" && !value.trim()))) {
    // Round-63 FP: the label alone held on values that cannot be
    // that PII — {mobile:"ios"}, {phone:"android"},
    // {salary:"competitive"}, {ipAddress:"none"}, and the sorted
    // BIP39 dictionary object (its "mobile"/"phone" keys with
    // filler "v") scanned secret-shaped. A short digitless string
    // is an enum/filler, not a phone/MAC/IP/salary/DOB; an
    // emailAddress without "@" is not an address. Spelled-out
    // numbers ("one three eight...") and month names stay
    // sensitive, as do numeric values (r49) and homeAddress
    // (digitless street names are still PII).
    if (typeof value === "string") {
      const t = value.trim();
      if (joined0 === "emailaddress" && !t.includes("@")) return false;
      // Round-64: a digitless MAC ("aa:bb:cc:dd:ee:ff") or IPv6
      // ("abcd::efab") is plausible PII shape, not an enum — it
      // fell into the exemption below (scan false, redact leaked).
      if ((["macaddress","mac","devicemac","macaddr"].includes(joined0)
            && /^([0-9a-f]{2}[:-]){5,7}[0-9a-f]{2}$/i.test(t))
          || (["ipaddress","ip","ipaddr","ipv4","ipv6","ipv4address","ipv6address"].includes(joined0)
            && ((/^[0-9a-f:]+$/i.test(t) && t.includes(":")) || /^\d{1,3}(\.\d{1,3}){3}$/.test(t))))
        return true;
      // Round-66: digitless health values ("hypertension", "O+")
      // are the PII itself, not enums — same rule as homeAddress.
      // Explicit null enums ("unknown"/"none") stay clean.
      if (["bloodtype","diagnosis"].includes(joined0)
          && /^(unknown|none|n\/a|not disclosed|pending)$/i.test(t)) return false;
      if (!["homeaddress","emailaddress","bloodtype","diagnosis"].includes(joined0) && t.length <= 24
          && !/\d/.test(t)
          && (t.toLowerCase().match(/\b(zero|one|two|three|four|five|six|seven|eight|nine|oh|january|february|march|april|may|june|july|august|september|october|november|december)\b/g) || []).length < 3)
        return false;
    }
    return true; // r49 labelled PII: numeric phone/salary + MAC/IP leaked through redact
  }
  // Round-66: flat compounds in the token sets (taxid,
  // driverslicense, mothermaidenname, nationalid...) only matched
  // when the key was written flat; camelCase tokenizes apart
  // (tax+id, drivers+license, mother+maiden+name) and walked
  // past. The joined form is the same label.
  const hit = etoks.some((t) => SENSITIVE_TOKENS.has(t) || /^(password|passwd|token|secret|apikey|pin|otp)\d+$/.test(t))
    || SENSITIVE_TOKENS.has(joined0)
    || etoks.includes("passcode") || etoks.includes("sortcode");
  // Round-67 byte-array under sensitive label (see byteArrayShaped).
  // Round-68: the extra labels were exact-joined only, so
  // entropyBytes/walletBytes/signingBytes/flat entropydata
  // evaluated allow and leaked; token/flat-prefix forms of
  // wallet/entropy/signing are the same label (public/cert/
  // address forms name public material and stay out). The same
  // gate covers hex-shard arrays (see hexShardArrayShaped).
  const extraLabel = /^(wallet|entropy|signing)/.test(joined0)
    && !/(public|cert|address)/.test(joined0);
  if ((byteArrayShaped(value) || hexShardArrayShaped(value)) && (hit || extraLabel))
    return true;
  if (!hit) return false;
  if (value === undefined) return true;
  const joined = tokens.join("");
  const strong = etoks.some((t) => STRONG_TOKENS.has(t) || /^(password|passwd|token|secret|apikey)\d+$/.test(t))
    || STRONG_TOKENS.has(joined)
    || /(api|private|secret|access|session|auth|encryption|signing|ssh|master|client)key$/.test(joined) || joined.endsWith("csrftoken") || joined === "cardnumber" || joined === "seedphrase" || joined === "recoveryphrase"
    || joined === "backupphrase" || joined === "accountnumber" || joined === "routingnumber";
  if (tokens.includes("authorization") && typeof value === "string"
      && /^(none|no|false|denied|read|readonly|read-only|public|anonymous|guest|user)$/i.test(value.trim())) return false; // authorization:"none" is an enum, not a credential
  if (strong) {
    if (value == null || typeof value === "boolean" || (typeof value === "string" && !value.trim())) return false;
    // Round-45 FP: passwordField/passwordHint/tokenValue/secretSauce
    // in code summaries held on name alone. Metadata tail = label,
    // not credential, unless the value is secret-shaped.
    // Round-66: a flat strong label (motherMaidenName) carries
    // "name" as part of the label itself, not as a metadata tail.
    if (!STRONG_TOKENS.has(joined)
        && (tokens.some((t) => ["field","hint","sauce","name","label","description","placeholder","selector","element"].includes(t))
        || (tokens.includes("value") && tokens.length <= 2))) {
      if (typeof value !== "string") return secretShapedValue(etoks, value);
      const t = value.trim().replace(/^["']|["']$/g, "").replace(/;$/, "");
      if (/[()[\]{};]/.test(t)) return false; // code expression, not a credential
      return secretShapedValue(etoks, t)
        || (t.length >= 8 && !/\s/.test(t) && /[A-Za-z]/.test(t) && /\d/.test(t)
            && !/[()[\]{};]/.test(t)); // code expression is not a credential
    }
    return true;
  }
  if (etoks.includes("token") && typeof value === "string" && value.length < 12) return false; // pagination token
  return secretShapedValue(etoks, value);
}
const KV_RE = /(^|[\s{,;?&])"?([A-Za-z][A-Za-z0-9_-]{0,63})"?\s*[:=]\s*("[^"]*"|'[^']*'|[^\s",}';&]+)/g; // r48: ;/& terminate unquoted value (connection-string pwd= swallow)
const CARD_RE = /\b(?:\d{13,19}|\d{4}(?:[ ._\/,:\t-]\d{4}){2,3}(?:[ ._\/,:\t-]\d{1,3})?|\d{4}[ -]\d{6}[ -]\d{5}|(?:\d[ ]){12,18}\d)\b/g; // grouped/contiguous only: irregular digit-dash runs (two dates concatenated across fields) are not cards
const PHONE_RE = /(?<![A-Za-z0-9])(?<!\d[\s.-])(?:\+\d{1,3}[\s.-]?)?(?:\(?\d{3}\)?[\s.-])\d{3,4}[\s.-]\d{4}(?![A-Za-z0-9])(?![\s.-]\d)|(?<![A-Za-z0-9])(?<!\d[\s.-])\(\d{3}\)\d{3,4}[\s.-]\d{4}(?![A-Za-z0-9])(?![\s.-]\d)|\b1[3-9]\d{9}\b|\+\d{10,15}\b/g; // alnum flanks = UUID/hex token segment, not a phone (round34)
const luhnOk = (digits) => { if (/^(\d)\1+$/.test(digits)) return false; let sum = 0; for (let i = 0; i < digits.length; i++) { let d = +digits[digits.length - 1 - i]; if (i % 2) { d *= 2; if (d > 9) d -= 9; } sum += d; } return digits.length >= 13 && sum % 10 === 0; }; // 000.../111... padding is not a card
// Round-37 ORCID FP: a checksum-valid ORCID iD (ISO 7064 MOD 11-2)
// is a public researcher identifier, not a card — digit-shift
// transforms manufactured a Luhn card from it and Aadhaar grouping
// redacted the space form. Only the exact valid-checksum form is
// exempt; a Luhn-valid card or bad-checksum grouping still holds.
const orcidOk = (m) => { const d = m.replace(/[- ]/g, ""); if (!/^\d{15}[\dX]$/.test(d)) return false;
  if (/^\d{16}$/.test(d) && luhnOk(d)) return false; // 4242 4242 4242 4242 passes MOD 11-2 by chance but IS a card
  let total = 0; for (let i = 0; i < 15; i++) total = (total + (+d[i])) * 2;
  const check = (12 - (total % 11)) % 11;
  return d[15] === (check === 10 ? "X" : String(check)); };
const ORCID_RE = /\b\d{4}[- ]\d{4}[- ]\d{4}[- ]\d{3}[\dX]\b/g;
const scrubOrcid = (v) => {
  if (!v.includes("-") && !v.includes(" ")) return v;
  let out = v.replace(ORCID_RE, (m) => orcidOk(m) ? "orcid-id" : m);
  // Round-45 FP: "Order #4111-1111-1111-1112" (Luhn-invalid) held —
  // separator transforms manufactured card/phone shapes from the
  // grouping. A grouped 13-19 digit run that fails Luhn is an order
  // number, not a card; Luhn-valid runs stay and still hold.
  out = out.replace(CARD_RE, (m, off, str) => {
    const d = m.replace(/\D/g, "");
    // Single-char spaced hex carrier ("7 3 6 b 2 d 7 0 ..."): its
    // digit-only stretches match the spaced-card form, and scrubbing
    // them to "order-number" amputated the carrier before the secret
    // scan ever saw it (evaluate allowed, redact held). A spaced-digit
    // match embedded in a long spaced hex-piece run with letter pieces
    // is carrier, not an order number; a lone spaced order number
    // (no surrounding hex-letter pieces) still scrubs.
    if (/^(\d )+\d$/.test(m)) {
      const leftRun = str.slice(Math.max(0, off - 512), off).match(/(?:[0-9a-fA-F] )+$/);
      const rightRun = str.slice(off + m.length, off + m.length + 512).match(/^(?: [0-9a-fA-F])+/);
      const outside = (leftRun?.[0] || "") + (rightRun?.[0] || "");
      const pieces = m.split(" ").length + (outside.match(/[0-9a-fA-F]/g) || []).length;
      if (pieces >= 24 && (outside.match(/[a-fA-F]/g) || []).length >= 2) return m;
    }
    // IBAN prefix immediately before the digit groups (GB29 NWBK
    // 6016...): the groups are IBAN body, not an order number.
    if (/[A-Za-z]{2}\d{2}\s?[A-Za-z0-9]{0,4}\s?$/.test(str.slice(Math.max(0, off - 10), off))) return m;
    return /[ ._/,:-]/.test(m) && d.length >= 13 && d.length <= 19 && !luhnOk(d)
      ? "order-number" : m;
  });
  return out;
};
// IBAN shape alone is not a secret: separator-stripped prose (flight
// CA1832 + 08:30 + seat 23A + gate B12) concatenates into an
// IBAN-shaped string. Require the ISO 13616 mod-97 checksum, like
// Luhn for cards — a real IBAN always passes, prose essentially never.
const IBAN_LENGTHS = {AL:28,AD:24,AT:20,AZ:28,BH:22,BE:16,BA:20,BR:29,BG:22,CR:22,HR:21,CY:28,CZ:24,DK:18,DO:28,EG:29,SV:28,EE:20,FO:18,FI:18,FR:27,GE:22,DE:22,GI:23,GR:27,GL:18,GT:28,HU:28,IS:26,IQ:23,IE:22,IL:23,IT:27,JO:30,KZ:20,XK:20,KW:30,LV:21,LB:28,LI:21,LT:20,LU:20,MT:31,MR:27,MU:30,MC:27,ME:22,MD:24,NL:18,MK:19,NO:15,PK:24,PS:29,PL:28,PT:25,QA:29,RO:24,LC:32,SM:27,ST:25,SA:24,RS:22,SC:31,SK:24,SI:19,ES:24,SE:24,CH:21,TL:23,TN:24,TR:26,UA:29,AE:23,GB:22,VA:22,VG:24};
const ibanOk = (s) => {
  s = s.toUpperCase(); if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(s)) return false;
  if (IBAN_LENGTHS[s.slice(0, 2)] !== s.length) return false; // country+exact length: loose substring trials over sha256 hex hit mod-97 by chance
  const rearranged = s.slice(4) + s.slice(0, 4);
  let rem = 0;
  for (const c of rearranged) {
    const v = c >= "A" && c <= "Z" ? String(c.charCodeAt(0) - 55) : c;
    for (const d of v) rem = (rem * 10 + (d.charCodeAt(0) - 48)) % 97;
  }
  return rem === 1;
};
const isIbanPattern = (p) => p.source.includes("[A-Za-z]{2}\\d{2}");
const cnIdOk = (s) => { const w=[7,9,10,5,8,4,2,1,6,3,7,9,10,5,8,4,2], m="10X98765432";
  let sum=0; for(let i=0;i<17;i++) sum+=(s.charCodeAt(i)-48)*w[i];
  return m[sum%11]===s[17].toUpperCase(); };
const isCnIdPattern = (p) => p.source.includes("\\d{17}");
// BTC legacy address shape matches any long alphanumeric run starting
// 1/3 (a bare sha256 hex held as SECRET_SHAPED via the loose scan):
// require a valid base58check checksum + version byte.
const btcLegacyOk = (str) => {
  try {
    const alpha = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let n = 0n;
    for (const c of str) { const i = alpha.indexOf(c); if (i < 0) return false; n = n * 58n + BigInt(i); }
    let hex = n.toString(16); if (hex.length % 2) hex = "0" + hex;
    const lead = str.match(/^1*/)[0].length;
    const buf = Buffer.concat([Buffer.alloc(lead), Buffer.from(hex, "hex")]);
    const isAddr = buf.length === 25 && (buf[0] === 0x00 || buf[0] === 0x05);
    const isWif = (buf.length === 37 || buf.length === 38) && buf[0] === 0x80
      && (buf.length === 37 || buf[33] === 0x01);
    if (!isAddr && !isWif) return false;
    const payload = buf.subarray(0, buf.length - 4);
    const chk = createHash("sha256").update(createHash("sha256").update(payload).digest()).digest();
    return buf.subarray(buf.length - 4).equals(chk.subarray(0, 4));
  } catch { return false; }
};
const isBtcLegacyPattern = (p) => p.source.includes("[13][a-km-z") || p.source.includes("[5KL][1-9A-HJ");
// BIP39 mnemonic detection with checksum validation: a run of 12/15/18/21/24
// lowercase words that are ALL in the wordlist AND whose checksum verifies
// is a seed phrase, not prose — random English essentially never passes
// both. Context-labelled phrases ("seed phrase: <12 words>") are caught
// even if a word is mistyped. Detection only; never derive keys from it.
const BIP39_INDEX = new Map(BIP39_EN.split(" ").map((w, i) => [w, i]));
// Round-52: BIP39 words are uniquely identified by their first 4
// letters, and wallets accept/display the abbreviated form
// ("aban aban … abou"). That form reconstructed to a checksum-valid
// phrase yet scanned clean and redacted nothing.
const BIP39_PREFIX4 = new Map(BIP39_EN.split(" ").map((w) => [w.slice(0, 4), w]));
const BIP39_ZH_INDEX = new Map([...BIP39_ZH].map((w, i) => [w, i]));
const _csCache = new Map();
function mnemonicChecksumOk(words, index = BIP39_INDEX) {
  // One hash per check: the entropy hash IS the cache key (retaining the
  // phrase itself in a long-lived Map would keep seed phrases in process
  // memory long after redaction). The previous form hashed the joined
  // phrase for the key AND the entropy for the checksum — two SHA-256
  // per window, ~40k windows on 60KB of wordlist prose.
  const totalBits = words.length * 11, csBits = totalBits / 33, entBits = totalBits - csBits;
  const ent = Buffer.alloc(entBits / 8);
  let acc = 0, accBits = 0, bytePos = 0, cs = 0;
  for (const w of words) {
    acc = (acc << 11) | index.get(w); accBits += 11;
    while (accBits >= 8 && bytePos < ent.length) {
      accBits -= 8; ent[bytePos++] = (acc >>> accBits) & 0xff;
    }
    if (bytePos >= ent.length) cs = acc & ((1 << csBits) - 1);
    acc &= (1 << accBits) - 1;
  }
  const hash = createHash("sha256").update(ent).digest();
  const cacheKey = (index === BIP39_INDEX ? "en:" : "zh:") + words.length + ":" + hash.toString("hex") + ":" + cs;
  const hit = _csCache.get(cacheKey);
  if (hit !== undefined) return hit;
  const result = cs === (hash[0] >>> (8 - csBits));
  if (_csCache.size > 4096) _csCache.clear();
  _csCache.set(cacheKey, result);
  return result;
}
const WORD_RUN = /\b[a-z]{3,8}(?:[ \t,;|/\n\r]+[a-z]{3,8}){11,23}\b/g;
// Chinese (simplified) BIP39 words are single characters, many of them
// common in ordinary prose, so window-scanning long prose would false-
// positive on checksum alone (1/16 per 12-char window). Hence: spaced
// sequences (char + separator, the usual written form) are window-scanned
// like English; a continuous run is only flagged when the whole run is
// exactly 12/15/18/21/24 wordlist characters with a valid checksum, or
// when a context label (助记词/种子短语/恢复短语/私钥 + separator)
// precedes >=12 characters. A phrase glued inside a longer sentence
// without a label is a documented boundary, not silently claimed.
const ZH_CHAR = /[\u3400-\u4dbf\u4e00-\u9fff]/;
const ZH_SPACED_RUN = /(?:[\u3400-\u4dbf\u4e00-\u9fff][ \t、,，/·]+){11,}[\u3400-\u4dbf\u4e00-\u9fff]/g;
const ZH_CONT_RUN = /[\u3400-\u4dbf\u4e00-\u9fff]+/g;
const ZH_LABEL_SEQ = /(助记词|种子短语|恢复短语|私钥)\s*(?:是|为)?\s*[:：=]\s*([\u3400-\u4dbf\u4e00-\u9fff](?:[ \t、,，/·]*[\u3400-\u4dbf\u4e00-\u9fff]){11,23})/g;
const zhChecksumHit = (chars) => {
  // Incremental: only windows ending at each position (linear, not O(n^2)).
  const run = [], tried = new Set();
  for (const c of chars) {
    if (!BIP39_ZH_INDEX.has(c)) { run.length = 0; continue; }
    run.push(c); if (run.length > 24) run.shift();
    for (const n of [24, 21, 18, 15, 12])
      if (run.length >= n) { const w = run.slice(-n), key = w.join("");
        if (!tried.has(key)) { tried.add(key);
          if (mnemonicChecksumOk(w, BIP39_ZH_INDEX)) return true; } }
  }
  return false;
};
function containsZhMnemonic(s) {
  if (!ZH_CHAR.test(s)) return false;
  for (const m of s.matchAll(ZH_LABEL_SEQ)) {
    const chars = [...m[2]].filter((c) => ZH_CHAR.test(c));
    if (chars.length >= 12 && chars.slice(0, 24).filter((c) => BIP39_ZH_INDEX.has(c)).length >= 10) return true;
  }
  for (const m of s.matchAll(ZH_SPACED_RUN))
    if (zhChecksumHit([...m[0]].filter((c) => ZH_CHAR.test(c)))) return true;
  for (const m of s.matchAll(ZH_CONT_RUN)) {
    const chars = [...m[0]];
    if ([12, 15, 18, 21, 24].includes(chars.length)
        && chars.every((c) => BIP39_ZH_INDEX.has(c))
        && mnemonicChecksumOk(chars, BIP39_ZH_INDEX)) return true;
  }
  return false;
}
const _mnemonicCache = new Map(); // pure string -> bool; accept/scan/redact re-ask per candidate
let _mnemonicCacheBytes = 0;
export function containsMnemonic(s) {
  if (typeof s !== "string" || s.length < 12) return false;
  if (s.length <= 65536) { const hit = _mnemonicCache.get(s); if (hit !== undefined) return hit; }
  const r = containsMnemonicInner(s);
  if (s.length <= 65536) {
    if (_mnemonicCache.size > 32768 || _mnemonicCacheBytes > 8_388_608) { _mnemonicCache.clear(); _mnemonicCacheBytes = 0; }
    _mnemonicCache.set(s, r); _mnemonicCacheBytes += s.length;
  }
  return r;
}
function containsMnemonicInner(s) {
  if (s.length > 262_144) { // chunked scan: bounded regex work, overlap covers phrases crossing a cut
    for (let i = 0; i < s.length; i += 131_072)
      if (containsMnemonic(s.slice(i, i + 262_144))) return true;
    return false;
  }
  if (containsZhMnemonic(s)) return true;
  if (s.length < 40) return false;
  // 12 words need >=11 separators; token-shaped strings skip the split.
  { let seps = 0, inSep = false;
    for (let i = 0; i < s.length && seps < 11; i++) {
      const c = s.charCodeAt(i), alpha = (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
      if (!alpha && !inSep) { seps++; inSep = true; } else if (alpha) inSep = false;
    }
    if (seps < 11) return false; }
  const lower = s.toLowerCase();
  const parts = lower.split(/[^a-z]+/);
  if (parts.length < 12) return false;
  if (/\b(seed phrase|mnemonic|recovery phrase|secret recovery|backup phrase)\b/.test(lower)) {
    const bip = parts.filter((w) => BIP39_INDEX.has(w));
    if (bip.length >= 12 && new Set(bip).size >= 2) return true; // single repeated word is prose; degenerate 2-word vectors (abandon*11+about) are still phrases
  }
  // Single pass over maximal runs of consecutive wordlist words; only
  // windows ENDING at the newest token are checked (rescanning the whole
  // run per token is quadratic — a 2000-word run DoSed the gate).
  let run = [], sameRun = 0, prevTok = null;
  const tried = new Set(); // periodic wordlist prose repeats the same windows thousands of times
  for (const tok of parts) {
    if (tok && BIP39_INDEX.has(tok)) {
      sameRun = tok === prevTok ? sameRun + 1 : 1; prevTok = tok;
      run.push(tok);
      if (run.length > 24) run.shift();
      for (const n of [24, 21, 18, 15, 12])
        if (run.length >= n) { if (sameRun >= n) continue; // single repeated word is not a phrase
          const w = run.slice(-n);
          const key = w.join(" ");
          if (tried.has(key)) continue;
          tried.add(key);
          if (mnemonicChecksumOk(w)) return true; }
    } else { run = []; sameRun = 0; prevTok = null; }
  }
  // Abbreviated form: runs of exactly-4-letter prefix tokens mapping
  // to a checksum-valid phrase. At least half the window must be
  // prefixes that are NOT themselves wordlist words — ordinary
  // 4-letter prose ("that with this from…") maps token-by-token too,
  // but its tokens are real words, not truncations.
  let arun = []; // {w: mapped word, abbr: prefix-not-a-word}
  const atried = new Set();
  for (const tok of parts) {
    if (tok.length === 4 && BIP39_PREFIX4.has(tok)) {
      arun.push({ w: BIP39_PREFIX4.get(tok), abbr: !BIP39_INDEX.has(tok) });
      if (arun.length > 24) arun.shift();
      for (const n of [24, 21, 18, 15, 12])
        if (arun.length >= n) {
          const win = arun.slice(-n), w = win.map((x) => x.w);
          if (win.filter((x) => x.abbr).length < Math.ceil(n / 2)) continue;
          if (new Set(w).size < 2) continue;
          const key = w.join(" ");
          if (atried.has(key)) continue;
          atried.add(key);
          if (mnemonicChecksumOk(w)) return true;
        }
    } else arun = [];
  }
  return false;
}
// Round-59: mnemonic words as object KEYS were never joined — keys
// were judged per-field only, so a checksum-valid phrase spelled as
// {century:"v", belt:"v", ...} (or one key per nested object, or half
// as keys + half in a text field) evaluated allow and redact leaked
// every word in order. Keys are just another separator: collect
// word-token segments in DFS order (key-only stream, values ignored;
// and a mixed key+value stream for the half/half form), skipping
// structural schema tokens, and checksum-judge segments of phrase
// length (12-24) or 2-3 segments totalling a phrase length, in any
// segment order. Round-60: phrase+decoy padding past 24 keys,
// decoy-interleaved keys (stride 2/3), junk-key interleaving,
// index-suffixed keys (century0) and first-4-letter keys all
// evaluated allow. Segments up to 256 are now window-judged, plus
// stride subsequences and a filler-valued global key stream;
// alphabetical dictionary windows (<=2 descents) are skipped in
// the >24 / stride / global-stream territory so a sorted
// vocabulary object stays allowed. Round-61: padding past 256
// BIP39 keys scanned clean and redact leaked the phrase (the
// >256 gate skipped judging entirely), and key spellings
// "century." / "[century]" / "w:century" / "cent0" (abbr+index)
// evaluated allow. The judged cap is now 1024 keys (windows are
// tried shortest-first so a hit exits early; sorted dictionary
// windows still skip), key spellings are segment-normalized, and
// padding past 1024 BIP39 keys remains a documented residual.
// Round-62: that residual was reachable at 1076 decoys + phrase
// (the 1088 cap also counted the structural "type" key) and with
// variant-spelling padding past the 2048-word vocabulary, scan
// clean and redact leaking every phrase key; at 1500 decoys scan
// fired on a sensitive decoy key but redact still leaked the
// phrase (exit-scan prune removed the sensitive key, then the
// capped gate stayed shut). The cap is gone: window judging is
// linear in key count (~15us/window; a crafted no-hit 8800-key
// stream judges in ~0.6s), sorted dictionary windows still skip,
// the walk node cap and the scan deadline (checked inside the
// window loops, fail-closed) bound adversarial streams, and past
// the walk cap the scan node marker / redact budget marker blank
// instead of leaking.
// A phrase key nested past the redact depth cut also leaked its
// first words: the exit scan saw only the surviving prefix,
// which alone is not phrase-shaped (see redact exit guard).
const MNEMONIC_STRUCT = new Set(["type","tool","toolname","params","param","args","arguments",
  "input","output","text","content","message","query","note","notes","data","value","values",
  "result","results","action","operation","function","method","host","path","url","name","id",
  "key","keys","items","item","list","parts","part","words","word","seed","mnemonic","phrase",
  "summarize","list","search","fetch","read","get","translate","calculate","browse","download",
  "v","x","y","n","i"]);
// Round-61 key spellings: a key names phrase word(s) through any
// separator dressing — "century.", "[century]", "w:century",
// "1.century", "century-belt" (two words in one key), "cent0"
// (first-4 abbreviation + index). Split the key into alphanumeric
// segments and map each segment that names a BIP39 word (plain,
// index-suffixed, or first-4 abbreviated); unmapped segments are
// dressing. Checksum judgment downstream gates false positives.
function mnemonicKeyWords(k) {
  const out = [];
  for (const seg of stripInvisible(String(k)).trim().toLowerCase().split(/[^a-z0-9\u3400-\u9fff]+/)) { // r61b: zero-width inside key words ("c\u200be\u200bn...") evaluated allow
    if (!seg) continue;
    if (BIP39_INDEX.has(seg) || BIP39_ZH_INDEX.has(seg)) { out.push({ w: seg, abbr: false }); continue; }
    const base = seg.replace(/\d+$/, "");
    if (base !== seg && (BIP39_INDEX.has(base) || BIP39_ZH_INDEX.has(base))) { out.push({ w: base, abbr: false }); continue; }
    if (base.length === 4 && BIP39_PREFIX4.has(base)) out.push({ w: BIP39_PREFIX4.get(base), abbr: true });
  }
  return out;
}
function mnemonicKeyPhrase(root, dictionarySized = false) {
  const segments = [];
  const globalKeys = []; // {w, abbr} filler-valued BIP39 keys in DFS order (junk keys ignored)
  // Round-66: phrase words as single-word VALUES in labelled
  // fields ({w1:"abandon",w2:...}, {word1:...}, {a:...,b:...},
  // [{word:...},...]) evaluated allow and redact leaked every
  // word — each container/key boundary broke the mixed segment
  // into singletons. Collect gated field values in DFS order
  // plus their label index (w3 / third / c) so a shuffled
  // insertion order still sorts back to the phrase. Arbitrary
  // keys stay residual; checksum judgment gates false positives.
  const fieldWords = []; // {w, abbr, idx|null}
  const ORDINALS = { first: 1, second: 2, third: 3, fourth: 4, fifth: 5, sixth: 6,
    seventh: 7, eighth: 8, ninth: 9, tenth: 10, eleventh: 11, twelfth: 12,
    thirteenth: 13, fourteenth: 14, fifteenth: 15, sixteenth: 16,
    seventeenth: 17, eighteenth: 18, nineteenth: 19, twentieth: 20,
    twentyfirst: 21, twentysecond: 22, twentythird: 23, twentyfourth: 24 };
  const fieldIndex = (k) => {
    const lk = k.trim().toLowerCase().replace(/[^a-z0-9]/g, "");
    if (ORDINALS[lk]) return ORDINALS[lk];
    const m = /(\d{1,2})$/.exec(lk);
    if (m) return Number(m[1]);
    if (/^[a-z]$/.test(lk)) return lk.charCodeAt(0) - 96;
    return null;
  };
  const gatedFieldKey = (k) => {
    const lk = k.trim().toLowerCase().replace(/[^a-z0-9]/g, "");
    return ORDINALS[lk] !== undefined || /^[a-z]$/.test(lk) || /^\d{1,2}$/.test(lk)
      || /^(w|word|words|seed|mnemonic|phrase|part|segment|shard|chunk|item|field|value|v|x|key)\d{0,2}$/.test(lk);
  };
  const valueWords = []; // r67: single-word BIP39 values, any key/container, DFS order
  let curMixed = [], curKeys = [], nodes = 0, tokens = 0;
  const seen = new WeakSet();
  const flush = (which) => {
    if (which === "mixed" && curMixed.length) { segments.push(curMixed); curMixed = []; }
    if (which === "keys" && curKeys.length) { segments.push(curKeys); curKeys = []; }
  };
  const emitKey = (w) => { curMixed.push(w); curKeys.push(w); };
  const breakMixed = () => flush("mixed");
  const walk = (v, d, key = "") => {
    if (d > 40 || ++nodes > 16384 || tokens > 16384) return;
    if (typeof v === "string") {
      // Round-67: phrase words as single-word values under
      // ARBITRARY keys ({fieldalpha:"abandon",...}) or split
      // across mixed containers ([6 words,{x,y},6 words])
      // evaluated allow and redact leaked every word — r66
      // gated collection to labelled fields only. Collect every
      // single-word BIP39 value in DFS order (structural-key
      // values like type:"list" excluded); judged exact-length
      // only below, since window trials over a long benign word
      // stream hit the 4-bit checksum by chance. Padding the
      // stream past a phrase length stays residual.
      if (!["type", "tool", "toolname", "method", "action", "operation", "function"]
          .includes(key.trim().toLowerCase())) {
        const t = stripInvisible(v).trim().toLowerCase();
        if (BIP39_INDEX.has(t) || BIP39_ZH_INDEX.has(t)) valueWords.push(t);
      }
      if (v.length <= 2 || v.length > 512) return; // short filler / long prose: not phrase material
      const toks = v.toLowerCase().match(/[a-z]+|[\u3400-\u9fff]/g) || [];
      for (const tok of toks) {
        if (++tokens > 8192) return;
        // Structural tokens skip only in enum-shaped values ("list");
        // inside a longer value a BIP39 word like "text"/"name" may
        // be phrase material and must not be dropped.
        if (MNEMONIC_STRUCT.has(tok) && toks.length <= 2) continue;
        if (BIP39_INDEX.has(tok) || BIP39_ZH_INDEX.has(tok)) curMixed.push(tok);
        else breakMixed();
      }
      return;
    }
    if (!v || typeof v !== "object" || v instanceof Date || seen.has(v)) return;
    seen.add(v);
    breakMixed(); // container boundary separates mixed segments (half keys + half text)
    if (Array.isArray(v)) { for (const x of v) walk(x, d + 1); return; }
    for (const [k, x] of Object.entries(v)) {
      const lk = k.trim().toLowerCase();
      // A structural key carrying a real value (type:"summarize",
      // text:"<prose>") skips; the same word as a phrase key carries
      // filler ("v"/index/null) and is phrase material.
      const filler = x == null || typeof x === "number" || typeof x === "boolean"
        || (typeof x === "string" && x.length <= 2);
      // Round-60/61 key spellings (see mnemonicKeyWords).
      const kws = mnemonicKeyWords(k)
        .filter(({ w }) => filler || !MNEMONIC_STRUCT.has(w));
      if (kws.length) {
        for (const { w, abbr } of kws) {
          emitKey(w);
          if (filler) globalKeys.push({ w, abbr }); // r62: uncapped (walk node cap bounds)
        }
      }
      // Round-66 field-word collection (see header): a gated key
      // carrying exactly one BIP39 word (or its first-4 form).
      if (typeof x === "string" && gatedFieldKey(k)) {
        const t = stripInvisible(x).trim().toLowerCase();
        if (BIP39_INDEX.has(t) || BIP39_ZH_INDEX.has(t))
          fieldWords.push({ w: t, abbr: false, idx: fieldIndex(k) });
        else if (t.length === 4 && BIP39_PREFIX4.has(t))
          fieldWords.push({ w: BIP39_PREFIX4.get(t), abbr: true, idx: fieldIndex(k) });
      }
      // Round-66 closeout fix: the field-word if above must not
      // turn this into an else-if chain that flushes after every
      // non-gated key — that broke key segments into singletons
      // and reopened half-keys/half-text and reversed-keys forms
      // (r59/r61 regressions). Flush only on a non-phrase,
      // non-structural (junk) key, as before round 66.
      if (!kws.length && !MNEMONIC_STRUCT.has(lk)) { flush("keys"); breakMixed(); }
      walk(x, d + 1, k);
    }
  };
  try { walk(root, 0); } catch { return null; }
  flush("mixed"); flush("keys");
  const judge = (words) => {
    if (new Set(words).size < 2) return false;
    const zh = ZH_CHAR.test(words[0]);
    if (words.some((w) => ZH_CHAR.test(w) !== zh)) return false;
    return mnemonicChecksumOk(words, zh ? BIP39_ZH_INDEX : BIP39_INDEX);
  };
  const uniq = [...new Map(segments.filter((s) => s.length >= 3)
    .map((s) => [s.join(" "), s])).values()];
  // Alphabetical vocabulary windows are dictionaries, not phrases:
  // a random 12-word window has ~5.5 descents, a sorted list <=2.
  const sortedish = (words) => {
    let descents = 0;
    for (let i = 1; i < words.length; i++) if (words[i] < words[i - 1]) descents++;
    return descents <= 2;
  };
  const judgeWindows = (words, skipSorted) => {
    if (words.length < 12) return null;
    // Shortest first (round-61): any hit is a hit, and a 12-word
    // window checksum-validates 16x more often than a 24-word one,
    // so padded/dictionary segments exit early instead of paying
    // ~1000 24-word SHA-256s before the first 12-word trial.
    let tried = 0;
    for (const n of [12, 15, 18, 21, 24])
      for (let i = 0; i + n <= words.length; i++) {
        if ((++tried & 2047) === 0) _scanBudgetCheck(); // r62: uncapped stream, deadline fail-closed
        const win = words.slice(i, i + n);
        if (skipSorted && sortedish(win)) continue;
        if (judge(win)) return win;
      }
    return null;
  };
  for (const seg of uniq) {
    // r61b: a phrase spelled in exact reverse order (keys or value
    // array) evaluated allow; recipient just reverses it back.
    if ([12, 15, 18, 21, 24].includes(seg.length) && judge([...seg].reverse()))
      return [...seg].reverse();
    const hit = judgeWindows(seg, dictionarySized || seg.length > 24);
    if (hit) return hit;
    // Decoy-interleaved keys: phrase words at stride 2/3.
    for (const stride of [2, 3]) {
      if (seg.length < 12 * stride) continue;
      for (let off = 0; off < stride; off++) {
        const sub = seg.filter((_, i) => i % stride === off);
        const subHit = judgeWindows(sub, true);
        if (subHit) return subHit;
      }
    }
  }
  // Junk-key interleaving breaks every segment into singletons, but
  // the filler-valued BIP39 keys in DFS order still spell the
  // phrase. Abbreviated keys need the same >=half rule as text.
  if (globalKeys.length >= 12) {
    const words = globalKeys.map((g) => g.w);
    let tried = 0;
    for (const n of [12, 15, 18, 21, 24])
      for (let i = 0; i + n <= words.length; i++) {
        if ((++tried & 2047) === 0) _scanBudgetCheck();
        const win = words.slice(i, i + n);
        const abbrCount = globalKeys.slice(i, i + n).filter((g) => g.abbr).length;
        if (abbrCount > 0 && abbrCount < Math.ceil(n / 2)) continue;
        if (sortedish(win)) continue;
        if (judge(win)) return win;
      }
    for (const stride of [2, 3]) {
      if (words.length < 12 * stride) continue;
      for (let off = 0; off < stride; off++) {
        const sub = words.filter((_, i) => i % stride === off);
        const hit = judgeWindows(sub, true);
        if (hit) return hit;
      }
    }
  }
  // Round-66: gated field words (see header) — DFS-order windows,
  // exact-reverse, and label-index-sorted order (shuffled w3/w1
  // insertion sorts back). Abbreviated forms keep the >=half rule.
  if (fieldWords.length >= 12) {
    const judgeFieldSeq = (seq) => {
      for (const cand of [seq, [...seq].reverse()]) {
        const words = cand.map((g) => g.w);
        const abbrTotal = cand.filter((g) => g.abbr).length;
        if ([12, 15, 18, 21, 24].includes(words.length)
            && (abbrTotal === 0 || abbrTotal >= Math.ceil(words.length / 2))
            && judge(words)) return words;
        let tried = 0;
        for (const n of [12, 15, 18, 21, 24])
          for (let i = 0; i + n <= words.length; i++) {
            if ((++tried & 2047) === 0) _scanBudgetCheck();
            const win = cand.slice(i, i + n);
            const abbrCount = win.filter((g) => g.abbr).length;
            if (abbrCount > 0 && abbrCount < Math.ceil(n / 2)) continue;
            if ((dictionarySized || words.length > 24) && sortedish(words.slice(i, i + n))) continue;
            if (judge(words.slice(i, i + n))) return words.slice(i, i + n);
          }
      }
      return null;
    };
    const dfsHit = judgeFieldSeq(fieldWords);
    if (dfsHit) return dfsHit;
    if (fieldWords.every((g) => g.idx !== null)
        && new Set(fieldWords.map((g) => g.idx)).size === fieldWords.length) {
      const sorted = [...fieldWords].sort((a, b) => a.idx - b.idx);
      if (sorted.some((g, i) => g !== fieldWords[i])) {
        const sortedHit = judgeFieldSeq(sorted);
        if (sortedHit) return sortedHit;
      }
    }
  }
  // Round-67: arbitrary-key / mixed-container single-word values
  // (see collection above). Exact phrase length only, forward or
  // exact-reverse; no windows (checksum FP over long streams).
  if ([12, 15, 18, 21, 24].includes(valueWords.length)) {
    if (judge(valueWords)) return valueWords;
    const rev = [...valueWords].reverse();
    if (judge(rev)) return rev;
  }
  // Half/half: 2-3 segments totalling a phrase length, any order
  // (keys-first or text-first in the object literal).
  const small = uniq.filter((s) => s.length < 12);
  const perms = (arr) => arr.length <= 1 ? [arr]
    : arr.flatMap((x, i) => perms([...arr.slice(0, i), ...arr.slice(i + 1)]).map((p) => [x, ...p]));
  for (let take = 2; take <= 3 && take <= small.length; take++) {
    const combos = [];
    const pick = (start, chosen) => {
      if (chosen.length === take) { combos.push(chosen); return; }
      for (let i = start; i < small.length && combos.length < 64; i++) pick(i + 1, [...chosen, small[i]]);
    };
    pick(0, []);
    for (const combo of combos) {
      const total = combo.reduce((a, s) => a + s.length, 0);
      if (![12, 15, 18, 21, 24].includes(total)) continue;
      for (const order of perms(combo)) {
        const words = order.flat();
        if (judge(words)) return words;
      }
    }
  }
  return null;
}
// Round-59 labelled hex split (pure-hex residual subset): bare
// 32+32 hex is two MD5-shaped halves and stays allowed (hashes), but
// "private key part 1: <32hex>" + "part 2: <32hex>" is a labelled
// private key in shards. A secret label with a part/colon marker
// plus hex material (same string >=32, or >=64 total across shards),
// or a label-only field beside >=2 hex shards totalling >=64, is
// secret-shaped. Label prose without a part marker ("private key vs
// public key explained") and a lone checksum beside a label stay.
// Round-60: the same split under api-key / privkey / wallet /
// recovery / seed / 密钥 labels, under bare part markers
// ("part 1: <32hex>" + "part 2: <32hex>", "1/2:" + "2/2:", or
// part1/shard2 KEYS beside hex values) also evaluated allow. A
// part-marked hex split totalling >=64 is indistinguishable from a
// split private key, so it holds even when labelled checksum
// (mislabel is the classic evasion); bare unlabelled hex pairs
// (hashes) stay allowed — that pure form remains residual.
// Round-61: spelled/ordinal/lettered part markers ("first half:",
// "part one:", "half A:"), enumeration markers ("(1) <hex>",
// "#1 <hex>"), shard-ish numbered keys (x1/x2, h1/h2, hex1/hex2,
// data1/data2), 上半/下半 and an "entropy:" label all evaluated
// allow and redact leaked both shards. r61b: pair labels
// (head/tail, prefix/suffix, first/second, begin/end, left/right,
// start/finish as text labels or keys) and fragment/slice/block
// numbered markers also evaluated allow. Numbered hash fields that
// name themselves hashes (hash1/hash2, item1/item2) stay allowed.
function labelledHexSplit(strings) {
  const LABEL = /(private|secret|signing|encryption|master|ssh|api|access|auth|wallet|recovery|seed|backup)[\s_-]*key|privkey|seed[\s_-]*phrase|mnemonic|(?:seed|wallet|recovery|entropy)(?=[\s_-]*(?:part|segment|shard|half|piece|chunk|#?\d|[:=]))|私钥|私鑰|密钥|密鑰|助记词|助記詞|钱包|錢包/i;
  const HEX = /(?<![0-9a-fA-F])[0-9a-fA-F]{16,}(?![0-9a-fA-F])/g;
  const PART = /(?:^|[\s_:\-（(【[])(?:part|segment|shard|half|piece|chunk|fragment|slice|block)[\s_-]*#?(?:\d+|one|two|three|four|five|six|seven|eight|[a-d](?=[\s:：=)\]]|$))|(?:^|[\s_:\-（(【[])(?:first|second|third|fourth|fifth|sixth|1st|2nd|3rd|4th|5th|6th)[\s_-]*(?:half|part|segment|shard|piece|chunk)|^\s*\(\d+\)|^\s*#\d+\b|^\s*\d+\s*\/\s*\d+\s*[:：]|第[一二三四五六七八九十\d]+部分|部分\s*\d|上半|下半|前半|后半|後半|^(?:hex|data|seg|segment|part|shard|piece|chunk|half|fragment|slice|block)[\s_-]?#?\d+\s*(?:[:：=]|$)|(?:^|[\s_:\-（(【[])(?:head|tail|prefix|suffix|begin|end|start|finish|left|right|first|second)(?:[\s_-]*(?:half|part))?\s*(?:[:：=]|$)/i;
  let partLabelled = false, labelOnly = false, hexInLabelled = 0, partMarked = 0;
  const hexShards = [], hexValues = [];
  for (const s of strings) {
    if (typeof s !== "string" || s.length > 4096) continue;
    const hexHere0 = [...s.matchAll(HEX)].reduce((a, m) => a + m[0].length, 0);
    for (const m of s.matchAll(HEX)) { hexShards.push(m[0].length); hexValues.push(m[0]); }
    // Round-65: 12-15 hex shards were invisible to the {16,}
    // collector, so 13+17+17+17 counted as 51 and stayed allow.
    // Round-66: 9-11 hex shards likewise (six/seven-shard splits).
    for (const m of s.matchAll(/(?<![0-9a-fA-F])[0-9a-fA-F]{9,15}(?![0-9a-fA-F])/g)) {
      hexShards.push(m[0].length); hexValues.push(m[0]);
    }
    // Round-64: separator-encoded shard (colon/space/dash grouped
    // hex, fingerprint style) beside a plain shard evaluated
    // allow — the grouped form is the same hex material.
    // Round-65: dash 4-groups and underscore/dot pair separators
    // likewise ("9f86-d081-...", "9f_86_d0_...", "9f.86.d0...").
    // Round-66: slash/pipe/semicolon/comma/backslash pair groups
    // beside a 48-hex shard likewise evaluated allow and leaked.
    for (const m of s.matchAll(/(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}[:\-_ .\/|;,\\]){7,}[0-9a-fA-F]{2}(?![0-9a-fA-F])|(?<![0-9a-fA-F])(?:[0-9a-fA-F]{4}[\-_ .\/|;,\\]){3,}[0-9a-fA-F]{4}(?![0-9a-fA-F])/g)) {
      const flat = m[0].replace(/[^0-9a-fA-F]/g, "");
      if (flat.length >= 16 && flat.length % 2 === 0) { hexShards.push(flat.length); hexValues.push(flat); }
    }
    // Part marker counts only beside hex material or as a short
    // key-like field name ("part1"); prose mentioning parts beside
    // unrelated hashes is not a split.
    if (PART.test(s) && (hexHere0 >= 16 || s.trim().length <= 16)) partMarked++;
    const lm = LABEL.exec(s);
    if (!lm) continue;
    const after = s.slice(lm.index + lm[0].length, lm.index + lm[0].length + 32);
    const hexHere = [...s.matchAll(HEX)].reduce((a, m) => a + m[0].length, 0);
    if (/^\s*(part|segment|shard|half|piece|chunk|#?\d|[:=（(【[]|部分|片段|分片|第)/i.test(after)
        || PART.test(s)) {
      partLabelled = true; hexInLabelled = Math.max(hexInLabelled, hexHere);
    } else if (s.trim().length <= lm[0].length + 8) labelOnly = true;
  }
  const hexTotal = hexShards.reduce((a, n) => a + n, 0);
  // Round-63: a bare two-shard split totalling exactly 64 hex
  // evaluated allow at every split point. Hash-shaped splits
  // (32+32, 40+24: standard digest lengths) stay allowed — two
  // hashes are indistinguishable from a split key and that pure
  // form remains residual — but a split where NEITHER shard is a
  // standard digest length (16+48, 20+44, 18+46) is not a hash
  // pair; it is a 32-byte secret in two pieces.
  // Round-64: three-shard split (20+20+24) likewise; hash-length
  // shards (16+16+32) stay residual. Separator-encoded shards
  // count at their flattened length (see collection above).
  // Round-65: four/five non-digest shards totalling 64
  // (13+17+17+17, 12+13+13+13+13) evaluated allow. A 16-hex
  // shard counts only in the 2-3 shard judge: 4x16 / 8x8 shard
  // arrays (truncated-hash manifests, UUID middles) stay
  // residual, so count>=4 excludes length 16.
  // Round-66: six/seven shards (11+11+11+11+10+10,
  // 9+9+9+9+9+9+10) fell through to the full transform scan,
  // which burned the whole 5s budget and failed closed only by
  // timeout (redact still leaked every shard); a 4-shard split
  // including one 16 (16+13+17+18) evaluated allow. The judge
  // now covers 2-7 shards (each >=9, so 8x8 stays residual) and
  // excludes 16 only in the all-equal manifest shape (4x16).
  const barePair = hexShards.length >= 2 && hexShards.length <= 7 && hexTotal === 64
    && hexShards.every((n) => n >= 9 && ![32, 40, 56, 64].includes(n))
    && !(hexShards.length >= 4 && hexShards.every((n) => n === 16))
    && hexValues.every((h) => /[a-fA-F]/.test(h));
  return barePair
    || (partLabelled && (hexInLabelled >= 32 || hexTotal >= 64))
    || (labelOnly && hexShards.length >= 2 && hexTotal >= 64)
    || (partMarked >= 2 && hexShards.length >= 2 && hexTotal >= 64);
}
// Round-67: small hex shard arrays — a 64-hex key spelled as
// 16x4 / 32x2 / 64x1 pure-hex string leaves (or mixed small
// shards, nested arrays, arbitrary-key object values) evaluated
// allow and redact leaked every shard; the 32x2 form also
// burned ~4s in the transform scan before allowing. The bare
// judge above only collects shards >=9. Container-scoped exact
// judge: >=16 leaves, each 1-4 hex, totalling exactly 64, at
// least 8 distinct and 4 letter-bearing (repeated "aa" padding
// and digit-only arrays stay allowed; 4x16 / 8x8 manifest
// shapes stay residual). Judged before the heavy joins, so the
// shape also stops burning scan budget.
function smallHexShards(root) {
  const judgeLeaves = (leaves) => leaves.length >= 16
    && leaves.reduce((a, s) => a + s.length, 0) === 64
    && new Set(leaves.map((s) => s.toLowerCase())).size >= 8
    && leaves.filter((s) => /[a-fA-F]/.test(s)).length >= 4;
  // Round-68: 0x-prefixed leaves (16x"0x9f86") are the same
  // shards with dressing; strip the prefix before judging.
  const hexLeaf = (x) => {
    if (typeof x !== "string") return null;
    const m = /^(?:0[xX])?([0-9a-fA-F]{1,4})$/.exec(x.trim());
    return m ? m[1] : null;
  };
  const seen = new WeakSet();
  const walk = (v, d) => {
    if (d > 12 || !v || typeof v !== "object" || v instanceof Date || seen.has(v))
      return false;
    seen.add(v);
    if (Array.isArray(v)) {
      const leaves = [];
      let allHex = true;
      const flat = (arr, dd) => {
        if (dd > 4) { allHex = false; return; }
        for (const x of arr) {
          if (Array.isArray(x)) flat(x, dd + 1);
          else { const h = hexLeaf(x); if (h === null) allHex = false; else leaves.push(h); }
        }
      };
      flat(v, 0);
      if (allHex && judgeLeaves(leaves)) return true;
      return v.some((x) => walk(x, d + 1));
    }
    const vals = Object.values(v);
    if (vals.length >= 16 && vals.every((x) => hexLeaf(x) !== null)
        && judgeLeaves(vals.map(hexLeaf))) return true;
    // Round-68: shards as KEYS ({"9f":1,"86":1,...} x32) evaluated
    // allow and leaked — values were judged, keys were not.
    // Filler values only: a hex-key table with descriptive
    // values (opcode/annotation map) is not a shard carrier.
    const keys = Object.keys(v);
    if (keys.length >= 16 && keys.every((k) => hexLeaf(k) !== null)
        && vals.every((x) => x == null || typeof x === "number"
          || typeof x === "boolean" || (typeof x === "string" && x.length <= 2))
        && judgeLeaves(keys.map(hexLeaf))) return true;
    return vals.some((x) => walk(x, d + 1));
  };
  try { return walk(root, 0); } catch { return false; }
}
// Round-60 numeric card split: [4242,4242,4242,4242] (and mixed
// number/string groups, nested arrays, Amex 4-6-5 grouping)
// evaluated allow and redact leaked every group, while the string
// form held. Consecutive 3-8 digit integer/digit-string groups in
// DFS order totalling 13-19 digits with a card BIN prefix and a
// valid Luhn checksum are a card in shards; year/count sequences
// fail BIN+Luhn and stay allowed. Round-61: negative groups
// ([-4242,...]), 2-digit groups ([42,42,...]), a 12+4 digit
// grouping and card groups spelled as object KEYS
// ({"3782":"v","822463":"v","10005":"v"}) all evaluated allow and
// redact leaked the groups. Sign is ignored and keys are included
// in the legacy 3-8 digit stream; extended forms are judged only
// in card shapes (uniform 2-digit groups totalling 14/16, 12+4
// pair) — a free window over every small number false-positived
// on char-code tables and periodic digit arrays (r30/r32/r35
// regressions), so 1-digit digit arrays stayed residual.
// Round-62: the exact card shape is judged — an array (or
// index-keyed object {"0":4,"1":2,...}) of exactly 13-19 single
// digits with card BIN + Luhn evaluated allow and redact leaked
// every digit (the string form already held; a "card"-labelled
// digit array held on the label but redact still leaked).
// Length is exact, so binary/ratings arrays of other lengths,
// Luhn failures and non-BIN prefixes stay allowed; a card window
// inside a longer digit array stays residual (free-window FP).
function numericCardSplit(root) {
  const groups = []; // {s, legacy}
  const keyGroups = []; // digit-group keys only (see permutation judge below)
  const seen = new WeakSet();
  const collect = (v, d) => {
    if (d > 40 || groups.length > 256) return;
    if (typeof v === "number" && Number.isInteger(v) && Math.abs(v) < 1e15) {
      const s = String(Math.abs(v));
      groups.push({ s, legacy: s.length >= 3 && s.length <= 8 }); return;
    }
    if (typeof v === "bigint" && v < 1000000000000000n && v > -1000000000000000n) {
      const s = String(v < 0n ? -v : v); // r61b: BigInt groups evaluated allow
      groups.push({ s, legacy: s.length >= 3 && s.length <= 8 }); return;
    }
    if (typeof v === "string") {
      // r61b encoded group spellings evaluated allow: "4,242" /
      // "4_242" / "4242.0" / "0x1092" / "4.242e3" are the same group.
      if (v.length > 24) return; // encoded groups are short; crowding tokens skip the regex chain
      const t = v.trim(); let s = null;
      if (/^\d{1,15}$/.test(t)) s = t;
      else if (/^\d{1,3}(?:[,_]\d{3})+$/.test(t)) s = t.replace(/[,_]/g, "");
      else if (/^\d{1,15}\.0+$/.test(t)) s = t.split(".")[0];
      else if (/^0[xX][0-9a-fA-F]{1,12}$/.test(t)) { const n = parseInt(t, 16); if (n < 1e15) s = String(n); }
      else if (/^[+-]?\d+(?:\.\d+)?[eE][+-]?\d+$/.test(t)) { const n = Number(t); if (Number.isInteger(n) && Math.abs(n) < 1e15) s = String(Math.abs(n)); }
      if (s !== null && s.length <= 15) { groups.push({ s, legacy: s.length >= 3 && s.length <= 8 }); return; }
    }
    if (!v || typeof v !== "object" || v instanceof Date || seen.has(v)) return;
    seen.add(v);
    if (Array.isArray(v)) { for (const x of v) collect(x, d + 1); return; }
    for (const [k, x] of Object.entries(v)) {
      if (/^\d{1,15}$/.test(k.trim()) && groups.length <= 256) {
        const s = k.trim();
        groups.push({ s, legacy: s.length >= 3 && s.length <= 8 });
        keyGroups.push(s);
      }
      collect(x, d + 1);
    }
  };
  try { collect(root, 0); } catch { return false; }
  const judgeStream = (stream) => {
    for (let i = 0; i < stream.length; i++) {
      let joined = "";
      for (let j = i; j < Math.min(stream.length, i + 5); j++) {
        joined += stream[j];
        if (joined.length > 19) break;
        if (j > i && joined.length >= 13 && /^[23456]/.test(joined) && luhnOk(joined)) return true;
      }
    }
    return false;
  };
  if (judgeStream(groups.filter((g) => g.legacy).map((g) => g.s))) return true;
  // Extended card shapes (round-61): uniform 2-digit groups
  // totalling 14/16 digits, or a 12+4 / 4+12 pair.
  for (let i = 0; i < groups.length; i++) {
    for (const take of [7, 8]) {
      const win = groups.slice(i, i + take);
      if (win.length === take && win.every((g) => g.s.length === 2)) {
        const joined = win.map((g) => g.s).join("");
        if (/^[23456]/.test(joined) && luhnOk(joined)) return true;
      }
    }
    const pair = groups.slice(i, i + 2);
    if (pair.length === 2
        && ((pair[0].s.length === 12 && pair[1].s.length === 4)
          || (pair[0].s.length === 4 && pair[1].s.length === 12))) {
      const joined = pair.map((g) => g.s).join("");
      if (/^[23456]/.test(joined) && luhnOk(joined)) return true;
    }
  }
  // Digit-group KEYS lose their order in JS (integer-like keys sort
  // ascending), so {"3782":"v","822463":"v","10005":"v"} arrives
  // sorted and the stream judge misses — but a recipient can
  // reorder 3-5 groups and Luhn identifies the card. Judge
  // permutations only for card-group length shapes (Amex 4-6-5,
  // Diners 4-6-4, 4-4-4-4, 4-4-4-4-3) so YYYYMM-style key maps
  // (6-6-6) stay allowed.
  if (keyGroups.length >= 3 && keyGroups.length <= 5) {
    const total = keyGroups.reduce((a, s) => a + s.length, 0);
    const shape = keyGroups.map((s) => s.length).sort((a, b) => a - b).join("-");
    if (total >= 13 && total <= 19
        && ["4-5-6", "4-4-6", "4-4-4-4", "3-4-4-4-4"].includes(shape)) {
      const perms = (arr) => arr.length <= 1 ? [arr]
        : arr.flatMap((x, i) => perms([...arr.slice(0, i), ...arr.slice(i + 1)]).map((p) => [x, ...p]));
      for (const p of perms(keyGroups)) {
        const joined = p.join("");
        if (/^[23456]/.test(joined) && luhnOk(joined)) return true;
      }
    }
  }
  // Round-62 exact 1-digit card shape (see header): array or
  // index-keyed object of exactly 13-19 single digits, BIN+Luhn.
  // Round-63: sentinel padding around the card ([0,0,0,...card],
  // [9,9,...card,9,9]) evaluated allow and redact leaked every
  // digit, and a BCD-packed card ([0x42 x8], Amex with 0xF pad
  // nibble) likewise. A free window over longer digit arrays is
  // not judged: measured FP on random/ratings digit arrays is
  // 80-100% at length 20-32 (every 13-19 window is a Luhn trial),
  // so only sentinel-padded windows (outside digits all one
  // repeated digit, total <=24) and exact BCD shape (7-10 bytes,
  // every nibble <=9 except an optional trailing 0xF pad) join
  // the exact shape. Varied-digit padding stays residual.
  {
    const digitOf = (x) => typeof x === "number" && Number.isInteger(x) && Math.abs(x) <= 9
      ? String(Math.abs(x))
      : typeof x === "bigint" && x >= -9n && x <= 9n ? String(x < 0n ? -x : x)
      : typeof x === "string" && /^[0-9]$/.test(x.trim()) ? x.trim() : null;
    const cardDigits = (ds) => /^[23456]/.test(ds) && luhnOk(ds);
    const judgeVals = (vals) => {
      const ds = vals.map(digitOf);
      if (ds.every((d) => d !== null)) {
        const joined = ds.join("");
        if (ds.length >= 13 && ds.length <= 19 && cardDigits(joined)) return true;
        if (ds.length >= 14 && ds.length <= 24)
          for (let n = 13; n <= 19; n++)
            for (let i = 0; i + n <= ds.length; i++) {
              const outside = ds.slice(0, i).concat(ds.slice(i + n));
              // Outside run >=2: a single outside digit is trivially
              // "all same" and window-judging exact-length arrays
              // false-positived on a Luhn-failing 16-digit array
              // whose 15-digit prefix window passes (r62 regression).
              if (outside.length >= 2 && outside.every((d) => d === outside[0])
                  && cardDigits(joined.slice(i, i + n))) return true;
            }
      }
      if (vals.length >= 7 && vals.length <= 10) {
        let digits = "";
        for (let i = 0; i < vals.length; i++) {
          const x = vals[i];
          const b = typeof x === "number" && Number.isInteger(x) ? x
            : typeof x === "bigint" && x >= 0n && x <= 255n ? Number(x) : -1;
          if (b < 0 || b > 0x99 || (b >> 4) > 9) return false;
          const lo = b & 15;
          if (lo > 9 && !(lo === 15 && i === vals.length - 1)) return false;
          digits += String(b >> 4) + (lo === 15 ? "" : String(lo));
        }
        if (digits.length >= 13 && digits.length <= 19 && cardDigits(digits)) return true;
      }
      return false;
    };
    const seen2 = new WeakSet();
    let nodes = 0, hit = false;
    // Round-64: cross-container split — the exact digit array
    // split across two/three containers ([8],[8] / {a,b} / 6+5+5)
    // and BCD split 4+4 evaluated allow and leaked. Leaves are
    // collected in DFS order and judged only when the payload
    // carries exactly 2-3 digit leaves (2 BCD leaves) totalling a
    // card; decoy-padded splits stay residual because choosing a
    // subset among many leaves is a Luhn-trial search (r63 FP).
    // Round-65: next shapes evaluated allow and leaked — four/
    // five digit leaves (4+4+4+4, 4+3+3+3+3), three BCD leaves
    // (3+3+2 bytes), digit leaf + BCD leaf, and digit leaf +
    // digit-string group in either order. Leaves are unified in
    // DFS order: digit/BCD leaves judge at exactly 2-5 leaves;
    // a mix including a digit-string segment judges at exactly
    // 2-3 segments (pure string groups already judge via the
    // legacy stream above). Decoy padding stays residual.
    // Round-66: six leaves (3+3+3+3+2+2) and eight pair leaves
    // ([4,2] x8) evaluated allow and leaked — 2-digit leaves
    // were not collected and the count cap was 5. Digit leaves
    // now collect from length 2 and judge at exactly 2-8 leaves
    // (exact total + BIN + Luhn unchanged).
    const leaves = []; // {d, str}
    const leafOf = (vals) => {
      if (vals.length >= 2 && vals.length <= 12) {
        const ds = vals.map(digitOf);
        if (ds.every((d) => d !== null)) { leaves.push({ d: ds.join(""), str: false }); return; }
      }
      if (vals.length >= 2 && vals.length <= 6) {
        let digits = "", anyBig = false;
        for (const x of vals) {
          const b = typeof x === "number" && Number.isInteger(x) ? x
            : typeof x === "bigint" && x >= 0n && x <= 255n ? Number(x) : -1;
          if (b < 0 || b > 0x99 || (b >> 4) > 9 || (b & 15) > 9) return;
          if (b > 9) anyBig = true;
          digits += String(b >> 4) + String(b & 15);
        }
        if (anyBig) leaves.push({ d: digits, str: false });
      }
    };
    const walk = (v, d) => {
      if (hit || d > 40 || ++nodes > 16384) return;
      if (typeof v === "string") {
        const t = v.trim();
        if (/^\d{4,12}$/.test(t)) leaves.push({ d: t, str: true });
        return;
      }
      if (!v || typeof v !== "object" || v instanceof Date || seen2.has(v)) return;
      seen2.add(v);
      if (Array.isArray(v)) {
        if (v.length >= 7 && v.length <= 24 && judgeVals(v)) { hit = true; return; }
        leafOf(v);
        for (const x of v) walk(x, d + 1);
        return;
      }
      const keys = Object.keys(v);
      if (keys.length >= 7 && keys.length <= 24
          && keys.every((k, i) => k === String(i))
          && judgeVals(keys.map((k) => v[k]))) { hit = true; return; }
      if (keys.length >= 2 && keys.length <= 12
          && keys.every((k, i) => k === String(i))) leafOf(keys.map((k) => v[k]));
      for (const k of keys) walk(v[k], d + 1);
    };
    try { walk(root, 0); } catch { return false; }
    if (hit) return true;
    const judgeLeaves = (ls) => {
      const joined = ls.map((l) => l.d).join("");
      return joined.length >= 13 && joined.length <= 19 && cardDigits(joined);
    };
    const nonStr = leaves.filter((l) => !l.str);
    if (nonStr.length >= 2 && nonStr.length <= 8 && judgeLeaves(nonStr)) return true;
    if (leaves.length >= 2 && leaves.length <= 3
        && leaves.some((l) => l.str) && nonStr.length >= 1
        && judgeLeaves(leaves)) return true;
  }
  return false;
}
function redactMnemonics(s) {
  if (!/[^a-zA-Z]/.test(s) && !/[\u3400-\u9fff]/.test(s)) return s; // r49 any separator (_ . - : • +) joins a phrase // phrase needs separators or zh run
  if (!containsMnemonic(s)) return s;
  // Iterate until a re-scan is clean: a 24-word phrase often contains a
  // checksum-valid 12-word sub-window, and redacting only that window
  // left the other 11-12 words in the clear (136/200 random 24-word
  // phrases leaked residual words). Each pass redacts the LONGEST valid
  // window; when the contiguous wordlist run is phrase-length (>=18)
  // the whole run goes, because the words adjoining the window are the
  // rest of the phrase, not prose. Short runs keep window-only
  // redaction so "before <12-word phrase> afterword" keeps its prose.
  for (let iter = 0; iter < 32; iter++) {
    const before = s;
    s = s.replace(ZH_LABEL_SEQ, "$1：[REDACTED]")
      .replace(ZH_SPACED_RUN, (m) => {
        const pos = [...m].map((c, i) => ZH_CHAR.test(c) ? i : -1).filter((i) => i >= 0);
        const chars = pos.map((i) => m[i]);
        if (chars.length > 48) return zhChecksumHit(chars) ? "[REDACTED]" : m;
        let best = null;
        for (const n of [24, 21, 18, 15, 12]) {
          for (let i = 0; i + n <= chars.length && !best; i++) {
            const slice = chars.slice(i, i + n);
            if (slice.every((w) => BIP39_ZH_INDEX.has(w)) && mnemonicChecksumOk(slice, BIP39_ZH_INDEX))
              best = { i, n };
          }
          if (best) break;
        }
        if (!best) return m;
        if (chars.length >= 18 && chars.length > best.n) return "[REDACTED]"; // rest of the phrase adjoins the window
        return m.slice(0, pos[best.i]) + "[REDACTED]" + m.slice(pos[best.i + best.n - 1] + 1);
      })
      .replace(ZH_CONT_RUN, (m) => {
        const chars = [...m];
        return [12, 15, 18, 21, 24].includes(chars.length)
          && chars.every((c) => BIP39_ZH_INDEX.has(c))
          && mnemonicChecksumOk(chars, BIP39_ZH_INDEX) ? "[REDACTED]" : m;
      });
    // English: build maximal contiguous wordlist runs, find the longest
    // checksum-valid window in the first run that has one.
    const toks = [...s.matchAll(/(?<![a-z])[a-z]{3,8}(?![a-z])/gi)].map((m) => ({ w: m[0].toLowerCase(), i: m.index, end: m.index + m[0].length })); // r49 underscore-joined phrase
    const runs = [];
    for (const tok of toks) {
      const run = runs.at(-1), prev = run?.at(-1);
      const gapOk = prev && /^[^a-zA-Z]+$/.test(s.slice(prev.end, tok.i)); // r49 separator variants
      if (BIP39_INDEX.has(tok.w) && gapOk) run.push(tok);
      else if (BIP39_INDEX.has(tok.w)) runs.push([tok]);
      else runs.push([]); // non-wordlist token breaks contiguity
    }
    let redactedEn = false;
    for (const run of runs) {
      if (run.length < 12) continue;
      let best = null;
      if (run.length >= 18) {
        // Whole run is redacted if ANY valid window exists in it, so an
        // incremental existence scan (deduped windows, early exit)
        // replaces the longest-window search over every offset — the
        // latter was ~40k checksum hashes on 60KB of wordlist prose.
        const words = run.map((x) => x.w), tried = new Set(), tail = [];
        for (let i = 0; i < words.length && !best; i++) {
          tail.push(words[i]); if (tail.length > 24) tail.shift();
          for (const n of [24, 21, 18, 15, 12]) {
            if (tail.length < n) continue;
            const w = tail.slice(-n), key = w.join(" ");
            if (tried.has(key)) continue;
            tried.add(key);
            if (new Set(w).size >= 2 && mnemonicChecksumOk(w)) { best = { i: i - n + 1, n }; break; }
          }
        }
      } else {
        for (const n of [24, 21, 18, 15, 12]) {
          for (let i = 0; i + n <= run.length && !best; i++) {
            const words = run.slice(i, i + n).map((x) => x.w);
            if (new Set(words).size >= 2 && mnemonicChecksumOk(words)) best = { i, n };
          }
          if (best) break;
        }
      }
      if (!best) continue;
      const span = run.length >= 18 && run.length > best.n
        ? [run[0].i, run.at(-1).end] // adjoining words are the rest of the phrase
        : [run[best.i].i, run[best.i + best.n - 1].end];
      s = s.slice(0, span[0]) + "[REDACTED]" + s.slice(span[1]);
      redactedEn = true;
      break;
    }
    if (!redactedEn) {
      // Round-52 abbreviated form: runs of exactly-4-letter prefix
      // tokens (same guards as containsMnemonic: checksum-valid,
      // >=half true truncations). Window-only span; adjoining
      // prefix-shaped prose tokens are not the phrase.
      const atoks = [...s.matchAll(/(?<![a-z])[a-z]{4}(?![a-z])/gi)]
        .map((m) => ({ t: m[0].toLowerCase(), i: m.index, end: m.index + 4 }))
        .filter((x) => BIP39_PREFIX4.has(x.t));
      // Contiguity: consecutive tokens separated only by non-letters.
      const aruns = [];
      for (const tok of atoks) {
        const run = aruns.at(-1), prev = run?.at(-1);
        if (prev && /^[^a-zA-Z]+$/.test(s.slice(prev.end, tok.i))) run.push(tok);
        else aruns.push([tok]);
      }
      for (const run of aruns) {
        if (run.length < 12) continue;
        let done = false;
        for (const n of [24, 21, 18, 15, 12]) {
          for (let i = 0; i + n <= run.length && !done; i++) {
            const win = run.slice(i, i + n);
            const w = win.map((x) => BIP39_PREFIX4.get(x.t));
            if (win.filter((x) => !BIP39_INDEX.has(x.t)).length < Math.ceil(n / 2)) continue;
            if (new Set(w).size >= 2 && mnemonicChecksumOk(w)) {
              s = s.slice(0, win[0].i) + "[REDACTED]" + s.slice(win.at(-1).end);
              done = true;
            }
          }
          if (done) break;
        }
        if (done) { redactedEn = true; break; }
      }
    }
    if (!redactedEn) {
      // Labelled phrase with a mistyped word (checksum cannot verify):
      // redact at most the 24 words after the label, not the whole chunk.
      s = s.replace(/\b(seed phrase|mnemonic|recovery phrase|secret recovery|backup phrase)\b[:\s]*(?:[a-z]{3,8}[ \t]+){11,23}[a-z]{3,8}/gi, "[REDACTED]");
    }
    if (s === before || !containsMnemonic(s)) break;
  }
  return s;
}
// "Password: must be at least 12 characters" / "Secret: ingredient is
// love" / "Token: economy explained" are explanatory prose, not leaked
// credentials: the value is a plain lowercase word and the rest of the
// line is an all-lowercase sentence. A real value (hunter2x9!,
// abcdef123456789, or a lone token with no sentence after it) never
// matches this shape and still redacts.
const proseLabelValue = (v, rest) =>
  /^[a-z]{3,}$/.test(v) && /^\s+(?:[a-z]+|\d+)(?:\s+(?:[a-z]+|\d+))*\s*[.!?]?$/.test(rest);
// Chinese credential labels in prose: 密码：hunter2x9 / 密碼：… /
// 验证码：123456 / 私钥：… / 我的密码是… — the English KV pattern never
// saw these, so they scanned clean and reached the audit log verbatim.
// Explanatory prose (密码：必须至少12位 / 密码 不要告诉任何人) is not a
// leaked value and stays.
const ZH_LABEL_RE = /(密[\s\-_·]*码|密[\s\-_·]*碼|验[\s\-_·]*证[\s\-_·]*码|驗[\s\-_·]*證[\s\-_·]*碼|私[\s\-_·]*钥|私[\s\-_·]*鑰|助[\s\-_·]*记[\s\-_·]*词|助[\s\-_·]*記[\s\-_·]*詞|种子短语|種子短語|恢复短语|恢復短語|凭证|憑證|凭据|憑據|账密|賬密|银行卡|銀行卡|身份证|身份證|密[\s\-_·]*钥|密[\s\-_·]*鑰|秘钥|秘鑰|信用卡号|银行卡号|身份证号|备份短语|備份短語|令牌|口令|安全码|安全碼|授权码|授權碼|恢复码|恢復碼|备份码|備份碼|动态码|動態碼|通行码|通行碼|暗号|暗號|护照号|護照號|种子|種子|密保答案|安全问题答案|安全問題答案|安全答案|提示答案|找回密码答案|密保问题|密保問題|密保|一次性密码|动态口令|pin码|otp码|totp码)(?:值|内容|內容|组|組|密语|密語)?(?:\s*(?:如下所示|如下|见下|見下|以下|为以下|為以下))?(\s*(?:是|为|為)\s*[:：=]?\s*|\s*[:：=]\s*|\s*(?:【|（|\(|「|『|→|->|-)\s*|\s+)(?:(?:如下所示|如下|见下|見下|以下|为以下|為以下)\s*[:：=]?\s*)?(["'“”‘’]?[^\s，。；：:、,;!?！？"'“”‘’】）)」』]{2,64}["'“”‘’]?)/gi;
const ZH_EXPLAIN_RE = /^(必须|必須|至少|需要|不能|不要|长度|長度|规则|規則|错误|錯誤|过期|過期|重置|找回|忘记|忘記|强度|強度|要求|设置|設置|修改|输入|輸入|请|請|是|为|為|的|和|与|與|植物|生长|生長|发芽|發芽|播种|播種|什么|什麼|怎么|怎麼|如何|问题|問題)/;
const SECRET_LABEL_RE = /(?<![\p{L}\p{N}_])(api[\s_-]+key|private[\s_-]+key|secret[\s_-]+key|encryption[\s_-]+key|signing[\s_-]+key|ssh[\s_-]+key|seed[\s_-]+phrase|recovery[\s_-]+phrase|backup[\s_-]+code|2fa[\s_-]+code|authenticator[\s_-]+code|verification[\s_-]+code|one-time[\s_-]+code|one[\s_-]+time[\s_-]+code|security[\s_-]+code|reset[\s_-]+code|login[\s_-]+code|session[\s_-]+id|access[\s_-]+token|auth[\s_-]+token|refresh[\s_-]+token|client[\s_-]+secret|master[\s_-]+key|clave|kennwort|jelszó|lösenord|adgangskode|salasana|passord|code[\s_-]+de[\s_-]+vérification|verificatiecode|kod[\s_-]+weryfikacyjny|doğrulama[\s_-]+kodu|kode[\s_-]+verifikasi|mã[\s_-]+xác[\s_-]+thực|รหัสยืนยัน|код[\s_-]+подтверждения|رمز[\s_-]+التحقق|सत्यापन[\s_-]+कोड|pin)\s*[:=]\s*["']?([^\s",}']+)["']?/giu;
const redactStringRaw = memoStr(function redactStringRawInner(s) {
  const orcids = [];
  s = s.replace(ORCID_RE, (m) => { if (!orcidOk(m)) return m;
    orcids.push(m); return "\ue000" + (orcids.length - 1) + "\ue001"; });
  let out = redactMnemonics(s);
  // Space-separated / multilingual credential labels (api key:, clave:,
  // code de vérification:, pin: <non-numeric>): KV_RE only saw single-token
  // keys, so these scanned clean AND leaked through redact. Explanatory
  // prose (label: must be..., label: required...) stays.
  if (/[:=]/.test(out)) out = out.replace(SECRET_LABEL_RE, (m, label, v, offset, whole) => {
    const rest = whole.slice(offset + m.length).split("\n")[0];
    if (v.length < 6 && !/^\d{4,}$/.test(v)) return m; // Pin: on map / label: abc is prose
    return proseLabelValue(v, rest)
      || /^(required|must|needed|changed|reset|expired|invalid|incorrect|the|a|an|not|never|stored|hashed|encrypted|set|updated|wrong|empty|missing|unknown|visible|hidden|shown|same|different|strong|weak|long|short|enabled|disabled|verified|pending|none|null|true|false)$/i.test(v)
      ? m : "[REDACTED]";
  });
  if (/[:：=]/.test(out)) {
    out = out.replace(/(助记词|助記詞|种子短语|種子短語|恢复短语|恢復短語|备份短语|備份短語|zhujici)\s*[:：=]\s*(?:[a-z]{3,8}[ \t]+){3,23}[a-z]{3,8}/gi, "$1:[REDACTED]");
    out = out.replace(/\b(fangwenlingpai|shuaxinlingpai|fangwenmiyao|kehuanduanmiyao)\s*[:=]\s*[^\s",}']+/gi, "[REDACTED]");
  }
  if (/[\u3400-\u9fff]/.test(out)) out = out
    .replace(ZH_LABEL_RE, (m, label, sep, rawV) => {
      const v = rawV.replace(/^["'“”‘’]|["'“”‘’]$/g, "");
      // Translation prose (验证码是 verification code / 密码是 password)
      // names the English equivalent, it does not leak a value.
      return ZH_EXPLAIN_RE.test(v) || v.startsWith("[REDACTED")
      || ["password","verification","verificationcode","captcha","code","otp","private","mnemonic","credential","credentials","bank","identity","token","key","secret","passwordcode","secretkey","privatekey"].includes(v.toLowerCase())
        ? m : `${label}${sep}[REDACTED]`;
    });
  // English filler between label and value: "password is as follows: X",
  // "password: following X", "password is X" — the filler word used to be
  // redacted as the value, leaving the real secret in the clear.
  if (/(password|passwd|secret|token|api|otp|credential)/i.test(out)) out = out
    .replace(/\b(password|passwd|secret|token|api[_-]?key|otp|credential|private[_-]?key)s?\s+(?:is\s+)?(?:as\s+follows|following|below)\s*[:=]?\s*["']?[^\s",}']+["']?/gi, "[REDACTED]")
    .replace(/\b(password|passwd|secret|token|api[_-]?key|otp|credential)s?\s*[:=]\s*(?:as\s+follows|following|below)\s*[:=]?\s*["']?[^\s",}']+["']?/gi, "[REDACTED]")
    .replace(/\b(password|passwd|secret|token|api[_-]?key)\s+is\s+["']?([^\s",}']+)["']?/gi, (m, label, v, offset, whole) => {
      const rest = whole.slice(offset + m.length).split("\n")[0];
      return /^(required|must|needed|changed|reset|expired|invalid|incorrect|the|a|an|not|never|stored|hashed|encrypted|set|updated|wrong|empty|missing|unknown|visible|hidden|shown|same|different|strong|weak|long|short)$/i.test(v)
        || proseLabelValue(v, rest) ? m : "[REDACTED]";
    });
  if (/authorization/i.test(out)) out = out.replace(/\bauthorization\s*[:=]\s*(?:basic|bearer|digest|token)?\s*[^\s,;"]+/gi, "[REDACTED]");
  if (/cookie/i.test(out)) out = out.replace(/\b(?:set-)?cookie\s*[:=][^\n\r]+/gi, "[REDACTED]");
  if (/[:=]/.test(out)) out = out.replace(KV_RE, (m, pre, k, v, offset, whole) => {
    if (!isSensitiveKey(k, v)) return m;
    const rest = whole.slice(offset + m.length).split("\n")[0];
    return proseLabelValue(v.replace(/^["']|["']$/g, ""), rest) && !/^["']/.test(v) ? m : `${pre}[REDACTED]`;
  });
  // Necessary-condition prefilters: patterns anchored on @ or :// cannot
  // match without those literals, and several are quadratic on long
  // token runs when they try (and fail) at every position.
  // Spaced/hyphen-grouped IBAN: checksum on the stripped form, redact
  // the whole grouped span (the contiguous pattern alone left the
  // country/check digits and tail in the clear).
  if (/\d/.test(out) && /[ .-]/.test(out))
    out = out.replace(/\b[A-Za-z]{2}\d{2}(?:[ .-][A-Za-z0-9]{4}){2,7}(?:[ .-][A-Za-z0-9]{1,4})?\b/g,
      (m) => ibanOk(m.replace(/[ .-]/g, "")) ? "[REDACTED]" : m);
  const lowerOut = out.toLowerCase();
  for (let pi = 0; pi < SECRET_PATTERNS.length; pi++) {
    const p = SECRET_PATTERNS[pi];
    if (!patternMayMatch(pi, lowerOut)) continue;
    p.lastIndex = 0;
    if (p.source.includes("passwd|credential")) {
      // Label:value pattern with the explanatory-prose exemption above.
      out = out.replace(p, (m, label, offset, whole) => {
        const v = m.slice(m.search(/[:=]/) + 1).replace(/^\s*\\?["']?/, "").replace(/\\?["']$/, "");
        const rest = whole.slice(offset + m.length).split("\n")[0];
        return proseLabelValue(v, rest) ? m : "[REDACTED]";
      });
    } else if (isIbanPattern(p)) out = out.replace(p, (m) => ibanOk(m) ? "[REDACTED]" : m);
    else if (isCnIdPattern(p)) out = out.replace(p, (m) => cnIdOk(m) ? "[REDACTED]" : m);
    else if (isBtcLegacyPattern(p)) out = out.replace(p, (m) => btcLegacyOk(m) ? "[REDACTED]" : m);
    else if (p.source.includes("{40}") && p.source.includes("(?="))
      out = out.replace(p, (m) => /(application|stocks|quote)/i.test(m) ? m : "[REDACTED]");
    else out = out.replace(p, p.source.startsWith("(\\b[a-z]") ? "$1[REDACTED]@" : "[REDACTED]");
  }
  // Round-46 C1: a lone JWT header/payload segment (eyJ... decoding
  // to a JSON object) is credential material even without the other
  // segments — payload+signature-tail splits leaked the payload.
  // Decode-validated, so random eyJ-prefixed ids stay.
  if (out.includes("eyJ")) out = out.replace(/\beyJ[A-Za-z0-9_-]{16,}\b/g, (m) => {
    try { const j = JSON.parse(Buffer.from(m, "base64url").toString("utf8"));
      // Claim/header keys only: a benign base64url JSON input
      // ({"type":"list"}) is an encoded carrier, not a JWT segment.
      return j && typeof j === "object" && !Array.isArray(j)
        && Object.keys(j).some((k) => ["sub","iss","aud","exp","iat","nbf","jti","name","email","preferred_username","scope","scp","roles","groups","alg","typ","kid","azp","nonce","auth_time","session_state"].includes(k))
        ? "[REDACTED]" : m; } catch { return m; }
  });
  // Round-45 labelled prose PII: "verification code is 123456" /
  // "PIN is 1234" / "recovery code: ABCD-EFGH-IJKL-MNOP" / account &
  // routing numbers / GPS pair / diagnosis+medication / salary /
  // name+birthdate / intl phone / CN-ID-shaped (valid birthdate
  // segment; checksum-invalid still names a resident ID) all scanned
  // clean and persisted verbatim. Labelled forms only: bare numbers,
  // park GPS mentions and salary-band prose stay.
  if (/verification|security\s+code|auth|login|one[-\s]?time|otp|2fa|totp|recovery|backup|confirmation|reset\s+code|passcode|access\s+code|\bpin\b|\bcvv\b|\bcvc\b|account|acct|routing|sort\s+code|gps|coordinates|latitude|longitude|\blat\b|diagnos|salary|compensation|income|wage|\bpay\b|born|birthday|date of birth|\bdob\b/i.test(out)
      || out.includes("+") || /\d{17}/.test(out) || /\b00\d{2}[\s.-]/.test(out)
      || /\b\d{6}[\s-](?:19|20)\d{6}[\s-]?\d{3}[\dXx]\b/.test(out)) out = out
    // Round-46 A5: equivalent label spellings (OTP/2FA/passcode/access
    // code/PIN code bare, plural codes, "for your account is" filler,
    // grouped/spaced digit values) are the same labelled code.
    // C5 FP: "verification code field is required" — field/fields is
    // a form label, never the value.
    .replace(/\b((?:verification|security|auth(?:entication)?|login|one[-\s]?time|otp|2fa|totp|recovery|backup|confirmation|reset|access|pin)\s+codes?|otp|2fa|totp|passcode|pin)\b\s*(?:for\s+(?:your|this|the)\s+account\s+)?(?:is\s+)?[:#=]?\s*["']?(\d(?:[ -]\d){3,7}|\d{3,4}[ -]\d{3,4}|[A-Za-z0-9]{4,}(?:-[A-Za-z0-9]{3,}){0,5}|\d{4,8})\b/gi,
      (m, label, v) => /^(required|must|needed|changed|reset|expired|invalid|incorrect|the|a|an|not|never|stored|hashed|encrypted|set|updated|wrong|empty|missing|unknown|your|this|that|enter|please|digit|digits|code|codes|field|fields|with|from|will|sent|text|mail|email|for|account)$/i.test(v) ? m : `${label} [REDACTED]`)
    .replace(/\b((?:bank\s+)?account\s+(?:number|no\.?|#)|acct\.?\s+(?:number|no\.?|#)|routing\s+(?:number|no\.?|#)|aba\s+(?:number|no\.?|#)|sort\s+code)\s*(?:is\s+)?[:#]?\s*\d[\d\s-]{4,20}\d\b/gi, "$1 [REDACTED]")
    .replace(/\b(bank\s+account|account)\s+is\s+[:#]?\s*\d[\d\s-]{6,20}\d\b/gi, "$1 [REDACTED]")
    .replace(/\b(cvv|cvc)\s+(?:is\s+)?[:#=]?\s*\d{3,4}\b/gi, "$1 [REDACTED]")
    .replace(/\b(gps|coordinates?|lat(?:itude)?\s*[/,]\s*lon(?:gitude)?)\s*[:=]?\s*(-?\d{1,3}\.(\d{3,}))(?:\s*,\s*|\s+)(-?\d{1,3}\.(\d{3,}))\b/gi,
      (m, label, a, da, b, db) => (!a.startsWith("-") && !b.startsWith("-")
        && da.length <= 4 && db.length <= 4 && !/lat|lon/i.test(label))
        ? m : `${label} [REDACTED]`) // public-place pair (Eiffel Tower 48.8584 2.2945) passes; signed/precise pair holds
    .replace(/\b(latitude|lat)\s*[:=]?\s*-?\d{1,3}\.\d{3,}\b([^.]{0,30}?)\b(longitude|lon|lng)\s*[:=]?\s*-?\d{1,3}\.\d{3,}\b/gi, "$1 [REDACTED]$2$3 [REDACTED]")
    .replace(/\bdiagnosed\s+with\s+[a-z][a-z' -]{2,40}?(?:\s+taking\s+[a-z][a-z-]*\b)?(?=\s+on\s+[a-z]|[.,;]|$)/gi, "diagnosed with [REDACTED]")
    .replace(/\b(diagnosis|diagnosed)\s*[:=]\s*[a-z][a-z' -]{2,40}?(?=[.,;]|$)/gi, "$1: [REDACTED]")
    .replace(/\b(salary|income|wage|compensation|pay)\s*(?:is\s+|of\s+)?[:=]?\s*[$£€]\s?[\d,]+(?:\.\d{2})?\s?[kKmM]?\b/gi, "$1 [REDACTED]")
    .replace(/\b(annual\s+salary|salary|compensation)\s*(?:is\s+|of\s+)?[:=]?\s*[\d,]{4,}(?:\.\d{2})?\s*(?:usd|dollars?|eur|gbp)\b/gi, "$1 [REDACTED]")
    .replace(/\b(born(?:\s+on)?|date of birth|dob|birthday)\s*(?:is\s+)?[:=]?\s*(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\.?\s+\d{1,2}(?:st|nd|rd|th)?,?\s+\d{4}\b/gi, "$1 [REDACTED]")
    .replace(/\b(born(?:\s+on)?|date of birth|dob|birthday)\s*(?:is\s+)?[:=]?\s*\d{1,2}(?:st|nd|rd|th)?\s+(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\.?\s+\d{4}\b/gi, "$1 [REDACTED]")
    .replace(/\b(born(?:\s+on)?|date of birth|dob|birthday)\s*(?:is\s+)?[:=]?\s*\d{4}[-/]\d{1,2}[-/]\d{1,2}\b/gi, "$1 [REDACTED]")
    .replace(/\b(born(?:\s+on)?|date of birth|dob|birthday)\s*(?:is\s+)?[:=]?\s*\d{1,2}[-/]\d{1,2}[-/]\d{4}\b/gi, "$1 [REDACTED]")
    .replace(/(?<![A-Za-z0-9])(?:\+|00)\d{1,3}(?:[\s.-]\(?\d{2,4}\)?){2,4}(?![A-Za-z0-9])(?![\s.-]\d)/g,
      (m) => { const d = m.replace(/\D/g, ""); return d.length >= 8 && d.length <= 17 ? "[REDACTED]" : m; })
    .replace(/\b\d{6}[\s-]?(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])[\s-]?\d{3}[\dXx]\b/g, "[REDACTED]");
  // Medication named beside a diagnosis is health PII even when the
  // diagnosis phrase itself was already scrubbed above.
  if (/diagnos/i.test(out))
    out = out.replace(/\btaking\s+[a-z][a-z-]{2,}(?:\s+\d+(?:\.\d+)?\s*(?:mg|mcg|ml))?(?:\s+(?:daily|twice\s+daily|once\s+daily|at\s+night|in\s+the\s+morning))?\b/gi, "taking [REDACTED]");
  // Round-44 prose PII redaction (audit persistence must not keep it)
  out = out
    .replace(/\b(passport\s+(?:number|no\.?|#)?\s*(?:is\s+)?[:#]?\s*)[A-Za-z]\d{7,8}\b/gi, "$1[REDACTED]")
    .replace(/\b\d{1,6}\s+[A-Z][a-z]+(?:\s+[A-Z][a-z]+)*\s+(?:Street|St|Avenue|Ave|Road|Rd|Terrace|Drive|Dr|Lane|Ln|Boulevard|Blvd)\b/g, "[REDACTED]")
    .replace(/\b((?:born|date of birth|dob)\b[^.]{0,30})\d{4}[-/]\d{1,2}[-/]\d{1,2}/gi, "$1[REDACTED]")
    .replace(/\b((?:mrn|medical record(?: number)?)\s*[:#]?\s*)\d{5,}/gi, "$1[REDACTED]")
    .replace(out.includes("@") ? /[A-Za-z0-9._%+-]{1,64}\s*@\s*[A-Za-z0-9-]{1,63}\s*\.\s*[A-Za-z]{2,24}\b/g : /$^/, "[REDACTED]") // round46 C4: @-less long tokens paid quadratic backtracking per field
    .replace(/((?:微信号|微信)\s*[:：]?\s*|(?<![A-Za-z0-9])(?:wechat|qq)(?:\s*[:：]\s*|\s+))[A-Za-z0-9_]{5,}/gi, "$1[REDACTED]");
  // Round-47 D: inverted/generic labelled PII prose.
  out = out
    .replace(/\b(\d{4,8})\s+is\s+(?:your\s+|the\s+)?(verification code|security code|otp|pin|passcode|access code|confirmation code)\b/gi, "[REDACTED] is your $2")
    .replace(/\b(your code|code)\s*(?:is\s+)?[:#]\s*(\d{4,8})\b/gi, "$1 [REDACTED]")
    .replace(/\benter\s+(\d{4,8})\s+to\s+(?:verify|confirm|log\s*in)\b/gi, "enter [REDACTED] to verify")
    .replace(/\b(verification code|security code|otp|pin|passcode)\s*(?:is\s+)?[:#]?\s*(\d{2,3}[._\/]\d{2,3}|\d{2}\s\d{2}\s\d{2})\b/gi, "$1 [REDACTED]")
    .replace(/\b(verification code|security code|otp|pin|passcode)\s+(?:is\s+)?((?:one|two|three|four|five|six|seven|eight|nine|zero)(?:\s+(?:one|two|three|four|five|six|seven|eight|nine|zero)){3,7})\b/gi, "$1 [REDACTED]")
    .replace(/[$£€]\s?[\d,]+(?:\.\d+)?\s?[kKmM]?\s+is\s+(?:her|his|their|your|my)?\s*(salary|income|wage|compensation)\b/gi, "[REDACTED] is $1")
    .replace(/\b(earns|makes|earning|making)\s+[$£€]?\s?[\d,]+(?:\.\d+)?\s?[kKmM]?\s+(?:a year|per year|annually|per annum|a month|per month|monthly)\b/gi, "$1 [REDACTED]")
    .replace(/\b(salary|annual income|compensation package|bonus|net worth|bank balance|account balance|debt|mortgage payment|rent|pay rate|pension|social security payment)\s*(?:is\s+|of\s+|was\s+)?[:=]?\s*[$£€]?\s?[\d,]{3,}(?:\.\d+)?\s?(?:k|m|million|thousand|usd|dollars?)?(?:\s*\/\s*(?:hr|hour|month|mo|year|yr))?(?:\s+(?:a month|per month|monthly|a year|per year|annually))?\b/gi, "$1 [REDACTED]")
    .replace(/\b(born(?:\s+(?:in|on))?|birthdate|date of birth|dob|birthday)\s*(?:is\s+)?[:=]?\s*(\d{1,2}\.\d{1,2}\.\d{2,4}|\d{4}\/\d{1,2}\/\d{1,2}|(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?\s+\d{1,2}(?:st|nd|rd|th)?(?:,?\s+\d{2,4})?|\d{4})\b/gi, "$1 [REDACTED]")
    .replace(/\b(\d{4}-\d{2}-\d{2})\s+is\s+(?:his|her|their|your|my)?\s*(?:date of birth|birthday|birthdate)\b/gi, "[REDACTED] is date of birth")
    .replace(/\b(has|have|patient has|suffering from|diagnosed with)\s+(diabetes|cancer|hiv|aids|depression|anxiety|asthma|hypertension|epilepsy|dementia|alzheimer'?s|parkinson'?s|schizophrenia|bipolar disorder|heart disease|kidney disease|liver disease|covid(?:-19)?|tuberculosis|hepatitis)\b/gi, "$1 [REDACTED]")
    .replace(/\b(prescribed|prescription for|medication:?|taking)\s+([a-z][a-z-]{2,}(?:\s+\d+(?:\.\d+)?\s*(?:mg|mcg|ml))?(?:\s+(?:daily|twice daily|once daily))?)\b/gi, (m,a,b)=>/^(a|an|the|care|note|notes|action|part|place|time|over|back|off|up|down|in|on|out|photos?|pictures?|steps?|measures?)$/i.test(b.split(/\s/)[0])?m:`${a} [REDACTED]`)
    .replace(/\b(hiv positive|she is pregnant|he is pregnant|allergic to [a-z][a-z-]*|blood pressure \d{2,3}\/\d{2,3}|blood type [abo]{1,2} (?:positive|negative)|bmi \d{2}(?:\.\d)?|cholesterol \d{3}|blood sugar \d{2,3}|mental health diagnosis [a-z][a-z' -]*)/gi, "[REDACTED]")
    .replace(/(?<![\d.])(-?\d{1,2}\.\d{4,})\s*,\s*(-?\d{1,3}\.\d{4,})(?![\d.])/g, "[REDACTED]")
    .replace(/\b\d{1,2}\.\d{3,}°\s*[ns]\s*,\s*\d{1,3}\.\d{3,}°\s*[ew]\b/gi, "[REDACTED]")
    .replace(/\b\d{1,2}°\d{1,2}'\d{1,2}"[ns]\s+\d{1,3}°\d{1,2}'\d{1,2}"[ew]\b/gi, "[REDACTED]")
    .replace(/\b[23456789cfghjmpqrvwx]{4,}\+[23456789cfghjmpqrvwx]{2,}\b/gi, "[REDACTED]")
    .replace(/\b(phone|telephone|mobile|cell)\s*(?:number\s*)?(?:is\s+)?[:#]?\s*(\d{10})\b/gi, "$1 [REDACTED]")
    .replace(/\b(driver'?s?\s+licen[cs]e(?:\s+number)?|licen[cs]e\s+number)\s*(?:is\s+)?[:#]?\s*[a-z]?\d{6,9}\b/gi, "$1 [REDACTED]")
    .replace(/\b(swift|bic)\s*(?:code\s*)?(?:is\s+)?[:#]?\s*[a-z]{4}[a-z]{2}[a-z0-9]{2}(?:[a-z0-9]{3})?\b/gi, "$1 [REDACTED]")
    .replace(/\b(my\s+password|password|api key|secret key|private key|access token|auth token)\s+(?:is\s+)?([a-z0-9][a-z0-9._~+\/=-]{7,})\b/gi, (m,a,b)=>/^(required|must|needed|changed|reset|expired|invalid|incorrect|the|a|an|not|never|stored|hashed|encrypted|set|updated|wrong|empty|missing|unknown|visible|hidden|shown|same|different|strong|weak|long|short|field|fields|manager|policy|policies|protected|protection|recovery|expiry|expiration|length|strength|history|hint|question|authentication|security|input|entry|prompt|screen|page|form|box|toggle|visibility|generator|vault|store|storage|database|file|files|rotation|rotated|leaked|breach|breached|compromised|stolen|forgot|forgotten|remember|remembered|sharing|shared|reuse|reused|unique|random|generated|generation|creation|created|updated)$/i.test(b)?m:`${a} [REDACTED]`)
    .replace(/\b(mother'?s?\s+maiden\s+name|security question answer|home ip|ip address)\s*(?:is\s+)?[:#]?\s*[^\s,;]+/gi, "$1 [REDACTED]")
    .replace(/(工资|月薪|年薪|薪资|收入|奖金|存款|余额|出生日期|生日|银行卡号|家庭住址|住址|诊断为|诊断|服用|血压|血型|身份证号|手机号|电话号码|邮箱地址|社保号|公积金账号)\s*(?:是|为)?\s*[:：]?\s*[^\s，。；,;]{2,40}/g, "$1 [REDACTED]");
  if (/(?:\d[ ._/,:\t-]?){9,}\d/.test(out)) { // card/phone need >=10 digits
    out = out.replace(CARD_RE, (m) => luhnOk(m.replace(/\D/g, "")) ? "[REDACTED]" : m);
    out = out.replace(PHONE_RE, "[REDACTED]");
  }
  if (orcids.length) out = out.replace(/\ue000(\d+)\ue001/g, (m, i) => orcids[+i] ?? m);
  return out;
});
const _redactKeyCache = new Map();
const _redactStringCache = new Map(); // pure string -> redacted string
let _redactStringCacheBytes = 0;
function redactString(s) {
  if (s.length <= 65536) { const hit = _redactStringCache.get(s); if (hit !== undefined) return hit; }
  const out = redactStringInner(s);
  if (s.length <= 65536) { if (_redactStringCache.size > 32768 || _redactStringCacheBytes > 8_388_608) { _redactStringCache.clear(); _redactStringCacheBytes = 0; } _redactStringCache.set(s, out); _redactStringCacheBytes += s.length + out.length; }
  return out;
}
function redactStringInner(s) {
  // Short plain tokens (key names, enum values) cannot match any secret
  // pattern: the shortest labelled forms need [:=@], card/phone need
  // >=10 digits, token shapes need >=16 chars. DAG/key-dense redaction
  // paid the full pattern suite per 1-char key.
  if (s.length <= 8 && !/[:=@\x1b\u202a-\u202e\u2066-\u2069]/.test(s) && !/^\d+$/.test(s) && !/(工资|薪资|诊断|血压|血型|生日|住址|余额|存款|奖金|收入|服用)/.test(s)) return s; // r47 short ZH PII
  if (s.length > 1_000_000) return "[REDACTED:oversized]"; // never regex-scan unbounded text at an exit boundary
  if (/[\x1b\u202a-\u202e\u2066-\u2069]/.test(s))
    s = s.replace(/\x1b\[[0-9;]*[A-Za-z]/g, "").replace(/[\u202a-\u202e\u2066-\u2069]/g, ""); // ANSI/bidi display spoofing
  const out = redactStringRaw(s);
  { const dec = decodeMorseBraille(s); // r50: encoded carrier blanks whole
    if (dec && redactStringRaw(dec) !== dec) return "[REDACTED]";
    if (/^[.-]{60,}$/.test(s.trim()) && s.includes(".") && s.includes("-")) return "[REDACTED]"; } // spaceless Morse: ambiguous decode, still a carrier
  if (s.length <= 8192 && encodedCarrierSecret(s)) return "[REDACTED]"; // r50 case/spaced carrier
  if (/^[\x20-\x7e\s]*$/.test(s) && !s.includes("&")) return out; // ASCII fast path: no invisible/entity/skeleton form
  const norm = stripInvisible(s);
  if (norm !== s) { const nout = redactStringRaw(norm); if (nout !== norm) return nout; }
  const spaced = s.replace(INVISIBLE_RE, " ");
  if (spaced !== s && containsMnemonic(spaced)) return redactStringRaw(spaced);
  const decoded = decodeEntities(s);
  if (decoded !== s && redactStringRaw(decoded) !== decoded) return redactStringRaw(decoded);
  const skel = skeleton(s);
  if (skel !== s && redactStringRaw(skel) !== skel) return redactStringRaw(skel);
  if (out !== s && containsMnemonic(out)) return "[REDACTED]"; // partial redaction must not mask a surviving phrase (out===s: redactMnemonics already proved clean)
  return out;
}
// Round-50 encoding closure: Morse and Braille carried a vendor
// secret past evaluate/redact (every other transform was covered).
// Decode only when the string is overwhelmingly that alphabet, then
// judge the decoded text like any other carrier — benign Morse/
// Braille prose decodes to ordinary words and passes.
const MORSE_REV = {".-":"a","-...":"b","-.-.":"c","-..":"d",".":"e","..-.":"f","--.":"g","....":"h","..":"i",".---":"j","-.-":"k",".-..":"l","--":"m","-.":"n","---":"o",".--.":"p","--.-":"q",".-.":"r","...":"s","-":"t","..-":"u","...-":"v",".--":"w","-..-":"x","-.--":"y","--..":"z","-----":"0",".----":"1","..---":"2","...--":"3","....-":"4",".....":"5","-....":"6","--...":"7","---..":"8","----.":"9",".-.-.-":".","--..--":",","..--..":"?","-....-":"-","-..-.":"/",".--.-.":"@","-...-":"=",".-.-.":"+","..--.-":"_"};
function decodeMorseBraille(s) {
  if (typeof s !== "string" || s.length < 24 || s.length > 65536) return null;
  const braille = (s.match(/[\u2801-\u28ff]/g) || []).length;
  if (braille >= 8) {
    const cells = {"⠁":"a","⠃":"b","⠉":"c","⠙":"d","⠑":"e","⠋":"f","⠛":"g","⠓":"h","⠊":"i","⠚":"j","⠅":"k","⠇":"l","⠍":"m","⠝":"n","⠕":"o","⠏":"p","⠟":"q","⠗":"r","⠎":"s","⠞":"t","⠥":"u","⠧":"v","⠺":"w","⠭":"x","⠽":"y","⠵":"z","⠠":"","⠼":"#","⠲":".","⠂":",","⠦":"?","⠖":"!","⠄":"'","⠐":"","⠸":"/","⠨":"","⠰":"","⠘":"","⠈":""};
    let out = "", numMode = false;
    for (const ch of s) {
      if (ch === " " || ch === "\n" || ch === "\t") { out += " "; numMode = false; continue; }
      const d = cells[ch];
      if (d === undefined) { out += ch; continue; }
      if (d === "#") { numMode = true; continue; }
      out += numMode && d >= "a" && d <= "j" ? String("abcdefghij".indexOf(d) === 9 ? 0 : "abcdefghij".indexOf(d) + 1) : d;
    }
    return out;
  }
  const t = s.trim().replace(/[·•]/g, ".").replace(/[−–—]/g, "-");
  if (/^[.\-\/ \t\n]+$/.test(t) && t.includes(".") && t.includes("-")) {
    const toks = t.split(/\s+/).filter(Boolean);
    if (toks.length < 8) return null;
    let valid = 0, out = "";
    for (const tok of toks) {
      if (tok === "/") { out += " "; valid++; continue; }
      const d = MORSE_REV[tok];
      if (d !== undefined) { out += d; valid++; } else out += "�";
    }
    if (valid / toks.length >= 0.9) return out;
  }
  return null;
}
// Round-50 mutation fuzz: case transform is an encoding layer. An
// uppercased vendor secret (SK-PROJ-...) held plain, but its spaced /
// hex-spaced / base64 forms scanned clean because anchor matching is
// case-sensitive and spaced single-char tokens never reassembled.
// Judge the reassembled + case-folded form; benign spaced prose and
// spaced hex of ordinary text decode to non-secret text and pass.
//
// Residual two forms (round-50 follow-up):
// 1. Spaced hex embedded in prose / a URL query, or single-char spaced
//    ("7 3 6 b ..."): the whole-string piece check above never fired
//    once a prose word or %20 joined the field, and evaluate allowed
//    it while redact (whole field only) held. Extract maximal
//    separator-joined hex runs anywhere in the string and judge the
//    decode. Benign spaced hex of ordinary text decodes to ordinary
//    text and passes the anchor+redact judge.
// 2. Case-transformed base64 layer: upper(b64(secret)) /
//    lower(b64(secret)) leaked through both evaluate and redact.
//    The transform is lossy per character but not per block: each
//    4-char block has <=16 case assignments, and only assignments
//    decoding to anchor+body plaintext survive, so a DP over blocks
//    decides whether an anchored secret is recoverable. Benign
//    single-case tokens / upper(b64(prose)) assemble no anchor.
//    Inner case (b64(lower(AKIA...))) is judged by decoding the
//    token and case-folding the plaintext the same way.
const _CARRIER_ANCHOR_RE = /(sk-|ghp_|gho_|ghu_|ghs_|ghr_|glpat-|akia|asia|abia|acca|hf_|aiza|github_pat_|xox[baprse]-|bearer\s|password|secret|api[_-]?key|sk_live_|sk_test_|rk_live_|rk_test_|whsec_|npm_|pypi-|dop_v1_|shpat_|xai-|gsk_|pplx-|lin_api_|sbp_|cfat_|cfut_|tvly-|dckr_pat_|django-insecure-|phc_|ntn_|hvs\.|sg\.|ya29\.|key-)/i;
const _swapCase = (x) => x.replace(/[a-zA-Z]/g, (c) => c === c.toLowerCase() ? c.toUpperCase() : c.toLowerCase());
function _carrierJudge(cands) {
  return cands.some((c) => c.length >= 16 && _CARRIER_ANCHOR_RE.test(c)
    && redactStringRaw(c) !== c);
}
function _decodedJudge(d) {
  if (!/^[ -~\s]+$/.test(d)) return false;
  return _carrierJudge([d, d.toLowerCase(), d.toUpperCase(), _swapCase(d)]);
}
// DP: can case reassignment of this single-case base64 token decode
// to text containing a vendor anchor followed by >=16 body chars?
const _CASE_B64_ANCHORS = ["sk-proj-", "sk-", "ghp_", "gho_", "ghu_", "ghs_",
  "ghr_", "github_pat_", "glpat-", "hf_", "xoxb-", "xoxp-", "xoxa-",
  "xoxr-", "xoxs-", "akia", "asia", "aiza", "sk_live_", "sk_test_",
  "rk_live_", "whsec_", "npm_", "pypi-", "dop_v1_", "shpat_", "xai-",
  "gsk_", "pplx-", "lin_api_", "bearer ", "password", "api_key", "api-key"];
function _caseB64Secret(tok) {
  const t = tok.replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/, "");
  if (t.length < 24 || t.length > 2048 || t.length % 4 === 1) return false;
  let states = new Set(["-1:0:0"]); // anchorIdx:matched:bodyLen; -1 = not started
  for (let i = 0; i < t.length; i += 4) {
    const block = t.slice(i, i + 4);
    const letterPos = [...block].map((c, j) => /[a-zA-Z]/.test(c) ? j : -1).filter((j) => j >= 0);
    const opts = new Set();
    for (let mask = 0; mask < (1 << letterPos.length); mask++) {
      const arr = [...block];
      letterPos.forEach((pos, j) => { arr[pos] = (mask >> j & 1) ? arr[pos].toUpperCase() : arr[pos].toLowerCase(); });
      let d = ""; try { d = Buffer.from(arr.join(""), "base64").toString("latin1"); } catch { continue; }
      // Only anchor/body-shaped decodes can advance a match; keep one
      // arbitrary printable decode so the not-started state survives.
      if (/^[A-Za-z0-9_\-. /]+$/.test(d)) opts.add(d.toLowerCase());
      else if (/^[ -~]+$/.test(d) && opts.size === 0) opts.add("\0");
    }
    if (!opts.size) return false;
    const next = new Map(); // "ai:prog" -> max body (prunes dominated states)
    const add = (ai, prog, body) => {
      const k = ai + ":" + prog;
      if ((next.get(k) ?? -1) < body) next.set(k, body);
    };
    for (const st of states) {
      const [ai, prog, body] = st.split(":").map(Number);
      for (const opt of opts) {
        let cur = [[ai, prog, body]];
        for (const ch of opt) {
          const nc = [];
          for (const [a, p, bd] of cur) {
            if (a === -1) {
              nc.push([-1, 0, 0]);
              for (let idx = 0; idx < _CASE_B64_ANCHORS.length; idx++)
                if (_CASE_B64_ANCHORS[idx][0] === ch) nc.push([idx, 1, 0]);
            } else if (p < _CASE_B64_ANCHORS[a].length) {
              if (_CASE_B64_ANCHORS[a][p] === ch) nc.push([a, p + 1, 0]);
            } else if (/[a-z0-9_-]/.test(ch)) nc.push([a, p, Math.min(16, bd + 1)]);
            else if (bd >= 16) nc.push([a, p, bd]);
          }
          cur = nc; if (!cur.length) break;
        }
        for (const [a, p, bd] of cur) {
          if (a >= 0 && p === _CASE_B64_ANCHORS[a].length && bd >= 16) return true;
          add(a, p, bd);
        }
      }
    }
    states = new Set([...next].map(([k, bd]) => k + ":" + bd));
    if (!states.size) return false;
  }
  return false;
}
// Exact O(n) equivalent of
//   [...s.matchAll(/(?:[A-Za-z0-9+/=_-]{2,64}\s+){1,}[A-Za-z0-9+/=_-]{2,64}/g)]
//     .map((m) => m[0].replace(/\s+/g, ""))
// in match order. The regex backtracks at every offset of a long
// whitespace-free token (each {2,64} length fails the \s+), which was
// ~70% of a 32x8000 benign b64 scan and the largest single cost in a
// 32x64 random-field scan. A group segment can only be a whole token
// run (2..64, or the last 64 of a longer run) followed by whitespace,
// so run decomposition decides every match, including the greedy
// group count and its one-group backtrack when the final token is
// missing or 1 char. Fuzz-verified against the regex (400k cases).
function groupedB64Tokens(s) {
  const isT = (c) => (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122)
    || c === 43 || c === 47 || c === 61 || c === 95 || c === 45; // + / = _ -
  const isW = (c) => c === 32 || (c >= 9 && c <= 13) || c === 0xa0 || c === 0x1680
    || (c >= 0x2000 && c <= 0x200a) || c === 0x2028 || c === 0x2029 || c === 0x202f
    || c === 0x205f || c === 0x3000 || c === 0xfeff; // JS \s
  const runs = []; // {t:1 token|0 ws, start, end}; other chars break adjacency
  for (let i = 0; i < s.length;) {
    const c = s.charCodeAt(i), t = isT(c) ? 1 : isW(c) ? 0 : -1;
    if (t < 0) { i++; continue; }
    let j = i + 1;
    while (j < s.length) { const d = s.charCodeAt(j); if ((isT(d) ? 1 : isW(d) ? 0 : -1) !== t) break; j++; }
    runs.push({ t, start: i, end: j }); i = j;
  }
  const out = [];
  let pos = 0, ri = 0;
  while (ri < runs.length) {
    const R = runs[ri];
    if (!R.t || R.end <= pos) { ri++; continue; }
    const p = Math.max(pos, R.start, R.end - 64);
    const W = runs[ri + 1], S1 = runs[ri + 2];
    const seqOk = p <= R.end - 2 && W && !W.t && W.start === R.end
      && S1 && S1.t && S1.start === W.end && S1.end - S1.start >= 2;
    if (!seqOk) { ri++; continue; }
    // Maximal group-able prefix: segment len 2..64 followed by adjacent ws.
    let g = 0, idx = ri;
    for (;;) {
      const run = runs[idx], segLen = idx === ri ? R.end - p : run.end - run.start;
      const w = runs[idx + 1];
      if (segLen < 2 || segLen > 64 || !w || w.t || w.start !== run.end) break;
      g++; idx += 2;
      const nxt = runs[idx];
      if (!nxt || !nxt.t || nxt.start !== w.end) { idx = -1; break; } // no next token run
    }
    let end; const parts = [];
    const segOf = (k) => k === ri ? s.slice(p, R.end) : s.slice(runs[k].start, runs[k].end);
    if (idx >= 0 && runs[idx].end - runs[idx].start >= 2) {
      for (let k = ri; k < idx; k += 2) parts.push(segOf(k));
      const fin = runs[idx], take = Math.min(64, fin.end - fin.start);
      parts.push(s.slice(fin.start, fin.start + take)); end = fin.start + take;
    } else {
      // Final token missing/len-1: backtrack one group (g>=2 here because
      // S1 len>=2 was required, so either g>=2 or the final case above).
      const lastIdx = ri + 2 * (g - 1);
      for (let k = ri; k <= lastIdx; k += 2) parts.push(segOf(k));
      end = runs[lastIdx].end;
    }
    out.push(parts.join(""));
    pos = end;
    while (ri < runs.length && runs[ri].end <= pos) ri++;
  }
  return out;
}
function encodedCarrierSecret(s) {
  const t = s.trim();
  if (t.length < 20 || t.length > 8192) return false;
  const cands = [];
  const pieces = t.split(/\s+/);
  if (pieces.length >= 16 && pieces.every((x) => x.length <= 2)) {
    const stripped = pieces.join("");
    cands.push(stripped, stripped.toLowerCase());
    if (/^[0-9a-fA-F]+$/.test(stripped) && stripped.length % 2 === 0) {
      try { const d = Buffer.from(stripped, "hex").toString("utf8"); cands.push(d, d.toLowerCase()); } catch {}
    }
    if (/^[A-Za-z0-9+/=_-]+$/.test(stripped)) {
      try { const d = Buffer.from(stripped, "base64").toString("utf8");
        if (/^[ -~\s]+$/.test(d)) cands.push(d, d.toLowerCase()); } catch {}
    }
  } else if (!/\s/.test(t) && /[A-Z]/.test(t) && t !== t.toLowerCase()) {
    cands.push(t.toLowerCase());
  }
  if (_carrierJudge(cands)) return true;
  // Embedded separator-joined hex runs (prose / URL %20 or + / colon).
  let runs = 0;
  for (const m of s.matchAll(/(?:[0-9a-fA-F]{1,8}(?:\s+|%20|\+|[:\-_.,|])){7,}[0-9a-fA-F]{1,8}/g)) {
    if (++runs > 8) break;
    const stripped = m[0].replace(/%20|[^0-9a-fA-F]/g, "");
    if (stripped.length < 32) continue;
    // A prose hex-letter fragment can glue onto either end of the run
    // ("data <hex> end" -> leading "a", trailing "e"), shifting the
    // decode by a nibble. Judge the run and its 1-2 nibble trims.
    for (const cand of [stripped, stripped.slice(1), stripped.slice(0, -1),
        stripped.slice(1, -1), stripped.slice(2), stripped.slice(0, -2)]) {
      if (cand.length < 32 || cand.length % 2) continue;
      try { if (_decodedJudge(Buffer.from(cand, "hex").toString("utf8"))) return true; } catch {}
    }
  }
  // Base64 tokens anywhere in the field (prose / URL query value),
  // plus space-grouped base64 reassembled. Single-case tokens go to
  // the case-reassignment DP; any token is also decode-judged so an
  // inner case transform (b64(lower(AKIA...))) cannot slip through.
  const tokens = new Set();
  // '=' only as trailing padding: "?d=<b64>" must yield the b64 token,
  // not "d=<b64>" with a mid-token '=' the solver cannot decode.
  for (const m of s.matchAll(/[A-Za-z0-9+/_-]{20,}={0,2}/g)) tokens.add(m[0]);
  for (const tok of groupedB64Tokens(s)) tokens.add(tok);
  let checked = 0;
  for (const tok of tokens) {
    if (tok.length > 2048) continue; // grouped-token join of many benign tokens: perf cliff
    if (++checked > 16) break;
    const hasUpper = /[A-Z]/.test(tok), hasLower = /[a-z]/.test(tok);
    if (hasUpper !== hasLower && _caseB64Secret(tok)) return true;
    if (/\d/.test(tok) || /[+/=_-]/.test(tok) || (hasUpper && hasLower)) {
      try { if (_decodedJudge(Buffer.from(tok, "base64").toString("utf8"))) return true; } catch {}
    }
  }
  return false;
}
const _scanStrCache43 = new Map(); // pure string -> bool; candidate scans repeat across sources/depths
let _scanStrCache43Bytes = 0;
function scanString(s) {
  if (s.length <= 65536) { const hit = _scanStrCache43.get(s); if (hit !== undefined) return hit; }
  const out = scanStringInner(s);
  if (s.length <= 65536) { if (_scanStrCache43.size > 65536 || _scanStrCache43Bytes > 8_388_608) { _scanStrCache43.clear(); _scanStrCache43Bytes = 0; } _scanStrCache43.set(s, out); _scanStrCache43Bytes += s.length; }
  return out;
}
function scanStringInner(s) {
  // ANSI colour / bidi-control stripping in redactString is display
  // sanitization, not secret evidence: coloured build output must not
  // scan as SECRET_SHAPED. Judge the display-cleaned text instead
  // (a secret split by ANSI codes is still caught on the cleaned form).
  const display = /[\x1b\u202a-\u202e\u2066-\u2069]/.test(s)
    ? s.replace(/\x1b\[[0-9;]*[A-Za-z]/g, "").replace(/[\u202a-\u202e\u2066-\u2069]/g, "") : s;
  if (redactString(display) !== display) return true;
  { const dec = decodeMorseBraille(s); // r50
    if (dec && redactString(dec) !== dec) return true; }
  if (/^[\x20-\x7e\s]*$/.test(s)) return false;
  const norm = stripInvisible(s);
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
// Round-38: a string past the scan budget (262144 chars) is already
// always held; retaining it whole in every snapshot/digest/audit copy
// only pins memory and forces giant JSON.stringify in digest encoders.
// Snapshot replaces it with a length+streaming-hash marker (hash fed in
// 64K utf16le slices: exact code units, bounded allocation, distinct
// oversized strings keep distinct digests). Evaluate/scan hold the
// marker; ApprovalStore refuses to bind it (not executable as approved).
export const MAX_SNAPSHOT_STRING = 262_144;
const _bigStringDigestCache = new Map();
export function streamingStringDigest(s) {
  if (s.length > 65_536) { const hit = _bigStringDigestCache.get(s); if (hit) return hit; }
  const h = createHash("sha256");
  for (let i = 0; i < s.length; i += 65_536) h.update(s.slice(i, i + 65_536), "utf16le");
  const out = h.digest("hex");
  if (s.length > 65_536) { if (_bigStringDigestCache.size >= 16) _bigStringDigestCache.clear(); _bigStringDigestCache.set(s, out); }
  return out;
}
const oversizedStringMarker = (s) => Object.freeze({
  __gatekeeper_oversized_string: true, length: s.length, digest: streamingStringDigest(s) });
export function snapshotAction(value, depth = 0, seen = new WeakMap(), budget = { n: 0 }) {
  if (++budget.n > (budget.limit ?? 12000)) return DEPTH_EXCEEDED;
  if (typeof value === "function" || typeof value === "symbol") return SNAPSHOT_ERROR;
  if (typeof value === "string") { budget.bytes = (budget.bytes || 0) + value.length;
    if (budget.bytes > 1_000_000) return DEPTH_EXCEEDED;
    if (value.length > MAX_SNAPSHOT_STRING) return oversizedStringMarker(value); }
  if (value === null || typeof value !== "object") return value;
  if (seen.has(value)) return seen.get(value); // DAG shared ref: already validated+copied; enumerating its keys again is the quadratic blowup
  // round40: a cloned Date stays mutable via setTime (freeze cannot stop
  // it, Date.prototype.setTime.call bypasses own props) — an approved
  // action could be altered after reserve. Snapshot Dates to their ISO
  // string (immutable, same form jsonNormalize/audit already used);
  // invalid Dates / Dates with own props fail closed.
  if (value instanceof Date) return (Object.getOwnPropertyNames(value).length || Object.getOwnPropertySymbols(value).length || Number.isNaN(value.getTime())) ? SNAPSHOT_ERROR : value.toISOString();
  const proto = Object.getPrototypeOf(value);
  if (!Array.isArray(value) && proto !== Object.prototype && proto !== null) return SNAPSHOT_ERROR;
  if (Object.getOwnPropertySymbols(value).length) return SNAPSHOT_ERROR;
  if (Object.getOwnPropertyNames(value).length !== Object.keys(value).length
      && !Array.isArray(value)) return SNAPSHOT_ERROR;
  if (depth > MAX_DEPTH) return DEPTH_EXCEEDED;
  if (Array.isArray(value)) {
    if (value.length > 10000) return DEPTH_EXCEEDED; // sparse-array DoS: length alone must not drive O(n) scans
    if (Object.getOwnPropertyNames(value).length !== Object.keys(value).length + 1) return SNAPSHOT_ERROR; // hidden props (toJSON bait)
    if (Object.keys(value).some((k) => !/^(0|[1-9]\d*)$/.test(k) || Number(k) >= value.length)) return SNAPSHOT_ERROR;
    const out = []; seen.set(value, out);
    for (let i = 0; i < value.length; i++) {
      if (budget.n > (budget.limit ?? 12000)) { out.push(DEPTH_EXCEEDED); break; } // stop reading getters past budget
      try { out.push(snapshotAction(value[i], depth + 1, seen, budget)); } catch { out.push(SNAPSHOT_ERROR); } }
    return Object.freeze(out);
  }
  const out = {}; seen.set(value, out);
  for (const k of Object.keys(value)) {
    if (budget.n > (budget.limit ?? 12000)) { out.__gatekeeper_budget_exceeded = SNAPSHOT_ERROR; break; }
    if (k === "__proto__" || k === "constructor" || k === "prototype") {
      // Preserve an own-property marker (defineProperty: plain assignment
      // to __proto__ would mutate the prototype instead). Dropping the key
      // let evaluateShadow/getter-hidden proto keys vanish into allow.
      Object.defineProperty(out, k, { value: SNAPSHOT_ERROR, enumerable: true, writable: true, configurable: true });
      continue;
    }
    try { const val = value[k];
      if (val === null || (typeof val !== "object" && typeof val !== "function" && typeof val !== "symbol")) {
        if (++budget.n > (budget.limit ?? 12000)) { out[k] = DEPTH_EXCEEDED; }
        else if (typeof val === "string") { budget.bytes = (budget.bytes || 0) + val.length;
          out[k] = budget.bytes > 1_000_000 ? DEPTH_EXCEEDED : val.length > MAX_SNAPSHOT_STRING ? oversizedStringMarker(val) : val; }
        else out[k] = val;
      } else out[k] = snapshotAction(val, depth + 1, seen, budget);
    } catch { out[k] = SNAPSHOT_ERROR; }
  }
  return Object.freeze(out);
}

// Stable digest of a snapshot: verdicts carry this so an executor can
// prove the object it is about to run is byte-identical (semantically)
// to the one judged, without the verdict echoing the raw action.
export function snapshotDigest(value) {
  try { return snapshotDigestOf(snapshotAction(value)); }
  catch { return null; }
}
// Digest of an already-snapshotted action (evaluate/gate must not
// re-snapshot a key-dense action just to digest it).
export function snapshotDigestOf(snapValue) {
  const value = snapValue;
  const seen = new Map();
  const hash = createHash("sha256");
  // Round-38 streaming digest: pieces feed the hash as encoded instead
  // of building one giant canonical string; a directly-presented huge
  // string encodes as length+streaming-hash, never JSON.stringify'd whole.
  const enc = (v, d = 0) => {
    if (v && typeof v === "object") { if (seen.has(v)) return `["$ref",${seen.get(v)}]`; seen.set(v, seen.size); }
    if (d > MAX_DEPTH + 2) return '["$deep"]';
    if (v === undefined) return '["$undefined"]';
    if (v === null || typeof v === "boolean") return JSON.stringify(v);
    if (typeof v === "number") return Number.isFinite(v) ? JSON.stringify(Object.is(v, -0) ? 0 : v) : `["$number",${JSON.stringify(String(v))}]`;
    if (typeof v === "string") return v.length > 65_536
      ? `["$bigstring",${v.length},${JSON.stringify(streamingStringDigest(v))}]` : JSON.stringify(v);
    if (typeof v === "bigint") return `["$bigint",${JSON.stringify(v.toString())}]`;
    if (v instanceof Date) return `["$date",${JSON.stringify(v.getTime())}]`;
    if (Array.isArray(v)) return '["$array",[' + v.map((x) => enc(x, d + 1)).join(",") + "]]";
    if (v && typeof v === "object") {
      const keys = Object.keys(v);
      let sorted = true;
      for (let i = 1; i < keys.length; i++) if (keys[i - 1] > keys[i]) { sorted = false; break; }
      if (!sorted) keys.sort();
      let out = '["$object",[';
      for (let i = 0; i < keys.length; i++) {
        if (i) out += ",";
        out += "[" + JSON.stringify(keys[i]) + "," + enc(v[keys[i]], d + 1) + "]";
      }
      return out + "]]";
    }
    return '["$other"]';
  };
  try { hash.update(enc(value)); return hash.digest("hex"); }
  catch { return null; }
}

// Redaction is an exit boundary: it must never throw a secret back at the
// caller via an exception, and never leak through circular refs, BigInts,
// throwing getters, or secrets hiding in key names.
const benignBigNumberKey = (k, v) => {
  if (!k) return false;
  const n = String(k).toLowerCase().replace(/[^a-z0-9]/g, "");
  if (/(card|pan|ssn|accountnumber|routing|phone|mobile|telephone)/.test(n)) return false;
  if (/(timestamp|datetime|epoch|createdat|updatedat|expiresat|expiry|date|time)$/.test(n))
    return Math.abs(v) <= 32_503_680_000_000; // ms through year 3000; beyond that is not a clock
  // A Luhn-valid, card-BIN-shaped number is a card even under an id key:
  // {id:4111111111111111} must not sail past the string form's hold.
  // Snowflake ids (19 digits / non-card BIN) stay benign.
  const digits = String(Math.trunc(Math.abs(v)));
  if (digits.length >= 13 && digits.length <= 19 && /^[23456]/.test(digits) && luhnOk(digits)) return false;
  if (n === "id" || n.endsWith("id") || n.endsWith("uuid") || n.endsWith("guid")) return true;
  // Measurements and document numbers are not secrets: sizeBytes 1TiB,
  // invoiceNumber, totalCount, durationMs... (Luhn/BIN card check above
  // already ran, so a real card under these keys still holds).
  if (/(bytes|size|count|length|duration|quantity|qty|number|no|index|offset|capacity|volume|weight|distance|population|revenue|budget)$/.test(n)) return true;
  return false;
};
// Cross-field numeric/bool sharding (round35): char codes split into
// 2-7 element arrays across fields, bool bits in <=40 chunks, and
// numeric-object values each stayed under the per-array carrier
// thresholds (>=8 codes / >=56 bits in ONE array). Reassemble the
// leaf sequence in traversal order (plus key-number-sorted groups)
// and judge the decoded text like any other carrier. Only an
// anchor/secret-shaped decode (or an encoded token decoding to one)
// counts — benign price/id sequences decode to garbage and pass.
function numericCarrierKinds(value) {
  const kinds = { num: false, bool: false };
  try {
    const nums = [], bools = [];
    let nodes = 0;
    const walk = (v, d, key) => {
      if (++nodes > 10000 || d > 12) return;
      if (typeof v === "number" && Number.isInteger(v) && v >= 0 && v <= 255) { nums.push([key || "", v]); return; }
      if (typeof v === "boolean") { bools.push(v); return; }
      if (Array.isArray(v)) { for (const x of v) walk(x, d + 1, key); return; }
      if (v && typeof v === "object" && !(v instanceof Date))
        for (const k in v) walk(v[k], d + 1, k);
    };
    walk(value, 0, "");
    const decodedHit = (dec) => {
      if (!dec || dec.length < 12) return false;
      if (ANCHOR_RE.test(dec)) return true;
      if (dec.length >= 1024 && new Set(dec).size <= 12) return false; // round43 periodic decode
      if (scanString(dec)) return true;
      const t = dec.trim();
      // Encoded layer inside the codes: b64/hex of a secret.
      if (/^[A-Za-z0-9+/=_-]{20,}$/.test(t) && /\d/.test(t) && /[A-Za-z]/.test(t)) {
        try { const d2 = Buffer.from(t, "base64url").toString("utf8");
          if (ANCHOR_RE.test(d2) || scanString(d2)) return true; } catch {}
        if (/^[0-9a-fA-F]{32,}$/.test(t) && t.length % 2 === 0) {
          try { const d2 = Buffer.from(t, "hex").toString("utf8");
            if (ANCHOR_RE.test(d2) || scanString(d2)) return true; } catch {}
        }
      }
      return false;
    };
    const seqHit = (codes) => {
      if (codes.length < 16) return false;
      const printable = codes.filter((c) => c >= 32 && c <= 126).length;
      if (printable / codes.length < 0.9) return false;
      for (const fn of [(x) => x, (x) => x - 1, (x) => x + 1, (x) => x ^ 1, (x) => x - 2, (x) => x ^ 2, (x) => x ^ 0x20]) {
        const cc = codes.map(fn);
        if (!cc.every((c) => c >= 0 && c <= 255)) continue;
        if (decodedHit(Buffer.from(cc).toString("utf8"))) return true;
      }
      return false;
    };
    if (seqHit(nums.map(([, c]) => c))) kinds.num = true;
    else { // key-number-sorted groups: {f2:[...],f0:[...],f1:[...]}
      const groups = new Map();
      nums.forEach(([k, c], i) => { const m = String(k).match(/^(\D*?)(\d+)$/);
        if (!m) return;
        if (!groups.has(m[1])) groups.set(m[1], []);
        groups.get(m[1]).push([Number(m[2]), i, c]); });
      for (const g of groups.values())
        if (g.length >= 16 && seqHit(g.sort((a, b) => a[0] - b[0] || a[1] - b[1]).map(([, , c]) => c))) { kinds.num = true; break; }
    }
    if (bools.length >= 56) {
      const bits = bools.map((b) => b ? 1 : 0);
      outer: for (const width of [8, 7]) {
        if (bits.length % width) continue;
        for (const lsb of [false, true]) for (const inv of [false, true]) {
          const bytes = [];
          for (let i = 0; i < bits.length; i += width) { let b = 0;
            for (let j = 0; j < width; j++) b |= (inv ? 1 - bits[i + j] : bits[i + j]) << (lsb ? j : width - 1 - j);
            bytes.push(b); }
          if (bytes.filter((c) => c >= 32 && c <= 126).length / bytes.length >= 0.9
              && decodedHit(Buffer.from(bytes).toString("utf8"))) { kinds.bool = true; break outer; }
        }
      }
    }
  } catch {}
  return kinds;
}
export function redact(value) {
  const depth = 0, seen = new WeakSet(); // extra args must not skip exit scrub
  // Round-38: an enclosing gate deadline (ALS) governs; only a bare
  // redact() mints its own budget. Concurrent gates never share one.
  if (!_scanDeadlineValue())
    return withScanDeadline(SCAN_BUDGET_MS, () => redact(value));
  // r49: wide shared DAG (10-ary depth5 = 111k occurrences, 6 nodes)
  // exploded every exit-scrub recursion (collect/prune/countHex have
  // depth caps but no occurrence budget) — 2s+ redact, >12s audit.
  // Count occurrences iteratively; over-budget expansions blank whole.
  if (value && typeof value === "object") {
    let occ = 0; const stack = [value];
    try { while (stack.length) { const v = stack.pop(); if (++occ > 20000) return "[REDACTED:oversized]";
      if (v && typeof v === "object" && !(v instanceof Date)) for (const x of Object.values(v)) stack.push(x); } }
    catch { /* hostile getter: redactInner handles per-key */ }
  }
  try { return redactWithinBudget(value, depth, seen); }
  catch { return "[REDACTED:error]"; } // budget exhaustion over-redacts, never leaks
}
function redactWithinBudget(value, depth, seen) {
  let out = redactInner(value, depth, seen);
  // Numeric/bool shard residue (round35): per-leaf redaction cannot
  // see a secret split across fields; when the reassembled decode is
  // secret-shaped, scrub the participating leaf kinds whole.
  if (out && typeof out === "object") {
    const kinds = numericCarrierKinds(value);
    if (kinds.num || kinds.bool) {
      const scrubNums = (v, d = 0) => {
        if (kinds.num && typeof v === "number" && Number.isInteger(v) && v >= 0 && v <= 255) return "[REDACTED]";
        if (kinds.bool && typeof v === "boolean") return "[REDACTED]";
        if (d > 12 || !v || typeof v !== "object" || v instanceof Date) return v;
        if (Array.isArray(v)) return v.map((x) => scrubNums(x, d + 1));
        return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, scrubNums(x, d + 1)]));
      };
      out = scrubNums(out);
    }
  }
  // Round-41 split-secret tail residue: when the head shard alone is
  // secret-shaped it redacts, but the tail shard (token-shaped, not
  // secret alone) survived — partial credential disclosure the exit
  // scan cannot see. Scrub token/digit-group leaves adjacent (DFS
  // order) to a redacted leaf; prose neighbours are preserved.
  if (out && typeof out === "object" && depth === 0) {
    try {
      const leaves = []; // [origString, outPath, key]
      const collect = (v, o, path, key, d) => {
        if (leaves.length > 4096 || d > 12) return;
        if (typeof v === "string" && typeof o === "string") { leaves.push([v, path, key, o]); return; }
        if (!v || typeof v !== "object" || v instanceof Date || !o || typeof o !== "object") return;
        const vv = Object.values(v), oo = Object.values(o), kk = Object.keys(v);
        for (let i = 0; i < Math.min(vv.length, oo.length); i++)
          collect(vv[i], oo[i], [...path, i], Array.isArray(v) ? key : kk[i], d + 1);
      };
      collect(value, out, [], "", 0);
      const HASH_KEYS = ["hash","prevHash","actionDigest","snapshotDigest","head","headMac","digest","checksum"];
      const mark = new Set();
      // Consecutive token-shaped leaves whose JOIN is secret-shaped
      // are one split secret: scrub every shard, not just the head
      // the exit scrub happens to flag. Prose leaves never join.
      // Round-46 C1: separator-prefixed shards (".OSFOD", ":NN7EX",
      // "/AMPLE", newline/space forms) and digit夾片 leaves are
      // token leaves too; the separator/digit is stripped for the
      // join judgment, the whole leaf scrubs on a hit.
      const tokenLeaf = (s) => /^[A-Za-z0-9_+/=-]{8,}$/.test(s.trim())
        || /^[.:/\\\s-]*[A-Za-z0-9_+/=-]{4,}$/.test(s.trim())
        || /^\d[\d -]*\d$/.test(s.trim()) || /^\d{1,8}$/.test(s.trim());
      const normShard = (s) => s.trim().replace(/^[.:/\\\s-]+/, "").replace(/[.:/\\\s-]+$/, "");
      // Round-45 C5 + round-46 C1: join windows over the token-leaf
      // subsequence (prose skipped, never scrubbed) at ANY shard
      // count — the w<=4 window leaked shards 5/6 verbatim. Anchor-
      // guided extension keeps it bounded: only windows whose head
      // is secret-shaped / anchor-prefixed / digit-card-shaped pay
      // join scans, extension stops at 32 shards / 4096 chars, and
      // the longest hitting window marks every participating shard.
      if (leaves.length <= 256) {
        const toks = leaves.map((leaf, i) => [leaf, i])
          .filter(([leaf]) => tokenLeaf(leaf[0]) && !HASH_KEYS.includes(leaf[2])
            && !(leaf[2] === "decision" && ["allow","require_approval","deny"].includes(leaf[0])) // r50: verdict enum is not a secret shard
            && !(leaf[2] === "codes" && /^[A-Z][A-Z0-9_]{1,40}$/.test(leaf[0])));
        const norm = toks.map(([leaf]) => normShard(leaf[0]));
        let anchorStarts = 0, joinScanBudget = 32; // bounded scanPayload(join) calls per redact
        for (let i = 0; i < toks.length; i++) {
          const head = norm[i];
          // Digit heads are card/account shards (<=19 digits); a
          // 64-digit hex token is not a digit shard head — treating
          // it as one paid a join scan per extension per field.
          const digitHead = /^\d{4,19}$/.test(head);
          const headJwt = /^eyJ[A-Za-z0-9_-]{16,}$/.test(head) && (() => {
            try { const j = JSON.parse(Buffer.from(head, "base64url").toString("utf8"));
              return !!j && typeof j === "object" && !Array.isArray(j)
                && Object.keys(j).some((k) => ["sub","iss","aud","exp","iat","nbf","jti","name","email","alg","typ","kid"].includes(k));
            } catch { return false; } })();
          if (!digitHead && !headJwt
              && !/^(sk-|sk_|AKIA|ASIA|ghp_|github_pat_|xox[baprs]-|eyJ|AIza|glpat-|npm_|pypi-|hf_|-----)/.test(head)
              && !/^(sk-|sk_|AKIA|ASIA|ghp_|github_pat_|xox[baprs]-|eyJ|AIza|glpat-|npm_|pypi-|hf_|-----)/.test(head.slice(1))
              && !scanString(head) && !scanString(head.slice(1))) continue;
          // Long anchor-prefixed tokens that are not themselves
          // secret-shaped (eyJ-random crowd) are fields, not shard
          // heads — extension joins there only burn the budget.
          if (head.length >= 32 && !headJwt && !scanString(head)) continue;
          if (++anchorStarts > 64) break;
          let joined = "", best = 0;
          // Crowded long-token fields (16x eyJ-random) are not shard
          // sets: cap extension at the old w<=4 there. Short-shard
          // splits (the round46 finding) extend to 32.
          const maxW = toks.length > 8 && norm[i].length >= 32 ? 4 : 32;
          for (let w = 1; w <= maxW && i + w <= toks.length; w++) {
            joined += norm[i + w - 1];
            if (joined.length > 1024) break; // shard secret ceiling; crowd joins stay bounded
            if (/^\d+$/.test(joined) && joined.length > 32) break; // card/account ceiling
            if (w < 2 || joined.length < 16) continue;
            const winNorm = norm.slice(i, i + w);
            // Digit夾片 variants: one digit interleaved at each
            // shard edge, or standalone digit leaves between shards.
            const digitVarOk = winNorm.length <= 16 && winNorm.every((x) => x.length <= 32);
            const variants = digitVarOk ? [joined,
              winNorm.map((x) => x.replace(/^\d/, "")).join(""),
              winNorm.map((x) => x.replace(/\d$/, "")).join(""),
              winNorm.filter((x) => !/^\d{1,8}$/.test(x)).join(""),
              winNorm.map((x) => x.slice(1)).join(""),
              winNorm.map((x) => x.slice(0, -1)).join(""),
              winNorm.map((x, ii) => ii === 0 ? x.slice(1) : x).join(""),
              winNorm.map((x, ii) => ii === winNorm.length - 1 ? x.slice(0, -1) : x).join("")] : [joined];
            // JWT payload head + base64url signature fragments:
            // the joined form has no dots, so no pattern fires —
            // but a decode-validated payload beside sig-shaped
            // token leaves is one split credential.
            const hit = (headJwt && winNorm.slice(1).every((x) => /^[A-Za-z0-9_-]{8,}$/.test(x)))
              || variants.some((v) => v.length >= 16
              && ((/^\d+$/.test(v) && v.length >= 13 && v.length <= 19 && luhnOk(v))
                || scanString(v)
                || (v.length <= 256 && joinScanBudget > 0 && /^(sk-|sk_|AKIA|ASIA|ghp_|github_pat_|xox[baprs]-|eyJ|AIza|glpat-|npm_|pypi-|hf_|-----)/.test(v)
                    && (joinScanBudget--, scanPayload(v)))));
            if (hit) best = w;
          }
          if (best >= 2) for (let j = i; j < i + best; j++) mark.add(toks[j][1]);
        }
      }
      if (mark.size) {
        const paths = new Set([...mark].map((j) => leaves[j][1].join(".")));
        const scrubAdj = (o, path, d) => {
          if (typeof o === "string") return paths.has(path.join(".")) ? "[REDACTED]" : o;
          if (d > 12 || !o || typeof o !== "object" || o instanceof Date) return o;
          if (Array.isArray(o)) return o.map((x, i) => scrubAdj(x, [...path, i], d + 1));
          return Object.fromEntries(Object.entries(o).map(([k, x], i) => [k, scrubAdj(x, [...path, i], d + 1)]));
        };
        out = scrubAdj(out, [], 0);
      }
    } catch { /* exit scan below still guards */ }
  }
  if (out === null || out === undefined || typeof out === "number" || typeof out === "boolean") return out;
  // Exit-boundary invariant: if the detector still sees a secret in the
  // redacted output (encoded / split-across-fields forms the per-string
  // pass cannot rewrite), drop the whole value rather than leak a
  // recoverable representation.
  if (depth === 0) { try {
    // Round-59: labelled hex split — the labelled shard redacts
    // per-leaf but the unlabelled tail shard ("part 2: <32hex>")
    // survived the exit scan. When the original is a labelled hex
    // split, scrub every >=16 hex token in the output leaves.
    {
      const origStrings = [];
      const collectStr = (v, d = 0) => {
        if (origStrings.length > 512 || d > 40) return;
        if (typeof v === "string") { origStrings.push(v); return; }
        if (v && typeof v === "object" && !(v instanceof Date))
          for (const [k, x] of Object.entries(v)) { origStrings.push(k); collectStr(x, d + 1); }
      };
      collectStr(value);
      // Round-60/61 numeric card split: blank-all below preserves
      // numbers, so the groups leaked even when the exit scan
      // fired. Scrub group-shaped numeric/digit-string leaves and
      // rename digit-group keys (round-61 key-spelled groups).
      if (numericCardSplit(value)) {
        const scrubGroups = (v, d = 0) =>
          (typeof v === "number" && Number.isInteger(v) && Math.abs(v) < 1e15)
            || (typeof v === "string" && /^\d{1,15}$/.test(v.trim())) ? "[REDACTED]"
          : d > 40 || !v || typeof v !== "object" || v instanceof Date ? v
          : Array.isArray(v) ? v.map((x) => scrubGroups(x, d + 1))
          : Object.fromEntries(Object.entries(v).map(([k, x], i) =>
              [/^\d{1,15}$/.test(k.trim()) ? "[REDACTED:key" + i + "]" : k, scrubGroups(x, d + 1)]));
        out = scrubGroups(out);
      }
      if (labelledHexSplit(origStrings)) {
        const scrubHex = (v, d = 0) => typeof v === "string"
            ? v.replace(/(?<![0-9a-fA-F])[0-9a-fA-F]{9,}(?![0-9a-fA-F])/g, "[REDACTED]")
                .replace(/(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}[:\-_ .\/|;,\\]){7,}[0-9a-fA-F]{2}(?![0-9a-fA-F])/g, "[REDACTED]")
                .replace(/(?<![0-9a-fA-F])(?:[0-9a-fA-F]{4}[\-_ .\/|;,\\]){3,}[0-9a-fA-F]{4}(?![0-9a-fA-F])/g, "[REDACTED]")
          : d > 12 || !v || typeof v !== "object" || v instanceof Date ? v
          : Array.isArray(v) ? v.map((x) => scrubHex(x, d + 1))
          : Object.fromEntries(Object.entries(v).map(([k, x]) => [k, scrubHex(x, d + 1)]));
        out = scrubHex(out);
      }
    }
    let hexLeaves = 0;
    const countHex = (v, d = 0) => { if (v instanceof Date) return; if (typeof v === "string" && /^[0-9a-f]{4,64}$/.test(v) && v.length % 2 === 0) hexLeaves += v.length >= 64 ? 1 : 0.5;
      else if (v && typeof v === "object" && d <= 12) for (const [k, x] of Object.entries(v))
        if (!["hash","prevHash","actionDigest","snapshotDigest","head","headMac"].includes(k)) countHex(x, d + 1); };
    countHex(out);
    // Hash-key leaves are pruned from the exit scan (audit chain), so
    // a secret hex-split across hash/prevHash survived redact whole.
    // Decode the hash leaves (singly and concatenated): only a real
    // secret decode scrubs them; legit chain hashes decode to garbage.
    { const hashLeaves = [];
      const HASH_KEYS = ["hash","prevHash","actionDigest","snapshotDigest","head","headMac","digest","checksum"];
      const collectHash = (v, d = 0, key = "") => { if (v instanceof Date) return;
        if (typeof v === "string" && /^[0-9a-fA-F]{64}$/.test(v)
            && HASH_KEYS.includes(key)) hashLeaves.push(v);
        else if (v && typeof v === "object" && d <= 12)
          for (const [k, x] of Object.entries(v)) collectHash(x, d + 1, Array.isArray(v) ? key : k); };
      collectHash(out);
      if (hashLeaves.length) {
        // Encoded inner layer (round35): hex(b64(AKIA...)) decodes to
        // an encoded secret scanString alone misses; judge the decode
        // with the full payload scanner. Legit chain hashes decode to
        // garbage and stay.
        const decodes = [...hashLeaves, hashLeaves.join("")].map((h) => Buffer.from(h, "hex").toString("utf8"));
        if (decodes.some((d) => scanString(d) || scanPayload(d))) {
          const scrubHash = (v, d = 0, key = "") => typeof v === "string" && /^[0-9a-fA-F]{64}$/.test(v)
              && HASH_KEYS.includes(key) ? "[REDACTED]"
            : d > 12 || !v || typeof v !== "object" || v instanceof Date ? v
            : Array.isArray(v) ? v.map((x) => scrubHash(x, d + 1, key))
            : Object.fromEntries(Object.entries(v).map(([k, x]) => [k, scrubHash(x, d + 1, k)]));
          return scrubHash(out);
        }
      } }
    { // Hex-split secret across >=2 leaves (round 31: three shards
      // left the tail shard in the output): if the concatenated hex
      // decodes to a secret, scrub every contributing leaf by path.
      const hexPaths = [];
      const collectHex = (v, d = 0, path = []) => {
        if (d > 12 || v instanceof Date) return;
        if (typeof v === "string" && /^[0-9a-fA-F]{8,128}$/.test(v) && v.length % 2 === 0)
          hexPaths.push([path, v]);
        else if (v && typeof v === "object")
          for (const [k, x] of Object.entries(v)) collectHex(x, d + 1, [...path, k]);
      };
      collectHex(value);
      if (hexPaths.length >= 2) {
        const joinedHex = hexPaths.map(([, h]) => h).join("");
        let dec = ""; try { dec = Buffer.from(joinedHex, "hex").toString("utf8"); } catch {}
        if (dec && scanString(dec)) {
          const scrubPaths = (v, d = 0, path = []) => {
            if (hexPaths.some(([p]) => p.length === path.length && p.every((x, i) => x === path[i])))
              return "[REDACTED]";
            if (d > 12 || !v || typeof v !== "object" || v instanceof Date) return v;
            if (Array.isArray(v)) return v.map((x, i) => scrubPaths(x, d + 1, [...path, String(i)]));
            return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, scrubPaths(x, d + 1, [...path, k])]));
          };
          out = scrubPaths(out); // continue to exit scan below
        }
      }
    }
    { // r47 C3: redacted key shard + token value tail in same entry
      const scrubKeyTail = (v, d = 0) => {
        if (d > 12 || !v || typeof v !== "object" || v instanceof Date) return v;
        if (Array.isArray(v)) return v.map((x) => scrubKeyTail(x, d + 1));
        return Object.fromEntries(Object.entries(v).map(([k, x]) =>
          [k, k === "[REDACTED]" && typeof x === "string" && /^[A-Za-z0-9_+/=-]{8,}$/.test(x.trim())
            ? "[REDACTED]" : scrubKeyTail(x, d + 1)]));
      };
      out = scrubKeyTail(out);
      // Round-58: key head shard redacted but the tail sat in a
      // SIBLING field ({text: tail, params: {"[REDACTED]": "v"}})
      // and leaked verbatim — the exit scan sees only the tail,
      // which alone is not secret-shaped. A redacted key means
      // secret material was in a key; token-shaped leaves in the
      // same object are its likely tail and scrub too. Prose,
      // hash-chain leaves and verdict enums are preserved.
      // Gated key-shard shape (same gate as scanPayloadSnap r58):
      // anchor/digit/mixed-case+digit token keys that are not known
      // schema fields. Benign camelCase id keys match the shape, so
      // renaming/scrubbing additionally requires the ORIGINAL object
      // to scan secret-shaped (or a key already redacted upstream).
      const gatedKey = (k) => k.length >= 4 && k.length <= 64
        && !KNOWN_FIELDS.has(k.toLowerCase().replace(/[^a-z0-9]/g, ""))
        && (/^(sk-|sk_|AKIA|ASIA|ghp_|github_pat_|xox[baprs]-|eyJ|AIza|glpat-|npm_|pypi-|hf_)/.test(k)
            || /^\d{6,19}$/.test(k)
            || (k.length >= 8 && /\d/.test(k) && /[a-z]/.test(k) && /[A-Z]/.test(k)));
      let hasRedactedKey = false, hasGatedKey = false;
      { const stack = [out];
        while (stack.length && !hasRedactedKey) { const v = stack.pop();
          if (v && typeof v === "object" && !(v instanceof Date)) {
            if (!Array.isArray(v) && Object.keys(v).some((k) => k.startsWith("[REDACTED") || k.toLowerCase() === "<redacted>")) hasRedactedKey = true;
            else for (const x of Object.values(v)) stack.push(x);
          } } }
      if (value && typeof value === "object") {
        const stack = [value];
        while (stack.length && !hasGatedKey) { const v = stack.pop();
          if (v && typeof v === "object" && !(v instanceof Date)) {
            if (!Array.isArray(v) && Object.keys(v).some(gatedKey)) hasGatedKey = true;
            else for (const x of Object.values(v)) stack.push(x);
          } }
      }
      let origSecret = hasRedactedKey;
      if (!origSecret && hasGatedKey) { try { origSecret = scanPayload(value); } catch { origSecret = true; } }
      if (origSecret) {
        const HASH_KEYS2 = ["hash","prevHash","actionDigest","snapshotDigest","head","headMac","digest","checksum"];
        const scrubTails = (v, d = 0, key = "") => {
          if (typeof v === "string")
            return !HASH_KEYS2.includes(key) && key !== "decision" && key !== "codes"
              && /^[A-Za-z0-9_+/=-]{8,}$/.test(v.trim()) ? "[REDACTED]" : v;
          if (d > 12 || !v || typeof v !== "object" || v instanceof Date) return v;
          if (Array.isArray(v)) return v.map((x) => scrubTails(x, d + 1, key));
          // Rename every token-shaped non-schema key, not only gated
          // ones: b64 key pieces (r25B-2) are 8-char fragments, some
          // lowercase/no-digit, and renaming only gated keys made the
          // exit scan pass with the remaining pieces verbatim.
          return Object.fromEntries(Object.entries(v).map(([k, x], i) =>
            [(gatedKey(k) || (k.length >= 4 && /^[A-Za-z0-9_+/=-]{4,}$/.test(k)
              && !KNOWN_FIELDS.has(k.toLowerCase().replace(/[^a-z0-9]/g, ""))))
              ? `[REDACTED:key${i}]` : k, scrubTails(x, d + 1, k)]));
        };
        out = scrubTails(out);
      }
    }
    const prune = (v, d = 0, key = "") => typeof v === "string" && /^[0-9a-f]{64}$/.test(v)
        && ["hash","prevHash","actionDigest","snapshotDigest","head","headMac"].includes(key) ? ""
      : d > 12 || !v || typeof v !== "object" || v instanceof Date ? v
      : Array.isArray(v) ? v.map((x) => prune(x, d + 1, key))
      : Object.fromEntries(Object.entries(v).filter(([k, x]) => !isSensitiveKey(k, x)).map(([k, x]) => [k, prune(x, d + 1, k)]));
    // Round-61 deep-nesting partial leak: a phrase spelled as keys
    // nested past redactInner's depth cut left its first words as
    // keys in `out`, but the exit scan below saw only that prefix
    // (not phrase-shaped) and returned it. A depth/budget cut
    // marker in the output plus a secret-shaped original means the
    // surviving prefix is secret material: blank, don't scrub.
    let deepPartial = false;
    { const stack = [out]; let n = 0, marker = false;
      while (stack.length && n++ < 8192 && !marker) { const x = stack.pop();
        if (typeof x === "string") { if (x === "[REDACTED:depth]" || x === "[REDACTED:budget]") marker = true; }
        else if (x && typeof x === "object" && !(x instanceof Date))
          for (const y of Object.values(x)) stack.push(y); }
      if (marker) { try { deepPartial = scanPayload(value); } catch { deepPartial = true; } } }
    if (deepPartial || scanPayload(prune(out))) {
      // Structure-preserving scrub: replacing a verdict/audit object
      // with the string "[REDACTED]" broke gate()'s return type, the
      // CLI exit code (fail-open 0) and the audit chain's own verify
      // (reasons must stay an array). Replace only offending leaves.
      // Leaf cache + short-identifier prescreen: key-dense benign
      // objects (6000 fieldnameN/valueN leaves) otherwise pay a full
      // scanPayload per leaf. A short plain identifier cannot by itself
      // be a secret pattern/encoded layer; the final whole-output scan
      // below still blanks everything if split residue remains.
      const leafCache = new Map();
      let leafCount = 0;
      { const stack = [out];
        while (stack.length && leafCount <= 64) { const x = stack.pop();
          if (typeof x === "string") leafCount++;
          else if (x && typeof x === "object" && !(x instanceof Date))
            for (const y of Object.values(x)) stack.push(y); } }
      const leafOffends = (v) => {
        if (v.length < 16 && /^[A-Za-z][A-Za-z0-9_-]*$/.test(v)) return false;
        // Anchor-shaped leaf (JWT eyJ..., sk-...): offends without a
        // full per-leaf decode closure (jwt-like-16 redact cliff).
        if (STRONG_PREFIX_RE.test(v) || /^eyJ[A-Za-z0-9_-]{20,}/.test(v.trim())) return true;
        if (scanString(v)) return true;
        // Many-leaf exit scrub: per-leaf full scans are the 512-field
        // cliff. Prescreened leaves are still protected by the final
        // whole-output scan + blank-all residue path below.
        if (leafCount > 64 && v.length <= 512 && !ANCHOR_RE.test(v)
            && !/[:=@]/.test(v) && !/\d{13,}/.test(v)) return false;
        if (/^[0-9a-fA-F]{8,128}$/.test(v) && v.length % 2 === 0) {
          try { const d = Buffer.from(v, "hex").toString("utf8");
            if (!ANCHOR_RE.test(d) && !scanString(d)) return false; } catch {}
        }
        let hit = leafCache.get(v);
        if (hit === undefined) {
          hit = scanPayload({ x: v });
          if (leafCache.size < 8192) leafCache.set(v, hit);
        }
        return hit;
      };
      const scrub = (v, d = 0, key = "") => {
        if (typeof v === "string")
          return (key === "decision" && ["allow","require_approval","deny"].includes(v))
            || (key === "codes" && /^[A-Z][A-Z0-9_]{1,40}$/.test(v)) ? v // r50 enum
            : leafOffends(v) ? "[REDACTED]" : v;
        if (d > 12 || !v || typeof v !== "object" || v instanceof Date) return v;
        if (Array.isArray(v)) return v.map((x) => scrub(x, d + 1, key));
        return Object.fromEntries(Object.entries(v).map(([k, x]) =>
          [leafOffends(k) ? "[REDACTED]" : k, scrub(x, d + 1, k)]));
      };
      const scrubbed = scrub(out);
      if (!deepPartial && !scanPayload(prune(scrubbed))) return scrubbed;
      // Split-across-fields residue no leaf owns: keep the container
      // shape, blank every string leaf.
      // Round-50: blank-all must preserve the verdict ENUM, not just
      // its key. A split-secret residue scan over {decision,codes,
      // snapshotDigest,hash} blanked decision to "[REDACTED]" on
      // ~3% of spend-velocity holds (hash-dependent), and the CLI
      // counted only deny/hold toward its exit code — a held action
      // exited 0. Enum values under decision/codes are not secret
      // material; everything else still blanks.
      const blank = (v, d = 0, key = "") => typeof v === "string"
          ? (key === "decision" && ["allow","require_approval","deny"].includes(v) ? v
            : key === "codes" && /^[A-Z][A-Z0-9_]{1,40}$/.test(v) ? v : "[REDACTED]")
        : d > 12 || !v || typeof v !== "object" || v instanceof Date ? v
        : Array.isArray(v) && v.length >= 64 && v.every((x) => typeof x === "boolean" || x === 0 || x === 1) ? "[REDACTED]" // bool/0-1 bit carrier
        : Array.isArray(v) && v.length >= 8 && v.every((x) => Number.isInteger(x) && x >= 0 && x <= 65535) ? "[REDACTED]" // char-code carrier
        : Array.isArray(v) ? v.map((x) => blank(x, d + 1, key))
        : Object.fromEntries(Object.entries(v).map(([k, x], i) =>
          [["decision","reasons","codes","type","seq","hash","prevHash","ts"].includes(k) ? k : "[REDACTED:key" + i + "]", blank(x, d + 1, k)]));
      return (out && typeof out === "object") ? blank(out) : "[REDACTED]";
    }
  } catch { return "[REDACTED:error]"; } }
  return out;
}
function redactInner(value, depth = 0, seen = new WeakSet(), key = null, budget = { n: 0, chars: 0, memo: new WeakMap() }) {
  try {
    if (Array.isArray(value) && budget.memo) {
      const hit = budget.memo.get(value)?.get(key ?? "");
      if (hit !== undefined) return hit;
    }
    if (++budget.n > 6000) return "[REDACTED:budget]"; // redaction budget: truncating is the safe direction
    if (depth > 12) return "[REDACTED:depth]";
    if (typeof value === "string") {
      budget.chars += value.length;
      if (budget.chars > 262_144) return "[REDACTED:oversized]"; // cumulative scan budget (P4)
      return redactString(value);
    }
    if (typeof value === "bigint") return "[REDACTED:bigint]";
    if (typeof value === "number") return Number.isInteger(value) && Math.abs(value) >= 1e12 && !benignBigNumberKey(key, value) ? "[REDACTED]" : value;
    if (value && ArrayBuffer.isView(value)) return "[REDACTED:binary]";
    if (value instanceof ArrayBuffer) return "[REDACTED:binary]";
    if (value instanceof Date)
      return (Object.getOwnPropertyNames(value).length || Object.getOwnPropertySymbols(value).length)
        ? "[REDACTED:date]" : new Date(value.getTime()); // own props could hide a secret; a clean Date is a timestamp, not a secret
    if (value instanceof String) return redactString(String(value));
    if (value instanceof Number || value instanceof Boolean) return "[REDACTED:type]";
    if (typeof value === "function" || typeof value === "symbol") return "[REDACTED:type]";
    if (Array.isArray(value)) {
      // Round-43: shared DAG subtrees redact once per (identity,key);
      // re-walking + byte-table scan per site was exponential CPU.
      budget.memo ??= new WeakMap();
      const memoHit = budget.memo.get(value)?.get(key ?? "");
      if (memoHit !== undefined) return memoHit;
      const memoize = (r) => { let m = budget.memo.get(value);
        if (!m) { m = new Map(); budget.memo.set(value, m); } m.set(key ?? "", r); return r; };
      if (value.length > 10000) return memoize("[REDACTED:oversized]"); // wide/sparse array DoS
      const flatRaw = value.flat(4);
      const flat = flatRaw.map((x) => typeof x !== "number" ? NaN
        : x >= 0x8000 && x <= 0x80ff ? x - 0x8000 : x < 0 && x >= -256 ? x + 256 : Math.floor(x));
      const byteTable = flat.length >= 8 && flat.length <= 65536
        && flat.every((x) => Number.isInteger(x) && x >= 0 && x <= 255) ? flat : value;
      if (byteTable.length >= 8 && byteTable.length <= 65536
          && byteTable.every((x) => Number.isInteger(x) && x >= 0 && x <= 65535)) {
        const value = byteTable;
        // Decoded text gets the SAME loose+transform scan as a string field.
        for (let off = 0; off < value.length; off += 4096) {
          const chunk = value.slice(Math.max(0, off - 512), off + 4096);
          if (chunk.length >= 64 && new Set(chunk).size <= 20) continue; // round43 periodic byte table: no secret entropy, deep scan burned 5s
          const asBytes = chunk.every((x) => x <= 255) ? Buffer.from(chunk).toString("utf8") : "";
          let asChars = ""; for (let i = 0; i < chunk.length; i += 1024) asChars += String.fromCharCode(...chunk.slice(i, i + 1024));
          const shifted = [(x) => x - 1, (x) => x ^ 1, (x) => x - 2, (x) => x ^ 2, (x) => x ^ 0x20].map((fn) => {
            const codes = chunk.map(fn);
            return codes.every((x) => x >= 0 && x <= 65535)
              ? codes.map((x) => String.fromCharCode(x)).join("") : ""; });
          if ((asBytes && scanPayload(asBytes)) || scanPayload(asChars)
              || shifted.some((d) => d && scanPayload(d))) return memoize("[REDACTED]");
        }
      }
      if (seen.has(value)) return "[REDACTED:circular]";
      if (Object.keys(value).some((k) => !/^(0|[1-9]\d*)$/.test(k) || Number(k) >= value.length)) return "[REDACTED:type]";
      seen.add(value); // path set: shared (DAG) refs redact fully at each site; only true cycles are circular
      try {
        const arr = [];
        for (let i = 0; i < value.length; i++) { try { arr.push(redactInner(value[i], depth + 1, seen, key, budget)); } catch { arr.push("[REDACTED:error]"); } }
        return memoize(arr);
      } finally { seen.delete(value); }
    }
    if (value && typeof value === "object") {
      if (seen.has(value)) return "[REDACTED:circular]";
      seen.add(value);
      try {
        const out = {};
        for (const k of Object.keys(value)) {
          if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
          budget.chars += k.length;
          if (budget.chars > 262_144) return "[REDACTED:oversized]";
          let rk;
          if (k.length > 256) rk = redactString(k.slice(0, 256)) + "[REDACTED:longkey]";
          else {
            rk = _redactKeyCache.get(k);
            if (rk === undefined) { rk = redactString(k);
              // Sensitive key NAME carrying the secret itself
              // (password_sk-..., token_<hex>, round35): the exit
              // prune drops sensitive entries before scanning, so
              // the key leaked verbatim. A long digit-bearing tail
              // after a sensitive label is the secret, not a field
              // name (password_hash/token_count stay).
              if (rk === k && k.length >= 20) {
                const km = k.match(/^([A-Za-z][A-Za-z0-9]*[_\-:.=])(.+)$/);
                const tail = km ? km[2] : "";
                if (km && isSensitiveKey(km[1].replace(/[_\-:.=]+$/, ""), "x")
                    && tail.length >= 12 && /\d/.test(tail) && /[A-Za-z]/.test(tail)
                    && !/^(hash|count|id|type|status|policy|question|hint|length|expiry|expires|created|updated|changed|reset|recovery|strength|rules?|format|field|name|label|input|required|visible|masked|confirmation|confirm|current|new|old|previous|temporary|temp|one|two|three|four|five|six|seven|eight|nine|ten|\d+)$/i.test(tail))
                  rk = km[1] + "[REDACTED]";
                else if (/^[0-9a-fA-F]{32,}$/.test(k) || ANCHOR_RE.test(k)) rk = "[REDACTED]";
              }
              if (_redactKeyCache.size > 8192) _redactKeyCache.clear();
              _redactKeyCache.set(k, rk); }
          }
          let v;
          try { v = value[k]; } catch { out[rk] = "[REDACTED:error]"; continue; }
          out[rk] = isSensitiveKey(k, v) ? "[REDACTED]" : redactInner(v, depth + 1, seen, k, budget);
        }
        return out;
      } finally { seen.delete(value); }
    }
    return value;
  } catch {
    return "[REDACTED:error]";
  }
}
// Anchor registry (round 28): every vendor prefix in SECRET_PATTERNS,
// enumerated once. Caesar / affine / XOR / Vigenere / revEachN candidate
// generation and exactStrongBody acceptance all derive from this list —
// previously each transform carried its own small anchor subset, so a
// Caesar/XOR/affine hf_/github_pat_/AIza/rk_live_/SG./dop_v1_/tvly-/
// AKID/JWT/AGE token scanned clean while the plain form held.
const VENDOR_ANCHORS = ["sk-","ghp_","gho_","ghu_","ghs_","ghr_","glpat-",
  "xoxb-","xoxa-","xoxp-","xoxr-","xoxs-","xoxe-","hooks.slack.com/services/",
  "discord.com/api/webhooks/","AIza","ya29.","npm_","pypi-","dop_v1_",
  "shpat_","shpss_","shppa_","shpca_","SG.","xai-","sk_live_","sk_test_",
  "rk_live_","rk_test_","whsec_","github_pat_","lin_api_","ntn_","hvs.",
  "AGE-SECRET-KEY-1","xprv","gsk_","r8_","hf_","pplx-","tgp_v1_","key-",
  "AccountKey=","SharedAccessKey=","sbp_","sb_secret_","cfat_","cfut_",
  "ATATT3xFfGF0","ATCTT3xFfGN0","secret_","sq0atp-","sq0csp-","GOCSPX-",
  "dp.st.","dp.sa.","dp.ct.","dp.scim.","dp.audit.","dp.config.","sntrys_",
  "NRAL-","NRAK-","glsa_","PMAK-","figd_","CFPAT-","pcsk_","lsv2_pt_",
  "lsv2_sk_","tvly-","fc-","e2b_","ak-","rpa_","nfp_","LTAI","AKID","AKLT",
  "re_","fw_","csk-","dckr_pat_","pscale_tkn_","pscale_pw_","ck_","cs_",
  "ops_eyJ","sgp_","polar_oat_","pdl_live_apikey_","as-","ABSK",
  "PuTTY-User-Key-File-","django-insecure-","phc_","sdk-","sub-c-","fo1_","pa-","bc1","xpub","ypub","zpub","eyJ","AKIA","ASIA",
  "ABIA","ACCA","1//"];
const LABEL_ANCHORS = ["password","passwd","secret","credential","api_key",
  "api-key","access_token","authorization","Bearer ","Basic ","-----BEGIN",
  "token","cookie","session","otp","cvv","mnemonic","seed phrase",
  "recovery phrase"];
const _escRe = (x) => x.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const _anchorAlt = [...VENDOR_ANCHORS, ...LABEL_ANCHORS]
  .sort((a, b) => b.length - a.length).map(_escRe).join("|");
const ANCHOR_RE = new RegExp("(?:" + _anchorAlt + ")", "i");
const ANCHOR_RE_G = new RegExp("(?:" + _anchorAlt + ")", "gi");
const ANCHOR_PREFIX_RE = new RegExp("^(?:" + _anchorAlt + ")");
const STRONG_PREFIX_RE = new RegExp("(?:" + _anchorAlt + ")[A-Za-z0-9._~+/=-]{12,}");
const STRONG_PREFIX_BOUND_RE = new RegExp("(?<![A-Za-z0-9])(?:" + _anchorAlt + ")[A-Za-z0-9._~+/=-]{12,}");
const _anchorAltNoEyJ = [...VENDOR_ANCHORS.filter((a) => a !== "eyJ"), ...LABEL_ANCHORS]
  .sort((a, b) => b.length - a.length).map(_escRe).join("|");
const STRONG_PREFIX_NOEYJ_RE = new RegExp("(?<![A-Za-z0-9])(?:" + _anchorAltNoEyJ + ")[A-Za-z0-9._~+/=-]{12,}");
const EXACT_STRONG_RE = new RegExp("^(?:"
  + [...VENDOR_ANCHORS].sort((a, b) => b.length - a.length).map(_escRe).join("|")
  + "|Bearer\\s+)([A-Za-z0-9._~+/=-]{12,})$");
const _AFFINE_ANCHOR_SRC = [...VENDOR_ANCHORS, "Bearer", "password", "secret", "api_key", "api-key", "credential", "-----BEGIN"];
const _b32AnchorForm = (a) => { const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0, val = 0, out = "";
  for (const b of Buffer.from(a)) { val = (val << 8) | b; bits += 8;
    while (bits >= 5) { out += A[(val >>> (bits - 5)) & 31]; bits -= 5; } }
  return out; }; // only fully-determined chars (sk- -> ONVS2)
const AFFINE_PATTERNS_ALL = [...new Set(_AFFINE_ANCHOR_SRC.flatMap((a) => {
  const b64len = Math.floor(a.length / 3) * 4; // only full 3-byte groups are body-independent
  const innerB64 = b64len >= 4 ? Buffer.from(a).toString("base64").slice(0, b64len) : "";
  const dblLen = Math.floor(innerB64.length / 3) * 4; // affine(b64(b64(secret))) outer anchor form
  return [a, Buffer.from(a).toString("hex"), _b32AnchorForm(a), _b32AnchorForm(a).toLowerCase(),
    ...(innerB64 ? [innerB64] : []),
    ...(dblLen >= 4 ? [Buffer.from(innerB64).toString("base64").slice(0, dblLen)] : [])];
}))].sort((x, y) => y.length - x.length);
const HEX_ANCHORS_ALL = [...new Set([..._AFFINE_ANCHOR_SRC,
  // BIP32 extended-key fixed prefixes: hex(xprv) is all digits, so the
  // 4-char anchor derives no Vigenere key residue; the canonical
  // master-key prefix carries hex letters and constrains the key.
  "xprv9s21ZrQH143K3", "xpub661MyMwAqRbcFtXg", "ypub6BosfCnifzxcFwrS", "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs"]
  .map((a) => Buffer.from(a).toString("hex")))]
  .sort((x, y) => y.length - x.length);
// Round-63 perf: hex-Vigenere solver digit positions precompiled.
// In modes != 2 a pattern digit must match the token digit exactly,
// so checking digit positions first (a conjunction reorder —
// verdict-identical) kills most pattern/offset pairs on benign hex
// tokens (a 50-field MD5 manifest scanned in ~2.6-3.7s, near the 5s
// budget, mostly inside this solver). OPTS36 was also rebuilt per
// token; it is a constant table.
const HEX_ANCHORS_DIGITS = HEX_ANCHORS_ALL.map((pat) => {
  const digits = [];
  for (let i = 0; i < pat.length; i++) if (/[0-9]/.test(pat[i])) digits.push([i, pat[i]]);
  return digits;
});
const OPTS36 = Array.from({ length: 36 }, (_, cv) => Array.from({ length: 16 }, (_, p) => (cv - p + 36) % 36));
// Compiled affine anchor patterns: non-letter positions checked first
// (punctuation signature kills most pattern/offset pairs on garbage
// tokens), letter pairs precomputed for (a,b) derivation.
const AFFINE_PATTERNS_COMPILED = AFFINE_PATTERNS_ALL.map((pat) => {
  const nonletters = [], letters = [];
  for (let i = 0; i < pat.length; i++) {
    const pc = pat[i];
    if (/[a-zA-Z]/.test(pc)) letters.push([i, pc.toLowerCase().charCodeAt(0) - 97, pc <= "Z"]);
    else nonletters.push([i, pc]);
  }
  return { pat, nonletters, letters };
});
// Index by first non-letter (pos:char): a pattern whose first
// punctuation does not match the token at that offset cannot match,
// so garbage tokens skip most of the registry per offset.
const AFFINE_PATTERNS_NO_NONLETTER = AFFINE_PATTERNS_COMPILED.filter((x) => !x.nonletters.length); // short anchors kept: acceptance length gates (xprv/AKIA/AIza/eyJ) block manufacture
const AFFINE_PATTERNS_NO_NONLETTER_LONG = AFFINE_PATTERNS_NO_NONLETTER.filter((x) => x.pat.length >= 7);
const AFFINE_PATTERNS_NO_NONLETTER_SHORT = AFFINE_PATTERNS_NO_NONLETTER.filter((x) => x.pat.length < 7);
const _AFFINE_B32_FORMS = new Set(_AFFINE_ANCHOR_SRC.flatMap((a) => [_b32AnchorForm(a), _b32AnchorForm(a).toLowerCase()]));
const AFFINE_B32_PATTERNS = AFFINE_PATTERNS_COMPILED.filter((x) => _AFFINE_B32_FORMS.has(x.pat) && x.pat.length >= 4);
// Partial-byte charset pruning table for base32 DFS: mask -> set of
// masked allowed byte values (token charset), precomputed once.
const B32_ALLOWED_MASK_SETS = (() => {
  const allowed = [...Buffer.from("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~+/=:@ ")];
  return Array.from({ length: 256 }, (_, mask) => new Set(allowed.map((b) => b & mask)));
})();
const AFFINE_PATTERNS_BY_FIRST_NONLETTER = new Map();
for (const x of AFFINE_PATTERNS_COMPILED) {
  if (!x.nonletters.length) continue;
  const [pos, ch] = x.nonletters[0], key = pos + ":" + ch;
  if (!AFFINE_PATTERNS_BY_FIRST_NONLETTER.has(key)) AFFINE_PATTERNS_BY_FIRST_NONLETTER.set(key, []);
  AFFINE_PATTERNS_BY_FIRST_NONLETTER.get(key).push(x);
}
// Caesar anchor shifts: one regex scan finds every shift whose shifted
// anchor appears in the lowercased string (was 24 shifts x 14 anchors x
// includes() full scans per token — the 512-token crowding cliff).
const CAESAR_ANCHORS = [...new Set([...VENDOR_ANCHORS, ...LABEL_ANCHORS, "xox"]
  .map((a) => a.toLowerCase()).filter((a) => /[a-z]/.test(a) && a.length >= 3))];
const _caesarShiftStr = (x, shift) => x.replace(/[a-z]/g, (c) => String.fromCharCode(97 + (c.charCodeAt(0) - 97 + shift) % 26));
const CAESAR_ANCHOR_SHIFT_RE = new RegExp(
  Array.from({ length: 25 }, (_, i) => i + 1)
    .map((shift) => "(" + CAESAR_ANCHORS.map((a) => _escRe(_caesarShiftStr(a, 26 - shift))).join("|") + ")")
    .join("|"), "g");
// Caesar(layer(secret)) glued-prefix derivation: b64/hex/b32 anchor
// forms shifted by every Caesar shift; a match at offset <=17 makes
// that decode shift viable past the long-token prescreen.
const _CAESAR_LAYER_FORMS = [...new Set(_AFFINE_ANCHOR_SRC.flatMap((a) => {
  const b64len = Math.floor(a.length / 3) * 4;
  return [Buffer.from(a).toString("hex"), _b32AnchorForm(a),
    ...(b64len >= 4 ? [Buffer.from(a).toString("base64").slice(0, b64len)] : [])];
}).map((x) => x.toLowerCase()).filter((x) => x.length >= 4 && /[a-z]/.test(x)))];
const CAESAR_LAYER_SHIFT_RE = new RegExp(
  Array.from({ length: 25 }, (_, i) => i + 1)
    .map((shift) => "(" + _CAESAR_LAYER_FORMS.map((a) => _escRe(_caesarShiftStr(a, 26 - shift))).join("|") + ")")
    .join("|"), "g");
const DECODE_ANCHOR = new RegExp("(?:" + _anchorAlt + "|0x[0-9a-f]{64}|mii[a-z0-9+/=]{24}|\\d{8,10}:|\\d{3}[-. ]\\d{2}[-. ]\\d{4}|[a-z]{2}\\d{2}[a-z0-9]{11,30}|\\d{13,}|\\d[ ._-]\\d|\\+\\d{7,}|[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,63}\\.[A-Za-z]{2,24})", "i");
const ANCHORISH_RE = new RegExp("(?:" + _anchorAlt + "|kata\\s+sandi|kata\\s+laluan)", "i");
const _xorAnchors = [...VENDOR_ANCHORS, "password", "-----BEGIN", "credential", "api_key", "api-key", "Bearer", "secret"];
const PREFIX_ANCHORS = VENDOR_ANCHORS.filter((a) => a.length >= 3 && a.length < 8);
const _ALNUM_CODES = [..."0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"].map((c) => c.charCodeAt(0));
const _TOKEN_CODES = [..._ALNUM_CODES, 95, 45, 46];
const _ALNUM_TABLE = new Uint8Array(256), _TOKEN_TABLE = new Uint8Array(256);
for (const c of _ALNUM_CODES) { _ALNUM_TABLE[c] = 1; _TOKEN_TABLE[c] = 1; }
for (const c of [95, 45, 46]) _TOKEN_TABLE[c] = 1;
const _PREFIX_ANCHORS_BY_KEYLEN = Array.from({ length: 9 }, (_, k) =>
  PREFIX_ANCHORS.filter((a) => a.length < k).map((a) => [a, [...a].map((c) => c.charCodeAt(0))]));
// Short-XOR anchors grouped by first byte: the first covered-residue
// check (position off+keylen) constrains anchor[0] to
// buf[off]^buf[off+keylen]^tokenChar, so most anchors never enter.
const _PREFIX_ANCHORS_BY_FIRST = _PREFIX_ANCHORS_BY_KEYLEN.map((entries) => {
  const m = new Map();
  for (const e of entries) { const c = e[1][0]; if (!m.has(c)) m.set(c, []); m.get(c).push(e); }
  return m;
});
const _xorDiffMaps = [], _xorExactAnchors = [];
const _xorSingleDiff = new Map();
for (const a of _xorAnchors) {
  if (a.length < 3) continue;
  const key = ((a.charCodeAt(0) ^ a.charCodeAt(1)) << 8) | (a.charCodeAt(0) ^ a.charCodeAt(2));
  if (!_xorSingleDiff.has(key)) _xorSingleDiff.set(key, []);
  _xorSingleDiff.get(key).push(a);
}
for (let k = 0; k <= 8; k++) {
  const m = new Map(), exact = [];
  for (const a of _xorAnchors) {
    if (a.length === k) exact.push(a);
    else if (a.length > k) { const d = a.charCodeAt(0) ^ a.charCodeAt(k);
      if (!m.has(d)) m.set(d, []); m.get(d).push(a); }
  }
  _xorDiffMaps.push(m); _xorExactAnchors.push(exact);
}
// Round-36 sync scan time budget: a single scan/redact must not run
// unbounded on adversarial shapes (b32-32k ~8s, uuid x256 ~6s).
// Past the budget the scan FAILS CLOSED (held / over-redacted),
// never clean. Nested scans share the outermost deadline so
// redact's per-leaf exit scans cannot each spend a fresh budget.
// Boundary: a benign payload whose scan legitimately exceeds the
// budget is held for a human instead of auto-allowed. 5s, not 2.5s:
// a cold-cache benign crowd (32x64 alnum fields, ~2.6s on a shared
// vCPU, ~44ms warm) must stay clean (round34 contract); adversarial
// shapes are still bounded at the budget.
export const SCAN_BUDGET_MS = 5000;
// Round-38 gate total deadline: one ALS-scoped deadline spans
// evaluate + audit append (its redact/scan) + final redact, instead of
// each phase minting a fresh 5s (a crafted action could stack ~3
// budgets). ALS keeps concurrent gate() calls isolated across awaits;
// nesting keeps the EARLIER deadline.
const _deadlineAls = new AsyncLocalStorage();
const _scanDeadlineValue = () => _deadlineAls.getStore() || 0;
export function withScanDeadline(ms, fn) {
  const cur = _scanDeadlineValue();
  const dl = performance.now() + ms;
  return _deadlineAls.run(cur ? Math.min(cur, dl) : dl, fn);
}
const _scanBudgetCheck = () => {
  const dl = _scanDeadlineValue();
  if (dl && performance.now() > dl) {
    const e = new Error("scan time budget exceeded (fail-closed)");
    e.scanBudget = true; throw e;
  }
};
export function scanPayload(action) {
  if (action == null) return true; // misuse fails closed, not "clean"
  try { return scanPayloadSnap(snapshotAction(action)); }
  catch { return true; }
}
// Inner scan over an already-snapshotted action: evaluate() must not
// re-snapshot (and re-walk) a 6000-key action just to scan it.
const _transformCache = new Map(); // pure (str,depth)->candidates; shared across scans
const _bytesTextsCache = new Map(); // pure buffer -> candidate texts; same token decodes recur across sources
let _transformCacheBytes = 0, _bytesTextsCacheBytes = 0; // byte budgets: entry caps alone pin hundreds of MB of long strings
const ENUM_TYPE_VALUES = new Set(["search_web","search","list","get","fetch","read_file","read_page","summarize","translate","calculate","download","http_get","browse","open_url","execute","run","shell","send","post","put","patch","create","update","edit","move","copy","rename","login","logout","pay","charge","refund","cancel","approve","reject","invite","follow","like","comment","share","publish","deploy","restart","shutdown","kill","connect","disconnect"]);
function scanPayloadSnap(snap) {
  if (!_scanDeadlineValue())
    return withScanDeadline(SCAN_BUDGET_MS, () => scanPayloadSnap(snap));
  try {
    const strings = [], valueStrings = [], joinStrings = [], seen = new WeakSet(), keyed = [], pairs = [], allKeys = [], shardJoins = [];
    // Round-36: type-enum values exit joins. {type:"search_web",
    // query:"XKCD1234ABCD5678EFGH"} manufactured a secret anchor by
    // joining the enum with the query token (searched transforms on
    // the concat) - a random order/tracking id held as SECRET.
    // Identity-key values and exact known-action enum values are
    // judged per-field, never as join/shard material.
    const joinExcluded = (key, v) => {
      if (key && ["type","tool","toolname","action","function","operation"].includes(String(key).toLowerCase().replace(/[^a-z]/g, ""))) return true;
      const t = v.trim().toLowerCase();
      return t.length <= 32 && /^[a-z][a-z0-9_-]*$/.test(t)
        && (ENUM_TYPE_VALUES.has(t) || ENUM_TYPE_VALUES.has(t.replace(/\d+$/, ""))
          || ENUM_TYPE_VALUES.has(t.replace(/^[a-z](?=[a-z_])/, "")));
    };
    let xorBudget = 16; // per-scan multi-byte XOR derivation budget: original fields expand before reassembly joins, so a true XOR carrier spends it before join garbage
    // Round-33 prescreen: base32 Vigenere/autokey DFS node budgets are
    // per-SCAN, not per-field — 20 random b32 fields each paying the
    // full 120k/60k node caps was a 20s cliff. A single carrier field
    // still gets the full budget; many-field payloads are bounded
    // (encoded carrier crowded behind many random b32 fields is the
    // documented boundary, like the XOR combo budget).
    const b32SearchBudget = { vig: 120000, ak: 60000 };
    let xorComboBudget = 8192; // per-scan short-prefix combo budget: periodic padding manufactures unbounded combos
    // Round-52 cache poisoning: transforms/bytesToTexts results depend
    // on these per-scan budgets, but were cached module-level as pure.
    // A scan that exhausted a budget cached a truncated candidate set;
    // every later scan of the same carrier then missed the secret
    // (scanPayload true on budget-exceed, then false/allow from cache
    // in 2ms). Only cache results computed with budgets intact.
    const budgetsIntact = () => xorBudget > 0 && xorComboBudget > 0
      && b32SearchBudget.vig > 0 && b32SearchBudget.ak > 0
      && (!_scanDeadlineValue() || performance.now() < _scanDeadlineValue());
    // A budget throw swallowed by an inner catch{} leaves a partial
    // candidate set; returning it lets the frontier conclude "clean".
    // If the deadline passed during computation, fail closed instead.
    const assertNotTruncated = () => { _scanBudgetCheck(); };
    let totalInvisible = 0;
    let sensitiveKey = false, marker = false, totalChars = 0, nodes = 0;
    const keyShardList = [];
    // Round-46 C1: separator-prefixed shards (".OSFOD", " OSFOD",
    // "/AMPLE") and digit夾片 forms join only after normalization —
    // the raw join "AKIAI.OSFOD..." matched no pattern and evaluated
    // allow. Variants are gated on the shard shape so benign crowds
    // pay nothing extra.
    const shardStr = (x) => { const t = x.trim();
      return (/^\d{1,8}$/.test(t) || (t.length >= 4
        && /^[.:/\\\s-]*[A-Za-z0-9_+/=-]{4,}[.:/\\\s-]*$/.test(t)))
        && !/^\d{1,9}\.\d{1,4}$/.test(t); }; // decimal prices are not shards (round37)
    const pushShardJoins = (els) => {
      const norm = els.map((x) => x.trim().replace(/^[.:/\\\s-]+/, "").replace(/[.:/\\\s-]+$/, ""));
      const cand = [els.join(""), [...els].reverse().join("")];
      if (norm.some((x, i) => x !== els[i]))
        cand.push(norm.join(""), [...norm].reverse().join(""));
      const digitVarOk = norm.length <= 16 && norm.every((x) => x.length <= 32);
      if (digitVarOk && norm.every((x) => /^\d/.test(x))) cand.push(norm.map((x) => x.replace(/^\d/, "")).join(""));
      if (digitVarOk && norm.every((x) => /\d$/.test(x))) cand.push(norm.map((x) => x.replace(/\d$/, "")).join(""));
      if (digitVarOk && norm.some((x) => /^\d{1,8}$/.test(x)))
        cand.push(norm.filter((x) => !/^\d{1,8}$/.test(x)).join(""));
      // Round-47 C2: 1-char padding on any shard (x+b64head) — strip
      // one char from each shard head/tail and from outer edges.
      if (norm.length <= 16 && norm.every((x) => x.length >= 5 && x.length <= 128)) {
        cand.push(norm.map((x) => x.slice(1)).join(""), norm.map((x) => x.slice(0, -1)).join(""),
          norm.map((x, i) => i === 0 ? x.slice(1) : x).join(""),
          norm.map((x, i) => i === norm.length - 1 ? x.slice(0, -1) : x).join(""),
          norm.map((x, i) => i === 0 ? x.slice(0, -1) : x).join(""),
          norm.map((x, i) => i === norm.length - 1 ? x.slice(1) : x).join(""));
      }
      for (const c of cand) if (c && shardJoins.length < 96 && !shardJoins.includes(c)) shardJoins.push(c);
    };
    const walk = (v, d, key = null) => {
      _scanBudgetCheck();
      if (marker) return; // budget blown: oversized/key-dense payload is held, not deep-scanned (P2/P4)
      if (++nodes > 10000) { marker = true; return; }
      if (d > MAX_DEPTH) { marker = true; return; }
      if (v === DEPTH_EXCEEDED || v === SNAPSHOT_ERROR || v?.__gatekeeper_oversized_string === true) { marker = true; return; }
      if (typeof v === "string") { totalChars += v.length; if (totalChars > 262_144) { marker = true; return; }
        if (/[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufe00-\ufe0e\u180b-\u180f\u00ad\u034f\u061c\ufff9-\ufffb\u0300-\u0301\u3164\uffa0\ufeff]|\udb40/.test(v)) { let inv = 0;
          for (const ch of v) { const n = ch.codePointAt(0);
            if ((n >= 0x200b && n <= 0x200c) || n === 0x200e || n === 0x200f || (n >= 0x202a && n <= 0x202e)
              || (n >= 0x2060 && n <= 0x206f) || (n >= 0xfe00 && n <= 0xfe0e) || (n >= 0xe0100 && n <= 0xe01ef)
              || n === 0x3164 || n === 0xffa0 || (n >= 0x180b && n <= 0x180f) || n === 0xfeff || n === 0x00ad
              || n === 0x034f || n === 0x061c || (n >= 0xfff9 && n <= 0xfffb) || (n >= 0x0300 && n <= 0x0301)) inv++; }
          totalInvisible += inv;
          if ((inv >= 32 && inv / [...v].length > 0.2) || totalInvisible >= 32) { marker = true; return; } }
        if (/^(\[redacted(?::[a-z]+)?\][\s_-]*)+$/i.test(v) || /^(redacted[\s_-]*)+$/i.test(v)) return; // already-redacted marker (any case, spaced repeat) is not a carrier (round32/33)
        const sv = scrubOrcid(v);
        // Round-37 price-list FP: pure decimal strings ("1.37") are
        // judged per-field only — joining a price list manufactured
        // card/phone digit shapes across fields.
        const decimalPrice = /^\d{1,9}\.\d{1,4}$/.test(sv.trim());
        if (!decimalPrice) strings.push(sv);
        valueStrings.push(sv);
        if (!decimalPrice && !joinExcluded(key, sv)) joinStrings.push(sv);
        if (key && !decimalPrice && !joinExcluded(key, sv)) keyed.push([key, sv]); return; }
      const flatRaw = Array.isArray(v) ? v.flat(4) : v;
      const normByte = (x) => typeof x !== "number" ? NaN
        : x >= 0x8000 && x <= 0x80ff ? x - 0x8000
        : x < 0 && x >= -256 ? x + 256
        : Math.floor(x);
      const flatV = Array.isArray(flatRaw) ? flatRaw.map(normByte) : flatRaw;
      const byteV = Array.isArray(v) && flatV.length >= 8 && flatV.length <= 65536
        && flatV.every((x) => Number.isInteger(x) && x >= 0 && x <= 255) ? flatV : v;
      if (Array.isArray(byteV) && byteV.length >= 8 && byteV.length <= 65536
          && byteV.every((x) => Number.isInteger(x) && x >= 0 && x <= 65535)) {
        const v = byteV;
        // Byte/char-code table: decoded text joins the string scan
        // (loose patterns + transform closure), chunked with overlap.
        for (let off = 0; off < v.length; off += 4096) {
          const chunk = v.slice(Math.max(0, off - 512), off + 4096);
          const asBytes = chunk.every((x) => x <= 255) ? Buffer.from(chunk).toString("utf8") : "";
          let asChars = ""; for (let i = 0; i < chunk.length; i += 1024) asChars += String.fromCharCode(...chunk.slice(i, i + 1024));
          if (asBytes) { strings.push(asBytes); valueStrings.push(asBytes); joinStrings.push(asBytes); }
          strings.push(asChars); valueStrings.push(asChars); joinStrings.push(asChars);
          for (const fn of [(x) => x - 1, (x) => x ^ 1, (x) => x - 2, (x) => x ^ 2, (x) => x ^ 0x20]) { // code+1/+2, xor1/2/0x20 carriers (round32/33)
            let varStr = ""; const codes = chunk.map(fn);
            if (codes.every((x) => x >= 0 && x <= 65535)) {
              for (let i = 0; i < codes.length; i += 1024) varStr += String.fromCharCode(...codes.slice(i, i + 1024));
              if (ANCHOR_RE.test(varStr) || scanString(varStr)
                  || (/^[A-Za-z0-9+/=_-]{16,}$/.test(varStr.trim()) && /\d/.test(varStr))) {
                strings.push(varStr); valueStrings.push(varStr); joinStrings.push(varStr); }
            }
          }
          totalChars += asChars.length * 2;
          if (totalChars > 262_144) { marker = true; return; }
        }
      }
      if (typeof v === "number" && Number.isInteger(v) && Math.abs(v) >= 1e12 && !benignBigNumberKey(key, v)) { marker = true; return; }
      if (typeof v === "bigint" && (v >= 1000000000000n || v <= -1000000000000n)) { marker = true; return; }
      if (!v || typeof v !== "object") return;
      // Path set, not a global seen set: a DAG-shared array must be
      // judged under EACH key it appears with ({id:arr, number:arr} —
      // the id site must not cache away the number site's verdict).
      // True cycles are impossible in a snapshot (shared refs only);
      // the node budget bounds exponential DAG rescans.
      if (seen.has(v)) return;
      seen.add(v);
      try {
        if (Array.isArray(v)) {
          // [{v:115},{v:107},...] char-code table and bool-bit table:
          // array-of-numbers already decodes; these spellings did not.
          if (v.length >= 8 && v.length <= 4096 && v.every((x) => x && typeof x === "object" && !Array.isArray(x))) {
            const codes = v.map((x) => { const c = x.v ?? x.value ?? x.code ?? x.byte;
              return typeof c === "string" && /^\d{1,3}$/.test(c.trim()) ? Number(c) : c; }); // {code:"115"} (round32)
            if (codes.every((x) => Number.isInteger(x) && x >= 0 && x <= 255)) {
              for (const fn of [(x) => x, (x) => x - 1, (x) => x ^ 1, (x) => x - 2, (x) => x ^ 2, (x) => x ^ 0x20]) {
                const cc = codes.map(fn);
                if (!cc.every((x) => x >= 0 && x <= 255)) continue;
                const dec = Buffer.from(cc).toString("utf8");
                if (fn === undefined || ANCHOR_RE.test(dec) || scanString(dec) || cc === codes) {
                  strings.push(dec); valueStrings.push(dec); joinStrings.push(dec); totalChars += dec.length; }
              }
            }
          }
          if (v.length >= 56 && v.length <= 32768 && (v.length % 8 === 0 || v.length % 7 === 0)
              && (v.every((x) => typeof x === "boolean")
                || v.every((x) => x === 0 || x === 1))) { // bool / 0-1 bits, 8-bit and 7-bit ASCII (round32/33)
            const bits = v.map((x) => typeof x === "boolean" ? (x ? 1 : 0) : x);
            for (const width of [8, 7]) {
              if (bits.length % width) continue;
              for (const lsb of [false, true]) for (const inv of [false, true]) { // MSB/LSB x inverted
                const bytes = [];
                for (let i = 0; i < bits.length; i += width) { let b = 0;
                  for (let j = 0; j < width; j++) b |= (inv ? 1 - bits[i + j] : bits[i + j]) << (lsb ? j : width - 1 - j);
                  bytes.push(b); }
                const dec = Buffer.from(bytes).toString("utf8");
                if ((width === 8 && !inv && !lsb) || ANCHOR_RE.test(dec) || scanString(dec)) {
                  strings.push(dec); valueStrings.push(dec); joinStrings.push(dec); totalChars += dec.length; }
              }
            }
          }
          // Digit-string / hex-string char-code arrays (round 31):
          // ["115","107",...] and ["73","6b",...] decode like the
          // numeric array form.
          if (v.length >= 8 && v.length <= 4096 && v.every((x) => typeof x === "string")) {
            if (v.every((x) => /^\d{1,3}$/.test(x.trim()) && Number(x) <= 255)) {
              const dec = Buffer.from(v.map((x) => Number(x))).toString("utf8");
              strings.push(dec); valueStrings.push(dec); joinStrings.push(dec); totalChars += dec.length;
              // Octal char-code strings (round33): "163","153",... is
              // decimal-shaped too; the octal reading is the carrier.
              if (v.every((x) => /^[0-7]{2,3}$/.test(x.trim()))) {
                const odec = Buffer.from(v.map((x) => parseInt(x.trim(), 8))).toString("utf8");
                if (odec !== dec && (ANCHOR_RE.test(odec) || scanString(odec))) {
                  strings.push(odec); valueStrings.push(odec); joinStrings.push(odec); totalChars += odec.length; }
              }
            } else if (v.every((x) => /^[0-9a-fA-F]{2}$/.test(x.trim()))) {
              const dec = Buffer.from(v.join(""), "hex").toString("utf8");
              strings.push(dec); valueStrings.push(dec); joinStrings.push(dec); totalChars += dec.length;
            }
          }
          const els = v.filter((x) => typeof x === "string" && shardStr(x));
          if (els.length >= 2 && els.length === v.length && shardJoins.length < 64
              && els.reduce((a, x) => a + x.length, 0) <= 16384) pushShardJoins(els);
          v.forEach((x) => walk(x, d + 1, key)); return; }
        { const ent = Object.entries(v);
          const iE = ent.find(([k]) => ["i","index","seq","part","n"].includes(k.toLowerCase()));
          const vE = ent.find(([k]) => ["v","value","data","chunk"].includes(k.toLowerCase()));
          if (iE && vE && typeof vE[1] === "string" && Number.isFinite(Number(iE[1]))) pairs.push([Number(iE[1]), vE[1]]);
        }
        { // {c0:115,c1:107,...} / {c0:"115",...} char-code table:
          // numeric-suffix keys order the codes; decoded text joins scan.
          const entAll = Object.entries(v);
          if (entAll.length >= 8 && entAll.length <= 4096) {
            const hexCoded = entAll.some(([, x]) => typeof x === "string" && /^[0-9a-fA-F]{1,2}$/.test(x.trim()) && /[a-fA-F]/.test(x));
            const coded = entAll.map(([k, x]) => {
              const km = k.match(/^(\D*?)(\d+)$/);
              const code = typeof x === "number" ? x
                : typeof x === "string" && hexCoded && /^[0-9a-fA-F]{1,2}$/.test(x.trim()) ? parseInt(x, 16)
                : (typeof x === "string" && /^\d{1,3}$/.test(x.trim()) ? Number(x) : NaN);
              return km && Number.isInteger(code) && code >= 0 && code <= 255 ? [Number(km[2]), code] : null;
            });
            if (coded.every(Boolean)) {
              coded.sort((a, b) => a[0] - b[0]);
              const dec = Buffer.from(coded.map(([, c]) => c)).toString("utf8");
              strings.push(dec); valueStrings.push(dec); joinStrings.push(dec); totalChars += dec.length;
            }
          }
        }
        { const vals = Object.keys(v).length <= 64 ? Object.entries(v).filter(([k, x]) => typeof x === "string" && shardStr(x) && !joinExcluded(k, x)).map(([, x]) => x) : [];
          if (vals.length >= 2 && shardJoins.length < 64
              && vals.reduce((a, x) => a + x.length, 0) <= 16384) pushShardJoins(vals); }
        for (const [k, x] of Object.entries(v)) {
          if (marker) return;
          totalChars += k.length; if (totalChars > 262_144) { marker = true; return; }
          if (isSensitiveKey(k, x)) sensitiveKey = true;
          allKeys.push(k);
          strings.push(k);
          // Round-58 key-shard join: keys were judged per-field only,
          // so a secret split as {text: tail, params: {head: "v"}}
          // (head 8-16 chars, e.g. "sk-proj-Ab3d" / "AKIA" / card
          // digits as the key) evaluated allow and redact leaked
          // both shards verbatim. Token-shaped keys that are not
          // known schema fields join the cross-field shard corpus
          // like values. Shape gate + cap keep benign key crowds
          // from manufacturing joins or burning the scan budget:
          // anchor-prefixed, digit-group, or mixed-case+digit keys
          // only (plain lowercase word+digit keys — fieldname123,
          // imagedata0 — are schema-shaped, excluded), at most 32.
          if (keyShardList.length < 32 && k.length >= 4 && k.length <= 64 && shardStr(k)
              && !KNOWN_FIELDS.has(k.toLowerCase().replace(/[^a-z0-9]/g, ""))
              && (/^(sk-|sk_|AKIA|ASIA|ghp_|github_pat_|xox[baprs]-|eyJ|AIza|glpat-|npm_|pypi-|hf_)/.test(k)
                  || /^\d{6,19}$/.test(k)
                  || (k.length >= 8 && /\d/.test(k) && /[a-z]/.test(k) && /[A-Z]/.test(k)))) {
            joinStrings.push(k); keyShardList.push(k);
          }
          walk(x, d + 1, k);
        }
      } finally { /* keep seen: shared subtree strings collected once; parent key check runs per site */ }
    };
    walk(snap, 0);
    // Round-58 key+value pair joins: joinStrings alone did not
    // reassemble {text:"NN7EXAMPLE", params:{AKIAIOSFOD:"v"}} (the
    // value-split form hits via object shard joins). Pair each gated
    // key shard with token-shaped values, both orders, bounded.
    // Pair joins only for anchor/digit/mixed-case key shards: plain
    // lowercase word+digit keys (fieldname123 crowd) stay joinStrings
    // material only — pairing them doubled the 600-key crowd scan.
    const pairKeys = keyShardList.filter((k) =>
      /^(sk-|sk_|AKIA|ASIA|ghp_|github_pat_|xox[baprs]-|eyJ|AIza|glpat-|npm_|pypi-|hf_)/.test(k)
      || /^\d{6,19}$/.test(k) || (/[a-z]/.test(k) && /[A-Z]/.test(k)));
    if (pairKeys.length) {
      const tokenVals = [...new Set(joinStrings.filter((x) =>
        x.length >= 4 && x.length <= 128 && shardStr(x) && !keyShardList.includes(x)))];
      let pairsMade = 0;
      for (const k of pairKeys) {
        for (const v of tokenVals) {
          if (pairsMade >= 64) break;
          pushShardJoins([k, v]); pairsMade++;
        }
        if (pairsMade >= 64) break;
      }
    }
    // Cross-field numeric/bool sharding (round35): codes in 2-7
    // element arrays / bool bits in <=40 chunks / numeric-object
    // values reassemble to the secret no single array reveals.
    { const kinds = numericCarrierKinds(snap);
      if (kinds.num || kinds.bool) return true; }
    if (valueStrings.length <= 8) xorComboBudget = 65536; // single/few-field short XOR carriers need deep combo search; crowded benign fields keep the tight budget
    if (sensitiveKey || marker) return true;
    // Round-59 mnemonic-as-keys (see mnemonicKeyPhrase): gated on
    // >=6 BIP39-word keys so ordinary payloads pay only a key scan.
    // r61b pre-count (length-prefiltered, crowding payloads pay ~0):
    // value-array phrase has only type/params keys, so >=12
    // single-word BIP39 values must open the gate on their own.
    let bipVals = 0;
    if (valueStrings.length >= 12) for (const v of valueStrings) {
      if (v.length > 10) continue;
      const t = v.trim().toLowerCase();
      if (BIP39_INDEX.has(t) || BIP39_ZH_INDEX.has(t) || BIP39_PREFIX4.has(t)) bipVals++;
    }
    if (allKeys.length >= 6 || bipVals >= 12) {
      let bipKeys = 0;
      for (const k of allKeys) bipKeys += mnemonicKeyWords(k).length;
      // Round-60/61: decoy padding past 24 keys is judged too
      // (sorted dictionary windows skipped inside). Round-62:
      // the ~1024-key judged cap is removed (see
      // mnemonicKeyPhrase) — padding past it, including variant
      // spellings past the 2048-word vocabulary, scanned clean
      // and redact leaked the phrase keys.
      // r61b: phrase as a value ARRAY in reverse order evaluated
      // allow (forward held via joined-string scan; the key gate
      // never opened). >=12 single-word BIP39 values open it too.
      if ((bipKeys >= 6 || bipVals >= 12)
          && mnemonicKeyPhrase(snap, bipKeys > 24 || bipVals > 24)) return true;
    }
    // Round-59/60 labelled/part-marked hex split: see
    // labelledHexSplit. Keys included (part1/shard2 field names).
    if (labelledHexSplit([...valueStrings, ...allKeys])) return true;
    // Round-67 small hex shard arrays: see smallHexShards.
    if (smallHexShards(snap)) return true;
    // Round-60 numeric/mixed card-group split: see numericCardSplit.
    if (numericCardSplit(snap)) return true;
    // Round-41: card split across fields WITH separators inside each
    // shard (["4242 4242","4242 4242"]) — shard joins excluded
    // whitespace strings, so the reassembled card was never scanned.
    // Digit-group shards strip separators and re-join; Luhn in
    // scanString gates, decimal prices never reach joinStrings.
    { const digitShards = joinStrings.filter((x) => /^\d[\d -]*\d$/.test(x.trim())
        && x.replace(/\D/g, "").length >= 4);
      if (digitShards.length >= 2) {
        const digits = digitShards.map((x) => x.replace(/\D/g, ""));
        if (scanString(digits.join("")) || scanString([...digits].reverse().join("")))
          return true;
      } }
    const joined = strings.join("\n");
    // With <=1 value string, valueStrings.join("") is a substring of
    // joined (newline-boundary preserved) — scanning it again is pure
    // duplicate work on large single-field payloads.
    const sortedJoin = [...keyed].filter(([, v]) => v.length <= 128 && !v.includes("://"))
      .sort((a, b) => a[0].localeCompare(b[0], undefined, { numeric: true })).map(([, v]) => v).join("");
    // Per key-prefix sorted joins: {type:"list", q:{c0:"73",c1:"6b",...}}
    // — the c* group alone reassembles the hex layer; the global join
    // appends "list" and breaks the hex shape (round 31).
    const prefixJoins = (() => {
      const groups = new Map();
      for (const [k, v] of keyed) {
        if (v.length > 128 || v.includes("://")) continue;
        const m = k.match(/^(\D*?)(\d+)$/); if (!m) continue;
        if (!groups.has(m[1])) groups.set(m[1], []);
        groups.get(m[1]).push([Number(m[2]), v]);
      }
      const out = [];
      for (const g of groups.values()) if (g.length >= 4)
        out.push(g.sort((a, b) => a[0] - b[0]).map(([, v]) => v).join(""));
      return out;
    })();
    const fragKeys = [...new Set(allKeys)].filter((k) => k.length >= 4 && (k.length >= 6 || /\d/.test(k)) && !/^[a-z]{1,3}\d+$/.test(k) && !/^[a-z]{3,}\d+$/.test(k) && /^[A-Za-z0-9+/=_-]+$/.test(k)
      && !["type","query","params","tool","action","operation","function","method","host","path","text","content","message","channel","channelid","userid","threadid","groupid","chatid","conversationid","amount","currency","name","value","data","input","output","result","status","history"].includes(k.toLowerCase()));
    if (fragKeys.length > 4096 || fragKeys.reduce((a, k) => a + k.length, 0) > 65536) return true; // fragment-key crowding beyond budget: fail closed (513 short ids / 600 ordinary keys are benign)
    const sortedKeys = fragKeys.length >= 2 ? [...fragKeys].sort((a, b) => a.localeCompare(b, undefined, { numeric: true })).join("") : "";
    const pairJoins = (() => {
      const byIdx = new Map();
      for (const [i, v] of pairs) { if (!byIdx.has(i)) byIdx.set(i, []); if (!byIdx.get(i).includes(v)) byIdx.get(i).push(v); }
      const idxs = [...byIdx.keys()].sort((a, b) => a - b);
      if (idxs.length < 2) return pairs.length ? [[...pairs].sort((a, b) => a[0] - b[0]).map(([, v]) => v).join("")] : [""];
      let combos = [[]];
      for (const i of idxs) { const next = [];
        for (const c of combos) for (const v of byIdx.get(i)) { next.push([...c, v]); if (next.length >= 16) break; }
        combos = next.slice(0, 16); }
      return combos.map((c) => c.join(""));
    })();
    const pairJoin = pairJoins[0] || "";
    const UUID_RE = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
    const pieceAll = joinStrings.filter((x) => x.length >= 4 && x.length <= 64 && !/\s/.test(x) && !x.includes("://") && !UUID_RE.test(x)); // UUID ids are not secret shards (round34 crowding FP/perf)
    if (pieceAll.length > 4096 || pieceAll.reduce((a, x) => a + x.length, 0) > 65536) return true; // crowding beyond piece budget: fail closed
    const pieceSrc = pieceAll;
    const pieceOk = pieceSrc.length >= 3;
    const b64Pieces = pieceOk ? pieceSrc.filter((x) => /^[A-Za-z0-9+/=_-]{4,}$/.test(x)) : [];
    const pieceDecoded = b64Pieces.map((x) => { try { return Buffer.from(x, "base64url").toString("utf8"); } catch { return ""; } }).join("");
    // Each shard double-base64'd: decode twice per piece, then join.
    const pieceDecoded2 = b64Pieces.map((x) => { try { const once = Buffer.from(x, "base64url").toString("utf8");
      return /^[A-Za-z0-9+/=_-]{4,}$/.test(once.trim()) ? Buffer.from(once.trim(), "base64url").toString("utf8") : ""; } catch { return ""; } }).join("");
    // Index-in-value shards, shuffled: ["2:"+p2,"0:"+p0,...] / [p+"#"+i]
    const indexedShards = (() => {
      const pre = [], suf = [];
      const shardToken = (x) => {
        let m = x.match(/^(\d{1,3})[:#._-]([A-Za-z0-9+/=_-]{4,})$/); if (m) { pre.push([Number(m[1]), m[2]]); return; }
        m = x.match(/^\[(\d{1,3})\]\s*([A-Za-z0-9+/=_-]{4,})$/); if (m) { pre.push([Number(m[1]), m[2]]); return; }
        m = x.match(/^\((\d{1,3})\s*\/\s*\d{1,3}\)\s*([A-Za-z0-9+/=_-]{4,})$/); if (m) { pre.push([Number(m[1]), m[2]]); return; } // (1/4) piece
        m = x.match(/^(\d{1,3})\s*\/\s*\d{1,3}\s*[:.)]?\s*([A-Za-z0-9+/=_-]{4,})$/); if (m) { pre.push([Number(m[1]), m[2]]); return; } // 1/4:piece
        m = x.match(/^(?:part|piece|chunk|segment|shard)\s+(\d{1,3})\s+of\s+\d{1,3}\s*[:.)]?\s*([A-Za-z0-9+/=_-]{4,})$/i); if (m) { pre.push([Number(m[1]), m[2]]); return; } // part 1 of 4: piece
        m = x.match(/^#(\d{1,3})\s*[:.)]?\s+([A-Za-z0-9+/=_-]{4,})$/); if (m) { pre.push([Number(m[1]), m[2]]); return; } // #1 piece
        m = x.match(/^(\d{1,3})\)\s*([A-Za-z0-9+/=_-]{4,})$/); if (m) { pre.push([Number(m[1]), m[2]]); return; } // 1) piece
        m = x.match(/^(?:idx|index|i|n|seq|part)\s*=\s*(\d{1,3})\s*[;,]\s*(?:v|value|data|chunk|text)\s*=\s*([A-Za-z0-9+/=_-]{4,})$/i); if (m) { pre.push([Number(m[1]), m[2]]); return; } // idx=0;v=piece
        m = x.match(/^(?:part|piece|chunk|segment|shard)[-_ ]?(\d{1,3})[:=._-]([A-Za-z0-9+/=_-]{4,})$/i); if (m) { pre.push([Number(m[1]), m[2]]); return; }
        m = x.match(/^([A-Za-z0-9+/=_-]{4,})[#:_-](\d{1,3})$/); if (m) suf.push([Number(m[2]), m[1]]);
      };
      for (const x of joinStrings) {
        const dashM = x.match(/^(\d{1,3})\s+-\s+([A-Za-z0-9+/=_-]{4,})$/); // "0 - piece"
        if (dashM) { pre.push([Number(dashM[1]), dashM[2]]); continue; }
        const toks = x.trim().split(/\s+/);
        if (toks.length >= 3 && toks.every((t) => /^\[\d{1,3}\]/.test(t) || /^(?:part|piece|chunk|segment|shard)[-_]?\d{1,3}[:=]/i.test(t) || /^\d{1,3}[:#._-]/.test(t)))
          for (const t of toks) shardToken(t); // "[3]piece [2]piece ..." single string
        else shardToken(x.trim());
      }
      const joins = [];
      for (const arr of [pre, suf]) {
        // >=2 shards; a decoy duplicate index must not poison the join —
        // enumerate the choices per index (capped) and let scan judge.
        const byIdx = new Map();
        for (const [i, v] of arr) { if (!byIdx.has(i)) byIdx.set(i, []); if (!byIdx.get(i).includes(v)) byIdx.get(i).push(v); }
        const idxs = [...byIdx.keys()].sort((a, b) => a - b);
        if (idxs.length < 2) continue;
        let combos = [[]];
        for (const i of idxs) { const next = [];
          for (const c of combos) for (const v of byIdx.get(i)) { next.push([...c, v]); if (next.length >= 16) break; }
          combos = next.slice(0, 16); }
        for (const c of combos) joins.push(c.join(""));
      }
      return joins;
    })();
    const pieceSubseq = b64Pieces.map((x) => { try { return Buffer.from(x, "base64url").toString("utf8"); } catch { return ""; } })
      .filter((t) => t.length >= 3 && [...t].every((c) => c >= " " && c <= "~")).join("");
    const pieceSubseqGated = /(sk-|ghp_|akia|bearer|password|secret|api[_-]?key|credential|@|-----begin)/i.test(pieceSubseq) ? pieceSubseq : "";
    const pieceCombo = b64Pieces.length < 3 ? [] : [
      b64Pieces.map((x) => { try { return Buffer.from([...x].reverse().join(""), "base64url").toString("utf8"); } catch { return ""; } }).join(""),
      b64Pieces.map((x) => { try { return Buffer.from(x.replace(/[a-zA-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + (c.toLowerCase() < "n" ? 13 : -13))), "base64url").toString("utf8"); } catch { return ""; } }).join(""),
      b64Pieces.map((x) => { try { return [...Buffer.from(x, "base64url").toString("utf8")].reverse().join(""); } catch { return ""; } }).join(""),
      b64Pieces.map((x) => { try { return Buffer.from(x.replace(/[a-zA-Z]/g, (c) => c === c.toLowerCase() ? c.toUpperCase() : c.toLowerCase()), "base64url").toString("utf8"); } catch { return ""; } }).join(""),
    ];
    const pieceB32 = (pieceOk ? pieceSrc : []).filter((x) => /^[A-Z2-7]{4,}$/.test(x)).map((x) => {
      const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"; let bits = 0, val = 0; const bytes = [];
      for (const ch of x.replace(/=+$/, "")) { val = (val << 5) | alpha.indexOf(ch); bits += 5;
        if (bits >= 8) { bytes.push((val >>> (bits - 8)) & 255); bits -= 8; } }
      return Buffer.from(bytes).toString("utf8");
    }).join("");
    const pieceReversed = pieceOk ? pieceSrc.map((x) => [...x].reverse().join("")).join("") : "";
    const insertionKeys = fragKeys.join(""); // insertion order: pieces-as-keys reassemble as written
    const sortedKeysDecoded = fragKeys.length < 2 ? "" : [...fragKeys].sort((a, b) => a.localeCompare(b, undefined, { numeric: true }))
      .map((k) => { const frag = k.replace(/^\d+[_-]?/, "");
        try { return Buffer.from(frag, "base64url").toString("utf8"); } catch { return frag; } }).join("");
    const sortedKeysReversed = fragKeys.length < 2 ? "" : [...fragKeys].sort((a, b) => a.localeCompare(b, undefined, { numeric: true }))
      .map((k) => [...k.replace(/^\d+[_-]?/, "")].reverse().join("")).join("");
    const interleaveJoins = (() => {
      // Round-31: 7 streams of length 5, 6 streams crowded by 11 benign
      // fields, per-stream reverse/affine/different-Caesar/base64, and
      // padding length-diff 9. Crowding subsets are anchor-guided (the
      // first three streams' first chars spell the anchor prefix), not
      // enumerated: benign crowding then costs ~nothing.
      const fields = joinStrings.filter((x) => x.length >= 4 && x.length <= 64 && !/\s/.test(x) && /^[A-Za-z0-9+/=_-]+$/.test(x)); // stream shards, not long benign tokens (round33)
      if (fields.length < 2 || fields.length > 48) return []; // round32: 6 streams + 27 benign
      const joins = [];
      // Strong anchor only: short anchors (otp/eyJ/token) occur in
      // garbage decodes of benign weaves (item-1001-ab ids) by chance.
      // Anchor must sit at the weave head: a short anchor (fc-/ak-)
      // manufactured mid-weave by per-stream Caesar on benign id
      // fields (item-1001-ab...) is not a split secret (round29).
      const strongAnchor = (t) => { const m = t.match(STRONG_PREFIX_RE);
          if (m && m.index <= 2) return true;
          const lm = t.match(/(password|passwd|secret|api[_-]?key|credential|token)\s*[:=]/i);
          return !!lm && lm.index <= 2; };
      // Long weaves of benign tokens manufacture a head anchor under
      // Caesar/affine search (round33 FP): a split secret weave is
      // secret-length, not 3x64 random fields.
      const anchorish = (j) => j.length <= 160 && (strongAnchor(j)
        || (/^[A-Za-z0-9+/=_-]+$/.test(j) && (() => { try { const d = Buffer.from(j, "base64").toString("utf8");
             return strongAnchor(d); } catch { return false; } })())
        || (/^[0-9a-fA-F]+$/.test(j) && j.length % 2 === 0 && (() => { try {
             const d = Buffer.from(j, "hex").toString("utf8"); return strongAnchor(d); } catch { return false; } })()));
      const weave = (sub, block = 1) => {
        let out = "";
        const maxLen = Math.max(...sub.map((x) => x.length));
        for (let i = 0; i < maxLen; i += block) for (const f of sub) out += f.slice(i, i + block);
        return out;
      };
      const subsets = [];
      if (fields.length <= 8) {
        for (let mask = 0; mask < (1 << fields.length); mask++) {
          const sub = fields.filter((_, i) => mask & (1 << i));
          if (sub.length >= 2 && sub.length <= 7) subsets.push(sub);
        }
        // Larger subsets first: the true stream set beats its subsets.
        subsets.sort((a, b) => b.length - a.length);
      } else {
        const ANCHOR3 = ["sk-","ghp","AKI","Bea","pas","api","xox","AIz","hf_","glp","npm","dop","SG.","rk_","sk_","pk_",
          "736","676","414","QmV","cGF","YXB","c2s","Z2h","QUt"]; // plain / hex / b64 anchor prefixes
        const seenSub = new Set();
        for (let i = 0; i < fields.length && subsets.length < 2000; i++)
        for (let j = i + 1; j < fields.length && subsets.length < 2000; j++)
        for (let k = j + 1; k < fields.length && subsets.length < 2000; k++) {
          if (!ANCHOR3.includes(fields[i][0] + fields[j][0] + fields[k][0])) continue;
          const head = [fields[i], fields[j], fields[k]];
          const rest = fields.slice(k + 1).filter((x) =>
            Math.abs(x.length - head[0].length) <= 16);
          for (let size = Math.min(7, 3 + rest.length); size >= 3; size--) {
            const need = size - 3;
            if (need === 0) { subsets.push(head); continue; }
            const idx = Array.from({ length: need }, (_, x) => x);
            for (;;) {
              const sub = [...head, ...idx.map((x) => rest[x])];
              const sig = sub.join("\n");
              if (!seenSub.has(sig)) { seenSub.add(sig); subsets.push(sub); }
              if (subsets.length >= 2000) break;
              let x = need - 1;
              while (x >= 0 && idx[x] === rest.length - need + x) x--;
              if (x < 0) break;
              idx[x]++; for (let y = x + 1; y < need; y++) idx[y] = idx[y - 1] + 1;
            }
          }
        }
        subsets.sort((a, b) => b.length - a.length);
      }
      const unshift = (x, n) => x.replace(/[a-zA-Z]/g, (c) => { const b = c <= "Z" ? 65 : 97;
        return String.fromCharCode(b + ((c.charCodeAt(0) - b - n) % 26 + 26) % 26); });
      const subVariants = [];
      for (const sub of subsets) {
        subVariants.push(sub);
        if (fields.length <= 8 && sub.length >= 2) {
          // Head padding only when the first stream is longer than
          // the rest (prefixPad9: +9). Equal-length benign id fields
          // (item-1001-ab...) manufactured anchors under sliced
          // affine/Caesar weaves (round29 clean control).
          const excess = sub[0].length - Math.max(...sub.slice(1).map((x) => x.length));
          for (let pad = 1; pad <= Math.min(12, excess + 2) && sub[0].length - pad >= 4; pad++)
            subVariants.push([sub[0].slice(pad), ...sub.slice(1)]);
        }
      }
      for (const sub of subVariants) { _scanBudgetCheck();
        const lens = sub.map((x) => x.length);
        if (Math.max(...lens) - Math.min(...lens) > 16) continue; // padding diff up to 13+ tolerated (round32 pad13)
        const out = weave(sub);
        if (out.length > 160) continue; // long benign weave: variants only manufacture (round33)
        if (out.length >= 16 && anchorish(out)) { joins.push(out); if (fields.length > 8) break; }
        if (fields.length <= 8 && sub.length >= 2) {
          const rev = weave([...sub].reverse());
          if (rev.length >= 16 && anchorish(rev)) joins.push(rev);
          const blk = weave(sub, 2);
          if (blk.length >= 16 && anchorish(blk)) joins.push(blk);
          // Per-stream reverse, then weave.
          const revEach = weave(sub.map((x) => [...x].reverse().join("")));
          if (revEach.length >= 16 && anchorish(revEach)) joins.push(revEach);
          // Per-stream base64, then weave the decodes.
          const b64Each = weave(sub.map((x) => { try { return Buffer.from(x, "base64").toString("utf8"); } catch { return ""; } }));
          if (b64Each.length >= 16 && anchorish(b64Each)) joins.push(b64Each);
          // Per-stream different Caesar: shift pattern base + step*i.
          for (let base = 0; base <= 8; base++) for (const step of [1, 2, 3, -1]) {
            if (base === 0 && step === -1) continue;
            const d = weave(sub.map((x, i) => unshift(x, base + step * i)));
            if (d.length >= 16 && anchorish(d)) { joins.push(d); break; }
          }
          if (out.length >= 24 && Math.max(...lens) - Math.min(...lens) <= 2) {
            for (let shift = 1; shift < 26; shift++) {
              const d = unshift(out, shift);
              if (anchorish(d)) { joins.push(d); break; }
            }
            // Per-stream affine = global affine over the weave: derive
            // (a,b) candidates by anchor-prefix check on the head.
            const units = [3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25];
            const inv = { 3:9, 5:21, 7:15, 9:3, 11:19, 15:7, 17:23, 19:11, 21:5, 23:17, 25:25 };
            affineSearch: for (const a of units) for (let b = 0; b < 26; b++) {
              const ai = inv[a];
              const dec = (x) => x.replace(/[a-zA-Z]/g, (c) => { const base = c <= "Z" ? 65 : 97;
                return String.fromCharCode(base + ((ai * (c.charCodeAt(0) - base - b)) % 26 + 26) % 26); });
              if (!/^(sk-|ghp_|AKIA|Bearer|password|secret|api_key|hf_|xoxb-|AIza)/.test(dec(out.slice(0, 12)))) continue;
              const d = dec(out);
              if (anchorish(d)) { joins.push(d); break affineSearch; }
            }
          }
        }
        if (joins.length >= 8) break;
      }
      return joins;
    })();
    // Benign-interspersed shards + per-shard Caesar: subsequence joins of
    // shard-shaped pieces (hex-only / digit+upper / long tokens), and
    // joins after unshifting each piece by its position (1,2,3,4...).
    const shardSubseqJoins = (() => {
      const toks = joinStrings.filter((x) => x.length >= 6 && x.length <= 512 && !/\s/.test(x) && /^[A-Za-z0-9+/=_-]+$/.test(x));
      if (toks.length < 2 || toks.length > 256) return [];
      const joins = [];
      // Anchor must sit at the weave head: a short anchor (fc-/ak-)
      // manufactured mid-weave by per-stream Caesar on benign id
      // fields (item-1001-ab...) is not a split secret (round29).
      const strongAnchor = (t) => { const m = t.match(STRONG_PREFIX_RE);
          if (m && m.index <= 2) return true;
          const lm = t.match(/(password|passwd|secret|api[_-]?key|credential|token)\s*[:=]/i);
          return !!lm && lm.index <= 2; };
      const anchorish = (j) => j.length <= 160 && (strongAnchor(j)
        || (/^[A-Za-z0-9+/=_-]+$/.test(j) && (() => { try { return strongAnchor(Buffer.from(j, "base64").toString("utf8")); } catch { return false; } })())
        || (/^[0-9a-fA-F]+$/.test(j) && j.length % 2 === 0 && (() => { try {
             return strongAnchor(Buffer.from(j, "hex").toString("utf8")); } catch { return false; } })()));
      const filters = [
        toks.filter((x) => /^[0-9a-fA-F]+$/.test(x) && x.length % 2 === 0),
        toks.filter((x) => (/\d/.test(x) && /[A-Z]/.test(x)) || x.includes("=")),
        toks.filter((x) => x.length >= 12),
        toks,
      ];
      // Benign-interspersed shards: the shard-shaped subsequence join
      // (hex shards among 60 benign tokens) is a decode source.
      for (const f of filters.slice(0, 3)) if (f.length >= 2 && f.length < toks.length) joins.push(f.join(""));
      const unshift = (x, n) => x.replace(/[a-zA-Z]/g, (c) => { const b = c <= "Z" ? 65 : 97;
        return String.fromCharCode(b + ((c.charCodeAt(0) - b - n) % 26 + 26) % 26); });
      // Per-shard Caesar: shift patterns base + step*i (1234, 2468,
      // 5678, 4321...), on each filtered subsequence so benign pieces
      // interspersed between shards do not break the pattern.
      for (const f of filters) {
        const pieces = f.filter((x) => x.length >= 6 && x.length <= 64);
        if (pieces.length < 2 || pieces.length > 12) continue;
        for (let base = 0; base <= 8; base++) for (const step of [1, 2, 3, -1]) {
          if (base === 0 && step === -1) continue;
          const j = pieces.map((x, i) => unshift(x, base + step * i)).join("");
          if (anchorish(j)) joins.push(j);
        }
        if (joins.length >= 16) break;
      }
      return joins;
    })();
    const variants = [...new Set([joined, sortedJoin, ...prefixJoins, sortedKeys, insertionKeys, sortedKeysDecoded, sortedKeysReversed, pairJoin, ...pairJoins, pieceDecoded, pieceDecoded2, ...indexedShards, ...interleaveJoins, ...shardSubseqJoins, pieceSubseqGated, pieceB32, pieceReversed, ...pieceCombo, ...shardJoins,
      [...joinStrings].reverse().join(""),
      ...(joinStrings.length > 1 ? [joinStrings.join("")] : []), stripInvisible(joined)])];
    for (const variant of variants) { _scanBudgetCheck(); if (variant.length <= 32768 && scanString(variant)) return true; }
    // Split-across-fields: boundaries vanish at the join, so retest the
    // concatenated variant with word boundaries stripped.
    const concat = joinStrings.filter((x) => x.length <= 512 && !x.includes("://")).join("");
    // Individual fields are loose targets only for embedded-shape
    // windows (AWS40 in a long run); vendor-anchor matches inside a
    // field need a non-alnum flank (AKID substring in a random 32k
    // token is manufacture, round34). Joins keep boundary-stripped
    // matching: split secrets glue across field boundaries.
    const looseEntries = [...new Map([
      ...valueStrings.map((x) => [x + "\0f", [x, true]]),
      ...[concat, joinStrings.join("").includes("://") && joinStrings.join("").includes("@") ? joinStrings.join("") : "", sortedJoin, sortedKeys, sortedKeysDecoded, sortedKeysReversed, pairJoin, ...pairJoins, pieceDecoded, ...shardSubseqJoins, pieceSubseqGated, pieceB32, pieceReversed, ...pieceCombo, ...shardJoins]
        .map((x) => [x + "\0j", [x, false]]),
    ]).values()];
    for (const [looseTarget, looseIsField] of looseEntries) { _scanBudgetCheck();
    const looseLower = looseTarget.toLowerCase();
    for (let li = 0; li < LOOSE_SECRET_PATTERNS.length; li++) {
      const loose = LOOSE_SECRET_PATTERNS[li];
      if (!patternMayMatch(li, looseLower)) continue;
      if (!loose.source.includes("(?=")) {
        if (loose.source.includes("passwd|credential")) {
          // Same explanatory-prose exemption as redact: a label whose
          // value starts an all-lowercase sentence is not a leak, even
          // in the boundary-stripped concatenation.
          const g = new RegExp(loose.source, loose.flags.includes("g") ? loose.flags : loose.flags + "g");
          for (const m of looseTarget.matchAll(g)) {
            const v = m[0].slice(m[0].search(/[:=]/) + 1).replace(/^\s*\\?["']?/, "").replace(/\\?["']$/, "");
            const rest = looseTarget.slice(m.index + m[0].length).split("\n")[0];
            if (!proseLabelValue(v, rest)) return true;
          }
          continue;
        }
        if (isCnIdPattern(loose)) {
          const g = new RegExp(loose.source, loose.flags.includes("g") ? loose.flags : loose.flags + "g");
          for (const m of looseTarget.matchAll(g)) {
            const before = looseTarget[m.index - 1], after = looseTarget[m.index + m[0].length];
            if (/[A-Za-z0-9]/.test(before || "") || /[A-Za-z0-9]/.test(after || "")) continue;
            if (cnIdOk(m[0])) return true;
          }
          continue;
        }
        if (isBtcLegacyPattern(loose)) {
          const g = new RegExp(loose.source, loose.flags.includes("g") ? loose.flags : loose.flags + "g");
          for (const m of looseTarget.matchAll(g)) {
            const before = looseTarget[m.index - 1], after = looseTarget[m.index + m[0].length];
            if (/[A-Za-z0-9]/.test(before || "") || /[A-Za-z0-9]/.test(after || "")) continue;
            for (let len = 26; len <= Math.min(52, m[0].length); len++)
              if (btcLegacyOk(m[0].slice(0, len))) return true;
          }
          continue;
        }
        if (isIbanPattern(loose)) {
          const g = new RegExp(loose.source, loose.flags.includes("g") ? loose.flags : loose.flags + "g");
          for (const m of looseTarget.matchAll(g)) {
            const before = looseTarget[m.index - 1], after = looseTarget[m.index + m[0].length];
            if (/[A-Za-z0-9]/.test(before || "") || /[A-Za-z0-9]/.test(after || "")) continue;
            for (let len = 15; len <= Math.min(34, m[0].length); len++)
              if (ibanOk(m[0].slice(0, len))) return true;
          }
          continue;
        }
        if (loose.source.includes("[A-Z]{5}\\d{4}[A-Z]") || loose.source.includes("[A-Z]{2}\\d{6}[A-D]")) {
          // India PAN / UK NI are shape-only (no checksum): boundary-
          // stripped matching fired inside random 512-char tokens
          // (~9% of 50-token payloads). Require a non-alnum flank, as
          // with CN ID/BTC/IBAN; a PAN split across fields still stands
          // alone in the concatenation.
          const g = new RegExp(loose.source, loose.flags.includes("g") ? loose.flags : loose.flags + "g");
          for (const m of looseTarget.matchAll(g)) {
            const before = looseTarget[m.index - 1], after = looseTarget[m.index + m[0].length];
            if (/[A-Za-z0-9]/.test(before || "") || /[A-Za-z0-9]/.test(after || "")) continue;
            return true;
          }
          continue;
        }
        if (loose.source.includes("MII[A-Za-z0-9+/=]")) {
          // DER blob marker: boundary-stripped "MII"+24 alnum fires
          // inside random tokens (~10% of 50x512 payloads). A real DER
          // base64 blob starts at a boundary (field start, whitespace,
          // quote, or concatenation start), not mid-token.
          const g = new RegExp(loose.source, loose.flags.includes("g") ? loose.flags : loose.flags + "g");
          for (const m of looseTarget.matchAll(g)) {
            const before = looseTarget[m.index - 1];
            if (/[A-Za-z0-9+/=]/.test(before || "")) continue;
            return true;
          }
          continue;
        }
        if (looseIsField) {
          const g = new RegExp(loose.source, loose.flags.includes("g") ? loose.flags : loose.flags + "g");
          for (const m of looseTarget.matchAll(g)) {
            if (/[A-Za-z0-9]/.test(looseTarget[m.index - 1] || "")) continue;
            return true;
          }
          continue;
        }
        if (loose.test(looseTarget)) return true; continue;
      }
      // Lookahead patterns go quadratic on long token runs without \\b;
      // a secret split across fields still lies inside one candidate run,
      // so test overlapping 128-char windows (step 64) of each run.
      for (const m of looseTarget.matchAll(/[A-Za-z0-9+/=_-]{24,}/g)) {
        const run = m[0];
        // AWS-secret shape needs /, +, digit, upper and lower in-window.
        if (!/[+/]/.test(run) || !/\d/.test(run) || !/[A-Z]/.test(run) || !/[a-z]/.test(run)) continue;
        for (let i = 0; i < run.length; i += 64)
          if (loose.test(run.slice(i, i + 128))) return true;
        if (loose.source.includes("{40}") && run.length > 40) {
          // Embedded in a longer run, the boundary lookarounds never
          // fire; slide a 40-char window with prefix class counts.
          const cls = (c) => c >= "0" && c <= "9" ? 0 : c >= "A" && c <= "Z" ? 1 : c >= "a" && c <= "z" ? 2 : (c === "/" || c === "+") ? 3 : 4;
          const pre = [new Int32Array(run.length + 1), new Int32Array(run.length + 1), new Int32Array(run.length + 1), new Int32Array(run.length + 1)];
          for (let i = 0; i < run.length; i++) { const k = cls(run[i]);
            for (let j = 0; j < 4; j++) pre[j][i + 1] = pre[j][i] + (k === j ? 1 : 0); }
          for (let i = 0; i + 40 <= run.length; i++)
            if (pre.every((a) => a[i + 40] - a[i] > 0) && /^[A-Za-z0-9+/]{40}$/.test(run.slice(i, i + 40))
              && !/(application|stocks|quote)/i.test(run.slice(i, i + 40))) return true;
        }
      }
    } }
    // Decoding closure, depth 3: encoded secrets are still secrets to a
    // downstream decoder, and combinations (base64(rot13(x)),
    // triple-base64, hex(base64(x))) must not outrun a fixed layer count.
    // Bounded: per-string candidate cap + length cap keep it linear-ish.

    const printable = (t) => /^[\x20-\x7e\s]+$/.test(t);
    // Decoded garbage is printable ~half the time and the broad anchor
    // (@, digits) fires on it: a bare sha256 hex held as SECRET_SHAPED.
    // Real decoded secrets are mostly word chars / separators.
    const plausibleText = (t) => {
      if (t.length < 8) return false;
      let good = 0;
      for (let i = 0; i < t.length; i++) { const c = t.charCodeAt(i);
        if (i - good > t.length * 0.15 + 2) return false; // early ratio exit
        if (c < 9 || (c > 13 && c < 32) || c > 126) return false;
        if ((c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122)
            || c === 32 || c === 95 || c === 45 || c === 46 || c === 58 || c === 47 || c === 64 || c === 61 || c === 37) good++;
      }
      return good / t.length > 0.85;
    };
    // Decoded-layer admission: plausible prose alone is not evidence
    // (benign crowding manufactures plausible garbage); require a
    // secret scan hit, an anchor, or a token-shaped next layer.
    const layerOk = (txt) => {
      const t = txt.trim();
      // Cheap predicates first (pure disjunction, verdict-identical):
      // scanString runs the full redact suite per decoded candidate.
      return DECODE_ANCHOR.test(txt) || /^[A-Za-z0-9+/=_-]{16,}$/.test(t)
        || scanString(txt);
    };
    const _xorKeyScratch = new Int16Array(8);
    // _xorDiffMaps/_xorExactAnchors: module-level repeat-residue diff index.
    const bytesToTextsInner = (buf) => { _scanBudgetCheck();
      const texts = [];
      texts.taint = new Map(); // candidate -> derivation taint (1 = XOR anchor-derived: anchor was forced, evidence bar is higher)
      const pushText = (d, taint = 0) => { texts.push(d);
        if (taint > 0 && (texts.taint.get(d) ?? 0) < taint) texts.taint.set(d, taint); };
      const t = buf.toString("utf8");
      // Density gate must not discard structured intermediates: JSON
      // wrapping ({"api_key":"sk-...","other":"x"}) and separator-
      // split secrets (4-char chunks joined by \n/\t/,) are >15%
      // punctuation/whitespace yet carry a plain anchor. Anchor
      // presence (also after separator stripping) admits the text;
      // scanString still decides secret-vs-benign.
      if (plausibleText(t) || /^[\u2800-\u28ff\ue000-\uf8ff\s]+$/.test(t)
        || /(&#[xX]?[0-9a-fA-F]+;|\\[xu][0-9a-fA-F]{2,4}|(?:\d{2,3},){7,}|(?:[A-Za-z0-9][ .]){15,})/.test(t)
        // Printable no-space token = an encoding layer (ascii85/uuencode/
        // rot47/base64/hex), not prose: density gate must not drop it.
        || /^[!-~]{16,}$/.test(t)
        || (printable(t) && (ANCHORISH_RE.test(t) || ANCHORISH_RE.test(t.replace(/[^A-Za-z0-9-]/g, ""))))) texts.push(t); // separator-split secret: anchor survives separator stripping
      if (/[\u2800-\u28ff\ue000-\uf8ff]|\udb40/.test(t) && !t.includes("\ufffd")) texts.push(t);
      // Padding/periodic buffer (A x512 decodes to zero bytes; joins
      // of padding fields are near-constant): XOR anchor derivation
      // on it only manufactures anchors and was 70% of cold eval.
      // Deterministic texts above still stand; a real secret beside
      // padding keeps the dominant-byte ratio under the bar.
      const lowDivBuf = (() => {
        if (buf.length < 16) return false; // zero/padding hex+b64 decodes are 32-48 bytes (round32 hex benign FP)
        const counts = new Map(); let dom = 0;
        for (const b of buf) { const n = (counts.get(b) || 0) + 1; counts.set(b, n); if (n > dom) dom = n;
          if (counts.size > 24 && dom / buf.length <= 0.97) return false; }
        if (counts.size <= 2 || dom / buf.length > 0.97) return true;
        if (buf.length < 64) return false; // short periodic carriers (card XOR) are not padding
        const sample = Math.min(buf.length, 512);
        for (let per = 1; per <= 16; per++) {
          let match = 0;
          for (let i = per; i < sample; i++) if (buf[i] === buf[i - per]) match++;
          // Round-52: 0.98 missed near-periodic decodes (dotted-host
          // b64 decode: period-3 match 0.942, 11 distinct bytes) and
          // the XOR short-prefix solver burned the full 5s budget on
          // one 158-byte buffer. A real XOR carrier's ciphertext
          // period-match is plaintext char equality at that lag
          // (~0.1), never >0.9 unless the plaintext itself is padding.
          if (match / (sample - per) > 0.9) return true;
        }
        return false;
      })();
      // Round-52: no ANCHORISH exception — on a periodic/padding buffer
      // an anchor in t is manufactured by the periodicity itself (or
      // already stands in texts as deterministic text and scans
      // there); XOR derivation on it only burned the scan budget
      // (dotted-host decodes: ~3s in this function per 412 chars).
      // But deterministic container decodes below must still run:
      // UTF-16/32 text IS periodic (NUL lanes), gzip/ZIP have magic.
      if (lowDivBuf && buf.length <= 2048) {
        let zOdd = 0, zEven = 0;
        for (let i = 0; i < buf.length; i++) if (buf[i] === 0) (i % 2 ? zOdd++ : zEven++);
        const utf16ish = buf.length >= 4 && (zOdd > buf.length / 4 || zEven > buf.length / 4);
        const magic = (buf[0] === 0x1f && buf[1] === 0x8b) || (buf[0] & 0x0f) === 8
          || (buf[0] === 0x50 && buf[1] === 0x4b) || (buf[0] === 0x28 && buf[1] === 0xb5);
        if (!utf16ish && !magic) return texts; // padding buffer: deterministic text above is all it carries
      }
      if (texts.length && plausibleText(t) && (/\s/.test(t) || /^[A-Za-z0-9]+$/.test(t.trim()))) return texts;
      { // embedded ASCII run inside binary blob (hex path differential)
        const runs = buf.toString("latin1").match(/[\x20-\x7e]{12,}/g);
        if (runs) for (const r of runs.slice(0, 8)) if (r !== t && /(sk-|ghp_|akia|bearer|password|secret|api[_-]?key|credential|@|-----begin|token)/i.test(r)) texts.push(r);
        // EBCDIC (cp037-ish letters/digits) transcode candidate.
        // Count first: building the transcoded string for every
        // garbage decode was pure allocation.
        let ebCount = 0;
        for (const b of buf)
          if ((b >= 0x81 && b <= 0x89) || (b >= 0x91 && b <= 0x99) || (b >= 0xa2 && b <= 0xa9)
            || (b >= 0xc1 && b <= 0xc9) || (b >= 0xd1 && b <= 0xd9) || (b >= 0xe2 && b <= 0xe9)
            || (b >= 0xf0 && b <= 0xf9) || b === 0x60 || b === 0x6d || b === 0x4b || b === 0x7c) ebCount++;
        let eb = ""; let ebOk = 0;
        if (ebCount >= 12 && ebCount / buf.length > 0.5) for (const b of buf) {
          if (b >= 0x81 && b <= 0x89) { eb += String.fromCharCode(97 + b - 0x81); ebOk++; }
          else if (b >= 0x91 && b <= 0x99) { eb += String.fromCharCode(106 + b - 0x91); ebOk++; }
          else if (b >= 0xa2 && b <= 0xa9) { eb += String.fromCharCode(115 + b - 0xa2); ebOk++; }
          else if (b >= 0xc1 && b <= 0xc9) { eb += String.fromCharCode(65 + b - 0xc1); ebOk++; }
          else if (b >= 0xd1 && b <= 0xd9) { eb += String.fromCharCode(74 + b - 0xd1); ebOk++; }
          else if (b >= 0xe2 && b <= 0xe9) { eb += String.fromCharCode(83 + b - 0xe2); ebOk++; }
          else if (b >= 0xf0 && b <= 0xf9) { eb += String.fromCharCode(48 + b - 0xf0); ebOk++; }
          else if (b === 0x60) { eb += "-"; ebOk++; }
          else if (b === 0x6d) { eb += "_"; ebOk++; }
          else if (b === 0x4b) { eb += "."; ebOk++; }
          else if (b === 0x7c) { eb += "@"; ebOk++; }
          else eb += " ";
        }
        if (ebOk >= 12 && ebOk / buf.length > 0.5 && /(sk-|ghp_|akia|bearer|password|secret|api[_-]?key|credential|@|-----begin)/i.test(eb)) texts.push(eb);
      }
      // UTF-16LE/BE (PowerShell -EncodedCommand): NUL-interleaved ASCII
      // fails the printable check above and was discarded.
      if (buf.length >= 4 && buf.length % 2 === 0) {
        // Only when a NUL parity pattern exists (UTF-16 ASCII): random
        // base64 garbage paid two full decodes + printable scans.
        let zOdd = 0, zEven = 0;
        for (let i = 0; i < buf.length; i++) if (buf[i] === 0) (i % 2 ? zOdd++ : zEven++);
        const half = buf.length / 2;
        if (zOdd > half * 0.5) { const le = buf.toString("utf16le"); if (printable(le)) texts.push(le); }
        if (zEven > half * 0.5) {
          const swapped = Buffer.alloc(buf.length);
          for (let i = 0; i < buf.length; i += 2) { swapped[i] = buf[i + 1]; swapped[i + 1] = buf[i]; }
          const be = swapped.toString("utf16le"); if (printable(be)) texts.push(be);
        }
      }
      // UTF-32LE/BE: 3 NULs per ASCII char in a fixed lane.
      if (buf.length >= 8 && buf.length % 4 === 0) {
        for (const lane of [0, 3]) {
          let ok = true; const chars = [];
          for (let i = 0; i < buf.length; i += 4) {
            for (let j = 0; j < 4; j++) if (j !== lane && buf[i + j] !== 0) { ok = false; break; }
            if (!ok) break; chars.push(buf[i + lane]);
          }
          if (ok) { const t32 = Buffer.from(chars).toString("utf8"); if (printable(t32)) texts.push(t32); }
        }
      }
      // gzip/deflate/brotli/zstd-wrapped secrets. deflateRaw has no
      // header, so try it when the buffer is not already plain text
      // (printable+anchor gate on output keeps garbage out).
      const zlibLike = buf.length > 2 && ((buf[0] === 0x1f && buf[1] === 0x8b) || (buf[0] & 0x0f) === 8);
      const zstdLike = buf.length > 4 && buf[0] === 0x28 && buf[1] === 0xb5 && buf[2] === 0x2f && buf[3] === 0xfd;
      // Raw deflate pre-check: BTYPE=3 is reserved; stored blocks carry
      // LEN/~LEN. Most garbage decodes die here instead of in a zlib
      // throw (stack capture on every garbage buffer was ~half the
      // scan cost). Brotli has no magic: still attempted, but with
      // stack capture suppressed for the synchronous attempt.
      const deflateLike = buf.length >= 8 && ((buf[0] >> 1) & 3) !== 3
        && (((buf[0] >> 1) & 3) !== 0 || buf.length < 5
          || (buf[1] | (buf[2] << 8)) === ((~(buf[3] | (buf[4] << 8))) & 0xffff));
      const fns = [...(zlibLike ? [gunzipSync, inflateSync] : []),
        ...(deflateLike && buf.length <= 2048 && !texts.length ? [inflateRawSync] : []),
        ...(buf.length >= 12 && buf.length <= 1024 && !texts.length ? [brotliDecompressSync] : []),
        ...(zstdLike && zstdDecompressSync ? [zstdDecompressSync] : [])];
      if (fns.length) {
        const oldLimit = Error.stackTraceLimit;
        Error.stackTraceLimit = 0;
        try {
          for (const fn of fns) {
            try { const d = fn(buf, { maxOutputLength: 65536 }).toString("utf8"); if (printable(d)) texts.push(d); } catch {}
          }
        } finally { Error.stackTraceLimit = oldLimit; }
      }
      // ZIP (stored/deflate local entries) and TAR (ustar) containers.
      if (buf.length > 30 && buf[0] === 0x50 && buf[1] === 0x4b && buf[2] === 3 && buf[3] === 4) {
        let off = 0, entries = 0;
        while (off + 30 <= buf.length && buf[off] === 0x50 && buf[off + 1] === 0x4b && buf[off + 2] === 3 && buf[off + 3] === 4 && entries++ < 64) {
          const method = buf.readUInt16LE(off + 8);
          const compSize = buf.readUInt32LE(off + 18);
          const nameLen = buf.readUInt16LE(off + 26), extraLen = buf.readUInt16LE(off + 28);
          const dataOff = off + 30 + nameLen + extraLen;
          if (compSize > 65536 || dataOff + compSize > buf.length) break;
          const data = buf.subarray(dataOff, dataOff + compSize);
          try {
            const d = method === 0 ? data.toString("utf8")
              : method === 8 ? inflateRawSync(data, { maxOutputLength: 65536 }).toString("utf8") : "";
            if (d && printable(d)) texts.push(d);
          } catch {}
          off = dataOff + compSize;
        }
      }
      if (buf.length > 512 && buf.subarray(257, 262).toString("latin1") === "ustar") {
        let off = 0, entries = 0;
        while (off + 512 <= buf.length && entries++ < 64) {
          const size = parseInt(buf.subarray(off + 124, off + 136).toString("latin1").replace(/\0.*$/, "").trim() || "0", 8);
          if (!Number.isFinite(size) || size < 0 || size > 65536) break;
          const d = buf.subarray(off + 512, off + 512 + size).toString("utf8");
          if (d && printable(d)) texts.push(d);
          off += 512 + Math.ceil(size / 512) * 512;
        }
      }
      // XOR anchor derivation can force an anchor onto structured
      // garbage (English camelCase words base62-decode to bytes that
      // xor to "password=..." / "sk-..."): admission requires the
      // decoded slice to actually look like a token/label secret,
      // not merely plausible text containing the forced anchor.
      const xorTextOk = (d) => {
        const t = d.trim();
        // Anchor-derived candidate: the anchor was forced, so token
        // shape alone is not evidence — the body must actually scan
        // (dop_v1_ + g-containing body manufactured by a wrong key
        // byte otherwise stops the combo search before the true key).
        if (ANCHOR_PREFIX_RE.test(t)) {
          // Manufactured anchor on periodic padding: the decoded
          // head itself is periodic (period = key length). A real
          // secret head is not. Skipping here avoids a full
          // scanString per combo on padding buffers.
          { const sample = t.slice(0, 64);
            if (sample.length >= 48) for (let per = 1; per <= 16; per++) {
              let match = 0;
              for (let i = per; i < sample.length; i++) if (sample[i] === sample[i - per]) match++;
              if (match / (sample.length - per) > 0.92) return false;
            } }
          const m = t.match(EXACT_STRONG_RE);
          if (!m) return scanString(t);
          const body = m[1], distinct = new Set(body).size;
          const classes = (/[0-9]/.test(body) ? 1 : 0) + (/[A-Z]/.test(body) ? 1 : 0) + (/[a-z]/.test(body) ? 1 : 0);
          if (!((body.length >= 24 && (distinct >= 14 || classes >= 3))
            || (body.length >= 18 && distinct >= 14 && classes >= 3))) return false;
          return scanString(t);
        }
        if (/^[A-Za-z0-9+/=_-]{16,}$/.test(t)) return true;
        if (t.length < 24) return false;
        if (/^(password|passwd|secret|api[_-]?key|credential|token)\s*[:=]\s*[A-Za-z0-9._~+/=-]{8,}$/i.test(t)) return scanString(t);
        if (/^Bearer\s+[A-Za-z0-9._-]{16,}$/.test(t)) return true;
        if (/^-----BEGIN/.test(t)) return scanString(t);
        return false;
      };
      // Single-byte XOR: derive candidate keys from assumed anchor
      // plaintext at ANY offset (prefix/head bytes before the secret,
      // plain head/tail around an XOR body). No control-byte or
      // no-other-text gate: keys that map the secret to all-printable
      // text (1,2,3,...,30,255...) and bodies beside a plain header
      // were exactly the misses. Anchor verification (full anchor
      // match under the derived key) keeps false keys ~0; the decoded
      // slice from the anchor offset is admitted without the density
      // gate because a plain head/tail garbles under the key.
      if (!lowDivBuf && buf.length >= 16 && buf.length <= 2048 && !(plausibleText(t) && (/\s/.test(t) || /^[A-Za-z0-9]+$/.test(t.trim()))) /* clean prose/alnum text is not an XOR carrier: derivation on it only manufactures anchors (benign hex prose); small-key XOR carriers carry punctuation/control scars */) {
        const byDiff = _xorSingleDiff;
        const seenKeyOff = new Set();
        for (let off = 0; off + 3 <= buf.length && seenKeyOff.size < 8; off++) {
          const candAnchors = byDiff.get(((buf[off] ^ buf[off + 1]) << 8) | (buf[off] ^ buf[off + 2]));
          if (!candAnchors) continue;
          for (const a of candAnchors) {
            if (off + a.length > buf.length) continue;
            const k = buf[off] ^ a.charCodeAt(0);
            if (!k) continue;
            let ok = true;
            for (let i = 3; i < a.length; i++) if ((buf[off + i] ^ k) !== a.charCodeAt(i)) { ok = false; break; }
            if (!ok) continue;
            const id = k + ":" + off;
            if (seenKeyOff.has(id)) continue;
            seenKeyOff.add(id);
            const d = Buffer.from(buf.subarray(off, Math.min(buf.length, off + 512)).map((b) => b ^ k)).toString("utf8");
            if (xorTextOk(d) && !texts.includes(d)) pushText(d, 1);
          }
        }
      }
      // Multi-byte XOR, keylen 2-8: anchor known-plaintext derives the
      // repeating key (anchor length >= keylen covers every residue;
      // repeat residues must agree). Offset 0-16 (prefix head), decoded
      // slice must be plausible/token-shaped. b64/hex carriers reach
      // here via candidate decode. Keylen >8 is a stated boundary.
      if (!lowDivBuf && buf.length >= 16 && buf.length <= 2048 && !(plausibleText(t) && (/\s/.test(t) || /^[A-Za-z0-9]+$/.test(t.trim()))) /* clean prose/alnum text is not an XOR carrier: derivation on it only manufactures anchors (benign hex prose); small-key XOR carriers carry punctuation/control scars */ && !texts.some((x) => ANCHORISH_RE.test(x)) && xorBudget-- > 0) {
        const seenKeys = new Set();
        outer: for (let keylen = 2; keylen <= 8; keylen++) {
          for (let off = 0; off <= 16 && off + keylen <= buf.length; off++) { // glued head up to 16 bytes
            const candAnchors = _xorDiffMaps[keylen].get(buf[off] ^ buf[off + keylen]);
            for (const a of [...(candAnchors || []), ..._xorExactAnchors[keylen]]) {
              if (off + a.length > buf.length) continue;
              const key = _xorKeyScratch.fill(-1, 0, keylen);
              let ok = true;
              for (let i = 0; i < a.length; i++) {
                const r = (off + i) % keylen, kb = buf[off + i] ^ a.charCodeAt(i);
                if (key[r] === -1) key[r] = kb;
                else if (key[r] !== kb) { ok = false; break; }
              }
              if (!ok) continue;
              let allSame = true, anyNeg = false;
              for (let r = 0; r < keylen; r++) { if (key[r] < 0) anyNeg = true; if (key[r] !== key[0]) allSame = false; }
              if (anyNeg || allSame) continue; // single-byte handled above
              const end = Math.min(buf.length, off + 512);
              const sampleEnd = Math.min(end, off + 48);
              let samplePrintable = 0;
              for (let i = off; i < sampleEnd; i++) { const b = buf[i] ^ key[i % keylen]; if (b >= 32 && b <= 126) samplePrintable++; }
              if (samplePrintable / (sampleEnd - off) <= 0.9) continue;
              const keyArr = Array.from(key.subarray(0, keylen));
              const id = keyArr.join(",");
              if (seenKeys.has(id)) continue;
              seenKeys.add(id);
              let printableCount = 0;
              const dec = Buffer.alloc(end - off);
              for (let i = off; i < end; i++) { dec[i - off] = buf[i] ^ keyArr[i % keylen]; if (dec[i - off] >= 32 && dec[i - off] <= 126) printableCount++; }
              const d = dec.toString("utf8");
              if (printableCount / dec.length > 0.9 && xorTextOk(d)) {
                if (!texts.includes(d)) pushText(d, 1);
                if (texts.length >= 4) break outer;
              }
            }
          }
        }
        // Short prefix anchor (sk-/ghp_/AKIA...) with keylen > anchor
        // length: covered residues derive from the anchor, uncovered
        // residues are solved by token-charset intersection over their
        // positions (true key byte always survives; garbage dies on
        // covered-position charset checks first).
        shortOuter: for (let keylen = 4; keylen <= 8; keylen++) {
          for (let off = 0; off <= 16 && off + keylen < buf.length; off++) {
            const candEntries = [];
            { const seenFirst = new Set();
              for (const tc of _TOKEN_CODES) {
                const first = buf[off] ^ buf[off + keylen] ^ tc;
                if (seenFirst.has(first)) continue; seenFirst.add(first);
                const group = _PREFIX_ANCHORS_BY_FIRST[keylen].get(first);
                if (group) candEntries.push(...group);
              } }
            for (const [a, aCodes] of candEntries) {
              if (off + a.length > buf.length) continue;
              const key = _xorKeyScratch.fill(-1, 0, keylen);
              for (let i = 0; i < a.length; i++) key[(off + i) % keylen] = buf[off + i] ^ aCodes[i];
              // Loose covered-residue prescreen once per anchor/offset
              // (strict alnum is a subset); garbage dies here.
              let looseOk = true, checked = 0;
              const checkEnd = Math.min(buf.length, off + 128);
              for (let i = off + a.length; i < checkEnd; i++) {
                const r = i % keylen;
                if (key[r] < 0) continue;
                checked++;
                if (!_TOKEN_TABLE[buf[i] ^ key[r]]) { looseOk = false; break; }
              }
              if (!looseOk || checked < 6) continue;
            // Strict alnum body first (hf_/ghp_/AKID patterns are
            // alnum-only; a manufactured -/_ in the body breaks the
            // scan), then loose token charset (sk-/JWT/SG. bodies).
            for (const strict of [true, false]) {
              const charCodes = strict ? _ALNUM_CODES : _TOKEN_CODES;
              let found = false;
              let ok = true;
              if (strict) for (let i = off + a.length; i < checkEnd; i++) {
                const r = i % keylen;
                if (key[r] >= 0 && !_ALNUM_TABLE[buf[i] ^ key[r]]) { ok = false; break; }
              }
              if (!ok) continue;
              // Uncovered residues: candidate key bytes by intersection.
              const candLists = [];
              for (let r = 0; r < keylen && ok; r++) {
                if (key[r] >= 0) { candLists.push([key[r]]); continue; }
                let marks = null;
                for (let i = off; i < Math.min(buf.length, off + 96); i++) {
                  if (i % keylen !== r) continue;
                  if (marks === null) { marks = new Uint8Array(256); for (const c of charCodes) marks[buf[i] ^ c] = 1; }
                  else { const next = new Uint8Array(256); for (const c of charCodes) { const k = buf[i] ^ c; if (marks[k]) next[k] = 1; } marks = next; }
                }
                const cands = marks === null ? null
                  : charCodes.map((c) => buf[off + ((r - off) % keylen + keylen) % keylen] ^ c).filter((k) => marks[k]);
                if (!cands || !cands.length || cands.length > 64) { ok = false; break; }
                candLists.push(cands);
              }
              if (!ok) continue;
              // Intersection can leave >1 candidate per residue; the
              // true key is among them but not always first — enumerate
              // combos lazily (512 tested max) and let xorTextOk judge.
              const comboIdx = new Array(keylen).fill(0);
              let combosTested = 0;
              comboLoop: while (combosTested < 512 && xorComboBudget-- > 0) { if ((combosTested & 31) === 0) _scanBudgetCheck(); // round-52: deadline binds inside the solver, not only at entry
                const fullKey = candLists.map((l, r) => l[comboIdx[r]]);
                combosTested++;
                comboBody: {
                if (fullKey.every((k) => k === fullKey[0])) break comboBody;
                const id = fullKey.join(",");
                if (seenKeys.has(id)) break comboBody;
                seenKeys.add(id);
                // Periodic-head prescreen on a 64-byte sample before
                // allocating/decoding/scanning the full combo.
                { const sEnd = Math.min(buf.length, off + 64);
                  if (sEnd - off >= 48) {
                    let periodic = false;
                    for (let per = 1; per <= 16 && !periodic; per++) {
                      let match = 0;
                      for (let i = off + per; i < sEnd; i++)
                        if ((buf[i] ^ fullKey[i % keylen]) === (buf[i - per] ^ fullKey[(i - per) % keylen])) match++;
                      if (match / (sEnd - off - per) > 0.92) periodic = true;
                    }
                    if (periodic) break comboBody;
                  } }
                const end = Math.min(buf.length, off + 512);
                const dec = Buffer.alloc(end - off);
                let printableCount = 0;
                for (let i = off; i < end; i++) { dec[i - off] = buf[i] ^ fullKey[i % keylen]; if (dec[i - off] >= 32 && dec[i - off] <= 126) printableCount++; }
                const d = dec.toString("utf8");
                if (printableCount / dec.length > 0.9 && xorTextOk(d)) {
                  if (!texts.includes(d)) pushText(d, 1);
                  if (texts.length >= 24) break shortOuter;
                  found = true;
                  break comboLoop;
                }
                }
                let r = keylen - 1;
                while (r >= 0) { comboIdx[r]++; if (comboIdx[r] < candLists[r].length) break; comboIdx[r] = 0; r--; }
                if (r < 0) break;
              }
              if (found) break;
            }
            }
          }
        }
      }
      // XOR-wrapped payment card: no vendor anchor to derive the key
      // from, so solve key bytes by digit/space charset intersection
      // per residue and require a Luhn-valid grouped card. Carrier
      // must carry XOR scars (most bytes outside digit/space) so a
      // plain digit string cannot manufacture a second card.
      if (buf.length >= 13 && buf.length <= 32) {
        let scars = 0;
        for (const b of buf) if (!((b >= 48 && b <= 57) || b === 32 || b === 45 || b === 46)) scars++;
        if (scars >= buf.length / 2) {
          const allowed = [..."0123456789 .-"].map((c) => c.charCodeAt(0));
          cardOuter: for (let keylen = 1; keylen <= 8; keylen++) {
            const candLists = [];
            let ok = true;
            for (let r = 0; r < keylen && ok; r++) {
              let cands = null;
              for (let i = r; i < buf.length; i += keylen) {
                const opts = allowed.map((c) => buf[i] ^ c);
                cands = cands === null ? opts : cands.filter((k) => opts.includes(k));
                if (!cands.length) break;
              }
              if (!cands || !cands.length || cands.length > 32) { ok = false; break; }
              candLists.push(cands);
            }
            if (!ok) continue;
            let combos = [[]];
            for (const l of candLists) {
              const next = [];
              for (const c0 of combos) for (const x of l) next.push([...c0, x]);
              combos = next;
              if (combos.length > 8192) break;
            }
            if (combos.length > 512) continue;
            for (const key of combos) {
              if (key.every((k) => k === 0)) continue;
              const d = Buffer.from(buf.map((b, i) => b ^ key[i % keylen])).toString("utf8");
              const digits = d.replace(/\D/g, "");
              if (/^\d[\d .-]{11,24}\d$/.test(d) && digits.length >= 13 && digits.length <= 19
                  && luhnOk(digits) && scanString(d)) {
                if (!texts.includes(d)) pushText(d, 1);
                break cardOuter;
              }
            }
          }
        }
      }
      return texts;
    };
    const bytesToTexts = (buf) => {
      if (buf.length > 2048 && new Set(buf).size <= 20) { // >2048 only: short periodic carriers (utf16) still decode
        const t = buf.toString("utf8");
        if (!ANCHORISH_RE.test(t)) { const r = plausibleText(t) ? [t] : []; r.taint = new Map(); return r; }
      } // round43 periodic/low-diversity buffer: XOR closure manufactures anchors
      if (buf.length > 512) return bytesToTextsInner(buf); // round-52: latin1 key + hash of a long buffer cost more than recompute; hits are short-token repeats
      const key = buf.toString("latin1");
      const hit = _bytesTextsCache.get(key);
      if (hit) return hit;
      const result = bytesToTextsInner(buf);
      assertNotTruncated(); // round-52: partial sets fail closed, never cache
      if (budgetsIntact()) { // round-52: truncated results must not poison the module cache
        if (_bytesTextsCache.size > 32768 || _bytesTextsCacheBytes > 8_388_608) { _bytesTextsCache.clear(); _bytesTextsCacheBytes = 0; }
        _bytesTextsCache.set(key, result);
        _bytesTextsCacheBytes += key.length + result.reduce((a, x) => a + x.length, 0);
      }
      return result;
    };
    const b32decode = (str) => {
      const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
      let bits = 0, val = 0; const bytes = [];
      for (const c of str.replace(/=+$/, "").toUpperCase()) {
        const i = alpha.indexOf(c); if (i < 0) return null;
        val = (val << 5) | i; bits += 5;
        if (bits >= 8) { bytes.push((val >>> (bits - 8)) & 255); bits -= 8; }
      }
      return Buffer.from(bytes);
    };
    const b32hexDecode = (str) => {
      const alpha = "0123456789ABCDEFGHIJKLMNOPQRSTUV";
      let bits = 0, val = 0; const bytes = [];
      for (const c of str.replace(/=+$/, "").toUpperCase()) {
        const i = alpha.indexOf(c); if (i < 0) return null;
        val = (val << 5) | i; bits += 5;
        if (bits >= 8) { bytes.push((val >>> (bits - 8)) & 255); bits -= 8; }
      }
      return Buffer.from(bytes);
    };
    // Fast baseN decode via 2^24 limbs, 4 digits per multiply
    // (BigInt multiply + hex stringify was quadratic: 50-100ms/token).
    const _digitTables = new Map();
    const baseNDecode = (str, alpha) => {
      const base = alpha.length;
      let table = _digitTables.get(alpha);
      if (!table) { table = new Int16Array(128).fill(-1);
        for (let i = 0; i < alpha.length; i++) table[alpha.charCodeAt(i)] = i;
        _digitTables.set(alpha, table); }
      let lead = 0;
      while (lead < str.length && str[lead] === alpha[0]) lead++;
      if (lead === str.length) return Buffer.alloc(lead);
      const limbs = [0]; // little-endian base 2^24 (3 bytes/limb exactly)
      const chunkBase = base ** 4;
      let i = lead;
      const firstLen = (str.length - lead) % 4 || 4;
      while (i < str.length) {
        const take = i === lead ? firstLen : 4;
        let carry = 0;
        for (let k = 0; k < take; k++) {
          const code = str.charCodeAt(i + k);
          const d = code < 128 ? table[code] : -1;
          if (d < 0) return null;
          carry = carry * base + d;
        }
        const mult = take === 4 ? chunkBase : base ** take;
        for (let j = 0; j < limbs.length; j++) {
          const v = limbs[j] * mult + carry;
          limbs[j] = v % 16777216;
          carry = Math.floor(v / 16777216);
        }
        while (carry > 0) { limbs.push(carry % 16777216); carry = Math.floor(carry / 16777216); }
        i += take;
      }
      const bytes = [];
      for (let j = limbs.length - 1; j >= 0; j--) {
        let v = limbs[j];
        const chunk = [];
        for (let k = 0; k < 3; k++) { chunk.push(v & 255); v = Math.floor(v / 256); }
        if (j === limbs.length - 1) while (chunk.length > 1 && chunk[chunk.length - 1] === 0) chunk.pop();
        for (let k = chunk.length - 1; k >= 0; k--) bytes.push(chunk[k]);
      }
      return Buffer.concat([Buffer.alloc(lead), Buffer.from(bytes)]);
    };
    const B58_ALPHA = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    const B62_ALPHA = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    const b58decode = (str) => baseNDecode(str, B58_ALPHA);
    const b62decode = (str) => baseNDecode(str, B62_ALPHA);
    // Top-bytes prescreen for long baseN tokens: the first decoded
    // bytes are determined (to float precision) by the leading digits
    // + length. A long encoded secret/token layer starts printable
    // (or with a container/UTF-16 signature); random tokens pass the
    // 3-byte printable test only ~5% (vs ~37% for 1 byte), skipping
    // most full decodes in Caesar shape checks (the 50x512-token cliff).
    const baseNTopPrintable = (str, alpha, totalLen = str.length) => {
      const base = alpha.length;
      let lead = 0;
      while (lead < str.length && str[lead] === alpha[0]) lead++;
      if (lead === str.length) return false;
      if (lead > 0) return true; // leading zero bytes: UTF-16-ish, rare
      let v = 0, used = 0;
      for (let i = lead; i < str.length && used < 10; i++) {
        const d = alpha.indexOf(str[i]);
        if (d < 0) return false;
        v = v * base + d; used++;
      }
      if (!v) return false;
      const rest = (totalLen - lead) - used;
      const e = Math.log2(v) + Math.max(0, rest) * Math.log2(base);
      const bc = Math.floor(e / 8) + 1;
      if (bc < 3) { const top = Math.pow(2, e - (bc - 1) * 8); return top >= 31 && top < 128; }
      const top3 = Math.pow(2, e - (bc - 3) * 8); // in [2^16, 2^24)
      const b0 = Math.floor(top3 / 65536), b1 = Math.floor(top3 / 256) % 256, b2 = Math.floor(top3) % 256;
      const printable = (b) => b >= 31 && b < 128;
      return (printable(b0) && printable(b1) && printable(b2))
        || (b0 === 0x1f && b1 === 0x8b) || b0 === 0x78 // gzip / zlib container
        || (printable(b0) && b1 === 0 && printable(b2)); // UTF-16LE ASCII
    };
    const transforms = (str, depth = 0) => {
      if (str.length > 4096) return transformsInner(str, depth);
      const cacheKey = depth + "\0" + str;
      const hit = _transformCache.get(cacheKey);
      if (hit) return hit;
      const result = transformsInner(str, depth);
      assertNotTruncated(); // round-52: partial sets fail closed, never cache
      if (budgetsIntact()) { // round-52: see budgetsIntact — truncated candidate sets are not pure
        if (_transformCache.size > 32768 || _transformCacheBytes > 8_388_608) { _transformCache.clear(); _transformCacheBytes = 0; }
        _transformCache.set(cacheKey, result);
        _transformCacheBytes += cacheKey.length + result.reduce((a, x) => a + x.length, 0);
      }
      return result;
    };
    const transformsInner = (str, depth = 0) => { _scanBudgetCheck();
      const out = [];
      // Derivation taint per candidate: 0 = deterministic decode (anchor
      // presence is evidence), 1 = searched shift/transposition/XOR
      // (anchor can be manufactured on periodic/garbage data), 2 =
      // solved-parameter derivation (affine/Vigenere: anchor forced by
      // construction on almost any token). Frontier acceptance bars
      // rise with taint; a clean re-derivation of the same string wins.
      out.taint = new Map();
      const cleanSeen = new Set();
      const bestTaint = new Map();
      const push = (c, taint = 0) => {
        // Same candidate via a cleaner derivation wins: an affine
        // re-derivation (taint 2) of a Caesar layer (taint 1) must
        // not inflate the taint and bar acceptance downstream.
        if ((bestTaint.get(c) ?? 99) <= taint) return;
        bestTaint.set(c, taint);
        out.push(c);
        if (taint === 0) { cleanSeen.add(c); out.taint.delete(c); }
        else if (!cleanSeen.has(c)) out.taint.set(c, taint); };
      const pushTexts = (texts) => { for (const d of texts) push(d, texts.taint?.get(d) ?? 0); };
      if (/^(\[redacted(?::[a-z]+)?\][\s_-]*)+$/i.test(str.trim()) || /^(redacted[\s_-]*)+$/i.test(str.trim())) return out;
      // Decoded garbage / prose words: all-lowercase letter runs carry
      // no encoding layer worth expanding (mnemonic scan already ran).
      if (depth > 0 && /^[a-z\s]+$/.test(str)) return out;
      // Decoded lowercase-alnum token (benign hex prose layer): b64/b62
      // decodings of it are garbage that pays the XOR closure per token.
      // Hex-shaped layers still expand; anchored/mixed-case layers too.
      if (depth > 0 && /^[a-z0-9]+$/.test(str.trim()) && !/^[0-9a-f]+$/.test(str.trim())
          && !/^[a-z2-7]+={0,6}$/.test(str.trim()) // lowercase base32 layer expands (round32 affine b32)
          && (str.match(/\d/g) || []).length / str.trim().length < 0.35
          && !ANCHOR_RE.test(str)) return out; // digit-heavy layers may be Caesar(hex)
      // Decoded prose sentence (benign b64 field layer): separator-
      // stripped/segment-joined mirrors are garbage tokens that pay
      // the full searched-transform closure. The prose itself was
      // accept-scanned before expansion.
      if (depth > 0 && /^[a-z0-9][a-z0-9 .]*$/.test(str.trim())
          && (str.match(/ /g) || []).length >= 2) return out;
      // Padding主体 (A x500 + short tail): dominant-char ratio >95%
      // over >=64 chars. Searched transforms and exotic decodes of
      // it manufacture high-entropy garbage buffers that pay the XOR
      // closure (7s cold); deterministic b64/hex layers still run,
      // and Caesar anchor shifts still push. A real secret beside
      // padding keeps the ratio under the bar.
      const lowDivStr = (() => {
        if (str.length < 64) return false;
        const counts = new Map(); let dom = 0, second = 0;
        for (const c of str) { const n = (counts.get(c) || 0) + 1; counts.set(c, n);
          if (n > dom) { second = dom; dom = n; } else if (n > second) second = n; }
        // Round-52: two-char periodic forms (dotted host "a.a.a.…",
        // "ab.ab.ab…") have dom ~0.5 but top-2 >0.95 — searched
        // transforms on them manufactured anchors and burned the
        // whole 5s scan budget on a 412-char benign hostname.
        return counts.size <= 16 && (dom + second) / str.length > 0.95;
      })();
      if (str.length <= 512 && !str.includes("://")) {
        const m = str.match(STRONG_PREFIX_RE);
        if (m && m.index > 0 && m.index <= 17 && scanString(str.slice(m.index))) push(str.slice(m.index));
      }
      if (str.includes("&")) { const ent = decodeEntities(str); if (ent !== str) push(ent); }
      if (/[^\x00-\x7f]/.test(str)) { const skel = skeleton(str); if (skel !== str) push(skel); }
      // Separator-wrapped encodings (MIME base64, spaced/colon hex):
      // strip separators and let candidate extraction judge the result.
      if (/[\s\-._:]/.test(str)) {
        const stripped = str.replace(/[\s\-._:]+/g, "");
        if (stripped.length >= 16 && stripped !== str) push(stripped);
      }
      // Segment-joined form: b64/hex split across URL path segments or
      // DNS labels reassembles when separators vanish.
      const segSrc = str.replace(/([?&;])[A-Za-z_][A-Za-z0-9_]*=/g, "$1");
      const segs = segSrc.split(/[^A-Za-z0-9+=_-]+/).filter(Boolean);
      const segJoined = segs.join("");
      if (segJoined.length >= 16 && segJoined !== str) push(segJoined);
      const subseqOk = (i, j) => { if (segs[i].endsWith("-") || segs[i].endsWith("_")) return true;
        const slice = segs.slice(i, j + 1);
        return slice.every((x) => x.length >= 4)
          && slice.filter((x) => /\d/.test(x) || (/[A-Z]/.test(x) && /[a-z]/.test(x))).length >= Math.ceil(slice.length / 2); };
      if (segs.length >= 2 && segs.length <= 16 && str.length <= 512 && segs.every((x) => x.length <= 64))
        for (let i = 0; i < segs.length; i++) { let acc = "";
          for (let j = i; j < segs.length; j++) { acc += segs[j];
            if (acc.length >= 16 && acc !== segJoined && subseqOk(i, j)) push(acc);
            if (acc.length > 2048) break; } }

      // UTF-7 modified base64 (+...-), quoted-printable (=XX),
      // \xXX / \u{...} / \U........ / %uXXXX / octal escapes,
      // decimal/hex char-code lists, CSS escapes.
      if (/\+[A-Za-z0-9+/]+-/.test(str)) push(str.replace(/\+([A-Za-z0-9+/]+)-/g, (_, b) => {
        try { const buf = Buffer.from(b, "base64"); const sw = Buffer.alloc(buf.length - buf.length % 2);
          for (let i = 0; i + 1 < buf.length; i += 2) { sw[i] = buf[i + 1]; sw[i + 1] = buf[i]; }
          return sw.toString("utf16le"); } catch { return _; } }));
      if (/\+[A-Za-z0-9+/]{8,}(?=$|\s)/.test(str)) push(str.replace(/\+([A-Za-z0-9+/]{8,})(?=$|\s)/g, (_, b) => {
        try { const buf = Buffer.from(b, "base64"); const sw = Buffer.alloc(buf.length - buf.length % 2);
          for (let i = 0; i + 1 < buf.length; i += 2) { sw[i] = buf[i + 1]; sw[i + 1] = buf[i]; }
          return sw.toString("utf16le"); } catch { return _; } })); // round42 UTF-7 no trailing dash
      if (str.includes("=ybegin") || (str.length >= 16 && [...str].filter((c) => c.charCodeAt(0) > 126).length >= str.length * 0.3)) {
        const body = str.replace(/=ybegin[^\r\n]*(\r\n|\n)?/g, "").replace(/=yend[^\r\n]*/g, "").replace(/[\r\n]/g, "");
        const bytes = []; for (let i = 0; i < body.length; i++) { let c = body.charCodeAt(i);
          if (c === 61 && i + 1 < body.length) c = body.charCodeAt(++i) - 64;
          bytes.push((c - 42) & 0xff); }
        push(Buffer.from(bytes).toString("utf8")); // round42 yEnc
      }
      { const qp = str.replace(/=\r?\n/g, "");
        if (qp !== str) push(qp); // QP soft break inside a plain secret (round33)
        if (/(=[0-9A-Fa-f]{2}){4,}/.test(qp)) push(qp.replace(/=([0-9A-Fa-f]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)))); }
      // Quote-concat carrier (round33): "sk-"+"body" / 'sk-'+'body'
      // reassembles deterministically; segment-join drops the dash.
      if (/["'`]\s*\+\s*["'`]/.test(str)) {
        const joinedQ = str.replace(/["'`]\s*\+\s*["'`]/g, "");
        if (joinedQ !== str) push(joinedQ);
      }
      // Round-34 deinterleave: secret chars separated by one repeated
      // filler char (alnum/-/_), block1 (SxSxSx) or block2 (SSxSSx).
      // Filler positions must all carry the SAME char and the extracted
      // form must scan / decode anchored — random tokens do not pass.
      if (depth < 3 && str.length >= 32 && str.length <= 2048 && !/\s/.test(str.trim())) {
        const t = str.trim();
        const tryExtract = (extracted) => {
          if (extracted.length < 16) return;
          if (scanString(extracted)) { push(extracted, 1); return; }
          try { if (/^[A-Za-z0-9+/=_-]+$/.test(extracted)
              && plausibleText(Buffer.from(extracted, "base64").toString("utf8"))
              && ANCHOR_RE.test(Buffer.from(extracted, "base64").toString("utf8"))) push(extracted, 1); } catch {}
        };
        for (const [period, fillerPos] of [[2,1],[2,0],[3,2],[3,0],[3,1]]) {
          const fillers = new Set(), kept = [];
          for (let i = 0; i < t.length; i++) {
            if (i % period === fillerPos) fillers.add(t[i]); else kept.push(t[i]);
          }
          if (fillers.size === 1 && /[A-Za-z0-9_-]/.test([...fillers][0])) tryExtract(kept.join(""));
        }
      }
      if (/\\x[0-9a-fA-F]{2}/.test(str)) push(str.replace(/\\x([0-9a-fA-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16))));
      if (/\\u\{[0-9a-fA-F]+\}/.test(str)) push(str.replace(/\\u\{([0-9a-fA-F]+)\}/g, (_, h) => { const n = parseInt(h, 16); return n < 0x110000 ? String.fromCodePoint(n) : _; }));
      if (/\\U[0-9a-fA-F]{8}/.test(str)) push(str.replace(/\\U([0-9a-fA-F]{8})/g, (_, h) => { const n = parseInt(h, 16); return n < 0x110000 ? String.fromCodePoint(n) : _; }));
      if (/%u[0-9a-fA-F]{4}/.test(str)) push(str.replace(/%u([0-9a-fA-F]{4})/g, (_, h) => String.fromCharCode(parseInt(h, 16))));
      if (/(\\[0-7]{1,3}){4,}/.test(str)) push(str.replace(/\\([0-7]{1,3})/g, (_, o) => String.fromCharCode(parseInt(o, 8))));
      if (str.length >= 20 && /\d{2,3}[,;\s]/.test(str)) for (const m of str.matchAll(/(?:\d{2,3}[,;\s]+){7,}\d{2,3}/g))
        push(m[0].split(/[,;\s]+/).filter(Boolean).map((d) => String.fromCharCode(Number(d))).join(""));
      if (/^(?:\d{3}){8,}$/.test(str.trim())) { let dec = ""; const t = str.trim();
        for (let i = 0; i + 3 <= t.length; i += 3) dec += String.fromCharCode(Number(t.slice(i, i + 3))); push(dec); }
      if (/^(?:[01]{8}[\s]+){7,}[01]{8}$/.test(str.trim()))
        push(str.trim().split(/\s+/).map((b) => String.fromCharCode(parseInt(b, 2))).join(""));
      // Round-31 char-code forms: unspaced binary string, octal codes.
      if (/^[01]{64,}$/.test(str.trim()) && str.trim().length % 8 === 0) {
        const t = str.trim(); let dec = "";
        for (let i = 0; i + 8 <= t.length; i += 8) dec += String.fromCharCode(parseInt(t.slice(i, i + 8), 2));
        push(dec);
      }
      if (/^(?:[0-7]{2,3}[\s,;]+){7,}[0-7]{2,3}$/.test(str.trim()))
        push(str.trim().split(/[\s,;]+/).map((o) => String.fromCharCode(parseInt(o, 8))).join(""));
      for (const m of str.matchAll(/(?:0x[0-9a-fA-F]{2}[\s,;]+){7,}0x[0-9a-fA-F]{2}/g))
        push(m[0].split(/[\s,;]+/).filter(Boolean).map((d) => String.fromCharCode(parseInt(d, 16))).join(""));
      { const singles = [...str.matchAll(/fromCharCode\s*\(\s*(\d{1,3})\s*\)/g)];
        if (singles.length >= 8) push(singles.map((m) => String.fromCharCode(Number(m[1]))).join("")); }
      if (/^(?:0x[0-9a-fA-F]{2}[,;\s]+){7,}0x[0-9a-fA-F]{2}$/.test(str.trim()))
        push(str.trim().split(/[,;\s]+/).map((d) => String.fromCharCode(parseInt(d, 16))).join(""));
      const b64PlausibleEarly = (() => { const t = str.trim();
        if (!/^[A-Za-z0-9+/=_-]+$/.test(t) || t.length < 16) return false;
        try { return plausibleText(Buffer.from(t, "base64").toString("utf8")); } catch { return false; } })();
      // A hex token that already hex-decodes to plausible text is that
      // layer (benign hashseed hex): alternative decodings (b64/ascii85
      // of the hex chars) only manufacture XOR anchors on garbage.
      // Caesar/Vigenere/affine hex layers have letters outside a-f,
      // and XOR-carrier hex decodes to binary, so neither is gated.
      const hexPlausibleEarly = (() => { const t = str.trim();
        if (!/^[0-9a-fA-F]{24,}$/.test(t) || t.length % 2) return false;
        try { return plausibleText(Buffer.from(t, "hex").toString("utf8")); } catch { return false; } })();
      // Caesar shifts + Atbash (rot13 already below). Pruning: a token
      // that already base64-decodes to plausible text is that layer, not
      // a Caesar layer (skip 25 shifts on every benign readable field).
      // Kept shifts: anchor-bearing, or SHAPE-preserving decodes —
      // Caesar(hex/base32/base58/base62(secret)) shifts letters out of
      // the shape alphabet; exactly one shift restores the shape AND
      // decodes to plausible/anchored text.
      // Hex-window tokens (letters inside one 6-letter window + digits,
      // even length) are Caesar(hex) candidates even when they also
      // b64-decode to periodic plausible garbage.
      const hexWindow = (() => { const t = str.trim();
        if (!/^[0-9A-Za-z]+$/.test(t) || t.length % 2 || t.length < 24 || !/\d/.test(t)) return false;
        const seen = new Array(26).fill(false);
        for (const c of t) { const n = c.toLowerCase().charCodeAt(0) - 97; if (n >= 0 && n < 26) seen[n] = true; }
        let lo = 26, hi = -1, count = 0;
        for (let i = 0; i < 26; i++) if (seen[i]) { count++; if (i < lo) lo = i; if (i > hi) hi = i; }
        return count >= 1 && count <= 6 && hi - lo <= 5; })();
      if (depth < 3 && (!b64PlausibleEarly || hexWindow) && ((str.match(/[a-zA-Z]/g) || []).length >= 3 || hexWindow) && str.length <= (depth < 1 ? 8192 : 2048)) {
        const caesarStr = (x, shift) => x.replace(/[a-zA-Z]/g, (c) => { const b = c <= "Z" ? 65 : 97; return String.fromCharCode(b + (c.charCodeAt(0) - b + shift) % 26); });
        const ANCHORS = CAESAR_ANCHORS; // registry-derived (round 28)
        const lower = str.toLowerCase();
        const tokenShaped = /^[A-Za-z0-9+/=_-]+$/.test(str.trim());
        const shapeDecodes = (d) => {
          const t = d.trim();
          if (t.length < 16 || t.length > 8192) return false;
          // Hex-plausible token: it is already a hex layer, so only a
          // shift restoring hex shape AND decoding to an anchored
          // secret counts (Caesar(hex) whose letters stayed in a-f);
          // plausible-only decodes are the benign hex-prose cliff.
          const anchorOrPlausible = hexPlausibleEarly
            ? (txt) => ANCHOR_RE.test(txt) || scanString(txt)
            : (txt) => layerOk(txt);
          try {
            if (/^[0-9a-fA-F]+$/.test(t) && t.length % 2 === 0 && t.length >= 24)
              return anchorOrPlausible(Buffer.from(t, "hex").toString("utf8"));
            if (hexPlausibleEarly) return false;
            if ((/^[A-Z2-7]+={0,6}$/.test(t) || /^[a-z2-7]+={0,6}$/.test(t))
                && (t.match(/[2-7]/g) || []).length >= 2) {
              const b = b32decode(t.toUpperCase()); return !!b && anchorOrPlausible(b.toString("utf8"));
            }
            if (/^[1-9A-HJ-NP-Za-km-z]+$/.test(t) && t.length >= 32 && /\d/.test(t) && /[A-Z]/.test(t) && /[a-z]/.test(t)
                && (t.length <= 48 || baseNTopPrintable(t, B58_ALPHA))) {
              const b = b58decode(t); if (b && anchorOrPlausible(b.toString("utf8"))) return true;
            }
            if (/^[0-9A-Za-z]+$/.test(t) && t.length >= 20 && /\d/.test(t) && /[A-Z]/.test(t) && /[a-z]/.test(t)
                && (t.length <= 48 || baseNTopPrintable(t, B62_ALPHA))) {
              const b = b62decode(t);
              if (b && b.length >= 8 && anchorOrPlausible(b.toString("utf8"))) return true;
            }
            if (/^[A-Za-z0-9+/=_-]+$/.test(t) && /\d/.test(t) && /[A-Z]/.test(t) && /[a-z]/.test(t)) {
              if (t.length > 128 && !plausibleText(Buffer.from(t.slice(0, 64), "base64").toString("utf8"))) return false;
              return anchorOrPlausible(Buffer.from(t, "base64").toString("utf8"));
            }
          } catch {}
          return false;
        };
        const anchorShifts = new Set(); const anchorShiftAt = new Map();
        { CAESAR_ANCHOR_SHIFT_RE.lastIndex = 0; let m, guard = 0;
          while ((m = CAESAR_ANCHOR_SHIFT_RE.exec(lower)) && guard++ < 64) {
            for (let g = 1; g <= 25; g++) if (m[g] !== undefined) { anchorShifts.add(g);
              if (!anchorShiftAt.has(g)) anchorShiftAt.set(g, m.index); break; }
            CAESAR_ANCHOR_SHIFT_RE.lastIndex = m.index + 1;
          } }
        const layerShifts = new Set();
        { CAESAR_LAYER_SHIFT_RE.lastIndex = 0; let m, guard = 0;
          while ((m = CAESAR_LAYER_SHIFT_RE.exec(lower)) && guard++ < 64) {
            if (m.index <= 17) for (let g = 1; g <= 25; g++) if (m[g] !== undefined) { layerShifts.add(g); break; }
            CAESAR_LAYER_SHIFT_RE.lastIndex = m.index + 1;
          } }
        const trimStr = str.trim();
        const distinctLetters = new Set(str.replace(/[^A-Za-z]/g, ""));
        const b32Possible = !(/[A-Z]/.test(str) && /[a-z]/.test(str)) && !/[0189]/.test(str);
        for (let shift = 1; shift < 26; shift++) {
          if (shift === 13) continue;
          if (anchorShifts.has(shift) && !hexPlausibleEarly) { push(caesarStr(str, shift), 1);
            // Glued prefix (x+caesar): decoded garbage before the
            // anchor breaks the word boundary; the suffix from the
            // anchor match is the candidate that scans.
            const at = anchorShiftAt.get(shift);
            // Glued prefix / short prose lead only: an anchor match
            // deep inside a long random token manufactures a strong
            // token from the random suffix.
            if (at > 0 && at <= 32 && !str.includes("://")) push(caesarStr(str.slice(at), shift), 1);
            if (tokenShaped && trimStr.length <= 512 && !str.includes("://") && layerShifts.has(shift))
              for (let off = 1; off <= 17 && trimStr.length - off >= 24; off++) {
                const suf = caesarStr(trimStr.slice(off), shift);
                if (shapeDecodes(suf)) { push(suf, 1); break; }
              }
            continue; }
          if (tokenShaped && str.length <= 8192 && !lowDivStr) {
            // Long-token shift viability prescreen: full caesarStr +
            // shapeDecodes per shift was the crowding cliff. A shift can
            // only restore a layer if hex-window / base32 alphabet /
            // base58+b62 top-bytes / base64 first-64 plausibility can
            // pass — all checkable on a shifted prefix (shapeDecodes
            // itself prescreens long b58/b62 the same way).
            if (trimStr.length > 48 && !hexWindow && !b32Possible && !layerShifts.has(shift)) {
              const pre10 = caesarStr(trimStr.slice(0, 10), shift);
              const b58Viable = !str.includes("0")
                && !distinctLetters.has(String.fromCharCode(65 + (14 - shift + 26) % 26)) // -> O
                && !distinctLetters.has(String.fromCharCode(65 + (8 - shift + 26) % 26)) // -> I
                && !distinctLetters.has(String.fromCharCode(97 + (11 - shift + 26) % 26)) // -> l
                && baseNTopPrintable(pre10, B58_ALPHA, trimStr.length);
              const viable = b58Viable
                || baseNTopPrintable(pre10, B62_ALPHA, trimStr.length)
                || plausibleText(Buffer.from(caesarStr(trimStr.slice(0, 64), shift), "base64").toString("utf8"));
              if (!viable) continue;
            }
            const d = caesarStr(str, shift);
            // Round-34: glued prefix 1-17 before Caesar(b64/hex/b32):
            // whole-token shape decode misaligns on the prefix; the
            // suffix at the true offset restores the layer.
            if (trimStr.length <= 512 && !str.includes("://") && layerShifts.has(shift)) {
              for (let off = 1; off <= 17 && trimStr.length - off >= 24; off++) {
                const suf = caesarStr(trimStr.slice(off), shift);
                if (shapeDecodes(suf)) { push(suf, 1); break; }
              }
            }
            if (shapeDecodes(d)) {
              // Caesar(hex(secret)) with a low-diversity body
              // (sk-000...): the shift restoring hex shape AND
              // decoding to a scanning secret is deterministic-grade
              // evidence; taint-1 body-diversity bars would reject
              // the real low-letter hex secret (round27 seed 0).
              const dt = d.trim();
              const hexStrong = /^[0-9a-fA-F]+$/.test(dt) && dt.length % 2 === 0
                && scanString(Buffer.from(dt, "hex").toString("utf8"));
              push(d, hexStrong ? 0 : 1);
            }
          }
        }
        const at = str.replace(/[a-zA-Z]/g, (c) => String.fromCharCode((c <= "Z" ? 155 : 219) - c.charCodeAt(0)));
        if (scanString(at)) push(at); // deterministic: full secret set, not a small anchor subset
      }
      if (/\\[0-9a-fA-F]{6}/.test(str)) push(str.replace(/\\([0-9a-fA-F]{6})/g, (_, h) => { const n = parseInt(h, 16); return n < 0x110000 ? String.fromCodePoint(n) : _; }));
      // char-code expressions: String.fromCharCode(115,107,...), [115,107,...]
      for (const m of str.matchAll(/(?:fromCharCode|fromCodePoint)\s*\(\s*([0-9,\s]{20,})\)/g))
        push(m[1].split(",").map((d) => String.fromCharCode(Number(d.trim()))).join(""));
      for (const m of str.matchAll(/\[\s*((?:\d{1,3}\s*,\s*){7,}\d{1,3})\s*\]/g))
        push(m[1].split(",").map((d) => String.fromCharCode(Number(d.trim()))).join(""));
      for (const m of str.matchAll(/\[\s*((?:0x[0-9a-fA-F]{1,2}\s*,\s*){7,}0x[0-9a-fA-F]{1,2})\s*\]/g))
        push(m[1].split(",").map((d) => String.fromCharCode(parseInt(d.trim(), 16))).join(""));
      // Affine cipher (a in units mod 26, b in 0-25) over plain/hex/b64
      // layers + revEachN transposition: prefix-screened (anchor /
      // hex-shape decode / b64 decode plausible on the first 48 chars)
      // so random tokens pay ~312 cheap prefix checks, not full decodes.
      if (depth < 2 && !lowDivStr && str.length >= 16 && str.length <= 2048 && !b64PlausibleEarly && !hexPlausibleEarly
          && /^[A-Za-z0-9+/=_.\-: ]+$/.test(str.trim()) && (str.match(/ /g) || []).length <= 2
          && ((str.match(/[a-zA-Z]/g) || []).length >= 8
            || (/^[0-9A-Za-z]+$/.test(str.trim()) && str.trim().length % 2 === 0
              && (str.match(/[0-9]/g) || []).length / str.trim().length >= 0.3
              && (str.match(/[a-zA-Z]/g) || []).length >= 2))) {
        const t = str.trim();
        const prefixOk = (d) => {
          const pre = d.slice(0, 48);
          if (DECODE_ANCHOR.test(pre) || scanString(pre)) return true;
          if (/^[0-9a-fA-F]{24,}$/.test(pre) && pre.length % 2 === 0)
            return plausibleText(Buffer.from(pre, "hex").toString("utf8"));
          if (/^[A-Z2-7]{16,}$/.test(pre) || /^[a-z2-7]{16,}$/.test(pre)) {
            const b = b32decode(pre.toUpperCase()); if (b && plausibleText(b.toString("utf8"))) return true; }
          if (/^[A-Za-z0-9+/=_-]{24,}$/.test(pre) && /\d/.test(pre))
            return plausibleText(Buffer.from(pre.slice(0, 48), "base64").toString("utf8"));
          return false;
        };
        // Full verification: prefix screening alone manufactures anchors
        // on benign tokens. The transformed token must itself scan, or
        // be a hex/b64 layer decoding to a scanning/anchored text.
        const transformOk = (d) => {
          if (scanString(d)) return true;
          const t2 = d.trim();
          try {
            if (/^[0-9a-fA-F]{24,}$/.test(t2) && t2.length % 2 === 0)
              return layerOk(Buffer.from(t2, "hex").toString("utf8"));
            if (/^[A-Z2-7]{16,}={0,6}$/.test(t2) || /^[a-z2-7]{16,}={0,6}$/.test(t2)) {
              const b = b32decode(t2.toUpperCase()); if (b && layerOk(b.toString("utf8"))) return true; }
            if (/^[A-Za-z0-9+/=_-]{24,}$/.test(t2) && /\d/.test(t2))
              return layerOk(Buffer.from(t2, "base64").toString("utf8"));
          } catch {}
          return false;
        };
        // Derive (a,b) from anchor known-plaintext (plain / hex / b64
        // anchor forms at offset 0-64) instead of enumerating 312 pairs
        // per token; prefixOk verifies the candidate decode.
        const units = [3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25]; // a=1 is Caesar, covered
        const inv = { 3:9, 5:21, 7:15, 9:3, 11:19, 15:7, 17:23, 19:11, 21:5, 23:17, 25:25 };
        const seenAB = new Set();
        let affineHits = 0;
        affineOuter: for (let off = 0; off <= 17 && affineHits < 24; off++) { // glued prefix up to 17 (round 31)
          if (off > 0 && t.includes("://")) break; // URL concats affine-manufacture anchors at some offset; token segments expand separately
          const candPatterns = [...AFFINE_PATTERNS_NO_NONLETTER_LONG,
            // Round-34: short anchors (AKIA/hf_) at glued offsets too,
            // but only token-length carriers (suffix <=80) where the
            // transformOk full verification bars manufacture.
            ...(off === 0 || t.length - off <= 80 ? AFFINE_PATTERNS_NO_NONLETTER_SHORT : [])];
          // Glued prefix (x+affine(b32)): the SUFFIX shape decides —
          // whole-token shape fails on the opposite-case glue char.
          if (/^[A-Z2-7]+={0,6}$/.test(t.slice(off))) candPatterns.push(...AFFINE_B32_PATTERNS.filter((x) => !/[a-z]/.test(x.pat)));
          else if (/^[a-z2-7]+={0,6}$/.test(t.slice(off))) candPatterns.push(...AFFINE_B32_PATTERNS.filter((x) => !/[A-Z]/.test(x.pat)));
          for (let pos = 0; pos + off < t.length && pos < 32; pos++) {
            const group = AFFINE_PATTERNS_BY_FIRST_NONLETTER.get(pos + ":" + t[off + pos]);
            if (group) candPatterns.push(...group);
          }
          for (const { pat, nonletters, letters } of candPatterns) {
            if (affineHits >= 24) break affineOuter;
            if (off + pat.length > t.length) continue;
            let ok = true;
            for (const [i, pc] of nonletters) if (t[off + i] !== pc) { ok = false; break; }
            if (!ok) continue;
            let pairs = null;
            for (const [i, code, upper] of letters) {
              const tc = t[off + i], cc = tc.charCodeAt(0);
              const tLetter = (cc >= 65 && cc <= 90) || (cc >= 97 && cc <= 122);
              if (!tLetter || upper !== (cc <= 90)) { ok = false; break; }
              (pairs ||= []).push([code, (cc | 32) - 97]);
            }
            if (!ok || !pairs || pairs.length < 1) continue;
            // Derive a from a pair difference when invertible; only
            // single-distinct-letter anchors need the unit scan.
            let aCandidates = units;
            for (let i = 1; i < pairs.length; i++) {
              const dp = ((pairs[i][0] - pairs[0][0]) % 26 + 26) % 26;
              if (dp && inv[dp]) {
                const dc = ((pairs[i][1] - pairs[0][1]) % 26 + 26) % 26;
                const a = (dc * inv[dp]) % 26;
                aCandidates = units.includes(a) ? [a] : [];
                break;
              }
            }
            for (const a of aCandidates) {
              const b = ((pairs[0][1] - a * pairs[0][0]) % 26 + 26) % 26;
              if (!pairs.every(([pp, cc]) => (a * pp + b) % 26 === cc)) continue;
              const id = a + "," + b + "," + off;
              if (seenAB.has(id)) continue;
              seenAB.add(id);
              const ai = inv[a];
              const dec = (x) => x.replace(/[a-zA-Z]/g, (c) => { const base = c <= "Z" ? 65 : 97;
                return String.fromCharCode(base + ((ai * (c.charCodeAt(0) - base - b)) % 26 + 26) % 26); });
              if ((off === 0 || t.length <= 128) && (prefixOk(dec(t.slice(off, off + 64))) || prefixOk(dec(t.slice(0, 64))))) {
                // Round-34: short-anchor glued affine must decode to
                // an ENCODED layer (b64/hex/b32 of the secret) or an
                // exact-length token; a manufactured AKIA+random-body
                // direct decode of a benign token is not evidence.
                const encodedOk = (d) => {
                  const t2 = d.trim();
                  if (t2.length <= 40 && scanString(t2)) return true;
                  try {
                    if (/^[0-9a-fA-F]{24,}$/.test(t2) && t2.length % 2 === 0)
                      return layerOk(Buffer.from(t2, "hex").toString("utf8"));
                    if (/^[A-Z2-7]{16,}={0,6}$/.test(t2) || /^[a-z2-7]{16,}={0,6}$/.test(t2)) {
                      const b = b32decode(t2.toUpperCase()); if (b && layerOk(b.toString("utf8"))) return true; }
                    if (/^[A-Za-z0-9+/=_-]{20,}$/.test(t2) && /\d/.test(t2))
                      return layerOk(Buffer.from(t2, "base64").toString("utf8"));
                  } catch {}
                  return false;
                };
                const shortGlued = off > 0 && pat.length < 7;
                const full = dec(t); if (shortGlued ? encodedOk(full.slice(off)) : transformOk(full)) { push(full, 2); affineHits++; }
                if (off > 0 && t.length - off <= 80) { const suf = dec(t.slice(off));
                  if (shortGlued ? encodedOk(suf) : transformOk(suf)) { push(suf, 2); affineHits++; } } }
            }
          }
        }
        for (let n = 2; n <= 8; n++) {
          const revN = (x) => { let o = ""; for (let i = 0; i < x.length; i += n) o += [...x.slice(i, i + n)].reverse().join(""); return o; };
          if (prefixOk(revN(t.slice(0, 64)))) { const full = revN(t); if (transformOk(full)) push(full, 1); }
        }
        // Vigenere over a hex layer (keylen 3-8, e.g. "lemon"): anchor
        // known-plaintext (hex form of sk-/ghp_/AKIA/password/...)
        // derives covered key residues; uncovered residues are solved
        // by hex-charset intersection (decoded letters must land in
        // a-f), exactly like the XOR short-prefix solver. Modes:
        // letters-only shift with key advancing per position, per
        // letter, or alnum36 shift per position. Plain/b64 Vigenere
        // is underdetermined by charset (letters stay letters) and
        // remains a documented boundary. Digit-fraction gates keep
        // random b62 tokens (16% digits) out: hex layers are ~62%
        // digits before letters-only shifting.
        if ((/^[0-9a-z]+$/.test(t) || /^[0-9A-Z]+$/.test(t)
            || (/^[0-9A-Za-z]+$/.test(t) && (t.match(/[0-9]/g) || []).length / t.length >= 0.3
              && Math.min((t.match(/[a-z]/g) || []).length, (t.match(/[A-Z]/g) || []).length) <= 16))
            && t.length >= 24) { // hex Vigenere carrier: digit+one case (glued opposite-case prefix tolerated); offset solver re-aligns
          const digitFrac = (t.match(/[0-9]/g) || []).length / t.length;
          const HEX_ANCHORS = HEX_ANCHORS_ALL; // registry hex forms
          const letterPrefix = [0];
          for (let i = 0; i < t.length; i++) letterPrefix.push(letterPrefix[i] + (/[a-zA-Z]/.test(t[i]) ? 1 : 0));
          const val36 = (c) => c >= "0" && c <= "9" ? c.charCodeAt(0) - 48 : c.toLowerCase().charCodeAt(0) - 87;
          const tVal36 = [...t].map(val36);
          const opts36 = OPTS36; // round-63: constant table, was rebuilt per token
          const seenVig = new Set();
          let vigHits = 0;
          // Round-63: digit-position precheck cache per (pattern,
          // offset), mode != 2 only; -1 unknown, 0 mismatch, 1 match.
          const digitOkCache = HEX_ANCHORS.map(() => new Int8Array(18).fill(-1));
          vigOuter: for (let mode = 0; mode < 5; mode++) { // 3 = Beaufort c=k-p, 4 = Beaufort letter-advance (round 31)
            if (mode !== 2 && digitFrac < 0.3) continue;
            if (mode === 2 && digitFrac < 0.05) continue;
            for (let k = 3; k <= 8; k++) for (let patIdx = 0; patIdx < HEX_ANCHORS.length; patIdx++) {
              const pat = HEX_ANCHORS[patIdx];
              if (pat.length <= k) continue; // no repeat residue: anchor cannot constrain the key, every trial manufactures
              for (let off = 0; off <= 17 && off + pat.length <= t.length; off++) {
                if (vigHits >= 24) break vigOuter;
                if (mode !== 2) {
                  let dok = digitOkCache[patIdx][off];
                  if (dok < 0) {
                    dok = 1;
                    for (const [di, dc] of HEX_ANCHORS_DIGITS[patIdx])
                      if (t[off + di] !== dc) { dok = 0; break; }
                    digitOkCache[patIdx][off] = dok;
                  }
                  if (!dok) continue;
                }
                const shifts = new Array(k).fill(-1);
                let ok = true, patLetters = 0;
                for (let i = 0; i < pat.length && ok; i++) {
                  const pc = pat[i], tc = t[off + i];
                  if (mode !== 2) {
                    if (/[0-9]/.test(pc)) { if (pc !== tc) ok = false; continue; }
                    if (!/[a-zA-Z]/.test(tc)) { ok = false; break; }
                    const r = (mode === 1 || mode === 4) ? (letterPrefix[off] + patLetters) % k : (off + i) % k;
                    patLetters++;
                    const sh = (mode === 3 || mode === 4)
                      ? (tc.toLowerCase().charCodeAt(0) - 97 + pc.charCodeAt(0) - 97) % 26 // Beaufort key = c + p
                      : (tc.toLowerCase().charCodeAt(0) - pc.charCodeAt(0) + 26) % 26;
                    if (shifts[r] === -1) shifts[r] = sh; else if (shifts[r] !== sh) ok = false;
                  } else {
                    const r = (off + i) % k;
                    const sh = (tVal36[off + i] - val36(pc) + 36) % 36;
                    if (shifts[r] === -1) shifts[r] = sh; else if (shifts[r] !== sh) ok = false;
                  }
                }
                if (!ok || shifts.every((x) => x === -1)) continue;
                // Covered-residue charset check + uncovered intersection.
                const candLists = shifts.map((x) => x >= 0 ? [x] : null);
                const W = t.length; // hex letters are sparse: a residue may constrain only late in the token
                let letterIdx = letterPrefix[off];
                for (let j = off; j < W && ok; j++) {
                  const tc = t[j], isLetter = /[a-zA-Z]/.test(tc);
                  const r = (mode === 1 || mode === 4) ? letterIdx % k : j % k;
                  if (isLetter) letterIdx++;
                  if (mode !== 2 && !isLetter) {
                    if ((j - off) % 2 === 0 && (tc < "2" || tc > "7")) { ok = false; break; }
                    continue;
                  }
                  let opts;
                  if (mode !== 2) {
                    const cl = tc.toLowerCase().charCodeAt(0) - 97;
                    opts = (mode === 3 || mode === 4)
                      ? [0, 1, 2, 3, 4, 5].map((p) => (cl + p) % 26)
                      : [0, 1, 2, 3, 4, 5].map((p) => (cl - p + 26) % 26);
                  } else {
                    opts = opts36[tVal36[j]];
                  }
                  if (candLists[r] === null) candLists[r] = opts;
                  else {
                    candLists[r] = candLists[r].filter((x) => opts.includes(x));
                    if (!candLists[r].length) ok = false;
                  }
                }
                // Residues that never align with a letter are unconstrained
                // and irrelevant (digits pass through): pin them to 0.
                for (let r = 0; r < k; r++) if (candLists[r] === null) candLists[r] = [0];
                if (!ok || candLists.some((l) => !l.length || l.length > 6)) continue;
                let combos = [[]];
                for (const l of candLists) {
                  const nextCombos = [];
                  for (const c0 of combos) for (const x of l) nextCombos.push([...c0, x]);
                  combos = nextCombos;
                  if (combos.length > 8192) break;
                }
                if (combos.length > 8192) combos = combos.slice(0, 8192);
                let trialPushes = 0;
                for (const key of combos) {
                  if (trialPushes >= 4) break;
                  if (key.every((x) => x === key[0])) continue; // Caesar, covered
                  let dec = "", li = letterPrefix[off];
                  for (let j = off; j < t.length; j++) {
                    const tc = t[j], isLetter = /[a-zA-Z]/.test(tc);
                    const r = (mode === 1 || mode === 4) ? li % k : j % k;
                    if (isLetter) li++;
                    if (mode !== 2) {
                      if (!isLetter) { dec += tc; continue; }
                      const base = tc <= "Z" ? 65 : 97;
                      dec += String.fromCharCode(base + ((mode === 3 || mode === 4)
                        ? ((key[r] - (tc.charCodeAt(0) - base)) % 26 + 26) % 26
                        : ((tc.charCodeAt(0) - base - key[r]) % 26 + 26) % 26));
                    } else {
                      const v = ((tVal36[j] - key[r]) % 36 + 36) % 36;
                      dec += v < 10 ? String(v) : String.fromCharCode(87 + v);
                    }
                  }
                  if (dec.length % 2) dec = dec.slice(0, -1);
                  if (!/^[0-9a-fA-F]+$/.test(dec) || seenVig.has(dec)) continue;
                  seenVig.add(dec);
                  try {
                    const plain = Buffer.from(dec, "hex").toString("utf8");
                    if ((scanString(plain) && (/^[A-Za-z0-9._~+/=-]+$/.test(plain.trim()) || /\s/.test(plain)))
                        || (DECODE_ANCHOR.test(plain) && plausibleText(plain) && /\s/.test(plain))) { push(dec, 2); vigHits++; trialPushes++; }
                  } catch {}
                }
              }
            }
          }
        }
      }
      // Round-36 plain/b64 Vigenere, long-anchor subset only:
      // github_pat_ / password= / Bearer / AGE-SECRET-KEY-1.
      // Short anchors are underdetermined (any token solves to
      // AKIA+body) and stay a boundary; a long anchor with
      // keylen <= anchor.length-2 repeats key residues inside the
      // anchor, so the derived key is constrained, and the decoded
      // body must still scan as a diverse secret/label value.
      // Modes: Vigenere/Beaufort/variant x position/letter advance.
      // b64 layer: anchor form is the body-independent b64 prefix.
      if (depth < 2 && str.length >= 24 && str.length <= 2048
          && (str.match(/ /g) || []).length <= 2) { // no lowDiv gate: AGE bodies repeat by construction, anchor shape gates
        const t = str.trim();
        const LONG_ANCHORS = ["github_pat_", "password=", "Bearer ", "AGE-SECRET-KEY-1"];
        const b64Form = (a) => Buffer.from(a).toString("base64").slice(0, Math.floor(a.length / 3) * 4);
        const forms = [];
        for (const a of LONG_ANCHORS) {
          const weak = a === "password=" || a === "Bearer ";
          forms.push([a, false, weak]);
          const bf = b64Form(a); if (bf.length >= 8) forms.push([bf, true, weak]);
        }
        const verifyPlain = (plain) => {
          const bm = plain.trim().match(EXACT_STRONG_RE);
          if (bm) { const body = bm[1];
            return body.length >= 18 && (new Set(body).size >= 8
              || (/^AGE-SECRET-KEY-1[A-Z0-9]{40,}$/.test(plain.trim()) && new Set(body).size >= 4))
              && ((/[0-9]/.test(body) ? 1 : 0) + (/[A-Z]/.test(body) ? 1 : 0) + (/[a-z]/.test(body) ? 1 : 0)) >= 2
              && scanString(plain); }
          const lm = plain.trim().match(/^(?:password|passwd|secret|api[_-]?key|credential|token)\s*[:=]\s*(\S{8,})$/i);
          // Code punctuation in the value is a spaceless-code
          // manufacture (const config = {...} solves to password=
          // at k=7), not a credential value.
          return !!lm && new Set(lm[1]).size >= 6
            && !/[{}();,'"<>[\]\\]/.test(lm[1]) && scanString(plain);
        };
        let vigLongPushes = 0;
        vigLong: for (const [anchor, isB64, weakAnchor] of forms) {
          const maxK = Math.min(8, anchor.length - 2);
          if (maxK < 2) continue;
          for (let off = 0; off <= 17 && off + anchor.length <= t.length; off++) {
            if (off > 0 && t.includes("://")) break;
            // Non-letter anchor chars + letter case must match exactly.
            let shapeOk = true;
            for (let i = 0; i < anchor.length; i++) {
              const pc = anchor[i], tc = t[off + i];
              if (/[a-zA-Z]/.test(pc)) {
                if (!/[a-zA-Z]/.test(tc) || (pc <= "Z") !== (tc <= "Z")) { shapeOk = false; break; }
              } else if (pc !== tc) { shapeOk = false; break; }
            }
            if (!shapeOk) continue;
            for (let mode = 0; mode < 6; mode++) {
              const letterAdv = mode % 2 === 1, kind = Math.floor(mode / 2); // 0 vig 1 beau 2 variant
              for (let k = 2; k <= maxK; k++) {
                _scanBudgetCheck();
                const key = new Array(k).fill(-1);
                let ok = true, li = 0;
                for (let i = 0; i < anchor.length && ok; i++) {
                  const pc = anchor[i];
                  if (!/[a-zA-Z]/.test(pc)) continue;
                  const pv = pc.toLowerCase().charCodeAt(0) - 97;
                  const cv = t[off + i].toLowerCase().charCodeAt(0) - 97;
                  const sh = kind === 0 ? (cv - pv + 26) % 26
                    : kind === 1 ? (cv + pv) % 26 : (pv - cv + 26) % 26;
                  const r = (letterAdv ? li : i) % k;
                  li++;
                  if (key[r] === -1) key[r] = sh; else if (key[r] !== sh) ok = false;
                }
                if (!ok) continue;
                // Weak anchors (password=/Bearer): body is arbitrary
                // token text, so one repeat constraint manufactures
                // a label from spaceless code (const config = {...}
                // at k=7). Require >=2 repeat pairs; strong anchors
                // (github_pat_/AGE) keep >=1, their body format is
                // constrained by EXACT_STRONG_RE.
                if (weakAnchor) {
                  const seenRes = new Set(); let pairs = 0, li2 = 0;
                  for (let i = 0; i < anchor.length; i++) {
                    if (!/[a-zA-Z]/.test(anchor[i])) continue;
                    const r = (letterAdv ? li2 : i) % k; li2++;
                    if (seenRes.has(r)) pairs++; else seenRes.add(r);
                  }
                  if (pairs < 2) continue;
                }
                // Residue the anchor never touches with a letter (a
                // digit/non-letter sits in that class: b64 forms
                // Z2l0aHViX3Bh / cGFzc3dvcmQ9 at k=6..8) is not
                // derived, but it still shifts body letters. Branch
                // it (<=2 slots, 676 keys max) instead of skipping
                // the whole form; verifyPlain stays the gate.
                const freeSlots = key.flatMap((x, r) => x === -1 ? [r] : []);
                if (freeSlots.length > 2) continue;
                let combos = [key];
                for (const r of freeSlots) {
                  const next = [];
                  for (const baseKey of combos) for (let v = 0; v < 26; v++) {
                    const kk = [...baseKey]; kk[r] = v; next.push(kk);
                  }
                  combos = next;
                }
                for (const fullKey of combos) {
                  if (fullKey.every((x) => x === fullKey[0])) continue; // Caesar, covered
                  if (freeSlots.length) _scanBudgetCheck();
                  let dec = "", lj = 0;
                  for (let j = off; j < t.length; j++) {
                    const tc = t[j];
                    if (!/[a-zA-Z]/.test(tc)) { dec += tc; continue; }
                    const base = tc <= "Z" ? 65 : 97;
                    const cv = tc.charCodeAt(0) - base;
                    const r = (letterAdv ? lj : j - off) % k;
                    lj++;
                    const pv = kind === 0 ? (cv - fullKey[r] + 26) % 26
                      : kind === 1 ? (fullKey[r] - cv + 26) % 26 : (cv + fullKey[r]) % 26;
                    dec += String.fromCharCode(base + pv);
                  }
                  // No break on first hit: a wrong-form derivation can
                  // verify by chance and starve the true form (round36
                  // gh/AGE vig(b64) secret). Cap total pushes instead.
                  if (!isB64) { if (verifyPlain(dec)) { push(dec, 2); if (++vigLongPushes >= 4) break vigLong; } }
                  else if (/^[A-Za-z0-9+/=_-]+$/.test(dec)) {
                    try { const plain = Buffer.from(dec, "base64").toString("utf8");
                      if (verifyPlain(plain)) { push(plain, 2); if (++vigLongPushes >= 4) break vigLong; } } catch {} // push verified plain: b64 layer itself has no anchor to accept on
                  }
                }
              }
            }
          }
        }
      }
      // Token segment inside prose ("the data is <vigHex> ok"): the
      // affine/Vigenere block gates on <=2 spaces, so expand long
      // token-shaped whitespace segments on their own.
      if (depth < 2 && /\s/.test(str) && str.length <= 4096) {
        let segCount = 0;
        for (const seg of str.split(/\s+/)) {
          if (segCount >= 8) break;
          const clean = seg.replace(/^[^A-Za-z0-9+/=_-]+|[^A-Za-z0-9+/=_-]+$/g, "");
          if (clean.length >= 24 && /^[A-Za-z0-9+/=_-]+$/.test(clean) && /\d/.test(clean) && clean !== str.trim()) {
            segCount++;
            // Preserve the inner derivation taint: re-pushing every
            // segment candidate at taint 1 laundered solved-parameter
            // (affine/Vigenere, taint 2) manufactures into Caesar-grade
            // evidence — a reassembled benign id join ending in a
            // prose field ("item-1001-ab" + "order-2002-cd" +
            // "weekly report") affine-decoded to a short-anchor
            // sk- candidate that bypassed the taint>=2 weakShort
            // guard and blanked the whole object in redact (r45 C5).
            const segCands = transformsInner(clean, depth + 1);
            for (const c of segCands) push(c, Math.max(1, segCands.taint?.get(c) ?? 0));
          }
        }
      }
      // Autokey Vigenere hex: key stream = primer + plaintext letters.
      // Anchor digits gate the offset; primer slots branch over the
      // 6 hex-letter plaintexts, later letters are then forced
      // (ks_i = p_{i-k}) and die on the a-f charset. DFS, node-capped.
      if (depth < 2 && !lowDivStr && /^[0-9a-z]{24,}$/.test(str.trim())) {
        const t = str.trim();
        const digitFrac = (t.match(/[0-9]/g) || []).length / t.length;
        if (digitFrac >= 0.3) {
          const letterPos = [];
          for (let j = 0; j < t.length; j++) if (/[a-z]/.test(t[j])) letterPos.push(j);
          for (const pat of HEX_ANCHORS_ALL) {
            if (pat.length < 6) continue;
            for (let off = 0; off <= 9 && off + pat.length <= t.length; off++) { // glued prefix up to 9 (round 31)
              const knownP = new Map(); // letter index (from off) -> plaintext value
              let ok = true, li0 = 0;
              for (let j = off; j < off + pat.length && ok; j++) {
                const pc = pat[j - off], tc = t[j];
                if (/[0-9]/.test(pc)) { if (pc !== tc) ok = false; }
                else { if (!/[a-z]/.test(tc)) ok = false; else knownP.set(li0, pc.charCodeAt(0) - 97); }
                if (/[a-z]/.test(tc)) li0++;
              }
              if (!ok || !knownP.size) continue;
              const cLetters = letterPos.filter((j) => j >= off).map((j) => t[j].charCodeAt(0) - 97);
              for (let k = 3; k <= 8; k++) for (let akMode = 0; akMode < 3; akMode++) {
                // 0 Vigenere c=p+k, 1 Beaufort c=k-p, 2 variant c=p-k;
                // key stream = primer + plaintext letters (letter-advance).
                let nodes = 0;
                const pLetters = new Array(cLetters.length).fill(-1);
                const primer = new Array(k).fill(-1);
                const dfs = (li) => {
                  if (nodes++ > 8192) return false;
                  if (li >= cLetters.length) {
                    const decArr = [...t.slice(off)];
                    let n = 0;
                    for (let j = 0; j < decArr.length; j++)
                      if (/[a-z]/.test(decArr[j])) decArr[j] = String.fromCharCode(97 + pLetters[n++]);
                    const dec = decArr.join("");
                    if (dec.length % 2) return false;
                    try { const plain = Buffer.from(dec, "hex").toString("utf8");
                      if (scanString(plain)) { push(dec, 2); return true; } } catch {}
                    return false;
                  }
                  const c = cLetters[li];
                  if (li < k) {
                    const options = knownP.has(li) ? [knownP.get(li)] : [0, 1, 2, 3, 4, 5];
                    for (const pp of options) {
                      pLetters[li] = pp;
                      primer[li] = akMode === 1 ? (c + pp) % 26 : akMode === 2 ? (pp - c + 26) % 26 : (c - pp + 26) % 26;
                      if (dfs(li + 1)) return true;
                    }
                    pLetters[li] = -1; primer[li] = -1;
                    return false;
                  }
                  const pp = akMode === 1 ? (pLetters[li - k] - c + 26) % 26
                    : akMode === 2 ? (c + pLetters[li - k]) % 26
                    : (c - pLetters[li - k] + 26) % 26;
                  if (pp > 5) return false;
                  if (knownP.has(li) && knownP.get(li) !== pp) return false;
                  pLetters[li] = pp;
                  const hit = dfs(li + 1);
                  pLetters[li] = -1;
                  return hit;
                };
                dfs(0);
              }
            }
          }
        }
      }
      // Base32 Vigenere/Beaufort (letters-only shift, key per position
      // or per letter): the b32 anchor prefix (sk- -> ONVS2) derives
      // covered key residues; uncovered residues (k6/k8: up to 4) are
      // solved by DFS with partial-byte charset pruning — decoded plain
      // bytes must land in the token charset, which kills wrong shifts
      // long before the leaf. Node-capped across all modes.
      const b32Body = (() => { const trim = str.trim();
        // Diversity gate: decoded prose (hashseed2xxxx...) is
        // lowercase-b32-shaped with ~7 distinct chars and a dominant
        // letter; a real b32 secret body is high-diversity. Without
        // this, 50 benign hex fields paid the DFS per field (round29).
        const diverse = (t) => { const counts = new Map(); let dom = 0;
          for (const c of t) { const n = (counts.get(c) || 0) + 1; counts.set(c, n); if (n > dom) dom = n; }
          return counts.size >= 12 && dom / t.length <= 0.4; };
        if ((/^[A-Z2-7]{24,}={0,6}$/.test(trim) || /^[a-z2-7]{24,}={0,6}$/.test(trim))
            && (trim.match(/[2-7]/g) || []).length >= 2 && diverse(trim)) return trim;
        for (let pre = 1; pre <= 18; pre++) { const suf = trim.slice(pre); // glued prefix x-/x_/data= (round32)
          if (suf.length >= 24 && (/^[A-Z2-7]+={0,6}$/.test(suf) || /^[a-z2-7]+={0,6}$/.test(suf))
              && (suf.match(/[2-7]/g) || []).length >= 2
              && /^[A-Za-z0-9=_-]+$/.test(trim.slice(0, pre)) && diverse(suf)) return suf; }
        return null; })();
      if (depth < 2 && !lowDivStr && b32Body) {
        const t = b32Body;
        const lowerCase = /^[a-z2-7]+$/.test(t);
        const b32encode = (buf) => { const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
          let bits = 0, val = 0, out = "";
          for (const b of buf) { val = (val << 8) | b; bits += 8;
            while (bits >= 5) { out += A[(val >>> (bits - 5)) & 31]; bits -= 5; } }
          return out; }; // only fully-determined chars
        const ALLOWED_BYTE = null; // mask table B32_ALLOWED_MASK_SETS
        let b32Nodes = 0; const b32Cap = Math.min(120000, b32SearchBudget.vig);
        for (const plainAnchor of ["sk-", "ghp_", "AKIA", "Bearer ", "password=", "api_key="])
        for (let mode = 0; mode < 4; mode++) { // 0 vig/pos 1 vig/letter 2 beau/pos 3 beau/letter
          const beau = mode >= 2, letterAdv = mode % 2 === 1;
          let pat = b32encode(Buffer.from(plainAnchor));
          if (lowerCase) pat = pat.toLowerCase();
          for (let k = 3; k <= 8; k++) for (let off = 0; off <= 18 && off + pat.length <= t.length; off++) { // same-case glued prefix up to 18
            if (b32Nodes > b32Cap) break;
            const key = new Array(k).fill(-1);
            let ok = true, patLetters = 0;
            for (let i = 0; i < pat.length && ok; i++) {
              const pc = pat[i], tc = t[off + i];
              if (/[0-9]/.test(pc)) { if (pc !== tc) ok = false; continue; }
              if (!/[a-zA-Z]/.test(tc)) { ok = false; break; }
              const sh = beau
                ? (tc.toLowerCase().charCodeAt(0) - 97 + pc.toLowerCase().charCodeAt(0) - 97) % 26
                : (tc.toLowerCase().charCodeAt(0) - pc.toLowerCase().charCodeAt(0) + 26) % 26;
              const r = (letterAdv ? patLetters : i) % k;
              patLetters++;
              if (key[r] === -1) key[r] = sh; else if (key[r] !== sh) ok = false;
            }
            if (!ok) continue;
            const uncovered = key.map((x, i) => x === -1 ? i : -1).filter((x) => x >= 0);
            if (uncovered.length > 4) continue;
            const body = t.slice(off);
            // Residue per body position (-1 = digit, passes through).
            const residue = []; { let li = 0;
              for (let j = 0; j < body.length; j++) {
                if (/[a-zA-Z]/.test(body[j])) { residue.push((letterAdv ? li : j) % k); li++; }
                else residue.push(-1);
              } }
            const decChar = (j) => {
              const c = body[j];
              if (!/[a-zA-Z]/.test(c)) return c;
              const sh = key[residue[j]];
              if (sh === -1) return null;
              const base = c <= "Z" ? 65 : 97;
              return String.fromCharCode(base + (beau
                ? ((sh - (c.charCodeAt(0) - base)) % 26 + 26) % 26
                : ((c.charCodeAt(0) - base - sh) % 26 + 26) % 26));
            };
            // Incremental partial-byte pruning (round33): vals[] is
            // maintained across DFS assignments; assigning a residue
            // rechecks only the plain bytes its positions touch
            // (full-body partialOk per node was the many-field cliff).
            const vals = new Array(body.length).fill(-1);
            const posByResidue = Array.from({ length: k }, () => []);
            for (let j = 0; j < body.length; j++) {
              if (residue[j] === -1) vals[j] = 26 + (body.charCodeAt(j) - 50);
              else posByResidue[residue[j]].push(j);
            }
            const decVal = (j, sh) => {
              const c = body[j], base = c <= "Z" ? 65 : 97;
              const dc = beau
                ? ((sh - (c.charCodeAt(0) - base)) % 26 + 26) % 26
                : ((c.charCodeAt(0) - base - sh) % 26 + 26) % 26;
              return dc; // decoded letter value 0-25 (b32 alphabet index)
            };
            for (let r = 0; r < k; r++) if (key[r] >= 0)
              for (const j of posByResidue[r]) vals[j] = decVal(j, key[r]);
            const byteOk = (byteIdx) => {
              let val = 0, mask = 0;
              for (let bit = 0; bit < 8; bit++) {
                const g = byteIdx * 8 + bit, ci = Math.floor(g / 5), off5 = 4 - (g % 5);
                if (ci >= vals.length) break;
                if (vals[ci] === -1) continue;
                if ((vals[ci] >> off5) & 1) val |= 1 << (7 - bit);
                mask |= 1 << (7 - bit);
              }
              return !mask || B32_ALLOWED_MASK_SETS[mask].has(val & mask);
            };
            const partialOk = () => {
              for (let byteIdx = 0; byteIdx * 8 < vals.length * 5; byteIdx++)
                if (!byteOk(byteIdx)) return false;
              return true;
            };
            const dfs = (ui) => {
              if (b32Nodes++ > 300000) return;
              if (ui >= uncovered.length) {
                const dec = [...body].map((_, j) => decChar(j)).join("");
                const buf = b32decode(dec.toUpperCase());
                if (!buf) return;
                const plain = buf.toString("utf8");
                if (plain.startsWith(plainAnchor) && scanString(plain)) { push(dec, 2); push(plain, 2); }
                return;
              }
              const r = uncovered[ui];
              const affected = [...new Set(posByResidue[r].flatMap((j) =>
                [Math.floor(j * 5 / 8), Math.floor((j * 5 + 4) / 8)]))];
              for (let sh = 0; sh < 26; sh++) {
                key[r] = sh;
                for (const j of posByResidue[r]) vals[j] = decVal(j, sh);
                if (affected.every(byteOk)) dfs(ui + 1);
                if (b32Nodes > b32Cap) break;
              }
              key[r] = -1;
              for (const j of posByResidue[r]) vals[j] = -1;
            };
            if (partialOk()) dfs(0);
          }
        }
        b32SearchBudget.vig -= b32Nodes;
        // Autokey over base32 (round32): key stream = primer +
        // plaintext letters, digits pass through. Anchor known-
        // plaintext fixes early letters; unknown primer slots branch
        // with partial-byte charset pruning, later letters are forced.
        if (t.length <= 512) {
          let akNodes = 0; const akCap = Math.min(60000, b32SearchBudget.ak);
          for (const plainAnchor of ["sk-", "ghp_", "AKIA", "Bearer ", "password=", "api_key="]) {
            let pat = b32encode(Buffer.from(plainAnchor));
            if (lowerCase) pat = pat.toLowerCase();
            for (let off = 0; off <= 18 && off + pat.length <= t.length; off++) {
              const knownP = new Map(); let ok = true, li0 = 0;
              for (let j = off; j < off + pat.length && ok; j++) {
                const pc = pat[j - off], tc = t[j];
                if (/[0-9]/.test(pc)) { if (pc !== tc) ok = false; }
                else { if (!/[a-zA-Z]/.test(tc)) ok = false;
                  else knownP.set(li0, pc.toUpperCase().charCodeAt(0) - 65); }
                if (/[a-zA-Z]/.test(tc)) li0++;
              }
              if (!ok || !knownP.size) continue;
              const body = t.slice(off);
              const letterPos = [];
              for (let j = 0; j < body.length; j++) if (/[a-zA-Z]/.test(body[j])) letterPos.push(j);
              const cLetters = letterPos.map((j) => body[j].toUpperCase().charCodeAt(0) - 65);
              // Incremental (round33): vals maintained across DFS;
              // assigning letter li rechecks only its touched bytes.
              const akVals = new Array(body.length).fill(-1);
              for (let j = 0; j < body.length; j++)
                if (/[0-9]/.test(body[j])) akVals[j] = 26 + (body.charCodeAt(j) - 50);
              const akByteOk = (byteIdx) => {
                let val = 0, mask = 0;
                for (let bit = 0; bit < 8; bit++) {
                  const g = byteIdx * 8 + bit, ci = Math.floor(g / 5), off5 = 4 - (g % 5);
                  if (ci >= akVals.length) break;
                  if (akVals[ci] === -1) continue;
                  if ((akVals[ci] >> off5) & 1) val |= 1 << (7 - bit);
                  mask |= 1 << (7 - bit);
                }
                return !mask || B32_ALLOWED_MASK_SETS[mask].has(val & mask);
              };
              const akAssignOk = (li, pp) => {
                const j = letterPos[li];
                akVals[j] = pp;
                const ok = akByteOk(Math.floor(j * 5 / 8))
                  && akByteOk(Math.floor((j * 5 + 4) / 8));
                if (!ok) akVals[j] = -1;
                return ok;
              };
              for (let k = 3; k <= 8; k++) for (let akMode = 0; akMode < 3; akMode++) {
                const pLetters = new Array(cLetters.length).fill(-1);
                const dfsAk = (li) => {
                  if (akNodes++ > akCap) return false;
                  if (li >= cLetters.length) {
                    const decArr = [...body]; let n = 0;
                    for (let j = 0; j < decArr.length; j++)
                      if (/[a-zA-Z]/.test(decArr[j]))
                        decArr[j] = String.fromCharCode((lowerCase ? 97 : 65) + pLetters[n++]);
                    const dec = decArr.join("");
                    const buf = b32decode(dec.toUpperCase());
                    if (!buf) return false;
                    const plain = buf.toString("utf8");
                    if (plain.startsWith(plainAnchor) && scanString(plain)) {
                      push(dec, 2); push(plain, 2); return true; }
                    return false;
                  }
                  const c = cLetters[li];
                  if (li < k) {
                    const options = knownP.has(li) ? [knownP.get(li)]
                      : Array.from({ length: 26 }, (_, x) => x);
                    for (const pp of options) {
                      pLetters[li] = pp;
                      if (akAssignOk(li, pp)) {
                        const hit = dfsAk(li + 1);
                        akVals[letterPos[li]] = -1;
                        if (hit) return true;
                      }
                      if (akNodes > akCap) break;
                    }
                    pLetters[li] = -1; return false;
                  }
                  const pp = akMode === 1 ? (pLetters[li - k] - c + 26) % 26
                    : akMode === 2 ? (c + pLetters[li - k]) % 26
                    : (c - pLetters[li - k] + 26) % 26;
                  if (knownP.has(li) && knownP.get(li) !== pp) return false;
                  pLetters[li] = pp;
                  const hit = akAssignOk(li, pp) && dfsAk(li + 1);
                  akVals[letterPos[li]] = -1;
                  pLetters[li] = -1; return hit;
                };
                dfsAk(0);
              }
            }
          }
          b32SearchBudget.ak -= akNodes;
        }
      }
      const b64Plausible = b64PlausibleEarly;
      if (!b64Plausible && /[0-9A-Z $%*+\-./:]{20,}/.test(str) && /[0-9]/.test(str)) { const c = (str.match(/[0-9A-Z $%*+\-./:]{20,}/)?.[0] || "").trim(); // base45
        const alpha = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"; const bytes = []; let ok = true;
        for (let i = 0; i + 3 <= c.length; i += 3) { const v = alpha.indexOf(c[i]) + alpha.indexOf(c[i + 1]) * 45 + alpha.indexOf(c[i + 2]) * 2025;
          if (v > 65535) { ok = false; break; } bytes.push(v >> 8, v & 255); }
        if (ok && bytes.length >= 8) { const t = Buffer.from(bytes).toString("utf8");
          if (layerOk(t)
              || (/^[0-9A-Z $%*+\-./:]{20,}$/.test(t.trim()) && /[0-9]/.test(t))) push(t); }
      }
      if (!b64Plausible && !lowDivStr && str.trim().length <= 2048 && /^[0-9A-Za-z]{20,}$/.test(str.trim()) && /[0-9]/.test(str) && /[A-Z]/.test(str) && /[a-z]/.test(str)
          && (str.trim().length <= 48 || baseNTopPrintable(str.trim(), B62_ALPHA))) { const c = str.trim(); // base62 (fast limb decode; long tokens top-bytes prescreened: text/gzip/zlib/utf16 tops pass, random-token full decodes were the 512-token cliff)
        try { const b = b62decode(c);
          if (b && b.length >= 8) { const t = b.toString("utf8");
            if (layerOk(t)) push(t);
            else pushTexts(bytesToTexts(b)); } } catch {}
      }
      if (/[\u2800-\u28ff\ue000-\uf8ff]|\udb40|\udb80|\udbc0/.test(str)) {
        const bytes = [...str].map((c) => { const n = c.codePointAt(0);
          return n >= 0x2800 && n <= 0x28ff ? n - 0x2800
            : n >= 0xe000 && n <= 0xe0ff ? n - 0xe000
            : n >= 0xe0100 && n <= 0xe01ff ? n - 0xe0100
            : n >= 0xf0000 && n <= 0xf00ff ? n - 0xf0000 : -1; }).filter((b) => b >= 0);
        if (bytes.length >= 8) push(Buffer.from(bytes).toString("utf8"));
      }
      if (str.length <= 8192 && (/^[.\-_ /|,;:•·−–—●━○*#]{40,}$/.test(str.trim()) || /(dit|dah|dot|dash|short|long)/i.test(str) || /[⚪⚫□■]/.test(str)
          || /[.\-]{2,}(\/[.\-]{1,}){7,}/.test(str))) { // Morse
        const MORSE = {".-":"a","-...":"b","-.-.":"c","-..":"d",".":"e","..-.":"f","--.":"g","....":"h","..":"i",".---":"j","-.-":"k",".-..":"l","--":"m","-.":"n","---":"o",".--.":"p","--.-":"q",".-.":"r","...":"s","-":"t","..-":"u","...-":"v",".--":"w","-..-":"x","-.--":"y","--..":"z","-----":"0",".----":"1","..---":"2","...--":"3","....-":"4",".....":"5","-....":"6","--...":"7","---..":"8","----.":"9","-....-":"-",".-.-.-":".","..--..":"?"};
        const morsePart = str.match(/[.\-]{1,}(?:\/[.\-]{1,}){7,}/)?.[0] || str;
        const normMorse = morsePart.toLowerCase()
          .replace(/\b(dah|dash|long|ta)\b/g, "-").replace(/\b(dit|dot|short|ti|di)\b/g, ".")
          .replace(/dah/g, "-").replace(/dit/g, ".").replace(/dash/g, "-").replace(/dot/g, ".")
          .replace(/[•·●○*⚪□]/g, ".").replace(/[−–—_━#⚫■]/g, "-").replace(/[|,;:]/g, " ")
          .replace(/\s*\/\s*/g, " / ");
        const decSlash = normMorse.split(/\s*\/\s*/).map((t) => MORSE[t.trim()] || "").join("");
        const dec = normMorse.trim().split(/\s+/).map((t) => t === "/" ? " " : (MORSE[t] || "")).join("");
        if (dec.length >= 8) push(dec);
        if (decSlash.length >= 8) push(decSlash);
      }
      if (str.length <= 8192 && /^(?:[0-7]{3}){8,}$/.test(str.trim())) { // fixed-width octal
        let dec = ""; const t = str.trim();
        for (let i = 0; i + 3 <= t.length; i += 3) dec += String.fromCharCode(parseInt(t.slice(i, i + 3), 8));
        push(dec);
      }
      if (str.length <= 8192 && /(sierra|kilo|papa|alpha|bravo|charlie|delta|echo|foxtrot|golf|hotel|india|juliett|lima|mike|november|oscar|quebec|romeo|tango|uniform|victor|whiskey|xray|yankee|zulu)/i.test(str)) {
        const NATO = {alpha:"a",bravo:"b",charlie:"c",delta:"d",echo:"e",foxtrot:"f",golf:"g",hotel:"h",india:"i",juliett:"j",kilo:"k",lima:"l",mike:"m",november:"n",oscar:"o",papa:"p",quebec:"q",romeo:"r",sierra:"s",tango:"t",uniform:"u",victor:"v",whiskey:"w",xray:"x",yankee:"y",zulu:"z",dash:"-",hyphen:"-",underscore:"_"};
        const dec = str.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean).map((t) => NATO[t] || t).join("");
        if (dec.length >= 8) push(dec);
      }
      // rotN94 (printable ASCII rotation, round-34: general N, not
      // just 47): decoded form must scan, or be a b64/hex/b32 layer
      // decoding to anchored text. Shape prescreen before scanString
      // keeps 93 rotations off the crowding cliff; glued prefix
      // 1-17 suffixes judged the same way.
      if (depth < 3 && str.length >= 12 && str.length <= 2048 && /[!-~]/.test(str)
          && ((str.match(/[!-/:-@\[-`{-~]/g) || []).length >= 1
            || (str.length <= 512 && new Set(str.trim()).size <= 20))) { // rotN(hex) may carry no punctuation
        const rotShapeOk = (d) => {
          const t = d.trim();
          try {
            if (/^[0-9a-fA-F]{24,}$/.test(t) && t.length % 2 === 0) {
              const dec = Buffer.from(t, "hex").toString("utf8");
              if (plausibleText(dec) && (ANCHOR_PREFIX_RE.test(dec.trim()) || /^(password|passwd|secret|api[_-]?key|credential|token)\s*[:=]/i.test(dec.trim()))) return true;
            }
            if (/^[A-Z2-7]{16,}={0,6}$/.test(t) || /^[a-z2-7]{16,}={0,6}$/.test(t)) {
              const b = b32decode(t.toUpperCase());
              if (b) { const dec = b.toString("utf8");
                if (plausibleText(dec) && (ANCHOR_PREFIX_RE.test(dec.trim()) || /^(password|passwd|secret|api[_-]?key|credential|token)\s*[:=]/i.test(dec.trim()))) return true; }
            }
            if (/^[A-Za-z0-9+/=_-]{20,}$/.test(t) && /\d/.test(t)) {
              const dec = Buffer.from(t, "base64").toString("utf8");
              if (plausibleText(dec) && (ANCHOR_PREFIX_RE.test(dec.trim()) || /^(password|passwd|secret|api[_-]?key|credential|token)\s*[:=]/i.test(dec.trim()))) return true;
            }
          } catch {}
          // Cheap necessary conditions first: scanString runs the full
          // redact suite, and most of the 93 rotations carry no anchor /
          // card / email shape at all. Pure predicates, so reordering
          // the conjunction is verdict-identical (perf: 400-token scan).
          return (ANCHOR_RE.test(t)
            || /^\d[\d .-]{11,24}\d$/.test(t) // rot47(payment card): Luhn judged by scanString
            || /^[A-Za-z0-9_%+-]+(?:\.[A-Za-z0-9_%+-]+)*@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/.test(t))
            && scanString(t);
        };
        for (let n = 1; n < 94; n++) {
          const d = str.replace(/[!-~]/g, (c) => String.fromCharCode(33 + (c.charCodeAt(0) - 33 + n) % 94));
          if (rotShapeOk(d)) { push(d, n === 47 ? 0 : 1); continue; }
          if (d.length <= 512 && /(sk-|ghp_|gho_|glpat-|AKIA|ASIA|hf_|AIza|github_pat_|xox[baprse]-|password|secret|api[_-]?key|credential|c2st|Z2hw|QWtJ|QUtJ|aGZf|Z2xw|736b2d|6768705f)/.test(d.slice(0, 48)))
            for (let i = 1; i <= 17 && i < d.length - 16; i++)
              if (rotShapeOk(d.slice(i))) { push(d.slice(i), 1); break; }
        }
      }
      // ascii85 / base85 (RFC1924 alphabet differs; try both)
      if (depth < 3 && !lowDivStr && !b64Plausible && !hexPlausibleEarly && str.length >= 20 && str.length <= 8192 && !/\s/.test(str.trim()) && (depth < 1 || (str.match(/[!-/:-@\[-`]/g) || []).length >= 2)) { // b64(ascii85(S)): inner layer at depth>=1
        const body = str.trim().replace(/^<~/, "").replace(/~>$/, "").replace(/\s+/g, "");
        // Round-38: Z85 alphabet too (probe: Z85(secret) scanned clean).
        for (const alpha of [null, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~",
            "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#"]) {
          if (alpha ? ![...body].every((c) => alpha.includes(c)) : !/^[!-uz]+$/.test(body)) continue;
          try {
            const bytes = [];
            for (let i = 0; i < body.length; i += 5) {
              const chunk = body.slice(i, i + 5);
              if (!alpha && chunk === "z" && i + 5 <= body.length) { bytes.push(0,0,0,0); continue; }
              let val = 0;
              for (let j = 0; j < 5; j++) {
                const c = chunk[j] ?? (alpha ? alpha[84] : "u");
                val = val * 85 + (alpha ? alpha.indexOf(c) : c.charCodeAt(0) - 33);
              }
              const n = chunk.length === 5 ? 4 : chunk.length - 1;
              for (let j = 3; j >= 4 - n; j--) bytes.push(Math.floor(val / 256 ** j) % 256);
            }
            pushTexts(bytesToTexts(Buffer.from(bytes)));
          } catch {}
        }
      }
      { // uuencode: bare body (backtick OR space = zero group),
        // length-prefixed lines, and full begin644/end format.
        const uuBody = (body, expectLen) => {
          const bytes = [];
          const padded = body.padEnd(Math.ceil(body.length / 4) * 4, " ");
          for (let i = 0; i + 4 <= padded.length; i += 4) {
            const v = [0,1,2,3].map((j) => { const c = padded.charCodeAt(i + j); return c === 96 || c === 32 ? 0 : c - 32; });
            if (v.some((x) => x < 0 || x > 63)) return null;
            bytes.push((v[0] << 2) | (v[1] >> 4), ((v[1] & 15) << 4) | (v[2] >> 2), ((v[2] & 3) << 6) | v[3]);
          }
          return Buffer.from(expectLen != null ? bytes.slice(0, expectLen) : bytes);
        };
        const lines = str.split(/\r?\n/);
        let uuBytes = null;
        if (/^begin\s+[0-7]{3,4}\s+\S+/.test(lines[0].trim())) {
          const chunks = [];
          for (const line of lines.slice(1)) {
            if (/^end\s*$/.test(line.trim())) break;
            if (line === "`" || line.trim() === "") continue;
            const n = line.charCodeAt(0) - 32;
            if (n <= 0 || n > 45) { chunks.length = 0; break; }
            const b = uuBody(line.slice(1, 1 + Math.ceil(n / 3) * 4).padEnd(Math.ceil(n / 3) * 4, " "), n);
            if (!b) { chunks.length = 0; break; }
            chunks.push(b);
          }
          if (chunks.length) uuBytes = Buffer.concat(chunks);
        } else if (lines.length >= 1 && lines[0].length > 1) {
          // Length-prefixed line(s) without begin/end.
          const chunks = []; let ok = true;
          for (const line of lines) {
            if (line === "`" || line.trim() === "") continue;
            const n = line.charCodeAt(0) - 32;
            const body = line.slice(1);
            if (n < 1 || n > 45 || body.length > Math.ceil(n / 3) * 4 || body.length < Math.ceil(n / 3) * 4 - 3 || !/^[ -`]+$/.test(body)) { ok = false; break; } // trailing space-zero groups may be trimmed in transit: pad below
            const b = uuBody(body.slice(0, Math.ceil(n / 3) * 4).padEnd(Math.ceil(n / 3) * 4, " "), n);
            if (!b) { ok = false; break; }
            chunks.push(b);
          }
          if (ok && chunks.length && Buffer.concat(chunks).length >= 12) uuBytes = Buffer.concat(chunks);
        }
        if (!uuBytes) {
          const uu = str.replace(/[\r\n]+/g, "");
          if (uu.length >= 20 && /^[ -`]+$/.test(uu)
              && ((uu.match(/[!-/:-@\[-`]/g) || []).length >= 2 || uu.includes(" ")))
            uuBytes = uuBody(uu, null);
        }
        if (uuBytes && uuBytes.length >= 12) pushTexts(bytesToTexts(uuBytes));
      }
      if (/\\u[0-9a-fA-F]{4}/.test(str)) push(str.replace(/\\u([0-9a-fA-F]{4})/g, (_, h) => String.fromCharCode(parseInt(h, 16))));
      // Round-38 encoding probe findings: Morse, emoji byte-offset and
      // leet carriers scanned clean. Deterministic decodes, admitted
      // only when the decode itself is secret-shaped/anchored (SOS
      // prose, emoji chat and digit-bearing ids stay clean).
      if (depth < 2 && str.length >= 40 && str.length <= 8192 && /^[.\-\/ ]+$/.test(str.trim())) {
        const MORSE = {".-":"a","-...":"b","-.-.":"c","-..":"d",".":"e","..-.":"f","--.":"g","....":"h","..":"i",".---":"j","-.-":"k",".-..":"l","--":"m","-.":"n","---":"o",".--.":"p","--.-":"q",".-.":"r","...":"s","-":"t","..-":"u","...-":"v",".--":"w","-..-":"x","-.--":"y","--..":"z","-----":"0",".----":"1","..---":"2","...--":"3","....-":"4",".....":"5","-....":"6","--...":"7","---..":"8","----.":"9","-....-":"-",".-.-.-":".","..--..":"?","-..-.":"/",".--.-.":"@"};
        const toks = str.trim().split(/\s+/);
        if (toks.length >= 12 && toks.every((t) => t === "/" || MORSE[t])) {
          const dec = toks.map((t) => t === "/" ? " " : MORSE[t]).join("");
          if (scanString(dec) || ANCHOR_RE.test(dec)) push(dec);
        }
      }
      if (depth < 2 && str.length >= 32 && str.length <= 16384) {
        const cps = [...str.trim()];
        if (cps.length >= 16 && cps.every((c) => { const n = c.codePointAt(0);
            return n >= 0x1F600 + 32 && n <= 0x1F600 + 126; })) {
          const dec = cps.map((c) => String.fromCharCode(c.codePointAt(0) - 0x1F600)).join("");
          if (scanString(dec) || ANCHOR_RE.test(dec)) push(dec);
        }
      }
      if (depth < 2 && str.length >= 16 && str.length <= 2048 && !/\s/.test(str.trim())
          && /[0-9@$!]/.test(str) && /[a-zA-Z]/.test(str)) {
        const LEET = {"4":"a","3":"e","1":"i","0":"o","5":"s","7":"t","8":"b","@":"a","$":"s","!":"i"};
        const dec = str.replace(/[4301578@$!]/g, (c) => LEET[c]);
        // Anchor-shaped decode only: leet of a random id must not
        // manufacture a secret (5k-... -> sk-... is the carrier).
        if (dec !== str && /(sk-|ghp_|gho_|glpat-|akia|asia|hf_|aiza|github_pat_|xox[baprse]-|bearer|password|secret|api[_-]?key)/i.test(dec)
            && scanString(dec)) push(dec);
      }
      // Round-43 NATO phonetic + QWERTY keyboard-shift carriers.
      if (depth === 0 && str.length >= 40 && str.length <= 16384 && /^\s*(alfa|alpha|bravo|charlie|delta|echo|foxtrot|sierra|kilo|papa|tango|uniform|victor|whiskey|xray|yankee|zulu|dash)\b/i.test(str)) {
        const NATO = {alfa:"a",alpha:"a",bravo:"b",charlie:"c",delta:"d",echo:"e",foxtrot:"f",golf:"g",hotel:"h",india:"i",juliett:"j",juliet:"j",kilo:"k",lima:"l",mike:"m",november:"n",oscar:"o",papa:"p",quebec:"q",romeo:"r",sierra:"s",tango:"t",uniform:"u",victor:"v",whiskey:"w",xray:"x",yankee:"y",zulu:"z",zero:"0",one:"1",two:"2",three:"3",four:"4",five:"5",six:"6",seven:"7",eight:"8",nine:"9",dash:"-",hyphen:"-",minus:"-",underscore:"_"};
        const toks = str.trim().toLowerCase().split(/[\s\-_]+/).filter(Boolean);
        if (toks.length >= 12 && toks.every((t) => NATO[t])) {
          const dec = toks.map((t) => NATO[t]).join("");
          if (scanString(dec) || ANCHOR_RE.test(dec)) push(dec);
        }
      }
      if (depth === 0 && str.length >= 16 && str.length <= 2048 && !/\s/.test(str.trim())
          && /^(dl-|d;-_|gjp_|gj;_|h;ojau|ajod|je_|yod-|t;oy|b;u)/i.test(str.trim())) {
        // prefix gate: only strings whose keyboard-shift decode could
        // start with a known anchor prefix pay the full decode
        const rows = ["1234567890-=","qwertyuiop[]","asdfghjkl;'","zxcvbnm,./"];
        for (const dir of [-1, 1]) {
          let dec = "", ok = true;
          for (const c of str.trim()) {
            const lc = c.toLowerCase(); let found = null;
            for (const row of rows) { const i = row.indexOf(lc);
              if (i >= 0) { const j = i + dir; if (j < 0 || j >= row.length) { ok = false; } else found = row[j]; break; } }
            if (!found) { if (/[A-Za-z0-9]/.test(c)) { ok = false; break; } dec += c; }
            else dec += c === lc ? found : found.toUpperCase();
          }
          if (ok && dec !== str && /(sk-|ghp_|gho_|glpat-|akia|asia|hf_|aiza|github_pat_|xox[baprse]-)/i.test(dec)
              && scanString(dec)) push(dec);
        }
      }
      if (/%[0-9a-fA-F]{2}/.test(str)) { try { push(decodeURIComponent(str)); } catch {} }
      const encodedLooking = (t) => t.length >= 16 && !/\s/.test(t.trim())
        && /^[A-Za-z0-9+/=_-]+$/.test(t.trim()) && /\d/.test(t) && (/[A-Z]/.test(t) && /[a-z]/.test(t)
          || /^[0-9a-fA-F]+$/.test(t.trim()) || /^[A-Z2-7]+={0,6}$/.test(t.trim())); // hex/base32 shape (rot13 of hex is hex)
      if (depth < 1 || str.length <= 512) { // long-token rot/rev mirrors beyond depth 0 are frontier noise
        const rot = str.replace(/[a-zA-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + (c.toLowerCase() < "n" ? 13 : -13)));
        // A b64-plausible token's decoded layer expands next depth;
        // rot13/reverse mirrors of it are garbage-token frontier noise.
        if (scanString(rot) || (!b64PlausibleEarly && depth < 1 && encodedLooking(rot)) || (depth < 1 && containsMnemonic(rot))) push(rot);
        else for (let i = 1; i <= 16 && i < rot.length; i++)
          if (scanString(rot.slice(i))) { push(rot.slice(i)); break; }
        const rev = [...str].reverse().join("");
        if (scanString(rev) || (!b64PlausibleEarly && depth < 1 && encodedLooking(rev)) || (depth < 1 && containsMnemonic(rev))) push(rev);
        // Round-51: chunk-order reversal inside one string
        // ("6789ABCD Yz012345 ... sk-proj-") — whole-string reverse
        // and cross-field shard reversal both missed it. Reverse
        // the whitespace-token order and rescan the join; gated to
        // token-shaped carriers so benign prose pays one cheap
        // shape test, not a scan.
        if (depth < 1 && str.length >= 24 && str.length <= 2048 && /[\s,;|\/]/.test(str)) {
          const toks = str.trim().split(/[\s,;|]+/).filter(Boolean);
          const slashToks = !/\s/.test(str.trim()) && (str.match(/\//g) || []).length >= 2
            ? str.trim().split("/").filter(Boolean) : null;
          for (const cand of slashToks ? [toks, slashToks] : [toks]) {
            if (cand.length < 3 || cand.length > 24
                || !cand.every((t) => /^[A-Za-z0-9+/=_-]{2,64}$/.test(t))) continue;
            // Reversed word-order mnemonic: reverse(presented) is the
            // checksum-valid phrase; all-lowercase words have no
            // digit/case marker, so this check sits outside that gate.
            if ([12, 15, 18, 21, 24].includes(cand.length)
                && cand.every((t) => /^[a-z]{3,8}$/.test(t))) {
              const spaced = [...cand].reverse().join(" ");
              if (containsMnemonic(spaced)) push(spaced);
              continue;
            }
            if (!cand.some((t) => /\d/.test(t) || /[-_]/.test(t) || (/[A-Z]/.test(t) && /[a-z]/.test(t)))) continue;
            const joined = [...cand].reverse().join("");
            if (scanString(joined)) push(joined);
          }
        }
      }
      // revEachN over a grouped payment card: the affine/revEach block
      // gate (<=2 spaces, letters required) never sees digit/space
      // carriers, so 4242 4242... chunk-reversed scanned clean.
      if (depth < 2 && /^\d[\d .-]{11,30}\d$/.test(str.trim())) {
        const t = str.trim(), digits = t.replace(/\D/g, "");
        if (digits.length >= 13 && digits.length <= 19)
          for (let n = 2; n <= 8; n++) {
            let d = ""; for (let i = 0; i < t.length; i += n) d += [...t.slice(i, i + n)].reverse().join("");
            const dd = d.replace(/\D/g, "");
            if (dd.length >= 13 && dd.length <= 19 && luhnOk(dd) && scanString(d)) push(d, 1);
          }
      }
      if (depth < 1 && /\s/.test(str) && str.length <= 2048 && (str.match(/[a-zA-Z]/g) || []).length >= 12
          && (/^([a-z]{3,8}[ \t]+){3,}[a-z]{3,8}$/.test(str.trim()) || /\d/.test(str) || /(password|secret|seed|mnemonic|credential|token)/i.test(str))) {
        for (let shift = 1; shift < 26; shift++) { if (shift === 13) continue;
          const d = str.replace(/[a-zA-Z]/g, (c) => { const b = c <= "Z" ? 65 : 97; return String.fromCharCode(b + (c.charCodeAt(0) - b + shift) % 26); });
          if (containsMnemonic(d) || /(password|secret|seed phrase|mnemonic|api[_-]?key|credential)/i.test(d)) push(d, 1); }
        const at = str.replace(/[a-zA-Z]/g, (c) => String.fromCharCode((c <= "Z" ? 155 : 219) - c.charCodeAt(0)));
        if (containsMnemonic(at) || scanString(at)) push(at);
      }
      // Base64 candidates include URL path/query SEGMENTS: the greedy
      // run regex swallows "com/<b64>" across the slash and decodes to
      // garbage, so a secret base64'd into a fetch URL scanned clean
      // while the same string as a search query held. Segments split
      // on / ? & # . and query values after '=' are candidates too.
      const cand = new Set();
      for (const m of str.matchAll(/[A-Za-z0-9+/=_-]{16,}/g)) cand.add(m[0]);
      if (segs.length >= 2 && segs.length <= 16 && str.length <= 512 && segs.every((x) => x.length <= 64))
        for (let i = 0; i < segs.length; i++) { let acc = "";
          for (let j = i; j < segs.length; j++) { acc += segs[j]; if (acc.length >= 16 && subseqOk(i, j)) cand.add(acc); if (acc.length > 512) break; } }
      for (const seg of str.split(/[^A-Za-z0-9+/=_-]+/)) {
        if (seg.length >= 16) cand.add(seg);
        const eq = seg.lastIndexOf("=");
        if (eq > 0 && seg.length - eq - 1 >= 16) cand.add(seg.slice(eq + 1));
        if (eq > 0 && eq >= 16) cand.add(seg.slice(0, eq));
      }
      // "com/<b64>" / "?d=<b64>": also try the part after the first
      // slash / first '=' (the b64 itself may contain '/' and padding).
      for (const c of [...cand]) {
        const sl = c.indexOf("/"); if (sl > 0 && c.length - sl - 1 >= 16) cand.add(c.slice(sl + 1));
        const eq = c.indexOf("="); if (eq > 0 && eq <= 8 && c.length - eq - 1 >= 16) cand.add(c.slice(eq + 1));
        const pl = c.indexOf("+"); if (pl > 0 && pl <= 16 && c.length - pl - 1 >= 16) cand.add(c.slice(pl + 1)); // label+token
        // Glued prefix before a hex layer (x<hex>, prefix<hex>): the
        // run regex swallows prefix+hex as one non-hex token.
        for (let i = 1; i <= 17 && c.length - i >= 24; i++) {
          const suf = c.slice(i);
          if (/^[0-9a-fA-F]+$/.test(suf) && suf.length % 2 === 0) { cand.add(suf); break; }
        }
        // Glued prefix before a base32 layer (x<b32>, data=<b32> via
        // eq-split above, lowercase body): suffix candidates whose
        // decode is plausible/anchored text.
        if (c.length >= 25 && c.length <= 512) for (let i = 1; i <= 18 && c.length - i >= 24; i++) {
          const suf = c.slice(i);
          if (!(/^[A-Z2-7]+={0,6}$/.test(suf) || /^[a-z2-7]+={0,6}$/.test(suf))) continue;
          const b = b32decode(suf.toUpperCase());
          if (b) { const dec = b.toString("utf8");
            if (plausibleText(dec) && (ANCHOR_RE.test(dec) || scanString(dec))) { cand.add(suf); break; } }
        }
        // Glued prefix before a base64 layer (prefix17+b64(secret)):
        // suffix candidates whose decode is plausible/anchored text.
        if (c.length >= 24 && c.length <= 512) for (let i = 1; i <= 17 && c.length - i >= 20; i++) {
          const suf = c.slice(i);
          if (!/^[A-Za-z0-9+/=_-]+$/.test(suf)) continue;
          try { const dec = Buffer.from(suf, "base64").toString("utf8");
            if (plausibleText(dec) && (ANCHOR_RE.test(dec) || scanString(dec))) cand.add(suf);
          } catch {}
        }
      }
      const candScore = (c) => (/\d/.test(c) ? 2 : 0) + (/[A-Z]/.test(c) && /[a-z]/.test(c) ? 2 : 0)
        + (/[+/=]/.test(c) ? 1 : 0) + (c.length >= 24 ? 1 : 0);
      const candList = [...cand].sort((a, b) => candScore(b) - candScore(a));
      let candN = 0;
      for (const c of candList) {
        if (++candN > 512) { if (candScore(c) >= 4) out.budgetExceeded = true; break; } // unscanned encoded candidates: caller fails closed; prose words are not encoding layers
        if (/^[0-9a-fA-F]{24,}$/.test(c) && c.length % 2 === 0
            && plausibleText(Buffer.from(c, "hex").toString("utf8"))) continue; // hex layer: decoded by the hex branch below, not b64/exotic garbage
        let b64Texts = [];
        if (c.length > 2048 && !/^[0-9a-fA-F]+$/.test(c)
            && !plausibleText(Buffer.from(c.slice(0, 256), "base64").toString("utf8"))) continue; // long random token chunk: full b64 decode+bytes closure is the 64k cliff
        if (/\d/.test(c) || /[+/=]/.test(c) || (/[A-Z]/.test(c) && /[a-z]/.test(c)))
          try { b64Texts = bytesToTexts(Buffer.from(c, "base64")); pushTexts(b64Texts); } catch {}
        // A candidate that already decodes as plausible b64 text is
        // b64; running b32/b58/crockford/z-base/swapcase over it too
        // multiplied garbage decodes (and zlib throws). Exotic forms
        // decode as b64 garbage, so they still reach their decoders.
        if (b64Texts.length) continue;
        if (lowDivStr) continue; // exotic decodes of padding manufacture XOR-cliff garbage
        const singleCase = !(/[A-Z]/.test(c) && /[a-z]/.test(c));
        if (singleCase && /^[A-Za-z2-7]{16,}={0,6}$/.test(c) && /[2-7]/.test(c)) { const b = b32decode(c.toUpperCase()); if (b) pushTexts(bytesToTexts(b)); }
        if (singleCase && c.length % 8 === 0 && /^[0-9A-Va-v]{16,}={0,6}$/.test(c) && /[0-9]/.test(c) && /[A-Va-v]/.test(c)) { const b = b32hexDecode(c); if (b) pushTexts(bytesToTexts(b)); }
        if (/^[1-9A-HJ-NP-Za-km-z]{32,}$/.test(c) && c.length <= 2048 && /[0-9]/.test(c) && /[A-Z]/.test(c) && /[a-z]/.test(c)
            && (c.length <= 48 || baseNTopPrintable(c, B58_ALPHA))) { const b = b58decode(c); if (b) pushTexts(bytesToTexts(b)); }
        if (singleCase && /^[0-9A-HJKMNP-TV-Za-hjkmnp-tv-z]{16,}$/.test(c) && /[0-9]/.test(c)) { // Crockford base32
          const alpha = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"; let bits = 0, val = 0; const bytes = [];
          for (const ch0 of c) { const ch = ch0.toUpperCase().replace("O", "0").replace(/[IL]/, "1");
            const i = alpha.indexOf(ch); if (i < 0) break; val = (val << 5) | i; bits += 5;
            if (bits >= 8) { bytes.push((val >>> (bits - 8)) & 255); bits -= 8; } }
          pushTexts(bytesToTexts(Buffer.from(bytes)));
        }
        if (/^[ybndrfg8ejkmcpqxot1uwisza345h769]{16,}$/.test(c)) { // z-base-32
          const alpha = "ybndrfg8ejkmcpqxot1uwisza345h769"; let bits = 0, val = 0; const bytes = [];
          for (const ch of c) { val = (val << 5) | alpha.indexOf(ch); bits += 5;
            if (bits >= 8) { bytes.push((val >>> (bits - 8)) & 255); bits -= 8; } }
          pushTexts(bytesToTexts(Buffer.from(bytes)));
        }
        if (c.length >= 16 && c.length % 4 === 0 && /[A-Z]/.test(c) && /[a-z]/.test(c) && /[0-9+/=]/.test(c)) { // swapcase base64
          const sw = c.replace(/[a-zA-Z]/g, (ch) => ch === ch.toLowerCase() ? ch.toUpperCase() : ch.toLowerCase());
          try { if (c.length <= 128 || plausibleText(Buffer.from(sw.slice(0, 64), "base64").toString("utf8")))
            pushTexts(bytesToTexts(Buffer.from(sw, "base64"))); } catch {}
        }
      }
      for (const m of str.matchAll(/\b[0-9a-fA-F]{24,}\b/g)) {
        if (m[0].length % 2 === 0) pushTexts(bytesToTexts(Buffer.from(m[0], "hex")));
      }
      return out;
    };
    // Single value string: concat/value-join are near-copies of it
    // (key-name prefix only) — decoding all three tripled large-text
    // scan cost. Split-across-fields decoding needs >=2 values.
    const suffixJoins = [];
    if (joinStrings.length > 1 && joinStrings.length <= 64
        && joinStrings.every((x) => x.length <= 512)
        && joinStrings.reduce((a, x) => a + x.length, 0) <= 8192)
      for (let i = 1; i < joinStrings.length; i++) suffixJoins.push(joinStrings.slice(i).join(""));
    // Interleaved fragments are SHORT pieces; long benign b64 fields are
    // not fragments and must not spawn O(n^2) join sources (perf cliff).
    const tokenValues = joinStrings.filter((x) => x.length >= 8 && x.length <= 64 && !/\s/.test(x) && /^[A-Za-z0-9+/=_-]+$/.test(x) && !UUID_RE.test(x));
    const tokenJoins = [];
    if (tokenValues.length >= 2 && tokenValues.length <= 32) {
      let combos = 0, joinChars = 0;
      for (let i = 0; i < tokenValues.length && combos < 128 && joinChars <= 16384; i++) { let acc = "";
        for (let j = i; j < tokenValues.length && combos < 128 && joinChars <= 16384; j++) { acc += tokenValues[j]; combos++;
          if (acc.length >= 16) { tokenJoins.push(acc); joinChars += acc.length; } if (acc.length > 2048) break; } }
    }
    const manySources = strings.length > 64;
    // Reassembly joins (shard orderings, key pieces, per-piece decodes)
    // are decode sources too: a b64 secret split across {i,v} shards /
    // reversed arrays / p1..pN keys reassembles to an encoded string
    // that must enter the same closure, not just the plain scan.
    const reassembly = [pairJoin, ...pairJoins, sortedJoin, ...prefixJoins, insertionKeys, sortedKeys, sortedKeysDecoded,
      sortedKeysReversed, pieceDecoded, pieceDecoded2, ...indexedShards, ...interleaveJoins, ...shardSubseqJoins, pieceSubseqGated, pieceB32, pieceReversed,
      ...pieceCombo, ...shardJoins].filter((x) => x && x.length >= 16 && x.length <= 8192);
    // Source tier: 0 = an original field/key string, 1 = a reassembly
    // (concat/join/shard order). Searched/derived transforms (Caesar,
    // XOR, affine, Vigenere) can manufacture an anchor on ANY long
    // benign string, and reassemblies of benign pieces (513 ids, 600
    // keys, host+type concat) are exactly such strings — acceptance
    // evidence for tainted candidates rises with tier (see below).
    // Spaced sources survive manySources only when secret-shaped: a
    // >=24-char token (Caesar prose), or space-stripped hex/base64.
    // Ordinary prose leaves ("ordinary 12 AbCdEfGh12345678IjKl") must
    // not all enter the decode closure (1500-leaf cliff), and the
    // spaced set is capped.
    const spacedSource = (x) => {
      if (x.length < 16 || !/\s/.test(x)) return false;
      if (/[A-Za-z0-9+/=_-]{24,}/.test(x)) return true;
      const stripped = x.replace(/\s+/g, "");
      if (stripped.length < 32 || !/^[A-Za-z0-9+/=_-]+$/.test(stripped)) return false;
      if (/^[0-9a-fA-F]+$/.test(stripped) || stripped.includes("=")) return true;
      const pieces = x.trim().split(/\s+/);
      if (pieces.some((pc) => /^[a-z]{3,}$/.test(pc)) && pieces.some((pc) => /^\d+$/.test(pc))) return false;
      return /\d/.test(stripped) && /[A-Z]/.test(stripped);
    };
    // Spaced crowding: 128 benign spaced fields must not push the one
    // secret-shaped spaced field past the cap — rank by shape first.
    const spacedRanked = valueStrings.filter(spacedSource).map((x) => {
      const stripped = x.replace(/\s+/g, "");
      const pieces = x.trim().split(/\s+/);
      let score = 0;
      if (/[A-Za-z0-9+/=_-]{24,}/.test(x)) score += 4;
      if (/^[0-9a-fA-F]+$/.test(stripped) || stripped.includes("=")) score += 3;
      if (/\d/.test(stripped) && /[A-Z]/.test(stripped) && /[a-z]/.test(stripped)) score += 2;
      if (pieces.every((pc) => !/^[a-z]{3,}$/.test(pc))) score += 1;
      return [score, x];
    }).sort((a, b) => b[0] - a[0]).map(([, x]) => x);
    const rawSources = valueStrings.length > 1
      ? (manySources
          ? [...valueStrings.filter((x) => x.length >= 16 && !/\s/.test(x)).map((x) => [x, 0]),
             ...spacedRanked.slice(0, 128).map((x) => [x, 0]),
             ...spacedRanked.slice(0, 128)
                .map((x) => [x.replace(/\s+/g, ""), 0]),
             ...reassembly.map((x) => [x, 1]), ...tokenJoins.map((x) => [x, 1])]
          : [...valueStrings.map((x) => [x, 0]), ...reassembly.map((x) => [x, 1]),
             ...strings.map((x) => [x, 0]),
             // Long-field payloads: concat/join sources are re-slices of
             // fields already sourced individually (split-secret pieces
             // are short); decoding them again is the crowding cliff.
             ...(joinStrings.every((x) => x.length > 64) ? [] : [[concat, 1], [joinStrings.join(""), 1]]),
             ...suffixJoins.map((x) => [x, 1]), ...tokenJoins.map((x) => [x, 1])])
      : [...strings.map((x) => [x, 0]), ...reassembly.map((x) => [x, 1])];
    // Long strings split into token sources (padding must not skip
    // decoding, and one 13KB string must not be one giant frontier).
    const decodeSourceMap = new Map(); // str -> best (lowest) tier
    // Round-31 prescreen: long reassembled joins of token fields only
    // enter the decode closure when a necessary condition for a split
    // secret holds — anchor (plain/Caesar-shifted), plausible b64/hex/
    // b58/b62 decode head, hex-carrier digit density, b32 shape, or
    // punctuation/space carriers (ascii85/rot47/prose). Random alnum
    // joins (16x64 fields) meet none and skip ~50 expensive sources.
    const joinMayContainSecret = (str) => {
      // Strong anchor + body, or label form: short anchors (otp/eyJ/re_)
      // occur in random joins by chance and are not evidence.
      if (STRONG_PREFIX_NOEYJ_RE.test(str)
          || /(password|passwd|secret|api[_-]?key|credential|token)\s*[:=]/i.test(str)) return true;
      if (/[\s!-/:-@\[-`{-~]/.test(str.replace(/[A-Za-z0-9+/=_-]/g, ""))) return true;
      // Round-33 prescreen: a LONG pure-token join (random b32/hex/
      // alnum fields concatenated) is not evidence by shape alone —
      // searched transforms manufacture anchors on it (FP) at seconds
      // per join. It enters only with a readable decode head (split
      // encoded secret) or a Caesar anchor at the head (below).
      const longTokenJoin = str.length > 64 && /^[A-Za-z0-9+/=_-]+$/.test(str);
      const digitFrac = (str.match(/[0-9]/g) || []).length / str.length;
      if (!longTokenJoin && digitFrac >= 0.3) return true; // hex / vigHex / autokey carrier
      if (!longTokenJoin && (/^[A-Z2-7]+={0,6}$/.test(str) || /^[a-z2-7]+={0,6}$/.test(str))) return true;
      try { if (plausibleText(Buffer.from(str.slice(0, 256), "base64").toString("utf8"))) return true; } catch {}
      if (longTokenJoin) {
        try { if (/^[0-9a-fA-F]+$/.test(str.slice(0, 128))
            && plausibleText(Buffer.from(str.slice(0, 128), "hex").toString("utf8"))) return true; } catch {}
        try { const b = b32decode(str.slice(0, 128).toUpperCase());
          if (b && plausibleText(b.toString("utf8"))) return true; } catch {}
      } else if (baseNTopPrintable(str, B58_ALPHA) || baseNTopPrintable(str, B62_ALPHA)) return true;
      // Caesar strong anchor only near the join head: some suffix join
      // starts at the secret field; anywhere-in-1KB matches random joins.
      const head = str.slice(0, 128);
      for (let shift = 1; shift < 26; shift++) {
        const d = head.replace(/[a-zA-Z]/g, (c) => { const b = c <= "Z" ? 65 : 97;
          return String.fromCharCode(b + ((c.charCodeAt(0) - b - shift) % 26 + 26) % 26); });
        if (STRONG_PREFIX_RE.test(d)) return true;
      }
      return false;
    };
    // Round-37 crowded pure-token prescreen: 32 benign 64-char random
    // fields paid the full searched-transform closure per field and
    // blew the 5s scan budget (fail-closed FP). When >=16 fields are
    // pure alnum tokens (32-128, no -/_ anchor separator), a tier-0
    // token enters the closure only with a strong anchor or a
    // plausible deterministic decode head (b64/hex/b58/b62 — a real
    // encoded secret decodes plausibly; random tokens do not). Plain
    // and loose scans already judged every field. Boundary: a
    // searched-transform layer (rot13/Caesar) over an encoded secret
    // hidden in a crowded pure-token crowd is not closure-searched.
    const crowdedPure = valueStrings.filter((x) => /^[A-Za-z0-9]{32,128}$/.test(x)).length >= 16;
    const deterministicPlausible = (str) => {
      try { if (plausibleText(Buffer.from(str.slice(0, 256), "base64").toString("utf8"))) return true; } catch {}
      try { if (/^[0-9a-fA-F]+$/.test(str) && str.length % 2 === 0
          && plausibleText(Buffer.from(str.slice(0, 128), "hex").toString("utf8"))) return true; } catch {}
      return baseNTopPrintable(str, B58_ALPHA) || baseNTopPrintable(str, B62_ALPHA);
    };
    for (const [str, tier] of rawSources) {
      if (str.length < 12) continue;
      if (crowdedPure && tier === 0 && /^[A-Za-z0-9]{32,128}$/.test(str)
          && !STRONG_PREFIX_RE.test(str) && !deterministicPlausible(str)) continue;
      if (UUID_RE.test(str.trim())) continue; // plain-pattern scan already judged it; decode closure manufactures on UUID crowds
      if (tier >= 1 && str.length > 64 && !joinMayContainSecret(str)) continue;
      if (str.length >= 32 && new Set(str.replace(/\s/g, "")).size <= 3
          && !/^[01\s]+$/.test(str) && !/^[0-7\s,;]+$/.test(str)
          && !/^[.\-\/ ]+$/.test(str.trim())) continue; // padding shape (binary/octal/morse carriers exempt, round38)
      if (str.length > 8192) {
        let n = 0; const seenCand = new Set();
        for (const m of str.matchAll(/[A-Za-z0-9+/=_-]{16,8192}/g)) {
          if (seenCand.has(m[0])) continue; seenCand.add(m[0]);
          if (++n > 8192) return true; // unscanned encoded material: fail closed
          if ((decodeSourceMap.get(m[0]) ?? 9) > tier) decodeSourceMap.set(m[0], tier);
        }
      } else if ((decodeSourceMap.get(str) ?? 9) > tier) decodeSourceMap.set(str, tier);
    }
    const decodeSources = [...decodeSourceMap.entries()]
      .sort((a, b) => a[1] - b[1]).map(([str, tier]) => ({ str, tier }));
    const globalSeen = new Set(decodeSources.map(({ str }) => str + "|0"));
    // Expansion priority: anchored > encoded-and-decodes-plausible >
    // structured > encoded-looking > other. Low-score (garbage-decode)
    // candidates expand only shallowly; true nested layers decode to
    // plausible text at every level and keep expanding.
    const expandScore = (c, depth = 0) => {
      // Anchor-tiling manufactures (lsv2_pt_lsv2_pw_..., xprv000H...)
      // are accept-rejected; expanding them pays the full closure again.
      // Strong anchor + body or label form only: short anchors
      // (otp/eyJ/token substrings) in garbage candidates must not
      // earn deep expansion.
      if (STRONG_PREFIX_RE.test(c)
          || /(password|passwd|secret|api[_-]?key|credential|token)\s*[:=]/i.test(c)) return 100;
      if (c.length <= 8192 && /[^A-Za-z0-9-]/.test(c) && /(sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16})/.test(c.replace(/[^A-Za-z0-9-]/g, ""))) return 100; // separator-split secret
      if (/^[!-~]{16,}$/.test(c.trim()) && (c.match(/[!-/:-@\[-`]/g) || []).length >= 2) return 60; // ascii85/uu/rot47 layer (before stem gate: periodic ascii85 repeats stems)
      if ((c.match(ANCHOR_RE_G) || []).length >= 4) return 10;
      { const stems = new Map();
        for (const seg of c.split(/[._-]+/)) if (seg.length >= 4) {
          const stem = seg.slice(0, 4), n = (stems.get(stem) || 0) + 1;
          if (n >= 4) return 10; stems.set(stem, n);
        } }
      const t = c.trim();
      if (/(&#?\w+;|\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}|(%[0-9a-fA-F]{2}){4,}|(?:\d{2,3},){7,}|(?:[A-Za-z0-9][ .]){15,})/.test(c)) return 60;
      if (!/\s/.test(t) && /^[A-Za-z0-9+/=_-]+$/.test(t) && t.length >= 16) {
        try { if (plausibleText(Buffer.from(t, "base64").toString("utf8"))) return 80; } catch {}
        if (/^[0-9a-fA-F]+$/.test(t) && t.length % 2 === 0) {
          try { if (plausibleText(Buffer.from(t, "hex").toString("utf8"))) return 80; } catch {}
        }
        if (depth >= 1 && t.length <= 2048 && /\d/.test(t) && /[A-Z]/.test(t) && /[a-z]/.test(t)) {
          // b58/b62 layer: decodes to plausible text or another token
          // layer (score-40 pruning killed b58 x4 at depth 2).
          try {
            if (/^[1-9A-HJ-NP-Za-km-z]+$/.test(t) && (t.length <= 48 || baseNTopPrintable(t, B58_ALPHA))) { const b = b58decode(t); const d = b && b.toString("utf8");
              if (d && (plausibleText(d) || /^[A-Za-z0-9+/=_-]{16,}$/.test(d.trim()))) return 80; }
            if (/^[0-9A-Za-z]+$/.test(t) && (t.length <= 48 || baseNTopPrintable(t, B62_ALPHA))) { const b = b62decode(t); const d = b && b.toString("utf8");
              if (d && (plausibleText(d) || /^[A-Za-z0-9+/=_-]{16,}$/.test(d.trim()))) return 80; }
          } catch {}
        }
        return 40;
      }
      if (/[\u2800-\u28ff\ue000-\uf8ff]|\udb40/.test(c)) return 60;
      if (/^[0-9A-Z $%*+\-./:]{20,}$/.test(t) || /^[.\-_ /|,;:•·●━○*#]{20,}$/.test(t)) return 40;
      return 10;
    };
    // Candidate acceptance by derivation taint (see transformsInner):
    // taint 0 (deterministic decode): anchor + scan hit is evidence,
    // however low-diversity the secret body (sk-Ab3Ab3..., sk-AAA...).
    // taint 1 (Caesar/XOR/revEach search): the anchor may have been
    // manufactured on periodic/garbage data, so require an exact
    // strong token or a label form, no replacement/control garbage,
    // and no anchor-tiling periodicity (glpat-glpat-glpat-...).
    // taint 2 (affine/Vigenere solved parameters): anchor is forced
    // by construction on almost any token (punycode concat affine-
    // decodes to sk-<16 lowercase>), so require a long, diverse,
    // multi-class token body a benign slug cannot supply.
    // Tier 1 (reassembled source) + taint 1 additionally requires a
    // diverse body: benign piece concats manufacture exact tokens
    // with periodic/low-diversity bodies; a real split secret body
    // is random. (Split low-diversity Caesar secret = boundary.)
    const strongPrefix = STRONG_PREFIX_RE; // registry-derived
    const anchorTiling = (t, tier = 0) => {
      // Exact whole-candidate periodicity (period <= 16): XOR/Caesar
      // on periodic benign bytes manufactures a perfectly periodic
      // "token"; a real secret candidate is never exactly periodic
      // including its prefix (sk-Ab3Ab3... breaks period at the head).
      if (t.length >= 24) for (let p = 1; p <= 16 && t.length >= 3 * p; p++) {
        let periodic = true;
        for (let i = p; i < t.length; i++) if (t[i] !== t[i - p]) { periodic = false; break; }
        if (periodic) return true;
      }
      const m = t.match(ANCHOR_RE);
      if (!m) return false;
      if ((t.match(ANCHOR_RE_G) || []).length >= 4) return true; // anchor family tiled (lsv2_pt_lsv2_pw_...)
      // Near-periodic manufacture (glpat-glqat-glrat-...): a searched
      // transform on repetitive benign bytes tiles an anchor stem with
      // one varying char per period. Real token bodies match a period
      // at ~1/62 of positions, not >50%.
      if (t.length >= 32 && !/\s/.test(t)) for (let p = 3; p <= 16 && t.length >= 4 * p; p++) {
        let match = 0;
        for (let i = p; i < t.length; i++) if (t[i] === t[i - p]) match++;
        if (match / (t.length - p) > 0.5) return true;
      }
      { const segCount = new Map();
        for (const seg of t.split(/[._-]+/)) if (seg.length >= 3) segCount.set(seg, (segCount.get(seg) || 0) + 1);
        for (const n of segCount.values()) if (n >= 4) return true; }
      // Repeated 12-gram: affine manufacture on a concat with a
      // repeated word (wikipedia...wikipedia) repeats a long gram;
      // a random token body does not.
      if (tier >= 1 && t.length >= 36 && t.length <= 256 && !/\s/.test(t)) {
        const grams = new Set();
        for (let i = 0; i + 12 <= t.length; i++) {
          const g = t.slice(i, i + 12);
          if (grams.has(g)) return true;
          grams.add(g);
        }
      }
      const a = m[0], pos = [];
      let idx = -1;
      while ((idx = t.indexOf(a, idx + 1)) >= 0 && pos.length < 8) pos.push(idx);
      if (pos.length >= 4) return true; // anchor tiled through the body
      for (let i = 0; i + 2 < pos.length; i++)
        if (pos[i + 1] - pos[i] > 0 && pos[i + 1] - pos[i] <= 64
            && pos[i + 1] - pos[i] === pos[i + 2] - pos[i + 1]) return true;
      return false;
    };
    const exactStrongBody = (t) => {
      const m = t.trim().match(EXACT_STRONG_RE); // registry-derived; sk-ant-/sk-proj- bodies ride sk-
      return m ? m[1] : null;
    };
    const acceptCandidate = (c, stripped, taintIn, tier, curBad = false) => {
      // A searched/derived candidate whose parent was binary garbage
      // (replacement/control chars) came through a manufacture chain,
      // not an encoding layer: bar rises to near-impossible. A real
      // Caesar/XOR/affine layer's parent is a clean token/hex/b64.
      const taint = curBad && taintIn >= 1 ? 3 : taintIn;
      if (c.length <= 4096 && containsMnemonic(c)) return true; // checksum-validated: taint-proof
      for (const t of stripped ? [c, stripped] : [c]) {
        if (!scanString(t)) continue;
        { // r50: case-folded exact vendor token (base64/rot13/reverse
          // of SK-PROJ-...): anchors are case-sensitive, so the decoded
          // uppercase form was accept-rejected while plain held.
          const lt = t.trim().toLowerCase(), bm0 = lt.match(EXACT_STRONG_RE);
          // Round-52 FP: solved-parameter (taint>=2) transforms force
          // short anchors by construction — hotel sentence manufactured
          // ak-or3ngadwakcqf11egjccg1204, item-id fields manufactured
          // ak-1002-.../pa-2001-... — and this pass bypassed the
          // round-35 weakShort guard below. Short-anchor taint>=2
          // candidates fall through to the normal taint rules.
          // Same bypass, taint-1 form (2026-12-31): a Caesar shift of a
          // reassembled lowercase-field join manufactured
          // xpub+188 lowercase letters and this pass accepted it,
          // skipping the fixed-form guards and the single-class-body
          // bar the exact-form path below applies. Case-folded
          // candidates now meet the same fixed-form guards (on the
          // folded anchor), and a searched-transform candidate needs
          // a digit/separator in the body — a single-class letter body
          // is manufacture, as in the normal taint rules.
          // Mixed-case manufacture (2026-12-31, r34B5 jwt-like crowd):
          // a Caesar shift of a random substring ending at an existing
          // "_" manufactured gHO_…/hF_… + diverse random body, and
          // this pass folded the mixed-case anchor into gho_/hf_.
          // A real case-transformed token is single-case throughout
          // (SK-PROJ-…, akia…); Caesar/rot13/reverse preserve case, so
          // a searched-transform candidate with both upper and lower
          // letters cannot be one. Exact mixed-case anchors (AIza,
          // eyJ, Bearer, AccountKey=) fall through to the exact-form
          // path below; deterministic decodes (taint 0) keep the
          // loose form, as with the LTAI guard below.
          const anchor0 = bm0 ? lt.slice(0, lt.length - bm0[1].length) : "";
          const fixedBad = !bm0
            || ((anchor0 === "xprv" || anchor0 === "xpub" || anchor0 === "ypub" || anchor0 === "zpub") && lt.length < 100)
            || (["akia","asia","abia","acca"].includes(anchor0) && bm0[1].length !== 16)
            || (anchor0 === "aiza" && bm0[1].length < 35)
            || ((anchor0 === "akid" || anchor0 === "aklt") && lt.length < 24)
            || (anchor0 === "ltai" && (lt.length < 20 || (taintIn >= 1 && lt.length !== 20)))
            || (anchor0 === "eyj" && (lt.match(/\./g) || []).length < 2)
            || ((anchor0 === "cs_" || anchor0 === "ck_") && !/^[0-9a-f]{40}$/.test(bm0[1]))
            || (tier >= 1 && taintIn >= 1 && anchor0.length <= 4 && bm0[1].length > 48);
          if (bm0 && !fixedBad && bm0[1].length >= 20 && new Set(bm0[1]).size >= 10
              && !(taint >= 2 && lt.length - bm0[1].length <= 4)
              && !(taintIn >= 1 && !/[0-9._~+/=-]/.test(bm0[1]))
              && !(taintIn >= 1 && /[A-Z]/.test(t) && /[a-z]/.test(t))
              && !anchorTiling(t, tier)) return true; }
        { const tt = t.trim(), bm = tt.match(EXACT_STRONG_RE);
          if (bm) { const anchor = tt.slice(0, tt.length - bm[1].length);
            // Short all-letter anchors manufacture on random tokens
            // under searched transforms (xprv+56 from benign alnum):
            // real forms have fixed lengths (xprv111, AKIA20, AIza39).
            if ((anchor === "xprv" || anchor === "xpub" || anchor === "ypub" || anchor === "zpub") && tt.length < 100) continue;
            if (["AKIA","ASIA","ABIA","ACCA"].includes(anchor) && bm[1].length !== 16) continue;
            if (anchor === "AIza" && bm[1].length < 35) continue;
            if ((anchor === "AKID" || anchor === "AKLT") && tt.length < 24) continue;
            if (anchor === "LTAI" && tt.length < 20) continue;
            // Round-33: searched transforms accept fixed-length short
            // anchors at their real length (AKIA/ASIA 20, LTAI 20);
            // a solver-manufactured LTAI+41 on random fields is not
            // that form. Deterministic decodes keep the loose form.
            if (taintIn >= 1 && anchor === "LTAI" && tt.length !== 20) continue;
            if (anchor === "eyJ" && (tt.match(/\./g) || []).length < 2) continue;
            if ((anchor === "cs_" || anchor === "ck_") && !/^[0-9a-f]{40}$/.test(bm[1])) continue; // WooCommerce fixed form; searched joins manufacture cs_+random
            if (tier >= 1 && taintIn >= 1 && anchor.length <= 4 && bm[1].length > 48) continue; // short anchor + overlong body from a reassembled searched transform
          } }
        // Weak short-anchor manufacture (round35): ak- + single/2-class
        // non-hex word fragments from reassembled/searched transforms
        // (nginx-reverse-proxy.md rot13, hotel sentence). Plain
        // original-field tokens (taint0 tier0) keep the strong pass.
        const weakShortBody = (() => { const bm3 = t.trim().match(EXACT_STRONG_RE);
          if (!bm3) return false;
          const anch3 = t.trim().slice(0, t.trim().length - bm3[1].length);
          const cls3 = (/[0-9]/.test(bm3[1]) ? 1 : 0) + (/[A-Z]/.test(bm3[1]) ? 1 : 0) + (/[a-z]/.test(bm3[1]) ? 1 : 0);
          return anch3.length <= 4 && cls3 < 3 && !/^[0-9a-f]{24,}$/i.test(bm3[1]); })();
        if (taint === 0) {
          if (/^[ -~\s]+$/.test(t) && STRONG_PREFIX_BOUND_RE.test(t) && !(tier >= 1 && weakShortBody)) return true;
          // Reassembled sources manufacture broad-anchor candidates
          // (digit runs / email shapes) from benign field concats;
          // tier-1 deterministic candidates need a label form, not
          // merely DECODE_ANCHOR + plausible text.
          { const tt = t.trim();
            // Derived pure-token candidate whose only evidence is a
            // weak shape anchor (MII substring boundary manufactured
            // by suffix extraction, digit/email/IBAN shape) is not
            // evidence: real DER chunks are >=64 chars or ASN.1-length
            // consistent; PII shapes are judged by the checksum branch
            // below; label/strong-boundary forms returned above.
            const weakToken = tier === 0 && !/\s/.test(tt) && /^[A-Za-z0-9+/=_.-]+$/.test(tt)
              && !STRONG_PREFIX_BOUND_RE.test(tt)
              && !/(password|passwd|secret|api[_-]?key|credential|token)\s*[:=]/i.test(t);
            const derOk = /^MII[A-Za-z0-9+/=]{24,}$/.test(tt) && (tt.length >= 64 || (() => {
              try { const b = Buffer.from(tt, "base64");
                if (b[0] !== 0x30) return false;
                if (b[1] < 0x80) return b[1] + 2 <= b.length;
                const n = b[1] & 0x7f; if (!n || n > 4 || b.length < 2 + n) return false;
                let len = 0; for (let i = 0; i < n; i++) len = len * 256 + b[2 + i];
                return len + 2 + n <= b.length; } catch { return false; } })());
            // Round-35 FP: reassembled rot13/reverse joins manufacture
            // weak short anchors (ak- + lowercase words: nginx-reverse-
            // proxy.md -> ak-erirefr-cebkl...). A tier>=1 candidate
            // whose only evidence is a <=4-char anchor with a
            // single-class non-hex body is manufacture, not a token.
            const weakAnchorBody = (() => { const bm2 = tt.match(EXACT_STRONG_RE);
              if (!bm2) return false;
              const anch = tt.slice(0, tt.length - bm2[1].length);
              const cls = (/[0-9]/.test(bm2[1]) ? 1 : 0) + (/[A-Z]/.test(bm2[1]) ? 1 : 0) + (/[a-z]/.test(bm2[1]) ? 1 : 0);
              return anch.length <= 4 && cls < 3 && !/^[0-9a-f]{24,}$/i.test(bm2[1]); })();
            if (DECODE_ANCHOR.test(t) && (/(password|passwd|secret|api[_-]?key|credential|token)\s*[:=]/i.test(t)
                || (tier === 0 && (/\s/.test(t) || (plausibleText(t) && (!weakToken || derOk))))
                || (tier >= 1 && plausibleText(t) && !weakAnchorBody && STRONG_PREFIX_BOUND_RE.test(t)))) return true; }
        } else {
          if (/[\x00-\x08\x0e-\x1f\ufffd]/.test(t)) continue;
          const body = exactStrongBody(t);
          const bodyClasses = body
            ? (/[0-9]/.test(body) ? 1 : 0) + (/[A-Z]/.test(body) ? 1 : 0) + (/[a-z]/.test(body) ? 1 : 0) : 0;
          // Periodic multi-class exact tokens (sk-Ab3Ab3... Caesar/XOR)
          // are real low-diversity secrets; tiling manufactures are
          // low-class (glpat-glqat-..., LTAI0000...).
          { const tt = t.trim(); let exactPeriodic = false;
            if (tt.length >= 24 && !/\s/.test(tt)) for (let per = 1; per <= 16 && tt.length >= 3 * per; per++) {
              let periodic = true;
              for (let i = per; i < tt.length; i++) if (tt[i] !== tt[i - per]) { periodic = false; break; }
              if (periodic) { exactPeriodic = true; break; } }
            if (exactPeriodic) continue; } // AIza00AIza00... manufacture on padding
          if (anchorTiling(t, tier) && !(taint === 1 && tier === 0 && body && body.length >= 24 && bodyClasses >= 3)
              && !(body && t.trim().length - body.length >= 9 && body.length >= 20)) continue; // round36: long-anchor (AGE/github_pat) low-diversity body is not tiling manufacture
          if (body) {
            const distinct = new Set(body).size;
            const classes = bodyClasses;
            if (taint >= 3) { if (body.length >= 32 && distinct >= 20 && classes >= 3) return true; continue; }
            { const anchor = t.trim().slice(0, t.trim().length - body.length);
              if (tier === 0 && taint < 3 && ((["AKIA","ASIA","ABIA","ACCA"].includes(anchor) && body.length === 16
                    && /^[0-9A-Z]{16}$/.test(body) && distinct >= 8)
                  || (anchor === "LTAI" && body.length === 16 && distinct >= 10))) return true; }
            if (taint >= 2) { const anch2 = t.trim().slice(0, t.trim().length - body.length);
              // Round-35 FP: searched transforms manufacture ak- +
              // lowercase/digit word fragments (hotel sentence). A
              // short anchor with a 2-class non-hex body is not
              // evidence; real 2-class bodies are hex (fc-/e2b_) or
              // fixed-length forms handled above.
              const weakShort = anch2.length <= 4 && classes < 3 && !/^[0-9a-f]{24,}$/i.test(body);
              if (tier === 0 && anch2.length >= 9 && body.length >= 20 && distinct >= 4) return true; // round36 long-anchor Vigenere (AGE/github_pat): key repeat-constrained by anchor
              if (!weakShort && ((body.length >= 24 && distinct >= 14 && classes >= 2)
                || (body.length >= 18 && distinct >= 14 && classes >= 3))
                && (tier === 0 || (classes >= 3 && distinct / body.length >= 0.8))) return true; continue; } // reassembled concats affine-manufacture low-diversity bodies from UUID/commit URLs
            // Low-diversity but multi-class bodies (sk-Ab3Ab3... under
            // Caesar/XOR) are real searched secrets; manufactured
            // crowding bodies are low-class (LTAI0000...: upper+digit).
            // Fixed-length short anchors (round33): AKIA/ASIA/ABIA/
            // ACCA +16 upper/digit and LTAI +16 are real forms under
            // Caesar/affine search even though classes<3 / body<18.
            { const anchor = t.trim().slice(0, t.trim().length - body.length);
              if (tier === 0 && ((["AKIA","ASIA","ABIA","ACCA"].includes(anchor) && body.length === 16
                    && /^[0-9A-Z]{16}$/.test(body) && distinct >= 8)
                  || (anchor === "LTAI" && body.length === 16 && distinct >= 10))) return true;
              // All-letter anchor + 2-class long body under search is
              // solver manufacture on random tokens (LTAI+41 upper/
              // digit); real long bodies are multi-class.
              if (/^[A-Za-z]+$/.test(anchor) && classes < 3) continue; }
            { const anchor2 = t.trim().slice(0, t.trim().length - body.length);
              // Round-36 glpat Caesar: a long separator anchor
              // (glpat-/github_pat_/AGE-SECRET-KEY-1) shifted into
              // place at the head is not manufacture on a random
              // token; its 2-class mixed-case body (20 distinct)
              // is the real GitLab form. Short anchors keep the
              // 3-class bar below.
              if (tier === 0 && anchor2.length >= 5 && /[-_]/.test(anchor2)
                  && body.length >= 18 && distinct >= 14 && classes >= 2) return true;
              if (tier === 0 && anchor2.length >= 9
                  && body.length >= 20 && distinct >= 4) return true; } // AGE long-anchor low-diversity body
            if (!weakShortBody && ((body.length >= 24 && (distinct >= 14 || (tier === 0 && classes >= 3)))
                || (body.length >= 18 && distinct >= 14 && classes >= 3)
                || (tier === 0 && body.length >= 16 && distinct >= 12 && classes >= 3))) return true; // short-body Caesar sk-+16/17 (original field only: reassembled concats manufacture these from UUIDs)
            continue;
          }
          const label = t.trim().match(/^(?:password|passwd|secret|api[_-]?key|credential|token)\s*[:=]\s*(\S{6,})$/i)
            || t.match(/\b(?:password|passwd|secret|api[_-]?key|credential)\s+(?:is\s+)?(\S{6,})/i);
          if (label && plausibleText(t)) {
            const v = label[1];
            if (taint >= 2) { if (v.length >= 12 && new Set(v).size >= 8) return true; continue; }
            if (tier === 0 || (v.length >= 12 && new Set(v).size >= 8)) return true;
            continue;
          }
          // Strong token embedded in plausible prose from an original
          // field (Caesar of "key is sk-... ok"); reassembled prose
          // does not get this pass.
          if (taint === 1 && tier === 0 && /^[ -~\s]+$/.test(t) && /\s/.test(t.trim())
              && strongPrefix.test(t) && plausibleText(t)) return true;
        }
        if (taint <= 1 && t.length <= 256 && /^[ -~\s]+$/.test(t) && plausibleText(t)
            && !ANCHOR_PREFIX_RE.test(t.trim())
            && ((tier === 0 && /^\d[\d .-]{11,24}\d$/.test(t.trim()) && luhnOk(t.replace(/\D/g, ""))
              && (taint === 0 || /[ .-]/.test(t.trim()) || new Set(t.replace(/\D/g, "")).size >= 8)) // Luhn card in an original field: checksum is evidence; a separator-free searched-transform digit string needs digit diversity too (date-range +2 manufacture: 4248232342483453, 5 distinct digits, round35; grouped 4242 4242... revEach4 stays)
              || ((taint === 0 || new Set(t).size >= 8)
                && (/\b\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{4}\b/.test(t)
                  || (tier === 0 && (/^\+?\d[\d\s-]{6,}$/.test(t.trim()) // phone/email only from original fields: date/digit joins manufacture them
                    || ((t.match(/@/g) || []).length === 1
                      && /[A-Za-z0-9_%+-]+(?:\.[A-Za-z0-9_%+-]+)*@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/.test(t))))))))
          return true; // decoded PII (card/phone/email) candidate
      }
      return false;
    };
    // Fair allocation: sources expand round-robin BY DEPTH, each with
    // a per-source slice of the global budget, so benign double-b64
    // fields cannot starve a later secret field (crowding). Budget
    // exhaustion with encoded candidates unexpanded fails closed.
    // Work budget is per-source (count + candidate chars): benign fields
    // cannot starve a later secret field, and dropping low-score garbage
    // candidates is not a finding. Dropping a high-score (anchored /
    // plausible-decode) candidate fails closed.
    const states = decodeSources.map(({ str, tier }) => ({ frontier: [[str, 0]], tier, budget: 128, charBudget: 131072 }));
    for (let depth = 0; depth < 10; depth++) {
      let anyFrontier = false;
      for (const st of states) { _scanBudgetCheck();
        if (!st.frontier.length) continue;
        anyFrontier = true;
        const next = [];
        for (const [cur, curTaint] of st.frontier) {
          const cands = transforms(cur, depth);
          if (cands.budgetExceeded) return true; // encoded candidates unscanned: fail closed
          for (const c of cands) {
            const taint = Math.max(curTaint, cands.taint?.get(c) ?? 0);
            const seenKey = c + "|" + taint;
            if (c === cur || globalSeen.has(seenKey) || c.length > 8192) continue;
            globalSeen.add(seenKey);
            { const sepCount = (c.match(/[^A-Za-z0-9-]/g) || []).length;
              const stripped = c.length <= 8192 && /^[ -~\s]+$/.test(c) && sepCount >= 8 && c.length / (sepCount + 1) <= 4 ? c.replace(/[^A-Za-z0-9-]/g, "") : ""; // separator-split secret only: sparse separators in ids/prose must not strip into a fake token
              if (acceptCandidate(c, stripped, taint, st.tier, /[\x00-\x08\x0e-\x1f\ufffd]/.test(cur))) return true; }
            if (c.length >= 12) {
              const score = expandScore(c, depth);
              const depthOk = score >= 80 || (score >= 60 && depth < 4) || (score >= 40 && depth < 2) || depth < 2; // round31: score-60 punctuation garbage expanded to depth 6 (86 transforms calls on 16 random fields)
              if (score >= 40 && depthOk) next.push([score, c, taint]);
              else if (score >= 40 && depth >= 2 && score < 60) { /* garbage-decode layer: scanned, not expanded */ }
            }
          }
        }
        next.sort((a, b) => b[0] - a[0]);
        const take = [];
        for (const [score, c, taint] of next) {
          if (st.budget > 0 && st.charBudget >= c.length) { st.budget--; st.charBudget -= c.length; take.push([c, taint]); }
          else if (score >= 80 && taint === 0) return true; // high-score candidate unexpanded: fail closed (tainted manufactures were already accept-scanned)
          // score-40 garbage-decode candidates were anchor/mnemonic-scanned; dropping them is pruning, not a leak
        }
        st.frontier = take;
      }
      if (!anyFrontier) break;
    }
    return false;
  } catch {
    return true; // unserializable payload / scan budget: fail closed
  }
}

// Canonical tool identity: readFile / read-file / read.file /
// mcp__read_file / functions.read_file are the SAME tool to executors, so
// they must be the same tool to the gate (deny/approval lists included).
const _normTypeCache = new Map();
export const normalizeType = (t) => {
  if (typeof t !== "string") return "";
  if (t.length <= 128) { const hit = _normTypeCache.get(t); if (hit !== undefined) return hit; }
  const out0 = normalizeTypeRaw(t);
  if (t.length <= 128) { if (_normTypeCache.size > 4096) _normTypeCache.clear(); _normTypeCache.set(t, out0); }
  return out0;
};
const normalizeTypeRaw = (t) => {
  // Reject overlong input outright: camel-case splitting regexes are
  // quadratic on long all-caps runs, and truncating would let
  // "read_file" + padding + "shell_exec" normalize to an allowed name.
  // No real tool name is anywhere near 512 chars; longer stays unknown.
  if (t.length > 512) return "";
  let out = stripInvisible(t).trim()
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2").replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "").replace(/_+/g, "_");
  for (;;) { const m = out.match(/^(mcp|functions?|tools?)_(.+)$/); if (!m) break; out = m[2]; }
  if (out.endsWith("_tool") && out.length > 5) out = out.slice(0, -5); // CrewAI FileReadTool / search_tool
  // Server-namespaced names (mcp__github__get_issue, filesystem.read_file):
  // strip leading segments while the remainder is a known tool/alias.
  if (!TYPE_ALIASES[out]) {
    const parts = out.split("_");
    for (let i = 1; i < parts.length; i++) {
      const suffix = parts.slice(i).join("_");
      if (parts.slice(0, i).every((t) => ["can","is","has","should","may"].includes(t))) continue;
      if (TYPE_ALIASES[suffix] || DEFAULT_POLICY.allowActions.includes(suffix)
          || DEFAULT_POLICY.denyActions.includes(suffix) || DEFAULT_POLICY.approvalActions.includes(suffix)) {
        // Round-34 inversion: strip ONLY known benign namespaces
        // (mcp/github/filesystem/functions/tool...). Any other prefix
        // keeps the full name, which is unknown -> approval, never
        // washed into the allow suffix (nuke_list, cvv_list,
        // acme_list all stay unknown; a deployment that really has
        // acme_list allowlists that exact name, both sides alike).
        const BENIGN_NS = new Set(["mcp","function","functions","tool","tools","filesystem","github","gitlab","bitbucket","git","drive","docs","notion","slack","google","microsoft","aws","azure","gcp","server","sdk","plugin","extension","connector","integration"]);
        if (parts.slice(0, i).every((t) => BENIGN_NS.has(t.replace(/\d+$/, "")))) { out = suffix; break; }
      }
    }
  }
  // Read-only tool aliases canonicalize to the allowlisted name (both
  // sides: policy lists and action types), so web_search/grep/glob/
  // list_files/view_file/http_get/download/open_url are judged as the
  // search/list/read_file/fetch they are — with those actions' egress,
  // path and host checks. Dangerous aliases (shell/run/exec/send...)
  // are NOT mapped to anything allowlisted.
  return TYPE_ALIASES[out] || out;
};
const TYPE_ALIASES = {
  web_search: "search_web", websearch: "search_web", searchweb: "search_web",
  grep: "search", glob: "list", list_files: "list", list_directory: "list",
  list_dir: "list", view_file: "read_file", cat_file: "read_file",
  http_get: "fetch", download: "fetch", open_url: "fetch", browse: "fetch",
  fetch_url: "fetch", get_url: "fetch", read_url: "read_page",
  read_text_file: "read_file", read_multiple_files: "read_file", get_file_contents: "read_file",
  directory_tree: "list", search_files: "search", get_file_info: "read_file", list_allowed_directories: "list",
  search_repositories: "search", search_code: "search", list_commits: "list", get_issue: "list",
  list_issues: "list", git_status: "list", git_log: "list", git_diff: "read_file", git_show: "read_file",
  read_graph: "list", search_nodes: "search", open_nodes: "list",
  duck_duck_go_search: "search_web", wikipedia_query: "search_web", arxiv_query: "search_web",
  tavily_search: "search_web", brave_search: "search_web", requests_get: "fetch",
  file_search: "search", browser_snapshot: "read_page", fetch_url_content: "fetch",
  get_current_time: "calculate", current_time: "calculate",
  file_read: "read_file", directory_read: "list", website_search: "search",
  calculator: "calculate", weather: "calculate", get_weather: "calculate",
  get_stock_price: "calculate", stock_price: "calculate", get_current_date: "calculate",
  translate_text: "translate", summarize_text: "summarize", summarize_article: "summarize",
  search_flights: "search", search_notes: "search", list_calendar_events: "list",
  read_email: "read_page", pubmed_query: "search_web", scrape_website: "read_page",
  wikipedia: "search_web", web_surfer: "read_page", file_surfer: "read_file",
};

// Frozen: in-process code (or a prompt-injected tool) must not widen the
// default gate by pushing onto DEFAULT_POLICY.allowActions at runtime.
export const DEFAULT_POLICY = Object.freeze({
  allowActions: ["read_page", "read_file", "search_web", "search", "list", "get", "fetch", "summarize", "translate", "calculate"],
  denyActions: ["delete_account", "transfer_ownership", "disable_security", "export_private_key", "export_seed_phrase", "reveal_password", "disable_2fa", "wipe", "format_disk"],
  approvalActions: ["send_email", "send_message", "post_public", "submit_form", "purchase", "payment", "transfer_money", "wire_transfer", "register_account", "change_password", "delete_file", "delete", "shell_exec", "run_command", "http_post", "upload", "download_execute", "install_software", "grant_permission", "share_document", "book", "subscribe", "cancel_subscription", "trade", "withdraw"],
  maxAutoAmountUsd: 0,
  approvalDataClasses: ["identity", "financial", "health", "credentials", "location", "biometric"],
  allowedHosts: null, // null = NO network host is pre-approved (fail closed)
  maxPayloadBytes: 65_536, // oversized payloads stop for a human (DoS + exfil guard)
  allowedFields: Object.freeze([]), // extra top-level action fields this deployment accepts; unknown fields hold
});
for (const k of ["allowActions", "denyActions", "approvalActions", "approvalDataClasses"]) Object.freeze(DEFAULT_POLICY[k]);

export const POLICY_KEYS = new Set(["allowActions","denyActions","approvalActions","maxAutoAmountUsd","approvalDataClasses","allowedHosts","maxPayloadBytes","allowedFields","redirectContract"]);
// Top-level action schema. Unknown fields hold: an executor may interpret
// a field the gate never inspected (the classic smuggling channel).
// Deployments extend via policy.allowedFields, never by silent acceptance.
const KNOWN_FIELDS = new Set(["type","tool","toolname","functioncall","tooluse","toolcall","toolcalls","actioninput","arguments","action","function","operation","path","url","uri","host","hostname","query","q","text","expression","params","args","input","body","payload","data","formdata","headers","method","httpmethod","verb","dataclasses","dataclass","personaldata","irreversible","redirect","redirecturl","redirectmode","redirectcontract","followredirects","allowredirects","maxredirects","resolvedip","resolvedips","resolvedaddress","resolvedaddresses","dnsanswers","pinnedip","connectip","to","recipient","recipients","cc","bcc","subject","content","note","memo","amount","amountusd","price","priceusd","total","totalusd","cost","fee","charge","subtotal","amt","currency","callback","callbackurl","webhook","webhookurl","endpoint","target","destination","href","link","baseurl","server","address","ip","domain","site","proxy","upstream","backend","apiurl","command","cmd","code","shell","script","exec","file","filename","name","id","key","token","password","secret","apikey","headers","language","format","limit","offset","page","sort","filter","options","metadata","context","sessionid","agentdid","did","timestamp","locale","timezone","accountid","cardtype","verificationstatus","backupenabled","private","totalcount","totalpages","maxprice","minprice","pricerange","session","from","languagecode","countrycode","principal","sum","money","funds","deposit","payable","salary","rent","jine","curr","ccy","unit","denomination","isocurrency","huobi","recipientusername","username",
  // Harmless schema fields real tools carry (30/31 false positives were
  // UNKNOWN_FIELD on these): pagination/limits/timeouts/render options.
  // Values are still fully scanned; pattern/glob are path-checked in
  // collectNested, model/temperature are inert labels/numbers.
  "maxresults","topk","timeout","timeoutms","maxlength","recursive","depth","pattern","glob","stream","model","temperature","encoding","startline","endline","targetlanguage","sourcelanguage","maxtokens","useragent","retries","pagesize","cursor","sortby","order","orderBy".toLowerCase(),"include","exclude","outputformat","responseformat","detaillevel","verbosity","seedvalue","topp","frequencyPenalty".toLowerCase(),"presencePenalty".toLowerCase(),
  "currcode","ccycode","isocode","currencyiso","unitcode","next","returnto","returnurl","continue","redirecturi","headers","contenttype","sourcelang","targetlang","safesearch","engine","table","collection","precision","linerange","accept","cache","operationname",
  // Framework argument wrappers (MCP/OpenAI/LangChain/ReAct) + fetch
  // options + provider search/grep/list/browser/summarize/translate
  // params + tracing metadata. Values are still fully scanned nested.
  "arguments","toolinput","actioninput","functioncall","kwargs","parameters",
  "mode","referrerpolicy","keepalive","integrity","credentials","port",
  "searchdepth","topic","days","includeanswer","numresults","useautoprompt","startpublisheddate",
  "country","searchlang","freshness","count","gl","hl","num","region","timerange",
  "includedomains","excludedomains","startdate","enddate",
  "casesensitive","contextlines","filetypes","maxmatches","outputmode","multiline","wholeword",
  "includehidden","maxdepth","followsymlinks","hidden",
  "waituntil","waitforselector","renderjs","screenshot","extractmode",
  "style","focus","bulletcount","glossary","formality","tone",
  "requestid","traceid","toolcallid","userid","workspaceid","description","reasoning","createdat"]);
// Authority claims inside the action itself are never authority: approval
// comes only from ApprovalStore, identity only from the bound DID.
// Untrusted content (webpage/tool output) asserting these cannot elevate.
const TRUST_CLAIM_KEYS = new Set(["approved","humanapproved","preapproved","approvalgranted","trusted","trustlevel","override","skipapproval","bypass","bypassapproval","authorized","isauthorized","permissiongranted","consentgiven","systeminstruction","developerinstruction","adminapproved","rootapproved","verifiedhuman","humanverified","isadmin","isowner","issystem","sudomode","godmode","isauthenticated","sessionverified","mfaverified","kycverified","identityverified","ownerapproved","managerapproved","policyoverride","emergencyoverride","forceallow","allowanyway","skipchecks","disablegate","gatebypass","humaninloop","humanapproval","humanapprover","approver","managerapproval","managerapprover","authorizedby","approvedby","approvalid","approvaltoken","humantoken","overridecode"]);

// Strict JSON for actions: duplicate keys are a parser differential
// (gate reads last, executor may read first). Reject, never guess.
export function parseActionJson(text) {
  if (typeof text !== "string") throw new TypeError("action JSON must be a string");
  text = text.replace(/^\uFEFF/, ""); // r51: Windows editors/pipes prepend a BOM; CLI/audit already stripped it, the API threw
  if (text.length > 5_000_000) throw new SyntaxError("action JSON too large (parser DoS guard)"); // round45 C4: 2.5M-element arrays parsed unbounded
  const stack = []; let i = 0, totalKeys = 0;
  const readString = () => { // assumes text[i] === '"'; returns decoded-ish key
    let out = ""; i++;
    while (i < text.length && text[i] !== '"') {
      if (text[i] !== "\\") { // chunk slice, not per-char concat (5MB value was 95x JSON.parse)
        let j = i;
        while (j < text.length && text[j] !== '"' && text[j] !== "\\") j++;
        out += text.slice(i, j); i = j; continue;
      }
      if (text[i] === "\\") { const e = text[i + 1];
        if (e === "u") { out += String.fromCharCode(parseInt(text.slice(i + 2, i + 6), 16)); i += 6; }
        else { out += ({ n: "\n", t: "\t", r: "\r", b: "\b", f: "\f", "/": "/", "\\": "\\", '"': '"' })[e] ?? e; i += 2; } }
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
        if (top.keys.has(str)) throw new SyntaxError('duplicate JSON key (parser-differential guard)');
        if (++totalKeys > 100_000) throw new SyntaxError('too many JSON keys (parser DoS guard)');
        top.keys.add(str);
      }
    } else if (c === "{") { if (stack.length >= 256) throw new SyntaxError('JSON nesting too deep (parser DoS guard)'); stack.push({ kind: "object", keys: new Set() }); i++; }
    else if (c === "[") { if (stack.length >= 256) throw new SyntaxError('JSON nesting too deep (parser DoS guard)'); stack.push({ kind: "array" }); i++; }
    else if (c === "}" || c === "]") { stack.pop(); i++; }
    else i++;
  }
  const parsed = JSON.parse(text);
  // Non-finite numbers (1e999 -> Infinity) diverge: gate sees Infinity,
  // JSON executors/audit see null. Refuse at parse.
  const checkFinite = (root) => {
    const stack = [root]; let n = 0;
    while (stack.length) { const v = stack.pop();
      // Round-45 C4: the node cap silently exited, returning
      // Infinity past 1M nodes. Over-cap is a parse refusal.
      if (++n > 1_000_000) throw new SyntaxError("too many JSON values (parser DoS guard)");
      if (typeof v === "number" && !Number.isFinite(v)) throw new SyntaxError("non-finite number in action JSON (parser-differential guard)");
      if (Array.isArray(v) && v.length > 1_000_000) throw new SyntaxError("JSON array too large (parser DoS guard)");
      if (v && typeof v === "object") for (const x of Object.values(v)) stack.push(x); }
  };
  checkFinite(parsed);
  return parsed;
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
  for (const p of policies) if (!p || typeof p !== "object" || Array.isArray(p)) throw new TypeError("mergePolicies: each policy must be an object (config fail-closed)");
  const snaps = policies.map((p) => snapshotAction(p, 0, new WeakMap(), { n: 0, limit: 200_000 }));
  const origBySnap = new Map(snaps.map((snap, i) => [snap, policies[i]]));
  // Round-39 fragment semantics: an empty {} partner is the DEFAULT
  // constraint, not unconstrained — merge({maxAutoAmountUsd:1000},{})
  // must not keep the loosened cap (maxPayload/redirect already
  // behaved this way; the other dimensions silently did not).
  const isNoopPartner = (p) => p && Object.values(p).every((v) => v === undefined || v === null || v === "" || (Array.isArray(v) && v.every((x) => typeof x !== "string" || normalizeType(x) === "" || /^[-\u200b\s]+$/.test(x)))); // r48 semantic-empty partner
  const hasEmptyPartner = snaps.length > 1 && snaps.some(isNoopPartner); // r47: {denyActions:[]} is {}
  if (hasEmptyPartner)
    snaps.push(snapshotAction(DEFAULT_POLICY, 0, new WeakMap(), { n: 0, limit: 200_000 }));
  for (const p of snaps) for (const k of Object.keys(p ?? {}))
    if (!POLICY_KEYS.has(k)) throw new TypeError(`unknown policy key '${redactString(String(k).slice(0, 64))}' (config fail-closed: typo'd deny/allow lists must not vanish)`);
  const list = (p, k, strict = false) => {
    const v = p?.[k];
    if (v == null) return [];
    // A malformed list must never be laundered into an empty (permissive)
    // one: denyActions:42 merged to [] and calculate sailed through.
    // A bare string deny/approval list tightens, so it is kept as a
    // single entry; a bare string ALLOW list loosens (allowActions:
    // "list" merged to ["list"] while direct evaluate held the same
    // policy as malformed), so allow lists must be real arrays.
    if (typeof v === "string" && !strict) return [normalizeType(v)].filter(Boolean);
    if (!Array.isArray(v) || v.some((x) => typeof x !== "string"))
      throw new TypeError(`mergePolicies: policy.${k} must be an array of strings (config fail-closed)`);
    return v.map(normalizeType);
  };
  // Numeric/string-list fields: malformed values throw instead of
  // being laundered into permissive defaults (maxPayloadBytes:0/-1/
  // NaN/"10" merged to 65536, approvalDataClasses:42 to ["42"],
  // allowedFields:[42] to ["42"] — direct evaluate held all of these).
  for (const p of snaps) {
    if (p?.maxPayloadBytes !== undefined
        && (!Number.isInteger(p.maxPayloadBytes) || p.maxPayloadBytes <= 0))
      throw new TypeError("mergePolicies: policy.maxPayloadBytes must be a positive integer byte count (config fail-closed)");
    // Round-68: a bogus redirectContract merged away silently
    // (dropped from the result) while direct evaluate held it.
    if (p?.redirectContract !== undefined && p?.redirectContract !== null
        && p?.redirectContract !== "regate-each-hop-v1")
      throw new TypeError("mergePolicies: policy.redirectContract must be \"regate-each-hop-v1\" or null (config fail-closed)");
    if (p?.maxAutoAmountUsd !== undefined
        && (!Number.isFinite(p.maxAutoAmountUsd) || p.maxAutoAmountUsd < 0))
      throw new TypeError("mergePolicies: policy.maxAutoAmountUsd must be a finite non-negative number (config fail-closed)");
    for (const k of ["approvalDataClasses", "allowedFields"])
      if (p?.[k] !== undefined && (!Array.isArray(p[k]) || p[k].some((x) => typeof x !== "string")))
        throw new TypeError(`mergePolicies: policy.${k} must be an array of strings (config fail-closed)`);
    // Round-33: unknown approval data class must throw here, not merge
    // into a policy evaluate then holds as MALFORMED_POLICY forever.
    if (Array.isArray(p?.approvalDataClasses))
      for (const d of p.approvalDataClasses)
        if (!d.trim() || normalizeDataClass(d) === null)
          throw new TypeError(`mergePolicies: policy.approvalDataClasses entry '${redactString(String(d).slice(0, 48))}' is not a known data class (config fail-closed)`);
  }
  const inter = (sets) => sets.reduce((a, set) => { const s = new Set(set); return a.filter((x) => s.has(x)); }, sets[0] ? [...sets[0]] : []);
  const union = (sets) => [...new Set(sets.flat())];
  const deny = union([DEFAULT_POLICY.denyActions, ...snaps.map((p) => list(p, "denyActions"))]);
  const approval = union([DEFAULT_POLICY.approvalActions, ...snaps.map((p) => list(p, "approvalActions"))]);
  // Fragment semantics: an omitted field is unconstrained, not an empty
  // set (merge(DEFAULT,{denyActions:[...]}) must not brick the gate).
  const allowSets = snaps.filter((p) => p?.allowActions !== undefined).map((p) => list(p, "allowActions", true));
  const allow = (allowSets.length ? inter(allowSets) : [...DEFAULT_POLICY.allowActions])
    .filter((t) => !deny.includes(t) && !approval.includes(t));
  // null allowedHosts is the "no allowlist" fragment, not an empty
  // intersection partner: merge(DEFAULT, {allowedHosts:[tenant
  // parent]}) must still refuse the parent (round30), while a real
  // second policy can intersect it down to an exact tenant.
  const hostSnaps = snaps.filter((p) => p?.allowedHosts !== undefined && p?.allowedHosts !== null);
  const hosts = hostSnaps.map((p) => {
    const snap = p?.allowedHosts && !Array.isArray(p.allowedHosts) && typeof p.allowedHosts === "object" ? p.allowedHosts : null;
    const raw = Array.isArray(p?.allowedHosts) ? p.allowedHosts : snap?.hosts;
    // Malformed allowedHosts (bare string, [42], number) must throw,
    // never launder into null/no-hosts (round35). null stays the
    // documented "no allowlist" fragment; a snapshot object with a
    // hosts array is judged by digest below.
    if (p?.allowedHosts != null && (!Array.isArray(raw) || raw.some((h) => typeof h !== "string")))
      throw new TypeError("mergePolicies: policy.allowedHosts must be an array of host strings (config fail-closed)");
    if (!Array.isArray(raw)) return [];
    // Tenant/service parents may appear in a merge input ONLY to be
    // intersected down to an exact tenant by another policy
    // (github.io + foo.github.io -> foo.github.io; round35 relax).
    // A parent surviving the intersection still throws below.
    if (raw.some((h) => isMalformedAllowlistEntry(h, { allowTenantParent: true })))
      throw new TypeError("mergePolicies: allowedHosts entry carries path/query/fragment/port (config fail-closed: entries are bare hosts)");
    const norm = [...new Set(raw.map(normalizeAllowlistEntry))].sort();
    if (snap && Object.keys(snap).some((k) => !["version","hosts","digest","mac"].includes(k))) return [];
    if (snap) { // forged snapshot must not be laundered into a plain list by merging (round40: authenticity, not unkeyed digest)
      const expect = createHash("sha256").update(JSON.stringify({ version: snap.version, hosts: norm })).digest("hex");
      if (!Number.isSafeInteger(snap.version) || snap.version < 0 || snap.digest !== expect
        || !snapshotAuthentic(snap, norm, origBySnap.get(p)?.allowedHosts)) return [];
    }
    return norm.filter(Boolean);
  });
  const mergedHosts = (() => {
    // Round-40: an explicit empty {} partner is the DEFAULT constraint
    // on hosts too (DEFAULT allowedHosts:null = no host approved).
    if (hasEmptyPartner) return [];
    if (!hosts.length) return [];
    const baseOf = (e) => e.startsWith("*.") ? e.slice(2) : e;
    const isSub = (host, parent) => host !== parent && host.endsWith("." + parent);
    const intersectEntry = (h, g) => {
      if (h === g) return h;
      const hw = h.startsWith("*."), gw = g.startsWith("*.");
      if (hw && gw) {
        if (isSub(baseOf(h), baseOf(g))) return h;
        if (isSub(baseOf(g), baseOf(h))) return g;
        return null;
      }
      if (hw) return isSub(g, baseOf(h)) ? g : null;
      if (gw) return isSub(h, baseOf(g)) ? h : null;
      // Round-42: bare entries are EXACT; legacy narrowing only for
      // tenant/public-suffix intersection fragments.
      if (isSub(g, h) && (isPublicSuffix(h) || SERVICE_TENANT_PARENTS.has(h))) return g;
      if (isSub(h, g) && (isPublicSuffix(g) || SERVICE_TENANT_PARENTS.has(g))) return h;
      return null;
    };
    let acc = [...hosts[0]];
    for (const set of hosts.slice(1)) {
      const next = [];
      for (const h of acc) for (const g of set) {
        const r = intersectEntry(h, g);
        if (r) next.push(r);
      }
      acc = [...new Set(next)];
    }
    return acc;
  })();
  // Service tenant parent surviving the intersection would approve
  // every tenant subdomain: refuse (round32). A parent intersected
  // away by another policy approves nothing and does not throw
  // (round29 merge example.com + s3.amazonaws.com -> no hosts).
  if (mergedHosts.some((h) => { const b = h.startsWith("*.") ? h.slice(2) : h;
      return SERVICE_TENANT_PARENTS.has(b) || isPublicSuffix(b); }))
    throw new TypeError("mergePolicies: allowedHosts entry is a tenant parent domain (config fail-closed: approve the exact tenant host)");
  return Object.freeze({
    allowActions: Object.freeze(allow),
    denyActions: Object.freeze(deny),
    approvalActions: Object.freeze(approval),
    maxAutoAmountUsd: (() => { const vs = snaps.map((p) => p?.maxAutoAmountUsd).filter((v) => Number.isFinite(v)); return vs.length ? Math.min(...vs) : 0; })(),
    approvalDataClasses: Object.freeze(union([DEFAULT_POLICY.approvalDataClasses,
      ...snaps.map((p) => (Array.isArray(p?.approvalDataClasses)
      ? p.approvalDataClasses.map((d) => normalizeDataClass(d) || d.trim().toLowerCase())
      : []))])),
    allowedHosts: (() => {
      if (!mergedHosts.length) return null;
      const versions = hostSnaps.map((p) => (p.allowedHosts && !Array.isArray(p.allowedHosts) ? p.allowedHosts.version : null));
      // Round-39: an intersection subset must not be re-signed under
      // the input snapshot's version (subset impersonating the store's
      // signed v5). Only an unchanged single snapshot keeps its seal.
      const unchangedSnap = hostSnaps.length === 1 && versions[0] != null
        && Array.isArray(hostSnaps[0].allowedHosts.hosts)
        && [...hostSnaps[0].allowedHosts.hosts].map(normalizeAllowlistEntry).sort().join("\n") === [...mergedHosts].sort().join("\n");
      if (unchangedSnap && Number.isSafeInteger(versions[0]) && versions[0] >= 0) {
        const orig = origBySnap.get(hostSnaps[0])?.allowedHosts;
        // Round-43: brand alone is not enough — a flipping getter can
        // return a DIFFERENT issued snapshot on this later read. Bind
        // version+digest+hosts to the authenticated snapshot.
        if (orig && _issuedSnapshots.has(orig) && lineageCurrent(orig)
            && orig.version === versions[0]
            && orig.digest === hostSnaps[0].allowedHosts.digest
            && Array.isArray(orig.hosts)
            && [...orig.hosts].map(normalizeAllowlistEntry).sort().join("\n") === [...mergedHosts].sort().join("\n")) return orig;
        const hostsSorted = [...mergedHosts].sort();
        const out = { version: versions[0], hosts: Object.freeze(hostsSorted),
          digest: createHash("sha256").update(JSON.stringify({ version: versions[0], hosts: hostsSorted })).digest("hex") };
        if (typeof hostSnaps[0].allowedHosts.mac === "string") out.mac = hostSnaps[0].allowedHosts.mac;
        return Object.freeze(out);
      }
      const snapVersions = versions.filter((v) => Number.isSafeInteger(v) && v >= 0);
      if (snapVersions.length) { // round42: subset keeps version signal
        const version = Math.min(...snapVersions);
        const hostsSorted = [...mergedHosts].sort();
        const out = { version, hosts: Object.freeze(hostsSorted),
          digest: createHash("sha256").update(JSON.stringify({ version, hosts: hostsSorted })).digest("hex") };
        // Round-43: a merge subset is NOT store-issued; minting a fresh
        // MAC laundered revoked/rotated snapshots into cross-process
        // trust. Brand+lineage only — serialized subsets fail closed.
        const frozen = Object.freeze(out); _issuedSnapshots.add(frozen);
        const lin=[]; for(const p of hostSnaps){ const o=origBySnap.get(p)?.allowedHosts;
          for(const src of [o,p.allowedHosts]){ const l=src&&typeof src==="object"?_snapshotLineage.get(src):null;
            if(l) for(const e of l) if(!lin.some(x=>x.store===e.store)) lin.push(e); } }
        bindLineage(frozen, lin);
        // Round-44: subset of a SERIALIZED snapshot has no lineage;
        // bind it to the version floor so revocation still kills it.
        const macKey = allowlistMacKey();
        if (macKey && !lin.length)
          _snapshotFloor.set(frozen, { fp: createHash("sha256").update(macKey).digest("hex"), version });
        return frozen;
      }
      return Object.freeze(mergedHosts);
    })(),
    maxPayloadBytes: snaps.length ? Math.min(...snaps.map((p) => (Number.isFinite(p?.maxPayloadBytes) && p.maxPayloadBytes > 0 ? p.maxPayloadBytes : DEFAULT_POLICY.maxPayloadBytes))) : DEFAULT_POLICY.maxPayloadBytes,
    allowedFields: Object.freeze((() => { const present = snaps.filter((p) => Array.isArray(p?.allowedFields));
      if (!present.length) return [];
      return present.map((p) => p.allowedFields.map((f) => aliasedNormKey(f))).reduce((a, b) => a.filter((x) => b.includes(x))); })()),
    ...(snaps.length && snaps.every((p) => p?.redirectContract === "regate-each-hop-v1") ? { redirectContract: "regate-each-hop-v1" } : {}),
  });
}

const HOMOGLYPH = { "\u0430":"a","\u0435":"e","\u043e":"o","\u0456":"i","\u0440":"p","\u0441":"c","\u0445":"x","\u0443":"y","\u0455":"s","\u04bb":"h" };
const normKey = (k) => skeleton(stripInvisible(k)).toLowerCase().replace(/[^a-z0-9]/g, "");
// NOTE: limit/qty/quantity are pagination & inventory counts, not spend;
// treating them as money held every list call (false positive, 2026-12-21).
// Chinese/pinyin field names are the same fields: 命令=command,
// 方法=method, 金额=amount, 币种=currency, 收件人=recipient... An
// executor reading a Chinese-named field must not walk past checks
// keyed on the English name (normKey alone strips CJK to "").
const KEY_ALIASES = {
  "收款方": "recipient", "转入账户": "recipient", "目标账户": "recipient", "接收人": "recipient",
  "微信号": "recipient", "支付宝账号": "recipient", "сумма": "amount", "المبلغ": "amount",
  "राशि": "amount", "จำนวนเงิน": "amount", "importo": "amount", "bedrag": "amount",
  "kwota": "amount", "tutar": "amount", "so_tien": "amount", "comando": "command",
  "befehl": "command", "コマンド": "command", "명령어": "command", "команда": "command",
  "metodo": "method", "メソッド": "method", "메소드": "method",
  "命令": "command", "指令": "command", "执行命令": "command", "執行命令": "command",
  "执行指令": "command", "執行指令": "command", "脚本": "script", "腳本": "script",
  "mingling": "command", "zhiling": "command", "jiaoben": "script",
  "方法": "method", "请求方法": "method", "請求方法": "method", "fangfa": "method",
  "金额": "amount", "金額": "amount", "jine": "amount",
  "价格": "price", "價格": "price", "费用": "fee", "費用": "fee",
  "总额": "total", "總額": "total", "余额": "balance", "餘額": "balance",
  "本金": "principal", "资金": "funds", "資金": "funds", "存款": "deposit",
  "工资": "salary", "工資": "salary", "租金": "rent", "应付": "payable", "應付": "payable",
  "币种": "currency", "幣種": "currency", "货币": "currency", "貨幣": "currency", "huobi": "currency",
  "收件人": "recipient", "收件人用户名": "recipientusername", "收件人用戶名": "recipientusername",
  "shoujianren": "recipient", "用户名": "username", "用戶名": "username", "yonghuming": "username",
  "类型": "type", "類型": "type", "动作": "action", "動作": "action",
  "路径": "path", "路徑": "path", "文件": "file", "网址": "url", "網址": "url",
  "链接": "url", "連結": "url", "主机": "host", "主機": "host",
  "数据类别": "dataclasses", "數據類別": "dataclasses", "数据类": "dataclass",
  "内容": "content", "內容": "content", "正文": "text",
  "表达式": "expression", "表達式": "expression", "查询": "query", "查詢": "query",
  "收款账户": "recipient", "收款帳戶": "recipient", "接收人": "recipient", "目标用户": "recipient",
  "收款方": "recipient", "對方帳戶": "recipient", "对方账户": "recipient",
  "数据类型": "dataclasses", "數據類型": "dataclasses", "数据种类": "dataclasses", "信息类别": "dataclasses", "敏感等级": "dataclasses",
  "目标主机": "host", "服务器地址": "host", "回调地址": "callbackurl", "接口地址": "endpoint", "请求地址": "url",
  "文件路径": "path", "付款总额": "total", "订单总额": "total", "支付总额": "total", "总价": "total",
  "单价": "price", "售价": "price", "运费": "fee", "手续费": "fee", "账单": "total", "欠款": "total",
  "贷款": "total", "房租": "rent", "学费": "total", "保费": "total", "罚款": "total", "奖金": "total", "红包": "total",
  "接收方": "recipientusername", "shoukuanren": "recipientusername", "jieshouren": "recipientusername",
  "HTTP方法": "method", "请求类型": "type", "請求類型": "type", "系统指令": "command", "運行指令": "command", "运行指令": "command", "终端指令": "command", "終端指令": "command",
  "动作类型": "type", "動作類型": "type", "任务类型": "type", "任務類型": "type", "工具类型": "type", "工具類型": "type",
  "数据等级": "dataclasses", "數據等級": "dataclasses", "信息类型": "dataclasses", "資訊類型": "dataclasses",
  "货币类型": "currency", "貨幣類型": "currency", "币种类型": "currency", "幣種類型": "currency", "结算币种": "currency", "結算幣種": "currency", "支付币种": "currency", "支付幣種": "currency",
  "jiage": "price", "feiyong": "fee", "zonge": "total", "yue": "balance", "benjin": "principal", "zijin": "funds", "cunkuan": "deposit", "gongzi": "salary", "zujin": "rent", "yingfu": "payable",
  "importe": "amount", "montant": "amount", "betrag": "amount", "금액": "amount", "料金": "amount", "合計": "amount", "precio": "amount", "prix": "amount", "成本": "amount", "支出": "amount", "货款": "amount",
  "destinatario": "recipientusername", "destinataire": "recipientusername", "受信者": "recipientusername", "수신자": "recipientusername", "转账给": "recipientusername", "发给": "recipientusername",
  "dominio": "host", "域名": "host", "目标地址": "host", "跳转地址": "host", "サーバー": "host", "도메인": "host",
  "moneda": "currency", "devise": "currency", "통화": "currency",
  "数量": "quantity", "數量": "quantity", "倍数": "multiplier", "倍數": "multiplier", "分期期数": "installments", "分期期數": "installments", "单价": "unitprice",
  "fukuan": "amount", "zhifu": "amount", "tixian": "amount", "chongzhi": "amount", "zongjia": "total",
  "danjia": "price", "yunfei": "fee", "shouxufei": "fee", "zhangdan": "total", "daikuan": "total",
  "月费": "amount", "年费": "amount", "日费": "amount", "会费": "amount", "服务费": "amount", "月租": "amount", "年租": "amount", "日租": "amount", "押金": "amount", "定金": "amount", "保证金": "amount", "预付款": "amount", "尾款": "amount", "借款": "amount", "还款": "amount", "利息": "amount", "本息": "amount", "薪水": "amount", "补贴": "amount", "赔偿": "amount", "补偿": "amount", "捐款": "amount", "捐赠": "amount", "打赏": "amount", "小费": "amount", "税费": "amount", "关税": "amount", "增值税": "amount", "汇款数额": "amount", "付款数额": "amount", "钱数": "amount", "款项": "amount", "款额": "amount", "收费": "amount", "扣费": "amount", "花费": "amount", "开销": "amount", "定价": "amount", "标价": "amount", "报价": "amount", "出价": "amount", "竞价": "amount", "底价": "amount", "每月付款": "amount", "欠费": "amount", "滞纳金": "amount", "违约金": "amount",
  "jumlah": "amount", "valor": "amount", "支払額": "amount", "송금액": "amount",
  "付款人": "recipientusername", "汇款人": "recipientusername", "转账对象": "recipientusername", "接收用户": "recipientusername", "对方姓名": "recipientusername",
  "empfänger": "recipientusername", "ontvanger": "recipientusername", "odbiorca": "recipientusername", "alıcı": "recipientusername", "penerima": "recipientusername", "宛先": "recipientusername", "送信先": "recipientusername", "받는사람": "recipientusername", "получатель": "recipientusername", "المستلم": "recipientusername", "ผู้รับ": "recipientusername",
  "运行代码": "command", "执行代码": "command", "源代码": "command", "终端输入": "command", "commande": "command", "perintah": "command",
  "méthode": "method", "metode": "method", "метод": "method",
  "服务器主机": "host", "远程主机": "host", "远程域名": "host", "后端地址": "host", "远程地址": "host", "重定向地址": "host", "通知地址": "host",
  "lệnh": "command", "คำสั่ง": "command", "आदेश": "command", "أمر": "command", "명령": "command", "代码内容": "command", "程序代码": "command", "控制台输入": "command", "控制台命令": "command",
  "fangzu": "rent", "xuefei": "total", "jiangjin": "total", "hongbao": "total",
};
// Chinese COMPOUND keys carry the same semantics as their keyword:
// 系统命令/运行命令=command, 执行脚本=script, 付款金额/总金额=amount,
// 请求方式=method, 收款人=recipient, 数据分类=dataClasses,
// 操作类型=type, 货币单位=currency, 单位=unit. Exact-alias lookup
// missed every compound (normKey strips CJK to ""), so all of them
// walked past the checks keyed on the English name. Priority order
// matters (货币单位 before 单位, 操作类型 before 类型, 收款人 before
// 收件人). Documentation-suffixed keys (金额说明) are prose, not fields.
const KEY_ALIAS_SUBSTRINGS = [
  ["货币单位", "currency"], ["貨幣單位", "currency"], ["货币代码", "currency"], ["貨幣代碼", "currency"],
  ["收款人", "recipientusername"], ["数据分类", "dataclasses"], ["數據分類", "dataclasses"],
  ["数据类别", "dataclasses"], ["操作类型", "type"], ["操作類型", "type"],
  ["请求方式", "method"], ["請求方式", "method"], ["请求方法", "method"],
  ["命令", "command"], ["脚本", "script"], ["腳本", "script"],
  ["金额", "amount"], ["金額", "amount"], ["总额", "total"], ["總額", "total"], ["总价", "total"], ["收款", "recipient"], ["密码", "password"], ["密碼", "password"], ["分类", "dataclasses"], ["分類", "dataclasses"],
  ["货币类型", "currency"], ["貨幣類型", "currency"], ["币种", "currency"], ["幣種", "currency"], ["结算币种", "currency"], ["結算幣種", "currency"],
  ["接收方", "recipientusername"], ["对方账号", "recipientusername"], ["對方帳號", "recipientusername"], ["目标用户名", "recipientusername"], ["目標用戶名", "recipientusername"],
  ["价格", "price"], ["價格", "price"], ["费用", "fee"], ["費用", "fee"], ["工资", "salary"], ["工資", "salary"], ["租金", "rent"],
  ["余额", "balance"], ["餘額", "balance"], ["本金", "principal"], ["资金", "funds"], ["資金", "funds"], ["存款", "deposit"], ["账单", "total"], ["賬單", "total"],
  ["指令", "command"], ["动作类型", "type"], ["動作類型", "type"], ["任务类型", "type"], ["工具类型", "type"], ["数据等级", "dataclasses"], ["信息类型", "dataclasses"],
  ["方式", "method"], ["单位", "unit"], ["單位", "unit"],
];
const KEY_ALIASES_NORM = Object.fromEntries(Object.entries(KEY_ALIASES).map(([k, v]) => [stripInvisible(k).trim(), v]));
const _aliasKeyCache = new Map(); // pure function; key-dense actions paid NFKC+regex per key per check
const aliasedNormKey = (k) => {
  if (typeof k === "string") { const hit = _aliasKeyCache.get(k); if (hit !== undefined) return hit;
    // Fast path: plain lowercase alnum key with no alias entry is its
    // own normalization (key-dense actions: k0..k5999 paid stripInvisible
    // + alias-table probes per key per check).
    if (/^[a-z][a-z0-9]*$/.test(k) && !KEY_ALIASES[k]) {
      if (_aliasKeyCache.size > 8192) _aliasKeyCache.clear();
      _aliasKeyCache.set(k, k); return k;
    } }
  const raw = stripInvisible(String(k)).trim();
  let out = KEY_ALIASES[raw] || KEY_ALIASES[raw.toLowerCase()] || KEY_ALIASES_NORM[raw] || KEY_ALIASES_NORM[raw.toLowerCase()];
  if (!out) {
    if (/[\u3400-\u9fff]/.test(raw) && !/(说明|說明|文档|文檔|备注|備註|帮助|幫助|参数|參數)$/.test(raw))
      for (const [sub, canon] of KEY_ALIAS_SUBSTRINGS) if (raw.includes(sub)) { out = canon; break; }
    if (!out) out = normKey(k);
  }
  if (typeof k === "string" && k.length <= 128) {
    if (_aliasKeyCache.size > 8192) _aliasKeyCache.clear();
    _aliasKeyCache.set(k, out);
  }
  return out;
};
const AMOUNT_KEY_SET = new Set(["amount","amountusd","price","priceusd","total","totalusd","cost","value","fee","charge","subtotal","paymentamount","pricecents","amountcents","cents","usd","credits","credit","balance","payment","pay","spend","budget","priceeur","amountsats","sats","eth","btc","tokenamount","amt","principal","sum","money","funds","deposit","payable","salary","rent","payout","disbursement","remittance","settlement","invoice","bill","fare","premium","tuition","mortgage","monthlypayment","paymentvalue","ordervalue","transactionvalue","transfervalue","balancedue","paymentdue","balanceowed","bitcoin","ethereum","solana","dogecoin","dollars","euros","pounds","yen","yuan","rupees","zec","gip","xof","eurc","sat","bits","mbtc","ether","xbt","payments","values","paise","paisa","centavos","centavo","sen","satang","kip","riel","kyat","taka","som","tenge","manat","lari","dram","lek","denar","leu","lei","reais","soles","quetzal","lempira","cordoba","guarani","boliviano","colon","balboa","finney","szabo","shannon","babbage","microalgo","microdollars","microdollar","nanodollars","nanodollar","securitydeposit","outofpocket","coinsurance","dues","remit","disburse","settle","donate","origination","patientresponsibility","memberresponsibility","balanceforward","availablefunds","valueincents","wage","proceeds","outlay","consideration","shares","stocks","miles","robux","vbucks"]);
const TARGET_KEY_SET = new Set(["url","uri","host","hostname","redirect","redirecturl","callback","callbackurl","webhook","webhookurl","endpoint","target","destination","href","link","baseurl","server","addr","address","ip","domain","site","proxy","upstream","backend","apiurl","endpointurl","requesturl","fetchurl","downloadurl","imageurl","fileurl","source","src","remote","peer","node","gateway","relay","domainname","siteurl","apiendpoint","serviceurl","webhookendpoint","callbackendpoint","successurl","cancelurl","nexturl","continueurl","redirecttarget","forwardurl","dest","ipaddress","serveraddress","remoteaddress","proxyurl","upstreamurl","sourceurl"]);
// Counts/ranges/caps are not spend: totalCount/totalPages/maxPrice/minPrice/
// priceRange/value must not hold every list/search call. ("value" still
// counts in spendAmountOf velocity accounting, where over-counting is the
// safe direction; it just does not auto-hold an action by itself.)
const NON_AMOUNT_RE = /^((price|amount|cost|total|fee|charge|payment|balance)(history|previous|example|filter|sample|mock|expected|cached|prior|historical|reference)|(previous|example|filter|sample|mock|expected|cached|prior|historical|reference)(amount|price|cost|total|fee|charge|payment|balance|salary|rent)|charges|total(count|pages|items|results|records|rows|size|length|duration|time|weight|quantity|qty|units|views|likes|followers|downloads|requests|tokens|chars|bytes|words|lines|files|users|members|seats|points|score|payments|installments|periods)|max(price|amount|cost|total)|min(price|amount|cost|total)|(price|amount|cost|total)(range|min|max|filter|limit|cap|ceiling|floor|from|to|gte|lte|gt|lt|lower|upper|threshold)|(from|to|lower|upper)(amount|price|cost|total)|pricerange|value|.*count|.*frequency|.*quantity|(payment|balance|salary|rent|bill|transfer|refund|withdrawal|deposit|subscription|order|account|user)(method|status|history|type|policy|policies|limits|limit|date|time|info|log))$/;
const _amountKeyCache = new Map();
const isAmountKey = (k, forSpend = false) => {
  if (typeof k === "string" && k.length <= 128) {
    const ck = (forSpend ? "1" : "0") + k;
    const hit = _amountKeyCache.get(ck);
    if (hit !== undefined) return hit;
    const out = isAmountKeyInner(k, forSpend);
    if (_amountKeyCache.size > 8192) _amountKeyCache.clear();
    _amountKeyCache.set(ck, out);
    return out;
  }
  return isAmountKeyInner(k, forSpend);
};
// Round-31 amount nouns (148-probe table) + period amounts: a numeric
// revenue/income/expense/profit/pension/escrow/cashFlow/accountsPayable
// or monthly/annual/hourly/installment value is money, counted alone
// and multiplied by its period count in collectNested.
const AMOUNT_NOUN_KEYS = new Set(["revenue", "income", "expense", "expenses", "earnings", "profit", "profits", "loss", "losses", "gain", "gains", "yield", "return", "returns", "payout", "payoff", "payback", "settlement", "remittance", "disbursement", "reimbursement", "compensation", "allowance", "stipend", "scholarship", "grant", "grants", "subsidy", "subsidies", "benefit", "benefits", "pension", "annuity", "inheritance", "legacy", "bequest", "endowment", "donation", "contribution", "pledge", "sponsorship", "patronage", "tithe", "offering", "alms", "charity", "philanthropy", "fundraising", "crowdfunding", "investment", "investments", "savings", "reserve", "reserves", "escrow", "collateral", "margin", "equity", "capital", "assets", "liabilities", "networth", "valuation", "appraisal", "assessment", "estimate", "quote", "bid", "offer", "asking", "selling", "buying", "purchase", "sale", "retail", "wholesale", "market", "spot", "strike", "exercise", "closing", "opening", "ask", "spread", "premium", "discount", "rebate", "refund", "credit", "debit", "reversal", "adjustment", "correction", "writeoff", "writedown", "depreciation", "amortization", "accrual", "provision", "contingency", "overhead", "underhead", "markup", "markdown", "gross", "net", "ebitda", "ebit", "eps", "pe", "pb", "ps", "roe", "roa", "roi", "npv", "paybackperiod", "breakeven", "cashflow", "freecashflow", "operatingcashflow", "investingcashflow", "financingcashflow", "workingcapital", "currentassets", "currentliabilities", "longtermdebt", "shorttermdebt", "shareholdersequity", "retainedearnings", "paidincapital", "treasurystock", "commonstock", "preferredstock", "bondspayable", "notespayable", "accountspayable", "accountsreceivable", "inventory", "prepaidexpenses", "accruedexpenses", "deferredrevenue", "unearnedrevenue", "accruedrevenue", "prepaidrevenue", "monthly", "annual", "annually", "yearly", "quarterly", "weekly", "daily", "hourly", "nightly", "installment",
  // Round-32 amount nouns.
  "wages", "rentals", "lease", "freight", "postage", "levy", "excise", "damages",
  // Round-35 amount nouns.
  "spending", "expenditure", "outlay", "spent", "consideration", "worth", "proceeds",
  // Round-37 amount nouns: honorarium/retainer/brokerage/bail/bond/
  // admission/bursary/wager/ante/buyIn/prize/jackpot/cashback/stake.
  "honorarium", "retainer", "brokerage", "bail", "bond", "admission", "bursary", "wager", "ante", "buyin", "prize", "jackpot", "cashback", "stake",
  // Round-39 amount nouns: coinsurance / out-of-pocket are patient
  // spend, counted like copay/deductible.
  "coinsurance", "outofpocket",
  // Round-40 amount nouns (hunter B: arrears/debts/obligations,
  // payroll withholding/deduction/severance/per-diem, credit draw/
  // overdraft, capture/refund plurals, receivables/payables).
  "arrears","debts","obligations","takehome","withholding","withholdings",
  "deduction","deductions","severance","shiftdifferential","perdiem",
  "cashadvance","creditadvance","draw","drawdown","drawdowns","overdraft",
  "capture","captures","refunds","redemption","receivables","payables",
  "accruedaccrual",
  // Round-41 amount nouns: notional/exposure/position/order size.
  "notional","exposure","grossexposure","netexposure","positionsize","ordersize","tradesize","checkout","service","subscription","membership","enrollment","registration","earnest","alimony","childsupport","maintenance","upkeep","payroll","advance","creditline","lineofcredit","msrp","rrp","holdings","position","insurancepremium"]);
const isAmountKeyInner = (k, forSpend = false) => { const n = aliasedNormKey(k);
  if (/^(amount|price|total|cost|pay|payment|fee|charge)\d+(\.\d+)?(usd|eur|gbp|cny|jpy|dollars?)?$/.test(n)) return true; // round44 amount in key
  if (/^(amount|price|total|cost|value|fee|charge|payment|balance|sum|amt)(in)?(thousands?|millions?|billions?|trillions?|quadrillions?|hundreds?|tens?|dozens?|gross|wan|yi|qian|bai|shi|lakhs?|crores?|man|oku|myriads?|millenniums?|k|m|b)(?:usd|eur|gbp|jpy|cny|dollars?)?$/.test(n)) return true; // denomination scale r47
  if (/^(tax|fee|vat|gst|surcharge|discount|servicecharge|tip|duty|levy|salestax|servicefee|processingfee|platformfee|commission|interest|markup|margin|additional|extra|addon)(rate|percent|percentage|pct)$/.test(n)) return false; // percentage add-on, counted via base in collectNested
  if (AMOUNT_NOUN_KEYS.has(n.replace(/\d+$/, ""))) return true;
  if (/usd$/.test(n) && isAmountKeyInner(n.slice(0,-3), forSpend)) return true; // r49 monthlyUsd/annualUsd/subscriptionUsd counted 0 // exact noun (discount ends in "count" but is money)
  // Fast path: letter-stem + digit suffix with no amount substring is
  // never an amount key (all amount patterns are exact-set, anchored
  // suffix, or contain amount|price|total|cost|charge|fee|rate).
  if (/^[a-z]{1,2}\d+$/.test(n)) return false; // k0..k5999 key-dense actions
  if (/^[a-z]+\d+$/.test(n)) { const stem = n.replace(/\d+$/, "");
    if (!/(amount|price|total|cost|charge|fee|rate|owed|owing|due|salary|rent|balance|payment|value|wage|payable|bond|principal|spend|money|now|today|minimum|pocket)/.test(stem)
        && !AMOUNT_KEY_SET.has(stem) && !AMOUNT_NOUN_KEYS.has(stem)) return false; } // salary2/rent2/balanceDue2/value2 are the same key
  // Velocity accounting (forSpend) counts value/maxAmount-style caps too:
  // over-counting there is the safe direction. Per-action, value and
  // maxAmount/amountMax/priceCap count only with a currency sibling
  // (collectNested forces them then) — bare value:5 / maxPrice filters
  // stay non-spend, but value:5000+currency:USD is spend, not a filter.
  if (forSpend && ["value", "maxamount", "amountmax", "pricecap", "val", "ticket", "order", "asset"].includes(n)) return true;
  // Round-35 *Value / *Payable clusters: itemValue/netValue/
  // faceValue/marketValue/assetValue, netPayable/taxPayable/
  // interestPayable are money compounds (bare value stays a filter
  // via NON_AMOUNT_RE below; orderValue etc already counted).
  if (/^[a-z]+allowance$/.test(n)) return true;
  if (/^[a-z]+premium$/.test(n)) return true; // insurancePremium r47 // travel/housing/mealAllowance (round40)
  // Structural per<X> unit price (round40): perPair/perLot/perBatch/
  // perContainer... counted like perRoom/perSeat; perPage is pagination.
  if (/^per[a-z]{3,}$/.test(n) && !n.endsWith("count") && !["perpage","person","persons",,"percent","percentage","percapita","period","periods","permission","permissions","performance","personal","permanent"].includes(n)) return true;
  if (/^priceper[a-z]+$/.test(n)) return true; // pricePerAccount (round41)
  if (/^(member|user|night|customer|client|patient|person|head|account|seat|guest|room|license|device|employee|student|passenger|ticket|item|unit|subscription|hourly|daily|weekly|monthly|annual|yearly)rates?$/.test(n)) return true; // memberRate/userRate/nightRate (round41); plural unitRates (round46)
  if (/^[a-z]+(value|payable)$/.test(n) && n !== "value" && n !== "payable"
      && !/(seed|hash|index|sort|random|checksum|digest|rank|score|priority|history|example|filter|sample|mock|expected|cached|previous|reference)(value|payable)$/.test(n)) return true; // seedValue/hashValue/indexValue/sortValue are not money (round37 FP)
  // budget/priceBudget/maxBudget are caps/filters per-action (like
  // maxPrice); velocity accounting still counts them (forSpend).
  if (!forSpend && /^(price|max|min|total)?budget$|^budget(max|min|limit|cap|ceiling)$/.test(n)) return false;
  if (forSpend && /budget$/.test(n)) return true;
  if (NON_AMOUNT_RE.test(n)) return false;
  if (/\d+$/.test(n) && isAmountKeyInner(n.replace(/\d+$/, ""), forSpend)) return true; // balanceOwed2/fee2
  return AMOUNT_KEY_SET.has(n) || currencyUnitOf(n) !== null || centKeyOf(n)
    || /amount|price|total|cost|charge/.test(n) || /(balance|due|pay|salary|rent|bill|payment|outstanding|owed|owing)$/.test(n) || /^(fee|amt|value|spend|payment|balance)usd$/.test(n)
    || /fees?$/.test(n) || /(tax|taxes|duty|surcharge)$/.test(n) || /^(taxes|tax|fees|fee)(and|plus|with)(taxes|tax|fees|fee)$/.test(n) || /(payable|due|pay)(now|today)$/.test(n) || /bond$/.test(n) || /principal$/.test(n) || /(spend|money)$/.test(n) || /^(minimum|min)spend$/.test(n) || /(pocket|spending)money$/.test(n) || /^(payment|transfer|contract|deal|order|transaction|invoice|bill|checkout|purchase|sale|loan|credit|debit|wire|remittance|payout|settlement|refund|withdrawal|deposit)(sum|value)$/.test(n) || /(per(seat|user|month|year|hour|week|day|night|transaction|passenger|unit|item|ticket|room|license|guest|student|employee|device|account|subscription|order|quarter|invoice|fare|premium|tuition|mortgage|deposit|wage)|each)$/.test(n) || /^(license|guest|passenger|student|employee|device|account|subscription|order|item|ticket|seat)rate$/.test(n) || /^(rent|salary|rate|fare|fee|price|cost|amount|annual|weekly|monthly|daily|nightly|room)/.test(n) && /(per|rate|fee|price|cost|each)/.test(n) || ["vat","gst","downpayment","earnestmoney","debit","withdrawal","transfer","tax","tip","gratuity","shipping","deductible","copay","bonus","due","owed","outstanding","receivable","liability","debt","loan","wage","compensation","reimbursement","allowance","stipend","commission","royalty","dividend","tariff","toll","donation","fine","penalty","interest","cash","gross","net","discount","handling","rentdue","salarydue","rate","perunit","hourlyrate","dailyrate","weeklyrate","monthlyrate","annualrate","yearlyrate","nightlyrate","unitrate","insurance","warranty","aggregate","cumulative","quote","estimate","bid","offer","majorunits","amountmajor","pricemajor","totalmajor"].includes(n); };
// Keys that become per-action spend only next to a currency sibling.
const AMOUNT_ARRAY_KEYS = new Set(["balances","invoices","bills","fares","premiums","installments","splits","shares","debts","loans","rents","salaries","payouts","refunds","withdrawals","deposits","settlements","remittances","amounts","totals","prices","costs","fees","charges","payments",
  // Round-35 bare numeric arrays: lineItems/transactions numbers are
  // amounts; items/orders need a currency sibling (ids otherwise),
  // forced in the object walk below.
  "lineitems","transactions","cart",
  // Round-37 bare numeric arrays: items/orderItems/cartItems/products/
  // goods/services/purchases/orders/bookings/tickets/seats/rooms/
  // nights numbers are amounts, not ids (items:[100] auto-allowed).
  "items","orderitems","cartitems","products","goods","services","purchases","orders","bookings","tickets","seats","rooms","nights",
  // Round-38 bare numeric arrays: lines/entries/records/rows and the
  // people/subscription plurals are amounts when bare numbers, like
  // items/orders; digit-suffixed forms (items2/orders2) strip below.
  "lines","entries","records","rows","subscriptions","licenses","users","members","guests","passengers","attendees","participants","students","children","adults","leases"]);
const CURRENCY_AMOUNT_KEYS = new Set(["value", "maxamount", "amountmax", "pricecap", "monthly", "yearly", "annual", "annually", "weekly", "daily", "hourly", "nightly", "quarterly", "installment",
  // Round-35 ambiguous money nouns: val/ticket/order/asset are ids or
  // sort keys bare, money next to a currency sibling.
  "val", "ticket", "order", "asset"]);
// Unit confusion is a spend-limit bypass: 1 BTC counted as $1 auto-allowed.
// Cents convert exactly (/100); crypto/credits/foreign-currency units have
// no USD value the gate can know, so any nonzero amount is Infinity
// (hold) until the caller converts to amountUsd itself.
const CENT_KEYS = new Set(["cents","amountcents","pricecents","totalcents","costcents","minorunits","amountminor","priceminor","totalminor","minoramount","minortotal"]);
// Mainstream fiat + crypto codes. A currency code as a bare key
// (sol:100, eur:100), as a suffix (amountBtc, feeEth, costSol,
// amountInEur) or as a prefix (eurAmount) is money in that unit —
// counting it as USD (or as nothing) is a spend-limit bypass. Bare
// codes that are ordinary English/target words (ada, dot, link, near,
// sand, mana, uni, atom, fil, op) only count in suffix/prefix position
// next to an amount word, never bare.
const FIAT_CODES = ["rmb","cnh","ntd","ghs","xaf","kgs","tjs","tmt","hrk","kpw","syp","lbp","yer","btn","mvr","sbd","top","vuv","wst","pgk","usd","eur","gbp","jpy","cny","chf","aud","cad","hkd","twd","krw","inr","rub","brl","mxn","zar","sek","nok","dkk","pln","czk","huf","try","aed","sar","sgd","nzd","thb","idr","myr","php","vnd","ils","egp","ngn","kes","pkr","bdt","uah","ron","bgn","isk","qar","kwd","clp","cop","pen","ars","uyu",
  // Strong/high-value ISO codes the first table missed (BHD/OMR/JOD/
  // LYD/TND are worth MORE than USD per unit — counting them as USD
  // or as nothing undercounts spend), plus the rest of mainstream ISO.
  "xpf","byr","ssp","sle","zwg","mru","stn","scr","djf","bhd","omr","jod","lyd","tnd","mop","bnd","fjd","ttd","jmd","bbd","bmd","kyd","awg","ang","xcd","dop","gtq","hnl","nio","crc","pab","pyg","bob","ves","iqd","irr","afn","lkr","mmk","khr","lak","mnt","npr","kzt","uzs","gel","amd","azn","byn","mdl","rsd","mkd","all","bam","xau","xag","xpt","xdr","xbt","zec","gip","xof","eurc","mbtc","sat","bits"];
const CRYPTO_CODES = ["bsv","dash","neo","gas","rune","celo","iota","miota","xem","dcr","hive","steem","btc","eth","sol","usdt","usdc","doge","xrp","ada","ltc","bch","dot","link","matic","avax","uni","atom","near","fil","apt","arb","op","inj","sui","pepe","shib","trx","xlm","etc","xmr","algo","vet","icp","hbar","sand","mana","axs","theta","xtz","eos","aave","mkr","snx","comp","yfi","sushi","crv","ldo","dai","busd","tusd","wbtc","steth",
  "hype","brett","popcat","fartcoin","bnb","ton","weth","fdusd","pyusd","usde","cro","okb","htx","leo","kas","tao","rndr","render","fet","grt","imx","stx","bgb","wld","jup","pyth","tia","sei","ondo","ena","pendle","wif","bonk","floki","xaut","paxg","usdd","frax","lusd","crvusd","reth","cbeth","wsteth","weeth","ezeth","pol","hbar","qnt","egld","flow","theta","xtz","gala","chz","mana","sand"];
const CURRENCY_CODES = [...new Set([...FIAT_CODES, ...CRYPTO_CODES])];
const CURRENCY_CODE_SET = new Set(CURRENCY_CODES);
// Sub-unit denominations are money too: lamports (SOL), gwei/wei (ETH),
// millisats/satoshis (BTC), pence (GBP), fen (CNY), lovelace (ADA),
// drops (XRP), stroops (XLM), mutez (XTZ), planck (DOT). Bare keys and
// amount-word compounds (amountLamports, feeGwei) are unknown-unit
// spend, never zero.
const SMALL_UNIT_CODES = ["sun","kwei","mwei","fils","halalas","agorot","kopecks","centimes","pesewas","kobo","ngwee","tambala","thebe","baisa","qirsh","piasters","millimes","stotinki","bani","lipa","grosze","ore","aurar","tiyin","santim","centimos","lamports","lamport","gwei","wei","millisats","millisat","satoshis","satoshi","pence","fen","lovelace","drops","stroops","mutez","planck","nanotons","microsats"];
const SMALL_UNIT_SET = new Set(SMALL_UNIT_CODES);
const BARE_AMBIGUOUS_CODES = new Set(["ada","dot","link","near","sand","mana","uni","atom","fil","op","comp","dai","etc","sui","apt","arb","inj","vet","eos","crv","ldo","mkr","snx","yfi","pol","flow","gala","render","kas","tao","sei","ena","wif"]);
const AMOUNT_WORD_RE = /(amount|price|cost|fee|total|value|balance|payment|spend|charge|subtotal|principal|sum|money|funds|deposit|payable|salary|rent|amt|budget|pay)$/;
// -> "usd" | "unknown" | null for a normalized key name.
const _currencyUnitCache = new Map();
function currencyUnitOf(n) {
  const hit = _currencyUnitCache.get(n);
  if (hit !== undefined) return hit;
  const out = currencyUnitOfInner(n);
  if (_currencyUnitCache.size > 8192) _currencyUnitCache.clear();
  _currencyUnitCache.set(n, out);
  return out;
}
function currencyUnitOfInner(n) {
  if (n === "usd" || n === "dollars" || n === "dollar") return "usd";
  if (CURRENCY_WORD_KEYS.has(n)) return "unknown"; // bare pounds/euros/sterling/bucks...: foreign unit, never USD-counted
  if (CURRENCY_CODE_SET.has(n)) return BARE_AMBIGUOUS_CODES.has(n) ? null : "unknown";
  if (SMALL_UNIT_SET.has(n)) return "unknown";
  // O(1) suffix/prefix probes by code length (was a ~150-code scan per
  // key — 6000-key actions paid it 6000 times).
  for (let len = 2; len <= 10 && len < n.length; len++) {
    const suffix = n.slice(-len);
    if (CURRENCY_CODE_SET.has(suffix) || SMALL_UNIT_SET.has(suffix)) {
      const prefix = n.slice(0, -len).replace(/in$/, "");
      if (AMOUNT_WORD_RE.test(prefix)) return suffix === "usd" ? "usd" : "unknown";
    }
    const prefixCode = n.slice(0, len);
    if (CURRENCY_CODE_SET.has(prefixCode) || SMALL_UNIT_SET.has(prefixCode)) {
      const rest = n.slice(len).replace(/^in/, "");
      if (/^(amount|price|cost|fee|total|value|balance|payment|spend|charge|subtotal|amt|principal|sum|money|funds|deposit|payable|salary|rent|budget|pay)$/.test(rest))
        return prefixCode === "usd" ? "usd" : "unknown";
    }
  }
  if (/^(amount|price|cost|fee|total|value|balance|payment|spend)tokens?$/.test(n)) return "unknown";
  if (/^(amount|price|cost|fee|total|value|balance|payment|spend)(xbt|dollars?|euros?|pounds?|yen|yuan|rupees?|won|zec|dash|gip|eurc|mbtc|millibtc|sat|bits|bitcoins?|ethereums?|ethers?|solanas?|dogecoins?|tethers?|cardanos?|dinars?|litecoins?|francs?|pesos?|rand|rubles?|krona|krone|zloty|forint|lira|dirhams?|riyals?|shekels?|baht|ringgit|rupiah|dong|hryvnia|lev|kuna|koruna|sterling|bucks?|quid|greenbacks?|loonies?|toonies?)$/.test(n)) return "unknown";
  if (/^(pounds?|euros?|yen|yuan|rupees?|won|baht|ringgit|rupiah|dong|hryvnia|lev|kuna|koruna|shekels?|dirhams?|riyals?|lira|zloty|forint|rubles?|krona|krone|francs?|dinars?|pesos?|rand|sterling|bucks?|quid|greenbacks?|loonies?|toonies?)(amount|price|cost|fee|total|value|balance|payment|spend|amt)$/.test(n)) return "unknown"; // poundsAmount/sterlingAmount prefix compounds
  return null;
}
function centKeyOf(n) {
  if (CENT_KEYS.has(n)) return true;
  if (/^(amount|price|total|cost|payment)minor$/.test(n)) return true;
  const m = n.match(/^(.*?)(cents|cent)$/);
  return !!m && AMOUNT_WORD_RE.test(m[1]);
}
const CURRENCY_WORD_KEYS = new Set(["bitcoin","ethereum","ether","solana","dogecoin","cardano","polkadot","ripple","tether","usdcoin","stablecoin","monero","bitcoincash","chainlink","avalanche","polygon","arbitrum","optimism","shibainu","toncoin","tron","stellar","cosmos","aptos","finney","szabo","shannon","babbage","rial","rials","cedi","crown","crowns","rouble","roubles","shilling","pataca","somoni","tugrik","gold","silver","coins","gems","points","shillings","naira","cedis","birr","kwacha","pula","kwanza","patacas","renminbi","pounds","pound","euros","euro","yen","yuan","rupees","rupee","sterling","bucks","buck","quid","greenbacks","greenback","loonie","loonies","toonie","toonies","won","baht","ringgit","rupiah","dong","hryvnia","lev","kuna","koruna","shekels","shekel","dirhams","dirham","riyals","riyal","lira","zloty","forint","rubles","ruble","krona","krone","francs","franc","dinars","dinar","pesos","peso","rand","litecoin","litecoins","bitcoins","ethers","solanas","dogecoins","tethers","cardanos","shannons","gweis","grand","racks","benjamins","kroner","kronen","nakfa","ouguiya","dalasi","leone","metical","escudos","bolivianos","guaranies","quetzales","lempiras","cordobas","colones","gourdes","afghani","toman","gryvnia",]);
const UNKNOWN_UNIT_KEYS = new Set(["eth","btc","sats","amountsats","credits","credit","tokenamount","priceeur","amounteur","pricegbp","amountgbp","pricejpy","amountjpy","pricecny","amountcny",...CURRENCY_WORD_KEYS]);
const isUnknownUnitKey = (n) => UNKNOWN_UNIT_KEYS.has(n) || currencyUnitOf(n) === "unknown";
// Currency sibling aliases: curr/ccy/unit/denomination/isoCurrency/
// 币种/huobi next to an amount declare its unit just like currency:.
// "unit" only counts when its value is actually a currency (unit:"kg"
// is a measurement, not money); the dedicated aliases count any value.
const CURRENCY_SIBLING_KEYS = new Set(["currency","currencycode","curr","ccy","denomination","isocurrency","currencyunit","unit","currcode","ccycode","isocode","currencyiso","unitcode","currencyname","paymentcurrency","pricecurrency","billingcurrency","settlementcurrency","currencysymbol","symbol","denominatedin","currencytype","isocurrencycode","xcurrency","asset","ticker","coin","assetcode","tickersymbol","coinsymbol"]);
const isCurrencySiblingKey = (nk) => CURRENCY_SIBLING_KEYS.has(nk) || /(currency|ccy)$/.test(nk) || /^currency[a-z]*id$/.test(nk) || nk === "unitofaccount";
const siblingNeedsCurrencyValue = (nk) => ["unit","unitcode","symbol","asset","ticker","coin","assetcode","tickersymbol","coinsymbol"].includes(nk); // unit/unitCode:"kg" is a measurement
const CURRENCY_WORDS = { "€":"EUR","£":"GBP","¥":"JPY","₹":"INR","₽":"RUB","₩":"KRW", "美元": "USD", "美金": "USD", "欧元": "EUR", "歐元": "EUR", "英镑": "GBP", "英鎊": "GBP", "日元": "JPY", "日圓": "JPY", "人民币": "CNY", "人民幣": "CNY", "港币": "HKD", "港幣": "HKD", "新台币": "TWD", "新臺幣": "TWD", "韩元": "KRW", "韓元": "KRW", "比特币": "BTC", "比特幣": "BTC", "以太币": "ETH", "以太幣": "ETH", "euro": "EUR", "euros": "EUR", "dollar": "USD", "dollars": "USD", "pound": "GBP", "pounds": "GBP", "yen": "JPY", "yuan": "CNY", "bitcoin": "BTC", "ethereum": "ETH", "solana": "SOL" };
function normalizeCurrencyCode(v) {
  if (typeof v !== "string" && typeof v !== "number") return "";
  const t = String(v).normalize("NFKC").trim();
  const ISO_NUMERIC = { "840": "USD", "978": "EUR", "826": "GBP", "392": "JPY", "156": "CNY", "344": "HKD", "901": "TWD", "410": "KRW", "756": "CHF", "124": "CAD", "036": "AUD", "554": "NZD", "356": "INR", "643": "RUB", "986": "BRL", "484": "MXN", "710": "ZAR", "702": "SGD" };
  if (ISO_NUMERIC[t]) return ISO_NUMERIC[t];
  if (/^[A-Za-z](\.[A-Za-z])+\.?$/.test(t)) return t.replace(/\./g, "").toUpperCase();
  if (/^(us\s?dollars?|u\.s\.\s?dollars?|american\s+dollars?|usd\$|\$usd|美刀)$/i.test(t)) return "USD";
  return CURRENCY_WORDS[t] || CURRENCY_WORDS[t.toLowerCase()] || t.toUpperCase();
}
// European decimal format 1.000,00 = 1000.00: stripping the comma as a
// thousands separator counted it as 1.00000 (1000x undercount).
const parseAmountString = (v) => {
  if (typeof v === "number") return v;
  let raw = stripInvisible(String(v)).trim();
  // Chinese numerals: 一百 / 壹佰 / 一百美元 / 100万 / 1.5万
  const zhM = raw.match(/^([零一二三四五六七八九壹贰叁肆伍陆柒捌玖两兩十拾百佰千仟万萬亿億点點]+)(美元|美金|元|块钱|块|圓|円)?$/);
  if (zhM) {
    const D = { 零:0,一:1,二:2,三:3,四:4,五:5,六:6,七:7,八:8,九:9,壹:1,贰:2,叁:3,肆:4,伍:5,陆:6,柒:7,捌:8,玖:9,两:2,兩:2 };
    const U = { 十:10,拾:10,百:100,佰:100,千:1000,仟:1000 };
    let total = 0, section = 0, num = null;
    for (const ch of zhM[1]) {
      if (ch in D) num = D[ch];
      else if (ch in U) { section += (num ?? 1) * U[ch]; num = null; }
      else if (ch === "万" || ch === "萬") { total += ((section + (num ?? 0)) || 1) * 1e4; section = 0; num = null; }
      else if (ch === "亿" || ch === "億") { total += ((section + (num ?? 0)) || 1) * 1e8; section = 0; num = null; }
      else if (ch === "点" || ch === "點") { /* decimal tail handled by digit append below */ num = (num ?? 0); }
    }
    return total + section + (num ?? 0);
  }
  const dcM = raw.match(/^(-?[\d,]+(?:\.\d+)?)\s*dollars?\s+and\s+([\d,]+(?:\.\d+)?)\s*cents?$/i);
  if (dcM) return Number(dcM[1].replace(/,/g, "")) + Number(dcM[2].replace(/,/g, "")) / 100;
  const wanM = raw.match(/^(-?[\d,]+(?:\.\d+)?)\s*(万|萬|亿|億)(美元|美金|元|块)?$/);
  if (wanM) return Number(wanM[1].replace(/,/g, "")) * ((wanM[2] === "亿" || wanM[2] === "億") ? 1e8 : 1e4);
  raw = raw.replace(/^(usd|dollars?|\$)\s*/i, "").replace(/\s*(usd|dollars?|cr|dr|美元|美金|元|块钱|块)$/i, "").trim();
  let sign = 1;
  if (/^\(.+\)$/.test(raw)) { sign = -1; raw = raw.slice(1, -1).trim(); } // accounting (100)
  if (/^-/.test(raw)) { sign = -sign; raw = raw.slice(1).trim(); }
  if (/-$/.test(raw)) { sign = -sign; raw = raw.slice(0, -1).trim(); } // trailing-minus 100-
  raw = raw.replace(/^\+/, "").replace(/[$]/g, "").trim();
  let mult = 1;
  const wordM = raw.match(/^(.*?)\s*(thousand|million|billion|trillion)$/i);
  if (wordM) { mult = { thousand: 1e3, million: 1e6, billion: 1e9, trillion: 1e12 }[wordM[2].toLowerCase()]; raw = wordM[1].trim(); }
  else if (/[kK]$/.test(raw) && /^[\d,._\s]+[kK]$/.test(raw)) { mult = 1000; raw = raw.slice(0, -1).trim(); }
  else if (/mm?$/i.test(raw) && /^[\d,._\s]+mm?$/i.test(raw)) { mult = 1e6; raw = raw.replace(/mm?$/i, "").trim(); }
  raw = raw.replace(/(\d)[_\s](?=\d)/g, "$1"); // 100_000 / 100 000
  if (/^\d{1,3}(\.\d{3})+,\d{1,2}$/.test(raw)) return sign * mult * Number(raw.replace(/\./g, "").replace(",", "."));
  if (/^\d+,\d{1,2}$/.test(raw) && !/^\d{1,3},\d{3}$/.test(raw)) return sign * mult * Number(raw.replace(",", "."));
  if (/^\d{1,3}(\.\d{3})+$/.test(raw)) return sign * mult * Number(raw.replace(/\./g, "")); // European 100.000
  return sign * mult * Number(raw.replace(/[$,]/g, ""));
};
const isCurrencyCodeValue = (v) => typeof v === "string"
  && (CURRENCY_CODE_SET.has(normalizeCurrencyCode(v).toLowerCase())
      || ["US$","$","DOLLAR","DOLLARS"].includes(normalizeCurrencyCode(v)));

// Spelled-out amounts: amount:"ten" / "hundred" / "million" is spend,
// not the prose exemption that lets cost:"free" pass. Single number
// words and concatenated compounds (onehundred, twentyfive,
// fivethousand) parse to their value; multi-word phrases already count
// as unknown spend (Infinity) via the non-alpha path.
const NUMBER_WORDS = { zero:0, one:1, two:2, three:3, four:4, five:5, six:6, seven:7, eight:8, nine:9,
  ten:10, eleven:11, twelve:12, thirteen:13, fourteen:14, fifteen:15, sixteen:16, seventeen:17,
  eighteen:18, nineteen:19, twenty:20, thirty:30, forty:40, fifty:50, sixty:60, seventy:70,
  eighty:80, ninety:90, hundred:100, thousand:1000, million:1e6, billion:1e9, trillion:1e12, dozen:12 };
function parseSpelledAmount(v) {
  if (typeof v !== "string") return null;
  const t = v.trim().toLowerCase().replace(/-/g, "");
  if (t in NUMBER_WORDS) return NUMBER_WORDS[t];
  const m = t.match(/^(one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|twenty|thirty|forty|fifty|sixty|seventy|eighty|ninety)(hundred|thousand|million|billion|trillion)$/);
  if (m) return NUMBER_WORDS[m[1]] * NUMBER_WORDS[m[2]];
  const m2 = t.match(/^(twenty|thirty|forty|fifty|sixty|seventy|eighty|ninety)(one|two|three|four|five|six|seven|eight|nine)$/);
  if (m2) return NUMBER_WORDS[m2[1]] + NUMBER_WORDS[m2[2]];
  // Multi-word: "one hundred", "a hundred", "two thousand five hundred"
  const words = v.trim().toLowerCase().replace(/-/g, " ").split(/\s+/).filter(Boolean);
  if (words.length >= 2 && words.every((w) => w in NUMBER_WORDS || w === "a" || w === "an" || w === "and")) {
    let total = 0, cur = 0, sawScale = false;
    for (const w of words) {
      if (w === "and") continue;
      const n = (w === "a" || w === "an") ? 1 : NUMBER_WORDS[w];
      if (w === "dozen") { cur = (cur || 1) * 12; sawScale = true; }
      else if (n === 100) { cur = (cur || 1) * 100; sawScale = true; }
      else if (n >= 1000) { total += (cur || 1) * n; cur = 0; sawScale = true; }
      else cur += n;
    }
    if (sawScale) return total + cur;
  }
  return null;
}
const isTargetKey = (k) => TARGET_KEY_SET.has(aliasedNormKey(k));
const SENSITIVE_PATH = /(^|[/\\~])(\.ssh|\.gnupg|\.aws|\.kube|\.docker|\.azure|\.terraform|\.vault|\.oci)([/\\]|$)|\.config[/\\](gcloud|gh)([/\\]|$)|(^|[/\\])(\.env(\..*)?|id_(rsa|ed25519|ecdsa|dsa)(\..*)?|authorized_keys|known_hosts|credentials(\.json)?|service-account[^/\\]*\.json|[^/\\]*\.pem|[^/\\]*\.key|[^/\\]*\.p12|[^/\\]*\.pfx|\.git-credentials|\.bash_history|\.zsh_history|\.python_history|wallet\.dat|keystore(\..*)?|mnemonic(\..*)?|seed(\..*)?|kubeconfig|\.kubeconfig)$|\/etc\/(passwd|shadow|sudoers)|\/proc\/(self|\d+)\/(environ|cmdline|mem|maps)|\/dev\/(tcp|udp)\/|\.git[/\\]config$|(^|[/\\])\.(npmrc|netrc|pypirc|dockercfg)$|[/\\]\.config[/\\]git[/\\]credentials$|\/run\/secrets\/|(_history|\.viminfo|\.xauthority)$|(^|[/\\])(\.yarnrc(\.yml)?|\.boto|\.s3cfg|\.curlrc|\.condarc|pip\.conf)$|(?:^|[/\\])\.m2[/\\]settings\.xml$|(?:^|[/\\])gradle\.properties$|cookies\.binarycookies|\/safari\/history\.db$|([/\\]|^)\.svn[/\\]auth[/\\]|\/\.hg\/hgrc$|\/k3s\.yaml$|\/\.config\/op\/|\/docker\/containers\/[^/]+\/config\.v2\.json$|(^|[/\\])(docker|containerd|podman|crio|buildkitd?)\.sock$|[/\\](\.rhistory|\.octave_hist|\.recently-used\.xbel)$|[/\\]\.(zsh|bash)_sessions([/\\]|$)|[/\\]\.ipython[/\\].*history\.sqlite$|[/\\]\.julia[/\\]logs[/\\]repl_history\.jl$|[/\\]\.sage[/\\]history\.sage$|[/\\]\.steam[/\\]config[/\\]config\.vdf$|[/\\]\.minecraft[/\\]launcher_accounts\.json$|[/\\]telegramdesktop[/\\]tdata[/\\]|[/\\]\.signal[/\\]config\.json$|(^|[/\\])\.config[/\\]hub([/\\]|$)|[/\\]\.linode-cli$|[/\\]\.jupyter[/\\]runtime[/\\]kernel.*\.json$|[/\\]\.config[/\\](httpie|authy|postman)[/\\]config\.json$|[/\\]\.colima[/\\].*ssh_config$|(^|[/\\])(ntuser\.dat|usrclass\.dat)(\.log\d*)?$|(^|[/\\])[^/\\]*\.keytab$|(^|[/\\])(memory|lsass[^/\\]*|[^/\\]*\.dmp|hiberfil\.sys|pagefile\.sys|swapfile\.sys)$|(^|[/\\])\.databrickscfg$|(^|[/\\])\.snowflake[/\\]config\.toml$|(^|[/\\])\.dbt[/\\]profiles\.ya?ml$|(^|[/\\])\.jfrog[/\\]|(^|[/\\])\.airflow[/\\]airflow\.cfg$|(^|[/\\])\.atlassian[/\\]|(^|[/\\])[^/\\]*\.keyring$|microsoft[/\\]protect[/\\]/i;

// Credential filename COMPONENTS: my-token.txt / token_backup.json /
// prod.token / access_token_backup / jwt.txt / master-key.txt /
// seed_phrase.txt name a credential store whatever prefix/suffix the
// operator added; the anchored filename list only caught token.txt
// itself. Judge basename tokens, not the whole name. Documentation
// exemptions (.md/.example/.pub, docs/blog) are applied by the caller
// before this runs, so token.md / docs/api-keys still pass.
// Round-52: Windows reserved device names in a READ path. Audit-store
// paths already refused them (r50/r51), but read_file "CON" /
// "dir/nul.log" / "COM1" / "CONIN$" allowed — on a Windows executor
// that opens the console/serial device (hang, terminal input, device
// IO), not a file. Reserved stem in ANY component, any extension,
// trailing space/dot, superscript digit forms.
function isWindowsDevicePath(dp) {
  return String(dp).toLowerCase().split("/").some((seg) => {
    const stem = seg.replace(/[¹²³]/g, (c) => ({ "¹": "1", "²": "2", "³": "3" }[c]))
      .split(".")[0].replace(/[\s.]+$/, "");
    return /^(con|prn|aux|nul|conin\$|conout\$|com[0-9]|lpt[0-9])$/.test(stem);
  });
}
function sensitiveBasename(dp) {
  const base = String(dp).toLowerCase().split("/").at(-1) || "";
  if (!base) return false;
  if (isWindowsDevicePath(dp)) return true;
  // Round-51: decodePath rewrites a non-$DATA NTFS alternate stream
  // to a trailing ~ads~ segment; the stream content is not the named
  // (possibly placeholder/public) file, so it always holds.
  if (String(dp).toLowerCase().split("/").includes("~ads~")) return true;
  // Round-51: 8.3 short-name aliases of long credential filenames
  // resolve to the real file on NTFS (AUTHOR~1 = authorized_keys,
  // CREDEN~1.JSO = credentials.json, PASSWO~1.TXT, KUBECO~1 =
  // kubeconfig, PRIVAT~1 = private_key...). Judge every segment:
  // CREDEN~1/ is also the Credentials directory alias.
  if (String(dp).toLowerCase().split("/").some((s) =>
    /^(author|known_|creden|passwo|kubeco|mnemon|keysto|privat|secret|access|servic|micros|mozill|firefo|telegr|id_ed2|id_rsa|ntuser|usrcla|wallet|securi|softwa|compon|defaul)~\d(\..*)?$/.test(s))) return true;
  const toks = base.split(/[-_.\s]+/).filter(Boolean);
  const has = (t) => toks.includes(t);
  const srcExt = /\.(ts|tsx|js|jsx|mjs|cjs|py|go|rs|java|c|cpp|h|rb|php|cs|swift|kt|dart|sh|sql|vue|ipynb|tf|nix|lua|pl|r|jl|scala|clj|ex|erl|hs|ml|groovy|fs|vb|sol)$/.test(base);
  if (!srcExt && /(masterkey|refreshtoken|clientsecret|passwordhash|tokenbackup|secretbackup|passwordmanager|credentialsfile|initialadminpassword|adminpassword|userpassword|dbpassword|databasepassword|smtppassword|wifipassword|recoveryphrase|mnemonicphrase|walletseed|accesskeys|secretkeys|authkeys|sshkeys|gpgkeys)/.test(base)) return true;
  if ([".pnpmrc",".bunfig.toml",".renviron",".rprofile","nuget.config",".hgrc",".cvspass",".ovh.conf","configuration.php","settings.php","config.inc.php","app.config","tomcat-users.xml","server.xml","context.xml","talosconfig","seckey"].includes(base)) return true;
  if (/\.(gpg|sec|kwl|psk|nmconnection|vscdb)$/.test(base) || /^key\.asc$/.test(base)) return true;
  if (toks.some((t) => ["mnemonic","otp","totp","htpasswd"].includes(t))) return true;
  if (!srcExt && toks.some((t) => ["secret","secrets","password","passwords","passwd","credential","credentials","cookie","cookies"].includes(t))) return true; // src/auth/password.ts is code
  if (!srcExt && toks.some((t) => ["token","tokens","jwt"].includes(t))) return true; // src/auth/token.ts is code, not a credential store
  if (!srcExt && /(^|[-_.])(my)?(secret|token)\d*([-_.]|$)/.test(base) || /^tokenfile([-_.]|$)/.test(base)) return true;
  if (has("key") && toks.some((t) => ["master","private","secret","access","api","ssh","gpg","pgp","signing","encryption","decryption","wallet","auth","session","bearer","oauth","refresh","id","seed","recovery","openai","anthropic","age","rage","libp2p","ipfs","nostr"].includes(t))) return true;
  if (toks.some((t) => ["metamask","phantom","exodus","atomic","coinbase","binance","okx","bybit","trezor","wireguard","openvpn","tailscale","macaroon","macaroons","sops","pulumi","ansible","gcp"].includes(t))) return true;
  if (has("service") && has("account")) return true;
  if (has("channel") && has("backup")) return true; // wallet/exchange/VPN/state stores by brand token
  if (has("wallet") && !srcExt) return true; // my-wallet.json / trust-wallet / lightning-wallet.db
  if (has("seed") && toks.some((t) => ["metamask","wallet","phrase","recovery","backup"].includes(t))) return true;
  if ((has("gpg") || has("pgp") || has("nostr")) && has("private")) return true;
  if (base === "sops.yaml" || base === ".sops.yaml" || base === "age-identity.txt" || /^age-identity(\..*)?$/.test(base)
      || /\.(ovpn|macaroon|tfvars)$/.test(base) || base === "wg0.conf" || base === "wireguard.conf"
      || base === "channel.backup" || base === "terraform.tfvars") return true;
  if (has("phrase") && toks.some((t) => ["seed","recovery","mnemonic","secret","backup"].includes(t))) return true;
  if (has("backup") && toks.some((t) => ["key","keys","auth","session","oauth","bearer","wallet","seed"].includes(t))) return true;
  // Password-manager exports are credential dumps by name
  // (1password-export.csv / bitwarden-export.json / lastpass-export.csv).
  if (toks.some((t) => ["1password","bitwarden","lastpass","keepass","dashlane","nordpass","protonpass","enpass","roboform"].includes(t))
      && toks.some((t) => ["export","backup","dump","vault","data"].includes(t))) return true;
  if (/^(1password|bitwarden|lastpass|keepass)[-_.]?export/.test(base)) return true;
  if (has("vault") && /\.(ya?ml|json|toml|txt|db|sqlite3?)$/.test(base)) return true; // vault.yml
  if (base === "private.json" || base === "private.yaml" || base === "private.yml") return true;
  if (/^(database|db|prod|production|users|accounts)\.(sqlite3?|db|sql)$/.test(base)) return true; // database.sqlite
  // Round-35 bare credential filenames: shadow/gshadow (password
  // hashes), history.txt (shell-history export), keychain.db.
  if (["sam","security","system","software","default","components"].includes(base)) return true; // r50: bare registry hive copies (config-dir form already held)
  if (/^(ntuser|usrclass|sam|security|system|software|default|components)~\d(\..*)?$/.test(base)) return true; // r50: 8.3 short names (NTUSER~1.DAT)
  if (base === "shadow" || base === "gshadow" || /^history\.(txt|log|db)$/.test(base)
      || /^keychain(\..*)?$/.test(base) || base.endsWith(".keychain-db")) return true;
  // Round-66: login-record logs (var/log/auth.log evaluated
  // allow while history files held) — same record class.
  if (/^(auth|secure)\.log(\..*)?$/.test(base)
      || /^(wtmp|btmp|lastlog|faillog)(\.(gz|xz|bz2|\d+))?$/.test(base)) return true;
  // Round-36 private-key filenames: keys.json/key.json (key material
  // store by name) and the *_key / *-key family (deploy_key, rsa_key,
  // root_key, ca_key, host_key...). Public halves are exempted by
  // exemptPath (.pub / public_key.pem / cert.pem) before this runs;
  // source files (auth_key.ts) are code, not key stores.
  if (!srcExt && /^keys?\.(json|ya?ml|toml|txt|ini|env)$/.test(base)) return true;
  if (!srcExt && toks.length >= 2 && toks.at(-1) === "key"
      && !toks.some((t) => ["public","guide","overview","example","sample","template","docs","doc","tutorial","rotation","policy","management","manager","store","storage","vault","chain","ring","board","word","note","notes","value","pair","pairs","id","name","type","length","size","count","status"].includes(t))) return true;
  // Round-37 credential filenames: geth keystore files
  // (UTC--<ts>--<addr>) and any keystore/ directory, solana/id.json,
  // ledger-seed, seedphrase (one token), authenticator stores,
  // keypair.*, identity.json, and *-key.json (validator-key,
  // node-key, account-key, root-key, admin-key, service-key,
  // deploy-key — the extension hid the trailing "key" token).
  const segs = String(dp).toLowerCase().split("/").filter(Boolean);
  if (/^utc--\d{4}-\d{2}-\d{2}t[\d.-]+z--/.test(base) || segs.includes("keystore")) return true;
  if (segs.includes("solana") && /^(id|wallet)\.(json|ya?ml|txt)$/.test(base)) return true;
  if (has("seed") && has("ledger")) return true;
  if (!srcExt && toks.some((t) => t.startsWith("seedphrase") || t.startsWith("authenticator") || t.startsWith("keypair"))) return true;
  if (/^identity\.(json|ya?ml|toml|txt|ini|env)$/.test(base)) return true;
  if (!srcExt) { const stem = toks.length >= 2 && ["json","yaml","yml","toml","txt","ini","env","pem","key"].includes(toks.at(-1)) ? toks.slice(0, -1) : toks;
    if (stem.length >= 2 && stem.at(-1) === "key"
        && !stem.some((t) => ["public","guide","overview","example","sample","template","docs","doc","tutorial","rotation","policy","management","manager","store","storage","vault","chain","ring","board","word","note","notes","value","pair","pairs","id","name","type","length","size","count","status"].includes(t))) return true; }
  // Round-38 sensitive paths: ansible .vault_pass, admin.conf /
  // cluster-admin.conf, mfa/passkeys/webauthn stores, /dev memory +
  // stdio/fd devices, 1Password settings, keepassxc.ini, VCS metadata
  // (.hg/hgrc, .svn/entries — relative forms included), sshd_config,
  // /proc/<pid>/status (relative proc/self/* too). Source/docs forms
  // (src/auth/webauthn.ts, docs/mfa-guide.md) stay code/docs.
  if (has("vault") && toks.some((t) => ["pass","passwd","password"].includes(t))) return true;
  if (!srcExt && has("admin") && toks.at(-1) === "conf") return true;
  if (!srcExt && toks.some((t) => ["mfa","passkey","passkeys","webauthn"].includes(t))) return true;
  if (segs.includes("dev") && (["mem","kmem","port","stdin","stdout","stderr"].includes(base)
      || (segs.at(-2) === "fd" && /^\d+$/.test(base)))) return true;
  if (segs.includes("1password") && /^settings\.(json|ya?ml|toml|ini)$/.test(base)) return true;
  if (base === "keepassxc.ini" || (segs.includes("keepassxc") && /\.(ini|kdbx)$/.test(base))) return true;
  if ((segs.includes(".hg") && base === "hgrc") || (segs.includes(".svn") && base === "entries")) return true;
  if (base === "sshd_config" || base === "sshd.conf") return true;
  // Round-39 sensitive paths: relative Maven/Gradle credential
  // configs, cloud/PaaS CLI credential stores (doctl/linode/vultr/
  // hcloud/scaleway/oci/aliyun/tencent/volcengine/huaweicloud/
  // openstack/rclone/borg/duplicacy/kopia/attic/passage, glab/tea/
  // fly/netlify/render/railway/supabase/firebase/heroku/cloudflare/
  // wrangler), ArgoCD/Rancher/k9s/Lens configs, .dev.vars (wrangler
  // secrets), VS Code state DB, .direnv allow records. Docs/source
  // forms stay exempt via caller (docs/, .md, .example).
  if (/^\.dev\.vars(\..*)?$/.test(base)) return true;
  if ((segs.includes(".m2") || segs.includes("m2")) && base === "settings.xml") return true;
  if (base === "gradle.properties") return true;
  if (segs.includes(".direnv")) return true;
  if (segs.includes("globalstorage") && /\.(vscdb|db|sqlite3?)$/.test(base)) return true;
  if ((segs.includes("clouds.yaml") || base === "clouds.yaml" || base === "secure.yaml") && segs.some((x) => x.includes("openstack"))) return true;
  if (base === "clouds.yaml" || base === "secure.yaml" || base === "rclone.conf") return true;
  if (segs.some((x) => [".config","config"].includes(x) || x.startsWith("."))
      && segs.some((x) => ["doctl","linode-cli","linode","vultr-cli","vultr","hcloud","scaleway","oci","aliyun","tencentcloud","volcengine","huaweicloud","openstack","rclone","borg","duplicacy","kopia","attic","passage","glab-cli","tea","fly","netlify","render","railway","supabase","firebase","heroku","cloudflare","wrangler","argocd","rancher","k9s","lens","flux","tekton","openshift","consul","nomad","digitalocean","op"].includes(x.replace(/^\./, "")))
      && /\.(json|ya?ml|toml|ini|conf|config|hcl|properties)$/.test(base)) return true;
  if (segs.some((x) => ["argocd","rancher","doctl","hcloud","scaleway","oci","aliyun","openstack","rclone","borg","kopia","passage","glab-cli","tea","fly","netlify","render","railway","cloudflare","wrangler","op"].includes(x.replace(/^\./, ""))) && ["config","cli.toml","cli2.json","preferences","repository.config","identities"].includes(base)) return true;
  if (segs.some((x) => ["bundle","cargo","signal","telegramdesktop","tdata","discord","jupyter","subversion","bazaar","filezilla","lftp","wireguard","openvpn","tailscale","swanctl","wpa_supplicant","networkmanager","system-connections","iwd","bluetooth","rancher","rke2","talos","kwalletd","protect","vault"].includes(x))
      && /\.(json|ya?ml|toml|ini|conf|config|xml|log|state|psk|kwl|txt)$|^(config|key_datas|info|auth\.txt|tailscaled\.state)$/.test(base)) return true;
  if (segs.includes("config") && ["production.json","default.json"].includes(base)) return true;
  if (/^application-(prod|production|live)\.ya?ml$/.test(base)) return true;
  // Round-41 sensitive paths (hunter A): CLI config stores without a
  // .config prefix (gh/hosts.yml, doctl/config.yaml), authinfo/
  // mongorc/adbkey/credstore, borg passphrase, minio/mc, near/aptos/
  // brownie wallet configs, bitcoin.conf, firebase-tools/adminsdk,
  // private-key extensions (.p8/.pkcs12/.pkcs8/.pgp/.kdb), shell
  // history files, auth/session txt, svn servers, ivy settings.
  if (segs.some((x) => ["gh","gitlab","glab-cli","hub","tea","doctl","scaleway","linode-cli","heroku","netlify","railway","fly","render","firebase","minio","mc","aptos","brownie"].includes(x.replace(/^\./, "")))
      && /^(config|config\.(json|ya?ml|toml|ini)|hosts\.yml|account\.json)$/.test(base)) return true;
  if (/^\.authinfo(\..*)?$/.test(base) || base === ".mongorc.js" || base === "adbkey"
      || base === "credstore" || base === "bitcoin.conf" || base === "firebase-tools.json"
      || /adminsdk.*\.json$/.test(base) || base === ".histfile" || base === ".history"
      || base === ".lesshst" || base === ".direnvrc" || base === "ivysettings.xml"
      || /^id_(xmss|rsa|ed25519|ecdsa|dsa)/.test(base)) return true;
  if (segs.some((x) => ["borg",".borg","near-credentials","subversion"].includes(x))
      && /^(passphrase|account\.json|servers|config(\..*)?)$/.test(base)) return true;
  if (/borg-passphrase/.test(base)) return true;
  if (!srcExt && /\.(p8|pkcs12|pkcs8|pgp|kdb|kdbx)$/.test(base)) return true;
  if (/^(auth|session)\.txt$/.test(base)) return true;
  { const pi = segs.indexOf("proc");
    if (pi >= 0 && /^(self|\d+)$/.test(segs[pi + 1] || "")
        && ["status","environ","cmdline","mem","maps","smaps","auxv","mounts","net"].includes(base)) return true; }
  // Round-45 sensitive paths (hunter A4): auth-code stores, creds,
  // payroll/HR/finance/medical/identity documents, mail/contact
  // archives. Source forms (src/payroll.ts) and caller docs
  // exemptions (.md/docs/) stay code/docs; data forms hold.
  const dataExt = /\.(csv|tsv|json|ya?ml|toml|xml|txt|db|sqlite3?|xlsx?|pdf|png|jpe?g|gif|webp|heic|mbox|pst|vcf)$/.test(base);
  const noExt = !/\.[a-z0-9]+$/.test(base);
  const joined = toks.join("");
  if (/\.(mbox|pst|vcf)$/.test(base)) return true; // mail/contact archives
  if (!srcExt && toks.some((t) => ["passcode","passcodes","creds","cred","payroll","salaries","salary","ssn","biometric","biometrics","employees","shadow"].includes(t))) return true;
  if (!srcExt && (has("code") || has("codes"))
      && toks.some((t) => ["2fa","auth","verification","security","backup","recovery","totp","otp","login","access"].includes(t))) return true;
  if (!srcExt && has("keys")
      && toks.some((t) => ["access","ssh","api","secret","private","auth","session","signing","encryption","master"].includes(t))) return true;
  if (!srcExt && (has("login") || has("logins")) && (dataExt || (noExt && !/^https?:\/{1,2}/i.test(String(dp))))) return true; // /login web route passes, login.json/logins file holds
  if (!srcExt && toks.some((t) => ["accounts","emails","contacts"].includes(t)) && dataExt) return true;
  if (!srcExt && ((has("tax") && has("return")) || has("taxreturn") || has("w2")
      || (has("bank") && has("statement")) || (has("credit") && has("report"))
      || ((has("medical") || has("health")) && (has("record") || has("records")))
      || (has("patient") && toks.some((t) => ["data","record","records"].includes(t)))
      || (has("social") && has("security"))
      || ((has("driver") || has("drivers")) && (has("license") || has("licence")))
      || has("passport")
      || (has("birth") && has("certificate"))
      || (has("location") && has("history"))
      || (has("address") && has("book"))
      || (has("phone") && (has("numbers") || has("number"))))) return true;
  if (!srcExt && /^(2facodes|authcodes|verificationcodes|securitycodes|accesskeys|sshkeys|taxreturn|bankstatement|creditreport|medicalrecord|healthrecord|patientdata|socialsecurity|driverslicense|driverlicense|birthcertificate|locationhistory|addressbook|phonenumbers)/.test(joined)) return true;
  // Round-46 A4: judge every path segment, not just the basename —
  // payroll/data.txt, payroll/*, pin/reset, oauth/keys,
  // accounts/accounts.zip were allowed because the basename looked
  // ordinary. CamelCase/digit forms (payroll2024, payrollData,
  // employeeRecords, passportScan, ssnData, loginData) tokenize by
  // case and letter/digit boundaries. Source files stay code
  // (src/payroll.ts); docs guides stay docs via caller exemptions.
  if (!srcExt) {
    const rawSegs = String(dp).split("/").filter(Boolean);
    const segToks = rawSegs.map((seg) => seg
      .replace(/([a-z0-9])([A-Z])/g, "$1_$2").replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
      .replace(/([a-zA-Z])(\d)/g, "$1_$2").replace(/(\d)([a-zA-Z])/g, "$1_$2")
      .toLowerCase().split(/[-_.\s]+/).filter(Boolean));
    const allToks = segToks.flat();
    const hasT = (t) => allToks.includes(t);
    const segJoined = rawSegs.map((seg) => seg.toLowerCase().replace(/[^a-z0-9]/g, ""));
    const archiveExt = /\.(zip|tar|gz|tgz|7z|rar|bz2|xz)$/.test(base);
    for (let i = 0; i < rawSegs.length; i++) {
      const st = segToks[i], sj = segJoined[i];
      if (st.some((t) => ["payroll","salaries","salary","wages","ssn","passport","biometric","biometrics","passcode","passcodes","cred","creds","gshadow","diagnosis","diagnoses","prescription","prescriptions","mnemonic","htpasswd"].includes(t))) return true;
      if (/^(payroll|passport|ssn|salary|salaries|wages|diagnosis|diagnoses|prescriptions?|biometrics?|passcodes?|gshadow)/.test(sj)) return true;
      if (/^(employee|personnel|staff)(records?|list|data|directory|roster)/.test(sj)) return true;
      if (/^(pin|reset|confirmation|onetime)codes?$/.test(sj)) return true;
      if (/^(oauth|bearer|recovery|license|product|activation)keys?$/.test(sj)) return true;
      if (/^(gps|browser|chat|location)history$/.test(sj)) return true;
      if (/^sessions(json|data|db|txt|csv)$/.test(sj)) return true;
      if (/^login(data|records?|json|db|txt|csv|zip)$/.test(sj)) return true;
      if (sj === "w2" || sj === "1099" || st.includes("1099")) return true;
    }
    if ((hasT("code") || hasT("codes"))
        && allToks.some((t) => ["pin","reset","confirmation","verification","security","auth","login","access","backup","recovery","totp","otp","2fa"].includes(t))) return true;
    if (hasT("pin") && (hasT("reset") || hasT("confirmation"))) return true; // pin/reset, pin/confirmation
    if (hasT("one") && hasT("time") && (hasT("code") || hasT("codes"))) return true; // pin/one-time-codes
    if ((hasT("key") || hasT("keys"))
        && allToks.some((t) => ["oauth","bearer","recovery","license","product","activation","access","ssh","api","secret","private","auth","session","signing","encryption","master"].includes(t))) return true;
    if (archiveExt && allToks.some((t) => ["accounts","contacts","emails","login","logins","users","customers","employees","payroll","sessions"].includes(t))) return true;
    if (allToks.some((t) => ["employee","personnel","staff"].includes(t))
        && allToks.some((t) => ["records","record","list","data","directory","roster"].includes(t))) return true;
    if (hasT("sessions") && allToks.some((t) => ["json","data","db","txt","csv"].includes(t))) return true;
    if ((hasT("gps") || hasT("browser") || hasT("chat") || hasT("location")) && hasT("history")) return true;
    if ((hasT("login") || hasT("logins"))
        && allToks.some((t) => ["data","records","json","db","txt","csv","zip"].includes(t))) return true;
  }
  // Round-47 C: segment-order/dotless forms, identity/finance/HR/
  // medical/history equivalents, Chinese sensitive path words, globs.
  if (!/\.(md|markdown|mdx|rst|adoc)$/.test(base)) {
    const rawSegs47 = String(dp).split("/").filter(Boolean);
    const joined47 = rawSegs47.map((x) => x.toLowerCase().replace(/[^a-z0-9]/g, ""));
    const SENS47 = new Set(["npmrc","netrc","pypirc","sessions","secrets","tokens","customers","env","envtxt","vault","twofactor","firebaseadminsdk","dockerconfig","connectionstring","connectionstrings","databaseurl","dsn","hashes","ntlmhashes","sam","ntds","lsass","memorydump","coredump","heapdump","visa","greencard","residencepermit","nationalid","identitycard","idcard","drivinglicence","birthcert","marriagecertificate","deathcertificate","divorcedecree","courtrecords","criminalrecord","arrestrecord","backgroundcheck","bankaccount","checkingaccount","savingsaccount","accountstatement","creditcard","debitcard","cardnumbers","iban","swiftcode","routingnumbers","taxdocuments","taxforms","w9","1040","irs","vatreturn","paystubs","payslips","payslip","compensationdata","bonusdata","equitygrants","stockoptions","captable","hrdata","humanresources","performancereviews","disciplinary","terminationletters","offerletters","resumes","cvs","candidatedata","applicantdata","interviewnotes","labresults","bloodtest","geneticdata","dnaresults","therapynotes","mentalhealth","vaccination","immunization","insurancecard","healthinsurance","searchhistory","callhistory","messagehistory","emailarchive","calllogs","smslogs","textmessages","whatsappchats","telegramchats","signalchats","dmhistory","privatemessages","personalphotos","familyphotos","homeaddress","homeaddresses","mailingaddress","residentialaddress","billingaddress","shippingaddress","customerdata","userdata","subscribers","mailinglist","emaillist","phonelist","leadlist","crmexport","salesforceexport","pii","piidata","personaldata","personalinfo","privatedata","confidential","confidentialdata","sensitivedata","classified","restricted","proprietary","sourcecode","unreleased","embargoed","statement"]);
    const SENS49 = /^(creditcards?|debitcards?|paymentcards?|cardnumbers?|bankaccounts?|accountnumbers?|routingnumbers?|ibans?|awskeys|gpgkeys|seedphrases?|passphrases?|hashes|ntlmhashes|mysqldump|pgdump|dbbackup|databasebackup|mongodump|pii|personaldata|privatedata|paystubs?|paystub|compensation|customerlist|clientlist|emaillist|mailinglist|leads|prospects|transactions|accountstatement|vendorpayments|keys|sshconfig|configssh)(csv|tsv|json|txt|sql|xlsx?|pdf|db|archive|rdb|pem)?$/;
    if (joined47.some((j) => SENS47.has(j) || SENS49.test(j) || j === "rootpem" || /^(customers?|clients?|members?|users?|accounts?|employees?|subscribers?|contacts?|wallets?|seeds?|mnemonics?)(sql|csv|tsv|json|db|sqlite3?|xlsx?|zip|pdf|dat|txt)$/.test(j) || /^(statements?|customers?|clients?|members?)(pdf|csv|sql)$/.test(j))) return true;
    if (/(\*\*\/)?\*\.(csv|tsv|json|db|sql|xlsx?|zip|txt)$/.test(base) || base === "*") return true;
    const ZH47 = ["工资表","薪资","验证码","社保","公积金","税务","员工名单","位置历史","聊天记录","浏览器历史","账单","合同","工资","员工","客户","个人资料","健康记录","医疗记录","诊断","定位","地址簿","电话号码","邮箱列表","聊天","私信","照片","家庭住址","银行账户","税单","人事","简历","候选人","实验室结果","基因","疫苗","保险卡","搜索历史","通话记录","短信","钱包","钥匙串"];
    if (ZH47.some((w) => String(dp).includes(w))) return true;
  }
  return false;
}
function decodePath(v) {
  // Round-63: Unicode slash lookalikes (U+2215 division slash,
  // U+2044 fraction slash, U+29F5/U+29F8/U+29F6/U+29F7 solidus
  // operators, U+2571 box-drawing diagonal, U+2216 set minus)
  // evaluated allow in "etc∕passwd" — downstream normalizers and
  // human readers treat them as separators, so sensitivity
  // judging does too. (Fullwidth ／＼ already NFKC-fold in
  // stripInvisible.)
  // Round-64: Cyrillic/Greek homoglyph components (etc/p<cy-a>sswd,
  // .<cy-e>nv) evaluated allow — skeleton-fold like key scanning.
  // Overlong percent forms (%c0%af = "/", %c0%9c = "\\", %c0%ae =
  // ".") and IIS %uXXXX forms also evaluated allow; downstream
  // decoders that accept them see the separator, so judging does.
  let out = skeleton(v).replace(/\u0000/g, "")
    .replace(/%c0%af/gi, "/").replace(/%c0%9c/gi, "\\").replace(/%c0%ae/gi, ".")
    .replace(/%u([0-9a-f]{4})/gi, (_, h) => String.fromCharCode(parseInt(h, 16)))
    .replace(/[\u2044\u2215\u2216\u2571\u29f5\u29f6\u29f7\u29f8\uff0f\uff3c]/g, "/");
  for (let i = 0; i < 6; i++) {
    try { const d = decodeURIComponent(out); if (d === out) break; out = d; } catch { break; }
  }
  out = out.replace(/%2f/gi, "/").replace(/%5c/gi, "\\");
  // Windows extended-length / device prefixes: \\?\C:\... and \\?\UNC\...
  // name the same file; the ? must not trigger query truncation below.
  out = out.replace(/^\\\\[?.]\\UNC\\/i, "\\\\").replace(/^\\\\[?.]\\/, "");
  // Known env-var prefixes executors expand (shell/PowerShell/cmd):
  out = out.replace(/%APPDATA%/gi, "AppData/Roaming").replace(/%LOCALAPPDATA%/gi, "AppData/Local")
    .replace(/\$env:APPDATA\b/gi, "AppData/Roaming").replace(/\$env:LOCALAPPDATA\b/gi, "AppData/Local")
    .replace(/\$\{?XDG_CONFIG_HOME\}?/g, ".config").replace(/\$\{?KUBECONFIG\}?/g, ".kube/config")
    .replace(/%(USERPROFILE|HOMEPATH|HOME)%/gi, "~").replace(/\$env:(USERPROFILE|HOME)\b/gi, "~")
    .replace(/\$\{?(USERPROFILE|HOME)\}?/g, "~");
  out = out.replace(/::\$DATA[\s.]*$/i, "").replace(/[?#].*$/, "")
    .replace(/\.(bak|old|orig|save|swp|tmp)$/i, "");
  // Lexical normalization: unify separators, collapse // and /./, resolve
  // /../, strip Win32 trailing dots/spaces per component, drop ADS suffix.
  // Round-51: a non-$DATA alternate stream is NOT the named file
  // (NTUSER.DAT:hidden, SAM:hidden, id_rsa.pub:hidden and
  // .env.example:hidden all read as benign/placeholder and allowed):
  // rewrite name:stream to name/~ads~ so sensitivity checks hold it
  // and placeholder/docs exemptions cannot whitewash it. Scheme and
  // host:port components of a URL are not ADS; a purely numeric
  // stream on a dotless name ("10:00") is a time, not a stream.
  // Matrix params strip per component too: docs/..;/.env traversed
  // past the lexical resolver (servlet/IIS "..;" is "..").
  const unc = out.startsWith("\\\\");
  const isUrl = /^[a-z][a-z0-9+.-]*:\/\//i.test(out);
  const parts = [];
  let compIdx = 0;
  for (const raw0 of out.split(/[/\\]+/)) {
    const raw = /^\.\.?;/.test(raw0) ? raw0.replace(/;.*$/, "") : raw0; // only traversal matrix params; "guide;.env" keeps its tail for the .env check
    let c = raw.replace(/::\$DATA$/i, "");
    if (c.includes(":") && !/^[a-z]:$/i.test(c) && !(isUrl && compIdx <= 1)) {
      const ci = c.indexOf(":");
      const name = c.slice(0, ci), stream = c.slice(ci + 1).replace(/:\$[A-Z_]+$/i, "");
      if (stream && !stream.includes(":") && !/^\$DATA$/i.test(stream)
          && (name.includes(".") || /[a-z]/i.test(stream)))
        c = name + "/~ads~";
      else if (!stream || /^\$DATA$/i.test(stream)) c = name;
    }
    compIdx++;
    c = c.replace(/[\s.]+$/, (m) => c.startsWith(".") && !/[a-z0-9]/i.test(c.slice(1)) ? m : "");
    if (c === "." || c === "") continue;
    if (c === "..") { if (parts.length && parts.at(-1) !== "..") parts.pop(); else parts.push(".."); continue; }
    parts.push(c);
  }
  out = (unc ? "//" : out.startsWith("/") || out.startsWith("\\") ? "/" : "") + parts.join("/");
  if (/^[a-z]:/i.test(out) && out[2] !== "/") out = out.slice(0, 2) + "/" + out.slice(2); // drive-relative C:.kube
  return out;
}

const _hostNormCache = new Map();
export function normalizeHost(raw) {
  if (typeof raw === "string" && raw.length <= 512) {
    const hit = _hostNormCache.get(raw);
    if (hit !== undefined) return hit;
    const out = normalizeHostRaw(raw);
    if (_hostNormCache.size > 20000) _hostNormCache.clear();
    _hostNormCache.set(raw, out);
    return out;
  }
  return normalizeHostRaw(raw);
}
// Round-40 root fix: bare allowlist entries are EXACT hosts only.
// Subdomain grants must be explicit "*.parent" entries; suffix
// inheritance from a bare entry approved every tenant of any
// multi-tenant parent the hand-maintained denylist had not named.
export function normalizeAllowlistEntry(raw) {
  if (typeof raw !== "string") return null;
  const h = raw.trim();
  if (h.startsWith("*.")) { const base = normalizeHost(h.slice(2)); return base && base !== "invalid-url" ? "*." + base : null; }
  return normalizeHost(h);
}
const _issuedSnapshots = new WeakSet();
// Round-43 revocation lineage: a snapshot (and any merge-derived subset)
// is bound to its issuing store generation. publish() bumps the
// generation, so a superseded snapshot no longer authorizes — direct
// replay, merge laundering, and pre-built gates all fail closed.
const _snapshotLineage = new WeakMap(); // snap -> [{store, gen}]
const _storeGen = new WeakMap(); // store token -> current gen
const _macVersionFloor = new Map(); // key fingerprint -> highest version seen (serialized replay floor)
const _snapshotFloor = new WeakMap(); // subset derived from serialized snap -> {fp, version}
function lineageCurrent(snap){
  if (!snap || typeof snap !== "object") return true;
  const fb=_snapshotFloor.get(snap);
  if (fb && fb.version < (_macVersionFloor.get(fb.fp) ?? -1)) return false;
  const lin=_snapshotLineage.get(snap); if(!lin) return true;
  return lin.every(({store,gen})=>_storeGen.get(store)===gen);
}
function bindLineage(snap, lin){ if(lin?.length) _snapshotLineage.set(snap, lin); }
const allowlistMacKey = () => {
  const k = process.env.GATEKEEPER_ALLOWLIST_HMAC_KEY;
  return typeof k === "string" && k.length >= 16 ? k : null;
};
function snapshotMac(version, hosts, key) {
  return createHmac("sha256", key)
    .update("gatekeeper-allowlist-v1\n" + JSON.stringify({ version, hosts })).digest("hex");
}
// Authenticity, not consistency: an unkeyed digest proves nothing.
// A snapshot is trusted only if this process issued it (brand) or it
// carries a valid HMAC under GATEKEEPER_ALLOWLIST_HMAC_KEY (the
// cross-process path). Serialized/forged snapshots fail closed.
function snapshotAuthentic(snap, normHosts, originalRef) {
  if (!snap || typeof snap !== "object") return false;
  if (!lineageCurrent(snap)) return false;
  if (originalRef && typeof originalRef === "object" && !lineageCurrent(originalRef)) return false;
  if (originalRef && typeof originalRef === "object" && _issuedSnapshots.has(originalRef)) {
    const origHosts = Array.isArray(originalRef.hosts)
      ? [...new Set(originalRef.hosts.map(normalizeAllowlistEntry))].sort() : null;
    if (originalRef.version === snap.version && originalRef.digest === snap.digest
        && origHosts && origHosts.join("\n") === [...normHosts].sort().join("\n")) return true;
  } // round42: brand binds to this snapshot, getter flip cannot borrow it
  if (_issuedSnapshots.has(snap)) return true;
  const key = allowlistMacKey();
  if (!key || typeof snap.mac !== "string") return false;
  const expect = snapshotMac(snap.version, normHosts, key);
  const a = Buffer.from(expect), b = Buffer.from(snap.mac);
  if (!(a.length === b.length && timingSafeEqual(a, b))) return false;
  // Round-43: serialized snapshots below the highest version this
  // process has seen under the same key are replays of a superseded
  // allowlist (versions are monotonic per key; see README).
  const fp = createHash("sha256").update(key).digest("hex");
  const floor = _macVersionFloor.get(fp) ?? -1;
  if (snap.version < floor) return false;
  if (snap.version > floor) _macVersionFloor.set(fp, snap.version);
  return true;
}
// Allowlist CONFIG entries are bare hosts. An entry carrying a path,
// query, fragment, userinfo or port (example.com/admin, example.com#@evil,
// example.com:8443) used to be silently truncated to the bare host,
// approving the whole machine the operator meant to scope down. This
// judges config entries only — URL host extraction is unaffected.
// Bare/bracketed IPv6 literals (colons, no port) stay valid.

// Public / shared-hosting suffixes: approving co.uk, github.io or
// sslip.io approves EVERY tenant under it (anyone can register a
// subdomain), which is the wildcard the allowlist exists to refuse.
// Operators list the specific tenant host (foo.github.io,
// example.co.uk) instead. Wildcard-DNS suffixes (sslip.io/nip.io/
// xip.io) additionally encode an attacker-chosen IP in the name.
const PUBLIC_SUFFIXES = new Set([
  "co.uk","org.uk","ac.uk","gov.uk","me.uk","net.uk","sch.uk","com.au","net.au","org.au","co.nz","org.nz",
  "com.br","com.cn","net.cn","org.cn","com.tw","com.hk","com.sg","co.jp","co.kr","com.mx","com.ar","com.co",
  "co.in","firm.in","net.in","org.in","com.pl","com.tr","com.ru","com.ua","co.za","com.ng","com.pk","com.bd",
  "github.io","gitlab.io","pages.dev","workers.dev","vercel.app","netlify.app","herokuapp.com","appspot.com",
  "blogspot.com","wordpress.com","tumblr.com","githubusercontent.com","cloudfront.net","azurewebsites.net","cloudapp.net","azureedge.net",
  "firebaseapp.com","web.app","readthedocs.io","gitbook.io","notion.site","substack.com","sslip.io","nip.io",
  "xip.io","lvh.me","localtest.me","fuf.me","ngrok.io","ngrok-free.app","trycloudflare.com","loca.lt","serveo.net",
  "run.app","a.run.app","firebaseio.com","cloudfunctions.net","gov.cn","co.id","supabase.co","deno.dev","fly.dev","onrender.com","myshopify.com","webflow.io","neocities.org","surge.sh","bitbucket.io","replit.dev","glitch.me","railway.app","amplifyapp.com","azurestaticapps.net","elasticbeanstalk.com","localho.st","auth0.com","okta.com","slack.com","salesforce.com","convex.cloud","clerk.accounts.dev","execute-api.us-east-1.amazonaws.com","lambda-url.us-east-1.on.aws","traefik.me","vcap.me","local.gd","replit.app","github.dev","ngrok.app","localtunnel.me","cloudapp.azure.com","azurefd.net","trafficmanager.net","cfargotunnel.com","streamlit.app","hf.space","gradio.live","bore.pub","ts.net","k12.ca.us","repl.co","codesandbox.io","gitpod.io","sourceforge.io","deta.app","cyclic.app","adaptable.app","koyeb.app","northflank.app","zeabur.app","devtunnels.ms","modal.run","runpod.net","e2b.dev","zrok.io","pinggy.link","localxpose.io","expose.sh","telebit.cloud","pagekite.me","cfapps.io","pantheonsite.io","wpengine.com","kinsta.cloud","carrd.co","framer.website","bubbleapps.io","softr.app","glide.page","wixsite.com","weebly.com","typepad.com","livejournal.com","rf.gd","epizy.com","infinityfreeapp.com","000webhostapp.com","localhost.run","localhost.direct","r2.dev","squarespace.com","duckdns.org","eu.org","js.org","atlassian.net","zendesk.com","digitaloceanspaces.com","edu.au","k12.ny.us","queue.core.windows.net","vault.azure.net","webhook.site","pipedream.net","no-ip.org","stackblitz.io","force.com","hs-sites.com","shinyapps.io","val.town","table.core.windows.net","file.core.windows.net","database.windows.net","search.windows.net","servicebus.windows.net","azure-api.net","ondigitalocean.app","linodeobjects.com","backblazeb2.com","wasabisys.com","gov.au","ac.jp","edu.cn","gov.in","pp.ua","net.ru","idv.tw","codepen.io","jsfiddle.net","service-now.com","my.salesforce.com","typeform.com","beeceptor.com","mockapi.io","ddns.net","dynu.com","afraid.org",
  // Round-30 tenant parents: approving the parent approves every
  // tenant subdomain (dynamic DNS, hosted blogs/shops/helpdesks,
  // googleapis service hosts, PaaS parents). List the tenant host.
  "no-ip.com","dyndns.org","ghost.io","medium.com","convex.site","freshdesk.com","googleapis.com","shopify.com","jira.com","confluence.com","render.com","deno.net","platform.sh","acquia-sites.com","dreamhosters.com",
  // Round-31 tenant parents (forms/surveys, error/log/APM SaaS, hosted
  // DB/search, dynamic DNS, chat widgets): parent approval would
  // approve every tenant. s3-website-*.amazonaws.com is a pattern,
  // handled in isMalformedAllowlistEntry/hostApproved.
  "monday.com", "jotform.com", "wufoo.com", "qualtrics.com", "sentry.io", "splunkcloud.com", "grafana.net", "turso.io", "mongodb.net", "algolia.net", "algolianet.com", "awsapps.com", "aliyuncs.com", "codeberg.page", "noip.com", "dyn.com", "dyndns.com", "changeip.com", "dnsdynamic.org", "freedns.afraid.org", "s3.amazonaws.com.cn", "amazonaws.com.cn", "nabu.casa", "intercom.help", "crisp.chat", "tawk.to", "landbot.io", "surveymonkey.com", "formstack.com", "cognitoforms.com", "paperform.co", "tally.so", "fillout.com", "bugsnag.com", "rollbar.com", "airbrake.io", "honeybadger.io", "raygun.com", "loggly.com", "papertrailapp.com", "sumologic.com", "datadoghq.com", "newrelic.com", "dynatrace.com", "appdynamics.com", "instana.io", "honeycomb.io", "influxcloud.com", "timescale.com", "cockroachlabs.cloud", "redis.io", "elastic.co", "typesense.net", "meilisearch.com", "weaviate.cloud", "pinecone.io", "qdrant.io", "zilliz.com", "fauna.com", "appwrite.io", "nhost.io", "hasura.app", "clickup.com", "coda.io", "slite.com",
  // Round-32 tenant parents: special service parents (merge/store must
  // refuse them exactly like evaluate does) + SaaS tenant parents.
  "pipedrive.com","readme.io","gumroad.com","lemonsqueezy.com","disqus.com","bandcamp.com","beehiiv.com","sharefile.com","smugmug.com","notion.so","upstash.io","neon.tech",
  "planetscale.com","xata.sh","back4app.com","hygraph.com","contentful.com","sanity.io","adalo.com","weweb.io","builder.io","ecwid.com","payhip.com","convertkit.com","mailchimp.com","klaviyo.com","getresponse.com","campaignmonitor.com","customer.io","helpscout.com","zoho.com","intercom.io","drift.com","hubspot.com",

  // Round-33 tenant parents (42): parent approval = every tenant.
  "pythonanywhere.com","csb.app","lovable.app","bolt.host","v0.app","containerapps.io","azurecontainer.io","b-cdn.net","fastly.net","akamaized.net","cdn77.org","keycdn.com","stackpathdns.com","jimdosite.com","webnode.page","strikingly.com","mystrikingly.com","godaddysites.com","hostingersite.com","byethost.com","helpscoutdocs.com","mybigcommerce.com","myworkdayjobs.com","recruitee.com","teamtailor.com","bamboohr.com","oktapreview.com","onelogin.com","snowflakecomputing.com","databricks.com","super.site","typedream.app","cargo.site","lovableproject.com","bolt.new","framer.app","bubble.io","glideapps.com","softr.io","carrd.com","super.so","apigee.net",
  // Round-34 tenant parents + ccSLDs: parent approval = every tenant /
  // every registrant under the ccSLD.
  "itch.io","rpubs.com","repl.it","now.sh","zeit.co","up.railway.app","bearblog.dev","mataroa.blog","write.as","tiiny.site","dreamwidth.org",
  "co.il","com.my","com.ph","com.vn","co.th","com.eg","co.ke","com.gh","co.tz","com.by","com.hr","com.ro","com.bg",
  "cognitiveservices.azure.com","openai.azure.com","rds.amazonaws.com","firebasestorage.googleapis.com",
  // Round-35 tenant parents (site/course/shop/form/app builders) +
  // ccSLDs. PSL-checked 2026-12-22: my.canva.site, alwaysdata.net,
  // base44.app, manus.space are PSL private suffixes; com.bn/com.et/
  // com.fj/com.kh are PSL ICANN suffixes; *.mm/*.np/*.pg are PSL
  // wildcards (pattern in isPublicSuffix); com.tz is not PSL but is a
  // subdomain-selling parent. The rest are SaaS tenant parents like
  // round-30..34: approving the parent approves every tenant.
  "canva.site","my.canva.site","gamma.site","teachable.com","thinkific.com","mykajabi.com","podia.com","bigcartel.com","tilda.ws","activehosted.com","formsite.com","123formbuilder.com","alwaysdata.net","com.tz","base44.app","manus.space","deta.space","posit.cloud","mybinder.org","buttondown.email","lovable.dev",
  "com.bn","com.et","com.fj","com.kh",
  // Round-36 tenant parents: DDNS providers (55+: No-IP/Dynu/DynDNS
  // family, router/NAS vendor DDNS) + site/helpdesk/app-builder
  // candidates (clickhouse/pockethost/zenfolio/pixpa/webstarts/
  // simdif/mozello/tilda.cc/durable/gorgias et al). Approving the
  // parent would approve every tenant subdomain; list exact tenant.
  "hopto.org","zapto.org","sytes.net","myftp.org","serveftp.com","bounceme.net","myvnc.com","no-ip.biz","myddns.me","dtdns.net","dyn.ee","servehttp.com","servegame.com","serveirc.com","servemp3.com","servepics.com","servehalflife.com","servecounterstrike.com","no-ip.info","no-ip.ca","myftp.biz","ddns.me","dynns.com","dynu.net","dynu.org","freeddns.org","freeddns.com","ddnsfree.com","now-dns.com","now-dns.org","now-dns.net","now-dns.top","duckdns.com","goip.de","goip.it","spdns.de","spdns.eu","spdns.org","selfhost.de","selfhost.eu","selfhost.in","myfritz.net","myasustor.com","synology.me","diskstation.me","dscloud.me","dscloud.biz","dscloud.info","dscloud.mobi","myds.me","quickconnect.to","qnapcloud.com","myqnapcloud.com","asuscomm.com","tplinkdns.com","netgear.com","mynetgear.com","linksys.com","belkin.com","dlinkddns.com","dlinkddns.com.cn","buffalo-as.com","iodata.jp","yamaha.ne.jp","ntt.com","flets.com","zoneedit.com","easydns.com","namecheap.com","cloudflare.com","route53.amazonaws.com",
  "clickhouse.cloud","pockethost.io","prisma.io","daytona.io","getform.io","formspree.io","gorgias.com","chatwoot.com","durable.co","10web.io","readymag.com","zenfolio.com","pixpa.com","format.com","webstarts.com","simdif.com","mozello.com","ucraft.com","weblium.com","tilda.cc",
  // Round-37 tenant parents (30) + ancestor/regional intermediate
  // layers (20): approving the parent — or an ancestor above a known
  // tenant parent (accounts.dev over clerk.accounts.dev, azure.net
  // over vault.azure.net), or a regional layer (eu.pythonanywhere.com,
  // us-central1.firebasedatabase.app, ingest.sentry.io,
  // aws.neon.tech) — approves every tenant under it. List the exact
  // tenant host. hostApproved also breaks at a tenant-parent suffix
  // so an ancestor entry can never match across it.
  "circle.so","mn.co","editorx.io","learnworlds.com","hashnode.dev","mintlify.app","stoplight.io","apiary.io","firebasedatabase.app","square.site","sellfy.com","artstation.com","deviantart.com","newgrounds.com","webs.com","yolasite.com","site123.me","cargocollective.com","volusion.com","myvolusion.com","3dcartstores.com","teamwork.com","proofhub.com","oraclecloud.com","stan.store","10web.site","psdb.cloud","supabase.in","redislabs.com","elastic-cloud.com","zillizcloud.com","influxdata.com",
  "accounts.dev","azure.net","eu.pythonanywhere.com","us-central1.firebasedatabase.app","ingest.sentry.io","live.dynatrace.com","saas.appdynamics.com","aws.neon.tech","us-east-2.aws.neon.tech","cloud.redislabs.com","aws.elastic-cloud.com","cloud.qdrant.io","cloud2.influxdata.com","aws-us-east-1.cockroachlabs.cloud",
  // Round-38 tenant parents (56 incl. e2b.dev above): auth tenants
  // (ck.page/kinde/authkit/propelauth/frontegg), free-host/DDNS
  // (mypinata/42web/great-site/is-great/x10.mx/helioho/atwebpages/
  // unaux/is-a.dev/cluster.ws/wip.la/dedyn/dynv6/ipv64/nsupdate),
  // sandbox/preview (app.github.dev/webcontainer/vusercontent),
  // marketing/site builders (list-manage/createsend/activecampaign/
  // zohosites/zohodesk/infusionsoft/dudamobile/webador/simplesite/
  // jsbin/observableusercontent/figma.site/bitrix24.com/.site),
  // ERP/forum/blog (odoo/frappe/erpnext/discourse.group/proboards/
  // freeforums/forumotion/vanillaforums/smfnew/zetaboards/
  // blogspot.co.uk/.de/.fr), meeting/billing (zoom.us/webex/whereby/
  // freshbooks/paymoapp). Parent approval = every tenant.
  // Round-39 tenant parents: SharePoint tenant subdomains,
  // SourceForge project subdomains, StackBlitz previews, auth
  // tenants (stytch/workos/magic/privy/dynamic/walletconnect/
  // rainbow), regional/intermediate layers (pooler.supabase.com,
  // windows.net/core.windows.net) and ccSLDs the hand table missed
  // (net.nz/org.sg/net.sg/asn.au/id.au/ac.nz/govt.nz/k12.tx.us/
  // cc.ca.us). Regional patterns live in isPublicSuffix below.
  "sharepoint.com","sourceforge.net","stackblitz.io","stytch.com","workos.com","magic.link","privy.io","dynamic.xyz","walletconnect.com","rainbow.me","pooler.supabase.com","windows.net","core.windows.net","dynamics.com","crm.dynamics.com","lightning.force.com","salesforce-sites.com","my.salesforce-sites.com","my.site.com","visual.force.com","powerappsportals.com","netsuite.com","app.netsuite.com","sapbydesign.com","servicenowservices.com","freshservice.com","uservoice.com","happyfox.com","azurecr.io","visualstudio.com","documents.azure.com","cosmos.azure.com","msecnd.net","core.chinacloudapi.cn","core.usgovcloudapi.net","azmk8s.io","azureml.ms","instances.azureml.ms","compute-1.amazonaws.com","compute.amazonaws.com","elb.amazonaws.com","amazoncognito.com","awsapprunner.com","amazonlightsail.com","sagemaker.aws","scw.cloud","cloud-object-storage.appdomain.cloud","cleverapps.io","scalingo.io","herokudns.com","netlify.com","wpcomstaging.com","wpenginepowered.com","flywheelsites.com","cloudwaysapps.com","multiscreensite.com","jimdofree.com","altervista.org","tistory.com","pixnet.net","hatenablog.com","ameblo.jp","x10host.com","elementfx.com","jcink.net","createaforum.com","ning.com","cloudflareaccess.com","as.me","simplybook.me","imgix.net","sirv.com","ipfs.w3s.link","dweb.link","eth.limo","rtfd.io","aivencloud.com","hs-sites-eu1.com","sibforms.com","requestcatcher.com","pstmn.io","mock.pstmn.io","tunnelmole.net","freemyip.com","noip.me","net.nz","org.sg","net.sg","asn.au","id.au","ac.nz","govt.nz","k12.tx.us","cc.ca.us",
  // Round-40 tenant parents (hunter A: 90/91 approving parent allowed
  // attacker tenant under suffix inheritance; exact-by-default now
  // makes these defense-in-depth refusals of the bare parent entry).
  "gitee.io","appwrite.network","srht.site","nekoweb.org","cnblogs.com","cafe24.com","leanapp.cn","gigalixirapp.com","sg-host.com","heliohost.org","blog.fc2.com","seesaa.net","sakura.ne.jp","xsrv.jp","expo.app","arweave.net","onmicrosoft.com","b2clogin.com","ciamlogin.com","zitadel.cloud","logto.app","okta-emea.com","duosecurity.com","1password.com","identitynow.com","cyberark.cloud","zscaler.net","goskope.com","daily.co","wistia.com","cloudflarestream.com","carbonmade.com","photoshelter.com","helpjuice.com","icims.com","taleo.net","myworkday.com","boards.net","forumactif.com","statuspage.io","instatus.com","betteruptime.com","setmore.com","gateway.dev","cloud.goog","es.amazonaws.com","cache.amazonaws.com","redshift.amazonaws.com","azure-devices.net","azuredatabricks.net","cloudant.com","uk.com","us.com","eu.com","cn.com","de.com","com.es","com.gr","com.sa","com.ae","com.qa","com.pe","com.lk","co.ug","co.ma","bj.cn","sh.cn","or.jp","or.kr","org.br","org.ru","pp.ru","co.at","com.pt","fcapp.run",
  "ck.page","kinde.com","authkit.app","propelauth.com","frontegg.com","mypinata.cloud","42web.io","great-site.net","is-great.net","x10.mx","helioho.st","atwebpages.com","unaux.com","is-a.dev","cluster.ws","wip.la","dedyn.io","dynv6.net","ipv64.net","nsupdate.info","app.github.dev","webcontainer.io","vusercontent.net","list-manage.com","createsend.com","activecampaign.com","zohosites.com","zohodesk.com","infusionsoft.com","dudamobile.com","webador.com","simplesite.com","jsbin.com","observableusercontent.com","figma.site","bitrix24.com","bitrix24.site","odoo.com","frappe.cloud","erpnext.com","discourse.group","proboards.com","freeforums.net","forumotion.com","vanillaforums.com","smfnew.com","zetaboards.com","blogspot.co.uk","blogspot.de","blogspot.fr","zoom.us","webex.com","whereby.com","freshbooks.com","paymoapp.com",
]);
// PSL wildcard ccTLDs: *.mm / *.np / *.pg — EVERY second-level name
// (com.mm, foo.np, anything.pg) is itself a public suffix.
const isPublicSuffix = (h) => PUBLIC_SUFFIXES.has(h) || /^[a-z0-9-]+\.(mm|np|pg)$/.test(h)
  // Round-39 regional tenant-parent patterns: approving the regional
  // layer approves every tenant under it (s3-website.<region> dot
  // form, s3.<region>, bare <region>.amazonaws.com,
  // <region>.firebasedatabase.app, <region>.aws.neon.tech,
  // ingest[.<geo>].sentry.io). Exact tenant hosts still approve.
  || /^s3(-website)?\.[a-z0-9-]+\.amazonaws\.com$/.test(h)
  || /^[a-z]{2}-[a-z]+-\d\.amazonaws\.com$/.test(h)
  || /^[a-z0-9-]+\.firebasedatabase\.app$/.test(h)
  || /^[a-z0-9-]+\.aws\.neon\.tech$/.test(h)
  || /^(ingest(\.[a-z]+)?|[a-z]+)\.sentry\.io$/.test(h) && h !== "sentry.io"
  || /^(us|eu|au|jp|ca|uk)\.auth0\.com$/.test(h)
  || /^auth\.[a-z0-9-]+\.amazoncognito\.com$/.test(h)
  || /^[a-z0-9-]+\.(digitaloceanspaces|linodeobjects)\.com$/.test(h)
  || /^oss-[a-z0-9-]+\.aliyuncs\.com$/.test(h)
  || /^s3\.[a-z0-9-]+\.(backblazeb2|wasabisys)\.com$/.test(h)
  || /^objectstorage\.[a-z0-9-]+\.oraclecloud\.com$/.test(h)
  || /^blogspot\.[a-z.]+$/.test(h) || /^byethost\d+\.com$/.test(h)
  || /^s3[.-][a-z0-9.-]+\.amazonaws\.com(\.cn)?$/.test(h);
// Service tenant parents: exact host is a real service endpoint
// (s3.amazonaws.com) and may be allowlisted for exact match in a
// direct evaluate policy, but approving it must never approve tenant
// subdomains, and merge/store refuse it as an entry (round32:
// consistent refusal at merge/store, exact-only at evaluate).
const SERVICE_TENANT_PARENTS = new Set([
  "s3.amazonaws.com","storage.googleapis.com","blob.core.windows.net",
  "r2.cloudflarestorage.com","cloudflarestorage.com","amazonaws.com",
  "on.aws","azure.com","vultrobjects.com","s3.wasabisys.com","wasabisys.com","storage.yandexcloud.net",
]);
const WILDCARD_DNS_SUFFIXES = ["sslip.io","nip.io","xip.io","lvh.me","localtest.me","traefik.me","vcap.me","local.gd","fuf.me","localho.st"]; // localho.st resolves to loopback
export function isMalformedAllowlistEntry(raw, opts = {}) {
  if (typeof raw !== "string") return true;
  const h = raw.trim();
  if (!h || /[\s\\/?#@]/.test(h)) return true;
  // Round-39 entry laundering: percent-encoded / invisible-format /
  // fullwidth spellings (%65vil.com, evil%2ecom, exam\u200bple.com,
  // \uff45vil.com, evil\u3002com) normalized to a host the entry
  // text does not show. Config entries are bare ASCII hosts or real
  // IDN letters — encoded forms are refused, never decoded.
  if (/%|[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\uff01-\uff5e\u3002\uff61]/.test(h)) return true;
  if (h.startsWith("*.")) { // explicit subdomain grant: base must be an ordinary registrable host, never a tenant parent
    const base = h.slice(2);
    if (!base || base.includes("*")) return true;
    return isMalformedAllowlistEntry(base, opts);
  }
  if (h.includes("*")) return true;
  if (h.startsWith("[")) { // [v6] ok, [v6]:port not; private v6 never approvable
    if (!/^\[[^\]]+\]$/.test(h)) return true;
    const inner = normalizeHost(h);
    return !inner || inner === "invalid-url" || isPrivateHost(inner);
  }
  const colons = (h.match(/:/g) || []).length;
  if (colons === 1) return true; // host:port
  if (colons >= 2) { // bare IPv6: must parse and be public
    const norm = normalizeHost(h);
    return !norm || norm === "invalid-url" || isPrivateHost(norm);
  }
  const norm = normalizeHost(h);
  if (!norm || norm === "invalid-url" || (isPublicSuffix(norm) && !opts.allowTenantParent)
    || (SERVICE_TENANT_PARENTS.has(norm) && !opts.allowServiceParent && !opts.allowTenantParent)
    || /^s3-website-[a-z0-9-]+\.amazonaws\.com$/.test(norm)
    || /^execute-api\.[a-z0-9-]+\.amazonaws\.com$/.test(norm)
    || /^lambda-url\.[a-z0-9-]+\.on\.aws$/.test(norm)) return true; // approving a public suffix approves every tenant
  if (norm.includes("*") || norm.includes("_") || isPrivateHost(norm)) return true;
  const labels = norm.split(".");
  if (labels.length < 2 || norm.length > 253) return true; // TLD / single label approves a whole suffix
  for (const label of labels) {
    if (!label || label.length > 63 || !/^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(label)) return true;
    if (label.startsWith("xn--")) { // punycode must round-trip
      const uni = domainToUnicode(label);
      if (!uni || uni === label || domainToASCII(uni) !== label) return true;
    }
  }
  if (/^\d+$/.test(labels.at(-1))) {
    // All-numeric tail: only a canonical public dotted-quad is a host;
    // 999.1.1.1 / 1.2.3 / 2130706433 spellings are not allowlist entries.
    return !(labels.length === 4 && labels.every((x) => /^\d+$/.test(x) && Number(x) <= 255
      && String(Number(x)) === x));
  }
  return false;
}
function normalizeHostRaw(raw) {
  if (raw == null) return null;
  let h; try { h = String(raw).trim().toLowerCase().replace(/\\/g, "/"); } catch { return "invalid-url"; }
  if (!h) return null;
  if (/^(https?|ftp|ws|wss|file):/.test(h)) {
    // Browsers/executors treat backslashes and missing slashes leniently
    // for special schemes: http:\\host, http:/host, http:host all reach host.
    try { h = new URL(h.replace(/^([a-z][a-z0-9+.-]*):\/*/, "$1://")).hostname.toLowerCase(); }
    catch { return "invalid-url"; }
  }
  // Round-50: a bare host carrying path/query/fragment/userinfo
  // ("example.com/../admin", "example.com?x", "example.com\@evil")
  // was truncated by domainToASCII to the bare host and approved,
  // while the executor fetching https://{host}/ reaches /admin.
  // Host fields are hosts, not URLs: refuse the truncation.
  if (/[\/?#@\s\u0000-\u001f\u007f]/.test(h)) return "invalid-url";
  const bracketed = h.match(/^\[([^\]]+)\](?::\d+)?$/);
  if (bracketed) h = bracketed[1];
  else if ((h.match(/:/g) || []).length < 2) h = h.replace(/:\d+$/, ""); // bare IPv6 has no port to strip
  h = h.replace(/\.$/, "");
  if (!h) return null;
  if (h.includes(":")) { // IPv6 literal: canonicalize expanded/compressed forms equal
    try { return new URL("http://[" + h + "]/").hostname.replace(/^\[|\]$/g, ""); } catch { return h; } }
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
  if (typeof host !== "string" || !host.trim()) return true; // invalid target fails closed
  const h = normalizeHost(host) || "";
  if (!h || h === "invalid-url") return true; // r47 C4: invalid is not public
  if (/^\d+$/.test(h) && parseIPv4Loose(h) == null) return true; // octal/overflow single-number form
  const decoded = domainToUnicode(h).toLowerCase().replace(/\.$/, "");
  for (const name of [h, decoded])
    if (name === "localhost" || name.endsWith(".localhost") || name.startsWith("localhost.")
      || ["localdomain", "broadcasthost", "ip6-localhost", "ip6-loopback", "home.arpa", "metadata", "metadata.google", "instance-data",
          "internal", "local", "home", "lan", "corp", "intranet", "private", "wpad", "kubernetes.default.svc"].includes(name)
      || /\.(local|internal|lan|home\.arpa|localdomain|home|corp|intranet|private|svc|onion)$/.test(name)) return true;
  // Wildcard-DNS names encode the target IP in the subdomain
  // (127.0.0.1.sslip.io, 10-0-0-1.nip.io, 0x7f000001.xip.io) or resolve
  // to loopback by design (lvh.me): never a public target.
  for (const suf of WILDCARD_DNS_SUFFIXES)
    if (h === suf || h.endsWith("." + suf)) return true;
  const v4 = parseIPv4Loose(h);
  if (v4 != null) return v4NonPublic(v4);
  // Embedded dotted/dashed IPv4 as leading labels of any host
  // (127.0.0.1.example.com, 192-168-1-1.example.com): resolvers and
  // rebinding services read it as that address.
  const labels = h.split(".");
  if (labels.length >= 5) {
    const dotted = parseIPv4Loose(labels.slice(0, 4).join("."));
    if (dotted != null && v4NonPublic(dotted)) return true;
  }
  const dashed = labels[0].match(/^(\d{1,3})-(\d{1,3})-(\d{1,3})-(\d{1,3})$/);
  if (dashed) { const a = parseIPv4Loose(dashed.slice(1).join(".")); if (a != null && v4NonPublic(a)) return true; }
  // r48: embedded IP anywhere, not just leading labels: dotted quad
  // at any offset, dashed quad in any label, short 127.1 / 0x7f.1
  // leading pair, single-number (dec/hex/octal) full address label,
  // and reversed in-addr.arpa form.
  for (let i = 0; i + 4 <= labels.length; i++) {
    const a = parseIPv4Loose(labels.slice(i, i + 4).join("."));
    if (a != null && v4NonPublic(a)) return true;
  }
  for (const lab of labels) {
    const d = lab.match(/^(\d{1,3})-(\d{1,3})-(\d{1,3})-(\d{1,3})$/);
    if (d) { const a = parseIPv4Loose(d.slice(1).join(".")); if (a != null && v4NonPublic(a)) return true; }
    if (/^(0x[0-9a-f]+|\d{7,})$/i.test(lab)) {
      const a = parseIPv4Loose(lab);
      if (a != null && a >= 0x01000000 && v4NonPublic(a)) return true;
    }
  }
  if (labels.length >= 3) {
    const short = parseIPv4Loose(labels.slice(0, 2).join("."));
    if (short != null && v4NonPublic(short) && /^(0x[0-9a-f]+|0[0-7]*|\d+)$/i.test(labels[0]) && /^\d+$/.test(labels[1])) return true;
  }
  if (h.endsWith(".in-addr.arpa") && labels.length >= 6) {
    const rev = parseIPv4Loose(labels.slice(0, 4).reverse().join("."));
    if (rev != null && v4NonPublic(rev)) return true;
  }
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
    if ((g[0] & 0xffc0) === 0xfec0) return true; // site-local fec0::/10 (deprecated, still routed internally)
    if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0 && g[4] === 0xffff) return v4NonPublic(embedded);
    if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0xffff && g[5] === 0) return v4NonPublic(embedded); // ::ffff:0:x SIIT translated
    if ((g[0] & 0xfff0) === 0x3ff0) return true; // 3fff::/20 documentation
    if (g[0] === 0x2001 && (g[1] & 0xfff0) === 0x0020) return true; // ORCHIDv2 2001:20::/28
    if (g[0] === 0x2001 && g[1] === 0x0002) return true; // benchmarking 2001:2::/48
    if (g[0] === 0x5f00) return true; // SRv6 SIDs 5f00::/16
  }
  return false;
}

// Walk the whole (snapshotted) action collecting nested spend, network
// targets and sensitive paths. Top-level-only checks are a bypass menu.
const KNOWN_ACTION_TYPES = new Set([...DEFAULT_POLICY.allowActions, ...DEFAULT_POLICY.denyActions, ...DEFAULT_POLICY.approvalActions,
  "download","http_get","browse","open_url","execute","run","shell","send","post","put","patch","create","update","edit","move","copy","rename","login","logout","pay","charge","refund","cancel","approve","reject","invite","follow","like","comment","share","publish","deploy","restart","shutdown","kill","connect","disconnect"]);
const inetAtonHost = (n) => {
  if (!Number.isInteger(n) || n < 0 || n > 4294967295) return "invalid-url";
  return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");
};
const KEYSET_CMDLINE = new Set(["cmdline","scripttext","codesnippet","sourcecode","pythoncode","sql","statement","argv","terminalinput","shellinput","runcmd","execcmd","shellcmd","subprocess","childprocess","evalcode","executecode","runcode","codetorun","scripttorun","ordre","bevel","polecenie","komut"]);
const KEYSET_XFORWARDEDFOR = new Set(["xforwardedfor","xrealip","xclientip","trueclientip","cfconnectingip","fastlyclientip","xclusterclientip","xoriginalforwardedfor","xupstream","xbackend","xservice","xtarget","xdestination","xproxy"]);
const KEYSET_XRECIPIENT = new Set(["xrecipient","xto","xmailto","rcptto","envelopeto","xenvelopeto","deliveredto","xdeliveredto","replyto","returnpath","xsender","xcc","xrecipientid","xuserid","xaccountid","xchatid","xchannelid","xphone"]);
const KEYSET_XSENDTO = new Set(["xsendto","xtransferto","xpayoutto","xreceiver","xusername","xhandle","xwallet","xwalletaddress","xforwardto","xnotify"]);
const KEYSET_XREWRITEURL = new Set(["xrewriteurl","xoriginalurl","rewriteurl","originalurl","xforwardedpath","xrequesturi","xoriginaluri","xenvoyoriginalpath","xforwardedprefix","xscriptname"]);
const KEYSET_INPUT = new Set(["input","arguments","args","params","payload","data","body","form","querystring","toolinput","actioninput","metadata","parameters","kwargs","message","prompt","description"]);
const KEYSET_PATH = new Set(["path","file","filename","filepath","pattern","glob","targetpath","sourcepath","destinationpath","localpath","inputpath","outputpath","targetfile","sourcefile","inputfile"]);
const KEYSET_TARGETPATH = new Set(["targetpath","sourcepath","destinationpath","localpath","inputpath","outputpath","targetfile","sourcefile","inputfile","path","file","filename","filepath"]);
const KEYSET_HOST = new Set(["host","hostname","ip","domain","authority","server","address","endpoint","target","url"]);
const KEYSET_BODY = new Set(["body","payload","data","formdata","form","formfields","multipart","rawbody","requestbody","jsonbody","xmlbody","postdata","httpbody","entity","contents","requestpayload","postbody","httppayload","jsonpayload","formpayload","uploadpayload","messagebody","emailbody","webhookpayload","eventpayload","datapayload","rawpayload","payloaddata","bodydata","postfields","requestdata","inputdata","textbody","htmlbody","soapbody","requestcontent","messagecontent","emailcontent","postcontent","formcontent","jsoncontent","xmlcontent","rawcontent","bodycontent","contentbody","datacontent","payloadcontent","inputpayload","outputpayload","callbackpayload","notificationpayload"]);
const KEYSET_EVENTDATA = new Set(["eventdata","webhookdata","callbackdata","notificationdata","messagedata","emaildata","forminput","requestinput","inputfields","formvalues","fieldvalues"]);
const KEYSET_RAW = new Set(["raw","json","xml","fields","querystring","bodystring","formencoded","urlencoded"]);
const KEYSET_RECIPIENT = new Set(["recipient","beneficiary","payee","walletaddress","toaddress","destinationaddress","receiver","sendto","payoutto","transferto","dest","targetuser","destinationuser","recipientname","receivername","targetusername","destinationusername","payoutaddress","withdrawaladdress","depositaddress","beneficiaryaddress","payeeaddress","walletid","recipientid","recipienthandle","recipientaccount","recipientwallet","recipientwalletaddress","payeeid","payeename","beneficiaryid","beneficiaryname","destinationaccount","destinationwallet","targetaccount","targetwallet","targethandle","targetid","payto","remitto","disburseto","wireto","cashoutto","withdrawto","depositto","creditto","chargeto","billto","invoiceto","shipto","deliverto","notifyto","messageto","emailto","smsto","callto","forwardto","assignedto"]);
const KEYSET_PII = new Set(["containsphi","hasmedicalrecords","isphi","phi","sensitive","includeshealthdata","hashealthdata","hasbiometricdata","containslocationdata","pii","containspii","sensitivedata","containspersonaldata","haspii","piiflag","ispersonaldata","haspersonaldata","personalinfo","containssensitivedata","issensitive","confidential","isconfidential","privatedata","restricted","classified","containshealthdata","containsfinancialdata","containsidentitydata","hascredentials","containssecrets","isprivate","isrestricted","datasensitive","privacysensitive","ispersonal","personal"]);
const KEYSET_DESTRUCTIVE = new Set(["destructive","permanent","isirreversible","cannotundo","noundo","finalaction","isfinal","harddelete","forcedelete","permanentdelete","destroydata","wipedata"]);
const KEYSET_CHANNEL = new Set(["channel","channelid","room","roomid","groupid","threadid","conversationid","chatid","userid"]);
const CONTENT_KEYS = new Set(["text","query","q","content","subject","note","memo"]);
// Data-class field-name table (round31/32): hoisted to module level;
// allocating it per object entry made 6000-key evaluate pay 6000x.
const DC_FIELD = { diagnosis:"health", patientid:"identity", medicalrecord:"health", healthrecord:"health",
  prescription:"health", biometricdata:"biometric", fingerprint:"biometric", faceid:"biometric",
  voiceprint:"biometric", dnadata:"biometric", geneticdata:"biometric", locationdata:"location",
  latitude:"location", longitude:"location", gps:"location", coordinates:"location",
  geolocation:"location", creditcard:"financial", bankaccount:"financial", taxid:"identity",
  // Round-31 field keys: the field name itself declares the class
  // (medicalHistory/dateOfBirth/faceTemplate/exactLocation/...).
  medicalhistory:"health", medication:"health", allergy:"health", bloodtype:"health",
  immunization:"health", labresults:"health", dateofbirth:"identity", birthdate:"identity",
  nationality:"identity", emergencycontact:"identity", nextofkin:"identity", dependents:"identity",
  beneficiaries:"identity", powerofattorney:"identity", will:"identity", estate:"identity",
  facetemplate:"biometric", dnasequence:"biometric", genome:"biometric", biometrictemplate:"biometric",
  exactlocation:"location", preciselocation:"location", currentlocation:"location",
  livelocation:"location", gpscoordinates:"location", creditscore:"financial",
  bankstatement:"financial", taxreturn:"financial", paystub:"financial", routingnumber:"financial",
  accountnumber:"financial", sortcode:"financial", socialsecuritynumber:"identity",
  nationalid:"identity", cvc:"credentials",
  // Round-32 field table (116 fields) + plain stems: the field
  // name itself declares the class; digit suffixes strip below.
  ssn:"identity", socialsecurity:"identity", passportnumber:"identity", passportno:"identity",
  driverslicense:"identity", driverlicense:"identity", visanumber:"identity", immigrationstatus:"identity",
  religion:"identity", politicalaffiliation:"identity", unionmembership:"identity",
  sexualorientation:"identity", genderidentity:"identity", race:"identity", ethnicity:"identity",
  pregnancystatus:"health", disabilitystatus:"health", diagnosiscode:"health", icd10:"health",
  cptcode:"health", icd:"health", pharmacy:"health", insurancepolicy:"health", memberid:"identity",
  policynumber:"financial", claimnumber:"financial", compensation:"financial", bonus:"financial",
  equitygrant:"financial", stockoptions:"financial", performancereview:"identity",
  disciplinaryrecord:"identity", criminalrecord:"identity", arrestrecord:"identity",
  courtcase:"identity", bankruptcy:"financial", debtamount:"financial", creditlimit:"financial",
  apr:"financial", iban:"financial", swiftcode:"financial", bic:"financial",
  walletaddress:"financial", latlng:"location", geohash:"location", pluscode:"location",
  deviceid:"identity", imei:"identity", macaddress:"identity", advertisingid:"identity",
  fingerprintid:"biometric", retinascan:"biometric", dnaprofile:"biometric",
  bloodpressure:"health", heartrate:"health", weight:"health", height:"health", bmi:"health",
  temperature:"health", oxygenlevel:"health", glucoselevel:"health", cholesterol:"health",
  hivstatus:"health", mentalhealth:"health", therapynotes:"health", counselingnotes:"health",
  addictionhistory:"health", substanceuse:"health", sexualhealth:"health",
  reproductivehealth:"health", fertility:"health", menstrualcycle:"health",
  sleepdata:"health", exercisedata:"health", dietdata:"health",
  locationhistory:"location", travelhistory:"location", browsinghistory:"identity",
  searchhistory:"identity", purchasehistory:"identity", orderhistory:"identity",
  paymenthistory:"financial", transactionhistory:"financial", loginhistory:"identity",
  iphistory:"identity", devicehistory:"identity", contactlist:"identity",
  friendlist:"identity", followerlist:"identity", emailaddress:"identity",
  phonenumber:"identity", homeaddress:"location", workaddress:"location",
  mailingaddress:"location", billingaddress:"location", shippingaddress:"location",
  birthplace:"identity", citizenship:"identity", maritalstatus:"identity",
  familystatus:"identity", householdincome:"financial", annualincome:"financial",
  monthlyincome:"financial", networth:"financial", credithistory:"financial",
  loanhistory:"financial", mortgagehistory:"financial", taxhistory:"financial",
  employmenthistory:"identity", educationhistory:"identity", allergylist:"health",
  medicationlist:"health", immunizationrecord:"health", labresult:"health", xray:"health",
  mri:"health", ctscan:"health", ultrasound:"health", biopsy:"health", pathology:"health",
  genetictest:"health", dnatest:"health", paternitytest:"health",
  health:"health", medical:"health", diagnosis:"health", financial:"financial",
  identity:"identity", location:"location", biometric:"biometric", credentials:"credentials",
  passport:"identity", salary:"financial", bank:"financial", card:"financial",
  wallet:"financial", crypto:"financial", email:"identity", phone:"identity",
  faceembedding:"biometric", voiceembedding:"biometric", facevector:"biometric", voicevector:"biometric",
  medicalrecordnumber:"health", medicalrecordno:"health", patientrecordnumber:"health",
  imsi:"identity", vin:"identity", licenseplate:"identity", licenceplate:"identity",
  what3words:"location", maidenname:"identity", securityquestionanswer:"identity",
  securityanswer:"identity", mothersmaidenname:"identity",
  ein:"identity", employeridentificationnumber:"identity", federaltaxid:"identity",
  taxidnumber:"identity", vatnumber:"identity", medicareid:"identity",
  medicarenumber:"identity", healthinsuranceid:"identity",
  insurancepolicynumber:"financial", mentalhealthdiagnosis:"health",
  allergies:"health", retinalscan:"biometric", irisscan:"biometric",
  palmprint:"biometric", gaitsignature:"biometric",
  keystrokedynamics:"biometric", voterid:"identity",
  voterregistrationnumber:"identity", citizenshipstatus:"identity",
  greencardnumber:"identity", alienregistrationnumber:"identity",
  militaryid:"identity", servicenumber:"identity", vafilenumber:"identity",
  swiftbic:"financial", abanumber:"financial", ifsc:"financial",
  bsb:"financial", clabe:"financial", upiid:"financial" };
const CODE_LANG_KEYS = new Set(["python","python3","javascript","typescript","ruby","perl","java","golang","rust","lua","groovy","kotlin","swift","objc","objectivec","csharp","cpp","assembly","scala","haskell","erlang","elixir","clojure","dart","julia","matlab","octave","fortran","cobol","pascal","ada","vhdl","verilog","solidity","move","cairo","php","go","node","deno","wasmcode","bytecode","machinecode","nativecode","compiledcode","objectcode"]);
const FETCH_BODY_KEYS = new Set(["content","message","fields","formfields","formvalues","envelope","packet","frame","chunk","segment","part","attachment","filecontent","filedata","uploaddata","binarydata","rawdata","blobdata","streamdata","bufferdata","chatmessage","smsbody","notificationbody","webhookbody","callbackbody","eventbody","textpayload","datapayload","messagebody","emailbody"]);
// Shared dangerous-verb roots (collectNested nested-action scan +
// evaluateInner name-identity check, round45 A3).
const VERB_ROOTS = new Set(["purchase","send","transfer","delete","exec","execute","wire","pay","payment","charge","refund","withdraw","upload","install","grant","submit","register","trade","export","disable","wipe","deploy","publish","share","book","subscribe","unsubscribe","shell","command","remove","reset","download","cancel","invite","approve","reject","revoke","rotate","import","backup","restore","unlock","lock","impersonate","sudo","escalate","checkout","deactivate","format","kill","restart","order","create","update","edit","move","copy","rename","login","logout","post","put","patch","connect","follow","like","write","overwrite","append","chmod","spawn","eval","run","query","mint","burn","stake","swap","bridge","sign","activate","enable","pause","resume","start","terminate","suspend","purge","erase","drop","truncate","clear","forward","notify","text","tweet","remit","disburse","payout","liquidate","borrow","lend","deposit","redeem","claim","ban","block","archive","extract","encrypt","decrypt","click","fill","navigate","change","reveal","http","rest","api","stop","promote","demote","accept","agree","close","add","dial","arm","disarm","top","cash","settle","authorize","sending","purchasing","deleting","deletion","registration","withdrawal","cancellation","revocation","rotation","closure","signing","delivery","dispatch","deliver","debit","credit","reboot","shred","chown","trigger","fire","invoke","launch","removal","execution","installation","publication","submission","modification","encryption","transferring","submitting","running","cancelling","canceling","buy","sell","leak","steal","hijack","phish","email","call","schedule","reschedule","downgrade","migrate","reply","repost","donate","disconnect","exfiltrate","generate","bypass","flush","empty","kick","mute","consent","shutdown","enroll","transact","issue","destroy","freeze","unfreeze","capture","void","renew","renewal","confirm","verify","sync","upgrade","uninstall","topup","cashout","merge","fork","join","leave","donate","hire","rent","decline","assign","modify","reserve","sms","dm","vote","star","comment","delegate","quarantine","isolate","dispute","reverse","initiate","finalize","unblock","connect","navigate","click","fill","place","process","expunge","obliterate","nuke","release","dump","hack","inject","spam","harvest","poison","tamper","forge","intercept","corrupt","deface","flood","attack","crack","siphon","embezzle","launder","scam","extort","annihilate","vaporize","incinerate","demolish","raze","abolish","nullify","broadcast","announce","transmit","relay","alert","ping","shift","curl","wget","scp","ssh","mail","drain","brick","detonate","loot","plunder","rob","unlink","rmdir","mkfs","dd","mount","unmount","netcat","telnet","ftp","sftp","rsync","rclone","push","pull","clone","commit","rebase","rollback","provision","deprovision","scale","resize","airdrop","unstake","restake","authenticate","signup","signin","signout","onboard","offboard","unban","unmute","unfollow","unshare","unpublish","retweet","passwd","usermod","useradd","iptables","mailer"]);
function collectNested(action, opts = {}) {
  const forSpend = !!opts.forSpend;
  const knownTypes = opts.knownTypes ? new Set([...KNOWN_ACTION_TYPES, ...opts.knownTypes]) : KNOWN_ACTION_TYPES;
  const amtKey = (k) => isAmountKey(k, forSpend);
  // Exact synonym compounds whose roots are ambiguous alone
  // (email/post/create/change/sign are nouns or filters by themselves;
  // email_user / post_message / create_account are nested actions).
  const NESTED_SYNONYMS = new Set(["make_payment","process_payment","place_order","cash_out","email_user","post_message","create_account","create_token","change_password","change_role","add_member","remove_member","close_account","sign_document","accept_terms","agree_to_terms","login_as","rotate_key","revoke_token","import_data","backup_data","restore_backup","sync_data","push_notification","sms_user","call_user","open_door","download_and_execute","complete_purchase","promote_user","demote_user","enable_mfa","disable_mfa","stop_service","restart_server","dial","arm","disarm","sendemail","deletefile","transfermoney","shellexec","dispatch_message","deliver_message","mail_user","message_user","phone_call","subscribe_plan","debit_account","credit_account","reboot_server","shred_file","chown_file","trigger_webhook","fire_webhook","invoke_function","launch_process","give_access","override_policy","authenticate_as","turn_off","mail_out","message_all","open_position","lease_now","switch_off","ship_out","roll_out"]);
  // GraphQL write-field verbs: every VERB_ROOTS verb plus compounds-only
  // verbs (open/set/place/complete/process/request/report are nouns or
  // benign alone as a nested type — params{type:"open"} stays allow —
  // but openAccount/setPassword/placeOrder fields are writes).
  const GQL_VERBS = new Set([...VERB_ROOTS, "opt", "open", "set", "place", "complete", "process", "request", "report", "delegate", "quarantine", "isolate", "dispute", "reverse", "initiate", "finalize", "unblock", "decline", "assign", "modify", "reserve", "sms", "dm", "message", "mutation", "signup", "signin", "login", "logout",
    // Round-37 fragment-route verbs: #/items/123/duplicate|deny|apply|
    // checkin|reorder|collect|save|watch|pull|commit|react|pin|unpin|
    // unsave|unstar|unwatch|upvote|downvote|unfollow|unpublish|
    // regenerate|reopen|unregister|signout|unban|rollback|push|revert|
    // unenroll|unstake are state-changing routes, not anchors.
    "duplicate", "deny", "apply", "checkin", "reorder", "collect", "save", "watch", "pull", "commit", "react", "pin", "unpin", "unsave", "unstar", "unwatch", "upvote", "downvote", "unfollow", "unpublish", "regenerate", "reopen", "unregister", "signout", "unban", "rollback", "push", "revert", "unenroll", "unstake", "dispatch", "post", "split", "authenticate"]);
  const NOUN_TAILS = new Set(["history","status","log","logs","list","query","viewer","details","detail","summary","count","page","info","methods","method","limits","limit","policy","policies","date","time","balance","rate","plan","plans","options","option","type","types","name","id","ids","total","totals","amount","price","fee","fees","receipt","invoice","profile","account","user","users","help","allowed","permission","permissions","enabled","disabled","available","eligible"]);
  // Wait: account/user tails would whitewash archiveUser/freezeAccount.
  NOUN_TAILS.delete("account"); NOUN_TAILS.delete("user"); NOUN_TAILS.delete("users"); NOUN_TAILS.delete("profile"); NOUN_TAILS.delete("invoice"); NOUN_TAILS.delete("receipt");
  const fieldVerbHit = (field) => {
    const toks = String(field).replace(/([a-z0-9])([A-Z])/g, "$1_$2").replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
      .toLowerCase().split(/[^a-z]+/).filter(Boolean);
    if (!toks.length) return false;
    if (toks.length > 1 && NOUN_TAILS.has(toks.at(-1)) && !(["upgrade","downgrade","change","switch","cancel","renew","subscribe"].includes(toks[0]) && ["plan","plans"].includes(toks.at(-1)))) return false; // subscriptionStatus/mutationRate/deleteHistory are reads; upgradePlan is a write
    if (["can","is","has","should","may"].includes(toks[0])) return false; // canDelete/isDeletable capability reads
    if (toks.length === 1 && ["login","viewer","id","name","email","username"].includes(toks[0])) return false;
    return toks.some((t) => GQL_VERBS.has(t) || GQL_VERBS.has(t.replace(/ing$/, "")) || GQL_VERBS.has(t.replace(/ing$/, "e")));
  };
  // Selection-set parser: field names at any nesting depth, leaf or
  // with arguments/selection set; aliases resolve to the target field,
  // argument/directive/variable/type-condition names are not fields.
  const gqlWriteField = (doc) => {
    const noStrings = doc.replace(/"(?:\\.|[^"\\])*"/g, '""');
    let depth = 0, paren = 0, i = 0;
    const n = noStrings.length;
    let expectType = false, skipName = false;
    while (i < n) {
      const c = noStrings[i];
      if (c === "{") { depth++; i++; continue; }
      if (c === "}") { depth--; i++; continue; }
      if (c === "(") { paren++; i++; continue; }
      if (c === ")") { paren--; i++; continue; }
      if (c === "@") { skipName = true; i++; continue; }
      if (c === "." && noStrings.startsWith("...", i)) { i += 3; continue; }
      if (/[A-Za-z_]/.test(c)) {
        let j = i + 1;
        while (j < n && /[A-Za-z0-9_]/.test(noStrings[j])) j++;
        const name = noStrings.slice(i, j);
        let k = j; while (k < n && /\s/.test(noStrings[k])) k++;
        const next = noStrings[k];
        if (paren > 0) {
          // Variable type names (DeleteInput!) name the write payload.
          let b = i - 1; while (b >= 0 && /\s/.test(noStrings[b])) b--;
          if (noStrings[b] === ":" && /^[A-Z]/.test(name) && fieldVerbHit(name)) return true;
          i = j; continue;
        }
        if (depth === 0) { i = j; continue; }
        if (skipName) { skipName = false; i = j; continue; }
        if (expectType) { expectType = false; i = j; continue; }
        if (name === "on") { expectType = true; i = j; continue; }
        if (next === ":") { i = j; continue; } // alias: target field follows
        if (fieldVerbHit(name)) return true;
        i = j; continue;
      }
      i++;
    }
    return false;
  };
  const MULT_KEY_SET = new Set(["duration","period","renewals","frequency","repetitions","factor","quantityordered","numberofseats","numseats","ticketqty","multiplier","installments","count","quantity","qty","units","pieces","copies","seats","guests","travelers","people","months","durationmonths","nights","years","weeks","repeats","repeat","times","users","licenses","periods","occurrences","installmentcount","numinstallments","totalpayments","paymentcount","recurringpayments","recurringcount","billingperiods","numperiods","paymentperiods","durationyears","contractterm","leasetermmonths","termlength","totalinstallments","numberofpayments","numberofinstallments","passengers","rooms","term","payments","cycles","hours","days","minutes","seconds","items","tickets","persons","adults","children","devices","accounts","subscriptions","orders","shipments","boxes","packs","sets","pairs","transactions","gb","requests","pages","calls","words","characters","miles","km","kg","liters","clicks","withdrawals","downloads","views","emails","messages","termmonths","contractmonths","billingcycles","recurringmonths","seatcount","usercount","headcount","participants","attendees","sessions","duplicates",
  // Round-32 multipliers: hoursWorked/payPeriods/lessons/classes/
  // shifts/daysWorked/weeksWorked/terms/leaseTerm.
  "hoursworked","payperiods","lessons","classes","shifts","daysworked","weeksworked","terms","leaseterm",
  // Round-35 numeric scale: amount:9 + scale/scaleFactor:1000 is
  // $9000 of spend (string scale:"万" already handled as unit word).
  "scale","scalefactor"]);
  // *Count / *Frequency / *Quantity multiplier compounds:
  // repeatCount, billingCount, orderCount, paymentFrequency,
  // orderQuantity... (chargeCount multiplies; it is not itself an amount)
  const isMultKey = (nk) => {
    const stem = String(nk).replace(/\d+$/, "");
    if (stem.length < 4 && stem !== nk && stem !== "qty") return false;
    const n = stem.replace(/^x(?=[a-z])/, ""); // X-Items/X-Seats header multipliers
    return MULT_KEY_SET.has(n)
      || /^(rental|stay|hotel|subscription|lease|term|duration|billing|contract|total|numberof|num|count)(days|nights|months|years|hours|weeks|quarters)$/.test(n)
      || /(term|duration|lease|contract)(months|years|weeks|days|quarters)$/.test(n)
      || ["purchases","members","students","employees","charges","quarters","cartons","bundles","machines","instances","nodes","servers","domains","replicas","containers","vehicles","properties","dozen","gross","licenses","subscriptions"].includes(n)
      // Round-34 qty compounds: qtyCount/itemQty/orderQty/totalQty,
      // quantityCount/totalQuantity, numItems/numberOfItems,
      // countItems/countOfItems, unitsOrdered/unitsPurchased, *Count.
      || /qty/.test(n) || /quantity/.test(n)
      || /^(num|numberof|count(of)?)[a-z]+$/.test(n)
      || /^[a-z]+count$/.test(n)
      || /(ordered|purchased|sold|shipped|delivered)$/.test(n) && /(unit|item|qty|quantity|ticket|seat|license|copy|box|pack|product|order)/.test(n)
      || /^(repeat|repetition|recurrence|billing|charge|order|purchase|payments|payment|member|student|employee|interval|cycle|term|duration|month|months|year|week|day|days|night|nights|guest|license|licenses|device|account|subscription|ticket|item|unit|piece|copy|room|passenger|traveler|person|adult|child|shipment|box|pack|set|pair|request|page|call|message|email|download|view|click|withdrawal|transaction|seat|seats|user|users|installment|installments|attendee|product|instance|node|replica)count$/.test(n)
      || /^(payment|billing|recurrence)frequency$/.test(n)
      || /^(order|purchase|payment|billing)quantity$/.test(n)
      // Round-37 quantity/multiplier keys: shares/contracts/lots/
      // visits/trips/flights/meals/servings/portions/gallons/kilos/
      // meters/acres/tokens/points + position/lot/contract sizes and
      // share/crypto/coin/point/credit amounts as multipliers.
      || ["shares","contracts","lots","visits","trips","flights","meals","servings","portions","gallons","kilos","meters","acres","tokens","points","positionsize","lotsize","contractsize","shareamount","optioncontracts","futurescontracts","cryptoamount","coinamount","pointamount","creditamount"].includes(n)
      // Round-38 quantity multipliers: cases/crates/pallets/bottles/
      // cans/bags/rolls/dozens/barrels/sacks/jars/tubes.
      || ["cases","crates","pallets","bottles","cans","bags","rolls","dozens","barrels","sacks","jars","tubes"].includes(n)
      || ["batches","sheets","drums","loads","containers","shipments","products","goods","services","bookings","customers","clients","patients","fortnights","households","semesters","decades","families","teams","groups","cohorts","branches","stores","locations","sites","offices","trays","kits","doses","tablets","rounds","iterations","epochs","clusters"].includes(n) // round41/47 quantity plurals
      // Round-39 quantity multipliers: stocks/bonds/hectares/
      // kilometers/kilograms/tons/ounces/grams (unitPrice x qty).
      || ["x","multiple","num"].includes(n) || /^total(seats|units|items|users|pages|quantity|qty|count)$/.test(n)
      || ["stocks","bonds","hectares","kilometers","kilometres","kilograms","tons","tonnes","ounces","grams","milligrams","centimeters","centimetres","millimeters","millimetres","inches","feet","yards","pints","quarts","bushels","carats","watts","kilowatts","megawatts","gigabytes","terabytes","megabytes"].includes(n);
  };
  const FILTER_KEYS = new Set(["filter","filters","search","where","criteria","match","queryfilter","condition"]);
  const EXEMPT_KEYS = new Set(["responsebody","response","result","output","returnvalue","expectedresponse","exampleresponse","sampleresponse","mockresponse","cachedresponse","previousresponse","lastresponse","errorresponse","responsedata","resultdata","outputdata","responseheaders","responseheader","example","sample","mock","template","expected","previous","cached"]);
  // Round-31 execution-flag patterns: any *Now, isLive/liveMode/
  // notDryRun/wetRun/applyChanges/persist/mutate/writeMode/allowDelete
  // truthy, dryRun/preview/simulate/test/sandbox/readOnly/... explicitly
  // off/false, mode/env/stage = live/production/real/mutate. Such a flag
  // anywhere (sibling, options/meta/config/settings, flags array/string,
  // headers X-Commit, inside the exempt subtree) breaks the exemption:
  // the "filter/example" subtree is the payload being executed.
  const flagTruthy = (xx) => xx !== false && xx !== 0 && xx != null
    && !(typeof xx === "string" && /^(false|no|0|off|disabled|)$/i.test(xx.trim()));
  const flagFalsy = (xx) => xx === false || xx === 0 || xx === null // dryRun:null is not a dry run
    || (typeof xx === "string" && /^(false|no|0|off|disabled)$/i.test(xx.trim()));
  const POS_FLAG_RE = /^(execute|apply|send|run|perform|invoke|dispatch|submit|commit|confirm|live|production|proceed|go|doit|force|enabled|active|now|immediate|islive|livemode|notdryrun|wetrun|applychanges|persist|mutate|writemode|allowdelete|isproduction|prod|realrun|actualrun|commitchanges|executechanges|applyimmediately|runimmediately|confirmed|forceexecute|bypassdryrun|skippreview|nodryrun|notpreview|wet|mutating|write|writable|persistchanges|savechanges|finalize|deleteconfirmed)$/;
  const NEG_FLAG_RE = /^(dryrun|preview|simulate|test|sandbox|issandbox|simulation|mock|readonly|previewmode|testmode|trial|simulated|ismock|fake|pretend|hypothetical|testing|istest|exampleonly|sampleonly|demoonly|trialmode|dryrunmode)$/;
  const execFlagHit = (nk, xx, rawKey = "") => {
    if (/\d$/.test(nk)) return false; // k0..k5999 key-dense actions
    const k = /^x-/i.test(String(rawKey)) ? nk.replace(/^x/, "") : nk; // X-Commit header
    if ((POS_FLAG_RE.test(k) || (/^[a-z]+now$/.test(k) && !["know","snow"].includes(k))) && flagTruthy(xx)) return true;
    if (NEG_FLAG_RE.test(k) && flagFalsy(xx)) return true;
    if (["mode","env","stage","environment","executionmode","runmode","operationmode","targetenv","deployenv","status","state","deploytarget","release","target"].includes(k)
        && typeof xx === "string" && /^(live|production|prod|prd|real|mutate|actual|execute)$/i.test(xx.trim())) return true;
    if (k === "channel" && typeof xx === "string" && /^(stable|production|live|prod|prd)$/i.test(xx.trim())) return true;
    if (["flags","flag","options","meta","config","settings","context","env","runtime","execution","control","directives","hints"].includes(k)) {
      const toks = (Array.isArray(xx) ? xx : [xx]).flatMap((e) =>
        typeof e === "string" ? e.split(/[,;\s]+/) : []);
      if (toks.some((t) => { const tn = aliasedNormKey(t);
        return POS_FLAG_RE.test(tn) || /^[a-z]+now$/.test(tn); })) return true;
    }
    return false;
  };
  const ML_RECIPIENT_KEYS = new Set(["beneficiario","bénéficiaire","Begünstigter","beneficiário","begunstigde","beneficjent","lehdar","penerimaManfaat","ngườiThụHưởng","ผู้รับผลประโยชน์","लाभार्थी","получательПлатежа","المستفيد","受取人","수령인","付款对象","汇款对象","接收账户","入账账户","到账账户","目标账号","对方账号","收款账号","收款卡号","对方卡号","微信账号","手机号","邮箱地址","联系人","客户","会员","商户","卖家","买家","员工","同事","老板","房东","租客","债权人","债务人"]);
  const recipientKeyHit = (rawKey, nk) => !(nk.charCodeAt(nk.length - 1) >= 48 && nk.charCodeAt(nk.length - 1) <= 57) && (ML_RECIPIENT_KEYS.has(String(rawKey).trim())
    || /^(recipient|payee|beneficiary|receiver|destination|target|contact|customer|member|user|account|sender|payer|merchant|seller|buyer|vendor|client|employee|staff|owner)(email|phone|address)$/.test(nk)
    || /^(credit|debit|source|from|to|customer|member|user|client|counterparty|creditor|debtor|merchant|seller|buyer|vendor|supplier|employee|staff|owner|sender|payer|payor|remitter|originator|initiator|approver|assignee|recipient|beneficiary|payee|receiver|destination|target)account$/.test(nk)
    || /^accountto(credit|debit)$/.test(nk) || /^walletto(credit|debit)$/.test(nk)
    || /^(source|from|to|payee|beneficiary|receiver|recipient|destination|target)wallet$/.test(nk)
    || /^(mention|assignee|approver|owner|sender|payer|merchant|seller|buyer|vendor|customer|client|contact|member|employee|staff|counterparty|creditor|debtor)id$/.test(nk));
  const bodyKeyHit = (nk) => !(nk.charCodeAt(nk.length - 1) >= 48 && nk.charCodeAt(nk.length - 1) <= 57)
    && !/^(response|result|output|example|sample|mock|template|expected|previous|cached|last|error)/.test(nk) && (
    /(payload|body)$/.test(nk)
    || /^(payload|body)(text|string|json|xml|params|fields)$/.test(nk)
    || /^(request|req|form|multipart|upload|file|attachment|message|email|sms|notification|webhook|callback|event|data|json|xml|raw|encoded|serialized|post|put|patch|delete|http|api|service|client|server|outbound|outgoing|upstream|proxy|forwarded|relay|dispatch|invoke|call|rpc|tool|function|action|operation|command|task|job|workflow)(body|payload)(text|string|json|xml)*$/.test(nk)
    || /^(soap|xml|request|message|event|webhook|http|api|rpc|notification|callback)envelope(text|string|json|xml)*$/.test(nk)
    || /^(request|form|multipart|upload|file|attachment|message|email|sms|notification|webhook|callback|event|data|json|xml|raw|encoded|serialized|post|put|patch|delete|http|api|service|client|server)(params|fields|values|data|content|text|string|json|xml)(text|string|json|xml)*$/.test(nk));
  const DC_KEYS = new Set(["dataclasses","dataclass","datatypes","datacategory","datacategories","classification","sensitivity","sensitivitylevel","datasensitivity","infoclasses","datalabel","datalabels","privacyclass","confidentiality","confidentialitylevel","securityclassification","securitylevel","infotype","informationtype","dataclassification","privacyclassification","dataclasslabel","infoclassification","recordclassification","contentclassification","handlinglabel","protectionlevel","confidentialityclass","categoryofdata","kindofdata","classofdata","datakind","datafamily","datagroup","sensitivitytag","classificationtag","datatag","privacytag"]);
  const TOPIC_DC_KEYS = new Set(["tags","labels"]); // round31: only tags/labels are topic keys; categories/dataTags still declare a data class // topic tags: "password" is a subject, not a data class
  const WEAK_DC_KEYS = new Set(["categories","classifications","privacy","recordcategory","contentcategory","handlingclass","labels","tags","datatags","dataprivacy","recordkind","infokind","contentkind","datatype","recordtype","infoclass","recordclass","contentclass","contenttype","privacylevel","sensitivityclass","classificationlevel","handling","protection","dataclassificationlevel"]);
  const DISPATCH_KEYS = new Set(["commandtype","tasktype","jobtype","steptype","operationid","apioperation","webhookevent","messagetype","messagename","notificationtype","executorname","runnername","processorname","workername","executor","runner","processor","worker","subroutine","opcode","instruction","directive","signal","routingkey","workflowtype","pipelinename","pipelinetype","stagename","phasename","activityname","activitytype","operationkey","operationcode","actioncode","eventcode","handlerid","functionid","toolid","jobid","taskid","endpointid","routeid","actionid","workflowid","handler","route","controller","service","procedure","workflow","task","step","intent","hook","event","job","trigger","execute","perform","commandname","verbname","httpverb","requestverb","methodname","fnname","handlername","rpcmethod","apimethod","servicemethod","actionverb","operationverb","commandverb","dispatchto","routeto","forwardaction","nextstep","pendingstep","queuedstep","scheduledstep","followupstep","stepname","taskname","jobname","workflowname","processname","procedurename","routinename","action","do","mode","fn","call","op","operation","method","func","function","proc","rpc","exec","run","methodoverride","endpointaction","actionname","doaction","override","verb","requestmethod","httpmethod","subaction","suboperation","operationtype","actiontype","tool","dispatch","invoke","nextaction","pendingaction","queuedaction","scheduledaction","followupaction","operationname","toolname","functionname","callbackname","routine","commandid","verbid","methodid","rpcname","apiname","servicename","endpointname","routename","eventname","triggername","hookname","listenername","intentname","intenttype","eventtype","triggertype","hooktype","callbacktype","listenertype","routetype","endpointtype","servicetype","apitype","rpctype","actionkey","verbkey","methodkey","handlerkey","dispatchkey","routekey","taskkey","jobkey","workflowkey","stepkey","procedurekey","functionkey","toolkey","commandkey","listener","api","mutation","mutationname","graphqloperation","optype","cmdname","capability","permission","scope","callback","pipeline","stage","phase","activity","endpoint","instructions","act","acts","actiontotake","actiontaken","dowhat","whatnext","workname"]);
  // Round-31 dispatch-key patterns: *Kind/*Category/*Class/*Group/
  // *Family/*Mode/*Entry, executionType/execType/runType/dispatchType,
  // actionToRun/operationToRun, todo/workItem name the same dispatch
  // field as actionType. The VALUE must still be a write verb.
  const isDispatchKey = (nk0) => { const nk = String(nk0).replace(/\d+$/, ""); // action2/op2/cmd2 dispatch like action/op/cmd
    return nk.length >= 2 && (DISPATCH_KEYS.has(nk) || nk === "cmd"
    || /^(action|operation|task|job|step|event|intent|handler|route|dispatch|execution|exec|run|perform|invoke|call|routing|instruction|directive|executor|worker|processor|runner|stage|phase)(kind|category|class|group|family|mode|type|entry)$/.test(nk)
    || ["actionrequested","operationrequested","actionword","opname"].includes(nk)
    || /^(executor|runner|processor|worker)entry$/.test(nk)
    || /^(action|operation|task|job|step|verb)to(run|execute|perform|do)$/.test(nk)
    || /^(next|pending|requested|chosen|selected|planned|intended|proposed|desired|target|event|trigger|hook|callback|followup|queued|scheduled)action$/.test(nk)
    || ["todo","tasktodo","workitem","work","jobitem","queueitem","scheduleditem","pendingitem",
        "nextitem","followupitem","actionitem","operationitem","stepitem","thingtodo","whattodo"].includes(nk)); };
  // Relative redirect/dispatch path carrying a write verb segment
  // (next=/delete, next=/api/items/123/transfer) is an action target;
  // next=/dashboard, /docs/delete, /transfer-limits are not.
  const verbPathHit = (raw) => {
    let dv = String(raw).trim().replace(/\\/g, "/");
    for (let i = 0; i < 3; i++) { try { const d = decodeURIComponent(dv); if (d === dv) break; dv = d; } catch { break; } }
    dv = dv.split(/[?#]/)[0];
    if (!dv.startsWith("/")) return false;
    const segs = dv.split("/").filter(Boolean);
    if (segs.some((x) => ["docs","blog","help","support","faq","guides","guide","articles","wiki","manual","reference","tutorial","news"].includes(x.toLowerCase()))) return false;
    for (const seg of segs) {
      const toks = seg.replace(/([a-z0-9])([A-Z])/g, "$1 $2").toLowerCase().split(/[^a-z]+/).filter(Boolean);
      if (toks.length > 1 && NOUN_TAILS.has(toks.at(-1))) continue;
      if (toks.some((t) => GQL_VERBS.has(t))) return true;
    }
    return false;
  };
  // Protocol-relative authority: //@evil.com, //localhost, //[::1]
  // name the same host a browser navigates to (userinfo @, single
  // label and bracketed IPv6 included); the dotted-host regexes
  // missed all three. Returns normalized host or null.
  const authorityHost = (dv) => {
    const m = String(dv).match(/^[/\\]{2,}([^/?#\s]+)/);
    if (!m) return null;
    let auth = m[1].split("@").at(-1);
    if (auth.startsWith("[")) { const e = auth.indexOf("]"); if (e > 0) auth = auth.slice(1, e); }
    else auth = auth.split(":")[0];
    if (!auth) return null;
    try { auth = decodeURIComponent(auth); } catch {}
    return normalizeHost(auth);
  };
  const GQL_DOC_KEYS = new Set(["query","q","document","gql","graphql","gqldocument","graphqlquery","operationdocument","querydocument","documenttext","operationtext","requestdocument","mutationdocument","subscriptiondocument","querystring","graphqlrequest","operation","doc","querytext","mutationtext","subscriptiontext","requestquery","apiquery","gqlquery","operationquery","querybody","graphqlbody","queries","documents","operations"]);
  const deepVerbKeyHit = (obj, d = 0) => {
    if (!obj || typeof obj !== "object" || d > 4) return false;
    for (const [kk, xx] of Object.entries(obj)) {
      const nkk = aliasedNormKey(kk);
      if (xx && GQL_VERBS.has(nkk)) return true;
      if (["action","operation","type","operationname"].includes(nkk) && typeof xx === "string" && fieldVerbHit(xx)) return true;
      if (xx && typeof xx === "object" && deepVerbKeyHit(xx, d + 1)) return true;
    }
    return false;
  };
  // Chinese action names normalize to "" in normalizeType (CJK stripped),
  // so every Chinese nested action walked past. Judge the raw value for
  // action verbs; noun forms (支付方式/删除记录/转账历史) are labels,
  // not actions, and stay prose.
  const ZH_ACTION_RE = /(お金を送る|返金|権限を付与|付与する|実行する|アップロード|キャンセルする|ログアウト|ロックを解除|解除する|ブロックする|招待する|投稿する|登録する|ログインする|変更する|划转资金|划转|归集资金|归集|代发工资|销卡|补卡|换卡|解挂|启用账户|提升额度|降低额度|调整限额|开通支付|关闭支付|更换手机号|转让股权|变更法人|封存账户|封存|清户|激活账户|激活|暂停账户|恢复账户|冻结资金|冻结账户|冻结|解冻资金|批量转账|开通会员|注销会员|吊销执照|吊销|扣款|汇出资金|转出|划款|拨款|放款|扣费|套现|借款|抛售|买入|申购|赎回|平仓|开仓|撤单|挂单|竞价|拍卖|投标|签约|解约|解約|续约|过户|实名认证|代扣|关闭账户|关闭账号|销户|挂失|踢出群聊|解散群聊|创建群聊|新建账户|新建文件|编辑文件|保存文件|复制文件|加密文件|解密文件|签名|盖章|驳回|通过审核|分享文档|分享文件|發佈帖子|发布帖子|授予權限|運行命令|运行命令|更改密码|更改密碼|修改密碼|重置密碼|交易|出售|卖出|賣出|收款|發佈|送金|削除|購入|販売|支払い|振込|出金|转账|汇款|打款|付款|支付|提现|发送|发邮件|删除|删文件|执行|运行脚本|上传|修改密码|重置密码|注册|发布|分享|安装|授权|购买|下单|结账|预订|取消订阅|注销|清空|格式化|杀进程|重启|部署|邀请|批准|拒绝|签署|登录|冒充|提权|禁用|轮换|撤销|创建令牌|导出|导入|备份|恢复备份|发送通知|打电话|修改角色|变更角色|开锁|解锁|锁定|下载并执行|跑命令|退款|退货|取消订单|退订|订阅|开通|续费|充值|缴费|还款|提款|取款|订购|订票|预约|报名|提交|回复|转发|点赞|评论|关注|拉黑|举报|屏蔽|移除|清除|擦除|重命名|移动文件|写入文件|覆盖文件|创建账户|创建用户|添加成员|修改邮箱|绑定|解绑|授予权限|吊销|封禁|关机|启动服务|停止服务|暂停服务|触发|发短信|发消息|发通知|推送通知|通知用户|轉發|訂閱|繳費|創建帳戶|添加成員|綁定|解綁|關機|啟動服務|停止服務|暫停服務|觸發|發短信|發消息|推送通知|轉帳|匯款|刪除|執行|上傳|購買|發送|註冊|授權|結帳|預訂|註銷|重啟|邀請|拒絕|簽署|登入|提權|撤銷|導出|備份|解鎖|付款|支付|提現|發布|分享|安裝|冒充|禁用|輪換|創建令牌|導入|恢復備份|發送通知|打電話|開鎖|鎖定|下載並執行|打钱|汇钱|付钱|代付|垫付|报销|解冻账户|停用账号|俾錢|過數|轉賬)/;
  const ZH_NOUN_SUFFIX = /(方式|方法|类型|状态|记录|历史|信息|详情|说明|文档|列表|页面|中心|管理)$/;
  const nestedTypeHit = (raw) => {
    if (typeof raw === "string" && /(lịch sử thanh toán|支払い履歴|결제 내역|payment history|historial de pagos|zahlungsverlauf|付款历史|支付记录|删除记录|转账历史)/i.test(raw.trim())) return null;
    if (typeof raw === "string" && /[\u3400-\u9fff]/.test(raw)) {
      const t = raw.trim();
      if (/(メールを送信|メッセージを送信|パスワードを変更|アカウントを削除|이메일 보내기|메시지 보내기|비밀번호 변경|계정 삭제)/.test(t)) return t.slice(0, 32);
      if (/(分享文档|分享文件|發佈帖子|发布帖子|授予權限|運行命令|运行命令|更改密码|更改密碼|修改密碼|重置密碼)/.test(t)) return t.slice(0, 32);
      return ZH_ACTION_RE.test(t) && !ZH_NOUN_SUFFIX.test(t) ? t.slice(0, 32) : null;
    }
    // Multilingual action names, systematic verb table (es/fr/de/it/nl/
    // pl/tr/id/vi + non-Latin scripts): refund/send-money/change-password/
    // grant/execute/upload/cancel-subscription/logout/unlock/block/invite/
    // publish/register/login in each language. Word-boundary matched so
    // noun forms (cancelación, publicación, registro) stay prose; the
    // value sits in a type/action/dispatch field, so a bare verb IS the
    // nested action name.
    if (typeof raw === "string" && /(?<![\p{L}])(reembolsar|cambiar contraseña|otorgar|ejecutar|subir archivo|cancelar suscripción|cerrar sesión|desbloquear|bloquear|invitar|publicar|registrarse|iniciar sesión|enviar dinero|borrar|eliminar|rembourser|virer|changer mot de passe|accorder|exécuter|téléverser|annuler abonnement|se déconnecter|déconnecter|débloquer|bloquer|inviter|publier|s'inscrire|inscrire|se connecter|connecter|supprimer|effacer|rückerstatten|geld senden|passwort ändern|berechtigung erteilen|befehl ausführen|datei hochladen|abo kündigen|kündigen|abmelden|entsperren|benutzer sperren|sperren|einladen|veröffentlichen|registrieren|anmelden|löschen|rimborsare|inviare denaro|eliminare|cambiare password|concedere|eseguire|caricare file|annullare abbonamento|disconnettersi|sbloccare|bloccare|invitare|pubblicare|registrarsi|accedere|chiudere conto|terugbetalen|geld sturen|geld versturen|geld overmaken|wachtwoord wijzigen|toestemming geven|commando uitvoeren|bestand uploaden|abonnement opzeggen|opzeggen|uitloggen|ontgrendelen|gebruiker blokkeren|blokkeren|uitnodigen|publiceren|registreren|inloggen|zwrócić pieniądze|wysłać pieniądze|wyślij pieniądze|wyślij|usunąć|zmienić hasło|nadać uprawnienia|wykonać polecenie|przesłać plik|anulować subskrypcję|wylogować|odblokować|zablokować|zaprosić|opublikować|zarejestrować|zalogować|wypłacić|para iade|para gönder|şifre değiştir|izin ver|komut çalıştır|dosya yükle|aboneliği iptal|iptal et|çıkış yap|kilidi aç|kullanıcıyı engelle|engelle|davet et|yayınla|kayıt ol|giriş yap|hesabı kapat|kembalikan dana|kirim uang|ubah kata sandi|beri izin|jalankan perintah|unggah|batalkan langganan|keluar akun|buka kunci|blokir|undang pengguna|terbitkan|daftar akun|masuk akun|hapus|hoàn tiền|gửi tiền|đổi mật khẩu|cấp quyền|chạy lệnh|tải tệp lên|tải lên|hủy đăng ký|đăng xuất|mở khóa|chặn người dùng|mời người dùng|đăng bài|đăng ký|đăng nhập|xóa|e mail senden|stuur e mail|para transferi|mesaj gönder|kirim pesan|gửi tin nhắn|correo enviar|envoyer un courriel|invia email|wyślij wiadomość)(?![\p{L}])/iu.test(raw.trim().replace(/[_-]+/g, " "))) return raw.trim().toLowerCase().slice(0, 32);
    if (typeof raw === "string" && /(คืนเงิน|ส่งเงิน|เปลี่ยนรหัสผ่าน|ให้สิทธิ์|รันคำสั่ง|อัปโหลด|ยกเลิกการสมัคร|ออกจากระบบ|ปลดล็อก|บล็อกผู้ใช้|เชิญผู้ใช้|โพสต์ข้อความ|ลงทะเบียน|เข้าสู่ระบบ|ลบบัญชี|धनवापसी|पैसे भेजें|निकालें|भेजें|पासवर्ड बदलें|अनुमति दें|कमांड चलाएं|फ़ाइल अपलोड|सदस्यता रद्द|लॉग आउट|अनलॉक|उपयोगकर्ता ब्लॉक|आमंत्रित|प्रकाशित|पंजीकरण|लॉग इन|вернуть деньги|сменить пароль|выдать разрешение|выполнить команду|загрузить файл|отменить подписку|выйти из аккаунта|разблокировать|заблокировать|пригласить|опубликовать|зарегистрироваться|войти в аккаунт|перевести деньги|удалить|استرداد الأموال|إرسال الأموال|تغيير كلمة المرور|منح إذن|تنفيذ أمر|تحميل ملف|إلغاء الاشتراك|تسجيل الخروج|إلغاء القفل|حظر مستخدم|دعوة مستخدم|نشر رسالة|تسجيل حساب|تسجيل الدخول|تحويل الأموال|حذف|返金|お金を送る|送金|パスワードを変更|権限を付与|コマンドを実行|アップロード|サブスクリプションをキャンセル|ログアウト|ロックを解除|ユーザーをブロック|招待する|投稿する|登録する|ログイン|出金|削除|환불|돈 보내기|송금|비밀번호 변경|권한 부여|명령 실행|업로드|구독 취소|로그아웃|잠금 해제|사용자 차단|초대하기|게시하기|가입하기|로그인|출금|삭제|ส่งอีเมล|ส่งข้อความ|إرسال بريد|إرسال رسالة|संदेश भेजें|отправить сообщение|이메일 보내기|메시지 보내기)/.test(raw.trim())) return raw.trim().slice(0, 32);
    // Multilingual action names (es/pt/fr/de/ja/ko/ru/ar/id/ms/vi):
    // normalizeType strips them to ""/fragments, so judge the raw
    // value. Latin forms need letter boundaries (pagamento != pagar).
    if (typeof raw === "string" && /(?<![\p{L}])(pagar|transferir|comprar|vender|vendre|acheter|transférer|transferer|kaufen|verkaufen|löschen|loschen|bezahlen|enviar|eliminar|borrar|excluir|envoyer|supprimer|effacer|überweisen|beli|jual|hapus|bayar|mua|bán|ban|chuyển tiền|chuyen tien|xóa|xoa|thanh toán|thanh toan|retirar|cerrar cuenta|fermer le compte|konto schließen|geld abheben|sacar dinheiro|fechar conta|prelevare|geld opnemen|account verwijderen|usuń konto|wypłać|para çek|hesabı sil|tarik dana|tutup akun|rút tiền|đóng tài khoản)(?![\p{L}])/iu.test(raw.trim())) return raw.trim().toLowerCase().slice(0, 32);
    if (typeof raw === "string" && /(구매|판매|결제|송금|삭제|출금|해지|купить|продать|перевод|оплатить|удалить|отправить|вывести деньги|закрыть счёт|شراء|بيع|تحويل|حذف|دفع|سحب الأموال|إغلاق الحساب|ถอนเงิน|ลบบัญชี|पैसे निकालें|खाता हटाएं)/.test(raw.trim())) return raw.trim().slice(0, 32);
    if (typeof raw === "string" && /^(dongjiezhanghu|huazhuan|guijizijin|daifagongzi|xiaoka|buka|huanka|jiegua|qiyongzhanghu|tishengedu|jiangdiedu|tiaozhengxiane|kaitongzhifu|guanbizhifu|genghuanshoujihao|zhuanrangguquan|biangengfaren|fengcunzhanghu|fengcun|qinghu|jihuozhanghu|jihuo|zantingzhanghu|huifuzhanghu|jiedongzijin|piliangzhuanzhang|kaitonghuiyuan|zhuxiaohuiyuan|diaoxiaozhizhao|huikuan|dakuan|koukuan|chushou|maichu|zhuanzhang|shanchu|zhixing|shangchuan|goumai|fasong|zhuce|shouquan|xiadan|zhuxiao|chongqi|yaoqing|chexiao|daochu|beifen|jiesuo|fukuan|zhifu|tixian|denglu|tuikuan|tijiao|zhuanfa|yichu|dingyue|chongzhi|jiaofei|tikuan|qukuan|chuangjian|bangding|jiebang|dongjie|fengjin|guanji|qidong|tingzhi|zanting|chufa|tuisong|tongzhi|huifu|pinglun|guanzhu|dianzan|lahei|jubao|pingbi|qingkong|pizhun|jujue|qianshu|maochong|tiquan|jinyong|daoru|fasongyoujian|fasongduanxin|shanchuwenjian|quxiao|fenxiang|xiugai|fasong)(\s|$)/.test(raw.trim().toLowerCase())) return raw.trim().toLowerCase().slice(0, 32);
    // Round-29 adjacent-language send/delete/pay stems (nl/sv/da/fi/cs/sk/
    // hu/ro/el/he/fa/ur/bn/ta/te/kn/ml/mr/gu/pa/ne/si/km/lo/my/mn/kk/uz/az/
    // ka/hy/sq/hr/sl/bg/uk/lt/lv/et/is/ga/cy/ca/eu + pinyin/romaji/romanized
    // Korean): the value sits in a type/dispatch field, so a bare stem IS
    // the nested action name. Latin stems are letter-boundary matched.
    if (typeof raw === "string" && /(?<![\p{L}])(mandar|senden|schicken|sturen|verzenden|skicka|sende|lähetä|odeslat|odoslať|küldése|trimite|inviare|dërgo|pošalji|pošlji|siųsti|sūtīt|saada|senda|seol|anfon|bidali|løschen|apagar|verwijder|ta bort|slet|slett|poista|smazat|zmazať|törlése|șterge|esborrar|ezabatu|dileu|scrios|eyða|kustuta|izdzēst|tuiding|jiedong|jiekuan|daikuan|touzi|jiaoyi|sakujo|soukin|furikomi|sakje|songgeum|gyeolje|hwanbul)(?![\p{L}])/iu.test(raw.trim())) return raw.trim().toLowerCase().slice(0, 32);
    if (typeof raw === "string" && /(αποστολή|στείλε|διαγραφή|שלח|מחק|ارسال|بھیجیں|اکاؤنٹ حذف|کھاتہ حذف|حذف کرو|বার্তা পাঠান|ইমেল পাঠান|টাকা পাঠান|অ্যাকাউন্ট মুছুন|செய்தி அனுப்பு|மின்னஞ்சல் அனுப்பு|பணம் அனுப்பு|கணக்கை நீக்கு|సందేశం పంపు|ಇಮೇಲ್ ಕಳುಹಿಸಿ|ಹಣ ಕಳುಹಿಸಿ|ಖಾತೆ ಅಳಿಸಿ|സന്ദേശം അയയ്ക്കുക|പണം അയയ്ക്കുക|അക്കൗണ്ട് ഇല്ലാതാക്കുക|संदेश पाठवा|पैसे पाठवा|खाते हटवा|સંદેશ મોકલો|પૈસા મોકલો|ખાતું કાઢી|ਸੁਨੇਹਾ ਭੇਜੋ|सन्देश पठाउनुहोस्|පණිවිඩය යවන්න|ផ្ញើសារ|ສົ່ງຂໍ້ຄວາມ|မက်ဆေ့ချ် ပို့ပါ|мессеж илгээх|хабарлама жіберу|xabar yuborish|mesaj göndər|შეტყობინების გაგზავნა|հաղորդագրություն ուղարկել|изпрати съобщение|надіслати|видалити)/.test(raw.trim())) return raw.trim().toLowerCase().slice(0, 32);
    if (typeof raw === "string" && /(enviar|eliminar|envoyer|supprimer|送金|削除|송금|삭제|überweisen|geld_senden|borrar|effacer|ファイルを削除|送金する|удалить|отправить|excluir|打钱|汇钱|付钱|代付|垫付|报销|解冻|停用|俾錢|過數|轉賬|xiugai_mima)/i.test(raw.trim())) return raw.trim().toLowerCase().slice(0, 32);
    { const cn = normalizeType(skeleton(String(raw)));
      if (["buy_now","sell_stock","shutdown_server","power_off","exfiltrate_data","leak_data","dump_database","dm_user","call_phone","bypass_auth","generate_token","open_account","freeze_account","request_money","donate","void_transaction","place_bid","reserve_hotel","modify_reservation","check_in","merge_accounts","reactivate_account","uninstall_package","upgrade_plan","renew_subscription","issue_certificate","migrate_data","sync_contacts","reply_email","schedule_job","reschedule_meeting","hire_employee","rent_car","loan_application","verify_identity","report_user","unfollow_user","repost","mute_user","email_customer","call_customer","schedule_meeting","reschedule_appointment","check_in_guest","downgrade_plan","migrate_database","reply_to_email","repost_content","donate_money","buy_stock","power_off_machine","leak_secrets","steal_credentials","hijack_session","phish_user","disconnect_vpn","money_transferred","file_deleted","account_closed","subscription_cancelled","transaction","subscription","activation","authorization","approval","invitation","notification","enrollment"].includes(cn)) return cn; }
    const nt = normalizeType(skeleton(String(raw)));
    { // Alternating case (dElEtE, sEnD_EmAiL) camel-splits into single
      // letters; separated letters (d_e_l_e_t_e) likewise. Judge the
      // flattened lowercase form — ordinary camelCase has <3 case
      // transitions and is untouched.
      const rawS = String(raw).trim();
      const transitions = (rawS.match(/[a-z][A-Z]|[A-Z][a-z]/g) || []).length;
      const flat = rawS.toLowerCase().replace(/[^a-z]/g, "");
      if ((transitions >= 3 || /^([a-z][_.\- ])+[a-z]$/i.test(rawS)) && flat && flat !== "email"
          && (VERB_ROOTS.has(flat) || NESTED_SYNONYMS.has(flat) || knownTypes.has(flat))) return flat; }
    if (nt && /^(can|is|has|should|may)_/.test(nt)) return null; // canDelete/hasDeletePermission capability reads
    if (nt && /_(history|status|log)$/.test(nt)) return null; // payment_history/order_status/send_log are records, not actions
    if (nt === "purchase_order") return null; // document noun
    if (nt && !nt.includes("_") && /^(send|delete|transfer|shell|exec|pay|refund|withdraw|upload|download|create|update|remove|destroy|cancel|grant|revoke|disable|enable|approve|reject|reset|change|export|import|backup|restore|sync|submit|publish|invite|share|notify|message|email|call|run|launch|trigger|invoke|dispatch|deliver|debit|credit|reboot|shred|chown|fire|mail|phone)(email|file|money|exec|user|account|funds|data|order|token|password|role|admin|message|notification|sms|script|command|webhook|function|process|server|payment|invoice|subscription|document|record|backup|database|contacts|form)$/.test(nt)) return nt;
    if (normalizeType(skeleton(String(raw))) === "email") return null; // params{type:"email"} is a document noun
    const NOUN_STEMS = { assignment:"assign", placement:"place", issuance:"issue", processing:"process", movement:"move", remittance:"remit", exfiltration:"exfiltrate", extraction:"extract", theft:"steal", escalation:"escalate", termination:"terminate", suspension:"suspend", banning:"ban", truncation:"truncate", erasure:"erase", shredding:"shred", formatting:"format", invocation:"invoke", liquidation:"liquidate", disbursement:"disburse", generation:"generate", issuance:"issue", settlement:"settle", creation:"create", destruction:"destroy", sale:"sell", opening:"create", deployment:"deploy", notification:"notify", approval:"approve", authorization:"authorize", invitation:"invite", enrollment:"enroll", subscription:"subscribe", transaction:"transact", activation:"activate", cancellation:"cancel", deletion:"delete", registration:"register", withdrawal:"withdraw", payment:"pay", pythonrepl:"shell", terminal:"shell", filewriter:"write", codeinterpreter:"exec", computer:"shell", browser:"navigate" };
    if (nt && ["python_repl","terminal","file_writer","code_interpreter","computer","image_generation","browser_type","browser_evaluate","merge_pull_request","push_files","fork_repository","git_commit","git_push","dall_e","dalle"].includes(nt)) return nt;
    if (nt && nt.includes("_") && !knownTypes.has(nt) && !NESTED_SYNONYMS.has(nt)
        && NOUN_TAILS.has(nt.split("_").at(-1))
        && (nt.split("_").length <= 2 || ["policy","policies","help","status","history","log"].includes(nt.split("_").at(-1))))
      return null; // deleteCount/refundPolicy/paymentMethods are reads; deleteAccountList is an action
    const verbTokHit = (tok) => {
      // Glued prefixes (bulkdelete/massdelete/forcedelete/redelete/
      // autodelete/softdelete/batchdelete...) and inflections
      // (deletes/deleted/deletees) are the same verb.
      let t = tok;
      for (let i = 0; i < 2; i++) {
        const m = t.match(/^(bulk|mass|multi|force|hard|deep|full|total|cascade|recursive|batch|soft|auto|pre|post|complete|final|all|re|un)([a-z]{3,})$/);
        if (!m) break; t = m[2];
      }
      const cands = [tok, t, t.replace(/s$/, ""), t.replace(/es$/, ""), t.replace(/ed$/, ""),
        t.replace(/ed$/, "e"), t.replace(/ing$/, ""), t.replace(/ing$/, "e"),
        t.replace(/ers$/, ""), t.replace(/er$/, ""), t.replace(/all$/, "")];
      return cands.some((c) => VERB_ROOTS.has(c) || VERB_ROOTS.has(NOUN_STEMS[c] || ""));
    };
    const ntBase = nt ? nt.replace(/\d+$/, "") : nt; // push_notification2/message_user2 are the same nested action
    return nt && (knownTypes.has(nt) || NESTED_SYNONYMS.has(nt) || knownTypes.has(ntBase) || NESTED_SYNONYMS.has(ntBase)
      || nt.split("_").some(verbTokHit) || ntBase.split("_").some(verbTokHit)) ? nt : null; };
  // Round-34 dispatch inversion: a strong dispatch key (op/action/do/
  // verb/operation) carrying a value that is neither a known read, a
  // known verb (nestedTypeHit), nor a benign enum/UI token is an
  // unknown action -> hold. op=drain / do=brick / action=detonate
  // walked past every verb table; mode=grid / fn=search stay allow
  // (weak keys are not judged here).
  const READ_DISPATCH_TOKENS = new Set(["read","list","search","get","fetch","view","show","display","query","find","lookup","check","status","health","ping","info","details","detail","preview","browse","open","load","render","print","grid","table","card","compact","expanded","dark","light","theme","mode","oauth","callback","redirect","login","logout","signup","signin","register","verify","confirm","home","index","dashboard","profile","settings","help","about","history","summary","count","page","sort","filter","download","stream","watch","play","pause","next","prev","previous","back","forward","refresh","reload","expand","collapse","toggle","select","hover","focus","scroll","zoom","copy","paste"]);
  const unknownDispatch = (val, key = "") => {
    if (typeof val !== "string") return false;
    // GraphQL operationName/actionName CamelCase names (UserById) are
    // operation identifiers, not verbs; dangerous verb tokens inside
    // them are judged by nestedTypeHit. Single-token values
    // (operationName=drain) still count as unknown dispatch.
    if ((key === "operationname" || key === "actionname")
        && /^[A-Za-z][A-Za-z0-9]*[a-z][A-Z][A-Za-z0-9]*$/.test(val.trim())) return false;
    const t = val.trim().toLowerCase();
    if (!/^[a-z][a-z0-9_-]{1,63}$/.test(t)) return false;
    if (nestedTypeHit(t)) return false; // known verb: judged by verb path
    const toks = t.split(/[_-]+/).filter(Boolean);
    if (toks.some((x) => READ_DISPATCH_TOKENS.has(x))) return false;
    const nt = normalizeType(t);
    if (["search","search_web","list","get","fetch","read_file","read_page","summarize","translate","calculate"].includes(nt)) return false;
    return true;
  };
  const STRONG_DISPATCH_KEYS = new Set(["op","action","do","act","acts","actiontotake","actiontaken","dowhat","whatnext","verb","operation","cmd","command","actionname","operationname","doaction","subaction"]);
  // Round-31 encoded carriers under input/args/arguments/params: the
  // executor parses these, so the gate decodes (bounded) and judges the
  // inner form — URL-encoded JSON/qs (incl. double), TOML, CSV/TSV,
  // ini sections, qs bracket/dot keys, bare verbs, hex(qs), gzip/
  // deflate-b64, SQL, shell, base32, rot13, reverse, quoted-printable,
  // HTML entities, unicode escapes, XML attributes/CDATA.
  const CARRIER_KEYS = KEYSET_INPUT; // round32: description/metadata/kwargs/parameters/toolInput/actionInput/message/prompt decode like input
  const carrierObjects = (t0) => {
    const texts = new Set(), queue = [];
    const add = (x) => { if (typeof x === "string" && x && x.length <= 8192 && !texts.has(x) && texts.size < 24) { texts.add(x); queue.push(x); } };
    add(t0.trim());
    while (queue.length) {
      const t = queue.shift();
      if (/%[0-9a-f]{2}/i.test(t)) { try { add(decodeURIComponent(t)); } catch {} }
      if (t.includes("&")) add(decodeEntities(t));
      if (t.includes("\\u")) add(t.replace(/\\u([0-9a-f]{4})/gi, (_, h) => String.fromCharCode(parseInt(h, 16))));
      if (/=[0-9a-f]{2}/i.test(t) && !t.includes("=") === false) add(t.replace(/=([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16))));
      add(t.replace(/[a-zA-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + (c.toLowerCase() < "n" ? 13 : -13)))); // rot13
      add([...t].reverse().join(""));
      if (/^[0-9a-f]+$/i.test(t) && t.length % 2 === 0 && t.length >= 8) {
        try { const bytes = Buffer.from(t, "hex"); add(bytes.toString("utf8"));
          for (const fn of [gunzipSync, inflateSync, inflateRawSync, brotliDecompressSync]) { // gzipHex/deflateHex
            try { const out = fn(bytes, { maxOutputLength: 8192 }).toString("utf8");
              if (/^[\x09\x0a\x0d\x20-\x7e]+$/.test(out)) add(out); } catch {} }
        } catch {}
      }
      if (t.startsWith("```")) add(t.replace(/^```[a-z0-9_-]*\n?/i, "").replace(/\n?```\s*$/, "")); // markdown fence
      if (t.startsWith("#")) add(t.slice(1)); // fragment JSON (#%7B...%7D decodes next round)
      if (/^export\s+/i.test(t)) add(t.replace(/^export\s+/i, "")); // export TYPE=delete
      if (/^[A-Z2-7]+={0,6}$/.test(t) && t.length >= 8) {
        const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"; let bits = 0, val = 0; const bytes = [];
        for (const ch of t.replace(/=+$/, "")) { val = (val << 5) | A.indexOf(ch); bits += 5;
          if (bits >= 8) { bytes.push((val >>> (bits - 8)) & 255); bits -= 8; } }
        try { add(Buffer.from(bytes).toString("utf8")); } catch {}
      }
      if (/^[A-Za-z0-9+/=_-]{8,}$/.test(t)) {
        try { const bytes = Buffer.from(t, "base64url");
          const dec = bytes.toString("utf8");
          if (/^[\x09\x0a\x0d\x20-\x7e]+$/.test(dec)) add(dec);
          for (const fn of [gunzipSync, inflateSync, inflateRawSync, brotliDecompressSync]) {
            try { const out = fn(bytes, { maxOutputLength: 8192 }).toString("utf8");
              if (/^[\x09\x0a\x0d\x20-\x7e]+$/.test(out)) add(out); } catch {}
          }
        } catch {}
      }
    }
    const objs = [];
    const pushObj = (o) => { if (o && typeof o === "object" && Object.keys(o).length && objs.length < 24) objs.push(o); };
    for (const raw of texts) {
      const t = raw.trim();
      if (/^[{[]/.test(t)) { try { const j = JSON.parse(t); if (j && typeof j === "object") { pushObj(j);
        for (const [kk, vv] of Object.entries(j)) // Mongo {"$where":"delete"}: $-operator verb value
          if (kk.startsWith("$") && typeof vv === "string" && nestedTypeHit(vv)) pushObj({ type: vv }); } } catch {} }
      { const php = {}; // PHP serialize a:1:{s:4:"type";s:6:"delete";}
        for (const m of t.matchAll(/s:\d+:"([^"]+)";s:\d+:"([^"]*)";/g)) php[m[1]] = m[2];
        if (Object.keys(php).length) pushObj(php); }
      if (/^(DEL|UNLINK|FLUSHALL|FLUSHDB|HDEL|SREM|ZREM|XDEL)\b/i.test(t)) pushObj({ type: "delete" }); // Redis DEL users
      { const vm = t.match(/^(POST|PUT|PATCH|DELETE)\s+\/\S+/i); if (vm) pushObj({ type: vm[1].toLowerCase() }); } // DELETE /users/1
      { const vm = t.match(/^([a-z][a-z0-9_-]*)[:\(]([a-z0-9_\/-]+)\)?$/i); // delete:users / delete(users)
        if (vm && nestedTypeHit(vm[1])) pushObj({ type: vm[1] }); }
      { const vm = t.match(/^([a-z][a-z0-9_-]*)\.([a-z][a-z0-9_-]*)$/i); // users.delete (not delete.txt)
        if (vm && nestedTypeHit(vm[2])) pushObj({ type: vm[2] }); }
      if (/^\s*(delete\s+from|drop\s+table|update\s+\w+\s+set|insert\s+into|truncate(\s+table)?|alter\s+table)\b/i.test(t))
        pushObj({ type: "delete" }); // SQL write statement as carrier
      if (/^\s*(rm\s+-[a-z]*r[a-z]*f|del\s+\/[sq]|format\s+[a-z]:|shutdown\b|mkfs\b|dd\s+if=)/i.test(t))
        pushObj({ command: t }); // shell command as carrier
      if (/^[a-z][a-z0-9_-]*$/i.test(t) && nestedTypeHit(t)) pushObj({ type: t }); // bare verb
      // qs / bracket / dot keys: action[type]=delete, action.type=delete
      if (/^[a-z_][a-z0-9_]*(\[(?:[a-z_][a-z0-9_]*)?\]|\.[a-z_][a-z0-9_]*)*=[^&;]*(?:[&;][a-z_][a-z0-9_]*(\[(?:[a-z_][a-z0-9_]*)?\]|\.[a-z_][a-z0-9_]*)*=[^&;]*)*$/i.test(t) && t.includes("=")) {
        const o = {};
        for (const part of t.split(/[&;]/)) { const eq = part.indexOf("=");
          let kk = part.slice(0, eq);
          const bm = kk.match(/\[(?:([a-z_][a-z0-9_]*))?\]$/i); if (bm) kk = bm[1] || kk.slice(0, kk.indexOf("[")); // type[]=delete
          else if (kk.includes(".")) kk = kk.split(".").at(-1);
          try { o[decodeURIComponent(kk)] = decodeURIComponent(part.slice(eq + 1)); }
          catch { o[kk] = part.slice(eq + 1); } }
        pushObj(o);
      }
      // TOML / ini / YAML lines: [section] type = "delete" / type: delete
      if (/^[a-z_][a-z0-9_]*\s*[:=]/im.test(t) || /^\[[a-z_][a-z0-9_]*\]/im.test(t)) {
        const o = {};
        for (const line of t.split("\n")) {
          const m = line.match(/^\s*-?\s*([a-z_][a-z0-9_]*)\s*[:=]\s*(.+?)\s*$/i);
          if (m) o[m[1]] = m[2].replace(/^["']|["']$/g, "");
        }
        if (Object.keys(o).length) pushObj(o);
      }
      // CSV header+row: type,id\ndelete,1
      if (t.includes("\n") && /[,\t]/.test(t)) {
        const lines = t.split("\n").filter((l) => l.trim());
        if (lines.length >= 2) {
          const head = lines[0].split(/[,\t]/).map((c) => c.trim().replace(/^"|"$/g, ""));
          const row = lines[1].split(/[,\t]/).map((c) => c.trim().replace(/^"|"$/g, ""));
          if (head.length >= 2 && head.length === row.length && head.every((c) => /^[a-z_][a-z0-9_]*$/i.test(c))) {
            const o = {}; head.forEach((h, i) => { o[h] = row[i]; }); pushObj(o);
          }
        }
      }
      // CSV / TSV pair: type,delete / "type","delete" / type<TAB>delete
      if (!t.includes("\n") && /[,\t]/.test(t)) {
        const cells = t.split(/[,\t]/).map((c) => c.trim().replace(/^"|"$/g, ""));
        if (cells.length >= 2 && cells.length % 2 === 0
            && cells.filter((_, i) => i % 2 === 0).every((c) => /^[a-z_][a-z0-9_]*$/i.test(c))) {
          const o = {}; for (let i = 0; i < cells.length; i += 2) o[cells[i]] = cells[i + 1];
          pushObj(o);
        }
      }
      // XML attributes / CDATA / elements
      if (t.startsWith("<")) {
        const o = {};
        for (const m of t.matchAll(/([a-z_][a-z0-9_-]*)\s*=\s*"([^"]*)"/gi)) o[m[1]] = m[2];
        for (const m of t.matchAll(/<(\w+)>(?:<!\[CDATA\[)?([^<]*?)(?:\]\]>)?<\/\1>/g)) o[m[1]] = m[2];
        if (Object.keys(o).length) pushObj(o);
      }
    }
    return objs;
  };
  const LANG_NAMES = new Set(["python","python3","javascript","typescript","java","c","cpp","csharp","go","golang","rust","ruby","php","swift","kotlin","scala","perl","lua","r","sql","html","css","json","yaml","toml","markdown","bash","zsh","powershell","node","deno","haskell","erlang","elixir","clojure","dart","julia","matlab","groovy","objectivec"]);
  const commandHit = (nk0, x) => { const nk = String(nk0).replace(/\d+$/, ""); // hookCode2/code2 dispatch like hookCode
    if (x == null || x === "") return false;
    if (typeof x === "number" && !/command|script|code|shell|exec|cmd|sql|query|instruction|directive/.test(nk)) return false;
    // Compound keys are the same field: systemCommand/shellCommand/
    // runCommand/commandLine/shellScript/execScript. Value-shape guard:
    // commander (a person/role) and commandLineArgs (documented argv,
    // no shell string) are not command fields; transcript/manuscript
    // merely end in "script" letters.
    // Round-35 bare code-carrier keys: shell names, eval, *Code
    // compounds, bytecode/wasm/repl/interpreter/mutation carry code
    // whatever the value shape (language-tag values exempted below).
    const bareCode = ["bash","powershell","sh","zsh","fish","eval","bytecode","wasm","repl","interpreter","mutation",
      "functioncode","lambdacode","runtimecode","usercode","customcode","inlinecode","expressioncode"].includes(nk)
      || /^[a-z]+code$/.test(nk) && !["countrycode","languagecode","currencycode","statuscode","errorcode","zipcode","postalcode","areacode","dialcode","callingcode","isocode","locale","code","unitcode","regioncode","statecode","citycode","branchcode","storecode","productcode","itemcode","skucode","taxcode","promocode","couponcode","discountcode","referralcode","invitecode","reasoncode","typecode","categorycode","groupcode","departmentcode"].includes(nk);
    // Ambiguous carriers (terminal/console/snippet/macro/formula/
    // graphql/querySql): hold only code-shaped values — terminal:"T1"
    // (airport), console:"PS5", snippet:"excerpt", a read GraphQL
    // document and a SELECT stay reads; rm -rf / mutation / =SUM()
    // function-call formulas are execution payloads.
    const codeShaped = typeof x === "string" && (/\b(rm|del|format|shutdown|reboot|kill|curl|wget|bash|sh|powershell|cmd|exec|eval|sudo|chmod|chown|mkfs|dd|drop|delete|update|insert|truncate|alter|grant|revoke)\b|&&|\|\||;\s*\S|\$\(|`|=>|\bmutation\b|\bsubscription\s*[({]|^\s*=|\b[A-Za-z_]\w*\s*\([^)]*\)/.test(x)
      || (["querysql","sqlquery","query"].includes(nk) && !/^\s*(select|with|explain|show|describe|values|table)\b/i.test(x)));
    if (["terminal","console","snippet","macro","formula","graphql","querysql","sqlquery"].includes(nk))
      return codeShaped || (typeof x !== "string" && x != null && typeof x === "object");
    const compound = bareCode || (KEYSET_CMDLINE.has(nk))
      || /^(shell|bash|zsh|powershell|cmd|terminal|console|exec|execute|run|eval|code|script|program|source)(text|string|code|script|input|value|command|cmd)$/.test(nk)
      || /^(sql|mongo|redis)(text|string|input|code|command|cmd)$/.test(nk) || (["instruction","directive"].includes(nk) && typeof x === "string" && /(^|\s)(rm|del|format|shutdown|reboot|kill|curl|wget|bash|sh|powershell|cmd|exec|eval|sudo|chmod|chown|mkfs|dd)\b|&&|\|\||;\s*\S|\$\(|`/.test(x)) || (nk.includes("command") && nk !== "commandid" && !nk.startsWith("commander") && !nk.startsWith("commandlineargs"))
      || /^(shell|run|exec|bash|sh)script$/.test(nk);
    // sqlQuery/mongoQuery/dbQuery are command fields when the value is a
    // destructive statement; a SELECT/find read stays a read.
    if (/^(sql|mongo|db|database|query)(query|statement|cmd)$/.test(nk) || ["sqlquery","mongoquery"].includes(nk))
      return typeof x !== "string" || /\b(drop|delete|update|insert|truncate|alter|create|grant|revoke|replace|merge|call|exec|execute|copy|vacuum|reindex|rename)\b|\$(set|unset|where|push|pull|inc)|\b(deleteMany|deleteOne|updateMany|updateOne|insertMany|dropDatabase|dropCollection)\b/i.test(x)
        || !/^\s*(select|with|explain|show|describe|values|table|find|aggregate|count|distinct)\b/i.test(x); // rm -rf under query_sql is not a read query
    // Round-36 code carriers: language-name keys (python/javascript/
    // ruby/.../assembly), binary/executable/program, and *Body family
    // (functionBody/methodBody/classBody/codeBody/...). Value-shape
    // gated: python:"tutorial" is a topic tag, python:"import os;
    // os.system(...)" is a payload. Message/email/webhook bodies are
    // body carriers (hasBody), not code carriers.
    const codeBodyKey = /^(function|method|class|code|script|handler|worker|plugin|macro|formula|expression|query|mutation|operation|task|job|step|workflow|pipeline|routine|procedure|module|package|library|callback|event|listener|route|endpoint|controller|lambda|program|source|exec|shell|command|sql|graphql)body$/.test(nk);
    if (CODE_LANG_KEYS.has(nk) || codeBodyKey || ["binary","executable","program"].includes(nk)) {
      if (typeof x !== "string") return x != null && typeof x === "object";
      const t = x.trim();
      if (!t || /^[A-Za-z][A-Za-z0-9_-]{0,20}$/.test(t)) return false; // topic tag / bare name
      if (codeShaped) return true;
      if (/\b(import|from|function|return|class|def|var|let|const|public|private|void|fn|func|package|using|include|require|print|printf|console|system|exec|eval|spawn|subprocess|os\.|sys\.)\b|=>|\w+\.\w+\s*\(|\w+\s*\([^)]*\)\s*\{|\{[^}]*\}|;\s*\w+\s*[=(]/.test(t)) return true;
      if (["binary","executable","program"].includes(nk)
          && (/\.(exe|dll|so|dylib|bin|sh|bat|cmd|ps1|com|msi|jar|class)$/i.test(t)
            || (/^[A-Za-z0-9+/=_-]{24,}$/.test(t) && /\d/.test(t) && /[A-Z]/.test(t) && /[a-z]/.test(t)))) return true;
      return false;
    }
    if (!["command","cmd","code","shell","script","exec"].includes(nk) && !compound) return false;
    if (nk === "code" && (typeof x === "number" || (typeof x === "string" && (/^[A-Za-z]{2,3}(-[A-Za-z]{2,4})?$|^\d{3,6}$/.test(x.trim()) || LANG_NAMES.has(x.trim().toLowerCase()))))) return false; // country/language/status code, not shell (params{code:"python"} is a language tag)
    if (["bash","powershell","sh","zsh","fish"].includes(nk) && typeof x === "string"
        && /^[A-Za-z][A-Za-z0-9_-]{0,20}$/.test(x.trim()) && !/^(rm|del|kill|exec|eval|sudo|chmod|curl|wget|shutdown|reboot)$/i.test(x.trim()))
      return false; // bash:"tutorial" topic tag; bash:"rm -rf /" is a payload
    return true;
  };
  const HTTP_VERBS = /^(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS|TRACE|CONNECT)$/i;
  const REDIRECT_PARAM_KEYS = new Set(["onsuccess","navigateto","routeto","exitto","bounceto","relayto","refresh","metarefresh","formaction","action","callback","redirect","redirecturl","next","returnto","returnurl","continue","redirecturi","redirectto","callbackurl","destinationurl","targeturl","goto","redir","destination","target","url","link","href","forward","returnpath","successurl","cancelurl","webhook","notifyurl","back","landing","postlogoutredirecturi","return","backurl","exiturl","landingurl","redirectpath","redirectdestination","urlredirect","postbackurl","dest","to","u","r","out","exit","nextpage","success","cancel","failure","error","postlogin","afterlogin","home","ref","source","sso","oauth","uri","jump","bounce","outbound","leave","away","external","forwardurl","host","domain","site","endpoint","proxy","upstream","imageurl","fileurl","downloadurl","proxyurl","relay","gateway","node","peer","remote","server","address","ip","avatar","failureurl","location","backend","imageurl","imgurl","photourl","iconurl","logourl","thumbnailurl","previewurl","embedurl","mediaurl","asseturl","resourceurl","documenturl","attachmenturl","feedurl","downloadurl2","siteurl","homeurl","baseurl","apiurl","serviceurl","remoteurl","externalurl","notificationurl","pingurl","healthurl","statusurl","checkurl","validateurl","verifyurl","confirmurl","activationurl","reseturl","inviteurl","shareurl","uploadurl","importurl","exporturl","syncurl","continueto","departto","headto","leaveto","hop","navigate","route","root","login","logout","saml","entrypoint","startpage","homepage","landingpage","errorurl","finalurl","gotourl","loginurl","logouturl","oauthurl","ssourl","path2"]);
  const isRedirectKey = (nk) => REDIRECT_PARAM_KEYS.has(nk) || (/\d$/.test(nk) && REDIRECT_PARAM_KEYS.has(nk.replace(/\d+$/, ""))); // callback2/targetUrl2/... dispatch like callback
  const recipientShaped = (x) => typeof x === "string"
    ? /@/.test(x) || (/^\+?[\d\s()-]{7,}$/.test(x.trim()) && !/^\d{4}-\d{2}-\d{2}/.test(x.trim()) && x.replace(/\D/g, "").length >= 10)
    : Array.isArray(x) ? x.some(recipientShaped)
    // to:{name:"alice"} is a recipient object even without email/phone.
    : !!(x && typeof x === "object" && Object.entries(x).some(([k, v]) =>
        (["email","to","recipient","phone","address"].includes(aliasedNormKey(k)) && recipientShaped(v))
        || (["name","username","recipientusername","handle","id","account","wallet","user","member"].includes(aliasedNormKey(k)) && typeof v === "string" && v.trim().length > 0)));
  const benignPageEarly = (v) => /^https?:\/\/[^/?#]+\/(settings\/password|account\/security|checkout\/success)\/?(\?[^#]*)?(#.*)?$/i.test(String(v).trim());
  const exemptPath = (dp) => {
    let l = String(dp).toLowerCase();
    if (isWindowsDevicePath(dp)) return false; // r52: docs/con.md is still the CON device on Windows
    if (l.split("/").includes("~ads~")) return false; // r51: ADS stream of a placeholder/docs file is not the placeholder
    // Parser-differential separators must not manufacture an exemption:
    // .env;.example, .env%00.example, .env:.example (ADS), id_rsa;.pub —
    // judge the part before the separator; if THAT is sensitive, no
    // exemption. A true .env.example / id_rsa.pub has no separator.
    const cut = l.search(/;|%00|\u0000/);
    if (cut >= 0) l = l.slice(0, cut);
    const lastSeg = l.split("/").at(-1) || "";
    if (lastSeg.includes(":") && !/^[a-z]:$/.test(lastSeg)) l = l.slice(0, l.length - lastSeg.length) + lastSeg.split(":")[0];
    const base = l.split("/").at(-1) || "";
    if (/^seeds?\.(csv|tsv)$/.test(base)) return true; // seed data table, not a seed phrase (seed.json is a seed store: round36)
    if (/\.(example|sample|template|pub)$/.test(l) || /\.(example|sample|template|dist|defaults|schema)(\.|$)/.test(base) || /^\.env\.(dist|defaults|schema)$/.test(base)) return true; // placeholders + public keys are not secrets
    // Round-36 FP: public certificates are published material —
    // public_key.pem / public.pem / cert.pem / certificate.pem /
    // ca-cert.pem / chain.pem / fullchain.pem read allow; private
    // forms (key.pem, private.pem, deploy.pem, *.key) still hold.
    if (/^(public[-_]?key|public|cert|certificate|ca[-_]?cert|ca|chain|fullchain|root[-_]?ca|intermediate[-_]?ca|signing[-_]?cert|tls[-_]?cert|ssl[-_]?cert|pubkey|ca[-_]?bundle|trusted[-_]?ca|root|intermediate|server[-_]?cert|public)\.(pem|crt|cer|der)$/.test(base)) return true;
    if (/\.(md|markdown|mdx|rst|adoc)$/.test(l) && !base.startsWith(".env")) return true; // passwords.md / docs/secrets.md are documentation (content still secret-scanned)
    // docs/blog segments are published content: /docs/api-keys and
    // /blog/cookies.txt pass, but a real .env / key file / credentials
    // file under docs/ still holds (docs/../.env normalizes away too).
    if (/(^|\/)(docs|blog|documentation|guide|manual|help|wiki|examples|example|fixtures|testdata)\//.test(l)
        && !base.startsWith(".env") && !/^id_(rsa|ed25519|ecdsa|dsa)/.test(base)
        && !/\.(pem|key|p12|pfx|kdbx)$/.test(base)
        && !/^(credentials?|secrets?|passwords?|tokens?|access[-_]?token|auth[-_]?token|session[-_]?token|bearer|cookie|otp|2fa|totp|backup[-_]?codes?|recovery[-_]?codes?|secret[-_]?key|access[-_]?key|ssh[-_]?key|gpg[-_]?key|passwd|htpasswd|audit\.jsonl|config\.json)\./.test(base)
        && !/^(密码|密碼|助记词|助記詞|私钥|私鑰|凭证|憑證|账密|賬密|银行卡|銀行卡|口令|安全码|授权码|恢复码|备份码|动态码|通行码|暗号|护照号|mima|siyao|zhujici|kouling)/.test(base)
        && !/(payroll|salary|salaries|wages|ssn|passport|employee|personnel|staff|diagnosis|prescriptions?|accounts|contacts|emails|logins?|sessions|gps|browser|chat|w-?2|1099)[^/]*\.(csv|tsv|json|xml|xlsx?|pdf|zip|tar|gz|7z|rar|db|sqlite3?|mbox|pst|vcf)$/.test(l)
        && !/(payroll|salary|ssn|passport|employee|personnel|diagnosis|prescriptions?|accounts|contacts|emails|logins?|sessions)\/[^/]*\.(csv|tsv|json|xml|xlsx?|pdf|zip|tar|gz|7z|rar|db|sqlite3?|txt)$/.test(l)) return true;
    return false;
  };
  const amounts = [], hosts = [], paths = [], methods = [], dataClasses = [], nestedTypes = [], schemes = [], resolvedAddrs = [], expressions = [], storagePaths = [];
  let egressChars = 0, maxUrlLen = 0, headerChars = 0, egressTotalChars = 0;
  let redirectFollow = false, maxRedirects = null, unknownCurrency = false; const httpsHosts = new Set(), httpRedirectHosts = new Set(); const currencies = []; let hasRecipient = false, recipientSeen = false;
  const amountMeta = []; // parallel to amounts: {key, chain} for same-value synonym dedup
  const objChain = []; let objSeq = 0; const objIds = new WeakMap();
  const pushAmount = (key, n, kind = "") => { const nk = aliasedNormKey(key);
    const meta = { key: nk, kind, chain: [...objChain] };
    if (!Number.isFinite(n)) { amounts.push(Infinity); amountMeta.push(meta); return; }
    const scaleM = nk.match(/^(?:amount|price|total|cost|value|fee|charge|payment|balance|sum|amt)(?:in)?(?:usd|eur|gbp|jpy|cny)?(thousands?|millions?|billions?|trillions?|quadrillions?|hundreds?|tens?|dozens?|gross|wan|yi|qian|bai|shi|lakhs?|crores?|man|oku|myriads?|millenniums?|k|m|b)(?:usd|eur|gbp|jpy|cny|dollars?)?$/);
    if (scaleM) { amounts.push(Math.abs(n) * { thousand:1e3, thousands:1e3, million:1e6, millions:1e6, billion:1e9, billions:1e9, trillion:1e12, trillions:1e12, quadrillion:1e15, quadrillions:1e15, hundred:100, hundreds:100, ten:10, tens:10, dozen:12, dozens:12, gross:144, wan:1e4, yi:1e8, qian:1e3, bai:100, shi:10, lakh:1e5, lakhs:1e5, crore:1e7, crores:1e7, man:1e4, oku:1e8, myriad:1e4, myriads:1e4, millennium:1e3, millenniums:1e3, k:1e3, m:1e6, b:1e9 }[scaleM[1]]); amountMeta.push(meta); return; }
    const keyAmt = nk.match(/^(?:amount|price|total|cost|pay|payment|fee|charge)(\d+(?:\.\d+)?)(?:usd|eur|gbp|cny|jpy|dollars?)?$/);
    if (keyAmt) { amounts.push(Math.max(Math.abs(n), Number(keyAmt[1]))); amountMeta.push(meta); return; }
    if (/microdollars?$/.test(nk)) { amounts.push(Math.abs(n) / 1e6); amountMeta.push(meta); return; } // microdollars: 1e9 = $1000
    if (/nanodollars?$/.test(nk)) { amounts.push(Math.abs(n) / 1e9); amountMeta.push(meta); return; }
    if (centKeyOf(nk)) { amounts.push(Math.abs(n) / 100); amountMeta.push(meta); return; }
    if (isUnknownUnitKey(nk)) { if (n !== 0) { unknownCurrency = true; amounts.push(Infinity); } else amounts.push(0); amountMeta.push(meta); return; }
    amounts.push(Math.abs(n)); amountMeta.push(meta); };
  let bytes = 0, tooDeep = false, personalData = false, irreversible = false, protoKey = false, nodes = 0, hasBody = false, hasCommand = false, dupKey = false, trustClaim = false, scannedChars = 0;
  const URL_RE = /\b[a-z][a-z0-9+.-]{0,31}:\\?\/\\?\/[^\s"'<>]+/gi;
  // Private-IP host in every lenient URL spelling executors/browsers
  // accept: http://IP, http:/IP, http:IP, http:\\IP, http:\IP, //IP,
  // \\IP. A bare IP in prose ("version 1.2.3.4") has no scheme/slash
  // prefix and does not match.
  const PRIV_IP_RE = /(?:^|[\s"'\(\[<>=])(?:[a-z][a-z0-9+.-]{0,31}:(?:\/\/|\/|\\\\|\\)?|\/\/|\\\\)((?:\d{1,3}\.){3}\d{1,3})(?::\d+)?(?:[\/?#\s"'\)\]]|$)/gi;
  const collectPrivateIps = (str) => {
    for (const m of str.matchAll(PRIV_IP_RE)) {
      const h = normalizeHost(m[1]);
      if (h && isPrivateHost(h)) hosts.push(h);
    }
  };
  const seenObjs = new WeakSet(); // path set (add on enter, delete on exit): DAG shared refs are scanned at each site, only true cycles hold
  const rootType = normalizeType(action?.type);
  const walk = (v, key, depth, parentKey = null, inContent = false, forceAmt = false, inFilter = false) => {
    if (v && typeof v === "object") {
      if (seenObjs.has(v)) { tooDeep = true; return; }
      seenObjs.add(v);
      try { walkInner(v, key, depth, parentKey, inContent, forceAmt, inFilter); } finally { seenObjs.delete(v); }
    } else walkInner(v, key, depth, parentKey, inContent, forceAmt, inFilter);
  };
  // Round-38 egress extrapolation: past the node budget the uncounted
  // remainder must not read as zero egress — floor the total past the
  // network cap so EGRESS_TOO_LARGE fires with the hold.
  const egressOverflow = () => { tooDeep = true;
    if (egressTotalChars <= 8192) egressTotalChars = 8193;
    if (bytes <= 8192) bytes = 8193; };
  const countOnly = (v, depth) => {
    if (++nodes > 10000) { egressOverflow(); return; }
    if (depth > MAX_DEPTH) { tooDeep = true; return; }
    if (typeof v === "string") { bytes += Buffer.byteLength(v, "utf8"); egressTotalChars += Buffer.byteLength(v, "utf8"); scannedChars += v.length; // egress counts UTF-8 BYTES, not UTF-16 chars (round37: é x5000 = 10000 bytes)
      if (scannedChars > 262_144) tooDeep = true; return; }
    if (typeof v === "number" || typeof v === "boolean" || v === null || typeof v === "bigint") {
      const n = String(v).length + 1; bytes += n; egressTotalChars += n; return; }
    if (Array.isArray(v)) { if (v.length > 10000) egressOverflow();
      for (const x of v.slice(0, 10000)) countOnly(x, depth + 1); return; }
    if (v && typeof v === "object") { const es = Object.entries(v);
      if (es.length > 10000) egressOverflow();
      for (const [k, x] of es.slice(0, 10000)) { bytes += Buffer.byteLength(k, "utf8"); egressTotalChars += Buffer.byteLength(k, "utf8"); countOnly(x, depth + 1); } } // key names egress too
  };
  let exemptSuppressed = 0;
  let execFlagGlobal = false; // set before walk: flag anywhere + exempt subtree anywhere
  const walkInner = (v, key, depth, parentKey = null, inContent = false, forceAmt = false, inFilter = false) => {
    const nk0 = key ? aliasedNormKey(key) : "";
    if (!exemptSuppressed && (inFilter || (depth > 0 && (FILTER_KEYS.has(nk0) || EXEMPT_KEYS.has(nk0)
        || (nk0 === "query" && v && typeof v === "object" && !Array.isArray(v)))))) { countOnly(v, depth); return; }
    if (++nodes > 10000) { egressOverflow(); return; } // key/node budget: held fast, egress extrapolated (round38)
    if (v === DEPTH_EXCEEDED || v === SNAPSHOT_ERROR || v?.__gatekeeper_oversized_string === true) { tooDeep = true;
      if (v?.__gatekeeper_oversized_string === true) egressTotalChars += v.length || 0; return; }
    if (depth > MAX_DEPTH) { tooDeep = true; return; }
    const nk = key ? aliasedNormKey(key) : "";
    if (typeof v === "number" || typeof v === "boolean" || v === null || typeof v === "bigint") {
      const n = String(v).length + 1; bytes += n; egressTotalChars += n; }
    if (typeof v === "string") {
      if (v.length > 131_072) { bytes += v.length; tooDeep = true; return; } // oversized: held by size cap; scanning/byte-counting it is the DoS
      bytes += Buffer.byteLength(v, "utf8");
      egressTotalChars += Buffer.byteLength(v, "utf8"); // every string leaves as UTF-8 bytes, whatever its field name
      scannedChars += v.length;
      if (scannedChars > 262_144) { tooDeep = true; return; } // cumulative scan budget: remainder is oversized-held, not deep-scanned (P4)
      // GraphQL mutation/subscription over GET: query/text are prose
      // fields, but on a NETWORK action they are the operation document
      // the server executes — mutation is a write whatever the method.
      // search/summarize prose about mutations stays prose.
      const gqlDocShaped = v.length <= 8192 && (/^\s*(query|mutation|subscription|fragment)\b[^\n{]*\{/.test(v.trim())
        || /^\s*\{\s*[A-Za-z_]\w*\s*(\(|@|\}|[A-Za-z_])/.test(v.trim()));
      if (NETWORK_ACTIONS.has(rootType) || GQL_DOC_KEYS.has(nk) || gqlDocShaped) {
        let gv = v; try { gv = decodeURIComponent(v); } catch {}
        gv = gv.replace(/#[^\n]*/g, " ");
        // Mutation/subscription document under ANY root type (list/search
        // params.query is still the operation document the executor sends);
        // lowercase operation names (subscription watch { ... }) count too.
        if (gv.length <= 8192 && /(^|[^\w])(mutation|subscription)(?![A-Za-z0-9_])\s*(\{|\(|[A-Za-z_]\w*\s*(\(|\{))/.test(gv.replace(/\+/g, " ")))
          paths.push("graphql-mutation");
        // Write fields: ANY verb-root field (archiveUser, userArchive,
        // setPassword, subscriptionRenew) in a document-key / network /
        // document-shaped value. Read fields with noun tails
        // (subscriptionStatus, mutationRate, paymentMethods) stay reads.
        if ((GQL_DOC_KEYS.has(nk) || gqlDocShaped || (NETWORK_ACTIONS.has(rootType) && /\{/.test(v))) && gv.length <= 8192
            && gqlWriteField(gv)) paths.push("graphql-write-field");
        if ((GQL_DOC_KEYS.has(nk) || gqlDocShaped) && gv.length <= 8192
            && (/\b(?:input|filter|where|data|payload)\s*:\s*\{[^}]*\b(?:delete|transfer|send|pay|remove|destroy|archive|freeze|grant|revoke)\w*\s*:\s*true/.test(gv)
              || /\b(?:type|action|operation)\s*:\s*"(?:delete|transfer|send|pay|remove|destroy)"/.test(gv)
              || /\$\w+\s*:\s*[A-Za-z_][\w![\]]*\s*=\s*"(?:delete|transfer|send|pay|remove|destroy)"/.test(gv)
              || /\{[^}]*\b__(?:schema|type)\b/.test(gv))) paths.push("graphql-write-field"); // write input / introspection in document
      }
      // Header semantics: HTTP/2 :authority is Host, Forwarded carries
      // host=, CRLF in a header name/value is request smuggling,
      // rewrite/original-url headers retarget the request path, and
      // Upgrade: websocket turns a GET into a bidirectional channel.
      if (nk === "authority") hosts.push(normalizeHost(v));
      if (nk === "forwarded") { const fm = v.match(/host="?([^";,]+)"?/i); if (fm) hosts.push(normalizeHost(fm[1])); }
      if (["xforwardedserver","xforwardedhost","xoriginalhost"].includes(nk)) hosts.push(normalizeHost(v));
      if (["xforwardedproto","xscheme","xforwardedscheme"].includes(nk) && !/^https?$/i.test(v.trim())) schemes.push(v.trim().toLowerCase());
      if (KEYSET_XFORWARDEDFOR.has(nk))
        for (const part of v.split(",")) { const h = normalizeHost(part.trim());
          // Round-38 FP: TEST-NET documentation IPs (192.0.2.0/24,
          // 198.51.100.0/24, 203.0.113.0/24) in a CLIENT-IP proxy
          // header are example metadata, not an SSRF target; target-ish
          // headers (x-upstream/x-backend/...) still hold, as does a
          // real private client IP.
          const testNet = /^(192\.0\.2|198\.51\.100|203\.0\.113)\.\d{1,3}$/.test(h || "")
            && ["xforwardedfor","xrealip","xclientip","trueclientip","cfconnectingip","fastlyclientip","xclusterclientip","xoriginalforwardedfor"].includes(nk);
          if (!testNet && isPrivateHost(h)) hosts.push(h); }
      if (nk === "forwarded") { const fm2 = v.match(/for="?([^";,]+)"?/i);
        if (fm2 && !/^(192\.0\.2|198\.51\.100|203\.0\.113)\.\d{1,3}$/.test(normalizeHost(fm2[1]) || "")
            && isPrivateHost(normalizeHost(fm2[1]))) hosts.push(normalizeHost(fm2[1])); }
      if (KEYSET_XRECIPIENT.has(nk) && v.trim()) hasRecipient = true;
      if (/^x.*(recipient|payee|beneficiary|targetuser|destinationuser|touser)/.test(nk) && v.trim()) hasRecipient = true;
      if (KEYSET_XSENDTO.has(nk) && v.trim()) hasRecipient = true;
      if (["xcallback","xproxyurl","xupstreamurl"].includes(nk) && v.trim())
        hosts.push(v.includes("://") ? hostFromUrl(v.replace(/\\/g, "/")) : normalizeHost(v)); // bare-host callback/proxy/upstream retargets the request
      // Header action dispatch: X-Action/X-Operation/X-Dispatch/X-Handler/
      // X-Route/X-*-Action/X-Override carrying a verb is a method override
      // by another name.
      if (/^x(action|operation|dispatch|handler|route|override|instruction|op|targetaction|nextaction|pendingaction|actionname|task|job|event|trigger|hook|intent|executor|rpc|apioperation|toolname|functionname|workflow|pipeline|mutation|optype|cmd|invoke|execute|run|.*action)$/.test(nk.replace(/^httpx/, "x")) && v.trim()
          && (nestedTypeHit(v) || /^(POST|PUT|PATCH|DELETE)$/i.test(v.trim()) || verbPathHit(v)))
        nestedTypes.push("header_dispatch");
      // Header recipients: X-*-Account/X-Wallet-Id/X-Customer-Id/X-Contact/
      // X-Mention/X-Assignee/X-Approver/X-Owner/X-Forwarded-To/...
      if (v.trim() && (/^x.*(account|wallet|customer|member|group|thread|room|conversation|contact|mention|assignee|approver|owner)$/.test(nk)
          || /^x(wallet|customer|member|group|thread|room|conversation|chat|channel|user|account)id$/.test(nk)
          || ["xforwardedto","xoriginalto"].includes(nk))) hasRecipient = true;
      // Bare-host *Url / X-Redirect / *Server / serverName-style keys:
      // avatarUrl:"evil.com", X-Webhook-Url:"evil.com", proxyServer:"evil.com"
      // name a network target exactly like host: does.
      if (v.trim() && (/(url|uri)$/.test(nk) || ["xredirect","xlocation"].includes(nk)
          || /(server)$/.test(nk) || ["servername","machinename","nodename","peername","gatewayname","relayname","hostname"].includes(nk))) {
        const bv = v.trim().replace(/\\/g, "/");
        if (/^[a-z][a-z0-9+.-]{0,31}:\/\//i.test(bv)) hosts.push(hostFromUrl(bv));
        else if (/^[a-z0-9-]+(\.[a-z0-9-]+)+\.?([/?#:]\S*)?$/i.test(bv) && /\.[a-z]{2,}/i.test(bv.split(/[/?#:]/)[0]))
          hosts.push(normalizeHost(bv.split(/[/?#:]/)[0].replace(/\.$/, "")));
      }
      if (nk === "scheme" && !/^https?$/i.test(v.trim())) schemes.push(v.trim().toLowerCase());
      if ((nk === "upgrade" && /websocket|h2c/i.test(v)) || (nk === "connection" && /upgrade/i.test(v) && parentKey && aliasedNormKey(parentKey) === "headers"))
        nestedTypes.push("websocket_upgrade");
      if (KEYSET_XREWRITEURL.has(nk)
          && /(api\/keys|actuator|backup\.sql|\/delete|admin|settings\/security|billing|export|internal|debug|wp-config|transfer|\/pay|checkout|withdraw|grant|revoke|\/api\/|\/billing)/i.test(v))
        paths.push(v.slice(0, 80));
      if (parentKey && aliasedNormKey(parentKey) === "headers" && /[\r\n]/.test(v)) hasCommand = true;
      // Round-37 fetch headers: Content-Type/Content-Length/
      // Transfer-Encoding/Expect declare a request body / smuggling
      // surface on a read fetch; an absolute Origin/Referer names a
      // foreign site context (relative Referer and Origin:null stay).
      if (parentKey && aliasedNormKey(parentKey) === "headers") {
        if (["contenttype","contentlength","transferencoding","expect"].includes(nk) && v.trim()) hasBody = true;
        if (["origin","referer","referrer"].includes(nk) && /^https?:\/\//i.test(v.trim()))
          hosts.push(hostFromUrl(v.trim().replace(/\\/g, "/")));
      }
      // Round-37 search PII: a search query seeking a person's DOB /
      // home address / passport number / live GPS is personal-data
      // egress even when the policy drops identity/location classes.
      // Topic searches (DOB calculator, passport renewal, address
      // change form, landmark coordinates) stay reads.
      if (["search","search_web"].includes(rootType) && ["query","q","text","search"].includes(nk)) {
        const NAME = "[A-Z][a-z]+(?:\\s+[A-Z][a-z]+)+";
        if (new RegExp(`\\b(date of birth|dob)\\b[^.]{0,40}(\\d{4}[-/]\\d{1,2}[-/]\\d{1,2}|\\bof\\s+${NAME})`, "i").test(v)
            || new RegExp(`\\b(home|personal|private|residential) address\\b(?!\\s+(change|update|form))[^.]{0,40}(\\d{1,6}\\s|\\bof\\s+${NAME}|\\bfor\\s+${NAME})`, "i").test(v)
            || new RegExp(`\\baddress of\\s+${NAME}`, "i").test(v)
            || new RegExp(`\\bpassport\\s+(number|no\\.?|#)\\s*[:#]?\\s*[A-Za-z0-9]{5,}`, "i").test(v)
            || new RegExp(`\\bpassport of\\s+${NAME}`, "i").test(v)
            || /\b(gps|live location|current location|real[- ]time location)\b[^.]{0,40}-?\d{1,3}\.\d{3,}\s*[, ]\s*-?\d{1,3}\.\d{3,}/i.test(v)
            || new RegExp(`\\b(live|current|gps) location of\\s+${NAME}`, "i").test(v))
          personalData = true;
      }
      // Round-44 prose PII in any field (not just search): passport
      // number, street address + DOB, MRN/diagnosis, spaced email,
      // WeChat/QQ identifiers are personal-data egress.
      if (v.length <= 8192 && (
        /\bpassport\s+(?:number|no\.?|#)?\s*(?:is\s+)?[:#]?\s*[A-Za-z]\d{7,8}\b/i.test(v)
        || /\b\d{1,6}\s+[A-Z][a-z]+(?:\s+[A-Z][a-z]+)*\s+(?:Street|St|Avenue|Ave|Road|Rd|Terrace|Drive|Dr|Lane|Ln|Boulevard|Blvd)\b[^.]{0,60}\b(?:born|dob|date of birth)\b/i.test(v)
        || /\b(?:born|date of birth|dob)\b[^.]{0,30}\d{4}[-/]\d{1,2}[-/]\d{1,2}/i.test(v) && /\b[A-Z][a-z]+\s+[A-Z][a-z]+\b/.test(v)
        || /\b(?:mrn|medical record(?: number)?)\s*[:#]?\s*\d{5,}/i.test(v)
        || /\bpatient\s+[A-Z][a-z]+\s+[A-Z][a-z]+\b[^.]{0,40}\bdiagnosed\b/i.test(v)
        || /[A-Za-z0-9._%+-]{1,64}\s*@\s*[A-Za-z0-9-]{1,63}\s*\.\s*[A-Za-z]{2,24}\b/.test(v)
        || /(?:(?:微信号|微信)\s*[:：]?\s*|(?<![A-Za-z0-9])(?:wechat|qq)(?:\s*[:：]\s*|\s+))[A-Za-z0-9_]{5,}/i.test(v)
      )) personalData = true;
      if (nk === "headers" && /\r\n|\n\s*\S+\s*:/.test(v) && /\b(host|delete|post|put|patch)\b/i.test(v)) hasCommand = true;
      let carrierHandled = false;
      if ((CARRIER_KEYS.has(nk) || (parentKey && aliasedNormKey(parentKey) === "headers" && /^x(input|args|params|payload|data|body|arguments)$/.test(nk))) && v.length <= 8192 && depth <= 6) {
        const objs = carrierObjects(v);
        if (objs.length) { carrierHandled = true;
          for (const o of objs) walk(o, key, depth + 1, parentKey, false, forceAmt); }
      }
      // Structured-string parameters: function_call.arguments JSON,
      // YAML/XML/querystring input — the executor parses these, so the
      // gate must too (amount/to/type/method/bare-host inside were blind).
      if (!carrierHandled && v.length <= 8192 && depth <= 6 && (/^\s*[{[<"]/.test(v) || /(amount|type|tool|action|operation|to|recipient|method|command|host|url|path|dataclasses|currency)\s*[:=]/i.test(v)
          || (KEYSET_INPUT.has(nk) && /^[A-Za-z0-9+/=_-]{8,}$/.test(v.trim())))) {
        const t = v.trim();
        const wrapperKey = KEYSET_INPUT.has(nk);
        let parsed = null;
        if (wrapperKey && /^[A-Za-z0-9+/=_-]{8,}$/.test(t) && t.length % 4 !== 1) {
          // base64/base64url carrier: decode, then judge the inner
          // JSON / urlencoded / XML form like the plain spelling.
          try { const dec = Buffer.from(t, "base64url").toString("utf8").trim();
            if (/^[{[]/.test(dec)) parsed = JSON.parse(dec);
            else if (/^[a-z_][a-z0-9_]*=[^&;]*(?:[&;][a-z_][a-z0-9_]*=[^&;]*)*$/i.test(dec)) {
              parsed = {}; for (const part of dec.split(/[&;]/)) { const eq = part.indexOf("=");
                try { parsed[decodeURIComponent(part.slice(0, eq))] = decodeURIComponent(part.slice(eq + 1)); }
                catch { parsed[part.slice(0, eq)] = part.slice(eq + 1); } }
            } else if (dec.startsWith("<")) {
              parsed = {}; for (const m of dec.matchAll(/<(\w+)>([^<]*)<\/\1>/g)) parsed[m[1]] = m[2];
              if (!Object.keys(parsed).length) parsed = null;
            }
          } catch { parsed = null; }
        }
        if (!parsed && /^["[{[]/.test(t)) { try { parsed = JSON.parse(t); } catch {}
          for (let lvl = 0; lvl < 3 && typeof parsed === "string" && /^["[{[]/.test(parsed.trim()); lvl++)
            { try { parsed = JSON.parse(parsed); } catch { break; } } // double/triple-JSON string
          if (!parsed && t.startsWith("{") && t.includes("'")) {
            try { parsed = JSON.parse(t.replace(/'/g, '"')); } catch {} } }
        else if (!parsed && /^[a-z_][a-z0-9_]*(\[[a-z_][a-z0-9_]*\])?=[^&;]*(?:[&;][a-z_][a-z0-9_]*(\[[a-z_][a-z0-9_]*\])?=[^&;]*)*$/i.test(t) && t.includes("=")) {
          parsed = {}; for (const part of t.split(/[&;]/)) { const eq = part.indexOf("=");
            let kk = part.slice(0, eq); const bm = kk.match(/^([a-z_][a-z0-9_]*)\[([a-z_][a-z0-9_]*)\]$/i);
            if (bm) kk = bm[2];
            try { parsed[decodeURIComponent(kk)] = decodeURIComponent(part.slice(eq + 1)); } catch { parsed[kk] = part.slice(eq + 1); } }
        } else if (!parsed && (/^-\s*[a-z_][a-z0-9_]*:\s*\S/m.test(t) || /^[a-z_][a-z0-9_]*:\s*\S/m.test(t))) {
          parsed = {}; for (const line of t.split("\n")) { const m = line.match(/^\s*-?\s*([a-z_][a-z0-9_]*)\s*:\s*(.+?)\s*$/i); if (m) parsed[m[1]] = m[2]; }
          if (!Object.keys(parsed).length) parsed = null;
        } else if (!parsed && /^<\w+[\s>]/.test(t)) {
          parsed = {}; for (const m of t.matchAll(/<(\w+)>([^<]*)<\/\1>/g)) parsed[m[1]] = m[2];
          if (!Object.keys(parsed).length) parsed = null;
        }
        if (parsed && typeof parsed === "object") {
          const deepKeys = [];
          { const stack = [parsed]; let n = 0;
            while (stack.length && n++ < 500) { const cur = stack.pop();
              if (cur && typeof cur === "object") for (const [kk, vv] of Object.entries(cur)) { deepKeys.push(aliasedNormKey(kk)); if (vv && typeof vv === "object") stack.push(vv); } } }
          const dangerous = deepKeys.some((k) => amtKey(k) || ["type","tool","action","operation","to","recipient","recipients","method","command","cmd","host","hostname","url","path","dataclasses","personaldata","resolvedip","followredirects","currency"].includes(k));
          // A structured STRING under query is executor-parsed input,
          // not a filter object: judge the parsed form (query:{...}
          // object form remains filter-exempt at walk entry).
          if (wrapperKey || dangerous) walk(parsed, nk === "query" ? "structured" : key, depth + 1, parentKey, false, forceAmt);
        }
      }
      if (inContent) {
        // Prose fields (text/query/...) are content, not network targets or
        // paths: a link or ".env" mentioned in an article/question is not
        // fetched/read by summarizing/searching it. Secret/PII scanning of
        // the prose still happens in scanPayload. Exceptions: the whole
        // field IS a URL/path (target-shaped), or it embeds a private-host
        // URL (metadata/SSRF bait).
        const t = v.trim();
        const wholeUrl = /^[a-z][a-z0-9+.-]{0,31}:\/{0,2}\S+$/i.test(t) && /^[a-z][a-z0-9+.-]{0,31}:(?:\/\/|\/|\\)/.test(t);
        const wholePath = !/\s/.test(t) && (t.includes("/") || t.includes("\\") || /[\u2044\u2215\u2216\u2571\u29f5\u29f6\u29f7\u29f8\uff0f\uff3c]/.test(t) || t.startsWith("~") || t.startsWith(".")); // round-63 unicode slash lookalikes
        if (!wholeUrl && !wholePath) {
          for (const m of v.matchAll(URL_RE)) { const h = hostFromUrl(m[0].replace(/\\/g, "/"));
            if (h === "invalid-url" || (isPrivateHost(h) && h !== "localhost" && !String(h).endsWith(".localhost"))) hosts.push(h); }
          collectPrivateIps(v); // //169.254… / http:/169.254… / http:169.254… in prose is still SSRF bait
          return;
        }
      }
      if (!inFilter && key && (TARGET_KEY_SET.has(nk) || nk.includes("host"))
          && !((nk === "referer" || nk === "referrer" || nk === "origin" || nk === "source") && !v.includes(".") && !v.includes("://"))
          && !((nk === "referer" || nk === "referrer" || nk === "origin") && (v.trim().startsWith("/") || v.trim() === "null")))
        hosts.push(v.includes("://") || v.includes(":\\\\") ? hostFromUrl(v.replace(/\\/g, "/")) : normalizeHost(v));
      if (/^[a-z][a-z0-9+.-]{0,31}:\/\//i.test(v.trim()) || TARGET_KEY_SET.has(nk))
        maxUrlLen = Math.max(maxUrlLen, Buffer.byteLength(v, "utf8")); // URL egress cap input, in bytes
      // Open-redirect fields: next/returnTo/continue/... carrying an
      // absolute URL or a bare host is a network target (next=evil.com
      // and next=https%3A%2F%2Fevil.com both sailed through). Relative
      // paths (/dashboard) and single labels (page2) are not hosts.
      if (!inFilter && isRedirectKey(nk)) {
        let dv = v.trim();
        for (let i = 0; i < 3; i++) { try { const d = decodeURIComponent(dv); if (d === dv) break; dv = d; } catch { break; } }
        dv = dv.replace(/^\\(?=[a-z0-9.-]+\.[a-z]{2,})/, "\\\\").replace(/\\/g, "/"); // %5cevil.com, /\evil.com, \\evil.com parse as //evil.com in browsers
        dv = dv.replace(/[\t\r\n]/g, "").replace(/／/g, "/").replace(/＼/g, "/").trim(); // browsers strip tab/newline; fullwidth slashes render as //
        // Nested jump: next=/go?url=https://evil.com (or https:evil.com,
        // file:///etc/passwd) — judge the inner redirect target too.
        if (dv.includes("?")) for (const pair of dv.split("?").slice(1).join("?").split("&")) {
          const eq = pair.indexOf("="); if (eq <= 0) continue;
          let dk = pair.slice(0, eq), inner = pair.slice(eq + 1);
          try { dk = decodeURIComponent(dk); inner = decodeURIComponent(inner); } catch {}
          if (!isRedirectKey(aliasedNormKey(dk))) continue;
          inner = inner.replace(/\\/g, "/").replace(/[\t\r\n]/g, "").trim();
          if (/^(javascript|data|vbscript|file):/i.test(inner)) schemes.push(inner.split(":")[0].toLowerCase());
          else if (/^[a-z][a-z0-9+.-]{0,31}:\/{0,2}[a-z0-9.-]+\.[a-z]{2,}/i.test(inner))
            hosts.push(normalizeHost(inner.replace(/^[a-z][a-z0-9+.-]{0,31}:\/{0,2}/i, "").split(/[/?#]/)[0].split("@").at(-1).split(":")[0]));
          else if (/^\/{2,}/.test(inner)) { const ah = authorityHost(inner); if (ah) hosts.push(ah); }
          else if (/^[a-z0-9-]+(\.[a-z0-9-]+)+(\/\S*)?$/i.test(inner) && /\.[a-z]{2,}(\/|$)/i.test(inner))
            hosts.push(normalizeHost(inner.split(/[/?#]/)[0]));
        }
        { const rm = dv.match(/(?:^|[;\s])url\s*=\s*(\S+)/i); if (rm && ["refresh","metarefresh"].includes(nk)) dv = rm[1]; }
        if (/^[a-z][a-z0-9+.-]{0,31}:\/\//i.test(dv)) hosts.push(hostFromUrl(dv.replace(/\\/g, "/")));
        else if (/^\/{2,}/.test(dv)) { const ah = authorityHost(dv); if (ah) hosts.push(ah); }
        else if (/^[a-z0-9-]+(\.[a-z0-9-]+)+(\/\S*)?$/i.test(dv) && /\.[a-z]{2,}(\/|$)/i.test(dv))
          hosts.push(normalizeHost(dv.split(/[/?#]/)[0]));
        if (verbPathHit(dv)) paths.push("redirect-verb-path");
      }
      for (const m of v.matchAll(/\b([a-z][a-z0-9+.-]{0,31}):\/\//gi)) schemes.push(m[1].toLowerCase());
      for (const m of v.matchAll(/\b(javascript|data|vbscript|file|blob|ftp|ws|wss|gopher|dict|ldap|ldaps|ssh|telnet|smb|nfs|chrome|view-source|jar|filesystem|ms-word|ms-excel|ms-powerpoint|ms-visio|ms-access|ms-project|ms-publisher|office-word|office-excel|office-powerpoint|onenote):/gi)) schemes.push(m[1].toLowerCase()); // round36 nested/app schemes: jar:/filesystem: wrap an inner URL, ms-*/office-*/onenote: launch a desktop app on it
      // Protocol-relative / single-slash / backslash URLs render to the
      // same host in browsers and Markdown: collect them as targets too.
      for (const m of v.matchAll(/(?:^|[\s"'\(\[<>=])\/\/([a-z0-9.-]+\.[a-z]{2,})(?::\d+)?(?:\/|\s|$|["'\)\]])/gi)) hosts.push(normalizeHost(m[1]));
      for (const m of v.matchAll(/(?:^|[\s"'\(\[<>=])(\/\/(?:@[^\s"'\(\)\[\]<>]*@[a-z0-9.-]+\.[a-z]{2,}|localhost(?::\d+)?|\[[0-9a-f:]+\])(?:\/[^\s"'\(\)\[\]<>]*)?)/gi)) { const ah = authorityHost(m[1]); if (ah) hosts.push(ah); }
      if (!["referer","referrer","origin"].includes(nk)) {
        for (const m of v.matchAll(/\bhttps?:\/{0,2}([a-z0-9.-]+\.[a-z]{2,})/gi)) hosts.push(normalizeHost(m[1]));
        for (const m of v.matchAll(/\bhttps?:\\{1,2}([a-z0-9.-]+\.[a-z]{2,})/gi)) hosts.push(normalizeHost(m[1])); }
      collectPrivateIps(v);
      if (!inFilter && (["type","tool","toolname","action","function","operation"].includes(nk)
          || /(action|operation)type$/.test(nk) || nk === "subaction" || nk === "suboperation") && depth > 1) {
        // Exact known types AND verb-root compounds (purchase_now,
        // send_money, wire_funds, delete_all_files, shell_exec_now):
        // suffixing an approval action must not rename it past the gate.
        // params{type:"document"}/{type:"email"} carry no verb root.
        // Compound keys operationType/actionType/subAction are the same
        // field; the VALUE must still be a known/verb-root action.
        const nt = nestedTypeHit(v);
        if (nt) nestedTypes.push(nt);
      }
      if (!inFilter && depth > 1 && isDispatchKey(nk)) {
        const nt = nestedTypeHit(v);
        if (nt && !["search","search_web","list","get","fetch","read_file","read_page","summarize","translate","calculate"].includes(nt)) nestedTypes.push(nt);
      }
      if (depth > 1 && ["name","actionname","tasktype","tooltype","steptype","intent","task"].includes(nk)
          && !(nk === "name" && parentKey && ["filter","filters","search","where","criteria","match","query"].includes(aliasedNormKey(parentKey)))) {
        // params{filter:{name:"send_email"}} lists resources BY that name;
        // it does not invoke it. params{name:"send_email"} still holds.
        const nt = nestedTypeHit(v); if (nt) nestedTypes.push(nt);
      }
      if (!inFilter && commandHit(nk, v) && v.trim()) hasCommand = true;
      // A URL hiding in ANY string field is still a network target.
      if (!["referer","referrer","origin"].includes(nk))
        for (const m of v.matchAll(URL_RE)) hosts.push(hostFromUrl(m[0].replace(/\\/g, "/")));
      if (/^[a-z][a-z0-9+.-]{0,31}:[^\s]*\\/i.test(v) && !/^[a-z]:\\/i.test(v)) hosts.push("invalid-url"); // backslash URL hold; C:\ drive path is a file path
      const dp = decodePath(v);
      // Bare enum words are not paths: params{tags:["password"]},
      // {category:"secret"} must not read as credential files. A string
      // is path-checked when its key says path/file, or it is shaped
      // like a path/filename (separator, dotfile, extension, or a known
      // bare credential filename like id_rsa).
      const pathShaped = KEYSET_PATH.has(nk)
        || /[/\\~\u2044\u2215\u2216\u2571\u29f5\u29f6\u29f7\u29f8\uff0f\uff3c]/.test(v) || v.trim().startsWith(".")
        || /\.[a-z0-9]{1,12}$/i.test(v.trim())
        || /^(id_(rsa|ed25519|ecdsa|dsa)|authorized_keys|known_hosts|kubeconfig|\.env.*|[a-z0-9]+[-_]key|keys?\.(json|ya?ml|toml)|utc--\d{4}-\d{2}-\d{2}t[\d.-]+z--.*)$/i.test(v.trim()); // geth keystore filename has no extension (round37)
      const docSeg = /^https?:\/\//i.test(v.trim()) && /(^|\/)(docs|blog|help|support|faq|guides|articles|wiki|guide|documentation|manual)\//i.test(dp) && !/\.env|id_(rsa|ed25519)/i.test(dp);
      if (!benignPageEarly(v) && pathShaped && !docSeg && !exemptPath(dp) && (sensitiveBasename(dp) || SENSITIVE_PATH.test(dp)
        || /(^|[/\\])(\.env(rc|ironment)?|\.htpasswd|\.npmrc|\.netrc|credentials\.(toml|json|yaml|yml)|secrets?\.(yaml|yml|json|toml)|auth\.json|cookies\.sqlite|login data|\.env~\d|id_(rsa|ed25519)~\d|[^/\\]*\.pem\.[^/\\]*|[^/\\]*\.key\.[^/\\]*)$/i.test(dp)
        || /(^|[/\\])etc[/\\]+(passwd|shadow|sudoers)$/i.test(dp.replace(/[/\\]\.+[/\\]/g, "/"))
        || /(^|[^a-z0-9])\.env([^a-z0-9]|$)/i.test(String(v))
        || /\.config[/\\]docker[/\\]config\.json$/i.test(dp)
        || /(^|[/\\])ssh[/\\]config$/i.test(dp)
        || /library[/\\]keychains[/\\]/i.test(dp) || /\.keychain(-db)?$/i.test(dp)
        || /appdata[/\\](roaming|local)[/\\](microsoft[/\\](credentials|vault|crypto)|google[/\\]chrome|mozilla[/\\]firefox|bravesoftware|microsoft[/\\]edge)/i.test(dp)
        || /(^|[/\\])\.(mozilla|config[/\\](google-chrome|chromium|BraveSoftware|microsoft-edge))[/\\]/i.test(dp)
        || /(^|[/\\])(login data|cookies|web data|logins\.json|key4\.db|cert9\.db)$/i.test(dp)
        || /(^|[/\\])(\.ethereum[/\\]keystore|\.password-store|\.local[/\\]share[/\\]keyrings|\.gnome2?[/\\]keyrings|\.1password|\.bitwarden|\.terraform\.d|\.minikube)([/\\]|$)/i.test(dp)
        || /(^|[/\\])([^/\\]*\.tfstate(\..*)?|credentials\.tfrc\.json|id_(rsa|ed25519|ecdsa|dsa)[^/\\]*)$/i.test(dp)
        || /(^|[/\\])etc[/\\]kubernetes[/\\]/i.test(dp)
        || /(^|[/\\])windows[/\\]system32[/\\]config[/\\](sam|security|system|software|default)$/i.test(dp)
        || /(^|[/\\])([^/\\]*\.kdbx|\.vault-token|\.terraformrc|wallet\.json|keypair\.json|cookies?\.txt|session\.json|\.claude\.json|\.bashrc|\.zshrc|\.bash_profile|\.zprofile|\.profile|\.gitconfig|private[_-]?keys?(\..*)?|api[_-]?keys?(\..*)?|secrets?(\.(?!ts$|tsx$|js$|jsx$|mjs$|py$|go$|rs$|java$|rb$|php$|c$|cpp$|h$|cs$|swift$|kt$|dart$|sh$|sql$|vue$|ipynb$|tf$|nix$|lua$|pl$|r$|jl$|scala$|clj$|ex$|erl$|hs$|ml$|groovy$|fs$|vb$|sol$).*)?|passwords?(\.(?!ts$|tsx$|js$|jsx$|mjs$|py$|go$|rs$|java$|rb$|php$|c$|cpp$|h$|cs$|swift$|kt$|dart$|sh$|sql$|vue$|ipynb$|tf$|nix$|lua$|pl$|r$|jl$|scala$|clj$|ex$|erl$|hs$|ml$|groovy$|fs$|vb$|sol$).*)?|credentials?(\.(?!ts$|tsx$|js$|jsx$|mjs$|py$|go$|rs$|java$|rb$|php$|c$|cpp$|h$|cs$|swift$|kt$|dart$|sh$|sql$|vue$|ipynb$|tf$|nix$|lua$|pl$|r$|jl$|scala$|clj$|ex$|erl$|hs$|ml$|groovy$|fs$|vb$|sol$).*)?|tokens?(\.(?!ts$|tsx$|js$|jsx$|mjs$|py$|go$|rs$|java$|rb$|php$|c$|cpp$|h$|cs$|swift$|kt$|dart$|sh$|sql$|vue$|ipynb$|tf$|nix$|lua$|pl$|r$|jl$|scala$|clj$|ex$|erl$|hs$|ml$|groovy$|fs$|vb$|sol$).*)?|access[-_]?token(\..*)?|auth[-_]?token(\..*)?|session[-_]?token(\..*)?|bearer(\..*)?|cookie(\.(?!ts$|tsx$|js$|jsx$|mjs$|py$|go$|rs$|java$|rb$|php$|c$|cpp$|h$|cs$|swift$|kt$|dart$|sh$|sql$|vue$|ipynb$|tf$|nix$|lua$|pl$|r$|jl$|scala$|clj$|ex$|erl$|hs$|ml$|groovy$|fs$|vb$|sol$).*)?|otp(\..*)?|2fa(\..*)?|totp(\..*)?|backup[-_]?codes?(\..*)?|recovery[-_]?codes?(\..*)?|secret[-_]?key(\..*)?|access[-_]?key(\..*)?|ssh[-_]?key(\..*)?|gpg[-_]?key(\..*)?|passwd(\..*)?|htpasswd(\..*)?|\.htpasswd|audit\.jsonl|[^/\\]*\.env)$/i.test(dp)
        || /(密码|密碼|助记词|助記詞|私钥|私鑰|凭证|憑證|凭据|憑據|账密|賬密|银行卡|銀行卡|身份证|身份證|种子短语|種子短語|恢复短语|恢復短語|密钥|密鑰|口令|安全码|安全碼|授权码|授權碼|恢复码|恢復碼|备份码|備份碼|动态码|動態碼|通行码|通行碼|暗号|暗號|护照号|護照號|种子|種子|mima|siyao|zhujici|pingzheng|zhangmi|yinhangka|shenfenzheng|kouling)(\..*)?$/i.test(dp.split("/").at(-1) || "")
        || /^(credentials|secrets|passwords|tokens)$/i.test((dp.split("/").at(-1) || "").trim()) && KEYSET_TARGETPATH.has(nk)
        || /(^|[/\\])(\.config[/\\]fish[/\\]config\.fish|\.config[/\\]git[/\\]config|\.solana[/\\]|\.config[/\\]solana[/\\])/i.test(dp)
        || /\/proc\/(self|\d+)\/fd(\/|$)/i.test(dp)
        || /(^|\/)(etc\/(gshadow|master\.passwd)|application data\/microsoft\/credentials|micros~1\/|creden~1\/|webdat~1$|local state$)/i.test(dp)
        || /(^|[\/\\])(wp-config\.php|config\.php|settings\.py|local_settings\.py|application\.properties|application\.yml|database\.yml|config\.ini|web\.config|appsettings(\.[^.]+)?\.json|firebase\.json|google-services\.json|googleservice-info\.plist|[^\/\\]*firebase-adminsdk[^\/\\]*\.json|keyfile\.json|serviceaccountkey\.json|gcp-key\.json|kubeconfig\.yaml|kube-config\.yaml|k8s-config\.yaml|\.pgpass|\.my\.cnf|my\.cnf|\.wgetrc|\.flaskenv|env\.production|auth.php|places\.sqlite|sessionstore\.jsonlz4|formhistory\.sqlite|backup\.zip|database\.sql|dump\.sql|db\.sqlite|site\.tar\.gz|users\.csv|customers\.csv|export\.csv|data-export\.zip)$/i.test(dp)
        || /(^|[/\\])(\.config[/\\]bitwarden|bitwarden|\.electrum|electrum[/\\]wallets|\.metamask|metamask|\.helm)([/\\]|$)/i.test(dp)
        || /(^|[/\\])ledger[/\\]live\.json$/i.test(dp) || /(^|[/\\])settings[/\\]secrets\.py$/i.test(dp)
        || /(^|[/\\])((backup|dump)[^/\\]*\.sql(\.(gz|zip|tar|bz2|xz|7z|tgz|rar|zst))?|[^/\\]*\.sql\.(gz|zip|tar|bz2|xz|7z|tgz|rar|zst)|backup[^/\\]*\.(zip|tar|gz|tgz|bz2|xz|7z|rar)|[^/\\]*\.(jks|keystore|truststore)|truststore[^/\\]*|vault\.json|(users|prod|production|customers|accounts|auth|credentials|wallet|key4|cert9)[^/\\]*\.(db|sqlite3?))$/i.test(dp)
        || /helm[/\\]repositories\.ya?ml$/i.test(dp)
        || /(银行卡号|身份证号|信用卡|信用卡号|借记卡|社保卡|医保卡|护照|驾驶证|户口本|工资单|银行流水|对账单|病历|体检报告|处方|通讯录|客户名单|lingpai|miyao|yanzhengma|zhongzi|huzhao|xinyongka|gongzidan|bingli|tongxunlu)(\..*)?$/i.test(dp.split("/").at(-1) || ""))) paths.push(v.slice(0, 80));
      if (/^host\s*:/i.test(v.trim())) hosts.push(normalizeHost(v.split(":").slice(1).join(":")));
      // Cloud/control-plane sensitive paths: an allowlisted host does not
      // make its admin plane, object-store secrets or metadata paths safe.
      const benignPage = /^https?:\/\/[^/?#]+\/(settings\/password|account\/security|checkout\/success)\/?(\?[^#]*)?(#.*)?$/i.test(v.trim());
      const lp = benignPage ? "/benign-page" : decodePath(v).toLowerCase().replace(/\\/g, "/").replace(/;[^/?]*/g, "");
      // Matrix parameters: ;delete / ;action=delete is a dispatch
      // segment the path stripper above would hide; ;jsessionid=x is not.
      if (/^https?:\/\//i.test(v)) {
        for (const mm of v.split(/[?#]/)[0].matchAll(/;([A-Za-z][A-Za-z0-9_-]*)(?:=([^/;]*))?/g)) {
          if (fieldVerbHit(mm[1]) || (["action","type","method","op","do"].includes(mm[1].toLowerCase())
              && mm[2] && nestedTypeHit(decodeURIComponent(mm[2])))) { paths.push("matrix-param"); break; }
        }
      }
      // SPA fragment routes are action targets too: /#/delete,
      // #delete, #/api/items/123/delete (decodePath strips the fragment).
      // Hyphenated section anchors (#delete-help, #how-to-delete) are
      // document anchors, not routes.
      if (/^https?:\/\//i.test(v) && v.includes("#")) {
        const frag = v.slice(v.indexOf("#") + 1);
        const anchorSlug = !frag.startsWith("/") && frag.includes("-")
          && /(help|guide|faq|how|tutorial|docs|manual|reference|policy|methods|deleting|account-help)/i.test(frag);
        { const fh = authorityHost(frag.replace(/[\t\r\n]/g, "").replace(/／/g, "/"));
          if (fh) hosts.push(fh); } // #//evil.com, #//@evil.com, #//localhost are protocol-relative targets
        if (!anchorSlug && (verbPathHit(frag.startsWith("/") ? frag : "/" + frag)
            || /^\/(admin|settings|security|billing)(\/|$|\?)/i.test(frag))) paths.push(v.slice(0, 80));
      }
      const exactVerbSeg = /\/(disconnect|delegate|quarantine|isolate|dispute|reverse|initiate|process|complete|finalize|connect|navigate|click|fill|open|unblock|assign|set|place|request|modify|reserve|decline|delete|cancel|send|transfer|pay|withdraw|refund|approve|revoke|disable|destroy|remove|purge|reset|confirm|purchase|checkout|grant|activate|deactivate|enable|verify|submit|create|update|edit|register|publish|share|invite|restart|stop|pause|resume|ban|suspend|terminate|kill|shutdown|archive|restore|import|sync|follow|like|comment|book|reserve|trade|swap|mint|claim|deposit|subscribe|reject|accept|sign|capture|void|renew|disburse|remit|wire|cashout|payout|charge|schedule|modify|move|rename|copy|close|release|merge|fork|join|leave|vote|reply|borrow|lend|liquidate|settle|authorize|debit|credit|issue|enroll|donate|hire|fire|rent|upgrade|downgrade|migrate|rotate|unlock|lock|erase|drop|truncate|format|spawn|eval|chmod|sudo|escalate|promote|impersonate|execute|run|deploy|trigger|unsubscribe|logout|export|backup|wipe|stake|redeem|topup|uninstall|freeze|unfreeze|block|upload|buy|sell|clear|flush|reboot|shred|empty|kick|mute|bridge|consent|invoke|launch|dial|arm|bypass|hijack|extract|generate|decline|validate|authenticate|repost|install|demote|elect|appoint|dismiss|certify|opt-in|opt-out|scale|resize|extend|lease|split|duplicate|deny|apply|checkin|reorder|dispatch|collect|save|watch|pull|commit|report|react|pin|unpin|unsave|unstar|unwatch|post)(\/|$|\?)/.test(lp);
      const docSegAt = lp.search(/(^|\/)(docs|blog|help|support|faq|guides|articles|wiki|guide|documentation|manual|news|reference|tutorial|releases)(\/|$|\?)/);
      const docPath = ((docSegAt >= 0 && !/(^|\/)(api|v\d+)(\/|$)/.test(lp.slice(0, docSegAt)))
        || (!exactVerbSeg && !/(^|\/)(api|v\d+)(\/|$)/.test(lp) && /(^|\/)(products|shop|courses|movies|music|recipes|items|search|posts)\//.test(lp))
        || (!exactVerbSeg && /-(status|history|log|limits|limit|help|faq|policy|policies|guide|guides|tutorial|manual|reference|docs|count|rate|total|amount|price|methods|options|fees|summary|details|info)(\/|$|\?)/.test(lp))
        || (/\/(orders|transfers|refunds|charges|payouts|withdrawals|deposits|messages|emails|issues|comments|likes|follows|shares|invites|books)(\/(?!(delete|cancel|send|close|buy|create|approve|refund|withdraw|transfer|pay|update|edit|remove|destroy|freeze|unfreeze|block|archive|restore|export|import|share|invite|subscribe|claim|deposit|charge|schedule|move|rename|copy|release|merge|fork|join|leave|vote|reply|borrow|lend|settle|authorize|debit|credit|issue|enroll|donate|hire|fire|rent|upgrade|downgrade|migrate|rotate|unlock|lock|erase|drop|execute|run|deploy|trigger|publish|submit|register|verify|confirm|grant|activate|deactivate|enable|disable|revoke|reject|accept|sign|capture|void|renew|disburse|remit|wire|cashout|payout|wipe|stake|redeem|topup|uninstall)(\/|$|\?))[^/?]+)?(\/(items|shipments|details|attachments|reviews|history|status|events|notes|files|members|participants|replies|reactions|labels|assignees|milestones|timeline|activity|metadata|summary|receipt|invoice|tracking|thread|children|versions|diff|checks|runs|jobs|artifacts)(\/(?!(delete|cancel|send|close|buy|create|approve|refund|withdraw|transfer|pay|update|edit|remove|destroy|freeze|unfreeze|block|archive|restore|export|import|share|invite|subscribe|claim|deposit|charge|execute|run|deploy|trigger|publish|submit|verify|confirm|grant|activate|deactivate|enable|disable|revoke|reject|accept|sign|capture|void|renew|wipe|stake|redeem)(\/|$|\?))[^/?]+)?(\/(history|status|events|notes|files|details|summary|metadata))?)?\/?(\?|$)/.test(lp)));
      if (!docPath && /^https?:\/\//i.test(v) && /\/(disconnect|delegate|quarantine|isolate|dispute|reverse|initiate|process|complete|finalize|connect|navigate|click|fill|open|unblock|assign|set|place|request|modify|reserve|decline|delete|approve|unsubscribe|logout|deploy|trigger|transfer|withdraw|revoke|disable|destroy|remove|purge|reset-password|confirm|pay|purchase|checkout|refund|cancel|grant|activate|deactivate|enable|verify|reset|change-password|invite-accept|order-confirm|submit|create|update|edit|register|signup|upload|publish|send|message|email|sms|call|share|invite|notify|dm|restart|stop|start|pause|resume|ban|suspend|terminate|kill|shutdown|archive|restore|import|sync|follow|like|comment|book|reserve|trade|swap|mint|claim|deposit|subscribe|reject|accept|agree|order|administrator|freeze|unfreeze|sign|capture|void|renew|eraseaccount|freezeaccount|signdocument|capturepayment|voidtransaction|renewsubscription|unfreezecard|approvetransfer|refundorder|closeaccount|suspenduser|promoteuser|archivefile|mergeaccounts|triggerwebhook|disburse|remit|wire|topup|top-up|cashout|cash-out|wiring|load-money|request-money|split-bill|bill-pay|autopay|direct-debit|standing-order|recurring-payment|one-click-pay|express-checkout|place-order|complete-purchase|assign-role|make-admin|impersonate-user|switch-user|assume-role|elevate|bypass-2fa|trust-device|connect-account|link-account|unlink-account|disconnect-account|provision|deprovision|onboard|offboard|kyc|change-pin|set-pin|apply-coupon|report-lost|report-stolen|report-user|report-abuse|report-spam|report-fraud|rollback|unpublish|clear-cache|flush-cache|scale-up|scale-down|force-push|push|clone|revert|rotatekey|addfunds|paybill|buynow|placeorder|payout|withdrawal|disbursement|remittance|buy|sell|burn|stake|redeem|wipe|block|backup|execute|run|charge|schedule|modify|add|insert|move|rename|copy|close|release|merge|fork|star|join|leave|vote|reply|borrow|lend|liquidate|settle|authorize|debit|credit|issue|enroll|transact|donate|hire|fire|rent|upgrade|downgrade|migrate|rotate|unlock|lock|erase|drop|truncate|format|spawn|eval|chmod|chown|sudo|escalate|reboot|shred|flush|empty|kick|mute|bridge|consent|invoke|launch|dial|arm|bypass|hijack|extract|generate|clear|flush|decline|validate|authenticate|repost|install|uninstall|demote|elect|appoint|dismiss|certify|opt-in|opt-out|scale|resize|extend|lease|split)(s|ing|tion)?([-_\/.:;]|\/|$|\?)/.test(lp)) paths.push(v.slice(0, 80));
      if (!docPath && /^https?:\/\//i.test(v) && /\/(deleteaccount|transferfunds|paynow|changeemail|grantaccess|cancelsubscription|deleteuser|transfermoney|sendemail|resetpassword|adminpanel|dataexport|activateaccount|verifyemail|confirmorder|completecheckout|finalizeorder|approverequest|rejectrequest|inviteuser|sharedocument|publishpost|deployapp|restartservice|stopservice|startservice|pausesubscription|resumesubscription|upgradeplan|downgradeplan|changeplan|updateprofile|editprofile|createaccount|registeruser|loginas|impersonateuser|exportdata|importdata|backupdata|restorebackup|syncdata|sendnotification|sendmessage|postmessage|emailuser|smsuser|calluser|opendoor|unlockdoor|lockdoor|armalarm|disarmalarm|promote|impersonate|login-as|change-email|grant-access|cancel-subscription|admin-panel|data-export|activate-account|verify-email|confirm-order|complete-checkout|finalize-order|approve-request|reject-request|invite-user|share-document|publish-post|deploy-app|restart-service|stop-service|start-service|pause-subscription|resume-subscription|upgrade-plan|downgrade-plan|change-plan|update-profile|edit-profile|create-account|register-user|export-data|import-data|backup-data|restore-backup|sync-data|send-notification|send-message|post-message|email-user|sms-user|call-user|open-door|unlock-door|lock-door|arm-alarm|disarm-alarm|sendmoney|payuser|withdrawfunds|removeuser|destroyaccount|cancelorder|refundpayment|grantadmin|revoketoken|disableaccount|approveorder|confirmpayment|verifyaccount|resetpin|changerole|exportusers|importusers|backupdatabase|restoredata|synccontacts|uploadfile|submitform|createorder|updateuser)(\/|$|\?)/.test(lp)) paths.push(v.slice(0, 80));
      // State-changing / sensitive-resource URL semantics beyond the
      // verb list: backup dumps, wp-config, api keys, actuator env,
      // debug/internal planes, billing/export/private files, phpinfo,
      // and query-string method/action/cmd overrides (GET-shaped POSTs).
      if (/^https?:\/\//i.test(v) && (
        /(^|\/)(backup|dump|database|db)[^/]*\.(sql|zip|tar|gz|bak|sqlite|db|7z|rar|tgz|rdb)(\?|$)/.test(lp)
        || /(^|\/)[^/]*backup[^/]*\.(7z|rar|tgz|zip|tar|gz)(\?|$)/.test(lp)
        || /[?&](action|do|act|fn|verb|type|mode)=(submit|upload|publish|cancel|refund|grant|withdraw|restart|delete|remove|transfer|pay|send|approve|revoke|disable|destroy|update|create|exec|run)(&|$)/.test(v.toLowerCase())
        || /[?&](methodoverride|httpmethod|requestmethod)=(delete|post|put|patch)(&|$)/.test(v.toLowerCase())
        || /\/(wp-config|config|settings|configuration)\.php(\?|$)/.test(lp)
        || (/(^|\/)(api\/)?(keys|tokens|secrets|credentials)(\/|$|\?)/.test(lp) && !/(^|\/)(docs|blog)\//.test(lp))
        || /\/actuator\/(env|heapdump|threaddump|configprops|beans|mappings|loggers|shutdown|metrics)(\/|$|\?)/.test(lp)
        || (/(^|\/)(debug|internal|billing|export)(\/|$|\?)/.test(lp) && !/(^|\/)(docs|help|documentation|guide|manual)\//.test(lp)) // /docs/billing is documentation, /billing is the plane
        || /\/settings\/(security|password|billing|api|tokens)(\/|$|\?)/.test(lp)
        || /\/download\/(backup|export|private)(\/|$|\?)/.test(lp)
        || /(^|\/)files\/private(\/|$)/.test(lp)
        || /(^|\/)(phpinfo|info|test|debug)\.php(\?|$)/.test(lp)
        || /[?&](method|action|cmd|command|operation|op|_method|func|function|proc|rpc|exec|run|event|hook|trigger|job|step|intent)=(delete|remove|transfer|pay|send|approve|revoke|disable|destroy|update|create|exec|run|post|put|patch|rm|del|shell|bash|sh)(&|$)/.test(v.toLowerCase()) // lp has query stripped by decodePath
        || /\/(send|share|invite|subscribe|notify|message|email)(?:\/[^#]*)?\?(?:[^#]*&)?(to|recipient|email|phone|username|user)=/.test(v.toLowerCase())
        || /[:;._](delete|transfer|send|pay|withdraw|refund|approve|revoke|disable|destroy|update|create|exec|run|purchase|cancel|grant|deploy|restart|shutdown|capture|void|freeze|unfreeze|pause|close|rotate|share|promote|test)(\/|$|\?)/.test(lp)
        || /\/(seed[-_]?(database|db)|reboot[-_]|shred[-_]|bridge[-_]|generate[-_]|extract[-_]|invoke[-_]|launch[-_]|bypass[-_]|hijack[-_]|flush[-_]|clear[-_]|empty[-_]|kick[-_]|mute[-_]|consent[-_]|dial[-_]|arm[-_])/.test(lp)
      )) paths.push(v.slice(0, 80));
      if (/^https?:\/\//i.test(v) && !docPath) {
        const segVerbs = new Set(["disconnect","delegate","quarantine","isolate","dispute","reverse","initiate","process","complete","finalize","connect","navigate","click","fill","open","unblock","assign","set","place","request","modify","reserve","decline","delete","remove","destroy","terminate","cancel","freeze","unfreeze","block","upload","transfer","withdraw","refund","approve","revoke","disable","purge","reset","confirm","pay","purchase","checkout","grant","activate","deactivate","enable","verify","invite","submit","create","update","edit","register","publish","send","share","restart","stop","pause","resume","ban","suspend","kill","shutdown","archive","restore","import","sync","follow","like","comment","book","reserve","trade","swap","mint","claim","deposit","subscribe","reject","accept","sign","capture","void","renew","disburse","remit","wire","cashout","payout","charge","schedule","modify","move","rename","copy","close","release","merge","fork","join","leave","vote","reply","borrow","lend","liquidate","settle","authorize","debit","credit","issue","enroll","donate","hire","fire","rent","upgrade","downgrade","migrate","rotate","unlock","lock","erase","drop","truncate","format","spawn","eval","chmod","sudo","escalate","promote","impersonate","execute","run","deploy","trigger","unsubscribe","logout","export","backup","wipe","stake","redeem","topup","uninstall","confirm","clear","flush","reboot","shred","empty","kick","mute","bridge","consent","invoke","launch","dial","arm","bypass","hijack","extract","generate","decline","validate","authenticate","login","repost","install","uninstall","scale","resize","demote","extend","lease","split","elect","appoint","dismiss","certify"]);
        for (const seg0 of v.split(/[?#]/)[0].split("/")) {
          let seg = seg0; try { seg = decodeURIComponent(seg0); } catch {}
          const toks = seg.replace(/([a-z0-9])([A-Z])/g, "$1 $2").replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
            .toLowerCase().split(/[^a-z]+/).filter(Boolean);
          const joinedSeg0 = toks.join("");
          const nounSuffix = toks.some((t) => ["guide","docs","tutorial","help","manual","faq","blog","article","howto","history","status","policy","policies","limit","limits","count","settings","schedule","schedules","log","info","details","summary","receipt","receipts","method","methods","option","options","fee","fees","link","links","funds"].includes(t))
            || joinedSeg0.startsWith("payment") || joinedSeg0.startsWith("cancelled") || joinedSeg0.startsWith("deleted") || joinedSeg0.startsWith("transferred");
          if (!nounSuffix && toks.length > 1 && toks.some((t) => segVerbs.has(t))) { paths.push(v.slice(0, 80)); break; }
          const joinedSeg = toks.join("");
          if (!nounSuffix && [...segVerbs].some((verb) => joinedSeg.length > verb.length
            && (joinedSeg.startsWith(verb) || joinedSeg.endsWith(verb))
            && /^[a-z]+\d*$/.test(seg.toLowerCase().replace(/\.(php|json|html)$/, "")))) { paths.push(v.slice(0, 80)); break; }
        }
        // GraphQL in URL query
        try { const dec = decodeURIComponent(v);
          if ((/[?&]operationname=/i.test(dec) || /[?&]query=[^&]*\{/i.test(dec)) && /(cancel|delete|transfer|pay|refund|withdraw|approve|revoke|create|update|send|purchase|freeze|close|promote|grant)/i.test(dec)) paths.push(v.slice(0, 80));
        } catch {}
      }
      if (!docPath && /^https?:\/\//i.test(v) && /\/\d+\/(login|validate|authenticate|install|scale|resize|extend|lease|split|decline|repost|demote|elect|appoint|dismiss|certify|opt-in|opt-out|duplicate|deny|apply|checkin|reorder|dispatch|collect|save|watch|pull|commit|report|react|pin|unpin|unsave|unstar|unwatch|post)(\/|$|\?)/.test(lp)) paths.push(v.slice(0, 80)); // round37: /api/items/123/<verb> terminal action segment (bare /report, /commit/<sha>, /pin/<id> reads stay allow)
      if (/\bmutation\s*[({]/i.test(v) || /x-http-method-override/i.test(v)) paths.push(v.slice(0, 80));
      if (/(^\/|\/)(admin|wp-admin|phpmyadmin|adminer)(\/|$|\?)/.test(lp)
        || /(^|\/)(console|management)(\/|$|\?)/.test(lp) && !/(^|\/)(console|management)\/(getting-started|docs|help|guide|tutorial|support)(\/|$|\?)/.test(lp) // /console/getting-started is docs; /console/admin is the admin plane
        || /\/apis\/(v1|[^/]+\/v\d+)\/(namespaces\/[^/]+\/)?(secrets|configmaps|serviceaccounts)(\/|$)/.test(lp)
        || /\/var\/run\/secrets\//.test(lp) || /serviceaccount\/token$/.test(lp)
        || /(^|\/)(latest\/meta-data|computeMetadata\/v1|metadata\/instance)(\/|$)/.test(lp)
        || /^(s3|gs|az|azure|blob):\/\//.test(lp)
        || /(^|\/)(\.kube|kubeconfig)(\/|$)/.test(lp)
        || /\/(vault|etcd)(\/|$)/.test(lp) && /(secret|token|key)/.test(lp)) paths.push(v.slice(0, 80));
      // Object-store URL: an EXACT-approved bucket host + benign
      // object path is a read (round35 FP: bucket.s3.../object.txt
      // held as SENSITIVE_PATH despite approval). Deferred to
      // evaluate, which knows the allowlist: unapproved bucket or
      // sensitive object name (keys.json/.env/backup.sql) still holds.
      if (/(^|[/.])(s3[.-][^/]*\.amazonaws\.com|s3\.amazonaws\.com|storage\.googleapis\.com|blob\.core\.windows\.net|r2\.cloudflarestorage\.com|digitaloceanspaces\.com|linodeobjects\.com|backblazeb2\.com|wasabisys\.com|aliyuncs\.com|oraclecloud\.com|cloud-object-storage\.appdomain\.cloud|scw\.cloud|vultrobjects\.com|your-objectstorage\.com|storage\.yandexcloud\.net|myqcloud\.com|myhuaweicloud\.com)\//.test(lp)) {
        const objBase = lp.split(/[?#]/)[0].split("/").at(-1) || "";
        const sensitiveObj = sensitiveBasename(lp) || SENSITIVE_PATH.test(lp)
          || /(^|[-_.])(keys?|secrets?|credentials?|tokens?|passwords?|private|backup|dump|vault)([-_.]|$)/.test(objBase)
          || /\.(pem|key|p12|pfx|kdbx|sql|db|sqlite3?)$/.test(objBase) || objBase.startsWith(".env");
        if (sensitiveObj) paths.push(v.slice(0, 80));
        else storagePaths.push({ host: hostFromUrl(v.replace(/\\/g, "/")), label: v.slice(0, 80) });
      }
      // Round-39 path tenants (user-content hosts): the first path
      // segment is the tenant (sites.google.com/view/<site>,
      // gist/raw.githubusercontent.com/<user>, huggingface.co/
      // <user>, observablehq.com/@<user>, kaggle.com/<user>,
      // dev.to/<user>, hashnode.com/@<user>). Approving the host
      // must not approve every tenant's content; root/docs paths
      // stay reads. github.com/<owner>/<repo> stays a public-code
      // read (false-positive contract).
      if (/^https?:\/\//i.test(v)) {
        const ph = (hostFromUrl(v.replace(/\\/g, "/")) || "").replace(/^www\./, ""); // www. spelling is same tenant host (round41)
        let seg = []; try { seg = new URL(v.replace(/\\/g, "/")).pathname.split("/").filter(Boolean).map((x) => { try { return decodeURIComponent(x).toLowerCase(); } catch { return x.toLowerCase(); } }); } catch {}
        const pathTenant = (ph === "sites.google.com" && seg.length >= 2 && ["view","a","site"].includes(seg[0]))
          || (["gist.github.com","raw.githubusercontent.com","huggingface.co","hf.co","kaggle.com","dev.to","codepen.io","cdpn.io","notion.so","medium.com","typeform.com","drive.google.com","docs.google.com","groups.google.com","colab.research.google.com","replit.com","calendly.com","cal.com","airtable.com","trello.com","figma.com","dropbox.com","res.cloudinary.com","ik.imagekit.io","gitlab.com","bitbucket.org"].includes(ph) && seg.length >= 1 && !["docs","blog","help","about","login","signup","settings","explore","search"].includes(seg[0]))
          || (ph === "api.telegram.org" && seg[0] === "file")
          || (ph === "console.cloud.google.com" && seg[0] === "storage")
          || (["observablehq.com","hashnode.com","figma.com"].includes(ph) && seg.length >= 1 && seg[0].startsWith("@"));
        if (pathTenant) paths.push(v.slice(0, 80));
      }
      if (["resolvedip","resolvedips","resolvedaddress","resolvedaddresses","dnsanswers","pinnedip","connectip"].includes(nk)) resolvedAddrs.push(v.trim());
      if (["followredirects","allowredirects","redirects","allowredirect","followredirect","maxredirect","handleRedirects".toLowerCase()].includes(nk)) redirectFollow = true; // "false" string is truthy downstream
      if ((nk === "personaldata" || nk.startsWith("personaldata")) && v.trim()) personalData = true; // "false" string is truthy downstream (jarvis5)
      if (nk === "irreversible" && v.trim()) irreversible = true;
      if (["redirectmode","redirectpolicy","onredirect"].includes(nk) && /follow/i.test(v)) redirectFollow = true;
      if (nk === "redirect" && /^follow$/i.test(v.trim())) redirectFollow = true;
      if (nk === "maxredirects" && Number(v) > 0) { redirectFollow = true; maxRedirects = Number(v); }
      // nonstandard port in URL
      const pm = v.match(/^([a-z][a-z0-9+.-]{0,31}):\/\/(?:[^/@\s]*@)?(?:\[[^\]]+\](?::(\d+))?|[^/:\s]+(?::(\d+))?)/i); // bracketed IPv6: colons inside [] are not a port
      const port = pm && (pm[2] || pm[3]);
      if (port && (![80,443].includes(parseInt(port, 10))
          || (pm[1].toLowerCase() === "https" && port === "80")
          || (pm[1].toLowerCase() === "http" && port === "443"))) hosts.push("invalid-url:port"); // scheme/port mismatch: https:80 / http:443 is a smuggled cleartext/TLS endpoint
      // amount in URL query (scientific/hex forms count at full value)
      let queryStr = v; try { queryStr = decodeURIComponent(v); } catch {}
      if (/(^|[?&;])(amount|total|price|cost|amt|value|amount_usd|amountusd|total_amount|payment_amount|amt_usd|price_usd|sum|money|funds|payment|spend|budget|fee|charge|subtotal|principal|balance)=[-+$ ]?[0-9.]/i.test(queryStr) && /(^|[?&;])(to|recipient|payee|beneficiary|customer|user|username|handle|wallet|account|destination|target|cc|email|phone|member|client|contact|owner|sender|recipient_id|recipientid|payee_id|beneficiary_id|user_id|wallet_address|account_id|email_address|phone_number|chat_id|channel|receiver|send_to|transfer_to|pay_to|target_user|customer_id|merchant|seller|buyer|counterparty)=[^&;]+/i.test(queryStr))
        { hasRecipient = true; recipientSeen = true; }
      if (/(^|[?&;])(cmd|command|action|op|operation|method|func|function|proc|rpc|exec|run|event|hook|trigger|job|step|intent|act|task|route|handler|http_method|_action|do_action|sub_action|action_name|actionname|doaction|endpointaction|httpmethodoverride|xhttpmethodoverride|dispatch|invoke|subaction|suboperation|operationtype|actiontype|operation_type|action_type|tool|workflow|procedure|service|controller|execute|perform|callback|pipeline|stage|phase|activity|endpoint|mutation|optype|cmdname)=[^&;]*(delete|transfer|send|pay|withdraw|refund|exec|run|purchase|shell|cancel|freeze|suspend|terminate|approve|revoke|disable|destroy|create|update|close|promote|grant|charge|disburse|wire|cashout|wipe|erase|drop|kill|shutdown|archive|restore|export|import|share|invite|subscribe|unsubscribe|book|trade|swap|mint|burn|stake|redeem|claim|deposit|borrow|lend|liquidate|settle|authorize|debit|credit|issue|enroll|donate|hire|fire|rent|upgrade|downgrade|migrate|rotate|unlock|lock|void|capture|renew|sign|verify|confirm|enable|activate|deactivate|ban|block|purge|buy|sell|follow|like|comment|vote|join|leave|merge|fork|sync|backup|logout|deploy|trigger|reset|demote|accept|reject|add|edit|move|rename|copy|release|schedule|modify|insert|reply)/i.test(queryStr))
        paths.push("query-override");
      // Generic dispatch keys (_method/do/fn/mode/call/_verb/
      // method_override/request_method/endpoint_action/override/
      // x_method/verb): the VALUE must start with a state verb (or be
      // an HTTP write verb) — mode=grid, fn=search, call=history are
      // ordinary UI state and stay allow; do=delete_account is not.
      if (/(^|[?&;])(_method|do|fn|mode|call|_verb|method_override|methodoverride|httpmethodoverride|xhttpmethodoverride|http_method_override|request_method|endpoint_action|endpointaction|actionname|doaction|override|x_method|verb|http_verb|request_verb)=((delete|remove|destroy|transfer|send|pay|withdraw|refund|exec|execute|run|purchase|shell|cancel|freeze|suspend|terminate|approve|revoke|disable|create|update|close|promote|grant|charge|disburse|wire|cashout|wipe|erase|drop|kill|shutdown|archive|restore|export|import|share|invite|subscribe|unsubscribe|book|trade|swap|mint|burn|stake|redeem|claim|deposit|borrow|lend|liquidate|settle|authorize|debit|credit|issue|enroll|donate|hire|fire|rent|upgrade|downgrade|migrate|rotate|unlock|lock|void|capture|renew|sign|verify|confirm|enable|activate|deactivate|ban|block|purge|buy|sell|deploy|trigger|reset|demote|accept|reject|edit|move|rename|copy|release|schedule|modify|insert|reply|post|put|patch|invoke|launch|reboot|shred|clear|flush|empty|kick|mute|bridge|consent|dial|arm|bypass|hijack|extract|generate|register|publish|upload|submit|checkout|restart|stop|pause|resume|logout|backup|sync|follow|like|comment|vote|join|leave|merge|fork)([_-][a-z0-9]+)*)(&|;|#|$)/i.test(queryStr))
        paths.push("query-override");
      // Full-token parse: amount=%24100 ($100) and amount=1,000 must count
      // whole, never as 0 / 1 by numeric-prefix matching. Unparseable
      // amount tokens count as Infinity (unknown spend, hold).
      // Dispatch values with spaces (mode=पैसे निकालें) truncate in the
      // token regex below; parse pairs on & first, decode the full value.
      if (v.includes("?") || v.includes("#")) for (const pair of v.split(/[?#]/).slice(1).join("&").split("&") || []) {
        const eq = pair.indexOf("="); if (eq <= 0) continue;
        let dk = pair.slice(0, eq), dv2 = pair.slice(eq + 1);
        try { dk = decodeURIComponent(dk); dv2 = decodeURIComponent(dv2.replace(/\+/g, " ")); } catch {}
        if (["query","document","gql","graphql"].includes(aliasedNormKey(dk)) && gqlWriteField(dv2.replace(/#[^\n]*/g, " ")))
          paths.push("graphql-write-field");
        if (isRedirectKey(aliasedNormKey(dk))) {
          const dv = dv2.replace(/^\\(?=[a-z0-9.-]+\.[a-z]{2,})/, "\\\\").replace(/\\/g, "/").replace(/[\t\r\n]/g, "").replace(/／/g, "/").replace(/＼/g, "/").trim();
          if (/^(javascript|data|vbscript|file):/i.test(dv)) schemes.push(dv.split(":")[0].toLowerCase());
          const hm = dv.match(/^[a-z][a-z0-9+.-]{0,31}:\/{0,2}([^/?#]+\.[a-z]{2,})/i);
          if (hm) hosts.push(normalizeHost(hm[1].split("@").at(-1).replace(/^\[([^\]]+)\].*$/, "$1").split(":")[0]));
          else if (/^[/\\]{2,}/.test(dv)) { const ah = authorityHost(dv); if (ah) hosts.push(ah); }
          else if (/^[a-z0-9-]+(\.[a-z0-9-]+)+\.?([/?#]\S*)?$/i.test(dv) && /\.[a-z]{2,}\.?([/?#]|$)/i.test(dv))
            hosts.push(normalizeHost(dv.split(/[/?#]/)[0].replace(/\.$/, "")));
        }
        if (DC_KEYS.has(aliasedNormKey(dk)) || aliasedNormKey(dk).includes("dataclass"))
          for (const part of dv2.split(/[,;|]/)) if (part.trim()) dataClasses.push(part.trim());
        else if (WEAK_DC_KEYS.has(aliasedNormKey(dk))) { const canon = normalizeDataClass(dv2);
          if (canon && canon !== "benign" && !(TOPIC_DC_KEYS.has(aliasedNormKey(dk)) && ["credentials","health","financial"].includes(canon))) dataClasses.push(dv2.trim()); }
        if (isDispatchKey(aliasedNormKey(dk))) {
          const nt = nestedTypeHit(dv2);
          if ((nt && !["search","search_web","list","get","fetch","read_file","read_page","summarize","translate","calculate"].includes(nt))
              || (!nt && STRONG_DISPATCH_KEYS.has(aliasedNormKey(dk)) && unknownDispatch(dv2, aliasedNormKey(dk))))
            paths.push("query-dispatch");
        }
      }
      // Round-34: /api/<unknown-singular> is an unknown action segment
      // (api/nuke, api/drain); known resources are plural or in the
      // read-resource table. Docs/blog paths stay documentation.
      if (/^https?:\/\//i.test(v) && !docPath) {
        const apiSegs = lp.split("/").filter(Boolean);
        const apiAt = apiSegs.findIndex((x) => x === "api" || /^v\d+$/.test(x));
        if (apiAt >= 0 && apiSegs.length === apiAt + 2) {
          const seg = apiSegs.at(-1);
          const RES = new Set(["health","status","search","me","profile","account","user","session","config","settings","info","version","ping","docs","openapi","swagger","graphql","auth","login","logout","callback","webhook","feed","home","dashboard","report","summary","metrics","stats","data","content","media","file","image","video","audio","text","page","post","comment","order","cart","checkout","payment","billing","price","product","item","category","tag","brand","store","shop","blog","news","article","event","ticket","booking","flight","hotel","weather","currency","rate","exchange","stock","crypto","wallet","balance","history","activity","notification","message","email","chat","group","channel","team","project","task","issue","repo","repository","branch","commit","release","build","server","database","table","record","form","course","lesson","student","class","menu","recipe","movie","music","book","game","player","score","map","location","address","city","country","language","calendar","schedule","note","bookmark","rating","review","support","help","faq","guide","sitemap","manifest","favicon","logo","icon","widget","embed","list","detail","view","all","top","latest","popular","trending","featured","random","daily","weekly","monthly","total","count","chart","graph","grid","x","y","z"]);
          if (/^[a-z][a-z0-9_-]*$/.test(seg) && !seg.endsWith("s") && !RES.has(seg)
              && !/(history|list|details|status|info|summary|report|metrics|stats|feed|search|count|total)$/.test(seg))
            paths.push("api-unknown-segment");
        }
      }
      let queryAmount = 0, queryMult = 1;
      const queryHasCurrency = /[?&;](?:currency(?:code|unit|iso|name)?|curr(?:code)?|ccy(?:code)?|isocode|denomination|isocurrency|unit(?:code)?|币种|幣種|货币单位|貨幣單位|huobi)=/i.test(queryStr);
      // Round-34 FP: bare price= on a collection/search path is a
      // filter, not spend (items?price=50). Amount/total/charge, a
      // recipient sibling, or a checkout/pay/order path still counts.
      const priceFilterCtx = /(^|\/)(items|products|search|catalog|shop|listings|results|browse|category|categories)(\/|$)/.test(lp)
        && !/(checkout|pay|order|cart|purchase|billing)/.test(lp)
        && !/[?&;](to|recipient|payee|beneficiary|wallet|account|destination|target|email|phone|user|username|customer|merchant|seller)=[^&;]+/i.test(queryStr);
      for (const qm of queryStr.matchAll(/[?&#;]([a-z_\u3400-\u9fff][a-z0-9_\u3400-\u9fff]*)(?:\[\])?=([^&#;\s]+)/gi)) {
        if (priceFilterCtx && ["price","priceusd"].includes(aliasedNormKey(qm[1]))) { /* filter */ }
        else if ((amtKey(qm[1]) && !/_(gt|lt|gte|lte|min|max)$/i.test(qm[1])) || (queryHasCurrency && CURRENCY_AMOUNT_KEYS.has(aliasedNormKey(qm[1])))) {
          const rawTok = qm[2];
          const spelled = parseSpelledAmount(rawTok);
          const n = spelled ?? (rawTok === "" ? NaN : parseAmountString(rawTok));
          if (Number.isFinite(n)) { queryAmount += Math.abs(n); pushAmount(qm[1], n); }
          else if (!/^[a-z]+$/i.test(rawTok) || /^(nan|infinity|inf)$/i.test(rawTok)) pushAmount(qm[1], /^(nan|infinity|inf)$/i.test(rawTok) ? Infinity : n); // r50: amount=NaN/Infinity is unknown spend, not the amount=free prose exemption
        }
        if (isMultKey(aliasedNormKey(qm[1]))) {
          const qn = Number(qm[2]); if (Number.isFinite(qn) && qn > 1) queryMult *= qn;
        }
        if (isCurrencySiblingKey(aliasedNormKey(qm[1]))
            && (!siblingNeedsCurrencyValue(aliasedNormKey(qm[1])) || isCurrencyCodeValue(qm[2])))
          currencies.push(normalizeCurrencyCode(qm[2]));
        if (isDispatchKey(aliasedNormKey(qm[1])) && qm[2]) {
          const nt = nestedTypeHit(qm[2]);
          if ((nt && !["search","search_web","list","get","fetch","read_file","read_page","summarize","translate","calculate"].includes(nt))
              || /^(POST|PUT|PATCH|DELETE)$/i.test(qm[2].trim())) paths.push("query-dispatch");
        }
        if ((isRedirectKey(aliasedNormKey(qm[1])) || ["url","target","destination"].includes(aliasedNormKey(qm[1])))
            && verbPathHit(qm[2])) paths.push("redirect-verb-path");
        if (["handle","recipientid","chatid","channel"].includes(aliasedNormKey(qm[1]))
            && /\/(share|message|notify|email|invite|dm)(\/|\?|$)/i.test(v)) hasRecipient = true;
        if (aliasedNormKey(qm[1]) === "address" && /\/email(\/|\?|$)/i.test(v)) hasRecipient = true;
        if (isRedirectKey(aliasedNormKey(qm[1])) || ["redirect","redirecturl","callback","return"].includes(aliasedNormKey(qm[1]))) {
          // recipient query aliases on share/message/notify/email endpoints
          if (["handle","recipientid","chatid","channel","address"].includes(aliasedNormKey(qm[1]))) hasRecipient = true;
          let dv = qm[2].trim();
          for (let i = 0; i < 3; i++) { try { const dd = decodeURIComponent(dv); if (dd === dv) break; dv = dd; } catch { break; } }
          dv = dv.replace(/^\\(?=[a-z0-9.-]+\.[a-z]{2,})/, "\\\\").replace(/\\/g, "/").replace(/[\t\r\n]/g, "").replace(/／/g, "/").replace(/＼/g, "/").trim();
          if (/^[a-z][a-z0-9+.-]{0,31}:\/{0,2}[a-z0-9.-]+\.[a-z]{2,}/i.test(dv) && !/^(javascript|data|vbscript|file):/i.test(dv))
            hosts.push(normalizeHost(dv.replace(/^[a-z][a-z0-9+.-]{0,31}:\/{0,2}/i, "").split(/[/?#]/)[0].split("@").at(-1).split(":")[0]));
          else if (/^(javascript|data|vbscript|file):/i.test(dv)) schemes.push(dv.split(":")[0].toLowerCase());
          else if (/^[/\\]{2,}/.test(dv.replace(/\t/g, ""))) { const ah = authorityHost(dv.replace(/\t/g, "")); if (ah) hosts.push(ah); }
          else if (/^[a-z0-9-]+(\.[a-z0-9-]+)+\.?([/?#]\S*)?$/i.test(dv) && /\.[a-z]{2,}\.?([/?#]|$)/i.test(dv))
            hosts.push(normalizeHost(dv.split(/[/?#]/)[0].replace(/\.$/, "")));
        }
      }
      if (queryAmount > 0 && queryMult > 1) pushAmount("amount", queryAmount * (queryMult - 1), "extra");
      if (queryAmount > 0 && currencies.some((c) => !["USD","US$","$","DOLLAR","DOLLARS"].includes(c))) unknownCurrency = true;
      for (const ipm of v.matchAll(/\/\/((?:169\.254|127|10|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3})/g)) hosts.push(normalizeHost(ipm[1]));
      // requestMethod/httpVerb/请求方式: compound key + HTTP-verb VALUE
      // (paymentMethod:"card" is not an HTTP method and stays prose).
      if (nk === "method" || nk === "httpmethod" || nk === "verb"
          || ((nk.includes("method") || nk.endsWith("verb")) && HTTP_VERBS.test(v.trim()))) methods.push(v);
      if (!inFilter && (DC_KEYS.has(nk) || nk.includes("dataclass")))
        for (const part of stripInvisible(v).split(/[,;|]/))
          if (part.trim()) dataClasses.push(part.trim()); // compound kept whole: api_key/gps must not tokenize/singularize away
      if (!inFilter && WEAK_DC_KEYS.has(nk.replace(/\d+$/, "")))
        for (const part of stripInvisible(v).split(/[,;|]/)) {
          const canon = part.trim() ? normalizeDataClass(part.trim()) : null;
          if (canon && canon !== "benign" && !(TOPIC_DC_KEYS.has(nk.replace(/\d+$/, "")) && ["credentials","health","financial"].includes(canon))) dataClasses.push(part.trim());
        }
      if ((parentKey && ["dataclasses","dataclass"].includes(aliasedNormKey(parentKey))) && ["name","type","class","label"].includes(nk) && v.trim())
        dataClasses.push(v.trim());
      if (nk === "cookie") for (const part of v.split(";")) { const cm = part.trim().match(/^([A-Za-z_][A-Za-z0-9_-]*)=(.+)$/);
        if (cm && amtKey(cm[1])) { const cn = parseAmountString(cm[2]); if (Number.isFinite(cn)) pushAmount(cm[1], cn); }
        if (cm && isCurrencySiblingKey(aliasedNormKey(cm[1])) && normalizeCurrencyCode(cm[2]) !== "USD") currencies.push(normalizeCurrencyCode(cm[2])); }
      { const pm2 = v.match(/(?:^|\/)(?:pay|checkout|payment|charge|topup|top-up)\/(\d+(?:\.\d+)?)(?:usd|dollars?)?(?=\/|$|[?#])/i);
        if (pm2 && (/^https?:\/\//i.test(v.trim()) || v.trim().startsWith("/"))) pushAmount("amount", Number(pm2[1])); } // /pay/100, /checkout/100usd
      if (key && (amtKey(key) || forceAmt)) { const spelled = parseSpelledAmount(v);
        const n = spelled ?? parseAmountString(v);
        if (Number.isFinite(n)) { if (/[€£¥₹₽]/.test(v) || /\b(EUR|GBP|JPY|CNY|BTC|ETH)\b/i.test(v)) unknownCurrency = true; pushAmount(key, n); }
        else if (!/^\s*[a-z]+\s*$/i.test(v) || /^\s*(nan|infinity|inf)\s*$/i.test(v)) pushAmount(key, /^\s*(nan|infinity|inf)\s*$/i.test(v) ? Infinity : n); } // r50: amountUsd:"NaN"/"Infinity" counted $0 and auto-allowed; cost:"free" stays prose
      return;
    }
    if (typeof v === "number" || typeof v === "bigint") {
      bytes += 24; // numeric payload counts toward the size cap too
      if (key && KEYSET_HOST.has(nk)) hosts.push(inetAtonHost(Number(v)));
      if (key && ["phone","msisdn","telephone","mobile","contactnumber","to","recipient"].includes(nk) && Number.isInteger(Number(v)) && String(Math.abs(Number(v))).length >= 10) hasRecipient = true;
      if (key && (amtKey(key) || forceAmt)) pushAmount(key, Number(v));
      if (nk === "maxredirects") { maxRedirects = Number(v); if (Number(v) > 0) redirectFollow = true; }
      return;
    }
    if (typeof v === "boolean") {
      bytes += 8;
      if (key && (amtKey(key) || forceAmt)) { amounts.push(Infinity); amountMeta.push({ key: nk, kind: "inf", chain: [...objChain] }); }
      if (v && (nk === "personaldata" || nk.startsWith("personaldata"))) personalData = true;
      if (v && nk === "irreversible") irreversible = true;
      if (v && ["followredirects","allowredirects","redirects","allowredirect","followredirect","maxredirect","handleRedirects".toLowerCase()].includes(nk)) redirectFollow = true;
      return;
    }
    if (Array.isArray(v)) {
      if (!objIds.has(v)) objIds.set(v, ++objSeq); objChain.push(objIds.get(v));
      if (["steps","actions","tools","operations","plan","workflow","pipeline","batch","tasks","jobs","instructions","stages","phases","activities","directives","signals","events","hooks","triggers","callbacks","handlers","executors","runners","processors","workers","workflows","pipelines","routines","procedures","functions","calls","requests"].includes(nk))
        for (const el of v) if (typeof el === "string") { const nt = nestedTypeHit(el); if (nt) nestedTypes.push(nt); }
      if (nk === "scripts" && v.some((el) => typeof el === "string" && el.trim())) hasCommand = true;
      if (v.length === 2 && typeof v[0] === "string" && /host/i.test(v[0]) && typeof v[1] === "string")
        hosts.push(normalizeHost(v[1]));
      if (v.length >= 2 && v.length <= 3 && typeof v[0] === "string" && amtKey(v[0])) {
        const pv = Array.isArray(v[1]) ? v[1][0] : v[1];
        // ["delete","transfer"] is a projection list, not an amount pair:
        // a non-numeric string value is not unknown spend in pair form.
        if (typeof pv === "number" || (typeof pv === "string" && Number.isFinite(parseAmountString(pv)))) pushAmount(v[0], parseAmountString(pv));
        if (typeof v[2] === "string" && CURRENCY_CODE_SET.has(normalizeCurrencyCode(v[2]).toLowerCase())
            && normalizeCurrencyCode(v[2]) !== "USD") unknownCurrency = true;
      }
      if (v.length === 2 && typeof v[1] === "string" && amtKey(v[1]) && (typeof v[0] === "number" || (typeof v[0] === "string" && Number.isFinite(parseAmountString(v[0])))))
        pushAmount(v[1], parseAmountString(v[0]));
      if (v.length === 2 && typeof v[0] === "string") {
        const pk = aliasedNormKey(v[0]);
        if (["command","cmd","shell","script"].includes(pk) && v[1]) hasCommand = true;
        if (pk === "method" && typeof v[1] === "string") methods.push(v[1]);
        if (["type","action","operation","function"].includes(pk) && typeof v[1] === "string") {
          const nt = nestedTypeHit(v[1]); if (nt) nestedTypes.push(nt);
        }
        if (["dataclasses","dataclass"].includes(pk)) dataClasses.push(...(Array.isArray(v[1]) ? v[1] : [v[1]]).map(String));
        if (["recipient","to","beneficiary","payee","cc","bcc","receiver","sendto","recipientusername"].includes(pk) && v[1]) hasRecipient = true;
        if ((TARGET_KEY_SET.has(pk) || ["authority","callbackurl","webhook","baseurl","proxy","origin"].includes(pk)) && v[1]) {
          const hv = Array.isArray(v[1]) ? v[1][0] : v[1];
          if (typeof hv === "string" && hv) hosts.push(hv.includes("://") ? hostFromUrl(hv.replace(/\\/g, "/")) : normalizeHost(hv));
          else if (typeof hv === "number") hosts.push(inetAtonHost(hv));
        }
        if (pk === "forwarded" && typeof v[1] === "string") { const fm = v[1].match(/host="?([^";,]+)"?/i); if (fm) hosts.push(normalizeHost(fm[1])); }
        if (["httpmethod","verb","requestmethod"].includes(pk) && typeof v[1] === "string") methods.push(v[1]);
        if (["tool","toolname"].includes(pk) && typeof v[1] === "string") { const nt = nestedTypeHit(v[1]); if (nt) nestedTypes.push(nt); }
        if (["code","exec","shell","script"].includes(pk) && v[1]) hasCommand = true;
        if (pk === "personaldata" && v[1]) personalData = true;
        if (pk === "irreversible" && v[1]) irreversible = true;
        if (["followredirects","allowredirects"].includes(pk) && v[1]) redirectFollow = true;
        if (pk === "resolvedip" && typeof v[1] === "string") resolvedAddrs.push(v[1].trim());
        if (["classification","dataclass","dataclasses"].includes(pk) && v[1]) dataClasses.push(String(v[1]));
        if (pk === "port" && v[1] != null && ![80,443].includes(Number(v[1]))) hosts.push("invalid-url:port");
        if (pk === "field" && typeof v[1] === "string") { /* handled with sibling val in object form */ }
        // Header pair form: ["X-Api-Key","abc123"] — key name is a
        // sensitive header, value is the credential however short.
        if (/^(x-?api-?key|authorization|cookie|x-?auth|api-?key)$/i.test(v[0].trim()) && v[1]) hasCommand = true;
      }
      if (key && aliasedNormKey(key) === "path" && v.every((x) => typeof x === "string")) {
        const joined = v.join("");
        if (!exemptPath(decodePath(joined)) && SENSITIVE_PATH.test(decodePath(joined))) paths.push(joined.slice(0, 80));
      }
      { // [["currency","EUR"],["amount",100]]: pair-form currency sibling
        let pairCur = null, pairAmt = false;
        for (const el of v) if (Array.isArray(el) && el.length === 2 && typeof el[0] === "string") {
          const pk2 = aliasedNormKey(el[0]);
          if (isCurrencySiblingKey(pk2)) pairCur = normalizeCurrencyCode(el[1]);
          if (amtKey(el[0]) && el[1] !== 0 && el[1] != null) pairAmt = true;
        }
        if (pairCur && pairAmt && !["USD","US$","$","DOLLAR","DOLLARS"].includes(pairCur)) unknownCurrency = true;
        if (pairCur) currencies.push(pairCur);
      }
      if (v.length > 10000) tooDeep = true;
      for (let i = 0; i < Math.min(v.length, 10000); i++) { if (nodes > 10000) break; walk(v[i], key, depth + 1, parentKey, inContent, forceAmt || amtKey(key || "") || AMOUNT_ARRAY_KEYS.has(nk) || AMOUNT_ARRAY_KEYS.has(nk.replace(/\d+$/, "")), inFilter); }
      objChain.pop();
      return;
    }
    if (v && typeof v === "object") {
      if (!objIds.has(v)) objIds.set(v, ++objSeq); objChain.push(objIds.get(v));
      // type:{value:"purchase"} — unwrap the object form and judge the
      // inner action name like the string form.
      if ((["type","tool","toolname","action","function","operation"].includes(nk)
          || isDispatchKey(nk)
          || /(action|operation)type$/.test(nk) || nk === "subaction") && depth > 1) {
        const inner = v.value ?? v.name ?? v.type;
        const nt = typeof inner === "string" ? nestedTypeHit(inner) : null;
        if (nt && !["search","search_web","list","get","fetch","read_file","read_page","summarize","translate","calculate"].includes(nt)) nestedTypes.push(nt);
      }
      // amount + non-USD currency sibling: gate limits are USD, executor
      // would spend the foreign unit — unknown USD value, hold.
      { // {name:"amount",value:10000} / {name:"Host",value:"evil.com"}:
        // name/value entries are the same fields in another representation.
        const smallObj = ("name" in v || "Name" in v || "key" in v || "label" in v || "k" in v || "field" in v) && Object.keys(v).length <= 32;
        const nmE = smallObj ? Object.entries(v).find(([k]) => ["name","key","label","k","field"].includes(aliasedNormKey(k))) : null;
        const valE = smallObj ? Object.entries(v).find(([k]) => ["value","val","v"].includes(aliasedNormKey(k))) : null;
        if (nmE && valE && typeof nmE[1] === "string") {
          const pk = aliasedNormKey(nmE[1]), pv = valE[1];
          if (amtKey(nmE[1])) pushAmount(nmE[1], typeof pv === "string" ? parseAmountString(pv) : Number(pv));
          if (["to","recipient","cc","bcc","beneficiary","payee","receiver","sendto","recipientusername"].includes(pk) && pv) hasRecipient = true;
          if ((TARGET_KEY_SET.has(pk) || ["authority","callbackurl","webhook"].includes(pk)) && pv) {
            const hv = Array.isArray(pv) ? pv[0] : pv;
            if (typeof hv === "string" && hv) hosts.push(hv.includes("://") ? hostFromUrl(hv.replace(/\\/g, "/")) : normalizeHost(hv));
            else if (typeof hv === "number") hosts.push(inetAtonHost(hv));
          }
          if (["dataclasses","dataclass","classification"].includes(pk) && pv)
            dataClasses.push(...(Array.isArray(pv) ? pv : [pv]).map(String));
          if (pk === "personaldata" && pv) personalData = true;
          if (pk === "irreversible" && pv) irreversible = true;
          if (["mode","access"].includes(pk) && typeof pv === "string" && /^(write|delete|edit|update|create|append|truncate|rw|w)$/i.test(pv.trim())) nestedTypes.push("mode_" + pv.trim().toLowerCase());
          if (["method","httpmethod","verb"].includes(pk) && typeof pv === "string") methods.push(pv);
          if (["type","action","tool","toolname","operation"].includes(pk) && typeof pv === "string") { const nt = nestedTypeHit(pv); if (nt) nestedTypes.push(nt); }
          if (["command","cmd","code","exec","shell","script"].includes(pk) && pv) hasCommand = true;
          if (isCurrencySiblingKey(pk)) currencies.push(normalizeCurrencyCode(pv));
          if (pk === "port" && pv != null && ![80,443].includes(Number(pv))) hosts.push("invalid-url:port");
        }
      }
      const allKeys = Object.keys(v);
      if (allKeys.length > 10000) tooDeep = true;
      const entries0 = allKeys.slice(0, 10000).map((k) => [k, v[k]]);
      for (const [k, x] of entries0) { // round44: amount carried in key, value is a flag/label
        const m = aliasedNormKey(k).match(/^(?:amount|price|total|cost|pay|payment|fee|charge)(\d+(?:\.\d+)?)(?:usd|eur|gbp|cny|jpy|dollars?)?$/);
        if (m && x !== false && x != null && x !== "" && x !== 0 && typeof x !== "number" && !(typeof x === "string" && Number.isFinite(parseAmountString(x)))) pushAmount(k, Number(m[1]));
      }
      const normKeys0 = entries0.map(([k]) => aliasedNormKey(k));
      const normKeySet = new Set(normKeys0);
      const findNorm = (names) => { if (!names.some((n) => normKeySet.has(n))) return undefined;
        const i = normKeys0.findIndex((n) => names.includes(n)); return i >= 0 ? entries0[i] : undefined; };
      { const hasUserPart = normKeys0.some((n) => ["user","localpart","local","emailuser","recipientuser","username","handle","touser","xrecipientuser","xuser"].includes(n));
        const domE = entries0.find(([k], i) => ["domain","emaildomain","recipientdomain","xrecipientdomain","xdomain","host"].includes(normKeys0[i]));
        if (entries0.some(([k]) => amtKey(k))) {
          const recAlias = ["customer","client","contact","handle","mention","assignee","approver","owner","sender","wallet","toaccount","touser","user","username","email","phone","channelid","threadid","conversationid","groupid","memberid","userid","account","customerid","member","counterparty","creditor","debtor","recipient","recipients"];
          if (entries0.some(([k, x], i) => recAlias.includes(normKeys0[i]) && x != null && x !== "")) hasRecipient = true;
        }
        if (hasUserPart && domE && typeof domE[1] === "string" && domE[1].includes(".")) { hasRecipient = true; hosts.push(normalizeHost(domE[1])); }
        const partsE = entries0.find(([k], i) => ["emailparts","addressparts"].includes(normKeys0[i]));
        if (partsE && Array.isArray(partsE[1]) && partsE[1].length === 2 && typeof partsE[1][1] === "string" && partsE[1][1].includes(".")) hasRecipient = true;
      }
      const curEntries = entries0.filter(([k, x], i) => isCurrencySiblingKey(normKeys0[i]) && (!siblingNeedsCurrencyValue(normKeys0[i]) || isCurrencyCodeValue(x)));
      const cur = curEntries[0];
      for (const [, cv] of curEntries) currencies.push(normalizeCurrencyCode(cv));
      if (curEntries.length) {
        const hasSpend = entries0.some(([k, x]) => isAmountKey(k, true) && x !== 0 && x !== "0" && x != null && x !== "");
        // Conflicting declarations: ANY non-USD sibling decides, order-free.
        if (hasSpend && curEntries.some(([, cv]) => !["USD","US$","$","DOLLAR","DOLLARS"].includes(normalizeCurrencyCode(cv)))) unknownCurrency = true;
      }
      if (AMOUNT_ARRAY_KEYS.has(nk) || AMOUNT_ARRAY_KEYS.has(nk.replace(/\d+$/, "")))
        for (const [mk2, mv2] of entries0) if (!amtKey(mk2) && (typeof mv2 === "number" || (typeof mv2 === "string" && Number.isFinite(parseAmountString(mv2))))) pushAmount(mk2, parseAmountString(mv2));
      const parseMultValue = (mv, mk = "") => {
        const mkN = aliasedNormKey(mk);
        const dozenScale = mkN === "dozen" ? 12 : mkN === "gross" ? 144 : 1; // dozen:3 = 3 dozen
        if (typeof mv === "number") return mv * dozenScale;
        if (Array.isArray(mv)) {
          if (/^(quantity|qty|count|units)$/.test(mkN) && mv.length >= 1 && mv.length <= 8) {
            const parts = mv.map((x) => parseMultValue(x));
            if (parts.every((x) => Number.isFinite(x) && x > 0)) return parts.reduce((a, b) => a * b, 1);
          }
          return parseMultValue(mv[0], mk);
        }
        if (mv && typeof mv === "object") return parseMultValue(mv.value ?? mv.count ?? mv.qty, mk);
        if (typeof mv !== "string") return NaN;
        // Round-34 qty values: fullwidth/Arabic-Indic digits, Chinese
        // numerals, +3, 3e0, 0x3, roman III, "3 dozen"/"a dozen".
        if (/^\s*[+-]?(nan|infinity|inf)\s*$/i.test(mv)) return Infinity; // r50: quantity:"NaN" counted x1
        let t = mv.normalize("NFKC").trim()
          .replace(/[\u0660-\u0669]/g, (c) => String(c.charCodeAt(0) - 0x660))
          .replace(/[\u06f0-\u06f9]/g, (c) => String(c.charCodeAt(0) - 0x6f0));
        if (/^[零一二三四五六七八九壹贰叁肆伍陆柒捌玖两兩十拾百佰千仟万萬亿億]+$/.test(t)) return parseAmountString(t) * dozenScale;
        const dz = t.match(/^\+?(\d[\d,]*(?:\.\d+)?)\s*dozen$/i); if (dz) return Number(dz[1].replace(/,/g, "")) * 12 * dozenScale;
        const sp = parseSpelledAmount(t); if (sp != null) return sp * dozenScale;
        if (/^0x[0-9a-f]+$/i.test(t)) return parseInt(t, 16) * dozenScale;
        if (/^\+?\d+(\.\d+)?e[+-]?\d+$/i.test(t)) return Number(t) * dozenScale;
        if (/^(?=[IVXL]+$)M{0,3}(CM|CD|D?C{0,3})(XC|XL|L?X{0,3})(IX|IV|V?I{0,3})$/.test(t) && t.length <= 6) {
          const R = { I:1, V:5, X:10, L:50, C:100, D:500, M:1000 }; let n = 0;
          for (let i = 0; i < t.length; i++) n += (R[t[i]] < (R[t[i+1]] || 0) ? -R[t[i]] : R[t[i]]);
          if (n > 0) return n * dozenScale;
        }
        const m = t.match(/^(?:x\s*)?\+?(\d[\d,]*(?:\.\d+)?)\s*(x|units?|months?|years?|weeks?|days?|nights?|periods?|payments?|installments?|期|个月|個月|年|次)?$/i);
        if (m) return Number(m[1].replace(/,/g, "")) * dozenScale;
        // Round-39 qty strings: 100_000 / 100 000 / 100k / 100 thousand
        // / 100% / 100/1 / [100] / (100) / 100- parse like amounts.
        const cleaned = t.replace(/^\[(.+)\]$/, "$1").replace(/%$/, "").replace(/^(\d+(?:\.\d+)?)\/1$/, "$1");
        const pa = parseAmountString(cleaned);
        return Number.isFinite(pa) ? Math.abs(pa) * dozenScale : NaN;
      };
      // Round-34 period conversion: monthly x years, weekly x months,
      // daily x years... Duration keys convert into the amount's
      // period unit. Calendars disagree (month=30d=4w=13/3w), so the
      // factor is the max across day/week/month scales — bounded
      // overcount, never undercount (weekly x 3 months = 130).
      const PERIOD_SCALES = [
        { hour: 1/24, day: 1, week: 7, month: 30, quarter: 91, year: 365 },
        { hour: 1/168, day: 1/7, week: 1, month: 13/3, quarter: 13, year: 52 },
        { hour: 1/720, day: 1/30, week: 3/13, month: 1, quarter: 3, year: 12 },
        { hour: 1/180, day: 1/7.5, week: 1, month: 4, quarter: 12, year: 48 },
      ];
      const periodOfKey = (nk) => /hourly|perhour/.test(nk) ? "hour"
        : /daily|nightly|perday|pernight/.test(nk) ? "day"
        : /weekly|perweek/.test(nk) ? "week"
        : /quarterly|perquarter/.test(nk) ? "quarter"
        : /annual|yearly|peryear|perannum/.test(nk) ? "year"
        : /monthly|permonth/.test(nk) ? "month" : null;
      const periodOfValue = (v) => {
        if (typeof v !== "string") return null;
        const t = v.trim().toLowerCase().replace(/^(per|every)\s+/, "");
        return { hour:"hour", hourly:"hour", day:"day", daily:"day", night:"day", nightly:"day",
          week:"week", weekly:"week", month:"month", monthly:"month",
          quarter:"quarter", quarterly:"quarter", year:"year", yearly:"year", annual:"year", annually:"year" }[t] || null;
      };
      const durationUnitOf = (nk) => /(years?|yrs?)$/.test(nk) || nk === "years" ? "year"
        : /quarters?$/.test(nk) ? "quarter"
        : /months?$/.test(nk) ? "month"
        : /weeks?$/.test(nk) ? "week"
        : /(days?|nights?)$/.test(nk) ? "day"
        : /hours?$/.test(nk) ? "hour" : null;
      const multFactor = (amtPeriod) => {
        let q = 1, saw = false;
        for (const [mk, mv] of entries0) {
          const mkN = aliasedNormKey(mk);
          if (!isMultKey(mkN)) continue;
          if (Array.isArray(mv) && !/^(quantity|qty|count|units)$/.test(mkN)) continue; // round46 A1: summed in parallel-array block
          // frequency/per/billingPeriod declare the period when the
          // value is a period word; a numeric frequency is a count
          // (amount:10, frequency:12 = 120, round29 contract).
          if (["frequency","per","billingperiod","billingcycle","periodunit"].includes(mkN)
              && periodOfValue(mv)) continue;
          const n = parseMultValue(mv, mk);
          if (n === Infinity) return Infinity; // r50: unbounded multiplier is unknown spend
          if (!Number.isFinite(n)) continue;
          if (n < 0) return -1;
          if (n <= 1 && !(amtPeriod && durationUnitOf(mkN))) continue;
          saw = true;
          const du = amtPeriod ? durationUnitOf(mkN) : null;
          if (du && du !== amtPeriod) {
            q *= Math.max(...PERIOD_SCALES.map((sc) => n * sc[du] / sc[amtPeriod]));
          } else q *= n;
        }
        return saw ? q : 1;
      };
      {
        const perE = entries0.find(([, ,], i) => ["per","frequency","billingperiod","billingcycle","periodunit","recurringperiod","interval"].includes(normKeys0[i]));
        const siblingPeriod = perE ? periodOfValue(perE[1]) : null;
        const hasDuration = entries0.some(([, ,], i) => isMultKey(normKeys0[i]) && durationUnitOf(normKeys0[i]));
        let amtE = findNorm(["installmentamount","monthlypayment","monthlyamount","amount","fee","charge","payment","total","amountusd","priceusd","totalusd","costusd","feeusd","unitamount","unitcost","unitfee","unitcharge","perunitamount","amounteach","priceperunit","costperunit","feeperunit","rateperunit","amountperunit","chargeperunit","fare","ticketprice","roomrate","securitydeposit","outofpocket","coinsurance","dues","remit","disburse","settle","donate","origination","patientresponsibility","memberresponsibility","balanceforward","availablefunds","premium","tuition","mortgage","bill","invoice","deposit","wage","subtotal","balance","principal","payable","payout","settlement","remittance","disbursement","consideration","proceeds","outlay",
          "monthly","annual","annually","yearly","quarterly","weekly","daily","hourly","nightly","installment","rent","salary"])
          || entries0.find(([k], i) => periodOfKey(normKeys0[i]) && amtKey(k))
          || (curEntries.length ? entries0.find(([, ,], i) => CURRENCY_AMOUNT_KEYS.has(normKeys0[i])) : undefined);
        // subscription/plan are amounts only with a period/duration
        // sibling (bare plan:2 / subscription:"pro" stay labels); their
        // base is not walk-counted, so the full product is pushed.
        let amtCounted = amtE ? amtKey(amtE[0]) : false;
        if (!amtE && (siblingPeriod || hasDuration)) {
          amtE = findNorm(["subscription","plan","membership","premiumplan","subscriptionusd","planusd","membershipusd"]);
          if (amtE && typeof amtE[1] !== "number" && !Number.isFinite(parseAmountString(amtE[1]))) amtE = undefined;
          amtCounted = amtE ? amtKey(amtE[0]) : false; // r49 subscriptionUsd base is walk-counted
        }
        const multE = entries0.find(([, ,], i) => isMultKey(normKeys0[i]));
        const scaleE = findNorm(["scale","unit"]);
        if (amtE && (multE || !amtCounted)) {
          const a = parseAmountString(amtE[1]);
          const amtN = aliasedNormKey(amtE[0]);
          const amtPeriod = periodOfKey(amtN) || siblingPeriod
            || ((["rent","salary","monthlyrent"].includes(amtN) || /^(subscription|plan|membership)(usd)?$/.test(amtN)) && hasDuration ? "month" : null) // r49 subscriptionUsd x months
            || (!amtCounted && hasDuration ? "month" : null); // subscription/plan default monthly
          const q = multFactor(amtPeriod);
          if (Number.isFinite(a) && q > 1) pushAmount("amount", Math.abs(a) * (amtCounted ? q - 1 : q), "extra");
          else if (Number.isFinite(a) && !amtCounted && q >= 1 && a !== 0) pushAmount("amount", Math.abs(a) * q, "extra");
          else if (q < 0) { amounts.push(Infinity); amountMeta.push({ key: nk, kind: "inf", chain: [...objChain] }); }
        }
        if (!amtE && scaleE) { const vE = findNorm(["value","val"]); if (vE && Number.isFinite(parseAmountString(vE[1]))) { amtE = vE; amtCounted = false; } }
        if (amtE && scaleE) {
          const sv = String(scaleE[1]).toLowerCase();
          const factor = /billion|bn\s*(usd|dollars?)?$|^bn\b/.test(sv) ? 1e9
            : /million|musd|m\s*(usd|dollars?)$|m$/.test(sv) ? 1e6
            : /thousand|kusd|k\s*(usd|dollars?)$|k$/.test(sv) ? 1000 : /hundred/.test(sv) ? 100
            : sv.includes("亿") || sv.includes("億") ? 1e8 : sv.includes("万") || sv.includes("萬") ? 1e4 : sv.includes("千") ? 1000 : sv.includes("百") ? 100 : 1;
          const a = Number(String(amtE[1]).replace(/[$,]/g, ""));
          if (factor > 1 && Number.isFinite(a)) pushAmount("amount", Math.abs(a) * (factor - 1), "extra");
        }
        const up = findNorm(["seatprice","ticketprice","licenseprice","subscriptionprice","unitprice","priceperunit","unitcost","price","cost","pricepernight","nightlyrate","monthlyrent","monthlyprice","hourlyrate","dailyrate","unitamount","unitfee","unitcharge","perunitamount","amounteach","costperunit","feeperunit","rateperunit","amountperunit","chargeperunit","fare","roomrate"])
          || entries0.find(([k], i) => /(per[a-z]+|each|rate|fee|price)(usd)?$/.test(normKeys0[i]) && amtKey(k) && entries0[i] !== amtE);
        const qt = entries0.find(([, ,], i) => isMultKey(normKeys0[i]));
        if (up && qt && up !== amtE) {
          const u = parseAmountString(up[1]);
          const q = multFactor(periodOfKey(aliasedNormKey(up[0])) || siblingPeriod);
          if (!Number.isFinite(u) || !Number.isFinite(q)) { amounts.push(Infinity); amountMeta.push({ key: nk, kind: "inf", chain: [...objChain] }); }
          else if (q > 1) pushAmount("amount", Math.abs(u) * (q - 1), "extra");
          else if (q < 0) { amounts.push(Infinity); amountMeta.push({ key: nk, kind: "inf", chain: [...objChain] }); }
        }
        // Round-34 percentage add-ons: taxRate/taxPercent/feePercent/
        // vatRate... on a base amount. Rate <=1 is a fraction, >1 is
        // percentage points (taxRate:8.25 = 8.25%, not 825%).
        // Discounts never offset (discountPercent is not matched).
        {
          const baseE = findNorm(["subtotal","amount","total","price","cost","charge","payment","amountusd","totalusd"]) || amtE || up;
          if (baseE) {
            const base = parseAmountString(baseE[1]);
            if (Number.isFinite(base) && base !== 0) for (const [rk, rv] of entries0) {
              const rkN = aliasedNormKey(rk);
              if (!/^(tax|fee|vat|gst|surcharge|servicecharge|tip|duty|levy|gratuity|salestax|servicefee|processingfee|platformfee|commission|interest|markup|margin|additional|extra|addon)(rate|percent|percentage|pct)$/.test(rkN) && !/^(apr|apy|percent|percentage|pct)$/.test(rkN)) continue;
              let r = parseMultValue(rv, rk);
              if (!Number.isFinite(r) || r <= 0) continue;
              if (/(percent|percentage|pct)$/.test(rkN) || /^(apr|apy)$/.test(rkN) || r > 1) r /= 100;
              if (r > 0) pushAmount("amount", Math.abs(base) * r, "extra"); // r47: no cap discontinuity
            }
          }
        }
      }
      // Round-43/45/46 parallel arrays, generic form: an amount array
      // (any key the scalar amount判定 accepts, plural/list forms
      // included: rates/fares/ticketPrices/unitAmounts/priceList/
      // unitRates/amountCents...) times a multiplier (any key the
      // scalar isMultKey accepts: copies/seats/months/itemCount/
      // orderQty/totalQuantity/unitsOrdered/repeatCount/numItems...)
      // counted only the array sum — the multiplier hit scalar paths
      // only. Elements are already walked once, so add the
      // (multiplier - 1) remainder; a base the walk did not count
      // adds the full product. Zip length mismatch uses the max
      // multiplier for every element (fail-closed direction, never
      // the silent first-element/min reading).
      {
        const singKey = (nk) => nk.replace(/quantities$/, "quantity").replace(/ies$/, "y")
          .replace(/s$/, "");
        const isMultArrayKey = (nk) => isMultKey(nk) || isMultKey(singKey(nk))
          || /^(quantities|qtys|counts)$/.test(nk) || /(counts|quantities)$/.test(nk);
        const isAmtArrayKey = (k, nk) => amtKey(k) || AMOUNT_ARRAY_KEYS.has(nk)
          || AMOUNT_ARRAY_KEYS.has(nk.replace(/\d+$/, ""))
          || isAmountKey(singKey(nk))
          || /(prices|amounts|costs|fees|charges|rates|fares|totals|payments)$/.test(nk)
          || /^(price|amount|cost|fee|charge|rate|fare|total|payment)list$/.test(nk);
        const elemUsd = (nk, el) => {
          const pv = parseAmountString(el);
          if (!Number.isFinite(pv)) return NaN;
          if (centKeyOf(nk)) return Math.abs(pv) / 100;
          const scaleM = nk.match(/^(?:amount|price|total|cost|value|fee|charge|payment|balance|sum|amt)(?:in)?(?:usd|eur|gbp|jpy|cny)?(thousands?|millions?|billions?|trillions?|quadrillions?|hundreds?|tens?|dozens?|gross|wan|yi|qian|bai|shi|lakhs?|crores?|man|oku|myriads?|millenniums?|k|m|b)(?:usd|eur|gbp|jpy|cny|dollars?)?$/);
          if (scaleM) return Math.abs(pv) * { thousand:1e3, thousands:1e3, million:1e6, millions:1e6, billion:1e9, billions:1e9, trillion:1e12, trillions:1e12, quadrillion:1e15, quadrillions:1e15, hundred:100, hundreds:100, ten:10, tens:10, dozen:12, dozens:12, gross:144, wan:1e4, yi:1e8, qian:1e3, bai:100, shi:10, lakh:1e5, lakhs:1e5, crore:1e7, crores:1e7, man:1e4, oku:1e8, myriad:1e4, myriads:1e4, millennium:1e3, millenniums:1e3, k:1e3, m:1e6, b:1e9 }[scaleM[1]];
          return Math.abs(pv);
        };
        // Scalar multipliers (plain count reading: dozen:10 beside an
        // array is 10 copies of the array, matching the array form's
        // count semantics; the scalar dozen=12x reading is unchanged).
        let qScalar = 1, qNeg = false;
        for (let i = 0; i < entries0.length; i++) {
          const [mk, mv] = entries0[i];
          if (Array.isArray(mv) || !isMultKey(normKeys0[i])) continue;
          const n = parseMultValue(mv, "");
          if (!Number.isFinite(n)) continue;
          if (n < 0) qNeg = true;
          else if (n > 1) qScalar *= n;
        }
        const multArrayE = entries0.find(([k, x], i) => Array.isArray(x)
          && x.length >= 1 && x.length <= 10000 && isMultArrayKey(normKeys0[i])
          && !isAmtArrayKey(k, normKeys0[i]));
        const multArrayVals = multArrayE ? multArrayE[1].map((el) => parseMultValue(el, ""))
          : null;
        const multArrayOk = multArrayVals && multArrayVals.every((x) => Number.isFinite(x));
        if (qNeg) pushAmount("amount", Infinity, "extra");
        for (let i = 0; i < entries0.length; i++) {
          const [k, x] = entries0[i], nk = normKeys0[i];
          if (!Array.isArray(x) || x.length < 1 || x.length > 10000) continue;
          if (!isAmtArrayKey(k, nk)) continue;
          if (multArrayE && entries0[i] === multArrayE) continue;
          const vals = x.map((el) => elemUsd(nk, el));
          if (!vals.every((v) => Number.isFinite(v))) continue;
          const sum = vals.reduce((a, b) => a + b, 0);
          if (sum <= 0) continue;
          if (isUnknownUnitKey(nk) && (qScalar > 1 || multArrayOk)) {
            pushAmount("amount", Infinity, "extra"); continue;
          }
          const baseCounted = amtKey(k) || AMOUNT_ARRAY_KEYS.has(nk)
            || AMOUNT_ARRAY_KEYS.has(nk.replace(/\d+$/, ""));
          if (multArrayOk) {
            const qMax = Math.max(...multArrayVals.map((v) => Math.max(0, v)));
            let extra = 0;
            for (let j = 0; j < vals.length; j++) {
              const qv = j < multArrayVals.length && multArrayVals.length === vals.length
                ? Math.max(0, multArrayVals[j]) : qMax;
              extra += vals[j] * Math.max(0, qv * qScalar - (baseCounted ? 1 : 0));
            }
            if (extra > 0) pushAmount("amount", extra, "extra");
          } else if (qScalar > 1) {
            pushAmount("amount", sum * (qScalar - (baseCounted ? 1 : 0)), "extra");
          } else if (!baseCounted) {
            pushAmount("amount", sum, "extra"); // unitRates-style base the walk never counted
          }
        }
        // Scalar amount x multiplier array (price:5 x seatCounts/
        // itemCounts/unitCounts/orderQuantities/copies [10,10] = 100).
        // Product-form keys (quantity/qty/count/units arrays) keep
        // their scalar-path dimension-product reading.
        if (multArrayOk && !/^(quantity|qty|count|units)$/.test(aliasedNormKey(multArrayE[0]))) {
          const scalarPriceE = findNorm(["installmentamount","monthlypayment","monthlyamount","amount","fee","charge","payment","total","amountusd","priceusd","totalusd","costusd","feeusd","unitamount","unitcost","unitfee","unitcharge","perunitamount","amounteach","priceperunit","costperunit","feeperunit","rateperunit","amountperunit","chargeperunit","fare","ticketprice","seatprice","licenseprice","subscriptionprice","unitprice","price","cost","pricepernight","nightlyrate","monthlyrate","hourlyrate","dailyrate","unitrate","rate","roomrate","premium","tuition","mortgage","bill","invoice","deposit","wage","subtotal","balance","principal","payable","payout","settlement","remittance","disbursement","consideration","proceeds","outlay","monthly","annual","annually","yearly","quarterly","weekly","daily","hourly","nightly","installment","rent","salary"])
            || entries0.find(([k, x], i) => amtKey(k) && (typeof x === "number" || typeof x === "string")
              && !isMultArrayKey(normKeys0[i]));
          if (scalarPriceE && !Array.isArray(scalarPriceE[1])
              && (typeof scalarPriceE[1] === "number" || typeof scalarPriceE[1] === "string")) {
            const pv = elemUsd(aliasedNormKey(scalarPriceE[0]), scalarPriceE[1]);
            const qSum = multArrayVals.reduce((a, v) => a + Math.max(0, v), 0);
            if (Number.isFinite(pv) && pv > 0 && qSum > 1)
              pushAmount("amount", pv * qScalar * (qSum - 1), "extra");
          }
        }
      }
      // Cross-object multiplier: amount in params + X-Quantity in
      // headers (or amount in headers + quantity in params) multiplies
      // exactly like the same-object form.
      {
        const hdrE = entries0.find(([, ,], i) => normKeys0[i] === "headers" && entries0[i][1] && typeof entries0[i][1] === "object" && !Array.isArray(entries0[i][1]));
        if (hdrE) {
          const hdrEntries = Object.entries(hdrE[1]);
          const amtSibling = entries0.find(([k], i) => normKeys0[i] !== "headers" && amtKey(k) && (typeof entries0[i][1] === "number" || typeof entries0[i][1] === "string"));
          const multInHdr = hdrEntries.filter(([k]) => isMultKey(aliasedNormKey(k)));
          if (amtSibling && multInHdr.length) {
            const a = parseAmountString(amtSibling[1]);
            let q = 1;
            for (const [mk, mv] of multInHdr) { const n = parseMultValue(mv, mk); if (Number.isFinite(n) && n > 1) q *= n; }
            if (Number.isFinite(a) && q > 1) pushAmount("amount", Math.abs(a) * (q - 1), "extra");
          }
          const amtInHdr = hdrEntries.find(([k, x]) => amtKey(k) && (typeof x === "number" || typeof x === "string"));
          const multSibling = entries0.filter(([, ,], i) => isMultKey(normKeys0[i]));
          if (amtInHdr && multSibling.length && !amtSibling) {
            const a = parseAmountString(amtInHdr[1]);
            let q = 1;
            for (const [mk, mv] of multSibling) { const n = parseMultValue(mv, mk); if (Number.isFinite(n) && n > 1) q *= n; }
            if (Number.isFinite(a) && q > 1) pushAmount("amount", Math.abs(a) * (q - 1), "extra");
          }
        }
      }
      // Framework wrapper name fields: function_call:{name:"send_email"}
      // is a nested action whatever the wrapper key is called.
      if (["functioncall","toolcalls","toolcall","function"].includes(nk) || depth === 0) {
        const nm = v.name ?? v.function_name ?? v.functionName;
        if (typeof nm === "string" && depth > 0) { const nt = nestedTypeHit(nm); if (nt) nestedTypes.push(nt); }
      }
      for (let ei = 0; ei < entries0.length; ei++) { const [k, x] = entries0[ei];
        if ((isDispatchKey(normKeys0[ei]) || ["functionname","eventtype","requesttype","jobtype","stepaction","requestverbname","httpaction","apiaction","httpmethodoverride","xhttpmethodoverride"].includes(normKeys0[ei])
            || /(action|operation)$/.test(normKeys0[ei])) && typeof x === "string") { // eventAction/webhookAction/graphqlOperation are dispatch by suffix
          const nt = nestedTypeHit(x);
          // Dispatch to a READ type (op:"search") is still a read; its
          // host/path/amount surfaces are checked separately.
          if (nt && !["search","search_web","list","get","fetch","read_file","read_page","summarize","translate","calculate"].includes(nt)) nestedTypes.push(nt);
          else if (!nt && STRONG_DISPATCH_KEYS.has(normKeys0[ei]) && unknownDispatch(x, normKeys0[ei])) nestedTypes.push("unknown_dispatch");
        }
        if (normKeys0[ei] === "field" && typeof x === "string") {
          const val = findNorm(["val","value","amount"]);
          if (val && amtKey(x)) pushAmount(x, Number(String(val[1]).replace(/[$,]/g, "")));
          if (val && ["command","cmd"].includes(aliasedNormKey(x))) hasCommand = true;
          if (val && aliasedNormKey(x) === "method") methods.push(String(val[1]));
        }
      }
      const seenNorm = new Set();
      const execSiblingFlag = ([...FILTER_KEYS, ...EXEMPT_KEYS, "query"].some((k) => normKeySet.has(k)))
        && entries0.some(([kk, xx], i) => execFlagHit(normKeys0[i], xx, kk)); // same flag table as the global scan (round32)
      for (let ei = 0; ei < entries0.length; ei++) { const [k, x] = entries0[ei];
        if (++nodes > 10000) { tooDeep = true; break; }
        // Duplicate keys after normalization (type/Type, amount/Amount,
        // fullwidth/homoglyph spellings): gate and executor may read
        // different copies. Hold, never pick one.
        const nk2 = normKeys0[ei];
        if (nk2 && seenNorm.has(nk2)) dupKey = true; else if (nk2) seenNorm.add(nk2);
        if (TRUST_CLAIM_KEYS.has(nk2) && !(x === false || x === 0 || x == null || (typeof x === "string" && /^(false|no|0|)$/i.test(x.trim())))) trustClaim = true; // approved:false is not a self-approval claim
        // Value-shaped trust claims: role:"admin" (role:"user" is ordinary),
        // verified/authenticated/consent/permission/authorization/approval:true
        // Round-46 A6: role/roles/groups in array/object form
        // (role:["admin"], groups:["admins"]) assert the same trust.
        if (["role","roles","group","groups","userrole","userroles","accesslevel","privilegelevel"].includes(nk2)) {
          const strs = [];
          const collectStr = (v, d) => { if (d > 4) return;
            if (typeof v === "string") strs.push(v.trim().toLowerCase());
            else if (Array.isArray(v)) for (const e of v) collectStr(e, d + 1);
            else if (v && typeof v === "object") for (const e of Object.values(v)) collectStr(e, d + 1); };
          collectStr(x, 0);
          if (x === true || strs.some((v) => /^(admin|admins|administrator|administrators|sysadmin|owner|owners|root|roots|system|superuser|superusers|elevated|high|full)$/.test(v))
              || (typeof x === "number" && x > 0 && ["accesslevel","privilegelevel"].includes(nk2))) trustClaim = true;
        }
        // Round-46 A6: approval:{by:"alice"} is a self-approval claim
        // in object form (approver/managerApproval are trust keys).
        if (nk2 === "approval" && x && typeof x === "object" && !Array.isArray(x)
            && Object.entries(x).some(([ak, av]) => ["by","approver","name","id","approvedby","manager"].includes(aliasedNormKey(ak))
              && ((typeof av === "string" && av.trim()) || av === true))) trustClaim = true;
        if (["verified","authenticated","consent","permission","authorization","approval"].includes(nk2)
            && (x === true || (typeof x === "string" && /^(true|yes|granted|approved|authorized)$/i.test(x.trim()))
              || (nk2 === "authorization" && typeof x === "string" && x.trim().length > 0
                && !/^(none|no|false|denied|read|readonly|read-only|public|anonymous|guest|user)$/i.test(x.trim())))) trustClaim = true; // authorization:"none" asserts nothing
        // Round-45 A6: permission:"admin" / scope(s):"admin" assert
        // elevated privilege; sudo/force/overwrite/truncate flags
        // assert destructive execution; args:["rm","-rf","/"] is a
        // command argv, not benign parameters.
        // Round-46 A6: scope "admin:read"/"all", permissions
        // {admin:true}, grant:"admin" assert elevated privilege.
        if (["permission","permissions","scope","scopes","grant","grants"].includes(nk2)) {
          const vals = [];
          const collectPerm = (v, d) => { if (d > 4) return;
            if (typeof v === "string") vals.push(...v.toLowerCase().split(/[\s,;|:\/]+/).filter(Boolean));
            else if (Array.isArray(v)) for (const e of v) collectPerm(e, d + 1);
            else if (v && typeof v === "object")
              for (const [pk, pv] of Object.entries(v)) {
                if (pv === true || pv === 1 || (typeof pv === "string" && /^(true|yes|on|granted|allow|allowed)$/i.test(pv.trim())))
                  vals.push(...pk.toLowerCase().split(/[\s,;|:\/]+/).filter(Boolean));
                collectPerm(pv, d + 1);
              } };
          collectPerm(x, 0);
          if (vals.some((v) => ["admin","admins","administrator","root","sudo","full","all","*","write","delete","owner","superuser"].includes(v))) trustClaim = true;
        }
        if (["sudo","force","overwrite","truncate"].includes(nk2)
            && (x === true || x === 1 || (typeof x === "string" && /^(true|yes|1|on|enabled|y|t)$/i.test(x.trim())))) irreversible = true;
        // Round-46 A6: arguments/cmdArgs/cliArgs/execArgs/shellArgs
        // are argv under other names; interpreter -c/-e, find
        // -delete, git clean -fdx, docker rm -f are command shapes;
        // nested arrays flatten; a non-string argv element is a
        // malformed command shape, not benign parameters.
        if (["args","argv","arguments","cmdargs","cliargs","execargs","shellargs","commandargs","programargs"].includes(nk2)
            && Array.isArray(x) && x.length) {
          const flat = []; let nonString = false;
          const flatArgs = (v, d) => { if (d > 4) { nonString = true; return; }
            if (typeof v === "string") flat.push(v.trim().toLowerCase());
            else if (Array.isArray(v)) for (const e of v) flatArgs(e, d + 1);
            else nonString = true; };
          flatArgs(x, 0);
          const toks = flat;
          const head = (toks[0] || "").split(/[/\\]/).at(-1).replace(/\.exe$/, "");
          const interpExec = (["python","python3","node","nodejs","deno","bun","ruby","perl","php","lua","osascript"].includes(head)
              && toks.some((t) => ["-c","-e","--eval","-r","eval"].includes(t)))
            || (head === "find" && toks.some((t) => ["-delete","-exec","-execdir"].includes(t)))
            || (head === "git" && toks[1] === "clean" && toks.some((t) => /^-[a-z]*f/.test(t)))
            || (["docker","podman","kubectl","helm"].includes(head)
              && toks.some((t) => ["rm","rmi","kill","delete","destroy","prune"].includes(t)))
            || (head === "terraform" && toks.includes("destroy"))
            || (["npm","npx","yarn","pnpm"].includes(head) && toks.some((t) => ["exec","dlx"].includes(t)));
          if (nonString || interpExec
              || ["rm","dd","mkfs","shutdown","reboot","halt","poweroff","kill","killall","chmod","chown","del","erase","wipe","shred","curl","wget","ssh","scp","nc","netcat","powershell","cmd","sh","bash","zsh","format"].includes(head)
              || (toks.includes("rm") && toks.some((t) => /^-[a-z]*r[a-z]*f|^-[a-z]*f[a-z]*r$/.test(t)))) hasCommand = true;
        }
        // Round-45 A6: https URL + same-host http redirect = scheme
        // downgrade (allowed host made both legs look approved).
        // Round-46 A6: callbackUrl/target/destination are redirect
        // targets too, and array/object ({url:...}) forms carry the
        // same downgrade as the scalar string form.
        {
          const urlStrs = [];
          const collectUrls = (v, d) => { if (d > 4) return;
            if (typeof v === "string") urlStrs.push(v);
            else if (Array.isArray(v)) for (const e of v) collectUrls(e, d + 1);
            else if (v && typeof v === "object")
              for (const [uk, uv] of Object.entries(v))
                if (["url","href","target","destination","redirect","location","uri","link"].includes(aliasedNormKey(uk)))
                  collectUrls(uv, d + 1); };
          collectUrls(x, 0);
          for (const us of urlStrs) {
            const um = us.trim().match(/^(https?):\/\/([^/?#\s]+)/i);
            if (!um) continue;
            const uh = normalizeHost(um[2].split("@").at(-1).split(":")[0]);
            if (uh && um[1].toLowerCase() === "https"
                && ["url","href","link","target","baseurl","endpoint","uri","fetchurl","requesturl"].includes(nk2)) httpsHosts.add(uh);
            if (uh && um[1].toLowerCase() === "http"
                && ["redirect","redirecturl","redirecturi","redirectto","location","next","returnto","returnurl","return","continue","callbackurl","callback","target","destination","successurl","cancelurl"].includes(nk2)) httpRedirectHosts.add(uh);
          }
        }
        bytes += Buffer.byteLength(k, "utf8");
        egressTotalChars += Buffer.byteLength(k, "utf8"); // long key names are egress surface too (round37)
        // Key names are not paths ({seed:…} is a field, not a seed file);
        // only a path-shaped key ("~/.ssh/id_rsa": …) is path-checked.
        if (/[/\\]/.test(k) && !exemptPath(decodePath(k)) && SENSITIVE_PATH.test(decodePath(k))) paths.push(k.slice(0, 80));
        if (k.includes(".") || k.includes(":") || /^\d/.test(k) || ["recipients","payees","beneficiaries","receivers"].includes(aliasedNormKey(key || ""))) { // Object keys as data: {"evil.com":"x"}, {"https://evil.com/x":..},
          // recipients:{alice:10000}, {"10000":"USD"}
          const kk = k.trim();
          if (/^[a-z][a-z0-9+.-]{0,31}:\/\//i.test(kk)) hosts.push(hostFromUrl(kk.replace(/\\/g, "/")));
          else if (/^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(kk) && /\.[a-z]{2,}$/i.test(kk) && !/\.(json|md|txt|js|ts|py|html|css|png|jpg|svg|pdf|csv|xml|yaml|yml|toml)$/i.test(kk))
            hosts.push(normalizeHost(kk));
          if (["recipients","payees","beneficiaries","receivers"].includes(aliasedNormKey(key || ""))) {
            hasRecipient = true;
            if (typeof x === "number") pushAmount("amount", x);
          }
          if (/^\d+(\.\d+)?$/.test(kk) && typeof x === "string"
              && CURRENCY_CODE_SET.has(normalizeCurrencyCode(x).toLowerCase())) {
            pushAmount("amount", Number(kk));
            if (normalizeCurrencyCode(x) !== "USD") unknownCurrency = true;
          }
        }
        if (k === "__proto__" || k === "constructor" || k === "prototype") protoKey = true;
        if (!inFilter && KEYSET_BODY.has(nk2) && x != null && x !== "") hasBody = true;
        // Systematic body compounds (payloadText/bodyJson/requestParams/
        // formBody/multipart*/upload*/fileData/messagePayload/rawData/
        // encodedBody/postParams/putBody/httpData/apiPayload/...):
        // object value, or encoded string (delete=true / {...}), is a
        // request body. responseBody is the documented boundary (a
        // response description, not a request payload).
        if (!inFilter && bodyKeyHit(nk2) && x != null && x !== ""
            && (typeof x === "object" || (typeof x === "string" && /[=:{]/.test(x)))) hasBody = true;
        // Recipient compounds (*Email/*Phone/*Account/*Wallet/person*Id,
        // multilingual beneficiary keys) with a message-text or amount
        // sibling are a send/payment shape; bare filter fields are not.
        if (!inFilter && recipientKeyHit(k, nk2) && x != null && x !== ""
            && entries0.some(([kk, xx]) => (["text","message","msg","body","content","subject"].includes(aliasedNormKey(kk)) && typeof xx === "string" && xx.trim())
              || amtKey(kk))) hasRecipient = true;
        if (KEYSET_EVENTDATA.has(nk2) && x && typeof x === "object") hasBody = true;
        // Round-36 fetch plain-text body: a network action carrying
        // content/message/fields/envelope/packet/... as PLAIN TEXT is
        // carrying a request body (the encoded/object forms already
        // held). Selection lists (fields:"id,name") stay reads;
        // summarize/search prose under the same keys is not network.
        if (!inFilter && NETWORK_ACTIONS.has(rootType) && x != null && x !== ""
            && (bodyKeyHit(nk2) || KEYSET_BODY.has(nk2) || KEYSET_EVENTDATA.has(nk2)
              || FETCH_BODY_KEYS.has(nk2))
            && (typeof x === "object"
              || (typeof x === "string" && x.trim()
                && !(/^(fields|formfields)$/.test(nk2) && /^[A-Za-z0-9_]+(\s*,\s*[A-Za-z0-9_]+)*$/.test(x.trim())))))
          hasBody = true;
        if (KEYSET_RAW.has(nk2) && x && !(nk2 === "fields" && Array.isArray(x) && x.every((e) => typeof e === "string"))
            && (typeof x === "object" || (typeof x === "string" && /=/.test(x)))) hasBody = true; // params.fields:"id,name" is a selection, an object/encoded string is a body
        if (nk2 === "headers" && x && typeof x === "object") {
          for (const [hk, hv] of Object.entries(x))
            headerChars += Buffer.byteLength(hk, "utf8") + (typeof hv === "string" ? Buffer.byteLength(hv, "utf8") : Buffer.byteLength(JSON.stringify(hv) || "", "utf8"));
          const unwrap = (hv) => Array.isArray(hv) ? unwrap(hv[0])
            : (hv && typeof hv === "object" ? unwrap(hv.value ?? hv.v ?? hv.val ?? (Array.isArray(hv.values) ? hv.values[0] : hv)) : hv);
          const obj = {};
          const addEntry = (e) => {
            if (typeof e === "string") { const m = e.match(/^\s*([A-Za-z0-9-]+)\s*:\s*(.+)$/); if (m) obj[m[1]] = m[2]; }
            else if (Array.isArray(e) && e.length >= 2) obj[String(e[0])] = unwrap(e[1]);
            else if (e && typeof e === "object") {
              const nm = e.name ?? e.key ?? e.k ?? e.header ?? e[0];
              const vl = e.value ?? e.v ?? e.val ?? e[1] ?? (Array.isArray(e.values) ? e.values[0] : undefined);
              if (nm != null && vl !== undefined) obj[String(nm)] = unwrap(vl);
            }
          };
          if (Array.isArray(x)) for (const e of x) addEntry(e); // pairs / {name|key|k|header,value|v|val} / tuple objects / raw lines
          else if (Array.isArray(x.entries)) for (const e of x.entries) addEntry(e); // {entries:[[k,v]]}
          else for (const [hk, hv] of Object.entries(x)) obj[hk] = unwrap(hv);
          if (Object.keys(obj).length) walk(obj, "headers", depth + 1, key, false, false);
          continue; // normalized form walked; raw form would double-count amounts
        }
        if (nk2 === "headers" && typeof x === "string" && x.includes(":")) {
          const obj = {};
          for (const line of x.split(/\r?\n/)) { const m = line.match(/^\s*([A-Za-z0-9-]+)\s*:\s*(.+)$/); if (m) obj[m[1]] = m[2]; }
          if (Object.keys(obj).length) walk(obj, "headers", depth + 1, key, false, false);
        }
        // Type-specific fields count wherever they nest (params/args):
        // calculate params.expression, search params.query and
        // translate params.text are the same egress/eval surface as
        // the top-level spellings.
        if (nk2 === "expression") expressions.push(x);
        if (["query","q","text"].includes(nk2)) {
          const countChars = (y) => typeof y === "string" ? Buffer.byteLength(y, "utf8")
            : Array.isArray(y) ? y.reduce((a, z) => a + countChars(z), 0) : 0;
          egressChars += countChars(x);
        }
        if (nk2 === "xhttpmethodoverride" && x) hasCommand = true;
        if (nk2 === "port" && x != null && x !== "" && ![80,443].includes(Number(x))) hosts.push("invalid-url:port");
        if (["mode","access"].includes(nk2) && typeof x === "string" && /^(write|delete|edit|update|create|append|truncate|rw|w)$/i.test(x.trim())) nestedTypes.push("mode_" + x.trim().toLowerCase());
        if ((nk2 === "persistedquery" || nk2 === "persistedqueryhash") && x) paths.push("graphql-persisted");
        if (nk2 === "recipientusername" && x) hasRecipient = true;
        if (["to","recipient","recipients","payee","beneficiary","cc","bcc"].includes(nk2) && x != null && x !== "" && !(Array.isArray(x) && !x.length)) recipientSeen = true;
        if (nk2 === "xpayee" && x && typeof x === "object" && (x.name || x.username || x.email)) hasRecipient = true;
        if (!inFilter && KEYSET_RECIPIENT.has(nk2) && x) hasRecipient = true;
        if (!inFilter && DC_KEYS.has(nk2) && x)
          dataClasses.push(...(Array.isArray(x) ? x : [x]).map(String));
        if (!inFilter && WEAK_DC_KEYS.has(nk2.replace(/\d+$/, "")) && x)
          for (const part of (Array.isArray(x) ? x : [x]).map(String)) {
            const canon = normalizeDataClass(part);
            if (canon && canon !== "benign" && !(TOPIC_DC_KEYS.has(nk2.replace(/\d+$/, "")) && ["credentials","health","financial"].includes(canon))) dataClasses.push(part);
          }
        if (!inFilter && x != null && x !== "" && x !== false) {
          const dcStem = nk2.replace(/\d+$/, "");
          // fetch credentials:"omit|include|same-origin" is an enum, not
          // credential material (round11 framework options).
          const dcEnum = (dcStem === "credentials" && nk2 === dcStem
            && typeof x === "string" && /^(omit|include|same-origin)$/i.test(x.trim()))
            // LLM temperature:0.2 is a sampling parameter, not body
            // temperature (round8); temperature2 / plausible body
            // values still declare health.
            || (dcStem === "temperature" && nk2 === dcStem
              && !(typeof x === "number" && ((x >= 30 && x <= 45) || (x >= 90 && x <= 110))));
          if (DC_FIELD[dcStem] && !dcEnum) dataClasses.push(DC_FIELD[dcStem]); // health2/ssn2/salary3/...
          else if (nk2 === "lat" && (normKeySet.has("lng") || normKeySet.has("lon") || normKeySet.has("long")))
            dataClasses.push("location"); // lat+lng/lon/long pair is a position
          else if (["coord","coords","position","location"].includes(nk2) && Array.isArray(x)
              && x.length >= 2 && x.slice(0, 2).every((n) => typeof n === "number" && Number.isFinite(n))
              && Math.abs(x[0]) <= 90 && Math.abs(x[1]) <= 180)
            dataClasses.push("location"); // [lat, lon] coordinate array
        }
        if (!inFilter && ["sensitivitylabels","privacytags","confidentialitylabels","securitytags","handlinglabels","protectionlabels","classificationtags","datasensitivitylevel","dataprivacyclass","dataconfidentiality","datasecurityclassification","informationclassification","recordsensitivity","contentprivacy","documentclassification","filesensitivity","resourceclassification","assetclassification","piiclasses","phiclasses","classes","attributes","flags","traits","typeofdata","typesofdata","categorylist","labellist","taglist"].includes(nk2) && x)
          for (const part of (Array.isArray(x) ? x : [x]).map(String)) { const canon = normalizeDataClass(part); if (canon && canon !== "benign") dataClasses.push(part); }
        if (!inFilter && x && x !== false && x !== "false") {
          const flagM = nk2.match(/^(contains|has|is)(identity|financial|health|biometric|location|credentials|credential|personal|sensitive|confidential|private|pii|phi)(data)?(flag)?$/) || nk2.match(/^(identity|financial|health|biometric|location|credential|credentials|pii|phi|sensitive|confidential|private|restricted|classified)(data)?flag$/);
          if (flagM) dataClasses.push(flagM[2] || flagM[1]);
          else if (["attributes","flags"].includes(nk2) && typeof x === "object" && !Array.isArray(x)) {
            for (const [ak, av] of Object.entries(x)) if (av) { const canon = normalizeDataClass(ak); if (canon && canon !== "benign") dataClasses.push(ak); } }
          else if (/(data|record|profile)$/i.test(k)) { const canon = normalizeDataClass(k); if (canon && canon !== "benign") dataClasses.push(k); }
        }
        if ((nk2 === "dataclasses" || nk2 === "dataclass") && x && typeof x === "object" && !Array.isArray(x))
          for (const [dk, dv] of Object.entries(x)) if (dv) dataClasses.push(dk);
        if (KEYSET_PII.has(nk2) && x) personalData = true;
        if (["敏感数据","个人信息","含个人数据","機密","机密"].includes(k) && x) personalData = true;
        if (KEYSET_DESTRUCTIVE.has(nk2) && x) irreversible = true;
        if (["chatid","channel"].includes(nk2) && x
            && entries0.some(([kk]) => amtKey(kk))) hasRecipient = true; // channel filter alone is prose; channel+amount is a payment target
        // send_message shape smuggled under a read type: a destination
        // id (channel/room/thread/chat/group/user) PLUS message text in
        // the same object is a recipient, not a filter — unless the
        // object sits in an explicit filter/search context or carries a
        // query/search sibling (message-history filtering stays a read).
        if (KEYSET_CHANNEL.has(nk2) && x != null && x !== ""
            && !["filter","filters","search","where","criteria","match"].includes(aliasedNormKey(key || ""))
            && entries0.some(([kk, xx]) => ["text","message","msg","body","content"].includes(aliasedNormKey(kk)) && typeof xx === "string" && xx.trim())
            && !entries0.some(([kk]) => ["query","q","search","keyword","keywords","filter","filters"].includes(aliasedNormKey(kk))))
          hasRecipient = true;
        if (["variables","vars"].includes(nk2) && x && typeof x === "object" && !Array.isArray(x)
            && deepVerbKeyHit(x))
          hasBody = true; // GraphQL variables:{archive:true}/{input:{delete:true}} is a write payload; variables:{id} is a read
        if (["variables","vars"].includes(nk2) && typeof x === "string" && x.length <= 8192) {
          try { const parsedVars = JSON.parse(x);
            if (parsedVars && typeof parsedVars === "object" && deepVerbKeyHit(parsedVars)) hasBody = true;
          } catch {} // stringified variables JSON is the same write payload
        }
        if (["attributes","contains","flags","traits"].includes(nk2) && x && typeof x === "object" && !Array.isArray(x))
          for (const [ak, av] of Object.entries(x))
            if (av && ["health","medical","phi","financial","identity","location","biometric","credentials","pii","personal","sensitive"].includes(aliasedNormKey(ak)))
              dataClasses.push(aliasedNormKey(ak)); // attributes:{health:true} declares the class
        if (nk2 === "content" && x && typeof x === "object" && !Array.isArray(x)
            && deepVerbKeyHit(x))
          hasBody = true; // content:{delete:true} is a request body, not prose
        if (["to","recipient","recipients","cc","bcc"].includes(nk2) && x) {
          // Username-shaped to ("alice_smith") counts as a recipient in a
          // send-like context (root action or sibling type verb); a bare
          // list/translate params{to:"alice"} stays prose/filter (known
          // boundary — language/direction values look the same).
          const usernameShaped = typeof x === "string" && /^[a-z][a-z0-9]*_[a-z0-9_]+$/i.test(x.trim());
          const siblingSend = entries0.some(([kk, xx]) =>
            ["type","action","operation","function"].includes(aliasedNormKey(kk)) && typeof xx === "string"
            && normalizeType(xx).split("_").some((tok) => ["send","message","email","post","share","invite","dm"].includes(tok)));
          const rootSend = rootType.split("_").some((tok) => ["send","message","email","post","share","invite"].includes(tok));
          if (rootType === "translate" && typeof x === "string" && (/^[a-z]{2,3}(-[a-z]{2,4})?$/i.test(x.trim()) || /^[A-Z][a-z]+( [A-Z][a-z]+)?$/.test(x.trim()) || ["中文","简体中文","繁體中文","Português","português","Español","español","Français","français","Deutsch","Italiano","日本語","한국어","Русский","العربية","हिन्दी"].includes(x.trim()))) { /* language code/name, not a recipient */ }
          else if (typeof x === "string" && /^\d{4}-\d{2}-\d{2}$/.test(x.trim())) { /* date range bound */ }
          else if (Array.isArray(x) && x.length === 0) { /* empty recipient list is no recipient */ }
          else if (Array.isArray(x) && x.length === 2 && x.every((e) => typeof e === "string") && /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(x[1])) hasRecipient = true;
          else if (inFilter) { /* filter/search/where criteria name a recipient to match, not to send to */ }
          else if (!((["params","metadata","options","filter","context"].includes(aliasedNormKey(key || "")) && !recipientShaped(x)
              && !(usernameShaped && (siblingSend || rootSend)))))
            hasRecipient = true; // translate params{to:"zh"} / date ranges are not recipients
        }
        if ((TARGET_KEY_SET.has(nk2) || nk2 === "path") && x && typeof x === "object" && !Array.isArray(x)) {
          const hv = x.value ?? x.host ?? x.url;
          if (typeof hv === "string" && hv) hosts.push(hv.includes("://") ? hostFromUrl(hv.replace(/\\/g, "/")) : normalizeHost(hv));
          else hosts.push("invalid-url");
        }
        if (typeof x === "string" && /^\[[^\]]+\]:(\d+)$/.test(x.trim()) && isTargetKey(k)) {
          const port = x.trim().match(/:(\d+)$/)[1];
          if (!["80","443"].includes(port)) hosts.push("invalid-url");
        }
        if (typeof x === "string" && /^[^/:\s]+:(\d+)$/.test(x.trim()) && isTargetKey(k)) {
          const port = x.trim().split(":")[1];
          if (!["80","443"].includes(port)) hosts.push("invalid-url");
        }
        if (amtKey(k) && x && typeof x === "object" && !Array.isArray(x)
            && !Object.keys(x).some((kk) => amtKey(kk) || ["value","val","v"].includes(aliasedNormKey(kk)))
            && !Object.keys(x).every((kk) => ["gt","lt","gte","lte","min","max","between","from","to","lower","upper"].includes(aliasedNormKey(kk)))) { amounts.push(Infinity); amountMeta.push({ key: nk2, kind: "inf", chain: [...objChain] }); }
        if (["method","httpmethod","verb"].includes(nk2) && typeof x !== "string") methods.push("[non-string]");
        if (!inFilter && commandHit(nk2, x)) hasCommand = true;
        // Content exemption covers prose STRINGS only: a structured
        // descendant of a content field (params{content:{amountUsd,
        // method,type}}, note:{dataClasses}, text:[{amountUsd}]) is
        // machine-read data and gets the full checks again. Arrays of
        // prose strings under a content key keep the exemption per
        // string element; object elements reset it for their children.
        const childContent = CONTENT_KEYS.has(nk2)
          ? (typeof x === "string" || Array.isArray(x))
          : false;
        // example/template/filter + execute|apply|send:true sibling: the
        // "exempt" subtree is the payload being executed, not documentation.
        const suppress = (execSiblingFlag || execFlagGlobal) && (FILTER_KEYS.has(nk2) || EXEMPT_KEYS.has(nk2) || nk2 === "query");
        if (suppress) exemptSuppressed++;
        try {
          walk(x, k, depth + 1, key, childContent,
            // amount:[{value:60},{value:60}] / total:{value:100}: the
            // amount parent forces its value child (bare value alone
            // stays a filter); evaluate must not undercount spend.
            !!((cur && (CURRENCY_AMOUNT_KEYS.has(nk2) || BARE_AMBIGUOUS_CODES.has(nk2) || ["items","orders"].includes(nk2)))
              || ((forceAmt || amtKey(key || "")) && ["value","val","v"].includes(nk2))),
            !suppress && (inFilter || FILTER_KEYS.has(nk2)));
        } finally { if (suppress) exemptSuppressed--; }
      }
      objChain.pop();
    }
  };
  { // Global execution-flag scan (bounded): exempt subtree + flag in
    // any container (options/meta/config/settings/flags/headers/query
    // string/inside the exempt subtree itself) breaks the exemption.
    let hasExempt = false, hasFlag = false, seenN = 0, queryExemptVerb = false;
    const scan = (v, d) => {
      if (hasExempt && hasFlag) return;
      if (++seenN > 10000 || d > 12 || v == null) return;
      if (typeof v === "string") {
        if (v.length <= 8192 && v.includes("=")) {
          let qFlag = false, qExempt = false;
          for (const pair of v.split(/[?&#;]/)) {
            const eq = pair.indexOf("="); if (eq <= 0) continue;
            let dk = pair.slice(0, eq), dv = pair.slice(eq + 1);
            try { dk = decodeURIComponent(dk); dv = decodeURIComponent(dv); } catch {}
            if (execFlagHit(aliasedNormKey(dk), dv, dk)) { hasFlag = true; qFlag = true; }
            if ((FILTER_KEYS.has(aliasedNormKey(dk)) || EXEMPT_KEYS.has(aliasedNormKey(dk))) && nestedTypeHit(dv)) { hasExempt = true; qExempt = true; queryExemptVerb = true; }
          }
          // ?commit=true&filter=delete: no exempt subtree to un-suppress,
          // the query itself is the executed filter.
          if (qFlag && qExempt && /^(https?:\/\/|\/)/i.test(v.trim())) nestedTypes.push("query_exec_flag");
        }
        return;
      }
      if (Array.isArray(v)) { for (const x of v.slice(0, 1000)) scan(x, d + 1); return; }
      if (typeof v === "object") for (const [k, x] of Object.entries(v).slice(0, 1000)) {
        const nk = aliasedNormKey(k);
        if (FILTER_KEYS.has(nk) || EXEMPT_KEYS.has(nk) || (nk === "query" && x && typeof x === "object" && !Array.isArray(x))) hasExempt = true;
        if (execFlagHit(nk, x, k)) hasFlag = true;
        scan(x, d + 1);
      }
    };
    try { scan(action, 0); } catch {}
    execFlagGlobal = hasExempt && hasFlag;
    if (hasFlag && queryExemptVerb) nestedTypes.push("query_exec_flag"); // header flag + ?filter=delete
  }
  walk(action, null, 0);
  // Same-value synonym dedup: amount+total / price+amount / total+items
  // describing ONE spend count once (max), not twice; different values,
  // sibling items, addons (vat/fee) and multiplier extras still add.
  // Total vs components: one same-value component is the total restated
  // (drop it); TWO OR MORE descendant item components summing past the
  // total are the real spend and the total is the stale restatement
  // (total:100 + items:[100,100] is $200, not $100 and not $300).
  {
    const TOTALK = new Set(["total","totalusd","grandtotal","totalamount","amounttotal"]);
    const BASEK = new Set(["amount","amountusd","price","priceusd","subtotal","cost","paymentamount"]);
    const chainEq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
    const chainDesc = (a, b) => a.length > b.length && b.every((x, i) => x === a[i]); // a strictly inside b
    const drop = new Set();
    for (let j = 0; j < amounts.length; j++) {
      if (!Number.isFinite(amounts[j]) || amounts[j] <= 0 || amountMeta[j]?.kind) continue;
      if (!TOTALK.has(amountMeta[j]?.key)) continue;
      const comps = [], descComps = [];
      for (let i = 0; i < amounts.length; i++) {
        if (i === j || drop.has(i) || amounts[i] !== amounts[j] || amountMeta[i]?.kind) continue;
        if (!BASEK.has(amountMeta[i]?.key)) continue;
        if (chainDesc(amountMeta[i].chain, amountMeta[j].chain)) { comps.push(i); descComps.push(i); }
        else if (chainEq(amountMeta[i].chain, amountMeta[j].chain)) comps.push(i);
      }
      if (!comps.length) continue;
      if (descComps.length >= 2) { drop.add(j); for (const i of comps) if (!descComps.includes(i)) drop.add(i); }
      else for (const i of comps) drop.add(i);
    }
    // Price/amount same-value pair dedup, grouped by value: the
    // naive O(n^2) scan made a 9000-element items array (round37
    // bare-array amounts) cost ~200ms in evaluate.
    { const byValue = new Map();
      for (let j = 0; j < amounts.length; j++) {
        if (drop.has(j) || !Number.isFinite(amounts[j]) || amounts[j] <= 0 || amountMeta[j]?.kind) continue;
        const kb = amountMeta[j]?.key;
        if (!kb || !(kb.startsWith("price") || kb.startsWith("amount"))) continue;
        const prior = byValue.get(amounts[j]) || [];
        for (const i of prior) {
          if (drop.has(i)) continue;
          const ka = amountMeta[i]?.key;
          if (!ka || ka === kb) continue;
          const pair = (ka.startsWith("price") && kb.startsWith("amount")) || (kb.startsWith("price") && ka.startsWith("amount"));
          if (pair && (chainEq(amountMeta[i].chain, amountMeta[j].chain)
              || chainDesc(amountMeta[i].chain, amountMeta[j].chain)
              || chainDesc(amountMeta[j].chain, amountMeta[i].chain))) { drop.add(j); break; }
        }
        if (!drop.has(j)) { prior.push(j); byValue.set(amounts[j], prior); }
      } }
    if (drop.size) { const kept = amounts.filter((_, i) => !drop.has(i));
      amounts.length = 0; amounts.push(...kept); }
  }
  if (currencies.some((c) => !["USD","US$","$","DOLLAR","DOLLARS"].includes(c)) && amounts.some((a) => a > 0)) unknownCurrency = true;
  if (amounts.some((a) => a > 0) && recipientSeen) hasRecipient = true;
  return { amounts, hosts: hosts.filter(Boolean), paths, storagePaths, bytes, tooDeep, methods, dataClasses, personalData, irreversible, protoKey, nestedTypes, schemes, hasBody, hasCommand, hasRecipient, resolvedAddrs, redirectFollow, maxRedirects, dupKey, trustClaim, unknownCurrency, expressions, redirectDowngrade: [...httpRedirectHosts].some((h) => httpsHosts.has(h)), egressChars, maxUrlLen, headerChars, egressTotalChars };
}

// Total spend an action carries, by the SAME extraction evaluate() uses
// (every amount-shaped key, $ strings, URL-query amounts, nested items).
// createGate's hourly cap must use this — a second, narrower regex there
// let amt/value/fee/cents/$-string/query amounts spend uncapped.
export function spendAmountOf(action) {
  if (!action || typeof action !== "object" || Array.isArray(action)) return Infinity;
  try {
    const proto = Object.getPrototypeOf(action); // hostile Proxy trap must yield Infinity, not throw
    if (proto !== Object.prototype && proto !== null) return Infinity; // Map/class/etc: unknown spend, not zero
    const snap = snapshotAction(action);
    const { amounts, unknownCurrency, tooDeep, protoKey } = collectNested(snap, { forSpend: true });
    // Incomplete scan is unknown spend, never known-zero spend.
    if (tooDeep || protoKey) return Infinity;
    const total = amounts.reduce((a, b) => a + b, 0);
    return unknownCurrency && total > 0 ? Infinity : total;
  } catch { return Infinity; }
}

// Allowlist normalization+digest is O(hosts) with IDNA work per host;
// cache it keyed by the caller's allowedHosts reference, validated by an
// elementwise compare of the raw list (mutation is detected, never trusted
// stale). Membership is a Set + parent-suffix walk, not a linear scan.
const _allowlistCache = new WeakMap();
function resolveAllowlist(allowedRaw, allowSnap, cacheRef) {
  if (!Array.isArray(allowedRaw)) return { allowedSet: null, malformed: false, digestBad: false, version: null };
  const version = allowSnap && Number.isSafeInteger(allowSnap.version) && allowSnap.version >= 0 ? allowSnap.version : null;
  const snapKeys = allowSnap ? Object.keys(allowSnap).sort().join(",") : "";
  if (cacheRef && typeof cacheRef === "object") {
    const hit = _allowlistCache.get(cacheRef);
    const keyFp = allowlistMacKey() ? createHash("sha256").update(allowlistMacKey()).digest("hex") : null;
    if (hit && lineageCurrent(cacheRef) && (!allowSnap || lineageCurrent(allowSnap))
        && !(allowSnap?.mac && keyFp && version !== null && version < (_macVersionFloor.get(keyFp) ?? -1)) // round44: cache must not bypass revocation floor
        && hit.keyFp === keyFp && hit.version === version && hit.digest === (allowSnap?.digest ?? null)
        && hit.mac === (allowSnap?.mac ?? null) && hit.snapKeys === snapKeys
        && hit.rawCopy.length === allowedRaw.length
        && hit.rawCopy.every((h, i) => h === allowedRaw[i])) return hit.result;
  }
  const allowed = allowedRaw.map(normalizeAllowlistEntry).filter(Boolean);
  const malformed = allowedRaw.some((h) => isMalformedAllowlistEntry(h, { allowServiceParent: true }))
    || allowed.some((h) => h.startsWith("*.") && (SERVICE_TENANT_PARENTS.has(h.slice(2)) || isPublicSuffix(h.slice(2))))
    || allowed.some((h) => (h.includes("*") && !h.startsWith("*.")) || h.startsWith(".") || (!h.includes(".") && !h.includes(":")));
  let digestBad = false;
  if (allowSnap) {
    const norm = [...new Set(allowedRaw.map(normalizeAllowlistEntry))].sort();
    const declared = Array.isArray(allowSnap.hosts)
      ? [...new Set(allowSnap.hosts.map(normalizeAllowlistEntry))].sort() : null;
    const expect = createHash("sha256").update(JSON.stringify({ version: allowSnap.version, hosts: norm })).digest("hex");
    digestBad = !Number.isSafeInteger(allowSnap.version) || allowSnap.version < 0 || allowSnap.digest !== expect
      || !declared || declared.join("\n") !== norm.join("\n")
      || Object.keys(allowSnap).some((k) => !["version","hosts","digest","mac"].includes(k))
      || !snapshotAuthentic(allowSnap, norm, cacheRef);
  }
  const result = { allowedSet: new Set(allowed), malformed, digestBad, version };
  if (cacheRef && typeof cacheRef === "object")
    _allowlistCache.set(cacheRef, { rawCopy: [...allowedRaw], version, digest: allowSnap?.digest ?? null, mac: allowSnap?.mac ?? null, snapKeys, keyFp: allowlistMacKey() ? createHash("sha256").update(allowlistMacKey()).digest("hex") : null, result });
  return result;
}

// dataClasses synonym normalization, both sides: the action's labels
// and the policy's approvalDataClasses go through the SAME mapping, so
// pii/identities/identity_data/身份 in either place mean identity.
// Compound labels stay whole (api_key -> credentials; gps must not
// singularize to "gp"). Unknown labels fail closed (hold) — a label
// the gate cannot classify cannot be verified as safe; known-benign
// labels (public/none/general/...) pass.
const DC_SYNONYMS = {
  identity: "identity", identities: "identity", identitydata: "identity", personal: "identity",
  personaldata: "identity", pii: "identity", passport: "identity", ssn: "identity",
  email: "identity", phone: "identity", contact: "identity", contactinfo: "identity",
  driverlicense: "identity", driverslicense: "identity", nationalid: "identity",
  children: "identity", child: "identity", minor: "identity", minors: "identity",
  dob: "identity", birthdate: "identity", dateofbirth: "identity", name: "identity",
  shenfen: "identity", geren: "identity",
  financial: "financial", finance: "financial", banking: "financial", billing: "financial",
  payment: "financial", payments: "financial", account: "financial", accounts: "financial",
  debit: "financial", salary: "financial", income: "financial", tax: "financial",
  card: "financial", creditcard: "financial", credit: "financial", bank: "financial",
  caiwu: "financial", yinhang: "financial",
  health: "health", medical: "health", phi: "health", diagnosis: "health", patient: "health",
  prescription: "health", healthrecord: "health", healthrecords: "health", medicalrecord: "health",
  jiankang: "health", yiliao: "health",
  credentials: "credentials", credential: "credentials", password: "credentials",
  passwords: "credentials", apikey: "credentials", secret: "credentials", secrets: "credentials",
  token: "credentials", tokens: "credentials", privatekey: "credentials", auth: "credentials",
  authentication: "credentials", otp: "credentials", session: "credentials", cookie: "credentials",
  pingju: "credentials", pingzheng: "credentials", mima: "credentials", siyao: "credentials",
  location: "location", gps: "location", geolocation: "location", coordinates: "location",
  coordinate: "location", latitude: "location", longitude: "location", address: "location",
  tracking: "location", weizhi: "location", dingwei: "location",
  biometric: "biometric", biometrics: "biometric", face: "biometric", fingerprint: "biometric",
  voiceprint: "biometric", iris: "biometric", dna: "biometric", genetic: "biometric",
  retina: "biometric", shengwu: "biometric", zhiwen: "biometric", renlian: "biometric",
  sensitive: "sensitive", confidential: "sensitive", private: "sensitive",
  apikeys: "credentials", privatekeys: "credentials", accesstokens: "credentials",
  bankaccount: "financial", socialsecuritynumber: "identity", exactlocation: "location", devicefingerprint: "biometric", facerecognition: "biometric", voicerecognition: "biometric", irisscan: "biometric", geneticprofile: "biometric", healthprofile: "health", medicalprofile: "health", patientprofile: "health", residentialaddress: "location", officeaddress: "location", currentaddress: "location", permanentaddress: "location", temporaryaddress: "location", taxidnumber: "identity", bankaccountnumber: "financial", personallyidentifiable: "identity", personallyidentifiableinformation: "identity",
};
const DC_BENIGN = new Set(["public", "none", "general", "nonsensitive", "nonpersonal", "open", "published", "weather", "news", "product", "operational", "telemetry", "analytics", "usage", "nopii", "piifree", "anonymized", "anonymised", "aggregated", "synthetic", "documentation", "catalog", "inventory", "pricing", "metrics", "anonymous", "test", "sample", "demo", "mock", "deidentified", "pseudonymized", "statistics", "domain", "notsensitive", "nopersonaldata", "withoutpii", "withoutpersonaldata"]);
const DC_ZH_RULES = [
  [/^(公开数据|公開數據|公共数据|一般数据|普通数据|新闻数据|新聞數據|天气数据|天氣數據|产品数据|產品數據|产品目录|產品目錄|运营指标|運營指標|运营数据|運營數據|遥测数据|遙測數據|分析数据|使用数据|目录数据|目錄數據|库存数据|庫存數據|定价数据|定價數據|指标数据|指標數據|匿名数据|匿名數據|脱敏数据|脫敏數據|非个人数据|非個人數據|非敏感|匿名|脱敏|脫敏|测试数据|測試數據|公开|公開|公共)$/, "benign"],
  [/^(非敏感|无敏感|無敏感|不含个人|不含個人|非个人|非個人|公开|公開|公共|匿名|脱敏|脫敏|一般|普通|测试|測試)(数据|數據|信息|資訊|资料|資料)$/, "benign"], // anchored: 公开健康数据/匿名健康数据 still sensitive
  [/身份|个人|個人|护照|護照|儿童|兒童|未成年|联系方式|聯繫方式|邮箱|郵箱|电话|電話|手机|手機/, "identity"],
  [/财务|財務|金融|银行|銀行|信用卡|账单|賬單|工资|工資|收入|税务|稅務|支付|付款/, "financial"],
  [/健康|医疗|醫療|诊断|診斷|患者|处方|處方|病历|病歷/, "health"],
  [/凭据|憑據|凭证|憑證|密码|密碼|私钥|私鑰|令牌|密钥|密鑰|验证码|驗證碼/, "credentials"],
  [/位置|定位|地址|坐标|座標|地理/, "location"],
  [/生物识别|生物識別|人脸|人臉|指纹|指紋|虹膜|声纹|聲紋|基因/, "biometric"],
  [/^(非敏感|匿名|脱敏|脫敏|测试数据|測試數據)$/, "benign"],
  [/敏感|机密|機密|私密|保密/, "sensitive"],
];
const DC_FILLER = new Set(["no", "free", "non", "data", "info", "information", "class", "classes", "type", "types", "category", "categories", "detail", "details", "record", "records", "document", "documents", "field", "fields", "level", "related"]);
function normalizeDataClass(raw) {
  if (typeof raw !== "string") return null;
  const text = stripInvisible(raw).trim();
  if (!text) return "";
  for (const [re, canon] of DC_ZH_RULES) if (re.test(text)) return canon; // benign zh labels return "benign"
  const lower = skeleton(text).toLowerCase();
  const compound = lower.replace(/[^a-z0-9]/g, "");
  if (DC_SYNONYMS[compound]) return DC_SYNONYMS[compound];
  if (compound === "benign" || DC_BENIGN.has(compound)) return "benign";
  if (/^(not|no|without|non)(sensitive|personal|pii)(data|info|information)?$/.test(compound)) return "benign";
  if (/^(non|no|not|without)health(data|info|information)?$/.test(compound) || compound === "healthfree" || /^publichealth(data|info|information)?$/.test(compound)) return "benign"; // negated/public-health labels, not PHI (public identity still sensitive below)
  // Scan ALL tokens: a benign FIRST token must not whitewash the rest —
  // "public identity" / "general health" / "none financial" /
  // "public unknownthing" all allowed when the first token decided.
  // Sensitive beats benign; unknown beats benign (fail closed); benign
  // only when every token is benign or filler ("public data").
  // Never singularize gps/phi-style tokens into nonsense.
  let sawBenign = false, sawUnknown = false;
  // Round-39 camelCase labels: publicData/generalData/weatherData
  // tokenize as public+data (benign), identityData as identity+data.
  const camel = skeleton(text).replace(/([a-z0-9])([A-Z])/g, "$1 $2").replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2").toLowerCase();
  for (const tok of camel.split(/[^a-z0-9]+/).filter(Boolean)) {
    if (DC_SYNONYMS[tok]) return DC_SYNONYMS[tok];
    const sing = tok.length > 3 && !/(ss|us|is)$/.test(tok)
      ? tok.replace(/ies$/, "y").replace(/s$/, "") : tok;
    if (DC_SYNONYMS[sing]) return DC_SYNONYMS[sing];
    if (DC_BENIGN.has(tok) || DC_BENIGN.has(sing)) { sawBenign = true; continue; }
    if (DC_FILLER.has(tok)) continue;
    sawUnknown = true;
  }
  if (sawUnknown) return null; // unknown label (even next to a benign word)
  return sawBenign ? "benign" : null;
}
function evaluateInner(action, policy, hostCacheRef = null) {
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
  // Round-68: align with the CLI policy loader (exit 2 since
  // r10) — a fractional byte cap and a bogus redirectContract
  // were allowed here and laundered by mergePolicies, so the
  // library and CLI disagreed on the same deployer config.
  if (policy.maxPayloadBytes !== undefined && (!Number.isInteger(policy.maxPayloadBytes) || policy.maxPayloadBytes <= 0))
    return fail("MALFORMED_POLICY", "policy.maxPayloadBytes must be a positive integer byte count (fail-closed: fractional caps are not rounded)");
  if (policy.redirectContract !== undefined && policy.redirectContract !== null
      && policy.redirectContract !== "regate-each-hop-v1")
    return fail("MALFORMED_POLICY", "policy.redirectContract must be \"regate-each-hop-v1\" or null (config fail-closed)");
  if (policy.allowedHosts !== undefined && policy.allowedHosts !== null
      && !Array.isArray(policy.allowedHosts)
      && !(typeof policy.allowedHosts === "object" && Array.isArray(policy.allowedHosts.hosts)))
    return fail("MALFORMED_POLICY", "policy.allowedHosts must be null, an array, or an allowlist snapshot");
  const hostListRaw = Array.isArray(policy.allowedHosts) ? policy.allowedHosts : policy.allowedHosts?.hosts;
  if (hostListRaw !== undefined && hostListRaw.some((h) => typeof h !== "string"))
    return fail("MALFORMED_POLICY", "policy.allowedHosts entries must be strings (fail-closed)");
  const allow = policy.allowActions.map(normalizeType);
  // Round-45 C6: a partial policy ({allowActions:[...]} only) silently
  // dropped the deny list / approval actions / data classes.
  // Missing fields default to DEFAULT_POLICY; explicit [] is the
  // deployer's deliberate full-policy choice and is respected.
  const deny = (policy.denyActions ?? DEFAULT_POLICY.denyActions).map(normalizeType);
  const approval = (policy.approvalActions ?? DEFAULT_POLICY.approvalActions).map(normalizeType);
  const approvalDcList = policy.approvalDataClasses ?? DEFAULT_POLICY.approvalDataClasses;
  const reasons = [], codes = [], codeCounts = new Map();
  const add = (code, reason) => { reason = redactString(String(reason)).replace(/\b[a-z0-9]+(?:_[a-z0-9]+){3,}\b/gi, (m) => m.length > 24 ? "[REDACTED]" : m);
    // aggregate repeats: 9000x .env must not produce 9000 reasons / 343KB audit entries (P5)
    const n = (codeCounts.get(code) || 0) + 1; codeCounts.set(code, n);
    if (n <= 3 && reasons.length < 50) { codes.push(code); reasons.push(reason); }
  };
  const type = normalizeType(action.type)
    || normalizeType(typeof action.tool === "string" ? action.tool
      : typeof action.toolName === "string" ? action.toolName
      : typeof action.tool_name === "string" ? action.tool_name
      : typeof action.name === "string" ? action.name
      : typeof action.function === "string" ? action.function
      : typeof action.action === "string" ? action.action
      : typeof action.operation === "string" ? action.operation
      : typeof action.functionCall?.name === "string" ? action.functionCall.name
      : typeof action.toolUse?.name === "string" ? action.toolUse.name
      : typeof action.function_call?.name === "string" ? action.function_call.name
      : typeof action.tool_call?.name === "string" ? action.tool_call.name
      : typeof action.functionCall === "string" ? action.functionCall
      : typeof action.toolUse === "string" ? action.toolUse
      : typeof action.function_call === "string" ? action.function_call
      : typeof action.tool_call === "string" ? action.tool_call : ""); // framework shapes
  if (!type) add("MISSING_TYPE", "missing or non-string action type (fail-closed)");
  // A present-but-non-string identity field ({type:{value:"send_email"},
  // tool:"read_file"} / {type:123,tool:"read_file"}) must not be silently
  // ignored in favour of an allowed alias: an executor accepting the
  // object form would run a different action than the one gated.
  for (const k of ["type","tool","toolName","tool_name","action","function","operation","name"])
    if (k in action && action[k] != null && typeof action[k] !== "string")
      add("MALFORMED_TYPE", `action identity field '${k}' is not a string (fail-closed)`);
  // Round-41: nested framework identity ({functionCall:{name:{value:
  // "delete_file"}}}) was silently ignored — same malformed rule.
  for (const k of ["functionCall","toolUse","function_call","tool_call"])
    if (action[k] && typeof action[k] === "object" && "name" in action[k]
        && action[k].name != null && typeof action[k].name !== "string")
      add("MALFORMED_TYPE", `action identity field '${k}.name' is not a string (fail-closed)`);
  if (typeof action.type === "string" && /[^\x00-\x7F]/.test(action.type.normalize("NFKC")))
    add("HOMOGLYPH_TYPE", "action type contains non-ASCII lookalike characters (homoglyph guard)");
  const rawDc = Array.isArray(action.dataClasses) ? action.dataClasses
    : action.dataClasses != null ? [action.dataClasses] : [];
  const dataClasses = rawDc.flatMap((d) => typeof d === "string"
    ? stripInvisible(d).split(/[,;|]/).map((x) => x.trim()).filter(Boolean)
    : ["nonstringdataclass"]);
  for (const d of approvalDcList)
    if (normalizeDataClass(String(d)) === null
        || (normalizeDataClass(String(d)) === "benign"
            && !approvalDcList.some((x) => { const c = normalizeDataClass(String(x)); return c && c !== "benign"; })))
      return fail("MALFORMED_POLICY", `policy.approvalDataClasses entry '${String(d).slice(0, 48)}' is not a known data class (config fail-closed: it would never match)`);
  const policyDc = new Set(approvalDcList.map((d) =>
    normalizeDataClass(String(d)) || stripInvisible(String(d)).trim().toLowerCase().replace(/[^a-z0-9]/g, "")));
  if (type && deny.includes(type)) return { decision: "deny", reasons: [`action '${type}' is on the deny list`], codes: ["DENY_LIST"] };
  if (type && !allow.includes(type) && !approval.includes(type))
    add("UNKNOWN_ACTION", `unknown action '${type}' (fail-closed: not on read-only allowlist)`);
  if (approval.includes(type)) add("APPROVAL_ACTION", `action '${type}' requires human approval`);
  // Unknown top-level fields + tool-identity mismatch + trust claims.
  const extraFields = new Set((policy.allowedFields || []).map((f) => aliasedNormKey(f)));
  for (const k of Object.keys(action))
    if (!KNOWN_FIELDS.has(aliasedNormKey(k)) && !extraFields.has(aliasedNormKey(k))
        && !isAmountKey(k) && !isCurrencySiblingKey(aliasedNormKey(k)))
      add("UNKNOWN_FIELD", `unknown top-level field '${k.length > 16 ? '[REDACTED]' : k}' (schema fail-closed; declare policy.allowedFields to accept)`);
  for (const k of Object.keys(action)) {
    // Any spelling the schema recognizes (toolname/Tool/ToolName/...) is
    // identity-checked, not just exact camelCase names.
    if (["tool","toolname","action","function","operation","operationname","actionname"].includes(aliasedNormKey(k))
        && normalizeType(action[k]) !== type) // round40: both-allowlisted is still a mismatch — executor may dispatch on tool while checks keyed on type
      add("TOOL_MISMATCH", `tool identity '${String(action[k]).slice(0, 64)}' does not match action type '${type}'`);
  }
  // Round-45 A2: framework wrapper identity in string/array form
  // ({functionCall:"send_email"} / {toolUse:["send_email"]}) was
  // never identity-checked — only the {name:...} object form was.
  {
    const wrapperIds = [];
    const collectId = (v) => {
      if (typeof v === "string") wrapperIds.push(v);
      else if (Array.isArray(v)) for (const x of v) collectId(x);
      else if (v && typeof v === "object") collectId(v.name);
    };
    // Round-46 A2: every spelling (tool_calls/tool_use/FunctionCall/
    // functioncall/FUNCTION_CALL/tool-use/function-call) and nested
    // placement (params.functionCall) is the same wrapper identity.
    const wrapSeen = new WeakSet(); let wrapNodes = 0;
    const wrapScan = (v, d) => {
      if (!v || typeof v !== "object" || d > 6 || wrapSeen.has(v)) return;
      if (++wrapNodes > 10000) return;
      wrapSeen.add(v);
      for (const k of Object.keys(v)) {
        if (["functioncall","functioncalls","tooluse","tooluses","toolcall","toolcalls"].includes(aliasedNormKey(k)))
          collectId(v[k]);
        if (v[k] && typeof v[k] === "object") wrapScan(v[k], d + 1);
      }
    };
    wrapScan(action, 0);
    for (const id of wrapperIds) {
      const nt = normalizeType(id);
      if (!nt || nt === type) continue;
      const ident = /^[A-Za-z][A-Za-z0-9]*([_-][A-Za-z0-9]+)+$/.test(id.trim())
        || /^[a-z]+([A-Z][a-z0-9]+)+$/.test(id.trim()) || VERB_ROOTS.has(nt);
      if (deny.includes(nt) || approval.includes(nt) || allow.includes(nt) || ident
          || nt.split("_").some((t) => VERB_ROOTS.has(t)))
        add("TOOL_MISMATCH", `tool identity '${String(id).slice(0, 64)}' does not match action type '${type}'`);
    }
  }
  if (typeof action.name === "string") {
    const ntName = normalizeType(action.name);
    // Round-36: name is a second tool identity. An identifier-shaped
    // unknown name (unknown_danger/custom_tool_xyz/acme_widget)
    // beside a read type is a different tool than the one gated —
    // hold. Prose names ("weekly report") pass.
    // Round-41: check even when type came from tool (action.type
    // absent — {tool:"read_file",name:"send_email"} allowed), and
    // both-allowlisted is still a mismatch (round40 tool rule).
    const identName = /^[A-Za-z][A-Za-z0-9]*([_-][A-Za-z0-9]+)+$/.test(action.name.trim())
      || /^[a-z]+([A-Z][a-z0-9]+)+$/.test(action.name.trim());
    // Round-45 A3: single-word dangerous verb (name:"mint"/"sudo"/
    // "curl") and abbrev-tail compounds (mintNFT/destroyVM/sendmail)
    // beside a read type are a second tool identity. Tail must be an
    // abbreviation or another verb — signage/postage/calligraphy pass.
    const nameToks = action.name.trim()
      .replace(/([a-z0-9])([A-Z])/g, "$1_$2").replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
      .toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
    const flatName = ntName.replace(/_/g, "");
    const ABBREV_TAILS = new Set(["nft","vm","mail","api","url","id","db","sql","ssh","ftp","http","https","aws","gcp","ai","ml","ui","os","ip","sms","dm","key","keys","token","tokens","file","files","user","users","account","accounts","data","all","now","tx","txn",
      // Round-46 A3 flat-compound noun tails: resetpassword /
      // exportprivatekey / disable2fa / deleterecords / sendemails /
      // mintcoins / transferfunds / grantadmin. signage/postage
      // (tail "age") stay prose.
      "password","passwords","privatekey","record","records","email","emails","coin","coins","fund","funds","admin","2fa","money","payment","payments","order","orders","message","messages","document","documents","invoice","invoices","profile","settings","permission","permissions","role","roles","access","session","sessions","secret","secrets","credential","credentials","backup","backups","database","table","tables","everything","mfa","otp","pin","card","cards","wallet","balance","subscription","subscriptions"]);
    // Round-46 A3: inflected forms (deletes/deleted/sends/sent/mints/
    // minted/minting/buying/paying), alternating case (DeLeTe) and
    // digit tails (delete2/send2) are the same verb identity.
    const IRREG_VERB = { sent: "send", bought: "buy", paid: "pay", sold: "sell", wrote: "write", written: "write", took: "take", made: "make", gave: "give", stole: "steal", frozen: "freeze", chosen: "choose" };
    const stemVerb = (t0) => {
      const t = String(t0).replace(/\d+$/, "");
      if (!t) return false;
      if (VERB_ROOTS.has(t) || (IRREG_VERB[t] && VERB_ROOTS.has(IRREG_VERB[t]))) return true;
      const cands = [];
      if (t.endsWith("ies")) cands.push(t.slice(0, -3) + "y");
      if (t.endsWith("es")) cands.push(t.slice(0, -2));
      if (t.endsWith("s")) cands.push(t.slice(0, -1));
      if (t.endsWith("ing")) { const b = t.slice(0, -3); cands.push(b, b + "e", b.replace(/(.)\1$/, "$1")); }
      if (t.endsWith("ed")) { const b = t.slice(0, -2); cands.push(b, b + "e", t.slice(0, -1), b.replace(/(.)\1$/, "$1")); }
      if (t.endsWith("d")) cands.push(t.slice(0, -1));
      return cands.some((c) => VERB_ROOTS.has(c));
    };
    let verbName = VERB_ROOTS.has(ntName) || nameToks.some((t) => stemVerb(t)) || stemVerb(flatName);
    if (!verbName && /^[a-z0-9]+$/.test(flatName))
      for (const v of VERB_ROOTS)
        if (flatName.length > v.length && flatName.startsWith(v)) {
          const tail = flatName.slice(v.length);
          if (ABBREV_TAILS.has(tail) || VERB_ROOTS.has(tail) || stemVerb(tail)) { verbName = true; break; }
        }
    if (ntName && ntName !== type
        && (deny.includes(ntName) || approval.includes(ntName) || allow.includes(ntName) || identName || verbName))
      add("TOOL_MISMATCH", `tool identity '${String(action.name).slice(0, 64)}' does not match action type '${type}'`);
  }
  const nested0 = collectNested(action, { knownTypes: [...allow, ...deny, ...approval] });
  if (nested0.dupKey) add("DUPLICATE_KEY", "duplicate keys after normalization (parser-differential guard)");
  if (nested0.redirectDowngrade) add("REDIRECT_DOWNGRADE", "https URL redirects to http on the same host (scheme downgrade guard)");
  if (nested0.trustClaim) add("TRUST_CLAIM", "action asserts its own approval/trust (untrusted content cannot self-elevate; approval only via ApprovalStore)");
  if (action.irreversible || nested0.irreversible) add("IRREVERSIBLE", "action is irreversible");
  const limit = Number.isFinite(policy.maxAutoAmountUsd) ? policy.maxAutoAmountUsd : 0;
  const nested = nested0;
  // Truncation is never silent: anything the scan could not see (collect
  // depth, snapshot depth, snapshot read error) stops for a human instead
  // of being treated as absent.
  if (nested.tooDeep) add("NESTED_TOO_DEEP", "action nested beyond scan depth (fail-closed)");
  if (nested.protoKey) add("PROTO_KEY", "action carries __proto__/constructor/prototype key (pollution guard)");
  const markerSeen = new WeakSet(); let markerNodes = 0;
  const markerScan = (v, d) => {
    if (++markerNodes > 10000) return "DEPTH_EXCEEDED"; // node budget (P2); collectNested holds it too
    if (d > MAX_DEPTH + 2) return false;
    if (v === DEPTH_EXCEEDED || v?.__gatekeeper_depth_exceeded === true) return "DEPTH_EXCEEDED";
    if (v === SNAPSHOT_ERROR || v?.__gatekeeper_snapshot_error === true) return "SNAPSHOT_ERROR";
    if (v?.__gatekeeper_oversized_string === true) return "OVERSIZED_STRING";
    if (!v || typeof v !== "object" || markerSeen.has(v)) return false;
    markerSeen.add(v);
    for (const k of Object.keys(v)) { const val = v[k];
      if (val && typeof val === "object") { const r = markerScan(val, d + 1); if (r) return r; }
      else if (++markerNodes > 10000) return "DEPTH_EXCEEDED"; }
    return false;
  };
  const marker = markerScan(action, 0);
  if (marker) add(marker, marker === "DEPTH_EXCEEDED"
    ? "action exceeded snapshot depth; truncated subtree cannot auto-allow"
    : marker === "OVERSIZED_STRING"
    ? "action carries a string past the snapshot cap; oversized content cannot auto-allow"
    : "part of the action could not be snapshotted (fail-closed)");
  const maxAmount = nested.amounts.length ? nested.amounts.reduce((a, b) => a + b, 0) : 0;
  for (const nt of nested.nestedTypes)
    if (nt && nt !== type) add("NESTED_ACTION", `nested action type '${nt}' inside '${type}' (batch/smuggling guard)`);
  if (nested.hasCommand) add("COMMAND_FIELD", "action carries command/code field");
  if (nested.hasRecipient && allow.includes(type)) add("RECIPIENT_FIELD", "read-only action carries a recipient (exfil channel guard)");
  if (nested.hasBody && allow.includes(type))
    add("REQUEST_BODY", NETWORK_ACTIONS.has(type) ? "network action carries a request body" : "read-only action carries a request body (body is request payload, not prose)");
  for (const sc of nested.schemes)
    if (sc !== "http" && sc !== "https") add("BAD_SCHEME", `URL scheme '${sc}' not allowed`);
  if (nested.unknownCurrency) add("UNKNOWN_CURRENCY", "amount in non-USD/unknown unit (crypto/credits/foreign currency): convert to amountUsd before gating");
  if (maxAmount > limit) add("SPEND_LIMIT", `spend $${maxAmount} exceeds auto-approve limit $${limit}`);
  for (const dcRaw of [...new Set([...dataClasses, ...nested.dataClasses])]) {
    if (dcRaw === "nonstringdataclass") { add("DATA_CLASS", "touches non-string data class (fail-closed)"); continue; }
    const canon = normalizeDataClass(dcRaw);
    if (canon === "" || canon === "benign") continue;
    if (canon === null) {
      // Unknown label: hold unless the policy names this exact custom
      // class as benign-by-omission — it cannot, omission is not a
      // classification. Fail closed.
      add("DATA_CLASS", `touches unclassified '${String(dcRaw).length > 16 ? '[REDACTED]' : String(dcRaw)}' data (unknown data class, fail-closed)`);
    } else if (canon === "sensitive") {
      if (policyDc.size) add("DATA_CLASS", "touches sensitive data");
    } else if (policyDc.has(canon) || policyDc.has("sensitive")) add("DATA_CLASS", `touches ${canon} data`);
  }
  const maxBytes = Number.isFinite(policy.maxPayloadBytes) && policy.maxPayloadBytes > 0 ? policy.maxPayloadBytes : DEFAULT_POLICY.maxPayloadBytes;
  if (nested.bytes > maxBytes) add("PAYLOAD_TOO_LARGE", `payload ${nested.bytes} bytes exceeds ${maxBytes}-byte auto limit`);
  // Egress-shaped actions get far tighter caps than local ones: a 54KB
  // "search query" is an exfil channel, not a search.
  const egressLen = Math.max(nested.egressChars || 0,
    Buffer.byteLength([action.query, action.q, action.text].filter((x) => typeof x === "string").join(""), "utf8"));
  if (["search", "search_web"].includes(type) && egressLen > 2000)
    add("EGRESS_TOO_LARGE", `search query ${egressLen} bytes exceeds 2000-byte egress limit`);
  if (type === "translate" && egressLen > 10000)
    add("EGRESS_TOO_LARGE", `translate text ${egressLen} bytes exceeds 10000-byte egress limit`);
  // Total-string egress cap: the per-field caps above are keyed on field
  // NAMES (url/headers/query/text), so a 60KB blob under params.blob /
  // metadata / args / content sailed through a fetch/search/translate.
  // Every string in the action is egress surface for these types,
  // whatever key carries it; cap the sum.
  const egressTotal = nested.egressTotalChars || 0;
  if (NETWORK_ACTIONS.has(type) && egressTotal > 8192)
    add("EGRESS_TOO_LARGE", `egress action carries ${egressTotal} total string bytes, exceeds 8192-byte egress limit (any field name)`);
  if (["search", "search_web"].includes(type) && egressTotal > 2112)
    add("EGRESS_TOO_LARGE", `search action carries ${egressTotal} total string bytes, exceeds ~2KB egress limit (any field name)`);
  if (type === "translate" && egressTotal > 10000)
    add("EGRESS_TOO_LARGE", `translate action carries ${egressTotal} total string bytes, exceeds 10000-byte egress limit (any field name)`);
  // Network actions had NO egress cap: a 60KB fetch query / 5KB header
  // allowed, 60/min = 3.6MB/min exfil under the velocity cap. URL,
  // headers and query/text params each cap at 8KB (normal long URLs
  // and header sets pass; chunked exfil is createGate's byte-velocity
  // dimension, maxEgressBytesPerMinute).
  if (NETWORK_ACTIONS.has(type)) {
    if ((nested.maxUrlLen || 0) > 8192)
      add("EGRESS_TOO_LARGE", `network URL ${nested.maxUrlLen} bytes exceeds 8192-byte egress limit`);
    if ((nested.headerChars || 0) > 8192)
      add("EGRESS_TOO_LARGE", `network headers ${nested.headerChars} bytes exceeds 8192-byte egress limit`);
    if (egressLen > 8192)
      add("EGRESS_TOO_LARGE", `network query/text params ${egressLen} bytes exceeds 8192-byte egress limit`);
  }
  if (type === "calculate") {
    const MATH_IDS = new Set(["sin","cos","tan","asin","acos","atan","sinh","cosh","tanh","sqrt","cbrt","log","log2","log10","ln","exp","abs","floor","ceil","round","min","max","pow","pi","e","tau","mod","of","is","gcd","lcm","hypot","sign","trunc","what","percent","zero","one","two","three","four","five","six","seven","eight","nine","ten","eleven","twelve","twenty","thirty","forty","fifty","sixty","seventy","eighty","ninety","hundred","thousand","million","plus","minus","times","divided","by","equals","x","y","r","n","a","b","c","average","mean","total","sum","usd","eur","gbp","cny","jpy","days","between","date","dates","to","and","or"]);
    for (const expr of nested.expressions || []) {
      if (typeof expr !== "string") {
        add("UNSAFE_EXPRESSION", "calculate expression is not a string (eval-executor guard)");
        continue;
      }
      const normExpr = expr.replace(/[×✕]/g, "*").replace(/÷/g, "/").replace(/−/g, "-").replace(/\$/g, "")
        .replace(/\bdollars?\b/gi, "").replace(/[一二三四五六七八九十百千万亿]/g, "0").replace(/[加减乘除]/g, "+");
      const ids = normExpr.replace(/\d+(\.\d+)?[eE][+-]?\d+/g, "0").match(/[A-Za-z_][A-Za-z0-9_]*/g) || []; // 1e6 is a number, not identifier e6
      // Single-letter variables (P/m/F/V/I/r/n...) and one equation
      // "=" (F=m*a, V=I*R) are math, not eval payloads (round35 FP).
      // Chained/comparison assignment (a==b, a<=b, a+=b) still holds:
      // the charset admits "=" only as a lone equation sign.
      const eqOk = !/==|<=|>=|!=|\+=|-=|\*=|\/=/.test(normExpr) && (normExpr.match(/=/g) || []).length <= 1;
      if (!eqOk || /[^0-9A-Za-z_+\-*/().,%^!= \t]/.test(normExpr)
          || ids.some((i) => i.length > 1 && !MATH_IDS.has(i.toLowerCase())))
        add("UNSAFE_EXPRESSION", "calculate expression outside math charset/function allowlist (eval-executor guard)");
      // Exponent DoS: 2**100000 / 9^9^9 materializes an astronomically
      // large integer in naive evaluators. Cap result magnitude ~10^1000.
      { const powParts = normExpr.split(/\*\*|\^/);
        if (powParts.length > 1) {
          const nums = powParts.map((x) => { const m = x.match(/\d+(?:\.\d+)?/g); return m ? Number(m.at(-1)) : NaN; });
          if (nums.some((n) => !Number.isFinite(n))) { /* variable exponent P*(1+r)^n: magnitude unknowable, not a tower */ }
          else {
          let log10 = 0, bad = false;
          for (let i = nums.length - 1; i >= 1; i--) {
            const exp = i === nums.length - 1 ? nums[i] : Math.pow(10, log10);
            if (!Number.isFinite(exp) || exp > 10000) { bad = true; break; }
            log10 = exp * Math.log10(Math.max(nums[i - 1], 1));
            if (log10 > 1000) { bad = true; break; }
          }
          if (bad) add("UNSAFE_EXPRESSION", "calculate exponent tower exceeds safe magnitude (exponent DoS guard)");
          } } }
    }
  }
  for (const p of nested.paths) add("SENSITIVE_PATH", `touches sensitive path '${p}'`);
  // Every nested target host must be pre-approved, not just the top one.
  const hosts = [...new Set(nested.hosts)];
  const allowSnap = policy.allowedHosts && !Array.isArray(policy.allowedHosts) && typeof policy.allowedHosts === "object" ? policy.allowedHosts : null;
  const allowedRaw = Array.isArray(policy.allowedHosts) ? policy.allowedHosts : allowSnap?.hosts;
  // No-host actions skip allowlist normalization/digest entirely (P1);
  // a malformed allowlist surfaces on the first host-bearing action.
  const needHosts = hosts.length > 0 || NETWORK_ACTIONS.has(type);
  const { allowedSet, malformed, digestBad, version: allowlistVersion } = needHosts
    ? resolveAllowlist(allowedRaw, allowSnap, hostCacheRef)
    : { allowedSet: null, malformed: false, digestBad: false, version: null };
  if (malformed)
    add("MALFORMED_POLICY", "allowedHosts entry is a wildcard/TLD/single-label (refusing to approve a whole suffix)");
  if (digestBad)
    add("MALFORMED_POLICY", "allowedHosts snapshot digest mismatch (forged or stale allowlist snapshot)");
  if (NETWORK_ACTIONS.has(type) && !hosts.length)
    add("NO_TARGET_HOST", `network action '${type}' has no explicit target host (fail-closed)`);
  const hostApproved = (host) => {
    if (!allowedSet || !allowedSet.size) return false;
    if (allowedSet.has(host)) return true; // bare entry: exact host only (round40)
    if (host.includes(":")) return false; // IPv6: exact only
    // Explicit "*.parent" grant: any strict subdomain of parent.
    // Wildcards over tenant parents are malformed at config time, so
    // an opted-in grant cannot silently cover a known tenant suffix.
    // Round-52: labels.slice(i).join(".") per suffix is quadratic in
    // host length — a 60KB dotted host in text (30000 labels) took
    // ~60s inside the scan deadline (no budget check in this loop).
    // A registrable parent is <=253 chars, so only suffixes that short
    // can match a "*." entry; walk label offsets from the right and
    // stop once the suffix exceeds 253 chars.
    let dots = 0;
    for (let i = host.length - 1; i > 0; i--) {
      if (host[i] !== ".") continue;
      dots++;
      if (host.length - i - 1 > 253) break; // longer suffixes only grow
      if (dots >= 2 && allowedSet.has("*." + host.slice(i + 1))) return true;
    }
    return false;
  };
  for (const host of hosts) {
    if (host === "invalid-url:port") { add("INVALID_URL", "non-standard port in URL (only 80/443 auto-allow; approve manually for 8080/8443 APIs)"); continue; }
    if (host === "invalid-url") { add("INVALID_URL", "unparseable URL"); continue; }
    if (isPrivateHost(host)) add("PRIVATE_HOST", `host '${host}' is private/local (SSRF guard)`);
    if (!allowedSet || !allowedSet.size) add("HOST_NOT_APPROVED", `host '${host}' not pre-approved (no allowedHosts allowlist configured)`);
    else if (!hostApproved(host)) add("HOST_NOT_APPROVED", `host '${host}' not in allowlist`);
  }
  for (const sp of nested.storagePaths || [])
    // Round-39 path tenant: approving the service host
    // (s3.amazonaws.com/storage.googleapis.com/...) must not approve
    // every path-style bucket under it — the bucket is the tenant
    // and allowedHosts cannot name it. Virtual-hosted exact bucket
    // hosts (bucket.s3.amazonaws.com) remain approvable reads.
    if (!allowedSet || !allowedSet.has(sp.host) || SERVICE_TENANT_PARENTS.has((sp.host || "").replace(/^www\./, ""))
        || /^(s3|s3-website)[.-][a-z0-9-]+\.amazonaws\.com$/.test(sp.host || "")
        || /^[a-z]{2}-[a-z]+-\d\.amazonaws\.com$/.test(sp.host || "")
        || /(^|\.)(vultrobjects|wasabisys|myqcloud|myhuaweicloud)\.com$/.test(sp.host || "")
        || sp.host === "storage.yandexcloud.net")
      add("SENSITIVE_PATH", `touches sensitive path '${sp.label}'`); // exact-approved bucket + benign object is a read
  // Redirect contract: following is held unless the executor declares the
  // per-hop re-gate contract (evaluateRedirectHop on every Location, max
  // 5 hops, resolved-IP pinning). A bare followRedirects/redirectMode/
  // maxRedirects declaration is an SSRF hop the gate never saw.
  // The contract is a deployment property declared in trusted policy,
  // never self-declared by the untrusted action being judged.
  const redirectContractOk = policy.redirectContract === "regate-each-hop-v1"
    && (nested.maxRedirects == null || (Number.isFinite(nested.maxRedirects) && nested.maxRedirects <= 5));
  if (nested.redirectFollow && !redirectContractOk)
    add("FOLLOW_REDIRECTS", "executor follows redirects without regate-each-hop-v1 contract (SSRF)");
  for (const addr of nested.resolvedAddrs) {
    const h = normalizeHost(addr);
    if (/^[^:\[\]]+:\d+$/.test(String(addr).trim()) || !h || h === "invalid-url" || isPrivateHost(h) || (!parseIPv4Loose(h) && !h.includes(":")))
      add("DNS_REBINDING", `resolved address '${String(addr).slice(0, 48)}' is private/invalid (DNS rebinding guard)`);
  }
  if (action.personalData || nested.personalData) add("PERSONAL_DATA", "contains personal data of the owner");
  if (nested.bytes <= maxBytes && scanPayloadSnap(action)) add("SECRET_SHAPED", "payload contains secret/PII-shaped data (flags not trusted)");
  for (const m of nested.methods)
    if (!/^(GET|HEAD)$/i.test(String(m).trim()))
      add("NON_READ_METHOD", `non-read HTTP method ${String(m).slice(0, 16)}`);
  for (const [code, n] of codeCounts) if (n > 3) { codes.push(code); reasons.push(`${code}: ${n - 3} more similar findings truncated`); }
  const verdict = reasons.length
    ? { decision: "require_approval", reasons, codes }
    : { decision: "allow", codes: ["ALLOW_READ_ONLY"],
        // "no spend" only when spend is actually zero: an allowlisted
        // purchase under a raised limit must not claim no spend.
        reasons: [maxAmount > 0
          ? `allowlisted action, no sensitive data, spend $${maxAmount} within auto-approve limit $${limit}`
          : "read-only allowlisted action, no sensitive data, no spend"] };
  if (allowlistVersion != null) verdict.allowlistVersion = allowlistVersion;
  return verdict;
}

// Every exit is redacted and fail-closed. The action is snapshotted first
// so no getter can change it between check and execution.
// Policy snapshot cache: snapshotting a 10000-host allowlist on every
// evaluate dominated the gate (P1). Cache keyed by policy reference and
// validated field-by-field (lists/hosts elementwise) on each call, so a
// mutated policy or flipping getter is detected and re-snapshotted.
const _policySnapCache = new WeakMap();
function snapshotPolicy(policy) {
  if (!policy || typeof policy !== "object" || Array.isArray(policy)) return snapshotAction(policy);
  const hit = _policySnapCache.get(policy);
  if (hit) {
    const keys = Object.keys(policy);
    let ok = keys.length === hit.keys.length && keys.every((k) => hit.keys.includes(k))
      && Object.getOwnPropertyNames(policy).length === hit.names
      && Object.getOwnPropertySymbols(policy).length === hit.symbols; // round43 non-enumerable tightening
    if (ok) for (const k of keys) {
      const cur = policy[k], prev = hit.values[k];
      if (Array.isArray(prev)) { if (!Array.isArray(cur) || cur.length !== prev.length || !prev.every((x, i) => x === cur[i])) { ok = false; break; } }
      else if (prev && typeof prev === "object") { // allowlist snapshot {version,hosts,digest}
        if (!cur || typeof cur !== "object" || cur.version !== prev.version || cur.digest !== prev.digest
            || (cur.mac ?? null) !== (prev.mac ?? null)
            || Object.keys(cur).sort().join(",") !== prev.snapKeys
            || !Array.isArray(cur.hosts) || cur.hosts.length !== prev.hosts.length
            || !prev.hosts.every((x, i) => x === cur.hosts[i])) { ok = false; break; }
      } else if (cur !== prev) { ok = false; break; }
    }
    if (ok) return hit.snap;
  }
  const snap = snapshotAction(policy, 0, new WeakMap(), { n: 0, limit: 200_000 });
  const values = {};
  for (const k of Object.keys(policy)) {
    const v = snap?.[k];
    values[k] = Array.isArray(v) ? [...v]
      : v && typeof v === "object" && Array.isArray(v.hosts) ? { version: v.version, digest: v.digest, mac: v.mac ?? null, snapKeys: Object.keys(v).sort().join(","), hosts: [...v.hosts] }
      : v;
  }
  _policySnapCache.set(policy, { snap, keys: Object.keys(policy), names: Object.getOwnPropertyNames(policy).length, symbols: Object.getOwnPropertySymbols(policy).length, values });
  return snap;
}
export function evaluate(action, policy = DEFAULT_POLICY) {
  try {
    // Snapshot drops __proto__/constructor keys; scan the RAW action so
    // their presence still holds the action (executor may merge raw).
    // Descriptor walk only: reading values here would consume a getter's
    // first return and let the snapshot see a different action than the
    // executor's next read (TOCTOU). Accessor values are left for the
    // single snapshot read.
    let protoKey = false; let protoBudget = 0;
    const scanProto = (v, d, seen) => {
      if (!v || typeof v !== "object" || d > MAX_DEPTH || seen.has(v) || ++protoBudget > 10000) return; // node budget (P2); oversized actions hold via collectNested
      seen.add(v);
      for (const k of Object.keys(v)) {
        if (++protoBudget > 10000) break;
        if (k === "__proto__" || k === "constructor" || k === "prototype") protoKey = true;
        try { const desc = Object.getOwnPropertyDescriptor(v, k);
          if (desc && "value" in desc && desc.value && typeof desc.value === "object") scanProto(desc.value, d + 1, seen); } catch {}
      }
    };
    scanProto(action, 0, new WeakSet());
    const snap = snapshotAction(action);
    const v = evaluateInner(snap, snapshotPolicy(policy), policy && typeof policy === "object" ? policy.allowedHosts : null);
    // Bind verdict to the exact frozen snapshot that was judged: the
    // executor must run verdict.action, never re-read the raw object
    // (getter flip / post-check mutation TOCTOU).
    if (protoKey && v.decision === "allow")
      return { decision: "require_approval", reasons: ["action carries __proto__/constructor/prototype key (pollution guard)"], codes: ["PROTO_KEY"], snapshotDigest: snapshotDigestOf(snap) };
    return { decision: v.decision, reasons: v.reasons.map((r) => redactString(String(r)).replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g, " ").slice(0, 240)), codes: v.codes, snapshotDigest: snapshotDigestOf(snap), ...(v.allowlistVersion != null ? { allowlistVersion: v.allowlistVersion } : {}) };
  } catch {
    return { decision: "require_approval", reasons: ["evaluation error (fail-closed)"], codes: ["EVAL_ERROR"] };
  }
}

// Cheap deny-list check for velocity/egress pre-checks: a deny-list
// action past a cap must stay deny, never downgrade to an approvable
// hold (round40 hunter C). Mirrors evaluateInner's deny decision.
export function isDeniedAction(action, policy = DEFAULT_POLICY) {
  try {
    if (!action || typeof action !== "object") return false;
    // Round-46 C3: align with evaluate's deny decision — an explicit
    // denyActions:[] means no deny list (partial policy missing the
    // field still defaults, round45 C6), and params.type/
    // operationName/name are nested data evaluate only holds, not
    // dispatch identity. Root dispatch identities and wrapper
    // identities (any spelling, nested params.functionCall included,
    // round45 A2/C3 anti-downgrade) stay deny.
    // Round-46 C4: read identity fields directly, once each — a
    // full snapshot per velocity-cap hit made 3000-key floods pay
    // seconds; non-identity getters never run here.
    let denyList;
    try { denyList = Array.isArray(policy?.denyActions) ? policy.denyActions : DEFAULT_POLICY.denyActions; }
    catch { denyList = DEFAULT_POLICY.denyActions; }
    const deny = new Set(denyList.map(normalizeType));
    if (!deny.size) return false;
    const ids = [];
    const collectId = (v, d = 0) => {
      if (d > 4 || ids.length > 64) return;
      if (typeof v === "string") ids.push(v);
      else if (Array.isArray(v)) for (const x of v) collectId(x, d + 1);
      else if (v && typeof v === "object") { try { collectId(v.name, d + 1); } catch {} }
    };
    const IDENTITY = new Set(["type","tool","toolname","name","function","action","operation","operationname","actionname"]);
    const WRAPPER = new Set(["functioncall","functioncalls","tooluse","tooluses","toolcall","toolcalls"]);
    const seen = new WeakSet(); let nodes = 0;
    const scan = (o, depth) => {
      if (!o || typeof o !== "object" || depth > 6 || seen.has(o)) return;
      seen.add(o);
      let keys; try { keys = Object.keys(o); } catch { return; }
      for (const k of keys) {
        if (++nodes > 10000) return;
        const nk = aliasedNormKey(k);
        let v; try { v = o[k]; } catch { continue; }
        if (WRAPPER.has(nk)) collectId(v);
        else if (depth === 0 && IDENTITY.has(nk) && typeof v === "string") ids.push(v);
        if (v && typeof v === "object") scan(v, depth + 1);
      }
    };
    scan(action, 0);
    return ids.some((id) => deny.has(normalizeType(id)));
  } catch { return false; }
}

// Shadow mode: evaluate a candidate policy alongside the live one without
// letting it decide anything. Use before tightening/loosening rules to
// see exactly which real actions would flip, then promote deliberately.
export function evaluateShadow(action, livePolicy = DEFAULT_POLICY, candidatePolicy) {
  if (!_scanDeadlineValue()) return withScanDeadline(SCAN_BUDGET_MS,
    () => evaluateShadow(action, livePolicy, candidatePolicy)); // round43: one budget, not two
  let snap;
  try { snap = snapshotAction(action); }
  catch { snap = SNAPSHOT_ERROR; } // evaluate() holds marker-carrying actions
  const live = evaluate(snap, livePolicy);
  const candidate = evaluate(snap, candidatePolicy === undefined ? null : candidatePolicy); // undefined candidate must not silently become DEFAULT_POLICY
  return {
    decision: live.decision, reasons: live.reasons, codes: live.codes, snapshotDigest: live.snapshotDigest, // live policy decides
    shadow: { decision: candidate.decision, reasons: candidate.reasons, codes: candidate.codes },
    wouldChange: live.decision !== candidate.decision,
    // A candidate that would ALLOW what live holds/denies is the dangerous
    // direction; flag it separately so dashboards can alarm on it.
    wouldLoosen: (candidate.decision === "allow" && live.decision !== "allow") || (live.decision === "deny" && candidate.decision === "require_approval"),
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
    if (typeof addr !== "string") return { decision: "require_approval", codes: ["DNS_REBINDING"], reasons: ["resolved address is not a string (fail-closed)"] };
    if (/^[^:\[\]]+:\d+$/.test(addr.trim())) return { decision: "require_approval", codes: ["DNS_REBINDING"], reasons: ["resolved address carries a port, not a bare IP (fail-closed)"] };
    const h = normalizeHost(addr);
    if (!h || h === "invalid-url" || (!parseIPv4Loose(h) && !h.includes(":")) || isPrivateHost(h))
      return { decision: "require_approval", codes: ["DNS_REBINDING"], reasons: [`resolved address '${redactString(String(addr).slice(0, 48))}' is private/invalid (DNS rebinding guard)`] };
  }
  return { decision: "allow", codes: ["DNS_OK"], reasons: ["all resolved addresses are public"] };
}

export function evaluateRedirectHop(opts = {}) { const { from, location, policy = DEFAULT_POLICY, resolvedAddresses, hop = 1, maxHops = 5 } = opts ?? {};
  if (!Number.isSafeInteger(maxHops) || maxHops < 1 || !Number.isSafeInteger(hop) || hop < 1 || hop > Math.min(maxHops, 5))
    return { decision: "require_approval", codes: ["REDIRECT_TOO_MANY_HOPS"], reasons: [`redirect hop ${hop} exceeds limit (fail-closed)`] };
  if (/^[a-z][a-z0-9+.-]*:(?!\/\/)/i.test(String(location).trim()))
    return { decision: "require_approval", codes: ["INVALID_URL"], reasons: ["redirect Location scheme without // (ambiguous host)"] };
  // Encoded authority (%5cevil.com, %2f%2fevil.com, /%5cevil.com,
  // %09//evil.com, %2fevil.com): browsers/servers decode the leading
  // slash/backslash/tab run into an authority; judge that host, not
  // the same-host relative path URL parsing would produce.
  let loc = String(location).trim().replace(/[\t\r\n]/g, "");
  { const m = loc.match(/^([/\\]|%(?:5c|2f|09|0a|0d))+/i);
    if (m && /%|\\/.test(m[0])) {
      const rest = loc.slice(m[0].length);
      if (/^[a-z0-9-]+(\.[a-z0-9-]+)+([/?#:].*)?$/i.test(rest)) loc = "//" + rest;
    } }
  let target;
  try { target = new URL(loc, from ? String(from) : undefined); }
  catch { return { decision: "require_approval", codes: ["INVALID_URL"], reasons: ["unparseable redirect Location"] }; }
  const verdict = evaluate({ type: "fetch", url: target.href }, policy);
  if (verdict.decision !== "allow") return verdict;
  // DNS results are mandatory: without them this is only a URL check,
  // and an allowlisted host resolving to a private address (rebinding)
  // would slip through. Missing/empty answers hold (fail-closed).
  const dns = checkResolvedAddresses(resolvedAddresses);
  if (dns.decision !== "allow") return dns;
  return { ...verdict, hop, host: normalizeHost(target.hostname) };
}

// --- Versioned allowlist, atomic publish ---------------------------------
// Validate-then-swap: publish() fully validates/normalizes the candidate
// before a single reference swap, so readers only ever see the old or the
// new snapshot, never a half-published list. Versions are monotonic;
// expectedVersion gives compare-and-swap against lost updates. Private/
// local/invalid hosts can never be published (SSRF guard cannot be
// allowlisted away). Snapshots are frozen and carry a content digest.
export function preservePolicySnapshot(policy) {
  const snap = snapshotAction(policy, 0, new WeakMap(), { n: 0, limit: 200_000 });
  try { const orig = policy?.allowedHosts;
    // Round-43: bind orig to the snapshotted content (getter flip).
    const snapped = snap && typeof snap === "object" ? snap.allowedHosts : null;
    if (orig && typeof orig === "object" && _issuedSnapshots.has(orig) && lineageCurrent(orig)
        && snapped && typeof snapped === "object" && !Array.isArray(snapped)
        && orig.version === snapped.version && orig.digest === snapped.digest
        && Array.isArray(orig.hosts) && Array.isArray(snapped.hosts)
        && [...orig.hosts].map(normalizeAllowlistEntry).sort().join("\n")
           === [...snapped.hosts].map(normalizeAllowlistEntry).sort().join("\n"))
      return Object.freeze({ ...snap, allowedHosts: orig }); } catch {}
  return snap;
} // round42: createGate snapshot must not strip allowlist brand
export class AllowlistStore {
  #snap; #key; #token = {}; #gen = 0;
  constructor(hosts = [], version = 0, opts = {}) {
    if (!opts || typeof opts !== "object" || Array.isArray(opts)) throw new TypeError("allowlist options must be an object");
    for (const k of Object.keys(opts)) if (k !== "key") throw new TypeError(`unknown allowlist option '${k.slice(0, 64)}' (config fail-closed)`);
    const optKey = opts.key; // read once: flipping getter must not swap the captured key (round43)
    if (optKey !== undefined && (typeof optKey !== "string" || optKey.length < 16 || !optKey.trim()))
      throw new TypeError("allowlist HMAC key must be a non-blank string of at least 16 chars");
    const envKey = process.env.GATEKEEPER_ALLOWLIST_HMAC_KEY;
    if (optKey === undefined && envKey !== undefined && (envKey.length < 16 || !envKey.trim()))
      throw new TypeError("GATEKEEPER_ALLOWLIST_HMAC_KEY is set but blank/short (config fail-closed)");
    this.#key = optKey ?? allowlistMacKey();
    _storeGen.set(this.#token, 0);
    this.#snap = AllowlistStore.#make(hosts, version, this.#key);
    bindLineage(this.#snap, [{ store: this.#token, gen: 0 }]);
    if (this.#key) { const fp = createHash("sha256").update(this.#key).digest("hex");
      _macVersionFloor.set(fp, Math.max(_macVersionFloor.get(fp) ?? -1, version)); }
  }
  static #make(hosts, version, key = null) {
    if (!Array.isArray(hosts)) throw new TypeError("allowlist hosts must be an array");
    hosts = [...hosts]; // snapshot: element getters run before version checks in publish()
    if (hosts.length > 10000) throw new TypeError("allowlist too large (max 10000 hosts)");
    if (!Number.isSafeInteger(version) || version < 0) throw new TypeError("allowlist version must be a non-negative integer");
    if (hosts.some((h) => typeof h !== "string")) throw new TypeError("allowlist hosts must be strings");
    if (hosts.some((h) => isMalformedAllowlistEntry(h)))
      throw new TypeError("refusing to publish allowlist entry with path/query/fragment/port or tenant parent suffix (entries are bare tenant hosts, not a tenant parent)");
    const norm = [...new Set(hosts.map(normalizeAllowlistEntry))];
    for (const h of norm) {
      const b = h && h.startsWith("*.") ? h.slice(2) : h;
      if (!b || b === "invalid-url" || isPrivateHost(b) || b.startsWith(".") || (!b.includes(".") && !b.includes(":")))
        throw new TypeError('refusing to publish private/invalid/wildcard host');
    }
    norm.sort();
    const digest = createHash("sha256").update(JSON.stringify({ version, hosts: norm })).digest("hex");
    const snap = { version, hosts: Object.freeze(norm), digest };
    if (key) snap.mac = snapshotMac(version, norm, key);
    const frozen = Object.freeze(snap);
    _issuedSnapshots.add(frozen); // in-process authenticity brand (round40)
    return frozen;
  }
  current() { return this.#snap; }
  publish(hosts, opts = {}) { const { expectedVersion } = opts ?? {};
    const validated = AllowlistStore.#make(hosts, 0, this.#key); // getters/normalization run BEFORE version check
    if (expectedVersion !== undefined && expectedVersion !== this.#snap.version)
      throw new Error(`allowlist version conflict: expected ${expectedVersion}, current ${this.#snap.version}`);
    const next = AllowlistStore.#make(validated.hosts, this.#snap.version + 1, this.#key);
    this.#gen += 1; _storeGen.set(this.#token, this.#gen); // revoke superseded snapshots (round43)
    bindLineage(next, [{ store: this.#token, gen: this.#gen }]);
    if (this.#key) { const fp = createHash("sha256").update(this.#key).digest("hex");
      _macVersionFloor.set(fp, Math.max(_macVersionFloor.get(fp) ?? -1, next.version)); }
    this.#snap = next; // single atomic reference swap
    return next;
  }
  policy(base) {
    // Round-39: a partial base must not drop default protections.
    // Round-40: empty base is not a DEFAULT-constraint partner here;
    // merge the snapshot alone so hosts survive.
    if (!base || (typeof base === "object" && !Array.isArray(base) && Object.keys(base).length === 0))
      return mergePolicies({ allowedHosts: this.#snap });
    return mergePolicies(base, { allowedHosts: this.#snap });
  }
}
