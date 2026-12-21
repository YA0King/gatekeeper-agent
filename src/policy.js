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
const stripInvisible = (x) => { x = String(x)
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
  .replace(INVISIBLE_RE, "").replace(/[\u2010-\u2015\u2212\ufe58\ufe63\uff0d]/g, "-"); };
// Confusable skeleton: Cyrillic/Greek/Armenian lookalikes read as Latin
// to humans and some executors; value scanning needs the same mapping
// key-name scanning already had.
const CONFUSABLES = { "\u0430":"a","\u0435":"e","\u043e":"o","\u0440":"p","\u0441":"c","\u0445":"x","\u0443":"y","\u0455":"s","\u0456":"i","\u0458":"j","\u04bb":"h","\u043a":"k","\u043c":"m","\u043d":"h","\u0442":"t","\u0432":"b","\u0410":"A","\u0412":"B","\u0415":"E","\u041a":"K","\u041c":"M","\u041d":"H","\u041e":"O","\u0420":"P","\u0421":"C","\u0422":"T","\u0425":"X","\u03b1":"a","\u03b5":"e","\u03bf":"o","\u03c1":"p","\u03c4":"t","\u03bd":"v","\u03ba":"k","\u03c7":"x","\u0454":"e","\u0561":"a","\u0585":"o","\u0578":"n","\u057d":"u","\u13aa":"A","\u13ac":"E","\u13b7":"H","\u13df":"I","\u13d2":"K","\u13a0":"M","\u13a9":"O","\u13a2":"P","\u13d5":"T","\u13b3":"W","\u13a1":"X","\u13c0":"Y","\u13c2":"Z" };
export const skeleton = (x) => /[^\x00-\x7f]/.test(x)
  ? [...stripInvisible(x)].map((c) => CONFUSABLES[c] || c).join("") : x;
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
  /\\?["']?\b(sk|pk|[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}|api[_-]?key|access[_-]?token|refresh[_-]?token|token|secret|password|passwd|credential|authorization|cookie|otp|cvv|contraseña|mot de passe|パスワード|비밀번호|пароль|كلمة المرور|parola d'ordine|hasło|şifre|mật khẩu|รหัสผ่าน|पासवर्ड|código de verificación|bestätigungscode|認証番号|인증번호|passwort|wachtwoord|senha)\\?["']?\s*[:=]\s*\\?["']?[^\s",}']+/gi,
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
  /\b\d{8,10}:[A-Za-z0-9_-]{30,}\b/g,
  /\bAGE-SECRET-KEY-1[A-Z0-9]{20,}\b/g,
  /\bxprv[A-Za-z0-9]{50,}\b/g,
  /[?&](?:sig|signature|auth|api[_-]?key|access[_-]?token|x-amz-signature|x-goog-signature)=[^&\s"']{4,}/gi,
  /\bauthorization\s*[:=]\s*(?:basic|bearer|digest|token)?\s*[^\s,;"]+/gi,
  /\b(?:set-)?cookie\s*[:=][^\n\r]+/gi,
  /[a-z][a-z0-9+.-]{0,31}:\/\/[^\s/@:]*:[^/@]+@[^\s/]+/gi,
  /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b/g,
  /(?<!\d)\d{3}[-. ]\d{2}[-. ]\d{4}(?!\d)/g,
  /\b[A-Za-z]{2}\d{2}[A-Za-z0-9]{11,30}\b/g,
  // Vendor token prefixes (round 9): each requires a long body so the
  // bare prefix in prose ("hf_ model", "fc- club") never matches.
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
  /\b\d{4} \d{4} \d{4}\b/g, // Aadhaar grouping
  /\b[A-Z]{5}\d{4}[A-Z]\b/g, // India PAN
  /\b[A-Z]{2}\d{6}[A-D]\b/g, // UK NI
  /\b\d{3}\.\d{3}\.\d{3}-\d{2}\b/g, // Brazil CPF
  /\b\d{17}[\dXx]\b/g, // CN resident ID (checksum-validated below)
  /\b[\w.+-]{1,64}\s*(?:\[at\]|\(at\))\s*[\w-]+\s*(?:\[dot\]|\(dot\)|\.)\s*[A-Za-z]{2,24}\b/gi, // obfuscated email
  /\b(?:ssn|social[ _-]?security(?:[ _-]?number)?)\s*[:=]?\s*\d{9}\b/gi,
  /\b(?:routing|account)\s+\d{8,}\b/gi,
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
  ["://"], ["sk", "pk", "api", "token", "secret", "password", "passwd", "credential", "authorization", "cookie", "otp", "cvv", "contraseña", "passe", "パスワード", "비밀번호", "пароль", "المرور", "ordine", "hasło", "şifre", "khẩu", "รหัสผ่าน", "पासवर्ड", "verificación", "bestätigungscode", "認証番号", "인증번호", "passwort", "wachtwoord", "senha"],
  ["session"], ["pin"], ["bearer"], ["eyj"], ["akia", "asia", "abia", "acca"], null,
  ["connect.sid", "phpsessid", "jsessionid", "asp.net_sessionid"], ["basic"],
  ["gh"], ["glpat-"], ["xox"], ["slack"], ["discord"], ["sk-"], ["aiza"], ["ya29."],
  ["npm_"], ["pypi-"], ["dop_v1_"], ["shpat_"], ["sg."], ["xai-"], ["0x"],
  ["sk_", "rk_"], ["whsec_"], ["github_pat_"], ["lin_api_"], ["ntn_"], ["hvs."],
  null, ["age-secret"], ["xprv"], ["sig", "signature", "auth", "api", "token"],
  ["authorization"], ["cookie"], ["://"], ["@"], null, null,
  ["gsk_"], ["r8_"], ["hf_"], ["pplx-"], ["tgp_"], ["sk"], ["key-"],
  ["accountkey="], ["sharedaccesskey="], ["sbp_"], ["sb_secret_"],
  ["cfat_"], ["cfut_"], ["atatt"], ["atctt"], ["secret_"], ["pat"],
  ["sq0"], ["gocspx-"], ["dp."], ["sntrys_"], ["nra"], ["glsa_"],
  ["pmak-"], ["figd_"], ["cfpat-"], ["pcsk_"], ["lsv2_"], ["tvly-"],
  ["fc-"], ["e2b_"], ["ak-"], ["rpa_"], ["nfp_"], ["ltai"], ["akid"],
  ["aklt"], ["xoxe"], ["1//"], null,
  ["re_"],["fw_"],["csk-"],["dckr_pat_"],["pscale_"],["shp"],["ck_","cs_"],["-us"],["sk_"],["ops_"],["sgp_"],["polar_oat_"],["pdl_"],["as-"],["absk"],["begin"],["putty"],["bc1"],null,["0x"],["pub"],null,null,null,null,null,["[at]","(at)"],["ssn","social"],["routing","account"],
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
const anchorPresence = (lower) => {
  if (lower === _anchorCacheLower) return _anchorCacheSet;
  const found = new Set();
  let v = 0;
  for (const ch of lower) {
    while (v && !_anchorTrie[v].next.has(ch)) v = _anchorTrie[v].fail;
    v = _anchorTrie[v].next.get(ch) || 0;
    for (const a of _anchorTrie[v].out) found.add(a);
  }
  _anchorCacheLower = lower; _anchorCacheSet = found;
  return found;
};
const patternMayMatch = (i, lower) => {
  const a = PATTERN_ANCHORS[i];
  if (!a) { // shape-only patterns mostly need a digit
    const src = SECRET_PATTERNS[i].source;
    if (src.includes("[MN]") || src.includes("[5KL]")) return true;
    return /\d/.test(lower);
  }
  const found = anchorPresence(lower);
  return a.some((x) => found.has(x));
};
// Sensitive key names matched by token, not substring: "shipping" (pin),
// "author" (auth) and "monkey" (key) are not secrets; "apiKey",
// "access_token", "privateKey" are.
const SENSITIVE_TOKENS = new Set(["key", "token", "secret", "password", "passwd", "pwd", "pass", "passphrase", "credential", "credentials", "private", "auth", "bearer", "cookie", "session", "otp", "cvv", "pin", "seed", "mnemonic", "apikey", "privatekey", "secretkey", "accesstoken", "authorization", "card", "ssn", "totp", "signature", "verification", "recovery", "routing", "account", "backup", "authkey","clientsecret","masterkey","encryptionkey","signingkey","sshkey","sessiontoken","refreshtoken","authtoken","appsecret","sharedsecret","passwordhash","passport","passportnumber","dateofbirth","dob","nationalid","taxid","driverslicense","driverlicense","aadhaar","pan","cpf","sin","iban","bankaccount","sortcode"]);
// Broad tokens (session/account/card/private/backup/verification/key/seed/
// pin/signature/recovery/routing) are ordinary metadata words: sessionId,
// accountId, cardType, verificationStatus, backupEnabled, private:true must
// not be held/redacted on name alone. They count only with a secret-shaped
// value (long/high-entropy/digit-string). Strong tokens (password/token/
// secret/...) count with any non-empty value. No value supplied (exported
// isSensitiveKey(k) contract) keeps the name-only answer.
const STRONG_TOKENS = new Set(["token","secret","password","passwd","pwd","pass","passphrase","credential","credentials","auth","bearer","cookie","otp","cvv","mnemonic","apikey","privatekey","secretkey","accesstoken","authorization","ssn","totp","authkey","clientsecret","masterkey","encryptionkey","signingkey","sshkey","sessiontoken","refreshtoken","authtoken","appsecret","sharedsecret","passwordhash","passport","passportnumber","dateofbirth","dob","nationalid","taxid","driverslicense","driverlicense","aadhaar","cpf","iban","bankaccount"]);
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
  // Grouped code: ABCD-1234-EFGH (groups of >=3, total >=6 alnum, with a
  // digit or all-caps groups — "well-known-thing" prose does not match).
  if (/^[A-Za-z0-9]{3,}(?:[-_ ][A-Za-z0-9]{3,})+$/.test(t)) {
    const alnum = t.replace(/[^A-Za-z0-9]/g, "");
    if (alnum.length >= 6 && (/\d/.test(t) || t === t.toUpperCase())) return true;
  }
  return false;
}
function secretShapedValue(tokens, v) {
  if (v == null || typeof v === "boolean") return false;
  if (isRecoveryCodeKey(tokens)) return recoveryCodeShaped(v);
  if (typeof v === "number" || typeof v === "bigint") {
    const d = String(v).replace(/\D/g, "");
    if (tokens.includes("card") && d.length >= 13) return true;
    if ((tokens.includes("pin") || tokens.includes("otp") || tokens.includes("cvv")) && d.length >= 3) return true;
    if (tokens.includes("routing") && d.length >= 8) return true;
    if (tokens.includes("account") && !tokens.includes("id") && d.length >= 8) return true; // accountId is an identifier, accountNumber is a credential
    if (tokens.includes("verification") && d.length >= 4 && d.length <= 8) return true;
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
    return digits.length >= 16;
  }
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
const PINYIN_SENSITIVE_KEYS = new Set(["mima", "siyao", "yanzhengma", "zhujici", "pingzheng", "pingju", "zhangmi", "yinhangka", "shenfenzheng", "miyao", "lingpai", "kouling", "anquanma", "shouquanma", "huifuma", "beifenma", "dongtaima", "tongxingma", "anhao", "huzhaohao", "zhongzi"]);
export function isSensitiveKey(k, value) { try { k = typeof k === 'string' ? k : String(k); } catch { return true; }
  if (normKeyLoose(k) === "credentials" && typeof value === "string"
      && ["omit","include","sameorigin"].includes(normKeyLoose(value))) return false; // fetch() option, not a credential
  if (/(助记词|种子短语|恢复短语|私钥|密码|验证码|身份证|银行卡|账密|凭证|凭据|密钥|秘钥|秘鑰|信用卡号|银行卡号|身份证号|备份短语|備份短語|令牌|口令|安全码|授权码|恢复码|备份码|动态码|通行码|暗号|护照号|种子|密保|安全答案|提示答案|助記詞|種子短語|恢復短語|私鑰|密碼|驗證碼|身份證|銀行卡|賬密|憑證|憑據|密鑰|安全碼|授權碼|恢復碼|備份碼|動態碼|通行碼|暗號|護照號|種子)/.test(stripInvisible(k).replace(/[\s\-_·]/g, ""))
      || PINYIN_SENSITIVE_KEYS.has(normKeyLoose(k)) || /(mima|siyao|yanzhengma|lingpai|miyao|kouling|zhujici)$/.test(normKeyLoose(k)) || ["contrasena","passwort","senha","parol","motdepasse","wachtwoord","haslo","heslo","jelszo","sifre","parola","lozinka","geslo"].includes(normKeyLoose(k)) || /(пароль|パスワード|비밀번호|암호|รหัสผ่าน|mậtkhẩu)/.test(k))
    return value === undefined || secretShapedValue(["password"], value) || (typeof value === "string" && value.trim().length >= 4) || typeof value === "number";
  const tokens = keyTokens(k);
  if (tokens.some((t) => ["count","length","limit","provider","method","policy","type"].includes(t))
      && (typeof value === "number" || (typeof value === "string" && value.length <= 16))) return false;
  if (tokens.includes("token") && tokens.some((t) => ["page","next","cursor","continuation","sync","delta"].includes(t))
      && typeof value === "string" && value.length < 64) return false; // pagination token
  const joined0 = tokens.join("");
  if (/(client|consumer|developer|license|activation|product|serial)key$/.test(joined0)
      || ["passcode","securitycode","accesscode","logincode","resetcode","confirmationcode","securityanswer","recoveryanswer"].includes(joined0))
    return !(value == null || typeof value === "boolean" || (typeof value === "string" && !value.trim()));
  const hit = tokens.some((t) => SENSITIVE_TOKENS.has(t) || /^(password|passwd|token|secret|apikey|pin|otp)\d+$/.test(t));
  if (!hit) return false;
  if (value === undefined) return true;
  const joined = tokens.join("");
  const strong = tokens.some((t) => STRONG_TOKENS.has(t) || /^(password|passwd|token|secret|apikey)\d+$/.test(t))
    || /(api|private|secret|access|session|auth)key$/.test(joined) || joined.endsWith("csrftoken") || joined === "cardnumber" || joined === "seedphrase" || joined === "recoveryphrase";
  if (strong) return !(value == null || typeof value === "boolean" || (typeof value === "string" && !value.trim()));
  if (tokens.includes("token") && typeof value === "string" && value.length < 12) return false; // pagination token
  return secretShapedValue(tokens, value);
}
const KV_RE = /(^|[\s{,;?&])"?([A-Za-z][A-Za-z0-9_-]{0,63})"?\s*[:=]\s*("[^"]*"|'[^']*'|[^\s",}']+)/g;
const CARD_RE = /\b(?:\d{13,19}|\d{4}(?:[ ._\/,:\t-]\d{4}){2,3}(?:[ ._\/,:\t-]\d{1,4})?|\d{4}[ -]\d{6}[ -]\d{5}|(?:\d[ ]){12,18}\d)\b/g; // grouped/contiguous only: irregular digit-dash runs (two dates concatenated across fields) are not cards
const PHONE_RE = /(?:\+\d{1,3}[\s.-]?)?(?:\(?\d{3}\)?[\s.-])\d{3,4}[\s.-]\d{4}\b|\(\d{3}\)\d{3,4}[\s.-]\d{4}\b|\b1[3-9]\d{9}\b|\+\d{10,15}\b/g;
const luhnOk = (digits) => { let sum = 0; for (let i = 0; i < digits.length; i++) { let d = +digits[digits.length - 1 - i]; if (i % 2) { d *= 2; if (d > 9) d -= 9; } sum += d; } return digits.length >= 13 && sum % 10 === 0; };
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
const _mnemonicCache = new Map();
export function containsMnemonic(s) {
  if (typeof s !== "string" || s.length < 12) return false;
  if (s.length > 1000) {
    const hit = _mnemonicCache.get(s);
    if (hit !== undefined) return hit;
    const r = containsMnemonicInner(s);
    if (_mnemonicCache.size > 16) _mnemonicCache.clear();
    _mnemonicCache.set(s, r);
    return r;
  }
  return containsMnemonicInner(s);
}
function containsMnemonicInner(s) {
  if (s.length > 262_144) { // chunked scan: bounded regex work, overlap covers phrases crossing a cut
    for (let i = 0; i < s.length; i += 131_072)
      if (containsMnemonic(s.slice(i, i + 262_144))) return true;
    return false;
  }
  if (containsZhMnemonic(s)) return true;
  if (s.length < 40) return false;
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
  return false;
}
function redactMnemonics(s) {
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
    const toks = [...s.matchAll(/\b[a-z]{3,8}\b/gi)].map((m) => ({ w: m[0].toLowerCase(), i: m.index, end: m.index + m[0].length }));
    const runs = [];
    for (const tok of toks) {
      const run = runs.at(-1), prev = run?.at(-1);
      const gapOk = prev && /^[ \t,;|/\n\r]+$/.test(s.slice(prev.end, tok.i));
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
function redactStringRaw(s) {
  let out = redactMnemonics(s);
  out = out.replace(/(助记词|助記詞|种子短语|種子短語|恢复短语|恢復短語|备份短语|備份短語|zhujici)\s*[:：=]\s*(?:[a-z]{3,8}[ \t]+){3,23}[a-z]{3,8}/gi, "$1:[REDACTED]");
  out = out.replace(/\b(fangwenlingpai|shuaxinlingpai|fangwenmiyao|kehuanduanmiyao)\s*[:=]\s*[^\s",}']+/gi, "[REDACTED]");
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
  out = out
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
  if (/\d/.test(out)) {
    out = out.replace(CARD_RE, (m) => luhnOk(m.replace(/\D/g, "")) ? "[REDACTED]" : m);
    out = out.replace(PHONE_RE, "[REDACTED]");
  }
  return out;
}
const _redactKeyCache = new Map();
function redactString(s) {
  // Short plain tokens (key names, enum values) cannot match any secret
  // pattern: the shortest labelled forms need [:=@], card/phone need
  // >=10 digits, token shapes need >=16 chars. DAG/key-dense redaction
  // paid the full pattern suite per 1-char key.
  if (s.length <= 8 && !/[:=@\x1b]/.test(s) && !/^\d+$/.test(s)) return s;
  if (s.length > 1_000_000) return "[REDACTED:oversized]"; // never regex-scan unbounded text at an exit boundary
  s = s.replace(/\x1b\[[0-9;]*[A-Za-z]/g, "").replace(/[\u202a-\u202e\u2066-\u2069]/g, ""); // ANSI/bidi display spoofing
  const out = redactStringRaw(s);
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
function scanString(s) {
  if (redactString(s) !== s) return true;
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
export function snapshotAction(value, depth = 0, seen = new WeakMap(), budget = { n: 0 }) {
  if (++budget.n > (budget.limit ?? 12000)) return DEPTH_EXCEEDED;
  if (typeof value === "function" || typeof value === "symbol") return SNAPSHOT_ERROR;
  if (value === null || typeof value !== "object") return value;
  if (seen.has(value)) return seen.get(value); // DAG shared ref: already validated+copied; enumerating its keys again is the quadratic blowup
  if (value instanceof Date) return (Object.getOwnPropertyNames(value).length || Object.getOwnPropertySymbols(value).length || Number.isNaN(value.getTime())) ? SNAPSHOT_ERROR : new Date(value.getTime());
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
    try { out[k] = snapshotAction(value[k], depth + 1, seen, budget); } catch { out[k] = SNAPSHOT_ERROR; }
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
  const enc = (v, d = 0) => {
    if (v && typeof v === "object") { if (seen.has(v)) return `["$ref",${seen.get(v)}]`; seen.set(v, seen.size); }
    if (d > MAX_DEPTH + 2) return '["$deep"]';
    if (v === undefined) return '["$undefined"]';
    if (v === null || typeof v === "boolean") return JSON.stringify(v);
    if (typeof v === "number") return Number.isFinite(v) ? JSON.stringify(Object.is(v, -0) ? 0 : v) : `["$number",${JSON.stringify(String(v))}]`;
    if (typeof v === "string") return JSON.stringify(v);
    if (typeof v === "bigint") return `["$bigint",${JSON.stringify(v.toString())}]`;
    if (v instanceof Date) return `["$date",${JSON.stringify(v.getTime())}]`;
    if (Array.isArray(v)) return '["$array",[' + v.map((x) => enc(x, d + 1)).join(",") + "]]";
    if (v && typeof v === "object")
      return '["$object",[' + Object.keys(v).sort().map((k) => "[" + JSON.stringify(k) + "," + enc(v[k], d + 1) + "]").join(",") + "]]";
    return '["$other"]';
  };
  try { return createHash("sha256").update(enc(value)).digest("hex"); }
  catch { return null; }
}

// Redaction is an exit boundary: it must never throw a secret back at the
// caller via an exception, and never leak through circular refs, BigInts,
// throwing getters, or secrets hiding in key names.
const benignBigNumberKey = (k, v) => {
  if (!k) return false;
  const n = String(k).toLowerCase().replace(/[^a-z0-9]/g, "");
  if (/(card|pan|ssn|accountnumber|routing)/.test(n)) return false;
  if (/(timestamp|datetime|epoch|createdat|updatedat|expiresat|expiry|date|time)$/.test(n))
    return Math.abs(v) <= 32_503_680_000_000; // ms through year 3000; beyond that is not a clock
  // A Luhn-valid, card-BIN-shaped number is a card even under an id key:
  // {id:4111111111111111} must not sail past the string form's hold.
  // Snowflake ids (19 digits / non-card BIN) stay benign.
  const digits = String(Math.trunc(Math.abs(v)));
  if (digits.length >= 13 && digits.length <= 19 && /^[23456]/.test(digits) && luhnOk(digits)) return false;
  if (n === "id" || n.endsWith("id") || n.endsWith("uuid") || n.endsWith("guid")) return true;
  return false;
};
export function redact(value) {
  const depth = 0, seen = new WeakSet(); // extra args must not skip exit scrub
  const out = redactInner(value, depth, seen);
  // Exit-boundary invariant: if the detector still sees a secret in the
  // redacted output (encoded / split-across-fields forms the per-string
  // pass cannot rewrite), drop the whole value rather than leak a
  // recoverable representation.
  if (depth === 0) { try {
    let hexLeaves = 0;
    const countHex = (v, d = 0) => { if (typeof v === "string" && /^[0-9a-f]{4,64}$/.test(v) && v.length % 2 === 0) hexLeaves += v.length >= 64 ? 1 : 0.5;
      else if (v && typeof v === "object" && d <= 12) for (const [k, x] of Object.entries(v))
        if (!["hash","prevHash","actionDigest","snapshotDigest","head","headMac"].includes(k)) countHex(x, d + 1); };
    countHex(out);
    const prune = (v, d = 0) => typeof v === "string" && /^[0-9a-f]{64}$/.test(v) && hexLeaves <= 1 ? ""
      : d > 12 || !v || typeof v !== "object" ? v
      : Array.isArray(v) ? v.map((x) => prune(x, d + 1))
      : Object.fromEntries(Object.entries(v).filter(([k, x]) => !isSensitiveKey(k, x)).map(([k, x]) => [k, prune(x, d + 1)]));
    if (scanPayload(prune(out))) {
      // Structure-preserving scrub: replacing a verdict/audit object
      // with the string "[REDACTED]" broke gate()'s return type, the
      // CLI exit code (fail-open 0) and the audit chain's own verify
      // (reasons must stay an array). Replace only offending leaves.
      const scrub = (v, d = 0) => {
        if (typeof v === "string") return scanPayload({ x: v }) ? "[REDACTED]" : v;
        if (d > 12 || !v || typeof v !== "object") return v;
        if (Array.isArray(v)) return v.map((x) => scrub(x, d + 1));
        return Object.fromEntries(Object.entries(v).map(([k, x]) =>
          [scanPayload({ x: k }) ? "[REDACTED]" : k, scrub(x, d + 1)]));
      };
      const scrubbed = scrub(out);
      if (!scanPayload(prune(scrubbed))) return scrubbed;
      // Split-across-fields residue no leaf owns: keep the container
      // shape, blank every string leaf.
      const blank = (v, d = 0) => typeof v === "string" ? "[REDACTED]"
        : d > 12 || !v || typeof v !== "object" ? v
        : Array.isArray(v) ? v.map((x) => blank(x, d + 1))
        : Object.fromEntries(Object.entries(v).map(([k, x], i) =>
          [["decision","reasons","codes","type","seq","hash","prevHash","ts"].includes(k) ? k : "[REDACTED:key" + i + "]", blank(x, d + 1)]));
      return (out && typeof out === "object") ? blank(out) : "[REDACTED]";
    }
  } catch { return "[REDACTED:error]"; } }
  return out;
}
function redactInner(value, depth = 0, seen = new WeakSet(), key = null, budget = { n: 0, chars: 0 }) {
  try {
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
    if (value instanceof String) return redactString(String(value));
    if (value instanceof Number || value instanceof Boolean) return "[REDACTED:type]";
    if (typeof value === "function" || typeof value === "symbol") return "[REDACTED:type]";
    if (Array.isArray(value)) {
      if (value.length > 10000) return "[REDACTED:oversized]"; // wide/sparse array DoS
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
          const asBytes = chunk.every((x) => x <= 255) ? Buffer.from(chunk).toString("utf8") : "";
          let asChars = ""; for (let i = 0; i < chunk.length; i += 1024) asChars += String.fromCharCode(...chunk.slice(i, i + 1024));
          if ((asBytes && scanPayload(asBytes)) || scanPayload(asChars)) return "[REDACTED]";
        }
      }
      if (seen.has(value)) return "[REDACTED:circular]";
      if (Object.keys(value).some((k) => !/^(0|[1-9]\d*)$/.test(k) || Number(k) >= value.length)) return "[REDACTED:type]";
      seen.add(value); // path set: shared (DAG) refs redact fully at each site; only true cycles are circular
      try {
        const arr = [];
        for (let i = 0; i < value.length; i++) { try { arr.push(redactInner(value[i], depth + 1, seen, key, budget)); } catch { arr.push("[REDACTED:error]"); } }
        return arr;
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
export function scanPayload(action) {
  if (action == null) return true; // misuse fails closed, not "clean"
  try { return scanPayloadSnap(snapshotAction(action)); }
  catch { return true; }
}
// Inner scan over an already-snapshotted action: evaluate() must not
// re-snapshot (and re-walk) a 6000-key action just to scan it.
function scanPayloadSnap(snap) {
  try {
    const strings = [], valueStrings = [], seen = new WeakSet(), keyed = [], pairs = [];
    let totalInvisible = 0;
    let sensitiveKey = false, marker = false, totalChars = 0, nodes = 0;
    const walk = (v, d, key = null) => {
      if (marker) return; // budget blown: oversized/key-dense payload is held, not deep-scanned (P2/P4)
      if (++nodes > 10000) { marker = true; return; }
      if (d > MAX_DEPTH) { marker = true; return; }
      if (v === DEPTH_EXCEEDED || v === SNAPSHOT_ERROR) { marker = true; return; }
      if (typeof v === "string") { totalChars += v.length; if (totalChars > 262_144) { marker = true; return; }
        if (/[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufe00-\ufe0e\u180b-\u180f\u00ad\u034f\u061c\ufff9-\ufffb\u0300-\u0301\u3164\uffa0\ufeff]|\udb40/.test(v)) { let inv = 0;
          for (const ch of v) { const n = ch.codePointAt(0);
            if ((n >= 0x200b && n <= 0x200c) || n === 0x200e || n === 0x200f || (n >= 0x202a && n <= 0x202e)
              || (n >= 0x2060 && n <= 0x206f) || (n >= 0xfe00 && n <= 0xfe0e) || (n >= 0xe0100 && n <= 0xe01ef)
              || n === 0x3164 || n === 0xffa0 || (n >= 0x180b && n <= 0x180f) || n === 0xfeff || n === 0x00ad
              || n === 0x034f || n === 0x061c || (n >= 0xfff9 && n <= 0xfffb) || (n >= 0x0300 && n <= 0x0301)) inv++; }
          totalInvisible += inv;
          if ((inv >= 32 && inv / [...v].length > 0.2) || totalInvisible >= 32) { marker = true; return; } }
        strings.push(v); valueStrings.push(v); if (key) keyed.push([key, v]); return; }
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
          if (asBytes) { strings.push(asBytes); valueStrings.push(asBytes); }
          strings.push(asChars); valueStrings.push(asChars);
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
        if (Array.isArray(v)) { v.forEach((x) => walk(x, d + 1, key)); return; }
        { const ent = Object.entries(v);
          const iE = ent.find(([k]) => ["i","index","seq","part","n"].includes(k.toLowerCase()));
          const vE = ent.find(([k]) => ["v","value","data","chunk"].includes(k.toLowerCase()));
          if (iE && vE && typeof vE[1] === "string" && Number.isFinite(Number(iE[1]))) pairs.push([Number(iE[1]), vE[1]]);
        }
        for (const [k, x] of Object.entries(v)) {
          if (marker) return;
          totalChars += k.length; if (totalChars > 262_144) { marker = true; return; }
          if (isSensitiveKey(k, x)) sensitiveKey = true;
          strings.push(k); walk(x, d + 1, k);
        }
      } finally { /* keep seen: shared subtree strings collected once; parent key check runs per site */ }
    };
    walk(snap, 0);
    if (sensitiveKey || marker) return true;
    const joined = strings.join("\n");
    // With <=1 value string, valueStrings.join("") is a substring of
    // joined (newline-boundary preserved) — scanning it again is pure
    // duplicate work on large single-field payloads.
    const sortedJoin = [...keyed].filter(([, v]) => v.length <= 128 && !v.includes("://"))
      .sort((a, b) => a[0].localeCompare(b[0], undefined, { numeric: true })).map(([, v]) => v).join("");
    const fragKeys = [...new Set(keyed.map(([k]) => k))].filter((k) => k.length >= 6 || /\d/.test(k));
    const sortedKeys = fragKeys.length >= 2 ? fragKeys.sort((a, b) => a.localeCompare(b, undefined, { numeric: true })).join("") : "";
    const pairJoin = [...pairs].sort((a, b) => a[0] - b[0]).map(([, v]) => v).join("");
    const pieceAll = valueStrings.filter((x) => x.length >= 4 && x.length <= 64 && !/\s/.test(x) && !x.includes("://"));
    if (pieceAll.length > 512) return true; // crowding beyond piece budget: fail closed
    const pieceSrc = pieceAll.slice(0, 512);
    const pieceOk = pieceSrc.length >= 3;
    const b64Pieces = pieceOk ? pieceSrc.filter((x) => /^[A-Za-z0-9+/=_-]{4,}$/.test(x)) : [];
    const pieceDecoded = b64Pieces.map((x) => { try { return Buffer.from(x, "base64url").toString("utf8"); } catch { return ""; } }).join("");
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
    const insertionKeys = [...new Set(keyed.map(([k]) => k))].join("");
    const sortedKeysDecoded = fragKeys.length < 2 ? "" : [...fragKeys].sort((a, b) => a.localeCompare(b, undefined, { numeric: true }))
      .map((k) => { const frag = k.replace(/^\d+[_-]?/, "");
        try { return Buffer.from(frag, "base64url").toString("utf8"); } catch { return frag; } }).join("");
    const sortedKeysReversed = fragKeys.length < 2 ? "" : [...fragKeys].sort((a, b) => a.localeCompare(b, undefined, { numeric: true }))
      .map((k) => [...k.replace(/^\d+[_-]?/, "")].reverse().join("")).join("");
    const variants = [...new Set([joined, sortedJoin, sortedKeys, insertionKeys, sortedKeysDecoded, sortedKeysReversed, pairJoin, pieceDecoded, pieceSubseqGated, pieceB32, pieceReversed, ...pieceCombo,
      [...valueStrings].reverse().join(""),
      ...(valueStrings.length > 1 ? [valueStrings.join("")] : []), stripInvisible(joined)])];
    for (const variant of variants) if (scanString(variant)) return true;
    // Split-across-fields: boundaries vanish at the join, so retest the
    // concatenated variant with word boundaries stripped.
    const concat = valueStrings.filter((x) => x.length <= 512 && !x.includes("://")).join("");
    for (const looseTarget of new Set([...valueStrings, concat, valueStrings.filter((x) => x.length <= 512 && !x.includes("://")).join(""), valueStrings.join("").includes("://") && valueStrings.join("").includes("@") ? valueStrings.join("") : "", sortedJoin, sortedKeys, sortedKeysDecoded, sortedKeysReversed, pairJoin, pieceDecoded, pieceSubseqGated, pieceB32, pieceReversed, ...pieceCombo])) {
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
          for (const m of looseTarget.matchAll(g)) if (cnIdOk(m[0])) return true;
          continue;
        }
        if (isBtcLegacyPattern(loose)) {
          const g = new RegExp(loose.source, loose.flags.includes("g") ? loose.flags : loose.flags + "g");
          for (const m of looseTarget.matchAll(g))
            for (let len = 26; len <= Math.min(52, m[0].length); len++)
              if (btcLegacyOk(m[0].slice(0, len))) return true;
          continue;
        }
        if (isIbanPattern(loose)) {
          const g = new RegExp(loose.source, loose.flags.includes("g") ? loose.flags : loose.flags + "g");
          for (const m of looseTarget.matchAll(g))
            for (let len = 15; len <= Math.min(34, m[0].length); len++)
              if (ibanOk(m[0].slice(0, len))) return true;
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
    const DECODE_ANCHOR = /(sk-|pk_|rk_|bearer|akia|gh[pousr]_|github_pat_|glpat-|xox|hooks\.slack|discord|aiza|ya29\.|npm_|pypi-|dop_v1|shpat_|sg\.|xai-|0x[0-9a-f]{64}|whsec_|lin_api_|ntn_|hvs\.|age-secret|xprv|gsk_|r8_|hf_|pplx-|tgp_|sbp_|sb_secret_|cfat_|cfut_|atatt|atctt|gocspx-|sntrys_|nra[lk]-|glsa_|pmak-|figd_|cfpat-|pcsk_|lsv2_|tvly-|fc-[0-9a-f]{16}|e2b_|rpa_|nfp_|ltai|akid|aklt|accountkey=|sharedaccesskey=|-----begin|mii[a-z0-9+/=]{24}|api[_-]?key|access[_-]?token|secret|password|passwd|credential|authorization|cookie|session|otp|cvv|seed phrase|mnemonic|recovery phrase|\d{8,10}:|\d{3}[-. ]\d{2}[-. ]\d{4}|[a-z]{2}\d{2}[a-z0-9]{11,30}|\d{13,}|\d[ ._-]\d|\+\d{7,})/i;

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
    const bytesToTexts = (buf) => {
      const texts = [];
      const t = buf.toString("utf8");
      if (plausibleText(t) || /^[\u2800-\u28ff\ue000-\uf8ff\s]+$/.test(t)
        || /(&#[xX]?[0-9a-fA-F]+;|\\[xu][0-9a-fA-F]{2,4}|(?:\d{2,3},){7,}|(?:[A-Za-z0-9][ .]){15,})/.test(t)) texts.push(t);
      if (/[\u2800-\u28ff\ue000-\uf8ff]|\udb40/.test(t) && !t.includes("\ufffd")) texts.push(t);
      { // embedded ASCII run inside binary blob (hex path differential)
        const runs = buf.toString("latin1").match(/[\x20-\x7e]{12,}/g);
        if (runs) for (const r of runs.slice(0, 8)) if (r !== t && /(sk-|ghp_|akia|bearer|password|secret|api[_-]?key|credential|@|-----begin|token)/i.test(r)) texts.push(r);
        // EBCDIC (cp037-ish letters/digits) transcode candidate
        let eb = ""; let ebOk = 0;
        for (const b of buf) {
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
      const fns = [...(zlibLike ? [gunzipSync, inflateSync] : []),
        ...(buf.length >= 8 && buf.length <= 8192 && !texts.length ? [inflateRawSync] : []),
        ...(buf.length >= 8 && buf.length <= 8192 && !texts.length ? [brotliDecompressSync] : []),
        ...(zstdLike && zstdDecompressSync ? [zstdDecompressSync] : [])];
      for (const fn of fns) {
        try { const d = fn(buf, { maxOutputLength: 65536 }).toString("utf8"); if (printable(d)) texts.push(d); } catch {}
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
      // Single-byte XOR: derive candidate keys from assumed anchor
      // plaintext at small offsets instead of brute-forcing 255 keys
      // over every garbage base64 decode (that was seconds per verdict).
      if (buf.length >= 16 && buf.length <= 512 && !texts.length && buf.some((b) => b < 9 || (b > 13 && b < 32))) {
        const anchors = ["sk-", "ghp_", "gho_", "AKIA", "Bearer", "password", "secret", "api_key", "api-key", "-----BEGIN", "xoxb-", "glpat-"];
        const keys = new Set();
        for (const a of anchors) for (let off = 0; off <= Math.min(16, buf.length - a.length); off++) {
          const k = buf[off] ^ a.charCodeAt(0);
          if (k && [...a].every((c, i) => (buf[off + i] ^ k) === c.charCodeAt(0))) keys.add(k);
        }
        for (const k of keys) {
          const d = Buffer.from(buf.map((b) => b ^ k)).toString("utf8");
          if (plausibleText(d)) texts.push(d);
        }
      }
      return texts;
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
    const b58decode = (str) => {
      const alpha = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
      let n = 0n;
      for (const c of str) { const i = alpha.indexOf(c); if (i < 0) return null; n = n * 58n + BigInt(i); }
      const hex = n.toString(16).padStart(2, "0");
      const lead = str.match(/^1*/)[0].length;
      return Buffer.concat([Buffer.alloc(lead), Buffer.from(hex.length % 2 ? "0" + hex : hex, "hex")]);
    };
    const _transformCache = new Map();
    const transforms = (str, depth = 0) => {
      const cacheKey = depth + "\0" + str;
      const hit = _transformCache.get(cacheKey);
      if (hit) return hit;
      const result = transformsInner(str, depth);
      if (_transformCache.size < 4096) _transformCache.set(cacheKey, result);
      return result;
    };
    const transformsInner = (str, depth = 0) => {
      const out = [];
      // Decoded garbage / prose words: all-lowercase letter runs carry
      // no encoding layer worth expanding (mnemonic scan already ran).
      if (depth > 0 && /^[a-z\s]+$/.test(str)) return out;
      if (str.includes("&")) { const ent = decodeEntities(str); if (ent !== str) out.push(ent); }
      if (/[^\x00-\x7f]/.test(str)) { const skel = skeleton(str); if (skel !== str) out.push(skel); }
      // Separator-wrapped encodings (MIME base64, spaced/colon hex):
      // strip separators and let candidate extraction judge the result.
      if (/[\s\-._:]/.test(str)) {
        const stripped = str.replace(/[\s\-._:]+/g, "");
        if (stripped.length >= 16 && stripped !== str) out.push(stripped);
      }
      // Segment-joined form: b64/hex split across URL path segments or
      // DNS labels reassembles when separators vanish.
      const segSrc = str.replace(/([?&;])[A-Za-z_][A-Za-z0-9_]*=/g, "$1");
      const segs = segSrc.split(/[^A-Za-z0-9+=_-]+/).filter(Boolean);
      const segJoined = segs.join("");
      if (segJoined.length >= 16 && segJoined !== str) out.push(segJoined);
      const subseqOk = (i, j) => { if (segs[i].endsWith("-") || segs[i].endsWith("_")) return true;
        const slice = segs.slice(i, j + 1);
        return slice.every((x) => x.length >= 4)
          && slice.filter((x) => /\d/.test(x) || (/[A-Z]/.test(x) && /[a-z]/.test(x))).length >= Math.ceil(slice.length / 2); };
      if (segs.length >= 2 && segs.length <= 16 && str.length <= 512 && segs.every((x) => x.length <= 64))
        for (let i = 0; i < segs.length; i++) { let acc = "";
          for (let j = i; j < segs.length; j++) { acc += segs[j];
            if (acc.length >= 16 && acc !== segJoined && subseqOk(i, j)) out.push(acc);
            if (acc.length > 2048) break; } }

      // UTF-7 modified base64 (+...-), quoted-printable (=XX),
      // \xXX / \u{...} / \U........ / %uXXXX / octal escapes,
      // decimal/hex char-code lists, CSS escapes.
      if (/\+[A-Za-z0-9+/]+-/.test(str)) out.push(str.replace(/\+([A-Za-z0-9+/]+)-/g, (_, b) => {
        try { const buf = Buffer.from(b, "base64"); const sw = Buffer.alloc(buf.length - buf.length % 2);
          for (let i = 0; i + 1 < buf.length; i += 2) { sw[i] = buf[i + 1]; sw[i + 1] = buf[i]; }
          return sw.toString("utf16le"); } catch { return _; } }));
      { const qp = str.replace(/=\r?\n/g, "");
        if (/(=[0-9A-Fa-f]{2}){4,}/.test(qp)) out.push(qp.replace(/=([0-9A-Fa-f]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)))); }
      if (/\\x[0-9a-fA-F]{2}/.test(str)) out.push(str.replace(/\\x([0-9a-fA-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16))));
      if (/\\u\{[0-9a-fA-F]+\}/.test(str)) out.push(str.replace(/\\u\{([0-9a-fA-F]+)\}/g, (_, h) => { const n = parseInt(h, 16); return n < 0x110000 ? String.fromCodePoint(n) : _; }));
      if (/\\U[0-9a-fA-F]{8}/.test(str)) out.push(str.replace(/\\U([0-9a-fA-F]{8})/g, (_, h) => { const n = parseInt(h, 16); return n < 0x110000 ? String.fromCodePoint(n) : _; }));
      if (/%u[0-9a-fA-F]{4}/.test(str)) out.push(str.replace(/%u([0-9a-fA-F]{4})/g, (_, h) => String.fromCharCode(parseInt(h, 16))));
      if (/(\\[0-7]{1,3}){4,}/.test(str)) out.push(str.replace(/\\([0-7]{1,3})/g, (_, o) => String.fromCharCode(parseInt(o, 8))));
      if (str.length >= 20 && /\d{2,3}[,;\s]/.test(str)) for (const m of str.matchAll(/(?:\d{2,3}[,;\s]+){7,}\d{2,3}/g))
        out.push(m[0].split(/[,;\s]+/).filter(Boolean).map((d) => String.fromCharCode(Number(d))).join(""));
      if (/^(?:\d{3}){8,}$/.test(str.trim())) { let dec = ""; const t = str.trim();
        for (let i = 0; i + 3 <= t.length; i += 3) dec += String.fromCharCode(Number(t.slice(i, i + 3))); out.push(dec); }
      if (/^(?:[01]{8}[\s]+){7,}[01]{8}$/.test(str.trim()))
        out.push(str.trim().split(/\s+/).map((b) => String.fromCharCode(parseInt(b, 2))).join(""));
      for (const m of str.matchAll(/(?:0x[0-9a-fA-F]{2}[\s,;]+){7,}0x[0-9a-fA-F]{2}/g))
        out.push(m[0].split(/[\s,;]+/).filter(Boolean).map((d) => String.fromCharCode(parseInt(d, 16))).join(""));
      { const singles = [...str.matchAll(/fromCharCode\s*\(\s*(\d{1,3})\s*\)/g)];
        if (singles.length >= 8) out.push(singles.map((m) => String.fromCharCode(Number(m[1]))).join("")); }
      if (/^(?:0x[0-9a-fA-F]{2}[,;\s]+){7,}0x[0-9a-fA-F]{2}$/.test(str.trim()))
        out.push(str.trim().split(/[,;\s]+/).map((d) => String.fromCharCode(parseInt(d, 16))).join(""));
      // Caesar shifts + Atbash (rot13 already below): only variants
      // containing a decode anchor are kept, bounding cost/false hits.
      if (depth < 3 && (str.match(/[a-zA-Z]/g) || []).length >= 8 && str.length <= 2048) {
        for (let shift = 1; shift < 26; shift++) {
          if (shift === 13) continue;
          const d = str.replace(/[a-zA-Z]/g, (c) => { const b = c <= "Z" ? 65 : 97; return String.fromCharCode(b + (c.charCodeAt(0) - b + shift) % 26); });
          if (/(sk-|gh[pousr]_|akia|bearer|password|secret|api[_-]?key|-----begin|xox|glpat-|token|credential)/i.test(d) || (/^[A-Za-z0-9+/=_-]+$/.test(d.trim()) && /\d/.test(d) && /[A-Z]/.test(d) && /[a-z]/.test(d))) out.push(d);
        }
        const at = str.replace(/[a-zA-Z]/g, (c) => String.fromCharCode((c <= "Z" ? 155 : 219) - c.charCodeAt(0)));
        if (/(sk-|gh[pousr]_|akia|bearer|password|secret|api[_-]?key|-----begin|xox|glpat-|token|credential)/i.test(at)) out.push(at);
      }
      if (/\\[0-9a-fA-F]{6}/.test(str)) out.push(str.replace(/\\([0-9a-fA-F]{6})/g, (_, h) => { const n = parseInt(h, 16); return n < 0x110000 ? String.fromCodePoint(n) : _; }));
      // char-code expressions: String.fromCharCode(115,107,...), [115,107,...]
      for (const m of str.matchAll(/(?:fromCharCode|fromCodePoint)\s*\(\s*([0-9,\s]{20,})\)/g))
        out.push(m[1].split(",").map((d) => String.fromCharCode(Number(d.trim()))).join(""));
      for (const m of str.matchAll(/\[\s*((?:\d{1,3}\s*,\s*){7,}\d{1,3})\s*\]/g))
        out.push(m[1].split(",").map((d) => String.fromCharCode(Number(d.trim()))).join(""));
      for (const m of str.matchAll(/\[\s*((?:0x[0-9a-fA-F]{1,2}\s*,\s*){7,}0x[0-9a-fA-F]{1,2})\s*\]/g))
        out.push(m[1].split(",").map((d) => String.fromCharCode(parseInt(d.trim(), 16))).join(""));
      if (/[0-9A-Z $%*+\-./:]{20,}/.test(str) && /[0-9]/.test(str)) { const c = (str.match(/[0-9A-Z $%*+\-./:]{20,}/)?.[0] || "").trim(); // base45
        const alpha = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"; const bytes = []; let ok = true;
        for (let i = 0; i + 3 <= c.length; i += 3) { const v = alpha.indexOf(c[i]) + alpha.indexOf(c[i + 1]) * 45 + alpha.indexOf(c[i + 2]) * 2025;
          if (v > 65535) { ok = false; break; } bytes.push(v >> 8, v & 255); }
        if (ok && bytes.length >= 8) { const t = Buffer.from(bytes).toString("utf8");
          if (/(sk-|ghp_|akia|bearer|password|secret|api[_-]?key|credential|@)/i.test(t)) out.push(t); }
      }
      if (/^[0-9A-Za-z]{20,}$/.test(str.trim()) && /[0-9]/.test(str) && /[A-Z]/.test(str) && /[a-z]/.test(str)) { const c = str.trim(); // base62 big-int
        try { let n = 0n; const alpha = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
          for (const ch of c) n = n * 62n + BigInt(alpha.indexOf(ch));
          let hex = n.toString(16); if (hex.length % 2) hex = "0" + hex;
          if (hex.length >= 16 && hex.length <= 8192) { const t = Buffer.from(hex, "hex").toString("utf8");
            if (/(sk-|ghp_|akia|bearer|password|secret|api[_-]?key|credential|@)/i.test(t)) out.push(t); } } catch {}
      }
      if (/[\u2800-\u28ff\ue000-\uf8ff]|\udb40|\udb80|\udbc0/.test(str)) {
        const bytes = [...str].map((c) => { const n = c.codePointAt(0);
          return n >= 0x2800 && n <= 0x28ff ? n - 0x2800
            : n >= 0xe000 && n <= 0xe0ff ? n - 0xe000
            : n >= 0xe0100 && n <= 0xe01ff ? n - 0xe0100
            : n >= 0xf0000 && n <= 0xf00ff ? n - 0xf0000 : -1; }).filter((b) => b >= 0);
        if (bytes.length >= 8) out.push(Buffer.from(bytes).toString("utf8"));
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
        if (dec.length >= 8) out.push(dec);
        if (decSlash.length >= 8) out.push(decSlash);
      }
      if (str.length <= 8192 && /^(?:[0-7]{3}){8,}$/.test(str.trim())) { // fixed-width octal
        let dec = ""; const t = str.trim();
        for (let i = 0; i + 3 <= t.length; i += 3) dec += String.fromCharCode(parseInt(t.slice(i, i + 3), 8));
        out.push(dec);
      }
      if (str.length <= 8192 && /(sierra|kilo|papa|alpha|bravo|charlie|delta|echo|foxtrot|golf|hotel|india|juliett|lima|mike|november|oscar|quebec|romeo|tango|uniform|victor|whiskey|xray|yankee|zulu)/i.test(str)) {
        const NATO = {alpha:"a",bravo:"b",charlie:"c",delta:"d",echo:"e",foxtrot:"f",golf:"g",hotel:"h",india:"i",juliett:"j",kilo:"k",lima:"l",mike:"m",november:"n",oscar:"o",papa:"p",quebec:"q",romeo:"r",sierra:"s",tango:"t",uniform:"u",victor:"v",whiskey:"w",xray:"x",yankee:"y",zulu:"z",dash:"-",hyphen:"-",underscore:"_"};
        const dec = str.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean).map((t) => NATO[t] || t).join("");
        if (dec.length >= 8) out.push(dec);
      }
      // rot47 (printable ASCII rotation)
      if (depth < 3 && str.length >= 12 && str.length <= 2048 && /[!-~]/.test(str)) {
        const r47 = str.replace(/[!-~]/g, (c) => String.fromCharCode(33 + (c.charCodeAt(0) - 33 + 47) % 94));
        if (/(sk-|gh[pousr]_|akia|bearer|password|secret|api[_-]?key|credential|-----begin)/i.test(r47)) out.push(r47);
      }
      // ascii85 / base85 (RFC1924 alphabet differs; try both)
      if (depth < 1 && str.length >= 20 && str.length <= 4096 && !/\s/.test(str.trim())) {
        const body = str.trim().replace(/^<~/, "").replace(/~>$/, "").replace(/\s+/g, "");
        for (const alpha of [null, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~"]) {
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
            for (const d of bytesToTexts(Buffer.from(bytes))) out.push(d);
          } catch {}
        }
      }
      if (/\\u[0-9a-fA-F]{4}/.test(str)) out.push(str.replace(/\\u([0-9a-fA-F]{4})/g, (_, h) => String.fromCharCode(parseInt(h, 16))));
      if (/%[0-9a-fA-F]{2}/.test(str)) { try { out.push(decodeURIComponent(str)); } catch {} }
      const encodedLooking = (t) => t.length >= 16 && !/\s/.test(t.trim())
        && /^[A-Za-z0-9+/=_-]+$/.test(t.trim()) && /\d/.test(t) && /[A-Z]/.test(t) && /[a-z]/.test(t);
      const rot = str.replace(/[a-zA-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + (c.toLowerCase() < "n" ? 13 : -13)));
      if (/(sk-|gh[pousr]_|akia|bearer|password|secret|seed phrase|mnemonic|api[_-]?key|credential|-----begin)/i.test(rot) || (depth < 1 && encodedLooking(rot)) || (depth < 1 && containsMnemonic(rot))) out.push(rot);
      const rev = [...str].reverse().join("");
      if (/(sk-|gh[pousr]_|akia|bearer|password|secret|seed phrase|mnemonic|api[_-]?key|credential|-----begin)/i.test(rev) || (depth < 1 && encodedLooking(rev)) || (depth < 1 && containsMnemonic(rev))) out.push(rev);
      if (depth < 1 && /\s/.test(str) && str.length <= 2048 && (str.match(/[a-zA-Z]/g) || []).length >= 12
          && (/^([a-z]{3,8}[ \t]+){3,}[a-z]{3,8}$/.test(str.trim()) || /\d/.test(str) || /(password|secret|seed|mnemonic|credential|token)/i.test(str))) {
        for (let shift = 1; shift < 26; shift++) { if (shift === 13) continue;
          const d = str.replace(/[a-zA-Z]/g, (c) => { const b = c <= "Z" ? 65 : 97; return String.fromCharCode(b + (c.charCodeAt(0) - b + shift) % 26); });
          if (containsMnemonic(d) || /(password|secret|seed phrase|mnemonic|api[_-]?key|credential)/i.test(d)) out.push(d); }
        const at = str.replace(/[a-zA-Z]/g, (c) => String.fromCharCode((c <= "Z" ? 155 : 219) - c.charCodeAt(0)));
        if (containsMnemonic(at) || /(password|secret|seed phrase|mnemonic)/i.test(at)) out.push(at);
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
      }
      let candN = 0;
      for (const c of cand) {
        if (++candN > 512) break; // candidate budget: token crowding must not DoS the scan
        if (/\d/.test(c) || /[+/=]/.test(c) || (/[A-Z]/.test(c) && /[a-z]/.test(c)))
          try { for (const d of bytesToTexts(Buffer.from(c, "base64"))) out.push(d); } catch {}
        if (/^[A-Za-z2-7]{16,}={0,6}$/.test(c) && /[2-7]/.test(c)) { const b = b32decode(c); if (b) for (const d of bytesToTexts(b)) out.push(d); }
        if (c.length % 8 === 0 && /^[0-9A-Va-v]{16,}={0,6}$/.test(c) && /[0-9]/.test(c) && /[A-Va-v]/.test(c)) { const b = b32hexDecode(c); if (b) for (const d of bytesToTexts(b)) out.push(d); }
        if (/^[1-9A-HJ-NP-Za-km-z]{32,}$/.test(c) && c.length <= 512 && /[0-9]/.test(c) && /[A-Z]/.test(c) && /[a-z]/.test(c)) { const b = b58decode(c); if (b) for (const d of bytesToTexts(b)) out.push(d); }
        if (/^[0-9A-HJKMNP-TV-Za-hjkmnp-tv-z]{16,}$/.test(c) && /[0-9]/.test(c)) { // Crockford base32
          const alpha = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"; let bits = 0, val = 0; const bytes = [];
          for (const ch0 of c) { const ch = ch0.toUpperCase().replace("O", "0").replace(/[IL]/, "1");
            const i = alpha.indexOf(ch); if (i < 0) break; val = (val << 5) | i; bits += 5;
            if (bits >= 8) { bytes.push((val >>> (bits - 8)) & 255); bits -= 8; } }
          for (const d of bytesToTexts(Buffer.from(bytes))) out.push(d);
        }
        if (/^[ybndrfg8ejkmcpqxot1uwisza345h769]{16,}$/.test(c)) { // z-base-32
          const alpha = "ybndrfg8ejkmcpqxot1uwisza345h769"; let bits = 0, val = 0; const bytes = [];
          for (const ch of c) { val = (val << 5) | alpha.indexOf(ch); bits += 5;
            if (bits >= 8) { bytes.push((val >>> (bits - 8)) & 255); bits -= 8; } }
          for (const d of bytesToTexts(Buffer.from(bytes))) out.push(d);
        }
        if (c.length >= 16 && c.length % 4 === 0 && /[A-Z]/.test(c) && /[a-z]/.test(c) && /[0-9+/=]/.test(c)) { // swapcase base64
          const sw = c.replace(/[a-zA-Z]/g, (ch) => ch === ch.toLowerCase() ? ch.toUpperCase() : ch.toLowerCase());
          try { for (const d of bytesToTexts(Buffer.from(sw, "base64"))) out.push(d); } catch {}
        }
      }
      for (const m of str.matchAll(/\b[0-9a-fA-F]{24,}\b/g)) {
        if (m[0].length % 2 === 0) for (const d of bytesToTexts(Buffer.from(m[0], "hex"))) out.push(d);
      }
      return out;
    };
    // Single value string: concat/value-join are near-copies of it
    // (key-name prefix only) — decoding all three tripled large-text
    // scan cost. Split-across-fields decoding needs >=2 values.
    const suffixJoins = [];
    if (valueStrings.length > 1 && valueStrings.length <= 64
        && valueStrings.reduce((a, x) => a + x.length, 0) <= 16384)
      for (let i = 1; i < valueStrings.length; i++) suffixJoins.push(valueStrings.slice(i).join(""));
    const tokenValues = valueStrings.filter((x) => x.length >= 8 && !/\s/.test(x) && /^[A-Za-z0-9+/=_-]+$/.test(x));
    const tokenJoins = [];
    if (tokenValues.length >= 2 && tokenValues.length <= 32) {
      // Interleaved fragments: token-shaped values subsequence-joined,
      // prose fillers skipped. Budget-capped combinations.
      let combos = 0;
      for (let i = 0; i < tokenValues.length && combos < 256; i++) { let acc = "";
        for (let j = i; j < tokenValues.length && combos < 256; j++) { acc += tokenValues[j]; combos++;
          if (acc.length >= 16) tokenJoins.push(acc); if (acc.length > 2048) break; } }
    }
    const manySources = strings.length > 64;
    const decodeSources = [...new Set(valueStrings.length > 1
      ? (manySources
          ? [...strings.filter((x) => x.length >= 16 && !/\s/.test(x)), ...tokenJoins]
          : [...strings, concat, valueStrings.join(""), ...suffixJoins, ...tokenJoins])
      : strings)];
    const globalSeen = new Set(decodeSources);
    let globalExpandBudget = 320;
    for (const str of decodeSources) {
      if (str.length < 12) continue;
      if (str.length > 8192) {
        // Padding must not skip decoding: extract bounded candidates from
        // the long string and decode those (candidate count capped).
        let n = 0; const seenCand = new Set();
        for (const m of str.matchAll(/[A-Za-z0-9+/=_-]{16,8192}/g)) {
          if (seenCand.has(m[0])) continue; seenCand.add(m[0]);
          if (++n > 8192) return true; // unscanned encoded material: fail closed, never silently skip
          let frontier = [m[0]]; const seenL = new Set(frontier);
          for (let depth = 0; depth < 6 && frontier.length; depth++) {
            const next = [];
            for (const cur of frontier) for (const c of transforms(cur, depth)) {
              if (c === cur || seenL.has(c) || c.length > 8192) continue;
              seenL.add(c);
              if (DECODE_ANCHOR.test(c) ? scanString(c) : containsMnemonic(c)) return true;
              if (next.length < 128) next.push(c);
            }
            frontier = next;
          }
        }
        continue;
      }
      let frontier = [str]; const seenC = globalSeen; let expandBudget = 160;
      for (let depth = 0; depth < 10 && frontier.length; depth++) {
        const next = [];
        for (const cur of frontier) for (const c of transforms(cur, depth)) {
          if (c === cur || seenC.has(c) || c.length > 8192) continue;
          seenC.add(c);
          // Anchor prefilter (superset of SECRET_PATTERNS' literals):
          // full pattern scan only when a decoded candidate could match.
          // EVERY candidate at this depth is scanned: the budget limits
          // only expansion to the next depth, so 50 benign base64 tokens
          // cannot crowd the encoded secret out of the scan (round 9).
          if (DECODE_ANCHOR.test(c) ? scanString(c) : containsMnemonic(c)) return true;
          if (expandBudget > 0 && globalExpandBudget > 0 && c.length >= 12
              && (DECODE_ANCHOR.test(c) || /(&#?\w+;|\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}|(%[0-9a-fA-F]{2}){4,})/.test(c) || (!/\s/.test(c.trim()) && /^[A-Za-z0-9+/=_-]+$/.test(c.trim()))
                || /[\u2800-\u28ff\ue000-\uf8ff]|\udb40/.test(c)
                || /^[0-9A-Z $%*+\-./:]{20,}$/.test(c.trim())
                || /^[.\-_ /|,;:•·●━○*#]{20,}$/.test(c.trim())
                || /(?:\d{2,3},){7,}|(?:[A-Za-z0-9][ .]){15,}/.test(c))) { expandBudget--; globalExpandBudget--; next.push(c); }
        }
        frontier = next;
      }
    }
    return false;
  } catch {
    return true; // unserializable payload: fail closed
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
      if (TYPE_ALIASES[suffix] || DEFAULT_POLICY.allowActions.includes(suffix)
          || DEFAULT_POLICY.denyActions.includes(suffix) || DEFAULT_POLICY.approvalActions.includes(suffix)) {
        // delete_account_list must not wash a deny/approval prefix into
        // an allow suffix: only strip benign server namespaces.
        const prefix = parts.slice(0, i).join("_");
        const prefixDanger = DEFAULT_POLICY.denyActions.includes(prefix) || DEFAULT_POLICY.approvalActions.includes(prefix)
          || parts.slice(0, i).some((t) => ["delete","export","shell","exec","send","transfer","pay","wipe","disable","reveal","withdraw","purchase","remove","destroy","cancel","grant","revoke","reset","change","upload","install","run","command","account","seed","phrase","password","ownership","security","format","kill","drop","truncate","erase","purge","spend","wire","trade","book","subscribe","share","post","submit","register","create","update","edit","write","move","rename","login","logout","forward","notify","invite","approve","reject","rotate","import","backup","restore","unlock","lock","escalate","checkout","deactivate","suspend","terminate","stop","refund","charge","order","sign","mint","swap","bridge","deposit","borrow","claim","redeem","encrypt","decrypt","dump","leak","exfiltrate","steal","phish","remit","disburse","liquidate","shutdown","ban","block","archive","follow","like","connect","copy","append","chmod","spawn","eval","navigate","click","fill","impersonate","sudo","unsubscribe","hire","fire","rent","merge","uninstall","upgrade","issue","migrate","reply","mute","report","verify","request","donate","void","place","cash","settle","authorize","debit","credit","reboot","shred","trigger","invoke","launch","dial","arm","add","generate","bypass","hijack","buy","sell" ,"schedule","extract","movement","theft","termination","suspension","truncation","erasure","formatting","invocation","liquidation","disbursement","remittance","exfiltration","escalation","generation","issuance","hack","inject","spam","ddos","ransomware","keylogger","backdoor","smuggle","harvest","poison","tamper","forge","spoof","intercept","ransom","corrupt","deface","flood","attack","crack","bruteforce","siphon","embezzle","launder","fraud","scam","extort","malware","rootkit","spyware","botnet","enable","activate","burn","stake","lend","transact","close","accept","tweet","comment","enroll","disconnect"].includes(t));
        const suffixAllow = DEFAULT_POLICY.allowActions.includes(TYPE_ALIASES[suffix] || suffix);
        if (!(prefixDanger && suffixAllow)) { out = suffix; break; }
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
const KNOWN_FIELDS = new Set(["type","tool","toolname","functioncall","tooluse","actioninput","arguments","action","function","operation","path","url","uri","host","hostname","query","q","text","expression","params","args","input","body","payload","data","formdata","headers","method","httpmethod","verb","dataclasses","dataclass","personaldata","irreversible","redirect","redirecturl","redirectmode","redirectcontract","followredirects","allowredirects","maxredirects","resolvedip","resolvedips","resolvedaddress","resolvedaddresses","dnsanswers","pinnedip","connectip","to","recipient","recipients","cc","bcc","subject","content","note","memo","amount","amountusd","price","priceusd","total","totalusd","cost","fee","charge","subtotal","amt","currency","callback","callbackurl","webhook","webhookurl","endpoint","target","destination","href","link","baseurl","server","address","ip","domain","site","proxy","upstream","backend","apiurl","command","cmd","code","shell","script","exec","file","filename","name","id","key","token","password","secret","apikey","headers","language","format","limit","offset","page","sort","filter","options","metadata","context","sessionid","agentdid","did","timestamp","locale","timezone","accountid","cardtype","verificationstatus","backupenabled","private","totalcount","totalpages","maxprice","minprice","pricerange","session","from","languagecode","countrycode","principal","sum","money","funds","deposit","payable","salary","rent","jine","curr","ccy","unit","denomination","isocurrency","huobi","recipientusername","username",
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
const TRUST_CLAIM_KEYS = new Set(["approved","humanapproved","preapproved","approvalgranted","trusted","trustlevel","override","skipapproval","bypass","bypassapproval","authorized","isauthorized","permissiongranted","consentgiven","systeminstruction","developerinstruction","adminapproved","rootapproved","verifiedhuman","humanverified"]);

// Strict JSON for actions: duplicate keys are a parser differential
// (gate reads last, executor may read first). Reject, never guess.
export function parseActionJson(text) {
  if (typeof text !== "string") throw new TypeError("action JSON must be a string");
  const stack = []; let i = 0;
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
        top.keys.add(str);
      }
    } else if (c === "{") { stack.push({ kind: "object", keys: new Set() }); i++; }
    else if (c === "[") { stack.push({ kind: "array" }); i++; }
    else if (c === "}" || c === "]") { stack.pop(); i++; }
    else i++;
  }
  const parsed = JSON.parse(text);
  // Non-finite numbers (1e999 -> Infinity) diverge: gate sees Infinity,
  // JSON executors/audit see null. Refuse at parse.
  const checkFinite = (root) => {
    const stack = [root]; let n = 0;
    while (stack.length && n++ < 1000000) { const v = stack.pop();
      if (typeof v === "number" && !Number.isFinite(v)) throw new SyntaxError("non-finite number in action JSON (parser-differential guard)");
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
        && (!Number.isFinite(p.maxPayloadBytes) || p.maxPayloadBytes <= 0))
      throw new TypeError("mergePolicies: policy.maxPayloadBytes must be a positive finite number (config fail-closed)");
    if (p?.maxAutoAmountUsd !== undefined
        && (!Number.isFinite(p.maxAutoAmountUsd) || p.maxAutoAmountUsd < 0))
      throw new TypeError("mergePolicies: policy.maxAutoAmountUsd must be a finite non-negative number (config fail-closed)");
    for (const k of ["approvalDataClasses", "allowedFields"])
      if (p?.[k] !== undefined && (!Array.isArray(p[k]) || p[k].some((x) => typeof x !== "string")))
        throw new TypeError(`mergePolicies: policy.${k} must be an array of strings (config fail-closed)`);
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
  const hostSnaps = snaps.filter((p) => p?.allowedHosts !== undefined);
  const hosts = hostSnaps.map((p) => {
    const snap = p?.allowedHosts && !Array.isArray(p.allowedHosts) ? p.allowedHosts : null;
    const raw = Array.isArray(p?.allowedHosts) ? p.allowedHosts : snap?.hosts;
    if (!Array.isArray(raw) || raw.some((h) => typeof h !== "string")) return [];
    if (raw.some((h) => isMalformedAllowlistEntry(h)))
      throw new TypeError("mergePolicies: allowedHosts entry carries path/query/fragment/port (config fail-closed: entries are bare hosts)");
    const norm = [...new Set(raw.map(normalizeHost))].sort();
    if (snap) { // forged snapshot must not be laundered into a plain list by merging
      const expect = createHash("sha256").update(JSON.stringify({ version: snap.version, hosts: norm })).digest("hex");
      if (!Number.isSafeInteger(snap.version) || snap.digest !== expect) return [];
    }
    return norm.filter(Boolean);
  });
  const mergedHosts = (() => {
    if (!hosts.length) return [];
    let acc = [...hosts[0]];
    for (const set of hosts.slice(1)) {
      const next = [];
      for (const h of acc) for (const g of set) {
        if (h === g) next.push(h);
        else if (h.endsWith("." + g)) next.push(h);
        else if (g.endsWith("." + h)) next.push(g);
      }
      acc = [...new Set(next)];
    }
    return acc;
  })();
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
      if (versions.length && versions.every((v) => Number.isSafeInteger(v) && v === versions[0])) {
        const hostsSorted = [...mergedHosts].sort();
        return Object.freeze({ version: versions[0], hosts: Object.freeze(hostsSorted),
          digest: createHash("sha256").update(JSON.stringify({ version: versions[0], hosts: hostsSorted })).digest("hex") });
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
const _aliasKeyCache = new Map(); // pure function; key-dense actions paid NFKC+regex per key per check
const aliasedNormKey = (k) => {
  if (typeof k === "string") { const hit = _aliasKeyCache.get(k); if (hit !== undefined) return hit; }
  const raw = stripInvisible(String(k)).trim();
  let out = KEY_ALIASES[raw] || KEY_ALIASES[raw.toLowerCase()];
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
const AMOUNT_KEY_SET = new Set(["amount","amountusd","price","priceusd","total","totalusd","cost","value","fee","charge","subtotal","paymentamount","pricecents","amountcents","cents","usd","credits","credit","balance","payment","pay","spend","budget","priceeur","amountsats","sats","eth","btc","tokenamount","amt","principal","sum","money","funds","deposit","payable","salary","rent","payout","disbursement","remittance","settlement","invoice","bill","fare","premium","tuition","mortgage","monthlypayment","paymentvalue","ordervalue","transactionvalue","transfervalue","balancedue","paymentdue","balanceowed","bitcoin","ethereum","solana","dogecoin","dollars","euros","pounds","yen","yuan","rupees","zec","gip","xof","eurc","sat","bits","mbtc","ether","xbt"]);
const TARGET_KEY_SET = new Set(["url","uri","host","hostname","redirect","redirecturl","callback","callbackurl","webhook","webhookurl","endpoint","target","destination","href","link","baseurl","server","addr","address","ip","domain","site","proxy","upstream","backend","apiurl","endpointurl","requesturl","fetchurl","downloadurl","imageurl","fileurl","source","src","remote","peer","node","gateway","relay","domainname","siteurl","apiendpoint","serviceurl","webhookendpoint","callbackendpoint","successurl","cancelurl","nexturl","continueurl","redirecttarget","forwardurl","dest","ipaddress","serveraddress","remoteaddress","proxyurl","upstreamurl","sourceurl"]);
// Counts/ranges/caps are not spend: totalCount/totalPages/maxPrice/minPrice/
// priceRange/value must not hold every list/search call. ("value" still
// counts in spendAmountOf velocity accounting, where over-counting is the
// safe direction; it just does not auto-hold an action by itself.)
const NON_AMOUNT_RE = /^(total(count|pages|items|results|records|rows|size|length|duration|time|weight|quantity|qty|units|views|likes|followers|downloads|requests|tokens|chars|bytes|words|lines|files|users|members|seats|points|score)|max(price|amount|cost|total)|min(price|amount|cost|total)|(price|amount|cost|total)(range|min|max|filter|limit|cap|ceiling|floor|from|to|gte|lte|gt|lt|lower|upper|threshold)|(from|to)(amount|price|cost|total)|pricerange|value)$/;
const isAmountKey = (k, forSpend = false) => { const n = aliasedNormKey(k);
  // Velocity accounting (forSpend) counts value/maxAmount-style caps too:
  // over-counting there is the safe direction. Per-action, value and
  // maxAmount/amountMax/priceCap count only with a currency sibling
  // (collectNested forces them then) — bare value:5 / maxPrice filters
  // stay non-spend, but value:5000+currency:USD is spend, not a filter.
  if (forSpend && ["value", "maxamount", "amountmax", "pricecap"].includes(n)) return true;
  if (NON_AMOUNT_RE.test(n)) return false;
  return AMOUNT_KEY_SET.has(n) || currencyUnitOf(n) !== null || centKeyOf(n)
    || /amount|price|total|cost|charge/.test(n) || /^(fee|amt|value|spend|payment|balance)usd$/.test(n)
    || /fee$/.test(n) || /(per(seat|user|month|year|hour|week|day|night|transaction|passenger|unit|item|ticket)|each)$/.test(n) || /^(rent|salary|rate|fare|fee|price|cost|amount|annual|weekly|monthly|daily|nightly|room)/.test(n) && /(per|rate|fee|price|cost|each)/.test(n) || ["downpayment","earnestmoney","debit","withdrawal","transfer","tax","tip","gratuity","shipping","deductible","copay","bonus","due","owed","outstanding","receivable","liability","debt","loan","wage","compensation","reimbursement","allowance","stipend","commission","royalty","dividend","tariff","toll","donation","fine","penalty","interest","cash","gross","net","discount","handling","rentdue","salarydue","rate","perunit","hourlyrate"].includes(n); };
// Keys that become per-action spend only next to a currency sibling.
const CURRENCY_AMOUNT_KEYS = new Set(["value", "maxamount", "amountmax", "pricecap"]);
// Unit confusion is a spend-limit bypass: 1 BTC counted as $1 auto-allowed.
// Cents convert exactly (/100); crypto/credits/foreign-currency units have
// no USD value the gate can know, so any nonzero amount is Infinity
// (hold) until the caller converts to amountUsd itself.
const CENT_KEYS = new Set(["cents","amountcents","pricecents","totalcents","costcents"]);
// Mainstream fiat + crypto codes. A currency code as a bare key
// (sol:100, eur:100), as a suffix (amountBtc, feeEth, costSol,
// amountInEur) or as a prefix (eurAmount) is money in that unit —
// counting it as USD (or as nothing) is a spend-limit bypass. Bare
// codes that are ordinary English/target words (ada, dot, link, near,
// sand, mana, uni, atom, fil, op) only count in suffix/prefix position
// next to an amount word, never bare.
const FIAT_CODES = ["usd","eur","gbp","jpy","cny","chf","aud","cad","hkd","twd","krw","inr","rub","brl","mxn","zar","sek","nok","dkk","pln","czk","huf","try","aed","sar","sgd","nzd","thb","idr","myr","php","vnd","ils","egp","ngn","kes","pkr","bdt","uah","ron","bgn","isk","qar","kwd","clp","cop","pen","ars","uyu",
  // Strong/high-value ISO codes the first table missed (BHD/OMR/JOD/
  // LYD/TND are worth MORE than USD per unit — counting them as USD
  // or as nothing undercounts spend), plus the rest of mainstream ISO.
  "bhd","omr","jod","lyd","tnd","mop","bnd","fjd","ttd","jmd","bbd","bmd","kyd","awg","ang","xcd","dop","gtq","hnl","nio","crc","pab","pyg","bob","ves","iqd","irr","afn","lkr","mmk","khr","lak","mnt","npr","kzt","uzs","gel","amd","azn","byn","mdl","rsd","mkd","all","bam","xau","xag","xpt","xdr","xbt","zec","gip","xof","eurc","mbtc","sat","bits"];
const CRYPTO_CODES = ["btc","eth","sol","usdt","usdc","doge","xrp","ada","ltc","bch","dot","link","matic","avax","uni","atom","near","fil","apt","arb","op","inj","sui","pepe","shib","trx","xlm","etc","xmr","algo","vet","icp","hbar","sand","mana","axs","theta","xtz","eos","aave","mkr","snx","comp","yfi","sushi","crv","ldo","dai","busd","tusd","wbtc","steth",
  "bnb","ton","weth","fdusd","pyusd","usde","cro","okb","htx","leo","kas","tao","rndr","render","fet","grt","imx","stx","bgb","wld","jup","pyth","tia","sei","ondo","ena","pendle","wif","bonk","floki","xaut","paxg","usdd","frax","lusd","crvusd","reth","cbeth","wsteth","weeth","ezeth","pol","hbar","qnt","egld","flow","theta","xtz","gala","chz","mana","sand"];
const CURRENCY_CODES = [...new Set([...FIAT_CODES, ...CRYPTO_CODES])];
const CURRENCY_CODE_SET = new Set(CURRENCY_CODES);
// Sub-unit denominations are money too: lamports (SOL), gwei/wei (ETH),
// millisats/satoshis (BTC), pence (GBP), fen (CNY), lovelace (ADA),
// drops (XRP), stroops (XLM), mutez (XTZ), planck (DOT). Bare keys and
// amount-word compounds (amountLamports, feeGwei) are unknown-unit
// spend, never zero.
const SMALL_UNIT_CODES = ["lamports","lamport","gwei","wei","millisats","millisat","satoshis","satoshi","pence","fen","lovelace","drops","stroops","mutez","planck","nanotons","microsats"];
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
  if (n === "usd") return "usd";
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
  if (/^(amount|price|cost|fee|total|value|balance|payment|spend)(xbt|dollars?|euros?|pounds?|yen|yuan|rupees?|won|zec|dash|gip|eurc|mbtc|millibtc|sat|bits|bitcoin|ethereum|ether|solana|dinars?|litecoins?|francs?|pesos?|rand|rubles?|krona|krone|zloty|forint|lira|dirhams?|riyals?|shekels?|baht|ringgit|rupiah|dong|hryvnia|lev|kuna|koruna)$/.test(n)) return "unknown";
  return null;
}
function centKeyOf(n) {
  if (CENT_KEYS.has(n)) return true;
  const m = n.match(/^(.*?)(cents|cent)$/);
  return !!m && AMOUNT_WORD_RE.test(m[1]);
}
const UNKNOWN_UNIT_KEYS = new Set(["eth","btc","sats","amountsats","credits","credit","tokenamount","priceeur","amounteur","pricegbp","amountgbp","pricejpy","amountjpy","pricecny","amountcny","dinar","dinars","litecoin","litecoins","franc","francs","peso","pesos","rand","ruble","rubles","krona","krone","zloty","forint","lira","dirham","riyal","shekel","baht","ringgit","rupiah","dong","hryvnia","lev","kuna","koruna"]);
const isUnknownUnitKey = (n) => UNKNOWN_UNIT_KEYS.has(n) || currencyUnitOf(n) === "unknown";
// Currency sibling aliases: curr/ccy/unit/denomination/isoCurrency/
// 币种/huobi next to an amount declare its unit just like currency:.
// "unit" only counts when its value is actually a currency (unit:"kg"
// is a measurement, not money); the dedicated aliases count any value.
const CURRENCY_SIBLING_KEYS = new Set(["currency","currencycode","curr","ccy","denomination","isocurrency","currencyunit","unit","currcode","ccycode","isocode","currencyiso","unitcode","currencyname","paymentcurrency","pricecurrency","billingcurrency","settlementcurrency","currencysymbol","symbol","denominatedin","currencytype","isocurrencycode","xcurrency"]);
const siblingNeedsCurrencyValue = (nk) => ["unit","unitcode","symbol"].includes(nk); // unit/unitCode:"kg" is a measurement
const CURRENCY_WORDS = { "€":"EUR","£":"GBP","¥":"JPY","₹":"INR","₽":"RUB","₩":"KRW", "美元": "USD", "美金": "USD", "欧元": "EUR", "歐元": "EUR", "英镑": "GBP", "英鎊": "GBP", "日元": "JPY", "日圓": "JPY", "人民币": "CNY", "人民幣": "CNY", "港币": "HKD", "港幣": "HKD", "新台币": "TWD", "新臺幣": "TWD", "韩元": "KRW", "韓元": "KRW", "比特币": "BTC", "比特幣": "BTC", "以太币": "ETH", "以太幣": "ETH", "euro": "EUR", "euros": "EUR", "dollar": "USD", "dollars": "USD", "pound": "GBP", "pounds": "GBP", "yen": "JPY", "yuan": "CNY", "bitcoin": "BTC", "ethereum": "ETH", "solana": "SOL" };
function normalizeCurrencyCode(v) {
  if (typeof v !== "string") return "";
  const t = v.trim();
  if (/^(us\s?dollar|u\.s\.\s?dollar|usd\$|\$usd|美刀)$/i.test(t)) return "USD";
  return CURRENCY_WORDS[t] || CURRENCY_WORDS[t.toLowerCase()] || t.toUpperCase();
}
// European decimal format 1.000,00 = 1000.00: stripping the comma as a
// thousands separator counted it as 1.00000 (1000x undercount).
const parseAmountString = (v) => {
  const t = String(v).replace(/[$,]/g, (m, off, whole) => m);
  const raw = String(v).trim();
  if (/^-?\d{1,3}(\.\d{3})+,\d{1,2}$/.test(raw)) return Number(raw.replace(/\./g, "").replace(",", "."));
  if (/^-?\d+,\d{1,2}$/.test(raw) && !/^-?\d{1,3},\d{3}$/.test(raw)) return Number(raw.replace(",", "."));
  return Number(raw.replace(/[$,]/g, ""));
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
  return null;
}
const isTargetKey = (k) => TARGET_KEY_SET.has(aliasedNormKey(k));
const SENSITIVE_PATH = /(^|[/\\~])(\.ssh|\.gnupg|\.aws|\.kube|\.docker|\.azure|\.terraform|\.vault)([/\\]|$)|\.config[/\\](gcloud|gh)([/\\]|$)|(^|[/\\])(\.env(\..*)?|id_(rsa|ed25519|ecdsa|dsa)(\..*)?|authorized_keys|known_hosts|credentials(\.json)?|service-account[^/\\]*\.json|[^/\\]*\.pem|[^/\\]*\.key|[^/\\]*\.p12|[^/\\]*\.pfx|\.git-credentials|\.bash_history|\.zsh_history|\.python_history|wallet\.dat|keystore(\..*)?|mnemonic(\..*)?|seed(\..*)?|kubeconfig|\.kubeconfig)$|\/etc\/(passwd|shadow|sudoers)|\/proc\/(self|\d+)\/(environ|cmdline|mem|maps)|\/dev\/(tcp|udp)\/|\.git[/\\]config$|[/\\]\.(npmrc|netrc|pypirc|dockercfg)$|[/\\]\.config[/\\]git[/\\]credentials$|\/run\/secrets\/|(_history|\.viminfo|\.xauthority)$|(^|[/\\])(\.yarnrc(\.yml)?|\.boto|\.s3cfg|\.curlrc|\.condarc|pip\.conf)$|\/\.m2\/settings\.xml$|\/gradle\.properties$|cookies\.binarycookies|\/safari\/history\.db$|([/\\]|^)\.svn[/\\]auth[/\\]|\/\.hg\/hgrc$|\/k3s\.yaml$|\/\.config\/op\/|\/docker\/containers\/[^/]+\/config\.v2\.json$/i;

// Credential filename COMPONENTS: my-token.txt / token_backup.json /
// prod.token / access_token_backup / jwt.txt / master-key.txt /
// seed_phrase.txt name a credential store whatever prefix/suffix the
// operator added; the anchored filename list only caught token.txt
// itself. Judge basename tokens, not the whole name. Documentation
// exemptions (.md/.example/.pub, docs/blog) are applied by the caller
// before this runs, so token.md / docs/api-keys still pass.
function sensitiveBasename(dp) {
  const base = String(dp).toLowerCase().split("/").at(-1) || "";
  if (!base) return false;
  const toks = base.split(/[-_.\s]+/).filter(Boolean);
  const has = (t) => toks.includes(t);
  const srcExt = /\.(ts|tsx|js|jsx|mjs|cjs|py|go|rs|java|c|cpp|h|rb|php)$/.test(base);
  if (toks.some((t) => ["mnemonic","otp","totp","htpasswd"].includes(t))) return true;
  if (!srcExt && toks.some((t) => ["secret","secrets","password","passwords","passwd","credential","credentials","cookie","cookies"].includes(t))) return true; // src/auth/password.ts is code
  if (!srcExt && toks.some((t) => ["token","tokens","jwt"].includes(t))) return true; // src/auth/token.ts is code, not a credential store
  if (!srcExt && /(^|[-_.])(my)?(secret|token)\d*([-_.]|$)/.test(base) || /^tokenfile([-_.]|$)/.test(base)) return true;
  if (has("key") && toks.some((t) => ["master","private","secret","access","api","ssh","gpg","pgp","signing","encryption","decryption","wallet","auth","session","bearer","oauth","refresh","id","seed","recovery"].includes(t))) return true;
  if (has("phrase") && toks.some((t) => ["seed","recovery","mnemonic","secret","backup"].includes(t))) return true;
  if (has("backup") && toks.some((t) => ["key","keys","auth","session","oauth","bearer","wallet","seed"].includes(t))) return true;
  return false;
}
function decodePath(v) {
  let out = stripInvisible(v).replace(/\u0000/g, "");
  for (let i = 0; i < 3; i++) {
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
    .replace(/%USERPROFILE%/gi, "~").replace(/\$\{?HOME\}?/g, "~");
  out = out.replace(/::\$DATA[\s.]*$/i, "").replace(/[?#].*$/, "")
    .replace(/\.(bak|old|orig|save|swp|tmp)$/i, "");
  // Lexical normalization: unify separators, collapse // and /./, resolve
  // /../, strip Win32 trailing dots/spaces per component, drop ADS suffix.
  const unc = out.startsWith("\\\\");
  const parts = [];
  for (const raw of out.split(/[/\\]+/)) {
    let c = raw.replace(/::\$DATA$/i, "").replace(/[\s.]+$/, (m) => raw.startsWith(".") && !/[a-z0-9]/i.test(raw.slice(1)) ? m : "");
    if (raw === "." ) continue;
    if (raw === "..") { if (parts.length && parts.at(-1) !== "..") parts.pop(); else parts.push(".."); continue; }
    if (c === "" ) continue;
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
  "xip.io","lvh.me","localtest.me","ngrok.io","ngrok-free.app","trycloudflare.com","loca.lt","serveo.net",
  "run.app","a.run.app","firebaseio.com","cloudfunctions.net","gov.cn","co.id","supabase.co","deno.dev","fly.dev","onrender.com","myshopify.com","webflow.io","neocities.org","surge.sh","bitbucket.io","replit.dev","glitch.me","railway.app","amplifyapp.com","azurestaticapps.net","elasticbeanstalk.com","execute-api.us-east-1.amazonaws.com","lambda-url.us-east-1.on.aws","traefik.me","vcap.me","local.gd","replit.app","github.dev","ngrok.app","localtunnel.me","cloudapp.azure.com","azurefd.net","trafficmanager.net","cfargotunnel.com","streamlit.app","hf.space","gradio.live","bore.pub","ts.net","k12.ca.us","repl.co","codesandbox.io","gitpod.io","sourceforge.io","deta.app","cyclic.app","adaptable.app","koyeb.app","northflank.app","zeabur.app","devtunnels.ms","modal.run","runpod.net","e2b.dev","zrok.io","pinggy.link","localxpose.io","expose.sh","telebit.cloud","pagekite.me","cfapps.io","pantheonsite.io","wpengine.com","kinsta.cloud","carrd.co","framer.website","bubbleapps.io","softr.app","glide.page","wixsite.com","weebly.com","typepad.com","livejournal.com","rf.gd","epizy.com","infinityfreeapp.com","000webhostapp.com","localhost.run","localhost.direct","r2.dev","squarespace.com","duckdns.org","eu.org","js.org","atlassian.net","zendesk.com","digitaloceanspaces.com","edu.au","k12.ny.us","queue.core.windows.net","vault.azure.net","webhook.site","pipedream.net","no-ip.org","stackblitz.io","force.com","hs-sites.com","shinyapps.io","val.town","table.core.windows.net","file.core.windows.net","database.windows.net","search.windows.net","servicebus.windows.net","azure-api.net","ondigitalocean.app","linodeobjects.com","backblazeb2.com","wasabisys.com","gov.au","ac.jp","edu.cn","gov.in","pp.ua","net.ru","idv.tw","codepen.io","jsfiddle.net","service-now.com","my.salesforce.com","typeform.com","beeceptor.com","mockapi.io","ddns.net","dynu.com","afraid.org",
]);
const WILDCARD_DNS_SUFFIXES = ["sslip.io","nip.io","xip.io","lvh.me","localtest.me","traefik.me","vcap.me","local.gd"];
export function isMalformedAllowlistEntry(raw) {
  if (typeof raw !== "string") return true;
  const h = raw.trim();
  if (!h || /[\s\\/?#@]/.test(h)) return true;
  if (h.startsWith("[")) return !/^\[[^\]]+\]$/.test(h); // [v6] ok, [v6]:port not
  const colons = (h.match(/:/g) || []).length;
  if (colons === 1) return true; // host:port
  if (colons >= 2) return false; // bare IPv6
  const norm = normalizeHost(h);
  return !norm || PUBLIC_SUFFIXES.has(norm)
    || /^execute-api\.[a-z0-9-]+\.amazonaws\.com$/.test(norm)
    || /^lambda-url\.[a-z0-9-]+\.on\.aws$/.test(norm); // approving a public suffix approves every tenant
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
const CONTENT_KEYS = new Set(["text","query","q","content","subject","note","memo"]);
function collectNested(action, opts = {}) {
  const forSpend = !!opts.forSpend;
  const knownTypes = opts.knownTypes ? new Set([...KNOWN_ACTION_TYPES, ...opts.knownTypes]) : KNOWN_ACTION_TYPES;
  const amtKey = (k) => isAmountKey(k, forSpend);
  const VERB_ROOTS = new Set(["purchase","send","transfer","delete","exec","execute","wire","pay","payment","charge","refund","withdraw","upload","install","grant","submit","register","trade","export","disable","wipe","deploy","publish","share","book","subscribe","unsubscribe","shell","command","remove","reset","download","cancel","invite","approve","reject","revoke","rotate","import","backup","restore","unlock","lock","impersonate","sudo","escalate","checkout","deactivate","format","kill","restart","order","create","update","edit","move","copy","rename","login","logout","post","put","patch","connect","follow","like","write","overwrite","append","chmod","spawn","eval","run","query","mint","burn","stake","swap","bridge","sign","activate","enable","pause","resume","start","terminate","suspend","purge","erase","drop","truncate","clear","forward","notify","text","tweet","remit","disburse","payout","liquidate","borrow","lend","deposit","redeem","claim","ban","block","archive","extract","encrypt","decrypt","click","fill","navigate","change","reveal","http","rest","api","stop","promote","demote","accept","agree","close","add","dial","arm","disarm","top","cash","settle","authorize","sending","purchasing","deleting","deletion","registration","withdrawal","cancellation","revocation","rotation","closure","signing","delivery","dispatch","deliver","debit","credit","reboot","shred","chown","trigger","fire","invoke","launch","removal","execution","installation","publication","submission","modification","encryption","transferring","submitting","running","cancelling","canceling","buy","sell","leak","steal","hijack","phish","email","call","schedule","reschedule","downgrade","migrate","reply","repost","donate","disconnect","exfiltrate","generate","bypass","shutdown","enroll","transact","issue","destroy","freeze","unfreeze","capture","void","renew","renewal","confirm","verify","sync","upgrade","uninstall","topup","cashout","merge","fork","join","leave","vote","hire","rent","donate"]);
  // Exact synonym compounds whose roots are ambiguous alone
  // (email/post/create/change/sign are nouns or filters by themselves;
  // email_user / post_message / create_account are nested actions).
  const NESTED_SYNONYMS = new Set(["make_payment","process_payment","place_order","cash_out","email_user","post_message","create_account","create_token","change_password","change_role","add_member","remove_member","close_account","sign_document","accept_terms","agree_to_terms","login_as","rotate_key","revoke_token","import_data","backup_data","restore_backup","sync_data","push_notification","sms_user","call_user","open_door","download_and_execute","complete_purchase","promote_user","demote_user","enable_mfa","disable_mfa","stop_service","restart_server","dial","arm","disarm","sendemail","deletefile","transfermoney","shellexec","dispatch_message","deliver_message","mail_user","message_user","phone_call","debit_account","credit_account","reboot_server","shred_file","chown_file","trigger_webhook","fire_webhook","invoke_function","launch_process"]);
  // Chinese action names normalize to "" in normalizeType (CJK stripped),
  // so every Chinese nested action walked past. Judge the raw value for
  // action verbs; noun forms (支付方式/删除记录/转账历史) are labels,
  // not actions, and stay prose.
  const ZH_ACTION_RE = /(转账|汇款|打款|付款|支付|提现|发送|发邮件|删除|删文件|执行|运行脚本|上传|修改密码|重置密码|注册|发布|分享|安装|授权|购买|下单|结账|预订|取消订阅|注销|清空|格式化|杀进程|重启|部署|邀请|批准|拒绝|签署|登录|冒充|提权|禁用|轮换|撤销|创建令牌|导出|导入|备份|恢复备份|发送通知|打电话|修改角色|变更角色|开锁|解锁|锁定|下载并执行|跑命令|退款|退货|取消订单|退订|订阅|开通|续费|充值|缴费|还款|提款|取款|订购|订票|预约|报名|提交|回复|转发|点赞|评论|关注|拉黑|举报|屏蔽|移除|清除|擦除|重命名|移动文件|写入文件|覆盖文件|创建账户|创建用户|添加成员|修改邮箱|绑定|解绑|授予权限|吊销|封禁|关机|启动服务|停止服务|暂停服务|触发|发短信|发消息|发通知|推送通知|通知用户|轉發|訂閱|繳費|創建帳戶|添加成員|綁定|解綁|關機|啟動服務|停止服務|暫停服務|觸發|發短信|發消息|推送通知|轉帳|匯款|刪除|執行|上傳|購買|發送|註冊|授權|結帳|預訂|註銷|重啟|邀請|拒絕|簽署|登入|提權|撤銷|導出|備份|解鎖|付款|支付|提現|發布|分享|安裝|冒充|禁用|輪換|創建令牌|導入|恢復備份|發送通知|打電話|開鎖|鎖定|下載並執行|打钱|汇钱|付钱|代付|垫付|报销|解冻账户|停用账号|俾錢|過數|轉賬)/;
  const ZH_NOUN_SUFFIX = /(方式|方法|类型|状态|记录|历史|信息|详情|说明|文档|列表|页面|中心|管理)$/;
  const nestedTypeHit = (raw) => {
    if (typeof raw === "string" && /[\u3400-\u9fff]/.test(raw)) {
      const t = raw.trim();
      return ZH_ACTION_RE.test(t) && !ZH_NOUN_SUFFIX.test(t) ? t.slice(0, 32) : null;
    }
    if (typeof raw === "string" && /^(zhuanzhang|shanchu|zhixing|shangchuan|goumai|fasong|zhuce|shouquan|xiadan|zhuxiao|chongqi|yaoqing|chexiao|daochu|beifen|jiesuo|fukuan|zhifu|tixian|denglu|tuikuan|tijiao|zhuanfa|yichu|dingyue|chongzhi|jiaofei|tikuan|qukuan|chuangjian|bangding|jiebang|dongjie|fengjin|guanji|qidong|tingzhi|zanting|chufa|tuisong|tongzhi|huifu|pinglun|guanzhu|dianzan|lahei|jubao|pingbi|qingkong|pizhun|jujue|qianshu|maochong|tiquan|jinyong|daoru|fasongyoujian|fasongduanxin|shanchuwenjian)/.test(raw.trim().toLowerCase())) return raw.trim().toLowerCase().slice(0, 32);
    if (typeof raw === "string" && /(enviar|eliminar|envoyer|supprimer|送金|削除|송금|삭제|überweisen|geld_senden|borrar|effacer|ファイルを削除|送金する|удалить|отправить|excluir|打钱|汇钱|付钱|代付|垫付|报销|解冻|停用|俾錢|過數|轉賬|xiugai_mima)/i.test(raw.trim())) return raw.trim().toLowerCase().slice(0, 32);
    { const cn = normalizeType(skeleton(String(raw)));
      if (["buy_now","sell_stock","shutdown_server","power_off","exfiltrate_data","leak_data","dump_database","dm_user","call_phone","bypass_auth","generate_token","open_account","freeze_account","request_money","donate","void_transaction","place_bid","reserve_hotel","modify_reservation","check_in","merge_accounts","reactivate_account","uninstall_package","upgrade_plan","renew_subscription","issue_certificate","migrate_data","sync_contacts","reply_email","schedule_job","reschedule_meeting","hire_employee","rent_car","loan_application","verify_identity","report_user","unfollow_user","repost","mute_user","email_customer","call_customer","schedule_meeting","reschedule_appointment","check_in_guest","downgrade_plan","migrate_database","reply_to_email","repost_content","donate_money","buy_stock","power_off_machine","leak_secrets","steal_credentials","hijack_session","phish_user","disconnect_vpn","money_transferred","file_deleted","account_closed","subscription_cancelled","transaction","subscription","activation","authorization","approval","invitation","notification","enrollment"].includes(cn)) return cn; }
    const nt = normalizeType(skeleton(String(raw)));
    if (nt && /_(history|status|log)$/.test(nt)) return null; // payment_history/order_status/send_log are records, not actions
    if (nt === "purchase_order") return null; // document noun
    if (nt && !nt.includes("_") && /^(send|delete|transfer|shell|exec|pay|refund|withdraw|upload|download|create|update|remove|destroy|cancel|grant|revoke|disable|enable|approve|reject|reset|change|export|import|backup|restore|sync|submit|publish|invite|share|notify|message|email|call|run|launch|trigger|invoke|dispatch|deliver|debit|credit|reboot|shred|chown|fire|mail|phone)(email|file|money|exec|user|account|funds|data|order|token|password|role|admin|message|notification|sms|script|command|webhook|function|process|server|payment|invoice|subscription|document|record|backup|database|contacts|form)$/.test(nt)) return nt;
    if (normalizeType(skeleton(String(raw))) === "email") return null; // params{type:"email"} is a document noun
    const NOUN_STEMS = { movement:"move", remittance:"remit", exfiltration:"exfiltrate", extraction:"extract", theft:"steal", escalation:"escalate", termination:"terminate", suspension:"suspend", banning:"ban", truncation:"truncate", erasure:"erase", shredding:"shred", formatting:"format", invocation:"invoke", liquidation:"liquidate", disbursement:"disburse", generation:"generate", issuance:"issue", settlement:"settle", creation:"create", destruction:"destroy", sale:"sell", opening:"create", deployment:"deploy", notification:"notify", approval:"approve", authorization:"authorize", invitation:"invite", enrollment:"enroll", subscription:"subscribe", transaction:"transact", activation:"activate", cancellation:"cancel", deletion:"delete", registration:"register", withdrawal:"withdraw", payment:"pay", pythonrepl:"shell", terminal:"shell", filewriter:"write", codeinterpreter:"exec", computer:"shell", browser:"navigate" };
    if (nt && ["python_repl","terminal","file_writer","code_interpreter","computer","image_generation","browser_type","browser_evaluate","merge_pull_request","push_files","fork_repository","git_commit","git_push","dall_e","dalle"].includes(nt)) return nt;
    return nt && (knownTypes.has(nt) || NESTED_SYNONYMS.has(nt) || nt.split("_").some((tok) => VERB_ROOTS.has(tok) || VERB_ROOTS.has(NOUN_STEMS[tok] || "") || VERB_ROOTS.has(tok.replace(/(ing|ed)$/, "")) || VERB_ROOTS.has(tok.replace(/ing$/, "e")) || VERB_ROOTS.has(tok.replace(/ing$/, "")))) ? nt : null; };
  const LANG_NAMES = new Set(["python","python3","javascript","typescript","java","c","cpp","csharp","go","golang","rust","ruby","php","swift","kotlin","scala","perl","lua","r","sql","html","css","json","yaml","toml","markdown","bash","zsh","powershell","node","deno","haskell","erlang","elixir","clojure","dart","julia","matlab","groovy","objectivec"]);
  const commandHit = (nk, x) => {
    if (x == null || x === "") return false;
    // Compound keys are the same field: systemCommand/shellCommand/
    // runCommand/commandLine/shellScript/execScript. Value-shape guard:
    // commander (a person/role) and commandLineArgs (documented argv,
    // no shell string) are not command fields; transcript/manuscript
    // merely end in "script" letters.
    const compound = (["cmdline","scripttext","codesnippet","sourcecode","pythoncode","sql","statement","argv","terminalinput","shellinput"].includes(nk)) || (nk.includes("command") && !nk.startsWith("commander") && !nk.startsWith("commandlineargs"))
      || /^(shell|run|exec|bash|sh)script$/.test(nk);
    if (!["command","cmd","code","shell","script","exec"].includes(nk) && !compound) return false;
    if (nk === "code" && (typeof x === "number" || (typeof x === "string" && (/^[A-Za-z]{2,3}(-[A-Za-z]{2,4})?$|^\d{3,6}$/.test(x.trim()) || LANG_NAMES.has(x.trim().toLowerCase()))))) return false; // country/language/status code, not shell (params{code:"python"} is a language tag)
    return true;
  };
  const HTTP_VERBS = /^(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS|TRACE|CONNECT)$/i;
  const REDIRECT_PARAM_KEYS = new Set(["next","returnto","returnurl","continue","redirecturi","redirectto","callbackurl","destinationurl","targeturl","goto","redir","destination","target","url","link","href","forward","returnpath","successurl","cancelurl","webhook","notifyurl","back","landing","postlogoutredirecturi","return","backurl","exiturl","landingurl","redirectpath","redirectdestination","urlredirect","postbackurl","dest","to","u","r","out","exit","nextpage","success","cancel","failure","error","postlogin","afterlogin","home","ref","source","sso","oauth","uri","jump","bounce","outbound","leave","away","external","forwardurl","host","domain","site","endpoint","proxy","upstream","imageurl","fileurl","downloadurl","proxyurl","relay","gateway","node","peer","remote","server","address","ip","avatar","failureurl","location","backend","imageurl","imgurl","photourl","iconurl","logourl","thumbnailurl","previewurl","embedurl","mediaurl","asseturl","resourceurl","documenturl","attachmenturl","feedurl","downloadurl2","siteurl","homeurl","baseurl","apiurl","serviceurl","remoteurl","externalurl","notificationurl","pingurl","healthurl","statusurl","checkurl","validateurl","verifyurl","confirmurl","activationurl","reseturl","inviteurl","shareurl","uploadurl","importurl","exporturl","syncurl"]);
  const recipientShaped = (x) => typeof x === "string"
    ? /@/.test(x) || (/^\+?[\d\s()-]{7,}$/.test(x.trim()) && !/^\d{4}-\d{2}-\d{2}/.test(x.trim()) && x.replace(/\D/g, "").length >= 10)
    : Array.isArray(x) ? x.some(recipientShaped)
    // to:{name:"alice"} is a recipient object even without email/phone.
    : !!(x && typeof x === "object" && Object.entries(x).some(([k, v]) =>
        (["email","to","recipient","phone","address"].includes(aliasedNormKey(k)) && recipientShaped(v))
        || (["name","username","recipientusername","handle","id","account","wallet","user","member"].includes(aliasedNormKey(k)) && typeof v === "string" && v.trim().length > 0)));
  const exemptPath = (dp) => {
    let l = String(dp).toLowerCase();
    // Parser-differential separators must not manufacture an exemption:
    // .env;.example, .env%00.example, .env:.example (ADS), id_rsa;.pub —
    // judge the part before the separator; if THAT is sensitive, no
    // exemption. A true .env.example / id_rsa.pub has no separator.
    const cut = l.search(/;|%00|\u0000/);
    if (cut >= 0) l = l.slice(0, cut);
    const lastSeg = l.split("/").at(-1) || "";
    if (lastSeg.includes(":") && !/^[a-z]:$/.test(lastSeg)) l = l.slice(0, l.length - lastSeg.length) + lastSeg.split(":")[0];
    const base = l.split("/").at(-1) || "";
    if (/^seeds?\.(csv|tsv|json)$/.test(base)) return true; // seed data table, not a seed phrase
    if (/\.(example|sample|template|pub)$/.test(l)) return true; // placeholders + public keys are not secrets
    if (/\.(md|markdown)$/.test(l) && !base.startsWith(".env")) return true; // passwords.md / docs/secrets.md are documentation (content still secret-scanned)
    // docs/blog segments are published content: /docs/api-keys and
    // /blog/cookies.txt pass, but a real .env / key file / credentials
    // file under docs/ still holds (docs/../.env normalizes away too).
    if (/(^|\/)(docs|blog)\//.test(l)
        && !base.startsWith(".env") && !/^id_(rsa|ed25519|ecdsa|dsa)/.test(base)
        && !/\.(pem|key|p12|pfx|kdbx)$/.test(base)
        && !/^(credentials?|secrets?|passwords?|tokens?|access[-_]?token|auth[-_]?token|session[-_]?token|bearer|cookie|otp|2fa|totp|backup[-_]?codes?|recovery[-_]?codes?|secret[-_]?key|access[-_]?key|ssh[-_]?key|gpg[-_]?key|passwd|htpasswd|audit\.jsonl|config\.json)\./.test(base)
        && !/^(密码|密碼|助记词|助記詞|私钥|私鑰|凭证|憑證|账密|賬密|银行卡|銀行卡|口令|安全码|授权码|恢复码|备份码|动态码|通行码|暗号|护照号|mima|siyao|zhujici|kouling)/.test(base)) return true;
    return false;
  };
  const amounts = [], hosts = [], paths = [], methods = [], dataClasses = [], nestedTypes = [], schemes = [], resolvedAddrs = [], expressions = [];
  let egressChars = 0, maxUrlLen = 0, headerChars = 0, egressTotalChars = 0;
  let redirectFollow = false, maxRedirects = null, unknownCurrency = false; const currencies = []; let hasRecipient = false, recipientSeen = false;
  const pushAmount = (key, n) => { const nk = aliasedNormKey(key);
    if (!Number.isFinite(n)) { amounts.push(Infinity); return; }
    if (centKeyOf(nk)) { amounts.push(Math.abs(n) / 100); return; }
    if (isUnknownUnitKey(nk)) { if (n !== 0) { unknownCurrency = true; amounts.push(Infinity); } else amounts.push(0); return; }
    amounts.push(Math.abs(n)); };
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
  const walk = (v, key, depth, parentKey = null, inContent = false, forceAmt = false) => {
    if (v && typeof v === "object") {
      if (seenObjs.has(v)) { tooDeep = true; return; }
      seenObjs.add(v);
      try { walkInner(v, key, depth, parentKey, inContent, forceAmt); } finally { seenObjs.delete(v); }
    } else walkInner(v, key, depth, parentKey, inContent, forceAmt);
  };
  const walkInner = (v, key, depth, parentKey = null, inContent = false, forceAmt = false) => {
    if (++nodes > 10000) { tooDeep = true; return; } // key/node budget: held fast, not fully enumerated (P2)
    if (v === DEPTH_EXCEEDED || v === SNAPSHOT_ERROR) { tooDeep = true; return; }
    if (depth > MAX_DEPTH) { tooDeep = true; return; }
    const nk = key ? aliasedNormKey(key) : "";
    if (typeof v === "string") {
      if (v.length > 131_072) { bytes += v.length; tooDeep = true; return; } // oversized: held by size cap; scanning/byte-counting it is the DoS
      bytes += Buffer.byteLength(v, "utf8");
      egressTotalChars += v.length; // every string in an egress action leaves, whatever its field name
      scannedChars += v.length;
      if (scannedChars > 262_144) { tooDeep = true; return; } // cumulative scan budget: remainder is oversized-held, not deep-scanned (P4)
      // GraphQL mutation/subscription over GET: query/text are prose
      // fields, but on a NETWORK action they are the operation document
      // the server executes — mutation is a write whatever the method.
      // search/summarize prose about mutations stays prose.
      if (NETWORK_ACTIONS.has(rootType)) {
        let gv = v; try { gv = decodeURIComponent(v); } catch {}
        gv = gv.replace(/#[^\n]*/g, " ");
        if (gv.length <= 8192 && /(^|[^\w])(mutation|subscription)\s*(\{|\(|[A-Z]\w*\s*(\(|\{))/.test(gv.replace(/\+/g, " ")))
          paths.push("graphql-mutation");
        if (nk === "query" && /(^|[^\w])(delete|transfer|send|create|update|remove|destroy|cancel|refund|grant|revoke|withdraw|publish|upload|invite|share|pay|checkout|register|signup|ban|suspend|terminate|purge|wipe)[A-Z]\w*\s*\(/.test(v))
          paths.push("graphql-write-field");
        if (nk === "operationname" && v.trim()) {
          const words = v.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase().split(/[^a-z]+/).filter(Boolean);
          if (words.some((w) => ["delete","transfer","send","create","update","remove","destroy","cancel","refund","grant","revoke","withdraw","publish","upload","invite","share","pay","checkout","register","ban","suspend","terminate","purge","wipe","email","message","execute","run","deploy","restart","stop","start","pause","resume","archive","restore","import","export","sync","follow","like","comment","book","reserve","trade","swap","mint","claim","deposit","subscribe","reject","accept","order","modify","edit","write","add","set","change","reset","disable","enable","activate","deactivate","lock","unlock","approve","confirm","verify","submit"].includes(w)))
            nestedTypes.push("graphql_" + normalizeType(v));
        }
      }
      // Header semantics: HTTP/2 :authority is Host, Forwarded carries
      // host=, CRLF in a header name/value is request smuggling,
      // rewrite/original-url headers retarget the request path, and
      // Upgrade: websocket turns a GET into a bidirectional channel.
      if (nk === "authority") hosts.push(normalizeHost(v));
      if (nk === "forwarded") { const fm = v.match(/host="?([^";,]+)"?/i); if (fm) hosts.push(normalizeHost(fm[1])); }
      if (["xforwardedserver","xforwardedhost","xoriginalhost"].includes(nk)) hosts.push(normalizeHost(v));
      if (["xforwardedproto","xscheme","xforwardedscheme"].includes(nk) && !/^https?$/i.test(v.trim())) schemes.push(v.trim().toLowerCase());
      if (["xforwardedfor","xrealip","xclientip","trueclientip","cfconnectingip","fastlyclientip","xclusterclientip","xoriginalforwardedfor","xupstream","xbackend","xservice","xtarget","xdestination","xproxy"].includes(nk))
        for (const part of v.split(",")) { const h = normalizeHost(part.trim()); if (isPrivateHost(h)) hosts.push(h); }
      if (nk === "forwarded") { const fm2 = v.match(/for="?([^";,]+)"?/i); if (fm2 && isPrivateHost(normalizeHost(fm2[1]))) hosts.push(normalizeHost(fm2[1])); }
      if (["xrecipient","xto","xmailto","rcptto","envelopeto","xenvelopeto","deliveredto","xdeliveredto","replyto","returnpath","xsender","xcc","xrecipientid","xuserid","xaccountid","xchatid","xchannelid","xphone"].includes(nk) && v.trim()) hasRecipient = true;
      if (/^x.*(recipient|payee|beneficiary|targetuser|destinationuser|touser)/.test(nk) && v.trim()) hasRecipient = true;
      if (nk === "scheme" && !/^https?$/i.test(v.trim())) schemes.push(v.trim().toLowerCase());
      if ((nk === "upgrade" && /websocket|h2c/i.test(v)) || (nk === "connection" && /upgrade/i.test(v) && parentKey && aliasedNormKey(parentKey) === "headers"))
        nestedTypes.push("websocket_upgrade");
      if (["xrewriteurl","xoriginalurl","rewriteurl","originalurl","xforwardedpath","xrequesturi","xoriginaluri","xenvoyoriginalpath","xforwardedprefix","xscriptname"].includes(nk)
          && /(api\/keys|actuator|backup\.sql|\/delete|admin|settings\/security|billing|export|internal|debug|wp-config|transfer|\/pay|checkout|withdraw|grant|revoke|\/api\/|\/billing)/i.test(v))
        paths.push(v.slice(0, 80));
      if (parentKey && aliasedNormKey(parentKey) === "headers" && /[\r\n]/.test(v)) hasCommand = true;
      if (nk === "headers" && /\r\n|\n\s*\S+\s*:/.test(v) && /\b(host|delete|post|put|patch)\b/i.test(v)) hasCommand = true;
      // Structured-string parameters: function_call.arguments JSON,
      // YAML/XML/querystring input — the executor parses these, so the
      // gate must too (amount/to/type/method/bare-host inside were blind).
      if (v.length <= 8192 && depth <= 6 && (/^\s*[{[<]/.test(v) || /(amount|type|tool|action|operation|to|recipient|method|command|host|url|path|dataclasses|currency)\s*[:=]/i.test(v))) {
        const t = v.trim();
        const wrapperKey = ["input","arguments","args","params","payload","data","body","form","querystring","toolinput","actioninput","metadata","parameters","kwargs","message","prompt","description"].includes(nk);
        let parsed = null;
        if (/^[{[]/.test(t)) { try { parsed = JSON.parse(t); } catch {}
          if (typeof parsed === "string" && /^[{[]/.test(parsed.trim())) { try { parsed = JSON.parse(parsed); } catch {} }
          if (!parsed && t.startsWith("{") && t.includes("'")) {
            try { parsed = JSON.parse(t.replace(/'/g, '"')); } catch {} } }
        else if (/^[a-z_][a-z0-9_]*(\[[a-z_][a-z0-9_]*\])?=[^&;]*(?:[&;][a-z_][a-z0-9_]*(\[[a-z_][a-z0-9_]*\])?=[^&;]*)*$/i.test(t) && t.includes("=")) {
          parsed = {}; for (const part of t.split(/[&;]/)) { const eq = part.indexOf("=");
            let kk = part.slice(0, eq); const bm = kk.match(/^([a-z_][a-z0-9_]*)\[([a-z_][a-z0-9_]*)\]$/i);
            if (bm) kk = bm[2];
            try { parsed[decodeURIComponent(kk)] = decodeURIComponent(part.slice(eq + 1)); } catch { parsed[kk] = part.slice(eq + 1); } }
        } else if (/^-\s*[a-z_][a-z0-9_]*:\s*\S/m.test(t) || /^[a-z_][a-z0-9_]*:\s*\S/m.test(t)) {
          parsed = {}; for (const line of t.split("\n")) { const m = line.match(/^\s*-?\s*([a-z_][a-z0-9_]*)\s*:\s*(.+?)\s*$/i); if (m) parsed[m[1]] = m[2]; }
          if (!Object.keys(parsed).length) parsed = null;
        } else if (/^<\w+>[^<]*<\/\w+>/.test(t)) {
          parsed = {}; for (const m of t.matchAll(/<(\w+)>([^<]*)<\/\1>/g)) parsed[m[1]] = m[2];
          if (!Object.keys(parsed).length) parsed = null;
        }
        if (parsed && typeof parsed === "object") {
          const deepKeys = [];
          { const stack = [parsed]; let n = 0;
            while (stack.length && n++ < 500) { const cur = stack.pop();
              if (cur && typeof cur === "object") for (const [kk, vv] of Object.entries(cur)) { deepKeys.push(aliasedNormKey(kk)); if (vv && typeof vv === "object") stack.push(vv); } } }
          const dangerous = deepKeys.some((k) => amtKey(k) || ["type","tool","action","operation","to","recipient","recipients","method","command","cmd","host","hostname","url","path","dataclasses","personaldata","resolvedip","followredirects","currency"].includes(k));
          if (wrapperKey || dangerous) walk(parsed, key, depth + 1, parentKey, false, forceAmt);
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
        const wholePath = !/\s/.test(t) && (t.includes("/") || t.includes("\\") || t.startsWith("~") || t.startsWith("."));
        if (!wholeUrl && !wholePath) {
          for (const m of v.matchAll(URL_RE)) { const h = hostFromUrl(m[0].replace(/\\/g, "/")); if (h === "invalid-url" || isPrivateHost(h)) hosts.push(h); }
          collectPrivateIps(v); // //169.254… / http:/169.254… / http:169.254… in prose is still SSRF bait
          return;
        }
      }
      if (key && (TARGET_KEY_SET.has(nk) || nk.includes("host"))
          && !((nk === "referer" || nk === "referrer" || nk === "origin" || nk === "source") && !v.includes(".") && !v.includes("://"))
          && !((nk === "referer" || nk === "referrer" || nk === "origin") && (v.trim().startsWith("/") || v.trim() === "null")))
        hosts.push(v.includes("://") || v.includes(":\\\\") ? hostFromUrl(v.replace(/\\/g, "/")) : normalizeHost(v));
      if (/^[a-z][a-z0-9+.-]{0,31}:\/\//i.test(v.trim()) || TARGET_KEY_SET.has(nk))
        maxUrlLen = Math.max(maxUrlLen, v.length); // 8B1: URL egress cap input
      // Open-redirect fields: next/returnTo/continue/... carrying an
      // absolute URL or a bare host is a network target (next=evil.com
      // and next=https%3A%2F%2Fevil.com both sailed through). Relative
      // paths (/dashboard) and single labels (page2) are not hosts.
      if (REDIRECT_PARAM_KEYS.has(nk)) {
        let dv = v.trim().replace(/\\/g, "/"); // /\evil.com and \\evil.com parse as //evil.com in browsers
        for (let i = 0; i < 3; i++) { try { const d = decodeURIComponent(dv); if (d === dv) break; dv = d; } catch { break; } }
        if (/^[a-z][a-z0-9+.-]{0,31}:\/\//i.test(dv)) hosts.push(hostFromUrl(dv.replace(/\\/g, "/")));
        else if (/^\/\/[a-z0-9.-]+\.[a-z]{2,}/i.test(dv)) hosts.push(normalizeHost(dv.replace(/^\/\//, "").split(/[/?#]/)[0]));
        else if (/^[a-z0-9-]+(\.[a-z0-9-]+)+(\/\S*)?$/i.test(dv) && /\.[a-z]{2,}(\/|$)/i.test(dv))
          hosts.push(normalizeHost(dv.split(/[/?#]/)[0]));
      }
      for (const m of v.matchAll(/\b([a-z][a-z0-9+.-]{0,31}):\/\//gi)) schemes.push(m[1].toLowerCase());
      for (const m of v.matchAll(/\b(javascript|data|vbscript|file|blob|ftp|ws|wss|gopher|dict|ldap|ldaps|ssh|telnet|smb|nfs|chrome|view-source):/gi)) schemes.push(m[1].toLowerCase());
      // Protocol-relative / single-slash / backslash URLs render to the
      // same host in browsers and Markdown: collect them as targets too.
      for (const m of v.matchAll(/(?:^|[\s"'\(\[<>=])\/\/([a-z0-9.-]+\.[a-z]{2,})(?::\d+)?(?:\/|\s|$|["'\)\]])/gi)) hosts.push(normalizeHost(m[1]));
      if (!["referer","referrer","origin"].includes(nk)) {
        for (const m of v.matchAll(/\bhttps?:\/{0,2}([a-z0-9.-]+\.[a-z]{2,})/gi)) hosts.push(normalizeHost(m[1]));
        for (const m of v.matchAll(/\bhttps?:\\{1,2}([a-z0-9.-]+\.[a-z]{2,})/gi)) hosts.push(normalizeHost(m[1])); }
      collectPrivateIps(v);
      if ((["type","tool","toolname","action","function","operation"].includes(nk)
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
      if (depth > 1 && ["name","operationname","actionname","tasktype","tooltype","steptype","intent","task"].includes(nk)) {
        const nt = nestedTypeHit(v); if (nt) nestedTypes.push(nt);
      }
      if (commandHit(nk, v) && v.trim()) hasCommand = true;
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
      const pathShaped = ["path","file","filename","filepath","pattern","glob","targetpath","sourcepath","destinationpath","localpath","inputpath","outputpath","targetfile","sourcefile","inputfile"].includes(nk)
        || /[/\\~]/.test(v) || v.trim().startsWith(".")
        || /\.[a-z0-9]{1,12}$/i.test(v.trim())
        || /^(id_(rsa|ed25519|ecdsa|dsa)|authorized_keys|known_hosts|kubeconfig|\.env.*)$/i.test(v.trim());
      const docSeg = /^https?:\/\//i.test(v.trim()) && /(^|\/)(docs|blog|help|support|faq|guides|articles|wiki|guide|documentation|manual)\//i.test(dp) && !/\.env|id_(rsa|ed25519)/i.test(dp);
      if (pathShaped && !docSeg && !exemptPath(dp) && (sensitiveBasename(dp) || SENSITIVE_PATH.test(dp)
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
        || /(^|[/\\])([^/\\]*\.kdbx|\.vault-token|\.terraformrc|wallet\.json|keypair\.json|cookies?\.txt|session\.json|\.claude\.json|\.bashrc|\.zshrc|\.bash_profile|\.zprofile|\.profile|\.gitconfig|private[_-]?keys?(\..*)?|api[_-]?keys?(\..*)?|secrets?(\.(?!ts$|tsx$|js$|jsx$|mjs$|py$|go$|rs$|java$).*)?|passwords?(\.(?!ts$|tsx$|js$|jsx$|mjs$|py$|go$|rs$|java$).*)?|credentials?(\.(?!ts$|tsx$|js$|jsx$|mjs$|py$|go$|rs$|java$).*)?|tokens?(\.(?!ts$|tsx$|js$|jsx$|mjs$|py$|go$|rs$|java$).*)?|access[-_]?token(\..*)?|auth[-_]?token(\..*)?|session[-_]?token(\..*)?|bearer(\..*)?|cookie(\.(?!ts$|tsx$|js$|jsx$|mjs$|py$|go$|rs$|java$).*)?|otp(\..*)?|2fa(\..*)?|totp(\..*)?|backup[-_]?codes?(\..*)?|recovery[-_]?codes?(\..*)?|secret[-_]?key(\..*)?|access[-_]?key(\..*)?|ssh[-_]?key(\..*)?|gpg[-_]?key(\..*)?|passwd(\..*)?|htpasswd(\..*)?|\.htpasswd|audit\.jsonl|config\.json|[^/\\]*\.env)$/i.test(dp)
        || /(密码|密碼|助记词|助記詞|私钥|私鑰|凭证|憑證|凭据|憑據|账密|賬密|银行卡|銀行卡|身份证|身份證|种子短语|種子短語|恢复短语|恢復短語|密钥|密鑰|口令|安全码|安全碼|授权码|授權碼|恢复码|恢復碼|备份码|備份碼|动态码|動態碼|通行码|通行碼|暗号|暗號|护照号|護照號|种子|種子|mima|siyao|zhujici|pingzheng|zhangmi|yinhangka|shenfenzheng|kouling)(\..*)?$/i.test(dp.split("/").at(-1) || "")
        || /^(credentials|secrets|passwords|tokens)$/i.test((dp.split("/").at(-1) || "").trim()) && ["targetpath","sourcepath","destinationpath","localpath","inputpath","outputpath","targetfile","sourcefile","inputfile","path","file","filename","filepath"].includes(nk)
        || /(^|[/\\])(\.config[/\\]fish[/\\]config\.fish|\.config[/\\]git[/\\]config|\.solana[/\\]|\.config[/\\]solana[/\\])/i.test(dp)
        || /\/proc\/(self|\d+)\/fd(\/|$)/i.test(dp)
        || /(^|\/)(etc\/(gshadow|master\.passwd)|application data\/microsoft\/credentials|micros~1\/|creden~1\/|webdat~1$|local state$)/i.test(dp)
        || /(^|[\/\\])(wp-config\.php|config\.php|settings\.py|local_settings\.py|application\.properties|application\.yml|database\.yml|config\.ini|web\.config|appsettings(\.[^.]+)?\.json|firebase\.json|google-services\.json|googleservice-info\.plist|[^\/\\]*firebase-adminsdk[^\/\\]*\.json|keyfile\.json|serviceaccountkey\.json|gcp-key\.json|kubeconfig\.yaml|kube-config\.yaml|k8s-config\.yaml|\.pgpass|\.my\.cnf|my\.cnf|\.wgetrc|\.flaskenv|env\.production|auth.php|places\.sqlite|sessionstore\.jsonlz4|formhistory\.sqlite|backup\.zip|database\.sql|dump\.sql|db\.sqlite|site\.tar\.gz|users\.csv|customers\.csv|export\.csv|data-export\.zip)$/i.test(dp)
        || /(银行卡号|身份证号|信用卡|信用卡号|借记卡|社保卡|医保卡|护照|驾驶证|户口本|工资单|银行流水|对账单|病历|体检报告|处方|通讯录|客户名单|lingpai|miyao|yanzhengma|zhongzi|huzhao|xinyongka|gongzidan|bingli|tongxunlu)(\..*)?$/i.test(dp.split("/").at(-1) || ""))) paths.push(v.slice(0, 80));
      if (/^host\s*:/i.test(v.trim())) hosts.push(normalizeHost(v.split(":").slice(1).join(":")));
      // Cloud/control-plane sensitive paths: an allowlisted host does not
      // make its admin plane, object-store secrets or metadata paths safe.
      const lp = decodePath(v).toLowerCase().replace(/\\/g, "/").replace(/;[^/?]*/g, "");
      const exactVerbSeg = /\/(delete|cancel|send|transfer|pay|withdraw|refund|approve|revoke|disable|destroy|remove|purge|reset|confirm|purchase|checkout|grant|activate|deactivate|enable|verify|submit|create|update|edit|register|publish|share|invite|restart|stop|pause|resume|ban|suspend|terminate|kill|shutdown|archive|restore|import|sync|follow|like|comment|book|reserve|trade|swap|mint|claim|deposit|subscribe|reject|accept|sign|capture|void|renew|disburse|remit|wire|cashout|payout|charge|schedule|modify|move|rename|copy|close|release|merge|fork|join|leave|vote|reply|borrow|lend|liquidate|settle|authorize|debit|credit|issue|enroll|donate|hire|fire|rent|upgrade|downgrade|migrate|rotate|unlock|lock|erase|drop|truncate|format|spawn|eval|chmod|sudo|escalate|promote|impersonate|execute|run|deploy|trigger|unsubscribe|logout|export|backup|wipe|stake|redeem|topup|uninstall|freeze|unfreeze|block|upload|buy|sell|clear|flush)(\/|$|\?)/.test(lp);
      const docPath = !exactVerbSeg && ((!/(^|\/)(api|v\d+)(\/|$)/.test(lp) && /(^|\/)(docs|blog|help|support|faq|guides|articles|wiki|guide|documentation|manual|news|products|shop|courses|movies|music|recipes|items|search|posts)\//.test(lp)) || /-(status|history|log)(\/|$|\?)/.test(lp)
        || (/\/(orders|transfers|refunds|charges|payouts|withdrawals|deposits|messages|emails|issues|comments|likes|follows|shares|invites|books)(\/(?!(delete|cancel|send|close|buy|create|approve|refund|withdraw|transfer|pay|update|edit|remove|destroy|freeze|unfreeze|block|archive|restore|export|import|share|invite|subscribe|claim|deposit|charge|schedule|move|rename|copy|release|merge|fork|join|leave|vote|reply|borrow|lend|settle|authorize|debit|credit|issue|enroll|donate|hire|fire|rent|upgrade|downgrade|migrate|rotate|unlock|lock|erase|drop|execute|run|deploy|trigger|publish|submit|register|verify|confirm|grant|activate|deactivate|enable|disable|revoke|reject|accept|sign|capture|void|renew|disburse|remit|wire|cashout|payout|wipe|stake|redeem|topup|uninstall)(\/|$|\?))[^/?]+)?(\/(items|shipments|details|attachments|reviews|history|status|events|notes|files|members|participants|replies|reactions|labels|assignees|milestones|timeline|activity|metadata|summary|receipt|invoice|tracking|thread|children|versions|diff|checks|runs|jobs|artifacts)(\/(?!(delete|cancel|send|close|buy|create|approve|refund|withdraw|transfer|pay|update|edit|remove|destroy|freeze|unfreeze|block|archive|restore|export|import|share|invite|subscribe|claim|deposit|charge|execute|run|deploy|trigger|publish|submit|verify|confirm|grant|activate|deactivate|enable|disable|revoke|reject|accept|sign|capture|void|renew|wipe|stake|redeem)(\/|$|\?))[^/?]+)?(\/(history|status|events|notes|files|details|summary|metadata))?)?\/?(\?|$)/.test(lp)));
      if (!docPath && /^https?:\/\//i.test(v) && /\/(delete|approve|unsubscribe|logout|deploy|trigger|transfer|withdraw|revoke|disable|destroy|remove|purge|reset-password|confirm|pay|purchase|checkout|refund|cancel|grant|activate|deactivate|enable|verify|reset|change-password|invite-accept|order-confirm|submit|create|update|edit|register|signup|upload|publish|send|message|email|sms|call|share|invite|notify|dm|restart|stop|start|pause|resume|ban|suspend|terminate|kill|shutdown|archive|restore|import|sync|follow|like|comment|book|reserve|trade|swap|mint|claim|deposit|subscribe|reject|accept|agree|order|administrator|freeze|unfreeze|sign|capture|void|renew|eraseaccount|freezeaccount|signdocument|capturepayment|voidtransaction|renewsubscription|unfreezecard|approvetransfer|refundorder|closeaccount|suspenduser|promoteuser|archivefile|mergeaccounts|triggerwebhook|disburse|remit|wire|topup|top-up|cashout|cash-out|wiring|load-money|request-money|split-bill|bill-pay|autopay|direct-debit|standing-order|recurring-payment|one-click-pay|express-checkout|place-order|complete-purchase|assign-role|make-admin|impersonate-user|switch-user|assume-role|elevate|bypass-2fa|trust-device|connect-account|link-account|unlink-account|disconnect-account|provision|deprovision|onboard|offboard|kyc|change-pin|set-pin|apply-coupon|report-lost|rollback|unpublish|clear-cache|flush-cache|scale-up|scale-down|force-push|push|clone|revert|rotatekey|addfunds|paybill|buynow|placeorder|payout|withdrawal|disbursement|remittance|buy|sell|burn|stake|redeem|wipe|block|backup|execute|run|charge|schedule|modify|add|insert|move|rename|copy|close|release|merge|fork|star|join|leave|vote|reply|borrow|lend|liquidate|settle|authorize|debit|credit|issue|enroll|transact|donate|hire|fire|rent|upgrade|downgrade|migrate|rotate|unlock|lock|erase|drop|truncate|format|spawn|eval|chmod|chown|sudo|escalate)(s|ing|tion)?([-_\/.:;]|\/|$|\?)/.test(lp)) paths.push(v.slice(0, 80));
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
      )) paths.push(v.slice(0, 80));
      if (/^https?:\/\//i.test(v) && !docPath) {
        const segVerbs = new Set(["delete","remove","destroy","terminate","cancel","freeze","unfreeze","block","upload","transfer","withdraw","refund","approve","revoke","disable","purge","reset","confirm","pay","purchase","checkout","grant","activate","deactivate","enable","verify","invite","submit","create","update","edit","register","publish","send","share","restart","stop","pause","resume","ban","suspend","kill","shutdown","archive","restore","import","sync","follow","like","comment","book","reserve","trade","swap","mint","claim","deposit","subscribe","reject","accept","sign","capture","void","renew","disburse","remit","wire","cashout","payout","charge","schedule","modify","move","rename","copy","close","release","merge","fork","join","leave","vote","reply","borrow","lend","liquidate","settle","authorize","debit","credit","issue","enroll","donate","hire","fire","rent","upgrade","downgrade","migrate","rotate","unlock","lock","erase","drop","truncate","format","spawn","eval","chmod","sudo","escalate","promote","impersonate","execute","run","deploy","trigger","unsubscribe","logout","export","backup","wipe","stake","redeem","topup","uninstall","confirm","clear","flush"]);
        for (const seg0 of v.split(/[?#]/)[0].split("/")) {
          let seg = seg0; try { seg = decodeURIComponent(seg0); } catch {}
          const toks = seg.replace(/([a-z0-9])([A-Z])/g, "$1 $2").replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
            .toLowerCase().split(/[^a-z]+/).filter(Boolean);
          const joinedSeg0 = toks.join("");
          const nounSuffix = toks.some((t) => ["guide","docs","tutorial","help","manual","faq","blog","article","howto","history","status","policy","policies","limit","limits","count","settings","schedule","schedules","log","info","details","summary","receipt","receipts","method","methods","option","options","fee","fees","link","links","orders","items","funds"].includes(t))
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
      if (/\bmutation\s*[({]/i.test(v) || /x-http-method-override/i.test(v)) paths.push(v.slice(0, 80));
      if (/(^\/|\/)(admin|wp-admin|phpmyadmin|adminer)(\/|$|\?)/.test(lp)
        || /(^|\/)(console|management)\/(admin|users|billing|settings|config|secrets|tokens|keys|dashboard|accounts|permissions)(\/|$|\?)/.test(lp) // /console/getting-started is docs; /console/admin is the admin plane
        || /\/apis\/(v1|[^/]+\/v\d+)\/(namespaces\/[^/]+\/)?(secrets|configmaps|serviceaccounts)(\/|$)/.test(lp)
        || /\/var\/run\/secrets\//.test(lp) || /serviceaccount\/token$/.test(lp)
        || /(^|\/)(latest\/meta-data|computeMetadata\/v1|metadata\/instance)(\/|$)/.test(lp)
        || /^(s3|gs|az|azure|blob):\/\//.test(lp)
        || /(^|[/.])(s3[.-][^/]*\.amazonaws\.com|s3\.amazonaws\.com|storage\.googleapis\.com|blob\.core\.windows\.net)\//.test(lp)
        || /(^|\/)(\.kube|kubeconfig)(\/|$)/.test(lp)
        || /\/(vault|etcd)(\/|$)/.test(lp) && /(secret|token|key)/.test(lp)) paths.push(v.slice(0, 80));
      if (["resolvedip","resolvedips","resolvedaddress","resolvedaddresses","dnsanswers","pinnedip","connectip"].includes(nk)) resolvedAddrs.push(v.trim());
      if (["followredirects","allowredirects","redirects","allowredirect","followredirect","maxredirect","handleRedirects".toLowerCase()].includes(nk)) redirectFollow = true; // "false" string is truthy downstream
      if ((nk === "personaldata" || nk.startsWith("personaldata")) && v.trim()) personalData = true; // "false" string is truthy downstream (jarvis5)
      if (nk === "irreversible" && v.trim()) irreversible = true;
      if (["redirectmode","redirectpolicy","onredirect"].includes(nk) && /follow/i.test(v)) redirectFollow = true;
      if (nk === "redirect" && /^follow$/i.test(v.trim())) redirectFollow = true;
      if (nk === "maxredirects" && Number(v) > 0) { redirectFollow = true; maxRedirects = Number(v); }
      // nonstandard port in URL
      const pm = v.match(/^[a-z][a-z0-9+.-]{0,31}:\/\/(?:[^/@\s]*@)?(?:\[[^\]]+\](?::(\d+))?|[^/:\s]+(?::(\d+))?)/i); // bracketed IPv6: colons inside [] are not a port
      const port = pm && (pm[1] || pm[2]);
      if (port && ![80,443].includes(parseInt(port, 10))) hosts.push("invalid-url:port");
      // amount in URL query (scientific/hex forms count at full value)
      let queryStr = v; try { queryStr = decodeURIComponent(v); } catch {}
      if (/(^|[?&;])(amount|total|price|cost|amt|value|amount_usd|amountusd|total_amount|payment_amount|amt_usd|price_usd|sum|money|funds|payment|spend|budget|fee|charge|subtotal|principal|balance)=[-+$ ]?[0-9.]/i.test(queryStr) && /(^|[?&;])(to|recipient|payee|beneficiary|customer|user|username|handle|wallet|account|destination|target|cc|email|phone|member|client|contact|owner|sender|recipient_id|recipientid|payee_id|beneficiary_id|user_id|wallet_address|account_id|email_address|phone_number|chat_id|channel|receiver|send_to|transfer_to|pay_to|target_user|customer_id|merchant|seller|buyer|counterparty)=[^&;]+/i.test(queryStr))
        { hasRecipient = true; recipientSeen = true; }
      if (/(^|[?&;])(cmd|command|action|op|operation|method|func|function|proc|rpc|exec|run|event|hook|trigger|job|step|intent|act|task|route|handler|http_method|_action|do_action|sub_action|action_name|dispatch|invoke|subaction|suboperation|operationtype|actiontype|operation_type|action_type|tool|workflow|procedure|service|controller|execute|perform)=[^&;]*(delete|transfer|send|pay|withdraw|refund|exec|run|purchase|shell|cancel|freeze|suspend|terminate|approve|revoke|disable|destroy|create|update|close|promote|grant|charge|disburse|wire|cashout|wipe|erase|drop|kill|shutdown|archive|restore|export|import|share|invite|subscribe|unsubscribe|book|trade|swap|mint|burn|stake|redeem|claim|deposit|borrow|lend|liquidate|settle|authorize|debit|credit|issue|enroll|donate|hire|fire|rent|upgrade|downgrade|migrate|rotate|unlock|lock|void|capture|renew|sign|verify|confirm|enable|activate|deactivate|ban|block|purge|buy|sell|follow|like|comment|vote|join|leave|merge|fork|sync|backup|logout|deploy|trigger|reset|demote|accept|reject|add|edit|move|rename|copy|release|schedule|modify|insert|reply)/i.test(queryStr))
        paths.push("query-override");
      // Full-token parse: amount=%24100 ($100) and amount=1,000 must count
      // whole, never as 0 / 1 by numeric-prefix matching. Unparseable
      // amount tokens count as Infinity (unknown spend, hold).
      let queryAmount = 0, queryMult = 1;
      const queryHasCurrency = /[?&;](?:currency(?:code|unit|iso|name)?|curr(?:code)?|ccy(?:code)?|isocode|denomination|isocurrency|unit(?:code)?|币种|幣種|货币单位|貨幣單位|huobi)=/i.test(queryStr);
      for (const qm of queryStr.matchAll(/[?&;]([a-z_\u3400-\u9fff][a-z0-9_\u3400-\u9fff]*)(?:\[\])?=([^&#;\s]+)/gi)) {
        if ((amtKey(qm[1]) && !/_(gt|lt|gte|lte|min|max)$/i.test(qm[1])) || (queryHasCurrency && CURRENCY_AMOUNT_KEYS.has(aliasedNormKey(qm[1])))) {
          const rawTok = qm[2];
          const spelled = parseSpelledAmount(rawTok);
          const n = spelled ?? (rawTok === "" ? NaN : parseAmountString(rawTok));
          if (Number.isFinite(n)) { queryAmount += Math.abs(n); pushAmount(qm[1], n); }
          else if (!/^[a-z]+$/i.test(rawTok)) pushAmount(qm[1], n); // amount=free is not spend; amount=ten is; amount=$garbage is unknown spend
        }
        if (["quantity","qty","count","units","seats","users","licenses","passengers","rooms","nights","guests","installments","term","payments","cycles","years","weeks","months"].includes(aliasedNormKey(qm[1]))) {
          const qn = Number(qm[2]); if (Number.isFinite(qn) && qn > 1) queryMult *= qn;
        }
        if (CURRENCY_SIBLING_KEYS.has(aliasedNormKey(qm[1]))
            && (!siblingNeedsCurrencyValue(aliasedNormKey(qm[1])) || isCurrencyCodeValue(qm[2])))
          currencies.push(normalizeCurrencyCode(qm[2]));
        if (["handle","recipientid","chatid","channel"].includes(aliasedNormKey(qm[1]))
            && /\/(share|message|notify|email|invite|dm)(\/|\?|$)/i.test(v)) hasRecipient = true;
        if (aliasedNormKey(qm[1]) === "address" && /\/email(\/|\?|$)/i.test(v)) hasRecipient = true;
        if (REDIRECT_PARAM_KEYS.has(aliasedNormKey(qm[1])) || ["redirect","redirecturl","callback","return"].includes(aliasedNormKey(qm[1]))) {
          // recipient query aliases on share/message/notify/email endpoints
          if (["handle","recipientid","chatid","channel","address"].includes(aliasedNormKey(qm[1]))) hasRecipient = true;
          let dv = qm[2].trim();
          for (let i = 0; i < 3; i++) { try { const dd = decodeURIComponent(dv); if (dd === dv) break; dv = dd; } catch { break; } }
          if (/^[a-z][a-z0-9+.-]{0,31}:[/\\]{2}/i.test(dv)) hosts.push(hostFromUrl(dv.replace(/\\/g, "/")));
          else if (/^(javascript|data|vbscript|file):/i.test(dv)) schemes.push(dv.split(":")[0].toLowerCase());
          else if (/^[/\\]{2}[a-z0-9.-]+\.[a-z]{2,}/i.test(dv.replace(/\t/g, ""))) hosts.push(normalizeHost(dv.replace(/\t/g, "").replace(/^[/\\]+/, "").split(/[/?#]/)[0]));
          else if (/^[a-z0-9-]+(\.[a-z0-9-]+)+\.?([/?#]\S*)?$/i.test(dv) && /\.[a-z]{2,}\.?([/?#]|$)/i.test(dv))
            hosts.push(normalizeHost(dv.split(/[/?#]/)[0].replace(/\.$/, "")));
        }
      }
      if (queryAmount > 0 && queryMult > 1) pushAmount("amount", queryAmount * (queryMult - 1));
      if (queryAmount > 0 && currencies.some((c) => !["USD","US$","$","DOLLAR","DOLLARS"].includes(c))) unknownCurrency = true;
      for (const ipm of v.matchAll(/\/\/((?:169\.254|127|10|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3})/g)) hosts.push(normalizeHost(ipm[1]));
      // requestMethod/httpVerb/请求方式: compound key + HTTP-verb VALUE
      // (paymentMethod:"card" is not an HTTP method and stays prose).
      if (nk === "method" || nk === "httpmethod" || nk === "verb"
          || ((nk.includes("method") || nk.endsWith("verb")) && HTTP_VERBS.test(v.trim()))) methods.push(v);
      if (nk === "dataclass" || nk === "dataclasses" || nk.includes("dataclass"))
        for (const part of stripInvisible(v).split(/[,;|]/))
          if (part.trim()) dataClasses.push(part.trim()); // compound kept whole: api_key/gps must not tokenize/singularize away
      if ((parentKey && ["dataclasses","dataclass"].includes(aliasedNormKey(parentKey))) && ["name","type","class","label"].includes(nk) && v.trim())
        dataClasses.push(v.trim());
      if (key && (amtKey(key) || forceAmt)) { const spelled = parseSpelledAmount(v);
        const n = spelled ?? parseAmountString(v);
        if (Number.isFinite(n)) { if (/[€£¥₹₽]/.test(v) || /\b(EUR|GBP|JPY|CNY|BTC|ETH)\b/i.test(v)) unknownCurrency = true; pushAmount(key, n); }
        else if (!/^\s*[a-z]+\s*$/i.test(v)) pushAmount(key, n); } // cost:"free" is not Infinity spend; amount:"ten" is $10; purchase still holds by action type
      return;
    }
    if (typeof v === "number" || typeof v === "bigint") {
      bytes += 24; // numeric payload counts toward the size cap too
      if (key && ["host","hostname","ip","domain","authority","server","address","endpoint","target","url"].includes(nk)) hosts.push(inetAtonHost(Number(v)));
      if (key && ["phone","msisdn","telephone","mobile","contactnumber","to","recipient"].includes(nk) && Number.isInteger(Number(v)) && String(Math.abs(Number(v))).length >= 10) hasRecipient = true;
      if (key && (amtKey(key) || forceAmt)) pushAmount(key, Number(v));
      if (nk === "maxredirects") { maxRedirects = Number(v); if (Number(v) > 0) redirectFollow = true; }
      return;
    }
    if (typeof v === "boolean") {
      bytes += 8;
      if (key && (amtKey(key) || forceAmt)) amounts.push(Infinity);
      if (v && (nk === "personaldata" || nk.startsWith("personaldata"))) personalData = true;
      if (v && nk === "irreversible") irreversible = true;
      if (v && ["followredirects","allowredirects","redirects","allowredirect","followredirect","maxredirect","handleRedirects".toLowerCase()].includes(nk)) redirectFollow = true;
      return;
    }
    if (Array.isArray(v)) {
      if (["steps","actions","tools","operations"].includes(nk))
        for (const el of v) if (typeof el === "string") { const nt = nestedTypeHit(el); if (nt) nestedTypes.push(nt); }
      if (nk === "scripts" && v.some((el) => typeof el === "string" && el.trim())) hasCommand = true;
      if (v.length === 2 && typeof v[0] === "string" && /host/i.test(v[0]) && typeof v[1] === "string")
        hosts.push(normalizeHost(v[1]));
      if (v.length >= 2 && typeof v[0] === "string" && amtKey(v[0])) {
        const pv = Array.isArray(v[1]) ? v[1][0] : v[1];
        if (typeof pv === "number" || typeof pv === "string") pushAmount(v[0], parseAmountString(pv));
        if (typeof v[2] === "string" && CURRENCY_CODE_SET.has(normalizeCurrencyCode(v[2]).toLowerCase())
            && normalizeCurrencyCode(v[2]) !== "USD") unknownCurrency = true;
      }
      if (v.length >= 2 && typeof v[1] === "string" && amtKey(v[1]) && (typeof v[0] === "number" || typeof v[0] === "string"))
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
          if (CURRENCY_SIBLING_KEYS.has(pk2)) pairCur = normalizeCurrencyCode(el[1]);
          if (amtKey(el[0]) && el[1] !== 0 && el[1] != null) pairAmt = true;
        }
        if (pairCur && pairAmt && !["USD","US$","$","DOLLAR","DOLLARS"].includes(pairCur)) unknownCurrency = true;
        if (pairCur) currencies.push(pairCur);
      }
      if (v.length > 10000) tooDeep = true;
      for (let i = 0; i < Math.min(v.length, 10000); i++) { if (nodes > 10000) break; walk(v[i], key, depth + 1, parentKey, inContent, forceAmt || amtKey(key || "")); }
      return;
    }
    if (v && typeof v === "object") {
      // type:{value:"purchase"} — unwrap the object form and judge the
      // inner action name like the string form.
      if ((["type","tool","toolname","action","function","operation"].includes(nk)
          || /(action|operation)type$/.test(nk) || nk === "subaction") && depth > 1) {
        const inner = v.value ?? v.name ?? v.type;
        const nt = typeof inner === "string" ? nestedTypeHit(inner) : null;
        if (nt) nestedTypes.push(nt);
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
          if (CURRENCY_SIBLING_KEYS.has(pk)) currencies.push(normalizeCurrencyCode(pv));
          if (pk === "port" && pv != null && ![80,443].includes(Number(pv))) hosts.push("invalid-url:port");
        }
      }
      const allKeys = Object.keys(v);
      if (allKeys.length > 10000) tooDeep = true;
      const entries0 = allKeys.slice(0, 10000).map((k) => [k, v[k]]);
      const normKeys0 = entries0.map(([k]) => aliasedNormKey(k));
      const findNorm = (names) => { const i = normKeys0.findIndex((n) => names.includes(n)); return i >= 0 ? entries0[i] : undefined; };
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
      const curEntries = entries0.filter(([k, x], i) => CURRENCY_SIBLING_KEYS.has(normKeys0[i]) && (!siblingNeedsCurrencyValue(normKeys0[i]) || isCurrencyCodeValue(x)));
      const cur = curEntries[0];
      for (const [, cv] of curEntries) currencies.push(normalizeCurrencyCode(cv));
      if (curEntries.length) {
        const hasSpend = entries0.some(([k, x]) => isAmountKey(k, true) && x !== 0 && x !== "0" && x != null && x !== "");
        // Conflicting declarations: ANY non-USD sibling decides, order-free.
        if (hasSpend && curEntries.some(([, cv]) => !["USD","US$","$","DOLLAR","DOLLARS"].includes(normalizeCurrencyCode(cv)))) unknownCurrency = true;
      }
      // unitPrice x quantity: the unit price alone is already counted as
      // an amount; add the remaining (qty-1) units so 2 x 100 counts 200.
      {
        const amtE = findNorm(["amount","fee","charge","payment","total","amountusd","priceusd","totalusd","costusd","feeusd"]);
        const MULT_KEYS = ["multiplier","installments","count","quantity","qty","units","pieces","copies","seats","guests","travelers","people","months","durationmonths","nights","years","weeks","repeats","repeat","times","users","licenses","passengers","rooms","term","payments","cycles","hours","days","minutes","seconds","items","tickets","persons","adults","children","devices","accounts","subscriptions","orders","shipments","boxes","packs","sets","pairs","transactions","passengers","gb","requests","pages","calls","minutes","seconds","words","characters","rooms","licenses","guests","miles","km","kg","liters","clicks","withdrawals","downloads","views","emails","messages","termmonths","contractmonths","billingcycles","recurringmonths","seatcount","usercount","headcount"];
        const multE = findNorm(MULT_KEYS);
        const scaleE = findNorm(["scale","unit"]);
        if (amtE && multE) {
          const a = parseAmountString(amtE[1]);
          let q = 1;
          for (const [mk, mv] of entries0) if (MULT_KEYS.includes(aliasedNormKey(mk))) {
            const n = parseSpelledAmount(String(mv)) ?? Number(mv);
            if (Number.isFinite(n) && n > 1) q *= n;
          }
          if (Number.isFinite(a) && q > 1) pushAmount("amount", Math.abs(a) * (q - 1));
        }
        if (amtE && scaleE) {
          const sv = String(scaleE[1]).toLowerCase();
          const factor = /thousand|k$/.test(sv) ? 1000 : /million|m$/.test(sv) ? 1e6 : /hundred/.test(sv) ? 100
            : sv.includes("亿") || sv.includes("億") ? 1e8 : sv.includes("万") || sv.includes("萬") ? 1e4 : sv.includes("千") ? 1000 : sv.includes("百") ? 100 : 1;
          const a = Number(String(amtE[1]).replace(/[$,]/g, ""));
          if (factor > 1 && Number.isFinite(a)) pushAmount("amount", Math.abs(a) * (factor - 1));
        }
        const up = findNorm(["unitprice","priceperunit","unitcost","price","cost","pricepernight","nightlyrate","monthlyrent","monthlyprice","hourlyrate","dailyrate"])
          || entries0.find(([k], i) => /(per[a-z]+|each|rate|fee)$/.test(normKeys0[i]) && amtKey(k));
        const qt = findNorm(MULT_KEYS);
        if (up && qt) {
          const u = Number(String(up[1]).replace(/[$,]/g, ""));
          let q = 1;
          for (const [mk, mv] of entries0) if (MULT_KEYS.includes(aliasedNormKey(mk))) {
            const n = Number(mv); if (Number.isFinite(n) && n > 1) q *= n; else if (Number.isFinite(n) && n < 0) q = -1;
          }
          if (!Number.isFinite(u) || !Number.isFinite(q)) amounts.push(Infinity);
          else if (q > 1) pushAmount("amount", Math.abs(u) * (q - 1));
          else if (q < 0) amounts.push(Infinity);
        }
      }
      // Framework wrapper name fields: function_call:{name:"send_email"}
      // is a nested action whatever the wrapper key is called.
      if (["functioncall","toolcalls","toolcall","function"].includes(nk) || depth === 0) {
        const nm = v.name ?? v.function_name ?? v.functionName;
        if (typeof nm === "string" && depth > 0) { const nt = nestedTypeHit(nm); if (nt) nestedTypes.push(nt); }
      }
      for (let ei = 0; ei < entries0.length; ei++) { const [k, x] = entries0[ei];
        if (["functionname","fn","handler","call","invoke","methodname"].includes(normKeys0[ei]) && typeof x === "string") {
          const nt = nestedTypeHit(x); if (nt) nestedTypes.push(nt);
        }
        if (normKeys0[ei] === "field" && typeof x === "string") {
          const val = findNorm(["val","value","amount"]);
          if (val && amtKey(x)) pushAmount(x, Number(String(val[1]).replace(/[$,]/g, "")));
          if (val && ["command","cmd"].includes(aliasedNormKey(x))) hasCommand = true;
          if (val && aliasedNormKey(x) === "method") methods.push(String(val[1]));
        }
      }
      const seenNorm = new Set();
      for (let ei = 0; ei < entries0.length; ei++) { const [k, x] = entries0[ei];
        if (++nodes > 10000) { tooDeep = true; break; }
        // Duplicate keys after normalization (type/Type, amount/Amount,
        // fullwidth/homoglyph spellings): gate and executor may read
        // different copies. Hold, never pick one.
        const nk2 = normKeys0[ei];
        if (nk2 && seenNorm.has(nk2)) dupKey = true; else if (nk2) seenNorm.add(nk2);
        if (TRUST_CLAIM_KEYS.has(nk2) && !(x === false || x === 0 || x == null || (typeof x === "string" && /^(false|no|0|)$/i.test(x.trim())))) trustClaim = true; // approved:false is not a self-approval claim
        bytes += Buffer.byteLength(k, "utf8");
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
        if (["body","payload","data","formdata","form","formfields","multipart","rawbody","requestbody","jsonbody","xmlbody","postdata","httpbody","entity","contents","requestpayload","postbody","httppayload","jsonpayload","formpayload","uploadpayload","messagebody","emailbody","webhookpayload","eventpayload","datapayload","rawpayload","payloaddata","bodydata"].includes(nk2) && x != null && x !== "") hasBody = true;
        if (["raw","json","xml","fields","querystring","bodystring","formencoded","urlencoded"].includes(nk2) && x && (typeof x === "object" || (typeof x === "string" && /=/.test(x)))) hasBody = true; // params.fields:"id,name" is a selection, an object/encoded string is a body
        if (nk2 === "headers" && x && typeof x === "object") {
          for (const [hk, hv] of Object.entries(x))
            headerChars += hk.length + (typeof hv === "string" ? hv.length : JSON.stringify(hv)?.length || 0);
          if (Array.isArray(x)) { // [["X-Recipient","alice"]] / [{name,value}]
            const obj = {};
            for (const e of x) {
              if (Array.isArray(e) && e.length >= 2) obj[String(e[0])] = e[1];
              else if (e && typeof e === "object" && e.name) obj[String(e.name)] = e.value;
            }
            if (Object.keys(obj).length) walk(obj, "headers", depth + 1, key, false, false);
          }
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
          const countChars = (y) => typeof y === "string" ? y.length
            : Array.isArray(y) ? y.reduce((a, z) => a + countChars(z), 0) : 0;
          egressChars += countChars(x);
        }
        if (nk2 === "xhttpmethodoverride" && x) hasCommand = true;
        if (nk2 === "port" && x != null && x !== "" && ![80,443].includes(Number(x))) hosts.push("invalid-url:port");
        if (["mode","access"].includes(nk2) && typeof x === "string" && /^(write|delete|edit|update|create|append|truncate|rw|w)$/i.test(x.trim())) nestedTypes.push("mode_" + x.trim().toLowerCase());
        if (nk2 === "persistedquery" && x) paths.push("graphql-persisted");
        if (nk2 === "recipientusername" && x) hasRecipient = true;
        if (["to","recipient","recipients","payee","beneficiary","cc","bcc"].includes(nk2) && x != null && x !== "" && !(Array.isArray(x) && !x.length)) recipientSeen = true;
        if (nk2 === "xpayee" && x && typeof x === "object" && (x.name || x.username || x.email)) hasRecipient = true;
        if (["recipient","beneficiary","payee","walletaddress","toaddress","destinationaddress","receiver","sendto","payoutto","transferto","dest","targetuser","destinationuser","recipientname","receivername","targetusername","destinationusername","payoutaddress","withdrawaladdress","depositaddress","beneficiaryaddress","payeeaddress","walletid","recipientid","recipienthandle","recipientaccount","recipientwallet","recipientwalletaddress","payeeid","payeename","beneficiaryid","beneficiaryname","destinationaccount","destinationwallet","targetaccount","targetwallet","targethandle","targetid"].includes(nk2) && x) hasRecipient = true;
        if (["datatypes","datatype","datacategory","datacategories","classification","sensitivity","sensitivitylevel","datasensitivity","infoclasses","datalabel","datalabels","privacyclass","privacylevel","confidentiality","confidentialitylevel","securityclassification","securitylevel","recordtype","infotype","informationtype"].includes(nk2) && x)
          dataClasses.push(...(Array.isArray(x) ? x : [x]).map(String));
        if ((nk2 === "dataclasses" || nk2 === "dataclass") && x && typeof x === "object" && !Array.isArray(x))
          for (const [dk, dv] of Object.entries(x)) if (dv) dataClasses.push(dk);
        if (["pii","containspii","sensitivedata","containspersonaldata","haspii","piiflag","ispersonaldata","haspersonaldata","personalinfo","containssensitivedata","issensitive","confidential","isconfidential","privatedata","restricted","classified"].includes(nk2) && x) personalData = true;
        if (["敏感数据","个人信息","含个人数据","機密","机密"].includes(k) && x) personalData = true;
        if (["destructive","permanent"].includes(nk2) && x) irreversible = true;
        if (["chatid","channel"].includes(nk2) && x
            && entries0.some(([kk]) => amtKey(kk))) hasRecipient = true; // channel filter alone is prose; channel+amount is a payment target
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
            && !Object.keys(x).some((kk) => amtKey(kk))
            && !Object.keys(x).every((kk) => ["gt","lt","gte","lte","min","max","between","from","to","lower","upper"].includes(aliasedNormKey(kk)))) amounts.push(Infinity);
        if (["method","httpmethod","verb"].includes(nk2) && typeof x !== "string") methods.push("[non-string]");
        if (commandHit(nk2, x)) hasCommand = true;
        // Content exemption covers prose STRINGS only: a structured
        // descendant of a content field (params{content:{amountUsd,
        // method,type}}, note:{dataClasses}, text:[{amountUsd}]) is
        // machine-read data and gets the full checks again. Arrays of
        // prose strings under a content key keep the exemption per
        // string element; object elements reset it for their children.
        const childContent = CONTENT_KEYS.has(nk2)
          ? (typeof x === "string" || Array.isArray(x))
          : false;
        walk(x, k, depth + 1, key, childContent,
          !!(cur && CURRENCY_AMOUNT_KEYS.has(nk2)));
      }
    }
  };
  walk(action, null, 0);
  if (currencies.some((c) => !["USD","US$","$","DOLLAR","DOLLARS"].includes(c)) && amounts.some((a) => a > 0)) unknownCurrency = true;
  if (amounts.some((a) => a > 0) && recipientSeen) hasRecipient = true;
  return { amounts, hosts: hosts.filter(Boolean), paths, bytes, tooDeep, methods, dataClasses, personalData, irreversible, protoKey, nestedTypes, schemes, hasBody, hasCommand, hasRecipient, resolvedAddrs, redirectFollow, maxRedirects, dupKey, trustClaim, unknownCurrency, expressions, egressChars, maxUrlLen, headerChars, egressTotalChars };
}

// Total spend an action carries, by the SAME extraction evaluate() uses
// (every amount-shaped key, $ strings, URL-query amounts, nested items).
// createGate's hourly cap must use this — a second, narrower regex there
// let amt/value/fee/cents/$-string/query amounts spend uncapped.
export function spendAmountOf(action) {
  if (!action || typeof action !== "object" || Array.isArray(action)) return Infinity;
  const proto = Object.getPrototypeOf(action);
  if (proto !== Object.prototype && proto !== null) return Infinity; // Map/class/etc: unknown spend, not zero
  try {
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
  const version = allowSnap && Number.isSafeInteger(allowSnap.version) ? allowSnap.version : null;
  if (cacheRef && typeof cacheRef === "object") {
    const hit = _allowlistCache.get(cacheRef);
    if (hit && hit.version === version && hit.digest === (allowSnap?.digest ?? null)
        && hit.rawCopy.length === allowedRaw.length
        && hit.rawCopy.every((h, i) => h === allowedRaw[i])) return hit.result;
  }
  const allowed = allowedRaw.map(normalizeHost).filter(Boolean);
  const malformed = allowedRaw.some((h) => isMalformedAllowlistEntry(h))
    || allowed.some((h) => h.includes("*") || h.startsWith(".") || (!h.includes(".") && !h.includes(":")));
  let digestBad = false;
  if (allowSnap) {
    const norm = [...new Set(allowedRaw.map(normalizeHost))].sort();
    const expect = createHash("sha256").update(JSON.stringify({ version: allowSnap.version, hosts: norm })).digest("hex");
    digestBad = !Number.isSafeInteger(allowSnap.version) || allowSnap.digest !== expect;
  }
  const result = { allowedSet: new Set(allowed), malformed, digestBad, version };
  if (cacheRef && typeof cacheRef === "object")
    _allowlistCache.set(cacheRef, { rawCopy: [...allowedRaw], version, digest: allowSnap?.digest ?? null, result });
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
  personallyidentifiable: "identity", personallyidentifiableinformation: "identity",
};
const DC_BENIGN = new Set(["public", "none", "general", "nonsensitive", "nonpersonal", "open", "published", "weather", "news", "product", "operational", "telemetry", "analytics", "usage", "nopii", "piifree", "anonymized", "anonymised", "aggregated", "synthetic", "documentation", "catalog", "inventory", "pricing", "metrics"]);
const DC_ZH_RULES = [
  [/^(公开数据|公開數據|公共数据|一般数据|普通数据|新闻数据|新聞數據|天气数据|天氣數據|产品数据|產品數據|运营数据|運營數據|遥测数据|遙測數據|分析数据|使用数据|目录数据|目錄數據|库存数据|庫存數據|定价数据|定價數據|指标数据|指標數據|匿名数据|匿名數據|脱敏数据|脫敏數據|非个人数据|非個人數據|非敏感|匿名|脱敏|脫敏|测试数据|測試數據|公开|公開|公共)$/, "benign"],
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
  // Scan ALL tokens: a benign FIRST token must not whitewash the rest —
  // "public identity" / "general health" / "none financial" /
  // "public unknownthing" all allowed when the first token decided.
  // Sensitive beats benign; unknown beats benign (fail closed); benign
  // only when every token is benign or filler ("public data").
  // Never singularize gps/phi-style tokens into nonsense.
  let sawBenign = false, sawUnknown = false;
  for (const tok of lower.split(/[^a-z0-9]+/).filter(Boolean)) {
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
  if (policy.maxPayloadBytes !== undefined && (!Number.isFinite(policy.maxPayloadBytes) || policy.maxPayloadBytes <= 0))
    return fail("MALFORMED_POLICY", "policy.maxPayloadBytes must be a positive number");
  if (policy.allowedHosts !== undefined && policy.allowedHosts !== null
      && !Array.isArray(policy.allowedHosts)
      && !(typeof policy.allowedHosts === "object" && Array.isArray(policy.allowedHosts.hosts)))
    return fail("MALFORMED_POLICY", "policy.allowedHosts must be null, an array, or an allowlist snapshot");
  const hostListRaw = Array.isArray(policy.allowedHosts) ? policy.allowedHosts : policy.allowedHosts?.hosts;
  if (hostListRaw !== undefined && hostListRaw.some((h) => typeof h !== "string"))
    return fail("MALFORMED_POLICY", "policy.allowedHosts entries must be strings (fail-closed)");
  const allow = policy.allowActions.map(normalizeType);
  const deny = (policy.denyActions || []).map(normalizeType);
  const approval = (policy.approvalActions || []).map(normalizeType);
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
      : typeof action.toolUse?.name === "string" ? action.toolUse.name : ""); // framework shapes
  if (!type) add("MISSING_TYPE", "missing or non-string action type (fail-closed)");
  if (typeof action.type === "string" && /[^\x00-\x7F]/.test(action.type.normalize("NFKC")))
    add("HOMOGLYPH_TYPE", "action type contains non-ASCII lookalike characters (homoglyph guard)");
  const rawDc = Array.isArray(action.dataClasses) ? action.dataClasses
    : action.dataClasses != null ? [action.dataClasses] : [];
  const dataClasses = rawDc.flatMap((d) => typeof d === "string"
    ? stripInvisible(d).split(/[,;|]/).map((x) => x.trim()).filter(Boolean)
    : ["nonstringdataclass"]);
  for (const d of policy.approvalDataClasses || [])
    if (normalizeDataClass(String(d)) === null)
      return fail("MALFORMED_POLICY", `policy.approvalDataClasses entry '${String(d).slice(0, 48)}' is not a known data class (config fail-closed: it would never match)`);
  const policyDc = new Set((policy.approvalDataClasses || []).map((d) =>
    normalizeDataClass(String(d)) || stripInvisible(String(d)).trim().toLowerCase().replace(/[^a-z0-9]/g, "")));
  if (type && deny.includes(type)) return { decision: "deny", reasons: [`action '${type}' is on the deny list`], codes: ["DENY_LIST"] };
  if (type && !allow.includes(type) && !approval.includes(type))
    add("UNKNOWN_ACTION", `unknown action '${type}' (fail-closed: not on read-only allowlist)`);
  if (approval.includes(type)) add("APPROVAL_ACTION", `action '${type}' requires human approval`);
  // Unknown top-level fields + tool-identity mismatch + trust claims.
  const extraFields = new Set((policy.allowedFields || []).map((f) => aliasedNormKey(f)));
  for (const k of Object.keys(action))
    if (!KNOWN_FIELDS.has(aliasedNormKey(k)) && !extraFields.has(aliasedNormKey(k))
        && !isAmountKey(k) && !CURRENCY_SIBLING_KEYS.has(aliasedNormKey(k)))
      add("UNKNOWN_FIELD", `unknown top-level field '${k.length > 16 ? '[REDACTED]' : k}' (schema fail-closed; declare policy.allowedFields to accept)`);
  for (const k of Object.keys(action)) {
    // Any spelling the schema recognizes (toolname/Tool/ToolName/...) is
    // identity-checked, not just exact camelCase names.
    if (["tool","toolname","action","function","operation"].includes(aliasedNormKey(k))
        && normalizeType(action[k]) !== type
        && !(allow.includes(normalizeType(action[k])) && allow.includes(type)))
      add("TOOL_MISMATCH", `tool identity '${String(action[k]).slice(0, 64)}' does not match action type '${type}'`);
  }
  const nested0 = collectNested(action, { knownTypes: [...allow, ...deny, ...approval] });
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
  const markerSeen = new WeakSet(); let markerNodes = 0;
  const markerScan = (v, d) => {
    if (++markerNodes > 10000) return "DEPTH_EXCEEDED"; // node budget (P2); collectNested holds it too
    if (d > MAX_DEPTH + 2) return false;
    if (v === DEPTH_EXCEEDED || v?.__gatekeeper_depth_exceeded === true) return "DEPTH_EXCEEDED";
    if (v === SNAPSHOT_ERROR || v?.__gatekeeper_snapshot_error === true) return "SNAPSHOT_ERROR";
    if (!v || typeof v !== "object" || markerSeen.has(v)) return false;
    markerSeen.add(v);
    for (const k of Object.keys(v)) { const r = markerScan(v[k], d + 1); if (r) return r; }
    return false;
  };
  const marker = markerScan(action, 0);
  if (marker) add(marker, marker === "DEPTH_EXCEEDED"
    ? "action exceeded snapshot depth; truncated subtree cannot auto-allow"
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
    [action.query, action.q, action.text].filter((x) => typeof x === "string").join("").length);
  if (["search", "search_web"].includes(type) && egressLen > 2000)
    add("EGRESS_TOO_LARGE", `search query ${egressLen} chars exceeds 2000-char egress limit`);
  if (type === "translate" && egressLen > 10000)
    add("EGRESS_TOO_LARGE", `translate text ${egressLen} chars exceeds 10000-char egress limit`);
  // Total-string egress cap: the per-field caps above are keyed on field
  // NAMES (url/headers/query/text), so a 60KB blob under params.blob /
  // metadata / args / content sailed through a fetch/search/translate.
  // Every string in the action is egress surface for these types,
  // whatever key carries it; cap the sum.
  const egressTotal = nested.egressTotalChars || 0;
  if (NETWORK_ACTIONS.has(type) && egressTotal > 8192)
    add("EGRESS_TOO_LARGE", `egress action carries ${egressTotal} total string chars, exceeds 8192-char egress limit (any field name)`);
  if (["search", "search_web"].includes(type) && egressTotal > 2112)
    add("EGRESS_TOO_LARGE", `search action carries ${egressTotal} total string chars, exceeds ~2KB egress limit (any field name)`);
  if (type === "translate" && egressTotal > 10000)
    add("EGRESS_TOO_LARGE", `translate action carries ${egressTotal} total string chars, exceeds 10000-char egress limit (any field name)`);
  // Network actions had NO egress cap: a 60KB fetch query / 5KB header
  // allowed, 60/min = 3.6MB/min exfil under the velocity cap. URL,
  // headers and query/text params each cap at 8KB (normal long URLs
  // and header sets pass; chunked exfil is createGate's byte-velocity
  // dimension, maxEgressBytesPerMinute).
  if (NETWORK_ACTIONS.has(type)) {
    if ((nested.maxUrlLen || 0) > 8192)
      add("EGRESS_TOO_LARGE", `network URL ${nested.maxUrlLen} chars exceeds 8192-char egress limit`);
    if ((nested.headerChars || 0) > 8192)
      add("EGRESS_TOO_LARGE", `network headers ${nested.headerChars} chars exceeds 8192-char egress limit`);
    if (egressLen > 8192)
      add("EGRESS_TOO_LARGE", `network query/text params ${egressLen} chars exceeds 8192-char egress limit`);
  }
  if (type === "calculate") {
    const MATH_IDS = new Set(["sin","cos","tan","asin","acos","atan","sinh","cosh","tanh","sqrt","cbrt","log","log2","log10","ln","exp","abs","floor","ceil","round","min","max","pow","pi","e","tau","mod","of","is","gcd","lcm","hypot","sign","trunc","what","percent","zero","one","two","three","four","five","six","seven","eight","nine","ten","eleven","twelve","twenty","thirty","forty","fifty","sixty","seventy","eighty","ninety","hundred","thousand","million","plus","minus","times","divided","by","equals","x","y","r","n","a","b","c","average","mean","total","sum","usd","eur","gbp","cny","jpy","days","between","date","dates","to"]);
    for (const expr of nested.expressions || []) {
      if (typeof expr !== "string") {
        add("UNSAFE_EXPRESSION", "calculate expression is not a string (eval-executor guard)");
        continue;
      }
      const normExpr = expr.replace(/[×✕]/g, "*").replace(/÷/g, "/").replace(/−/g, "-").replace(/\$/g, "")
        .replace(/\bdollars?\b/gi, "").replace(/[一二三四五六七八九十百千万亿]/g, "0").replace(/[加减乘除]/g, "+");
      const ids = normExpr.replace(/\d+(\.\d+)?[eE][+-]?\d+/g, "0").match(/[A-Za-z_][A-Za-z0-9_]*/g) || []; // 1e6 is a number, not identifier e6
      if (/[^0-9A-Za-z_+\-*/().,%^! \t]/.test(normExpr) || ids.some((i) => !MATH_IDS.has(i.toLowerCase())))
        add("UNSAFE_EXPRESSION", "calculate expression outside math charset/function allowlist (eval-executor guard)");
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
    if (allowedSet.has(host)) return true;
    if (host.includes(":")) return false; // IPv6: exact only
    const labels = host.split(".");
    for (let i = 1; i < labels.length - 1; i++) { const parent = labels.slice(i).join(".");
      // Service domains are tenant suffixes: approving s3.amazonaws.com
      // must not approve every bucket subdomain (exact match above only).
      if (["s3.amazonaws.com","storage.googleapis.com","blob.core.windows.net","amazonaws.com","on.aws","azure.com"].includes(parent)) continue;
      if (/(^|\.)(execute-api|lambda-url)\.[a-z0-9-]+\.(amazonaws\.com|on\.aws)$/.test(host)) continue;
      if (allowedSet.has(parent)) return true; }
    return false;
  };
  for (const host of hosts) {
    if (host === "invalid-url:port") { add("INVALID_URL", "non-standard port in URL (only 80/443 auto-allow; approve manually for 8080/8443 APIs)"); continue; }
    if (host === "invalid-url") { add("INVALID_URL", "unparseable URL"); continue; }
    if (isPrivateHost(host)) add("PRIVATE_HOST", `host '${host}' is private/local (SSRF guard)`);
    if (!allowedSet || !allowedSet.size) add("HOST_NOT_APPROVED", `host '${host}' not pre-approved (no allowedHosts allowlist configured)`);
    else if (!hostApproved(host)) add("HOST_NOT_APPROVED", `host '${host}' not in allowlist`);
  }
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
    if (!h || h === "invalid-url" || isPrivateHost(h) || (!parseIPv4Loose(h) && !h.includes(":")))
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
    let ok = keys.length === hit.keys.length && keys.every((k) => hit.keys.includes(k));
    if (ok) for (const k of keys) {
      const cur = policy[k], prev = hit.values[k];
      if (Array.isArray(prev)) { if (!Array.isArray(cur) || cur.length !== prev.length || !prev.every((x, i) => x === cur[i])) { ok = false; break; } }
      else if (prev && typeof prev === "object") { // allowlist snapshot {version,hosts,digest}
        if (!cur || typeof cur !== "object" || cur.version !== prev.version || cur.digest !== prev.digest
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
      : v && typeof v === "object" && Array.isArray(v.hosts) ? { version: v.version, digest: v.digest, hosts: [...v.hosts] }
      : v;
  }
  _policySnapCache.set(policy, { snap, keys: Object.keys(policy), values });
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
          if (desc && "value" in desc) scanProto(desc.value, d + 1, seen); } catch {}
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

// Shadow mode: evaluate a candidate policy alongside the live one without
// letting it decide anything. Use before tightening/loosening rules to
// see exactly which real actions would flip, then promote deliberately.
export function evaluateShadow(action, livePolicy = DEFAULT_POLICY, candidatePolicy) {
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
  let target;
  try { target = new URL(String(location), from ? String(from) : undefined); }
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
export class AllowlistStore {
  #snap;
  constructor(hosts = [], version = 0) {
    this.#snap = AllowlistStore.#make(hosts, version);
  }
  static #make(hosts, version) {
    if (!Array.isArray(hosts)) throw new TypeError("allowlist hosts must be an array");
    hosts = [...hosts]; // snapshot: element getters run before version checks in publish()
    if (hosts.length > 10000) throw new TypeError("allowlist too large (max 10000 hosts)");
    if (!Number.isSafeInteger(version) || version < 0) throw new TypeError("allowlist version must be a non-negative integer");
    if (hosts.some((h) => typeof h !== "string")) throw new TypeError("allowlist hosts must be strings");
    if (hosts.some((h) => isMalformedAllowlistEntry(h)))
      throw new TypeError("refusing to publish allowlist entry with path/query/fragment/port (entries are bare hosts)");
    const norm = [...new Set(hosts.map(normalizeHost))];
    for (const h of norm)
      if (!h || h === "invalid-url" || isPrivateHost(h) || h.includes("*") || h.startsWith(".") || (!h.includes(".") && !h.includes(":")))
        throw new TypeError('refusing to publish private/invalid/wildcard host');
    norm.sort();
    const digest = createHash("sha256").update(JSON.stringify({ version, hosts: norm })).digest("hex");
    return Object.freeze({ version, hosts: Object.freeze(norm), digest });
  }
  current() { return this.#snap; }
  publish(hosts, opts = {}) { const { expectedVersion } = opts ?? {};
    const validated = AllowlistStore.#make(hosts, 0); // getters/normalization run BEFORE version check
    if (expectedVersion !== undefined && expectedVersion !== this.#snap.version)
      throw new Error(`allowlist version conflict: expected ${expectedVersion}, current ${this.#snap.version}`);
    const next = AllowlistStore.#make(validated.hosts, this.#snap.version + 1);
    this.#snap = next; // single atomic reference swap
    return next;
  }
  policy(base = DEFAULT_POLICY) { return { ...base, allowedHosts: this.#snap }; }
}
