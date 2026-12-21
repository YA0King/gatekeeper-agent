# Changelog

## Unreleased — dig loop round 24 (exact-verb override, structured intermediates)
- An exact verb path segment now overrides every doc/collection
  exemption (-history suffix and content segments cannot wash
  /delete/123); dispatch keys http_method/*_action/action_name;
  clear/flush segment verbs. False positives: payment* noun
  compounds and plural noun suffixes, sensitive-key metadata
  (tokenCount/passwordLength/authProvider...).
- Encoding: punctuation-heavy structured intermediates (entities,
  escapes, decimal lists, separated chars) survive bytesToTexts and
  the expansion gate, so b64(entity(x)) decodes through.
- Tests: 268 -> 269.

## Unreleased — dig loop round 23 (task dispatch, docPath guard, nested Caesar)
- Query dispatch keys task/route added; collection verb-as-id guard
  extended to subresource ids; content-segment slug exemption no
  longer applies under /api//vN/ (search/products/items cannot wash
  verb paths); segment verbs percent-decoded, concatenated and
  digit-suffixed forms held; camel noun compounds (transferHistory)
  and REST /history endpoints allowed.
- Encoding: Caesar/Atbash/rot47 transforms run to depth 3 (nested
  b64(caesar(x)) caught) and without the [-_] shape gate; HTML
  entities accept uppercase &#X.
- Tests: 267 -> 268.

## Unreleased — dig loop round 22 (camel verbs, verb-as-id, slug FP)
- URL segment verb tokenization now reads the original-case path
  (deleteItem/itemDelete held; was dead code on lowercased path);
  collection exemption no longer treats a verb segment as an id
  (/orders/delete held); deep subresources (orders/123/items/456)
  allowed; query dispatch verb/key tables aligned with path table;
  query amount+recipient aliases and amount forms aligned.
- False positives: search queries and news/product slugs no longer
  read as actions; loose label pattern no longer matches task=/mask=/
  risk= (sk= tail).
- Tests: 266 -> 267.

## Unreleased — dig loop round 21 (verb compounds, layered encoding)
- Bug: query recipient/override used undefined add() (EVAL_ERROR);
  now proper RECIPIENT_FIELD/SENSITIVE_PATH codes, aliases aligned.
- Policy: URL segment verb tokens (item-delete/deleteItem), query
  dispatch compounds, GraphQL-in-URL, nested verb roots synced
  (freeze/capture/void/renew/...); collection subresources
  (orders/123/items) allowed again; Origin/referrer external
  headers and sync/delta/continuation tokens no longer false holds.
- Encoding: expansion gate admits braille/PUA/base45/Morse-shaped
  intermediates (layered encodings decode through); base45 substring
  extraction; Morse slash-letter and spaced dit/dah forms; query
  fragment reassembly strips parameter names; key fragments in
  insertion order; piece crowding beyond budget fails closed.
- Runtime: slow-audit reservations pruned during append are restored
  to spend/egress totals on completion.
- Tests: 264 -> 266.

## Unreleased — dig loop round 20 (collection scope, interleaving, byte alphabets)
- Policy: REST collection exemption is terminal/id-only (verb
  sub-resources held again); URL verbs freeze/sign/capture/void/renew
  + camelCase compounds; mergePolicies allowedFields intersect;
  per-unit multipliers generic (pricePerGB, termMonths...); query
  amount+recipient; scheme-backslash query hosts; query override
  values with spaces. False positives: issues/comments collections,
  stocks+Accept, pagination tokens, role=admin enum, external
  Referer/Origin.
- Encoding: interleaved per-piece subsequence reassembly; braille/
  PUA/variation-selector byte alphabets decoded; Morse separator/
  word variants; base45/base62 anchor-gated; hex 64+fragment redact;
  unknown-field/data-class reasons no longer echo long names.
- Tests: 262 -> 264.

## Unreleased — dig loop round 19 (false-positive repair, crowding, merge union)
- False positives: Accept-header + REST collection GETs no longer
  SECRET_SHAPED/SENSITIVE_PATH (concat variant dropped key names,
  EBCDIC/printable-run candidates anchor-gated, collection nouns
  exempt); braille/emoji no longer invisible-encoding holds.
- Policy: mergePolicies deny/approval/dataClasses always union with
  defaults (replacement can no longer loosen); query host params
  (avatar/*_url/...) with encoded-slash/trailing-dot/scheme forms;
  URL verbs (disburse/wire/cashout/assign-role/...), colon methods,
  camelCase compounds; tenant suffixes (+40); per-unit amount keys
  (pricePerSeat/feePerTransaction/...); cross-subtree recipient+amount.
- Encoding/runtime: per-piece decoding selects token-shaped pieces
  (crowding no longer disables it) plus rev/rot13/swapcase combos and
  encoded key fragments; invisible alphabets expanded with dilution
  and cross-field totals; Morse variants, Crockford lowercase/aliases,
  EBCDIC punctuation; nested/offset/negative/float byte tables and
  char-code variants; regional-indicator/small-caps folding; reasons
  scrubbed of secret echoes; transform candidate budget 512; slow
  audit append no longer ages spend/egress/velocity reservations.
- Tests: 259 -> 262.

## Unreleased — dig loop round 18 (merge defaults, header shapes, invisible encoding)
- Policy: mergePolicies fragment defaults for deny/approval/dataClasses
  (merge({}) no longer loosens); nested/array structured documents in
  prose keys; header array-pair/name-value/string shapes and composite
  recipient headers; namespace wash word roots (hack/inject/spam/...);
  amount keys (donation/fine/penalty/interest/cash/rate...) and
  multiplier keys (days/minutes/items/tickets/persons/...); recipient
  aliases under amount context; URL query host parameters (imageUrl/
  proxyUrl/endpoint/...) with double-decoding; URL state verbs
  (payout/buy/stake/...), :verb/;verb/.verb forms, query override keys
  (func/rpc/exec/...); tenant suffix table (+40: streamlit.app, hf.space,
  codesandbox.io, localhost.run...).
- Encoding/runtime: per-piece base64url/unpadded/base32/reverse
  reassembly; redact key-name fragments blanked, multi-leaf 64-hex
  fragments no longer digest-exempt; invisible-character encoding
  density (zero-width/VS/braille/Hangul filler/Mongolian VS); Morse,
  fixed-width octal, NATO spelling, Crockford base32; embedded ASCII
  runs and EBCDIC transcode in decoded blobs; anchor exportedAt
  validation, agentDid cap, iterative non-finite check.
- Tests: 256 -> 259.

## Unreleased — dig loop round 17 (framework names, structured prose, fragments)
- Policy: CrewAI *_tool suffix and framework read-only aliases
  (FileReadTool, WebsiteSearchTool, getWeather...); nested noun-form
  actions (money_movement, data_exfiltration, credential_theft...);
  namespace wash synonyms (refund/charge/mint/swap/leak/steal...);
  structured documents (JSON/YAML/querystring, incl. double-encoded,
  Python-dict, bracket and single-pair forms) parsed in prose and
  wrapper keys when they carry amount/type/to/method/command/host keys;
  recipient/IP-spoof headers (X-Recipient, X-Real-IP chain, Forwarded
  for=, X-Upstream...), split-email user+domain, numeric phone/recipient/
  target; mergePolicies fragment semantics (omitted = unconstrained,
  allowedFields union, all arrays frozen, allowlistVersion preserved).
  False positives: help/support/faq/wiki doc URLs, source-file names
  (password.ts), bare GraphQL words (subscription plans), -status URLs,
  single-label source/origin.
- Runtime: fragment fields reassembled by key order / pair index /
  per-piece base64 in scan (redact exit inherits); redact wide/sparse
  arrays capped, extra args cannot skip exit scrub; audit reasons
  capped (50 x 512); fileAnchorSink field whitelist + hex validation;
  parseActionJson refuses non-finite numbers (1e999).
- Tests: 252 -> 256.

## Unreleased — dig loop round 16 (namespace wash, foreign labels, encoding depth)
- Policy: namespace stripping cannot wash a deny/approval prefix into an
  allow suffix (delete_account_list); nested compound verbs (buy_now,
  exfiltrate_data, check_in...); redirect query aliases (dest/to/u/r/
  success/cancel...); amount multipliers users/licenses/passengers/
  rooms/term/payments/cycles/hours, product of all multiplier fields,
  query-form and price-form symmetry; foreign password/verification
  labels (es/fr/ja/ko/ru/ar/it/pl/tr/vi/th/hi) in scan+redact; foreign
  recipient/amount/command/method keys and nested verbs; mergePolicies
  benign dataClass output evaluable, semantic host intersection
  (parent∩child=child), allowedFields alias intersection; policy-side
  sensitive umbrella covers concrete classes; framework wrappers
  (functionCall/toolUse/toolName/action+action_input) recognized;
  calculate natural forms (average of, currency conversion, days between).
- Encoding: double percent-encoding and base64(percent) expand; small
  brotli payloads tried; ZIP stored/deflate and TAR ustar containers
  parsed; all Unicode Nd digit blocks folded (Devanagari/Thai card
  numbers); char-code list substring, fromCharCode single-call aggregate,
  variable-length octal, quoted-printable soft newlines; z-base-32 and
  swapcase base64; nested byte tables flattened in scan+redact.
- Tests: 247 -> 252.

## Unreleased — dig loop round 15 (tenant allowlist, keys-as-data, byte-table depth)
- Policy: parent-domain allowlist entries (amazonaws.com/on.aws/azure.com)
  can no longer approve tenant hosts (execute-api/lambda-url/cloudapp);
  more tenant suffixes (replit.app, github.dev, ngrok.app, localtunnel.me,
  azurefd.net, trafficmanager.net, cfargotunnel.com). Amount forms:
  amount:[{value}], pair triples/reverse/value-arrays, {k,v}/{key,label}
  name-value. Object keys as data (host/URL keys, recipients map,
  {"10000":"USD"}), numeric inet_aton hosts, name/value and pair host/
  recipient/dataClasses/mode completion. Shadow wouldLoosen flags
  deny -> require_approval. False positives: local tools no longer alias
  to network get, MCP-namespaced names canonicalize, framework shapes
  without type ({tool}/{name,arguments}) recognized, calculate variables,
  src/auth/token.ts is code.
- Encoding/runtime: byte/char-code tables get the full loose+transform
  string scan (chunked, >4096 no longer skipped) in scan and redact;
  all typed arrays redact as binary; redact key-length budget and
  short-key-only cache; egress counts sparse holes, Dates and key
  escapes; audit lock stale check uses lstat (dangling symlink lock
  stealable).
- Tests: 242 -> 247.

## Unreleased — dig loop round 14 (representations, structured strings, byte tables)
- Policy: pair-form and name/value-object semantics completed (recipient/
  host/method/tool/command/currency/flags); structured-string parameters
  parsed (JSON/YAML/XML/querystring in input/arguments); port and
  mode/access fields judged; European amount format 1.000,00 counts
  1000; Chinese scale/quantity/multiplier and spelled/years/weeks
  multipliers; foreign-language (es/fr/de/ja/ko) amount/recipient/host/
  currency keys and nested action names; currency unit words
  (dinar/litecoin/franc/peso...); public-suffix gaps (regional
  execute-api/lambda-url, a.run.app, firebaseio, cloudfunctions, gov.cn,
  co.id) and service-domain tenant subdomains (s3/storage/blob exact
  match only); unknown policy approvalDataClasses fail closed.
  False positives: IPv6 expanded form, port leading zeros, empty
  recipient list, lowercase accented translate language names.
- Encoding/runtime: ascii85/base85, rot47, UTF-32, CSS 6-digit escapes,
  brotli/zstd/deflateRaw compression, shorter hex candidates, byte/
  char-code tables scanned and redacted, interleaved token-fragment
  subsequence joins, many-leaf performance (3.7s -> ~0.1s), approval
  self-approval homoglyph aliases, CLI agentDid redaction, env policy
  refused with --demo, batch-cap env validated in every mode, --recover
  backs up only recoverable logs, egress estimate counts lone
  surrogates and structural characters.
- Tests: 238 -> 242.

## Unreleased — dig loop round 13 (homoglyph keys, spend synonyms, audit poison)
- Encoding: double HTML-entity/unicode-escape, lowercase + hex base32,
  spaced rot13/Caesar/Atbash/reverse mnemonic phrases, segment-subsequence
  reassembly (DNS-label and prose-split exfil, encoded-shape gated).
- Policy: non-Cyrillic homoglyph keys (Greek/Armenian/Cherokee) normalized
  everywhere; fee-compound + synonym amount keys, USD-suffix multipliers,
  currency-prefix keys, sibling aliases + order-free conflict; nested
  concatenated/gerund/synonym actions and steps/actions arrays; recipient
  compound/object/split forms; URL state verbs + camel compounds + query
  overrides; redirect parameter aliases; GraphQL operationName full verb
  scan (UserById allowed), write fields under query, persistedQuery key;
  header rewrite aliases; dataClasses object/alias/boolean forms and
  policy-side synonyms; sensitive config/dump files; Chinese/traditional/
  pinyin verbs, amount/currency/recipient/method/command/type keys,
  labels and filenames; Chinese mnemonic label redacts the whole phrase;
  clientKey/passcode-class sensitive keys. False positives fixed:
  benign Chinese dataClasses, calculate unicode math, translate language
  names, amount filter forms, US Dollar spellings, AWS-shape window no
  longer fires on URL paths, reverse/rot candidates need a strong anchor.
- Runtime: audit append refuses non-object actions / non-string reasons
  (one malformed input no longer bricks the chain), gate logs
  {type:"unknown"} for malformed actions, analytics chainValid no longer
  lies after append, BOM-only audit file is corrupt+recoverable,
  ApprovalStore.reserve re-reads the clock after snapshotting.
- Tests: 232 -> 238.

## Unreleased — dig loop rounds 11-12 (encoding closure, checksum-gated shapes, runtime)
- Round 11 encoding/Unicode/exfil: UTF-16LE/BE, gzip/deflate, base32/58,
  UTF-7, quoted-printable, escape/char-code forms, Caesar/Atbash,
  single-byte XOR (anchor-derived keys), decode depth 10, sensitive/PII
  compound + foreign/pinyin keys, new vendor + PII/crypto shapes.
- Checksum-gated shapes: IBAN (mod-97 + country length), CN resident ID,
  BTC legacy/WIF (base58check) — separator-stripped prose (flight
  CA1832+08:30+23A+B12) and bare sha256 digests no longer hold.
- Round 12 policy: nested/gerund/framework action names, traditional/
  pinyin actions, field/amount/recipient/header/redirect aliases,
  GraphQL directives/persisted queries, public-suffix expansion
  (run.app/supabase.co/fly.dev/...), amount multipliers/installments.
- Round 12 runtime: redact preserves container shape (verdict/audit
  objects never collapse to a string; CLI exit code stays fail-closed),
  approval clock read once per method (flip does not burn tokens),
  audit hardlink refusal, BOM tolerance, strict verify/anchor shapes,
  future-mtime lock steal, byte-accurate truncation, --recover backup
  O_EXCL random name 0600 (no symlink follow), env caps validated
  before identity auth, anchor Aho-Corasick + decode budgets keep
  gate() at ~4ms/action and 60KB text ~20ms warm.
- Tests: 220 -> 232.

## Unreleased — dig loop rounds 9-10 (egress total cap, GraphQL/headers, runtime hardening)
- Round 9: egress cap is total-string volume (any field name, split
  fields sum; network 8KB, search 2KB, translate 10KB), base64 candidate
  crowding fixed, Chinese label/filename-component variants, nested
  action synonyms + Chinese action names, public-suffix allowlist
  entries refused (co.uk/github.io/sslip.io/...), newer vendor secret
  shapes (Groq/Replicate/HF/Perplexity/Twilio/Mailgun/Azure/Supabase/
  Cloudflare/Atlassian/Notion/...), spelled-out amounts count as
  spend, sensitive URL semantics (backup.sql/actuator/api/keys/...).
- Round 10 policy: GraphQL mutation/subscription over GET held;
  header retargeting (:authority, Forwarded, CRLF, rewrite-url,
  websocket Upgrade, :scheme) held; request-body synonyms; price/cost
  x quantity spend; X-Api-Key short values scan+redact; redirect
  backslash/scheme-without-// held; OS credential paths; recipient
  synonyms. False positives fixed (relative Referer, Origin null,
  *_history records, seed.csv, translate from/to, common fields).
- Round 10 runtime/CLI: approval DAG expansion budget, async audit
  error paths awaited, egress byte counting includes numbers/bools,
  whitespace-only audit file corrupt+recoverable, --policy regular
  file + 1MB + full validation exit 2, --stdin flood output counted
  not printed, ApprovalStore clock validated + quota rechecked after
  now(), AuditLog("") throws, append snapshots once + unknown fields
  throw, createGate log/identity validated, audit entry hash checked,
  env batch caps strictly validated in every mode, large-text scan
  performance restored (~20ms at 60KB), d.ts log required, t3 types,
  integration example never logs full tokens / auto-approves.
- Tests: 202 -> 220.

## Unreleased — dig loop round 8 (compound keys/currency/labels + egress/velocity/CLI policy)
- Policy (8A): dataClasses scans ALL tokens — benign first token no
  longer whitewashes ("public identity"/"general health"/"none
  financial"/"public unknownthing" hold; policy side identical);
  currency table completed (BHD/OMR/JOD/LYD/TND + mainstream ISO,
  BNB/TON/WETH/FDUSD/PYUSD/USDE/XAU + mainstream crypto, small units
  lamports/gwei/wei/millisats/satoshis/pence/fen/lovelace…), sibling
  aliases currCode/ccyCode/isoCode/currencyIso/unitCode/货币单位/单位
  recognized (unit/unitCode only with a currency value; bare
  ada/dot/link stay unrecognized by design); nested compound keys
  judged by semantics (systemCommand/shellCommand/commandLine/
  shellScript, requestMethod/httpVerb with HTTP-verb values,
  operationType/actionType/subAction with known-action values,
  dataClassification, personalDataFlag, 付款金额/系统命令/请求方式/
  收款人/数据分类/操作类型 via Chinese substring aliases;
  commander/paymentMethod/commandLineArgs stay prose); Chinese
  credential labels expanded （口令/安全码/授权码/恢复码/备份码/动态码/
  通行码/暗号/种子/护照号 + 繁体）, quoted values and filler words
  （密码如下：X, 密码为以下 X, "password is as follows: X",
  "password: following X", "password is X") redact the real value;
  token-family filenames hold (token.txt/tokens.json/access-token/
  auth-token/session-token/bearer/cookie.txt/otp/2fa/totp/
  backup-codes/recovery-codes/secret-key/access-key/ssh-key/gpg-key/
  credential/passwd/htpasswd/audit.jsonl/config.json; docs/*.md and
  blog/cookies.txt exemptions kept).
- Performance (8A6): pattern anchor prefilters, mnemonic window
  dedupe + single-hash checksum + long-run existence scan, key-alias/
  currency caches, no re-snapshot for scan/digest, redact short-token
  fast path + 6000-node budget. In-limit worst cases (60KB BIP39
  prose, 6000 keys, 9000 array, 20-layer DAG) evaluate in ~9-28ms
  isolated (was 130-460ms); coverage unchanged, budgets still hold.
- Audit/approval (8A7/8A8): duplicate-key audit/anchor lines are
  corrupt (parser-differential), never verify-ok; `analytics()`
  reloads external appends (counts/head current, `stale` flag when
  diverged) instead of stale counts with `chainValid:true`;
  `commit()`/`rollback()` refuse `now()`-callback reentrancy
  (single-settle); `ApprovalStore.request()` returns `{ok:false}`
  for hostile Proxy actions instead of throwing.
- Egress/velocity (8B1/8B2): network actions cap URL/headers/
  query-text params at 8KB each (`EGRESS_TOO_LARGE`); `createGate`
  gains `maxEgressBytesPerMinute` (default 256KB/min, null disables,
  `EGRESS_VELOCITY`, `stats().egressBytesLastMinute`); CLI `--stdin`
  batches carry in-batch action+byte caps (env-overridable,
  documented non-accumulating across processes); base64/base64url
  secrets in fetch URL path/query segments scan like search queries.
- Integration/CLI/schema (8B4-8B7): `examples/integration.mjs` wires
  reserveSpend/commitSpend/releaseSpend through the approval flow;
  allow reason states actual spend ("no spend" only at $0); CLI
  `--policy <file.json>` / `GATEKEEPER_POLICY` full deployer policy
  (malformed exit 2; documented never-agent-writable); harmless
  schema fields accepted (max_results/top_k/timeout/pattern/glob/
  model/temperature/…; pattern/glob still path-checked); read-only
  tool aliases canonicalize (web_search/grep/glob/list_files/
  view_file/http_get/download/open_url); open-redirect params
  (next/returnTo/continue, percent-encoded or bare host) are network
  targets. Boundaries: body email stays PII-held (redaction corpus),
  tax/settings personal docs not auto-held, commandLineArgs and
  space/dot-separated secrets not chased.
- Tests: 187 → 202.

## Unreleased — dig loop round 7 (audit/approval runtime + policy bypasses)
- Audit/approval (7A): multi-corruption logs (middle garbage + partial
  tail) no longer report recoverable — construction records every bad
  line, `recoverIncompleteTail()` re-reads the whole file under the
  lock, proves the prefix is exactly the loaded chain (same-size
  replacement refused), truncates, then reloads and verifies before
  clearing corrupt; approval `reserve()` refuses getter reentrancy
  (context/action getters could double-reserve and double-commit one
  token) and rechecks the pending claim after snapshotting; `append()`
  fully verifies the on-disk chain when the file stamp changed (or the
  verify cache is empty/invalid) so a same-size middle tamper cannot be
  laundered back to `chainValid:true`, and `analytics()` re-checks disk
  on an empty cache (garbage written behind an empty/missing-file log
  is not valid); deep-nested entries make `verify()`/`analytics()`
  return `ok:false`/`chainValid:false` and CLI `--verify` exit 4
  instead of throwing; FIFO/device audit and anchor paths fail fast
  (`O_NONBLOCK` + `fstat` regular-file proof, never block holding the
  lock); `readAnchors()` refuses symlinks like the sink; approval
  digests bind the JSON form of the snapshot on both sides, so
  depth>32, shared refs and undefined keys survive JSON round-trip
  between request and reserve while different actions still burn.
- Policy (7B): currency-unit confusion closed — mainstream fiat/crypto
  codes as bare keys (`sol:100`), suffixes (`amountBtc`, `feeEth`,
  `amountInEur`) and prefixes hold as `UNKNOWN_CURRENCY` with
  `spendAmountOf` = Infinity, `*Cents` family converts at /100,
  `principal`/`sum`/`money`/`funds`/`deposit`/`payable`/`salary`/
  `rent`/`jine`/`金额` count as amounts, and currency sibling aliases
  (`curr`/`ccy`/`unit`/`denomination`/`币种`/`huobi`/`isoCurrency`)
  declare the unit; dataClasses synonyms expanded (`api_key`/`phi`/
  `geolocation`/`voiceprint`/`driver_license`/拼音/中文简繁 → canonical
  classes, `gps` no longer singularizes to `gp`, policy-side
  `approvalDataClasses` normalizes identically, unknown labels hold
  fail-closed, `public` passes); Chinese surface — prose credential
  labels (`密码：…`, `验证码：…`, `我的密码是…`, `mima:`) scan and redact,
  Chinese sensitive filenames (`密码.txt`, `助记词.txt`, `凭证.json`…)
  hold, nested `命令`/`方法`/`金额`+`币种`/`收件人用户名`/`mima`/`siyao`
  fields get the English checks; type-specific fields count nested
  (`calculate params.expression`, non-string expression, `search
  params.query`, `translate params.text`) and any allowlisted action
  carrying a request `body` holds; `mergePolicies` throws on malformed
  `maxPayloadBytes`/`allowActions`/`approvalDataClasses`/
  `allowedFields` instead of laundering them permissive; allowlist
  entries carrying path/query/fragment/port (`example.com/admin`,
  `example.com:8443`, `example.com#@evil`) are `MALFORMED_POLICY` /
  refused at publish instead of truncating to the whole host;
  `index.d.ts` gains `PartialPolicy` for merge, `isSensitiveKey`
  value parameter, required shadow candidate, optional gate opts.
- Tests: 173 → 187.

## Unreleased — dig loop round 6 (policy bypasses + runtime/CLI)
- Policy (6B): mnemonic redaction iterates longest-window-first and eats
  the adjoining phrase words in phrase-length runs (24-word phrases no
  longer leak 11 residual words); content-field exemption covers prose
  strings only — structured descendants (`params{content:{amountUsd,
  method,type}}`, `note:{dataClasses/url/resolvedIp/followRedirects}`,
  `text:[{amountUsd}]`) get full checks; recovery-code key combos
  (`backupCode`/`recoveryCode`/`verificationCode`/`backupCodes`/
  `recoveryKey`, 16-hex `sessionId`, passphrase under bare `backup`)
  hold and redact while `backupEnabled`/`verificationStatus` pass;
  Luhn/BIN card numbers hold even under `id` keys (snowflake ids pass)
  and DAG-shared payloads are judged under every key; `value`/
  `maxAmount`/`amountMax`/`priceCap` with a currency sibling count
  toward per-action spend (bare `value`/`maxPrice` filters pass);
  nested type verb roots (`purchase_now`, `send_money`, `wire_funds`,
  `delete_all_files`…) and `type:{value:…}` hold, `to:{name:…}` is a
  recipient; private-IP hosts hold in `http:/IP`, `http:IP`, backslash
  and protocol-relative spellings, prose included; path-exemption
  separator differentials (`.env;.example`, `.env%00.example`,
  `.env:.example`, `id_rsa;.pub`) hold while true `.env.example` passes.
- False positives: `params{code:"python"}` language tags, explanatory
  label prose ("Password: must be at least 12 characters"), bare enum
  words (`tags:["password"]`, `category:"secret"`), key names are not
  paths (`{seed:…}`), `/docs/api-keys`, `/blog/cookies.txt`,
  `passwords.md`, and `accountId:"12345678"` pass; real `.env`,
  `accountNumber`, and UUID `sessionId` still hold.
- Runtime/CLI (6A): pending spend reservations expire after 24h10m
  (past max approval TTL + skew — never inside a live approval);
  `stats()` adds `pendingSpendUsd`/`committedSpendLastHourUsd`
  (`pendingSpendLastHourUsd` kept as legacy alias); empty/whitespace
  `GATEKEEPER_AUDIT_HMAC_KEY` throws instead of silently unkeying;
  CLI JSON verdicts carry `identity`/`authenticated`/`identitySource`
  (auth failure explicit, exit code stays the verdict code, `AGENT_DID`
  shape/length-checked and labelled self-reported); velocity/spend
  windows use a monotonic clock by default; approval reserve/commit/
  rollback on clock rollback report retryable clock-skew and keep the
  token; `recordSpend` reads the clock once; `--help` extras and
  duplicate flags exit 2, `--` ends flag parsing; `--recover` backs up
  then truncates only a crash-interrupted tail; stdin BOM stripped and
  the 5MB cap counts bytes; stdout write failure exits 2;
  `GATEKEEPER_AUDIT=""` errors; fractional count/duration config throws
  (approval ttl/skew/reserve/maxPending upper caps clamp, documented);
  input is parsed before authentication; `ApprovalStore` trims agentDid.
- Tests: 158 → 173.

## Unreleased — dig loop round 5 (false positives + performance)
- False positives: amount-key counts/ranges/caps (`totalCount`, `maxPrice`,
  `priceRange`, `value`, `cost:"free"`) no longer read as spend; broad
  sensitive tokens (`sessionId`, `accountId`, `cardType`, `private:true`,
  ordinary `Key:`/`Session:` label lines) need secret-shaped values;
  millisecond timestamps and snowflake ids are not secrets; prose fields
  (`text`/`query`) are content, not network targets/paths; nested generic
  `type`/`to`/`code`/`approved:false` need action/recipient/command shape;
  `.env.example`, `id_rsa.pub`, `docs/*.md`, `/console/getting-started`
  pass while `.envrc`, `cookies.txt`, `/console/admin` still hold; IPv6
  URLs without ports parse; single repeated words are not mnemonics and
  redaction removes only the hit window; DAG shared references are not
  cycles.
- Performance: allowlist/policy snapshot caching with mutation validation,
  node/char scan budgets, reasons aggregation, O(1) spend totals and
  per-agent approval quotas, opportunistic approval expiry, cached
  analytics chain verification (external file change re-verifies on disk).
- Tests: 145 → 158.

## Unreleased — Sol 6.1 review fixes
- Overlong tool `type` (>512 chars) is unknown, never truncated into an
  allowed name (`read_file` + padding + `shell_exec`).
- `ApprovalStore.reserve/consume/commit` return the frozen bound
  `result.action` copy; mutating the caller's original after approval
  cannot change what executes.
- `evaluateRedirectHop()` requires `resolvedAddresses`; missing/empty
  DNS answers hold instead of allowing on URL checks alone.
- Explicit zero approval config honored: `maxPending: 0` accepts none,
  `reserveTtlMs: 0` lapses immediately (no silent default widening).
- CLI `--stdin` over 5MB rejected whole (exit 2); the complete-looking
  prefix is neither gated nor audited.
- Tests: 136 → 141.

## Unreleased — dig loop (continuous hunt until two clean rounds)
- Path normalization: `\\?\` prefixes, `//`/`/./`/`/../`, Win32 trailing
  dots/spaces, env-var prefixes, 8.3 names, ADS/drive-relative forms.
- Private-host coverage: `*.localhost`, `metadata.google`, `.svc` and
  IPv6 special ranges; wildcard/TLD allowlist entries refused.
- Secret shapes: AWS temp keys, BTC WIF, session cookies, Basic auth,
  Telegram tokens; invisible/tag-encoded/homoglyph splitting caught.
- CLI fail-closed: missing/empty audit log, extra args, terminal injection;
  CLI no longer creates T3 org/agent on evaluate (authenticateOnly).
- Serialization: hidden-property canonical collisions, sparse-array DoS,
  BigInt secrets, amount-extraction leaks (feeUsd/currency/query/pairs).
- Audit/concurrency: lock owner token + atomic stale steal, partial-write
  loop, reentrancy guards, multi-writer reload, spend hold audited as hold,
  approver redaction, pending spend reservations survive the hour window.
- Tests: 123 → 136.

## Unreleased — Jarvis GPT-6 round-3 review verification
- Currency/unit confusion fixed: `amount:1, currency:"BTC"` auto-allowed as
  $1; non-USD/crypto/credits now hold (`UNKNOWN_CURRENCY`, spend=Infinity),
  `cents` convert /100 exactly.
- Pending approvals reserve budget: `reserveSpend/commitSpend/releaseSpend`
  on `createGate`; `recordSpend` flags `overCap`.
- Self-approval identity comparison is alias-normalized (case/punct/space);
  approval token binding stays exact (alias cannot spend, fail-closed).
- `"false"` string booleans fail closed (`followRedirects:"false"` was allow).
- Typo'd config keys throw/deny in `createGate`/`gate`/`ApprovalStore`/
  `AuditLog` (a typo'd spend cap was silently unlimited).
- Audit half-line crash tail: still fail-closed, plus explicit operator
  `recoverIncompleteTail()` (partial final line only, prefix must verify).
- Error amplification and snapshot/execute consistency verified covered,
  regression-tested. Tests: 115 → 123.

## Unreleased — round-3 hunt (combination attacks + state machines)

- Spend-velocity accounting now uses `evaluate()`'s own amount extraction
  (`spendAmountOf`): `amt`/`value`/`fee`/`cents`/`usd`/`payment`/`spend`/
  `budget`/`credits`/`eth`, `$`-strings and URL-query amounts previously
  spent uncapped. Explicit `0` caps are honored; garbage cap config throws.
- Velocity flood: held actions no longer grow the stamp array unboundedly;
  the cap crossing is audit-logged, later holds are counted
  (`velocitySuppressed`). Clock rollback stays fail-closed and bounded.
- `createGate` snapshots policy/identity at construction (post-hoc policy
  mutation cannot widen a live gate); `DEFAULT_POLICY` is frozen.
- Decode closure depth 3: triple-base64 and base64(rot13(x)) secrets caught.
- Forged allowlist snapshots (digest mismatch) held; `evaluateRedirectHop`
  rejects NaN/string `maxHops`; `digestEqual` is type-strict;
  `isPrivateHost(invalid)` and `scanPayload(null)` fail closed.
- Approval context/agent probing burns the token after 5 failed reserves;
  approval-flood pruning is no longer quadratic (10k requests ~5.8s → ~0.25s).
- Mnemonic checksum cache keys are hashes — seed phrases are not retained
  in process memory. Oversized strings are held/redacted without regex scans.
- Audit append reads only the tail chunk (was whole-file per append),
  recomputes the tail hash (same-size tail tamper refuses), supports
  `maxFileBytes` rotation guard; `readAnchors` is strict about corruption.
- Demo page has no HTML-injection sink; integration example executes the
  frozen snapshot and commits/rolls back around async execution.
- Tests: 101 → 115.


All notable changes to Gatekeeper. Format follows
[Keep a Changelog](https://keepachangelog.com/); versions are pre-1.0,
so minor bumps may tighten policy defaults (fail-closed direction only).

## [0.4.0] — 2026-12-21

### Added
- **BIP39 mnemonic detection** (English + Chinese-simplified wordlists,
  checksum-validated): seed phrases are held and redacted wherever they
  appear, including split across payload fields; context-labelled phrases
  ("seed phrase: …", "助记词：…") are caught even with a typo. Ordinary
  prose and bad-checksum runs pass. Exported as `containsMnemonic()`.
- **Credential-store sensitive paths**: macOS Keychain, Windows
  Credential Manager, and Chrome/Firefox/Edge/Brave browser profiles
  (Login Data / logins.json / key4.db, …) are held.
- **Velocity caps** in `createGate()`: rolling-window
  `maxActionsPerMinute` (default 60) and cumulative
  `maxSpendUsdPerHour`; runaway/injected loops are held fail-closed
  (`VELOCITY_LIMIT` / `SPEND_VELOCITY`).
- **CLI batch mode**: `gatekeeper --stdin` reads JSONL actions,
  `--json` prints one machine-readable verdict per line; exit codes
  0 = all allow, 3 = some held, 4 = some denied, 2 = input error.
- **5-minute quickstart**: `examples/quickstart.mjs` /
  `npm run quickstart` — gate → approve → verify chain, no API key.
- **Chinese README** (`README.zh-CN.md`) and Chinese sensitive key-name
  redaction （助记词/私钥/密码/验证码/身份证/银行卡）.
- **npm packaging**: `bin: gatekeeper`, `files` allowlist, keywords,
  `engines.node >= 18`, hand-written `index.d.ts` type declarations.
- **Terminal 3 identity**: `authenticateOnly()` (prove a claimed key,
  read back the canonical `did:t3n`, no credit spend),
  `authenticateViaEmailOtp()` (keyless email-OTP DID proof), and
  `bindIdentity()` (org + agent creation, credit-metered), with
  `examples/t3-whoami.mjs` / `examples/t3-email-otp.mjs`.
- Zero-dependency browser demo page (`demo/index.html`), FAQ, and this
  changelog / contributing guide.

### Changed
- Test suite: 71 → 84 tests (mnemonic corpus EN+ZH, velocity caps,
  CLI stdin/JSON/exit codes, credential-store paths).
- README first screen rewritten for 30-second comprehension
  (one-line install, expected quickstart output, FAQ).

### Known boundaries
- Mnemonic detection covers English + Chinese-simplified BIP39 only;
  other languages and Shamir shares are not detected. A Chinese phrase
  glued inside a longer sentence without label/separators is not
  detected (false-positive trade-off, documented in README).

## [0.3.0] — earlier

- Policy engine (fail-closed, host allowlist, merge + shadow mode),
  digest-bound single-use approvals with two-phase reserve/commit,
  pattern redaction, SHA-256 hash-chain audit log with optional HMAC
  keying and external anchoring, honest per-DID analytics, demo video.
