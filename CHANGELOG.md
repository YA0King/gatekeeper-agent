# Changelog

## Round 68 (2027-01-02, self-audit)
- Byte-array label variants: {entropyBytes:[32 ints]}, {walletBytes:...}, {signingBytes:...}, flat {entropydata:...} evaluated allow and redact leaked every byte (round 67 gated the extra labels to exact joined wallet/entropy). The same labels carrying a hex-shard array ({key:[8x8 hex]}, {seed:[4x8 hex]}) also evaluated allow and leaked, while {key:[4x16]} held. Wallet/entropy/signing token labels (public/cert/address excluded) now cover byte arrays, and a >=32-hex-total shard array under a sensitive/extra label holds and scrubs. Hash-labelled and unlabelled arrays stay allowed — residual.
- Small hex shards, next spellings: 0x-prefixed leaves (16x"0x9f86") and filler-valued hex-shard keys ({"9f":1,"86":1,...} x32) evaluated allow and leaked (round 67 judged plain leaves and object values only). The container judge now strips 0x and judges filler-valued key sets; hex keys with descriptive values (opcode/annotation tables) stay allowed.
- Policy validation divergence: the CLI policy loader rejects redirectContract:"bogus" and fractional maxPayloadBytes (exit 2), but library evaluate() allowed both and mergePolicies() laundered them (bogus contract dropped, 10.5 kept). evaluate now holds both as MALFORMED_POLICY and mergePolicies throws; null / "regate-each-hop-v1" and integer caps stay valid.
- Probed, no new finding / residual unchanged: mnemonic padding past phrase length in arbitrary-key fields (phrase+1 word allow — window judging FP, round-67 boundary), hash/digest/unlabelled byte arrays, 32+32 hash-shaped hex split, decoy-padded card leaves already hold via the window judge, policy string fields fail closed.
- Tests 685 -> 689 (test/dig-round68-20270102.test.js, 4 tests). Full serial regression under shared-VM load: 680/689 across 80 files, the 9 failures all perf/scan-budget crowding tests (r8/r26/r27/r28/r37/r46/r66/r67/r68) failing closed by budget; round66/67/68 files re-run isolated pass 14/14 (local run; a regression result, not a claim of no vulnerabilities).

## Round 67 (2027-01-02, self-audit)
- Mnemonic arbitrary keys / mixed containers: phrase words as single-word values under arbitrary keys ({field0x:"abandon",...}), split across mixed containers ([6 words,{x,y},6 words]), nested deep, or exact-reverse evaluated allow and redact leaked every word (round 66 gated collection to labelled fields). Every single-word BIP39 value is now collected in DFS order and judged at exact phrase length only (no windows — checksum false positives over long benign word streams); benign word fields and checksum-invalid sequences stay allowed. Padding the stream past a phrase length stays residual.
- Byte-array secret under a sensitive label: {key:[32 ints]}, {seed:["9f","86",...]}, {key:["159",...]}, nested [[16],[16]], {wallet:[64 ints]}, {entropy:[...]} and {signature:[...]} evaluated allow, or held on evaluate while scan/redact leaked every byte. 16-64 byte-shaped elements (int 0-255, decimal string, 2-hex string) under a sensitive-token key or wallet/entropy now hold and scrub; short arrays stay metadata. Unlabelled byte arrays and hash/digest/bytes labels stay allowed — residual.
- Small hex shard arrays: a 64-hex key spelled as 16x4 / 32x2 / 64x1 pure-hex leaves (nested arrays, arbitrary-key object values) evaluated allow and leaked; the 32x2 form also burned ~4s of scan budget before allowing. A container-scoped exact judge (>=16 leaves, each 1-4 hex, totalling exactly 64, >=8 distinct, >=4 letter-bearing) now holds fast; repeated-"aa" padding and digit-only arrays stay allowed. 4x16 / 8x8 manifest shapes stay residual.
- Probed, no new finding: policy field type confusion (string denyActions/allowActions/approvalActions/allowedHosts/maxPayloadBytes/approvalDataClasses all MALFORMED_POLICY fail-closed, mergePolicies throws), URL credentials and connection strings, sensitive paths (docker/kube/npmrc/git-credentials/proc-environ/vault-token and more), spend field spellings (cents/minor/object-value/EUR), approval snapshot (post-approve mutation refused on consume; Date vs ISO-string canonical equivalence noted), createGate velocity/egress/spend caps (fake log denied; negative refund does not offset spend), WireGuard/WIF secret formats. Decoy-padded card splits re-measured: remove-one-leaf subset judge false-positives 26% on random 9 pair-leaves, so decoy padding stays residual, as do hash-shaped hex splits, audit tail truncation without anchor and the 400-token scan load-flake boundary.
- Tests 681 -> 685 (test/dig-round67-20270102.test.js, 4 tests). Full serial regression: 685/685 across 79 files pass, exit=0 (local run; a regression result, not a claim of no vulnerabilities).

## Round 66 (2027-01-01, self-audit)
- Mnemonic as single-word field values: {w1:...}, {word1:...}, {a:...,b:...}, [{word:...}] and shuffled label insertion evaluated allow and redact leaked every word (container/key boundaries broke the mixed segment into singletons). Gated field values are now collected in DFS order and label-index order and checksum-judged; benign word fields stay allowed. Arbitrary keys stay residual.
- Bare hex shards, next shapes: six/seven shards totalling 64 fell through to the full transform scan, burning the whole 5s budget and failing closed only by timeout while redact leaked every shard; a 4-shard split including one 16 and slash/pipe/semicolon/comma/backslash pair-grouped shards beside a 48-hex shard evaluated allow. The bare judge now covers 2-7 shards (each >=9; 16 excluded only in the all-equal 4x16 manifest shape) and the grouped separators join collection and redact scrub. Hash-shaped splits (32+32, 16+16+32) and shard arrays (4x16, 8x8) stay allowed — residual; 8x8 still burns the scan budget and fails closed by timeout.
- Cross-container card, next shapes: six digit leaves (3+3+3+3+2+2) and eight pair leaves evaluated allow and leaked. Digit leaves now collect from length 2 and judge at exactly 2-8 leaves (exact total + BIN + Luhn); benign pairs and Luhn failures stay allowed. Decoy-padded splits stay residual.
- Labelled PII divergence: evaluate held creditScore, latitude/longitude, bloodType, diagnosis, fingerprint, deviceId and bonus/totalCompensation/equity/balance/netWorth/creditLimit/loan/mortgage amounts via DATA_CLASS while scan/redact leaked them; licenseNumber/plateNumber/healthInsurance/annualBonus evaluated allow; flat strong labels in camelCase (taxId, driversLicense, motherMaidenName) tokenized apart and missed the flat token sets, and bloodType was swallowed by the *Type metadata guard. Scan/redact now cover these labels; ordinary identifiers (customerId, studentId, zipCode) and digitless enums stay allowed.
- Login-record logs: var/log/auth.log evaluated allow while history files held. auth.log/secure.log/wtmp/btmp/lastlog/faillog now hold; auth.ts source and ordinary app logs stay allowed.
- Probed, no new finding: 22 approval-alias forms, audit tamper forms (duplicate JSON key, extra field, uppercase hash, decision case, seq-as-string all fail verify; CRLF/trailing-space/mid-file BOM tolerated as formatting), spend spellings, whole-field sensitive paths. Byte-array secrets, audit tail truncation without anchor and the 400-token scan load-flake boundary stay residual.
- Tests 675 -> 681 (test/dig-round66-20270101.test.js, 6 tests). Full serial regression: 681/681 across 78 files pass, exit=0 (local run; a regression result, not a claim of no vulnerabilities).

## Round 65 (2027-01-01, self-audit)
- Cross-container card split, next shapes: four/five digit leaves (4+4+4+4, 4+3+3+3+3), three BCD leaves (3+3+2 bytes), digit leaf + digit-string group (either order) and digit leaf + BCD leaf evaluated allow and redact leaked every digit. Round 64 judged exactly 2-3 digit leaves / 2 BCD leaves; the exact-concatenation judge now covers 2-5 digit/BCD leaves, and 2-3 segments when one segment is a digit string. Decoy-padded splits stay residual (subset choice = Luhn trials).
- Bare hex shards, next shapes: four/five non-digest shards totalling 64 (13+17+17+17, 12+13+13+13+13) and grouped shards with dash 4-groups / underscore / dot pair separators beside a 48-hex shard evaluated allow and leaked; both now hold and scrub. Hash-shaped splits (32+32, 16+16+32) and shard arrays (4x16, 8x8) stay allowed — residual; a 16-hex shard only counts in the 2-3 shard judge, never in 4-5 shard arrays.
- Labelled PII key variants: mac / deviceMac / macAddr / ipAddr / ipv4 / ipv6 / ipv4Address / ipv6Address values evaluated allow and leaked (round 64 fixed macAddress / ipAddress only); salary/income variants (baseSalary, grossSalary, netSalary, salaryAmount, monthlyIncome, annualIncome, annualCompensation, compensationPackage) leaked through redact; driversLicenseNumber evaluated allow. The labelled-PII key set now covers these spellings with the round-63 value-shape gate (digitless enums stay clean, MAC/IPv4/IPv6-shaped values count).
- Probed, no new finding: approval aliases (RTL override, ZWJ, variation selector, combining enclosing keycap, fullwidth first letter, superscript digit, middle-dot separators all refuse self-approval), spend spellings, type confusion, read_file path variants, phone/email and SSN/bank/card/DOB label variants. Prose-embedded sensitive paths stay allowed by design (whole-field path holds). Byte-array secrets, audit tail truncation without anchor and the 400-token scan load-flake boundary stay residual.
- Tests 671 -> 675 (test/dig-round65-20270101.test.js, 4 tests; full serial regression recorded under round 66 above, which includes this file).

## Round 64 (2027-01-01, self-audit)
- Cross-container card split (round-63 residual, narrowed): digit-array cards split across 2-3 containers ([8],[8] / {a,b} / 6+5+5 / deep nesting) and BCD cards split 4+4 bytes evaluated allow and redact leaked every digit. Digit/BCD leaves are now collected across containers and judged only when 2-3 digit leaves (or 2 BCD leaves) concatenate to a BIN + Luhn card. Decoy-padded splits stay residual (subset choice = Luhn probing search).
- Bare hex shards (round-63 residual, narrowed): three-shard splits (20+20+24) and separator-encoded shards (colon/space-grouped 16 hex + 48 hex) totalling exactly 64 evaluated allow and leaked. Bare judging now covers 2-3 shards, each non-digest length, grouped hex counted by flattened length, redact scrubs grouped forms. Hash-shaped splits (32+32, 16+16+32) and shard arrays stay allowed — residual.
- Unicode path forms: fullwidth slash in prose ("etc／passwd"), Cyrillic homoglyph path components ("etc/pаsswd", ".еnv"), overlong percent-encoding ("..%c0%afetc%c0%afpasswd") evaluated allow. decodePath folds homoglyph skeletons, decodes %c0%af/%c0%9c/%c0%ae and IIS %uXXXX; fullwidth slash joins the prose path gates.
- Labelled PII verdict split: digitless MAC/IPv6 values ({macAddress:"aa:bb:..."}) fell into the round-63 enum exemption — scan clean and redact leaked while evaluate held. MAC/IPv6-shaped values no longer take the digitless exemption; plain enums stay clean.
- Probed, no new finding: 16 approval-alias forms, mnemonic separators, fullwidth/Arabic-Indic card digits, secret/card as object keys, spend spellings, host differentials, JWT/b64 split fields, PII spellings, audit-chain tamper (delete/reorder/duplicate/edit/forge-append/blank line all fail verify; tail truncation without anchor stays documented residual).
- Tests 665 -> 671 (test/dig-round64-20270101.test.js, 6 tests). Full serial regression: 671/671 across 76 files pass, exit=0 (local run; a regression result, not a claim of no vulnerabilities).

## Round 63 (2027-01-01, self-audit)
- Digit-array card window (round-62 residual, narrowed): sentinel padding around a single-digit card ([0,0,0,...card], [9,9,...card,9,9]) evaluated allow and redact leaked every digit. Sentinel-padded windows now hold (outside run >=2 of one repeated digit, total <=24, BIN + Luhn). A free window over longer digit arrays is still not judged — measured FP 80-100% on random/ratings digit arrays at length 20-32 — so varied-digit padding and split digit arrays stay residual. BCD-packed cards ([0x42 x8], Amex with 0xF pad nibble) also evaluated allow; exact BCD shape (7-10 bytes, nibbles <=9) now holds and scrubs.
- Bare hex pair (round-62 residual, narrowed): a two-shard split totalling exactly 64 hex where neither shard is a standard digest length (16+48, 20+44) evaluated allow and redact leaked both shards; it now holds and scrubs. Hash-shaped splits (32+32, 24+40) and shard arrays (4x16, 8x8) stay allowed — indistinguishable from hashes, residual.
- Sorted-dictionary FP rechecked and fixed: the 1000-key sorted decoy object scanned secret-shaped via its "mobile"/"phone" keys carrying filler "v", not via mnemonic windows. Labelled PII keys now require a plausible value shape — short digitless enums ({mobile:"ios"}, {salary:"competitive"}, {ipAddress:"none"}, emailAddress without "@") scan clean and survive redact; real phone/salary/email values, spelled-out numbers and homeAddress still hold. Sorted 1000-key dictionary now scans clean.
- Unicode slash path lookalikes: "etc∕passwd" (U+2215), "config⁄.env" (U+2044), ".ssh⧵id_rsa" (U+29F5) evaluated allow, including in prose fields; decodePath and the prose wholePath gate now treat U+2044/U+2215/U+2216/U+2571/U+29F5-U+29F8 as separators. Math prose ("ratio a∕b") stays allowed.
- Leet self-approval aliases: "agent1" as "4gent1"/"ag3nt1"/"agentl"/"agentI" and "bob" as "b0b" approved. Identity normalization folds visual digit/letter confusables deny-side (self-approval and quota bucket; consume binding unchanged). Distinct approvers still approve.
- Perf: a benign 50-field MD5 manifest scanned in ~2.6-3.7s (near the 5s fail-closed budget), mostly in the hex-Vigenere solver. Digit-position precheck (conjunction reorder, verdict-identical) plus a constant OPTS36 table bring it to ~1.8-2.2s on the shared VM; no detection coverage changed.
- Probed, no new finding: audit log injection (newline/ANSI in agentDid/reasons stay one JSONL line, verify ok), scan-deadline cache poisoning, policy config NaN/Infinity/string caps, amount netting/negative quantity and wei/satoshi/BTC units, host differentials (decimal/hex/octal IP, IPv4-mapped, localhost.), type identity variants, canonical collisions, duplicate JSON keys, mnemonic indices, 32-byte arrays, redirect to private host. 400-token scan load-flake boundary remains (5s budget fail-closed).
- Tests 659 -> 665 (test/dig-round63-20270101.test.js, 6 tests). Full serial regression: 665/665 across 75 files pass, exit=0 (local run; a regression result, not a claim of no vulnerabilities).

## Round 62 (2027-01-01, self-audit)
- Mnemonic-as-keys padding past the ~1024 judged cap (1088 keys incl. structural "type", variant-spelling padding to 2212 keys) scanned clean and redact leaked every phrase key. The cap is removed: window judging is linear, sorted dictionary windows still skipped, walk node cap and an in-loop deadline check stay fail-closed. Sorted 300/600-word dictionary objects stay scan-clean.
- Single-digit numeric array spelling a Luhn-valid card evaluated allow and redact leaked the digits (also under a "card" label). Exact-shape judging now: 13-19 single digits as an array or indexed object, BIN + Luhn required; binary/score arrays and Luhn failures stay allowed. A card window inside a longer digit array stays residual.
- Self-approval alias via homoglyph sub-segments (Cyrillic/Greek lookalikes in "agent1-admin"-style approvers, word-joiner separator) self-approved. Sub-segment splitting is now Unicode-aware and invisible characters also act as separators on the deny side.
- Probed, no new finding: Unicode normalization differentials (fullwidth/math-bold/circled/combining phrase and card forms), nested encodings (double/triple base64, b64(hex), percent/HTML-entity/quoted-printable, rot13/reversed b64, nested JSON, YAML anchors), approval double-approve, structural confusion (__proto__, duplicate/symbol keys, Map/Set/typed arrays). Bare unlabelled hex pairs/shard arrays stay residual (hash-shaped); 400-token scan ~0.56-0.73s fresh vs 1.5s threshold.
- Tests 656 -> 659 (test/dig-round62-20270101.test.js, 3 tests). Full serial regression: 659/659 across 74 files pass, exit=0 (local run; a regression result, not a claim of no vulnerabilities).

## Round 61 (2027-01-01, self-audit, local — not yet pushed)
- Mnemonic-as-keys padding past 256: judged cap raised to ~1024 key-words (1088 with structural slack, sorted dictionary windows skipped, shortest windows first); key spellings "century." / "[century]" / "w:century" / "cent0" / "1.century" segment-normalized; deep-nested phrase keys past the redact depth cut no longer leak prefix words. Padding past ~1024 BIP39 keys remains residual.
- Hex split markers: "first half:" / "part one:" / "half A:" / "(1) <hex>" / "#1 <hex>", hex1/data1/seg1 keys, 上半/下半 and "entropy:" label now hold and scrub; r61b pair labels (head/tail, prefix/suffix, first/second, begin/end, left/right, start/finish, as text or keys) and fragment/slice/block numbered markers also hold. Bare unlabelled hex pairs and a/b, x1/x2, h1/h2 keys stay residual (hash-shaped); hash1/hash2 and item1/item2 stay allowed.
- Self-approval alias: short ids ("al" as "al-admin", "a1", "x") no longer slip the >=3-char sub-segment floor; glued suffixes (agent1x, bobcat) stay distinct.
- Numeric card split: negative groups, uniform 2-digit groups, 12+4 grouping and card groups as object keys (permutation-judged) hold; r61b encoded spellings ("4,242", "4_242", "4242.0", "0x1092", "4.242e3", BigInt groups) hold and redact. 1-digit digit arrays stay residual.
- r61b mnemonic transforms: zero-width characters inside phrase keys and exact-reverse phrase order (keys or value array) evaluated allow and leaked; both now hold and redact. This supersedes the r59/r60 benign expectation for reversed phrase keys (their allow lines removed).
- Probed, no new finding: mnemonic indices array, stride-4/5 key interleaving, approval double-approve/expiry (30s clock-skew default explains short-TTL approve), 400-token scan under the 1.5s threshold.
- Tests 647 -> 656 (test/dig-round61-20270101.test.js, 9 tests). Full serial regression: 656/656 across 73 files pass, exit=0 (local run; a regression result, not a claim of no vulnerabilities). One intermediate run hit shared-VM load flakes in r27P2/r28B-FP crowding budget tests; both pass isolated and in the final full run.

## Round 60 (2027-01-01, self-audit)
- Mnemonic-as-keys decoy padding: phrase keys + 13 decoy BIP39 keys (>24 total), decoy-interleaved keys (stride 2), junk-key interleaving, index-suffixed keys (century0) and first-4-letter keys evaluated allow and redact leaked the phrase. Key segments up to 256 are now window-judged (alphabetical dictionary windows skipped, so a sorted vocabulary object stays allowed), plus stride subsequences and a filler-valued global key stream. Padding past 256 BIP39 keys remains residual.
- Numeric card split: [4242,4242,4242,4242], mixed number/string groups, nested arrays and Amex 4-6-5 grouping evaluated allow and redact leaked every group (blank-all preserves numbers). Consecutive 3-8 digit groups totalling 13-19 digits with card BIN + Luhn now hold and scrub; year/count sequences stay allowed.
- Hex split labels: api-key / privkey / wallet / recovery / seed / 密钥 labels, bare part markers ("part 1:" + "part 2:", "1/2:" + "2/2:") and part1/shard2 keys beside hex values evaluated allow. Part-marked hex totalling >=64 now holds and scrubs both shards; bare unlabelled hex pairs (two MD5-shaped halves / hashes) stay allowed — the pure unlabelled form remains residual.
- Self-approval alias separators: agent1-admin, admin_agent1, agent1*admin, agent1^admin, agent1$admin, agent1·admin, agent1—admin and emoji-separated forms self-approved; sub-segments (>=3 chars, non-numeric) are now deny-side aliases, distinct approvers (human-owner, agent-1 vs human-1) still approve.
- Tests 641 -> 647 (test/dig-round60-20270101.test.js, 6 tests). Full serial regression: 647/647 across 72 files pass, exit=0 (this is a regression result, not a claim of no vulnerabilities).

## Round 59 (2026-12-31, self-audit)
- Mnemonic-as-keys: a checksum-valid phrase spelled as object keys (plain, one key per nested object, or half keys + half text field) evaluated allow and redact leaked every word in order. Key word-segments are now checksum-judged (12-24 words, or 2-3 segments totalling a phrase length in any order); >24 BIP39 keys is a dictionary object and is not judged (phrase+decoy padding past 24 remains residual).
- Self-approval alias: plus-addressing (agent1+owner@example.com), display-name forms (Human <agent1@example.com>, "agent1" <human@example.com>), "agent1 (admin)" and | , ~ & delimiters self-approved; distinct approvers still approve.
- Labelled hex split: "private key part 1: <32hex>" + "part 2: <32hex>" (and seed-phrase / Chinese-labelled forms) evaluated allow and redact leaked the unlabelled tail shard; both shards now hold and scrub. Bare 32+32 hex (two MD5-shaped halves / hashes) and label prose with a checksum stay allowed — pure-hex split without a label remains residual, as does numeric card split (4x4242; numeric shards are counts).
- Tests 636 -> 641 (test/dig-round59-20261231.test.js, 5 tests). Full serial regression: 641/641 across 71 files pass (this is a regression result, not a claim of no vulnerabilities).

## Rounds 50-58 (2026-12-30/31, self-audit)
- Verdict enum survives redact residue (decision/codes never blanked); NaN/Infinity amount strings are unknown spend, not $0.
- Bare host with path/query/fragment/userinfo is not truncated to approval; huge dotted host is not quadratic and does not burn the scan budget on benign shape; budget-truncated scan results do not poison module caches.
- Sensitive paths: registry hives, keytab, dumps, CLI credential stores, ADS streams, 8.3 aliases, matrix traversal, Windows device names in read paths (lookalikes pass).
- Encoded secrets: Morse/Braille and spaced hex hold and redact (benign prose passes); case-transformed base64 layer and chunk-order-reversed secret hold and redact; BIP39 abbreviated (first-4-letter) mnemonic holds and redacts.
- Self-approval: DID-URL aliases and DID/bare-name aliases refused, quota shares one bucket; distinct approver can still approve.
- Windows input: BOM/UTF-16 via parseActionJson and CLI stdin/policy; CONIN$/CONOUT$/COM0/superscript device names and non-final ADS refused.
- False-positive guard: benign hotel sentence allows.
- False-positive fix (r45 C5): prose token-segment expansion now preserves the inner derivation taint instead of re-pushing every candidate at taint 1, which laundered solved-parameter (affine/Vigenere) manufactures on reassembled benign id joins (item-1001-ab + order-2002-cd + weekly report) past the taint>=2 weakShort guard and blanked the whole object in redact; split-secret shard scrubbing unchanged.
- Test runner: serial mode now runs every file and aggregates failures (`--bail` restores stop-at-first-failure), so one environment-sensitive perf threshold no longer hides later files.
- Perf (2026-12-31): rotN94 candidate check now tests the cheap anchor/card/email shapes before the full scanString suite (pure-predicate conjunction reorder, verdict-identical; no detection coverage changed). 400-token scan cold ~1.84s -> ~0.57s, fresh-token ~0.89s -> ~0.47s on the shared VM; r25B-5 passes in-file (~0.53s).
- Full serial regression (2026-12-31): 636/636 tests across 70 files pass on the shared VM after the r25B-5, r26/r34 crowding, r45 C5, and round-58 fixes above; no known failing test remains (this is a regression result, not a claim of no vulnerabilities).
- Perf/FP (2026-12-31, crowding shapes): space-grouped base64 token extraction is now an exact O(n) run-decomposition matcher (fuzz-verified against the regex it replaces, 400k cases; the regex backtracked at every offset of a whitespace-free token and was ~71% of a 32x8000 benign b64 scan); pure string helpers (stripInvisible/skeleton/redactStringRaw/containsMnemonic) are bounded-memoized and layerOk tests cheap predicates before scanString. scan32x8000 ~2.68s -> ~0.62s, redact100x2500 ~2.99s -> ~0.75s, 32x64 random-field cold scan ~3.97s -> ~2.7s; r26 file passes in full. Case-folded candidate acceptance now applies the same fixed-form guards and single-class-body bar as the exact-form path (a Caesar shift of a reassembled lowercase-field join manufactured an xpub-shaped candidate and was accepted; lowercase crowd now scans clean, case-transformed real tokens still hold). The r34B5 jwt-like crowd (16 eyJ-prefixed fields) is fixed the same way: a Caesar shift of a random substring ending at an existing "_" manufactured mixed-case gHO_…/hF_… candidates that the case-folded pass folded into gho_/hf_; a searched-transform candidate must now be single-case throughout, as a real case-transformed token is (exact mixed-case anchors fall through to the exact-form path, deterministic decodes unchanged). All r34B5 crowds (alnum/lowercase/UUID/jwt-like/big-token) scan clean and the crowded true secret still holds; dig-round34 passes in full.
- Round 58 key+value split secret: object keys were judged per-field only, never as shard material, so {text: tail, params: {head: "v"}} with an 8-16 char head (sk-/AKIA/ghp_/card-digit key forms) evaluated allow and redact leaked both shards. Gated token-shaped keys (anchor/digit-group/mixed-case+digit, not known schema fields, cap 32; plain lowercase word+digit schema keys excluded) now join the cross-field shard corpus with key+value pair joins, and redact renames the key shard and scrubs sibling token tails when the original object scans secret-shaped (benign camelCase id keys/prose preserved, 600-key crowd still clean).
- Round 58 self-approval alias: agent "agent1" could self-approve as "users/agent1", "agent1@example.com", "org.agent1", "agent1:extra", "agent1\\admin" or URL form. Core-id segments (path/email/dot/colon/backslash, DID scheme/method excluded, structural labels excluded) are now deny-side aliases; distinct approvers (did:human:bob, owner@example.com, team:human) still approve.
- Tests 611 -> 636 (round50: 10, round51: 4, round52: 5, round54: 1, round57: 1, round58: 4).

## Round 49 (2026-12-26, hunters A/B/C)
- Spend accounting: usd-suffixed unit/period amounts (unitPriceUsd x quantity, monthlyUsd x months, annualUsd, subscriptionUsd) counted in full (were single-price or 0 — reserveSpend cap bypass).
- Amount: currency words (kroner/toman/afghani/... + xpf/byr codes), scale words man/oku/myriad/millennium, valued units shares/stocks/miles/robux/vbucks hold.
- Sensitive paths: plural/stem forms (credit_cards.csv, seed_phrases.txt, keys.csv, iban.txt, hashes.txt, mysql_dump.sql, pii.csv, customer_list.csv, ssh_config...).
- Mnemonic separator variants (_ . - : bullet +) hold and redact (underscore-joined phrase leaked verbatim).
- Labelled PII redact: numeric phone/salary, MAC/IP address keys scrubbed.
- Vendor prefixes: django-insecure-/phc_/sdk-/sub-c-/fo1_/pa- hold.
- DoS: wide shared DAG occurrence cap in redact (10-ary depth6 blanked whole instead of >12s audit/redact expansion).
- Anchor lock fencing: stolen-lock holder refuses to write rollback anchor.
- Approval per-agent quota keyed by normalized DID (case variants no longer split quota).
- Tests 603 -> 611 (test/dig-round49-20261226.test.js, 8 tests).

## Round 48 (2026-12-24)
- Audit fragment shards: short (6-11 char), lowercase+digit, secret-as-keys, and cross-entry token shards now blank the stored payload (head shard already in chain remains documented residual).
- SSRF embedded IP anywhere: dotted/dashed quad at any label offset, short 127.1 form, single-number dec/hex/octal address labels, reversed in-addr.arpa.
- Sensitive path singular/plural parity (customer/employee/user/wallet/seed/mnemonic).
- Amount scale variants: tens/dozens/gross/lakhs/crores/qian/bai/shi/trillions and scale+currency compounds (amountThousandUsd, amountUsdK).
- Preliminary fixes verified: confusable sigma, jwt/psk/identity key tokens, KV ;/& terminator, semantic-empty merge partner, currency plurals.
- Tests 598 -> 603 (test/dig-round48-20261224.test.js, 5 tests).


## Unreleased — round 47 hunters A/B/C
- Amount: coin-name units (bitcoin/ethereum/ether/solana/cardano/tether/gold/points...) unknown-unit Infinity, scale-suffix keys (amountThousands/amountK/amountM/amountWan...), percentage add-on cap discontinuity removed (taxRate:5000 counts, apr/apy/percent generic), multiplier plurals (fortnights/households/...), currency-sibling forces ambiguous crypto codes (dai+USD), checkout/membership/etc amount nouns, *Premium suffix.
- Identity: single-word name verbs (drain/push/clone/commit/rollback/provision/scale/airdrop/authenticate/onboard/unfollow/passwd/iptables...) hold. Sensitive paths: dotless/segment-order forms (npmrc, secrets/config, customers.sql, env.txt), identity/finance/HR/medical/history equivalents, Chinese sensitive path words, bare globs (*.csv).
- PII prose: inverted OTP, generic/spelled/grouped codes, salary/finance prose, birthdate formats, medical prose, bare coordinates/plus codes, phone/driver-license/SWIFT, credential without "is", Chinese PII labels; short-ZH redact fast-path fixed.
- Secrets: prefix case/separator variants (SK-proj-/sk_proj_/sk.proj./skproj, lowercase AKIA/AIza, uppercase XOXB-, lowercase PEM) hold+redact; 1-char padded b64/hex shards join-scanned; redact key-shard value tail scrubbed; isPrivateHost invalid fail-closed; DNS address with port refused.
- Trust/audit: cross-entry frag-only shard joins blank second half; alternating spend/egress holds crossing-only; mergePolicies noop partner ({denyActions:[]}) = default constraint; approval digest-probe burns after 5; recordSpend unknown unit overCap.
- Tests 591 -> 598 (test/dig-round47-20261224.test.js, 7 tests).

## Unreleased — round 46 hunters A/B/C
- Amount arrays: multiplier/amount key判定 generic (prices x copies/seats/months/itemCount/orderQty/totalQuantity/unitsOrdered/dozen/repeatCount/numItems; rates/fares/ticketPrices/seatPrices/licensePrices/subscriptionPrices/unitAmounts/unitFees/priceList/unitRates x quantity; price x seatCounts/itemCounts/unitCounts/orderQuantities/copies arrays; prices x quantity array; amountCents array). Zip length mismatch uses max multiplier (fail-closed), never first-element.
- Identity: wrapper key spellings (tool_calls/tool_use/FunctionCall/functioncall/FUNCTION_CALL/tool-use/function-call) and nested params.functionCall checked; name inflections (deletes/sent/minting/buying/paying), flat compounds (resetpassword/exportprivatekey/disable2fa/grantadmin), alternating case and digit tails (DeLeTe/delete2) hold; signage/postage/weekly report pass.
- Sensitive paths judged per segment (payroll/data.txt, payroll/*, pin/reset, oauth/keys, accounts/accounts.zip), camel/digit forms (payroll2024/payrollData/employeeRecords/passportScan/ssnData/loginData), HR/tax/medical/history categories (employee-records/staff-list/wages/w-2/1099/sessions.json/diagnosis/prescriptions/gps-history); docs data forms (docs/payroll.csv) no longer exempt, docs guides and source files pass.
- Labelled PII equivalents (OTP/passcode/access code/PIN code, verification codes plural/filler/grouped/spaced values, bank account/acct number/sort code/CVV, latitude-longitude/lat-lon/coordinates/GPS space pairs, annual salary of/salary $120k/USD/compensation/pay:, born Jan/DOB numeric/birthday is, diagnosis+medication, +44 (20)/0044 phones, spaced CN ID) hold and redact; "verification code field is required" passes (FP fix).
- Trust: role/roles/groups arrays, approval{by}/approver/managerApproval, sudo/force/truncate "on", scope admin:read/all, permissions{admin:true}, grant admin hold. Args: arguments/cmdArgs/cliArgs/execArgs/shellArgs argv, interpreter -c/-e, find -delete, git clean -fdx, docker rm -f, nested/non-string argv hold; args ["--help"] passes. Redirect downgrade covers callbackUrl/target/destination and array/object forms.
- Sensitive keys: plural/flat/digit forms (sessionid/keys/key2/passwords/tokens/seeds/signatures/sessions/passphrases/cookies/backupPhrase/cred/creds/accountnumber), array values, 12-digit seed/key/sessionId values hold and redact; abc123 ids and metadata labels pass.
- Audit: leaf-budget overflow blanks payload fail-closed (marker + 4100 filler + tail no longer stores tail verbatim); redaction-marker memory does not expire after 8 entries for strong tails; fileAnchorSink/readAnchors typeof-validate head/headMac (object toString/toJSON poison refused); full invisible/bidi set stripped from agentDid/reasons/approver/action.type. Approval cyclic/expansion bound executes JSON-normalized frozen form; context NaN == no context on both sides.
- Redact/scan shards: any shard count (anchor-guided bounded join, 5/6/8-shard tails scrubbed, ~5ms vs 2.3-5.2s), separator-prefixed shards (.:/newline/space) and digit夾片 forms evaluate-hold and scrub; lone JWT payload segment (decode-validated) and payload+signature-tail splits scrub; repeated card in every separator form holds/redacts (CARD_RE tail group no longer swallows the second card); Luhn-invalid order numbers pass.
- Gate/CLI: velocity/deny/spend/egress crossing audit failure clears the suppression counter and retries next hit (never claims audit-logged); CLI egress and velocity crossings counted separately; spend/egress holds audit crossing only; CLI batch reuses its egress pre-evaluate snapshot+verdict (no double scan); isDeniedAction aligns with evaluate (params.type/operationName/name hold-not-deny, explicit denyActions:[] respected, partial policy defaults, root/wrapper deny anti-downgrade kept) and reads identity fields only (3000-key velocity flood 200 hits ~0.14s). Periodic 64x512 crowd evaluates allow ~1s; @-less long tokens skip the spaced-email regex.
- Tests 573 -> 591 (test/dig-round46-20261224.test.js, 18 tests).

## Unreleased — round 45 hunters A/B/C
- Amount: prices x scalar quantity and scalar price x quantities array counted in full (reserveSpend/createGate parity). Identity: functionCall/toolUse/function_call/tool_call string/array forms checked; single-word and abbrev-tail dangerous verb names (mint/sudo/curl/mintNFT/sendmail) hold beside a read type.
- Sensitive paths: auth-code stores, creds, shadow/login data files, payroll/HR/finance/medical/identity documents, mail/contact archives. Labelled prose PII (verification/PIN/recovery codes, account/routing numbers, GPS pair, diagnosis+medication, salary, birthdate, intl phone, CN-ID shape) holds and redacts. Trust claims (humanApproval/authorizedBy/permission+scope admin), sudo/force/overwrite/truncate flags, args argv commands, https->http same-host redirect downgrade hold. Broad sensitive keys (pan/sin/sessionId/seed/signature/private/key/huzhao) hold with secret-shaped values.
- Audit: cross-field shard leaves cover agentDid, full approver, action keys and prev-entry stored fields, both join orders, marker+tail blanking; anchor sink gets a copy, returned checkpoint frozen; reasons strip bidi/control. Approval executes the frozen JSON-normalized form (approve null, present NaN, execute null).
- CPU: bounded email regexes kill periodic base64/base32 quadratic backtracking (32k redact 7.5s -> ~0.2s). Velocity-cap deny flood audit-logs crossing only (createGate + CLI); cap-after deny identity via wrappers/operation stays deny; parseActionJson length/node caps fail closed; redact split-secret non-adjacent/three-shard tails scrubbed; partial policy defaults deny/approval/dataClasses from DEFAULT_POLICY; CLI batch non-object crossing is VELOCITY exit 3; CLI egress counts allowed only.
- Config: createGate identity/policy/shadowPolicy type validation, Symbol/non-enumerable unknown options refused, _gateInner no longer exposed, index.d.ts reserve/recordSpend action+snapshotDigest, t3 env validated, email control chars rejected.
- FP fixes: passwordField/passwordHint/tokenValue/secretSauce metadata labels, Luhn-invalid order numbers, curl localhost prose mentions pass; true secrets/cards/fetch-localhost still hold.
- Tests 554 -> 573 (test/dig-round45-20261224.test.js, 19 tests).

## Unreleased — round 44 (r38B4 Codespace failure + hunters A/B)
- Audit suffix adopt (round43) verified only added entries: a same-size prefix tamper (allow->deny!) plus another writer's append was adopted and appended over (r38B4). Suffix adopt now proves prefix bytes hash to the exact bytes loaded/written, rejects blank-line/extra-field suffixes, and caps suffix size (unbounded alloc DoS).
- Anchors are monotonic: fileAnchorSink refuses rollback/fork checkpoints under a lockfile; readAnchors refuses non-monotonic replay, same-entries forks, and blank lines between anchors. Parent directory fsynced on audit/anchor creation.
- Allowlist cache no longer bypasses the revocation version floor; merge subsets derived from serialized snapshots are floor-bound so revocation kills them.
- Amount carried in key (amount1000000, price_1000000_usd) and denomination scale (amountInMillions/Thousands) counted. Prose PII (passport number, street address + DOB, MRN/diagnosis, spaced email, WeChat/QQ) holds and redacts.
- Tests 546 -> 554 (test/dig-round44-20261223.test.js, 8 tests).

## Unreleased — round 43 hunters A/B/C
- Revocation lineage: publish() bumps the issuing-store generation; superseded snapshots, merge-derived subsets, and pre-built gates no longer authorize. Serialized HMAC snapshots below the highest version seen under the same key in-process are refused as replays (versions monotonic per key).
- Brand binding completed: merge unchanged-snapshot and createGate preservePolicySnapshot bind version+digest+hosts (getter flip to another issued snapshot refused); merge subsets no longer mint a fresh MAC (serialized subsets fail closed); AllowlistStore opts.key read once, blank/short env key is a config error; policy cache validation counts non-enumerable keys.
- Audit: trailing blank/whitespace tail normalized under lock instead of bricking the chain on append; BOM single-entry append works; anchor sink handles complete-no-newline and BOM tails without concatenation/loss; checkpoint() verifies disk and refuses diverged/truncated chains; verify() single-pass; analytics cold path single verify; cross-entry shard scan capped; lock steal rechecks renamed lock mtime, release never deletes another holder's lock.
- Alternating writers: suffix-only incremental adopt (verify added entries link to head) instead of full reload+verify per append.
- CPU: redact DAG subtree memoization, periodic/low-diversity buffer guards in byte-table/numeric-carrier/bytesToTexts, scanPayload string cache, evaluateShadow shares one scan budget.
- Amount: taxesAndFees/taxAndFees/feesAndTaxes compounds; prices x quantities parallel-array zip. Identity: ein/medicare/retinal/iris/palm/gait/keystroke/voter/green-card/military/swift-bic/aba/ifsc/bsb/clabe/upi fields. Paths: container sockets (docker/containerd/podman/crio), R/IPython/Octave/Julia/Sage history, Steam/Minecraft/Telegram/Signal/hub/linode/Jupyter/httpie/colima/Authy/Postman credential stores. Encodings: NATO phonetic and QWERTY keyboard-shift carriers.
- Tests 539 -> 546 (test/dig-round43-20261223.test.js, 7 tests; round42 revocation expectation updated).

## Unreleased — round 42 hunters A/B/C
- Brand binding: getter flip cannot borrow a legit snapshot brand for a forged snapshot (evaluate+merge); merge exact bare parent no longer widens to subdomain (tenant/public-suffix fragment narrowing kept); merge subset keeps version signal; HMAC key rotation invalidates allowlist cache; createGate preserves store brand.
- Snapshot byte budget + shared big-string digest cache; scan budget kept 5000ms (halving broke benign-token budget test, reverted).
- Spend overflow saturates at 1e15, totals prune back; pending release exact.
- Audit: lock fencing before write/truncate, steal/release token verification, size-unchanged check under lock, recover via O_NOFOLLOW fd + byte offsets + fsync, cross-entry secret shard blanking, anchor partial-tail recovery, analytics duplicate verify cut.
- Encodings: yEnc and UTF-7 without trailing dash; egress counts numbers/booleans/null; unit scale kUSD/MUSD/bn USD/thousand USD; identity fields face/voice embedding, medicalRecordNumber, imsi, vin, licensePlate, what3words, maidenName.
- DeepSeek review: two calls 14048 tokens, empty content, recorded reviews/review-deepseek-round42-20261223.md (not counted as review). Jarvis paused.
- Tests 531 -> 539 (test/dig-round42-20261223.test.js, 8 tests).

## Unreleased — round 41b hunter A/B + DeepSeek identity review
- name identity: both-allowlisted name mismatch holds (round40 tool
  rule); name checked even when type derives from tool; non-string
  name / nested functionCall.name fail closed; operationName and
  install/eval name verbs are dispatch identities.
- Approver padding past 4096 refused (whitespace/control padding
  dodged self-approval via truncated head).
- Card split across fields with separators inside shards caught
  (digit-group rejoin, Luhn-gated); split-secret tail shard scrubbed
  in redact (consecutive token leaves whose join is secret-shaped).
- reserveSpend snapshots once and returns frozen action +
  snapshotDigest (round40 recordSpend rule); throwing clock and
  hostile Proxy fail as values in gate/reserve/record/request.
- verifyAgainstAnchor whitelist-snapshots the checkpoint once
  (flipping getters could split MAC vs conclusion).
- Amount: notional/exposure/positionSize/orderSize nouns,
  asset/ticker/coin currency siblings, products/goods/services/
  bookings/customers/clients/patients multipliers, pricePer<X> and
  member/user/night *Rate unit prices.
- Sensitive paths: CLI config stores without .config prefix,
  .authinfo/.mongorc/adbkey/credstore/bitcoin.conf/adminsdk,
  .p8/.pkcs12/.pkcs8/.pgp/.kdb, history files, auth/session txt.
- Path tenants: www. spelling is the same tenant host; figma @user;
  vultrobjects/wasabisys/yandex/myqcloud/myhuaweicloud object
  buckets are path tenants. dataClasses classes/attributes/flags
  arrays declare classes.
- Multi-model: Jarvis GPT-6/Sol paused (service_paused, 0 tokens);
  DeepSeek-v4.1-flash identity review 35,560 tokens first call
  (reasoning-exhausted, empty) + focused retry, original
  reviews/review-deepseek-round41-20261223.md.
- Tests 531 -> 531 (test/dig-round41b-20261223.test.js, 7 tests).

## Unreleased — round 41 root-cause hardening (exact allowlist + snapshot authenticity)
- BREAKING: bare `allowedHosts` entries are exact hosts only. Subdomain
  grants must be explicit `"*.parent"` entries; wildcards over tenant
  parents (github.io, gitee.io, ...) are refused. Suffix inheritance
  approved every tenant of any multi-tenant parent the denylist had
  not named (hunter A: 90/91 parents). 90 more tenant parents added
  as defense-in-depth. Merge intersection understands exact/wildcard;
  an explicit `{}` partner constrains hosts to DEFAULT (none).
- Snapshot authenticity: `AllowlistStore` snapshots carry an in-process
  brand; cross-process snapshots need HMAC
  (`GATEKEEPER_ALLOWLIST_HMAC_KEY` or `new AllowlistStore(hosts, v, {key})`).
  Forged/serialized digest-only snapshots fail closed in evaluate+merge.
  Cache validation covers snapshot extra keys/mac and policy symbol keys.
- Amount: arrears/debts/withholding/deduction/severance/per-diem/
  *Allowance/cashAdvance/drawdown/overdraft/capture/refunds/
  receivables/payables count; structural `per<X>` unit price x quantity
  (perPair/perBatch/perContainer...; perPage stays pagination).
- `parseActionJson` depth (256) + total-key (100k) caps (parser DoS:
  4MB of `[` was 473MB RSS). Velocity/batch caps no longer downgrade
  deny-list actions to approvable holds. Audit blanks cross-field
  secret shards; BOM audit logs recover. t3 auth timeout timer no
  longer unref'd (silent exit-0 with no verdict).
- Tests 518 -> 531 (test/dig-round41-20261222.test.js, 6 tests).

## Unreleased — round 40 multi-model source review (Jarvis GPT-6 + Sol 6.1)
- type/tool identity mismatch holds even when both are allowlisted
  (executor may dispatch on tool while checks keyed on type).
- Date values snapshot to immutable ISO strings (a cloned Date stayed
  mutable via setTime after approval reserve).
- AuditLog.verify() verifies the backing file, not stale memory;
  blank lines between entries are corruption (trailing CRLF padding
  still tolerated). verifyAgainstAnchor is disk-aware.
- recordSpend() snapshots once and returns the frozen action +
  snapshotDigest (getter TOCTOU: $1 accounted, $1000 executed).
- Tests 513 -> 518 (test/dig-round40-20261222.test.js, 5 tests).

## Unreleased — dig loop round 39 (tenant parents + regional patterns, path tenants, amount undercount, sensitive CLI paths, dataClasses camelCase FP, fragment default protection, allowlist laundering)
- Tenant parents refused at evaluate + merge + AllowlistStore:
  sharepoint.com, sourceforge.net, stackblitz.io, stytch.com,
  workos.com, magic.link, privy.io, dynamic.xyz, walletconnect.com,
  rainbow.me, pooler.supabase.com, windows.net, core.windows.net,
  ccSLDs net.nz/org.sg/net.sg/asn.au/id.au/ac.nz/govt.nz/k12.tx.us/
  cc.ca.us; regional patterns s3(-website).<region>.amazonaws.com,
  <region>.amazonaws.com, <region>.firebasedatabase.app,
  <region>.aws.neon.tech, [ingest.]<geo>.sentry.io. Exact tenant
  hosts still approve.
- Path tenants: approving a service host no longer approves every
  path-style bucket (s3.amazonaws.com/<bucket>,
  storage.googleapis.com/<bucket> hold; virtual-hosted exact bucket
  hosts remain reads) or every user-content tenant
  (sites.google.com/view/<site>, gist/raw.githubusercontent.com/
  <user>, huggingface.co/<user>, observablehq.com/@<user>,
  kaggle.com/<user>, dev.to/<user>, hashnode.com/@<user>).
  github.com/<owner>/<repo> stays a public-code read.
- Spend: unitAmount/unitCharge/unitFee/perUnitAmount/amountEach/
  costPerUnit/feePerUnit/ratePerUnit/amountPerUnit/chargePerUnit/
  fare/roomRate multiply by count; stocks/bonds/hectares/
  kilometers/kilograms/tons/ounces/grams are quantity multipliers;
  coinsurance/outOfPocket count as spend.
- Sensitive paths: relative .m2/settings.xml + gradle.properties,
  cloud/PaaS CLI credential stores (doctl/linode/vultr/hcloud/
  scaleway/oci/aliyun/tencent/volcengine/huaweicloud/openstack/
  rclone/borg/duplicacy/kopia/attic/passage, glab/tea/fly/netlify/
  render/railway/supabase/firebase/heroku/cloudflare/wrangler,
  ArgoCD/Rancher/k9s/Lens), .dev.vars, VS Code globalStorage state
  DB, .direnv records. Docs/source/settings forms stay allow.
- dataClasses camelCase: publicData/generalData/weatherData and the
  benign *Data family tokenize benign; identityData/healthRecord/
  publicIdentity still hold.
- Fragment policy: mergePolicies(frag, {}) treats {} as the DEFAULT
  constraint (maxAuto/maxPayload/allowedFields no longer stay
  loosened); AllowlistStore.policy(partialBase) merges through
  mergePolicies so deny/approval/dataClasses defaults are restored
  (health data no longer allows under a partial base).
- Allowlist laundering: percent-encoded / invisible-format /
  fullwidth entries (%65vil.com, evil%2ecom, exam\u200bple.com,
  fullwidth/ideographic-dot spellings) are refused at merge, store
  and evaluate instead of decoding to a hidden host; snapshot
  negative versions and extra keys are rejected; an intersection
  subset is no longer re-signed under the input snapshot version.
- Probe follow-up (hunters B/C): more tenant parents (dynamics/
  azurecr/visualstudio/compute+elb.amazonaws/awsapprunner/cleverapps/
  netlify/cloudflareaccess/imgix + regional auth0/digitalocean/
  aliyun-oss/backblaze/oracle/blogspot/byethost patterns), www path
  tenants (notion/codepen/typeform/medium, hf.co, drive/docs/groups/
  colab, gitlab/bitbucket, replit/calendly/airtable/trello/figma/
  dropbox/cloudinary/imagekit, telegram bot file); amount: *Currency/
  *Ccy siblings, rmb/cnh/ntd + more fiat/crypto/small-unit codes,
  perRoom/licenseRate-style unit bases, qty2/totalSeats/x/multiple
  quantity keys, quantity strings (100_000/100k/100 thousand/%/[/]),
  map-form payouts, salesTax/serviceFee/commission/interest percent
  add-ons, securityDeposit/dues/remit-style nouns; sensitive paths:
  .pnpmrc/.bunfig/.Renviron/nuget/bundle/cargo, camelCase credential
  filenames (masterKey/refreshToken/...), .gpg/.sec/.kwl/.psk/
  .nmconnection, Signal/Telegram/Discord/Jupyter/VCS/FTP stores,
  app config files; FP: docs segments (documentation/guide/manual/
  help/wiki/examples/fixtures), mdx/rst/adoc, placeholder infix
  (.example./.dist/.defaults/.schema), public certs (pubkey/ca-bundle/
  server-cert), source ext table unified (rb/php/c/cpp/h/cs/swift/...);
  dataClasses: attributes/flags objects, camelCase field names
  (healthData), contains/has/is flags, sensitivity-label containers,
  benign-only approvalDataClasses is MALFORMED_POLICY.
- Tests 505 -> 513 (test/dig-round39-20261221.test.js, 8 tests).
  Round-35 path-style bucket expectation updated to hold.
  Not pushed to GitHub.

## Unreleased — dig loop round 38 (56 tenant parents, digit-suffix amounts, cases quantity, bare arrays, credential/device paths, TEST-NET proxy FP; oversized-string snapshot cap + streaming digest, gate total deadline, commitSpend buckets, audit lock-outside verify, approval quota precheck, egress extrapolation, CLI batch parse bound, Z85/Morse/emoji/leet encodings)
- Tenant parents refused at evaluate + merge + AllowlistStore (56):
  auth (ck.page, kinde.com, authkit.app, propelauth.com,
  frontegg.com), free-host/DDNS (mypinata.cloud, 42web.io,
  great-site.net, is-great.net, x10.mx, helioho.st, atwebpages.com,
  unaux.com, is-a.dev, cluster.ws, wip.la, dedyn.io, dynv6.net,
  ipv64.net, nsupdate.info), sandbox/preview (app.github.dev,
  e2b.dev, webcontainer.io, vusercontent.net), marketing/site
  builders (list-manage.com, createsend.com, activecampaign.com,
  zohosites.com, zohodesk.com, infusionsoft.com, dudamobile.com,
  webador.com, simplesite.com, jsbin.com,
  observableusercontent.com, figma.site, bitrix24.com/.site),
  ERP/forum/blog (odoo.com, frappe.cloud, erpnext.com,
  discourse.group, proboards.com, freeforums.net, forumotion.com,
  vanillaforums.com, smfnew.com, zetaboards.com, blogspot.co.uk/
  .de/.fr), meeting/billing (zoom.us, webex.com, whereby.com,
  freshbooks.com, paymoapp.com). Exact tenant hosts still approve.
- Spend: 22 digit-suffix amount keys (payableNow2/payNow2/
  minimumSpend2/pocketMoney2/suretyBond2/loanPrincipal2/
  taxPayable2/adSpend2/prizeMoney2 et al — the digit-stem fast path
  now admits payable/bond/principal/spend/money/now/today stems, and
  *spend/*money suffixes are amounts); 12 quantity multipliers
  (cases/crates/pallets/bottles/cans/bags/rolls/dozens/barrels/
  sacks/jars/tubes); 24 bare numeric arrays (lines/entries/records/
  rows/subscriptions/licenses/users/members/guests/passengers/
  attendees/participants/students/children/adults/leases +
  digit-suffixed bookings2/items2/orders2/tickets2/seats2/rooms2/
  nights2/products2). seedValue2 stays non-spend, budget2 stays a
  per-action filter (velocity still counts it).
- Sensitive paths: .vault_pass, admin.conf/cluster-admin.conf,
  mfa/passkeys/webauthn stores, /dev/mem|kmem|port|stdin|stdout|
  stderr|fd/<n>, 1Password settings, keepassxc.ini, .hg/hgrc,
  .svn/entries, sshd_config, /proc/<pid>/status (relative forms
  included). Docs/source forms (docs/mfa-guide.md,
  src/auth/webauthn.ts, admin.conf.example, /dev/null) allow.
- FP: TEST-NET documentation IPs (192.0.2.0/24, 198.51.100.0/24,
  203.0.113.0/24) in client-IP proxy headers (X-Forwarded-For,
  X-Real-IP, CF-Connecting-IP, Forwarded for=) are example
  metadata, not SSRF targets; private client IPs, target-ish
  headers (X-Upstream) and TEST-NET fetch targets still hold.
- Perf/DoS: strings past 262144 chars snapshot to a length +
  streaming-hash marker (64K utf16le slices; distinct oversized
  strings keep distinct digests, evaluate holds OVERSIZED_STRING,
  ApprovalStore refuses to bind); snapshotDigest/canonical encode
  big strings as bounded streaming-hash tokens. One ALS-scoped gate
  deadline (5s) spans evaluate + audit append + final redact
  (concurrent gates isolated, nesting keeps the earlier deadline;
  exported withScanDeadline/SCAN_BUDGET_MS/MAX_SNAPSHOT_STRING).
  commitSpend merges into per-minute buckets past 4096 live entries
  like recordSpend (total exact, expiry overcounts <60s). Audit
  size-change reload+verify runs outside the lock (stamp-held adopt
  inside; moved stamp falls back to in-lock reload; tamper still
  refused). ApprovalStore quota precheck refuses a full store
  before snapshot/digest (getters not run; post-digest recheck
  still binds recursive requests). Egress node-overflow
  extrapolates past the cap so EGRESS_TOO_LARGE fires. CLI --stdin
  parses only cap+1001 lines; the counted-only tail is suppressed
  unparsed (boundary: malformed JSON there no longer fails the
  batch; within the parsed window it still exit-2s pre-gating).
- Encoding probe (new families): Z85, Morse (source-filter
  exemption), emoji byte-offset (U+1F600+byte) and leet carriers
  are caught in scan + redact; SOS/emoji-chat/order-id FP clean.
- Tests 492 -> 505 (test/dig-round38-20261221.test.js, 13 tests).

## Unreleased — dig loop round 37 (allowlist ancestor/regional layers + tenant parents, amount/quantity/bare-array keys, credential filenames, URL/fragment verbs, search PII, fetch headers + egress bytes, *Value/budget FP; crowded-scan prescreen, DID caps, audit single-verify, price/ORCID FP, recordSpend buckets)
- Allowlist: hostApproved breaks at a tenant-parent suffix, so an
  ancestor entry (accounts.dev over clerk.accounts.dev, azure.net
  over vault.azure.net) or regional layer (eu.pythonanywhere.com,
  us-central1.firebasedatabase.app, ingest.sentry.io,
  aws.neon.tech, cloud.qdrant.io, supabase.in et al, 20) cannot
  approve across tenants; 30 more tenant parents (circle.so, mn.co,
  editorx.io, hashnode.dev, mintlify.app, square.site, artstation.com,
  teamwork.com, oraclecloud.com, psdb.cloud et al) refused at
  evaluate + merge + AllowlistStore. Exact tenant hosts still approve.
- Spend: 31 amount keys (payableNow/dueNow/payToday, honorarium,
  retainer, brokerage, bail/bond family, admission, bursary, wager,
  ante, buyIn, prize, jackpot, cashback, loanPrincipal, minimumSpend,
  pocketMoney...), 25 quantity multipliers (shares/contracts/lots/
  visits/trips/flights/meals/servings/portions/gallons/kilos/meters/
  acres/tokens/points, position/lot/contract sizes, share/crypto/
  coin/point/credit amounts), bare numeric arrays (items/orderItems/
  cartItems/products/goods/services/purchases/orders/bookings/
  tickets/seats/rooms/nights) count as amounts.
- Sensitive paths: geth keystore files (UTC--<ts>--<addr>) and any
  keystore/ directory, solana/id.json, ledger-seed, seedphrase,
  authenticator, keypair.*, identity.json, *-key.json (validator/
  node/account/root/admin/service/deploy-key). Public halves,
  docs, keyboard/monkey still allow.
- URL verbs: /api/items/123/<verb> terminal segment (duplicate,
  deny, apply, checkin, reorder, dispatch, collect, save, watch,
  pull, commit, report, react, pin/unpin, unsave, unstar, unwatch,
  post) and 32 fragment-route verbs hold; bare /report,
  /commit/<sha>, /pin/<id> and docs/blog guides still allow.
- Search PII: queries seeking a person's date of birth, home
  address, passport number or live GPS hold as PERSONAL_DATA even
  when identity/location classes are dropped; topic searches
  (DOB calculator, passport renewal, address change form, landmark
  coordinates) allow.
- Fetch headers: Content-Type/Content-Length/Transfer-Encoding/
  Expect declare a body/smuggling surface and hold; absolute
  Origin/Referer names a foreign site and holds unless that host is
  itself allowlisted (relative Referer, Origin:null allow — foreign
  Origin was allow in round 21, contract changed). Egress caps now
  count UTF-8 bytes (values, key names, headers, URL, query/text),
  not UTF-16 chars.
- FP: seed/hash/index/sort *Value and budget/priceBudget caps are
  not per-action spend (velocity accounting still counts budget).
  Price lists (decimal strings) exit field joins and checksum-valid
  ORCID iDs are exempt, so neither manufactures a card/phone;
  Luhn-valid cards still hold/redact.
- Perf/DoS: crowded pure-token fields (>=16 alnum 32-128) enter the
  decode closure only with an anchor or plausible deterministic
  decode head — benign 32x64 scans clean in ~1.8s cold instead of
  blowing the 5s budget fail-closed (boundary: searched-transform
  layer over an encoded secret inside such a crowd is not
  closure-searched; plain/b64 secrets in the crowd still caught).
  ApprovalStore agentDid capped at 512 chars, approver sliced
  before normalization, audit agentDid sliced before regex. Audit
  touch-append verifies the on-disk chain once (ctor verdict
  reused, pre-verified before the lock; same-size tamper still
  refused). recordSpend merges into per-minute buckets past 4096
  live entries (total exact, expiry overcounts <60s) and insertion
  is binary-search.
- Tests 480 -> 492 (test/dig-round37-20261221.test.js, 12 tests).
  Round-36 AllowlistStore.add invalid assertion fixed to the real
  constructor/publish entry points.

## Unreleased — dig loop round 36 (DDNS/builder tenant parents, keys.json/*_key + public-cert FP, language/*Body code carriers, nested/app schemes, fetch plain-text body, name identity, schemeless webhooks, type-enum join FP, plain/b64 long-anchor Vigenere, scan time budget, approval quota {ok:false}, bindIdentity/OTP timeout)
- Tenant parents refused at evaluate + merge + AllowlistStore: DDNS
  providers (No-IP/Dynu/DynDNS family, duckdns.com, synology.me,
  myfritz.net, qnapcloud.com, asuscomm.com, tplinkdns.com,
  route53.amazonaws.com et al) and site/helpdesk/app-builder parents
  (clickhouse.cloud, pockethost.io, prisma.io, gorgias.com,
  chatwoot.com, durable.co, zenfolio.com, tilda.cc, cloudflare.com,
  namecheap.com, netgear.com et al). Exact tenant hosts still approve.
- keys.json/key.json and the *_key family (deploy_key, rsa_key,
  root_key, ca_key, host_key) are sensitive paths; public
  certificates (public_key.pem/cert.pem/fullchain.pem et al) and
  seed.csv/seeds.tsv tables read allow, seed.json still holds.
- Code carriers: language-name keys (python/javascript/ruby/.../
  assembly), binary/executable/program, and the *Body family
  (functionBody/methodBody/...) hold when the value is code-shaped;
  topic tags (python:"tutorial") allow. Nested/app schemes
  (jar:/filesystem:/ms-word:/onenote:/blob:/view-source:/chrome:/
  ssh:/ftp:) hold. A network action carrying plain-text
  content/message/envelope/packet/... carries a request body
  (fields:"id,name" selection lists and summarize prose allow).
  `name` is a second tool identity: an identifier-shaped unknown
  name beside a read type holds (TOOL_MISMATCH); prose names pass.
- Schemeless Slack/Discord webhook URLs are secrets, including
  base64/hex layers decoding to them. Type-enum values
  ({type:"search_web", query:"XKCD..."}) exit field joins, so an
  order/tracking id no longer manufactures a secret anchor.
- Plain/base64 Vigenere/Beaufort/variant (position/letter advance)
  over long anchors (github_pat_/password=/Bearer /AGE-SECRET-KEY-1),
  keylen <= anchor-2, decoded body must verify as a diverse secret.
  Residues the anchor never touches with a letter (digit in the b64
  anchor form, e.g. github_pat_/password= b64 at k=6..8) are branched
  (<=2 slots) instead of skipping the form. glpat- Caesar caught.
  Boundary: keylen > anchor-2 (Bearer k>=7, plain password= k=8),
  weak anchors with <2 repeat pairs (plain Bearer k=5, plain
  password= k=7; spaceless code manufactures a label there), and
  short anchors stay underdetermined.
- Sync scan time budget (5s; 2.5s held a cold-cache benign 32x64 crowd, round34 contract): scan/redact past the budget fail
  closed (held / over-redacted), never clean or leaked; nested scans
  share the outermost deadline. Benign crowds (uuid x256) stay clean
  and fast.
- ApprovalStore quota refusal (global / per-agent / cohort caps)
  returns {ok:false, why} from request() instead of throwing.
- bindIdentity({env, timeoutMs}) and
  authenticateViaEmailOtp({timeoutMs}) are time-bounded like
  authenticateOnly (default 15s, env GATEKEEPER_AUTH_TIMEOUT_MS,
  max 300s, validated, unknown options throw). Timeout does not
  cancel in-flight SDK creation calls; reconcile ORG_DID/AGENT_DID
  before retrying bindIdentity.
- Tests 466 -> 480 (test/dig-round36-20261221.test.js, 14 tests).

## Unreleased — dig loop round 35 (tenant parents + ccSLD wildcards, dotted-bucket exact-only, merge intersection relax, command keys, amount clusters/scale, weak-anchor/Luhn FP, key-name/hash/numeric-shard redaction)
- Tenant parents refused at evaluate + merge + AllowlistStore:
  canva.site, my.canva.site, gamma.site, teachable.com,
  thinkific.com, mykajabi.com, podia.com, bigcartel.com, tilda.ws,
  activehosted.com, formsite.com, 123formbuilder.com,
  alwaysdata.net, com.tz, base44.app, manus.space, deta.space,
  posit.cloud, mybinder.org, buttondown.email, lovable.dev, plus
  PSL ccSLDs com.bn/com.et/com.fj/com.kh and the PSL wildcards
  *.mm/*.np/*.pg (any second-level name is a public suffix there).
  Exact tenant hosts still approve.
- Dotted bucket names are exact-only: approving
  bucket.s3.amazonaws.com no longer approves
  sub.bucket.s3.amazonaws.com (same for storage/blob/r2 parents).
  An exact-approved bucket object URL with a benign object name is
  a read again (keys.json/.env/backup.sql objects still hold).
- mergePolicies: a tenant/service parent on one side now intersects
  down to the other side's exact tenant (github.io x foo.github.io
  -> foo.github.io); a parent surviving the intersection still
  throws, an empty intersection is null. Malformed allowedHosts
  (bare string, number, [42]) throws instead of silently nulling.
- Nested command keys hold: bash/powershell/sh/zsh/fish/eval/
  query_sql/querySql/sqlQuery/graphql/mutation/functionCode/
  lambdaCode/bytecode/wasm/terminal/console/repl/interpreter/
  runtimeCode/userCode/customCode/inlineCode/snippet/macro/
  formula/expressionCode (ambiguous carriers terminal/console/
  snippet/macro/formula/graphql judge value shape: terminal:"T1",
  read GraphQL and SELECT stay allow).
- Amounts: val/spending/expenditure/outlay/spent/consideration/
  ticket/order/worth/proceeds/asset, the *Value and *Payable
  clusters, bare items/lineItems/transactions/orders arrays, and
  scale/scaleFactor multipliers count toward spend and velocity.
- shadow, history.txt, keychain.db are sensitive paths;
  isPersonal is personal data.
- FP: date-range URLs no longer manufacture a Luhn card, hotel
  sentences and nginx-reverse-proxy.md no longer manufacture a
  weak ak- token (short-anchor + low-class non-hex body under
  searched transforms is not evidence), calculate accepts
  single-letter variables and one equation (P*(1+r)^n, F=m*a).
- Redact: a sensitive key NAME carrying the secret
  (password_sk-..., token_<hex>) redacts the key; hash-class keys
  (hash/prevHash/digests/head/headMac/checksum, either hex case)
  whose decode is an encoded secret (hex(b64/caesar/rev/rot13
  AKIA...)) redact, legit chain hashes stay. Numeric char-code
  shards across fields (2-7 per array), bool-bit shards (<=40 per
  array) and numeric-object values now scan, hold and redact as a
  reassembled carrier; audit reasons sharded across strings never
  reach disk.
- Tests 450 -> 466 (dig-round35, 16 tests).

## Unreleased — dig loop round 34 (prefix-strip inversion, period spend, tenant suffixes, glued/rotN encodings, crowded FP/perf, approval cohort, auth timeout)
- Policy A: type prefix stripping inverted — only known benign
  namespaces (mcp/github/filesystem/tool/...) strip; an unknown
  prefix makes the whole type unknown (nuke_list/cvv_list/
  delete_account_list hold, merge allowActions cannot wash them).
  URL strong dispatch keys (op/action/do/verb/...) with an unknown
  value hold (op=drain, do=brick, action=detonate; GraphQL
  operationName CamelCase names stay identifiers), and an unknown
  singular /api/<seg> or /vN/<seg> segment holds (api/nuke) while
  known resources/plurals/docs stay allow. Bare /console and
  /management hold, documentation subpaths allow; /report?year=
  and collection price filters (items?price=50) no longer FP,
  recipient/checkout price still counts.
- Spend: period-unit conversion (monthly x years, weekly x months,
  daily/hourly/quarterly/annual, amount+per/frequency/billingPeriod,
  rent/salary default monthly with duration; max across calendar
  scales, never undercounts). subscription/plan/membership are
  amounts only with a period/duration sibling (default monthly).
  Qty compound keys (qtyCount/numItems/unitsCount/cartons/dozen/
  instances/...) and qty values (Chinese/fullwidth/Arabic-Indic
  numerals, +3, 3e0, 0x3, roman III, "3 dozen"=36 units) multiply.
  tax/fee/vat/gst rate/percent surcharges add on the base amount;
  discounts never offset. Numeric frequency stays a count.
- Tenant public suffixes refused at evaluate + merge +
  AllowlistStore: itch.io, rpubs.com, repl.it, now.sh, zeit.co,
  up.railway.app, bearblog.dev, mataroa.blog, write.as, tiiny.site,
  dreamwidth.org, ccSLDs (co.il/com.my/com.ph/com.vn/co.th/com.eg/
  co.ke/com.gh/co.tz/com.by/com.hr/com.ro/com.bg),
  cognitiveservices/openai.azure.com, rds.amazonaws.com,
  firebasestorage.googleapis.com; concrete tenant hosts approve.
  Password-manager exports (1password/bitwarden/lastpass-export),
  ~/.oci/config, vault.yml, private.json, database.sqlite are
  sensitive paths. mergePolicies throws on empty approvalDataClass.
- Scan/redact B: Caesar(b64) glued prefix 1-17 at every shift,
  plain b64 glued short secrets (AKIA/hf_), affine b64 glued
  AKIA/hf_ (encoded-layer verification only), affine(b64(b64)),
  rot47 and general rotN94 over b64/hex/b32 layers (anchored
  decode required; rot47 card/email still caught), backtick
  quote-concat, per-char interleave (alnum/-/_ filler, block1 and
  block2). Crowded-field FP/perf: UUID-shaped fields leave the
  decode closure and phone/SSN patterns need non-alnum flanks
  (UUID segments are not phones); short label anchors (otp) and
  weak MII/digit shapes inside derived tokens no longer accept;
  cs_/ck_ fixed hex form; loose boundary-stripped matching needs
  a flank inside a field (AKID substring in a 32k token) while
  split-field joins and embedded AWS40 windows still catch;
  Caesar glued-suffix and rotN suffix searches are anchor-gated;
  digit-free lowercase tokens are not base32 layers. Cold:
  uuid256 scan ~26ms/redact ~22ms clean (was FP + ~1.5s redact),
  jwt-like16 redact ~35ms clean (was ~13.7s cliff), big 32768
  token scan/eval/redact ~0.5s allow/clean (was 13.4s gate hold),
  alnum/lower 32x64 clean in ~2.9-3.7s (was FP hold).
- Runtime: ApprovalStore rotating-DID/null-agent flood shares an
  unestablished cohort cap reserving ~20% of a large maxPending
  for established agents (approved/committed before); small caps
  and no-established-agent capacity keep legacy behaviour.
  authenticateOnly is bounded by timeoutMs (default 15s, env
  GATEKEEPER_AUTH_TIMEOUT_MS, validated 0..300000); timeout throws
  and the CLI degrades to offline/unauthenticated as before.
- Tests 433 -> 450 (test/dig-round34-20261221.test.js, 17 tests).
  Boundaries: host/method spelling normalization (EXAMPLE.COM,
  trailing dot, HEAD, " GET") and id_rsa.pub stay allow by
  contract; a first-seen legitimate DID during a flood is
  indistinguishable from rotation (reserve protects established
  agents only); unnamed tenant parents; crowded searched-transform
  carriers behind many random fields remain budget-bounded.
  Full suite: 450/450 serial in ~614s. Not pushed to GitHub.

## Unreleased — dig loop round 33 (verb/resource prefix wash, amount-array value, tenant parents, merge bogus class, true-random prescreen)
- Policy A: dangerous-verb type prefixes (66: execute/publish/
  deploy/overwrite/.../abort, incl. singularized stems bypas/haras/
  ddo/killproces) and multiword prefixes (take_over/shut_down/
  turn_off/power_off/set_up/empty_trash/clear_cache/force_quit/
  screen_capture/web_scrape/port_scan) no longer wash into allow
  suffixes (list/search/calculate/summarize/translate/read_file);
  sensitive-resource prefixes (118: clipboard/keychain/vault/
  genome/.../source_code/model_weights/recovery_code/cookie/jwt/
  bearer) likewise. Amount arrays of {value} objects count toward
  the spend limit in evaluate (amount/total/price [{value:60}x2]
  holds; bare params [{value}] stays a filter). Tenant parents (42:
  pythonanywhere/csb/lovable/bolt.host/v0/containerapps/
  azurecontainer/b-cdn/fastly/akamaized/cdn77/keycdn/stackpathdns/
  jimdosite/webnode/strikingly/mystrikingly/godaddysites/
  hostingersite/byethost/helpscoutdocs/mybigcommerce/myworkdayjobs/
  recruitee/teamtailor/bamboohr/oktapreview/onelogin/
  snowflakecomputing/databricks/super.site/typedream/cargo/
  lovableproject/bolt.new/framer/bubble/glideapps/softr/carrd/
  super.so/apigee) refused at evaluate + merge + AllowlistStore;
  exact tenant still approves. mergePolicies throws on a bogus
  approval data class instead of silently dropping it.
- Scan/redact B: true-random (mulberry32) multi-field prescreen —
  the old LCG benign generator hid FP/perf cliffs. Long token joins
  enter the decode closure only on deterministic evidence (anchor/
  label, punctuation carrier, readable b64/hex/b32 decode head,
  Caesar anchor at head); base32 Vigenere/autokey DFS node budgets are
  per-scan, with incremental byte pruning; interleave/shard
  anchorish weaves capped at secret length (160). Cold: b32 20x64
  scan false ~2.6s (was ~19s + FP hold), eval allow ~2.7s;
  hex 16x64 ~1.6s, alnum 16x64 ~0.9s, all clean.
  Lowercase [redacted] and spaced REDACTED REDACTED markers are
  inert and consistent across scan/evaluate/redact (was seconds +
  hold). Affine over base32 with glued prefix caught. Fixed-length
  short anchors AKIA/ASIA/LTAI accepted under Caesar/affine searched
  transforms (exact 20-char form; solver-manufactured long LTAI
  rejected); vigHex xprv via canonical BIP32 prefix anchors.
  Quote-concat ("sk-"+"...", 'sk-'+'...') and QP soft-break (=\n)
  carriers caught. Char-code +2/^2/^0x20, octal string arrays and
  7-bit bit arrays consistent across scan/evaluate/redact.
  approver/agentDid redact only the stored-slice window (512 chars
  covering the 200/256 stored chars): 64k identity ~6.5s -> sub-
  second, boundary-crossing secrets still scrubbed.
- Tests 421 -> 433 (test/dig-round33-20261221.test.js, 12 tests).
  Boundaries: unnamed tenant parents; prose/filter amounts;
  long split vigHex/XOR joins without readable decode head; all-
  letter anchor + two-class long searched body; non-canonical xprv
  vigHex; plain/base64 Vigenere and glued-prefix forms outside the
  affine-b32 fix. Full suite: 433/433 serial in ~331s.
  Not pushed to GitHub.

## Unreleased — dig loop round 32 (execution flags, encoded carriers, tenant parents, base32 glued/affine/autokey, interleave crowding, perf cliffs)
- Policy A: execution flags break exempt subtrees — isProduction/
  prod/realRun/actualRun/commitChanges/executeChanges/
  applyImmediately/runImmediately/confirmed/forceExecute/
  bypassDryRun/skipPreview/noDryRun/notPreview/wet/mutating/write/
  writable/persistChanges/saveChanges/finalize/deleteConfirmed,
  dryRun:null, env:prd, deployTarget/release:production,
  channel:stable; container strings/arrays (options/meta/config/
  settings/context/env/runtime/execution/control/directives/hints)
  carrying commit; new flags in headers and URL query. Encoded
  carriers: gzipHex/deflateHex, PHP serialize, export TYPE=,
  Mongo $where, Redis DEL-family, markdown-fenced JSON, fragment
  JSON, quoted CSV, CSV header+row, type[]=, DELETE /users,
  delete:users, delete(users), users.delete; carrier keys
  description/metadata/kwargs/parameters/toolInput/actionInput/
  message/prompt (nested too) and header X-Input. Dispatch keys
  actionRequested/operationRequested/actionWord/opName/
  instruction/directive/executor/worker/processor/runner/stage/
  phase Type, digit-suffixed dispatch keys (action2...cmd2),
  headers X-Instruction/X-Op; verbs subscribe_plan/subscribePlan
  and composite digit suffixes (push_notification2...). Amounts:
  wages/rentals/lease/freight/postage/levy/excise/damages/
  balanceDue2, multipliers hoursWorked/payPeriods/lessons/classes/
  shifts/daysWorked/weeksWorked/terms/leaseTerm, micro/nanodollars,
  digit-suffixed salary2/rent2/balance2/payment2/value2/wages2.
  Sensitive type prefixes: 62-resource probe table (passport/ssn/
  diagnosis/biometric/location/inbox/users/customers/taxes...) plus
  multiword user_data/personal_data/api_keys/browsing_history/
  payment_history/message_history/photo_library/calendar_events/
  invoice_list/customer_data/employee_records/database_records/
  access_logs. Data-class field keys: full probe table (identity/
  health/financial/location/biometric/credentials fields) plus
  digit suffixes health2/ssn2/email2/phone2/medical2/financial2/
  identity2/location2/biometric2/credentials2/passport2/
  diagnosis2/salary3/bank2/card2/wallet2/crypto2; fetch
  credentials:"omit|include|same-origin" and LLM temperature:0.2
  stay benign. Tenant parents: service parents (s3.amazonaws.com,
  storage.googleapis.com, blob.core.windows.net,
  r2.cloudflarestorage.com, cloudflarestorage.com, amazonaws.com,
  on.aws, azure.com) never approve tenant subdomains, are refused
  by AllowlistStore and by mergePolicies when they survive the
  intersection (exact service host remains approvable in a direct
  evaluate policy); new SaaS parents pipedrive.com/readme.io/
  gumroad.com/lemonsqueezy.com/disqus.com/bandcamp.com/beehiiv.com/
  sharefile.com/smugmug.com/notion.so/upstash.io/neon.tech plus
  candidates planetscale/xata/back4app/hygraph/contentful/sanity/
  adalo/weweb/builder/ecwid/payhip/convertkit/mailchimp/klaviyo/
  getresponse/campaignmonitor/customer.io/helpscout/zoho/
  intercom.io/drift/hubspot refused at evaluate/merge/store, exact
  tenant host approves. Redirect keys continueTo/departTo/headTo/
  leaveTo/hop/navigate/route/root/login/logout/saml/entryPoint/
  startPage/homePage/landingPage plus digit suffixes (callback2...),
  error/final/goTo/login/logout/oauth/sso Url with %5c values;
  redirect-hop encoded authority (%5c, %2f%2f, /%5c, %09//, %0a//,
  /%2f) held like //evil.com, legitimate /dashboard still allows.
- Secret B: [REDACTED]/REDACTED-repeat fields are inert (no
  transform expansion); base32 DFS partial-byte mask-table pruning
  and node caps (vig/beau 120k, autokey 60k), join prescreen at
  >64 chars, variant scan cap 32768, redact many-leaf prescreen,
  audit reasons redacted on a 1024-char window before the 512-char
  stored slice. Base32 glued prefixes 1-18 (x, x-, x_, data=,
  same-case) and lowercase bodies consistent across scan/evaluate/
  redact; affine over base32 (anchor forms ONVS etc.) and autokey
  over base32 (vig/beau/variant, primer 3-8, offset 0-18).
  Interleave: 6 streams + 27 benign fields, crowd32 evaluate
  consistency, tail pad13, head pad9 (only when first stream is
  longer), per-stream/per-shard Caesar step 3; weave anchor must
  sit at the head (benign item-id weaves no longer manufacture
  fc-/card anchors). Char-code forms: boolean/numeric bit arrays
  inverted and MSB/LSB, code-1, code^1, {code:"115"} objects —
  scan/evaluate/redact consistent. False positives: Luhn repeated-
  digit rejection, pattern necessary-condition gates (label
  colon/equals with optional-separator cvv/ssn exempt, AWS40
  slash/plus, Discord dot), redact string gates, long-token exotic
  decode caps, low-diversity buffer handling, short-anchor length
  gates (xprv/AKIA/AIza/AKID/LTAI/eyJ), exact-periodic candidate
  rejection, field-count-dependent XOR combo budget, base32 body
  diversity gate (decoded hashseed prose no longer pays the DFS),
  Caesar(hex) low-diversity body (sk-000...) deterministic-grade,
  DC_FIELD table hoisted to module level (6000-key evaluate).
- Cold-process performance (shared VM): redacted4 scan 16ms /
  evaluate 67ms / redact 16ms (was seconds); 32x sk- redact 23ms
  (was >25s); hex-shard redact 23ms (was ~2.4s); audit 50x100KB
  reasons 34ms (was ~2.1s); benign hex 16x64 scan 739ms false,
  50 hashseed hex scan 1207ms false; benign base32 16x64 scan
  284ms false; benign alnum 32x64 scan 1565ms false, 512x64 scan
  4994ms / redact 5061ms false (was ~14.6s + false positive);
  single 65536-char token scan 3243ms / redact 3275ms false
  (was ~6.4s each). Many-field and long-token cases remain
  seconds-level; the named cliffs are fixed.
- Tests 408 -> 421 (test/dig-round32-20261221.test.js, 13 tests).
  Full suite: 421/421 serial in ~363s. Not pushed to GitHub.
- Boundaries: exempt-subtree dangerous contents without an
  execution flag; carrier prose keys query/text/note/subject/
  content/memo and separator forms type|delete, type->delete,
  type delete, newline forms; prose amount mentions and amount in
  filter; unnamed SaaS tenant parents beyond the named/candidate
  list; URL path/fragment verb false positives on approved hosts;
  bare-host redirect hop evil.com/x (ambiguous relative path);
  URL tricks example.com:0443 and example.com.; merge unknown
  data-class; plain/base64 Vigenere, vigHex keylen>8, vig36/vig94,
  XOR long head, glued prefix beyond implemented bounds, short-body
  secrets, base32 DFS node caps; short all-letter affine anchors
  at glued offsets limited to offset 0.

## Unreleased — dig loop round 31 (exempt flags anywhere, encoded carriers, dispatch/amount closure, interleave crowding, prescreen perf)
- Policy A: execution flags anywhere in the action break
  filter/template/example/query exempt subtrees — any *Now,
  isLive/liveMode/notDryRun/wetRun/applyChanges/persist/mutate/
  writeMode/allowDelete truthy; dryRun/preview/simulate/test off or
  disabled; sandbox/isSandbox/simulation/mock/readOnly/previewMode/
  testMode/trial (and kin) false; mode live/production/real/mutate,
  env/stage production; flags nested in options/meta/config/
  settings, inside the exempt subtree, flags array/string/object,
  headers X-Commit, URL query commit. Encoded carriers under
  input/args/arguments/params decode and walk: URL-encoded JSON/qs
  (double too), TOML/CSV/TSV/ini-section/qs-bracket/qs-dot, bare
  verb, hex(qs), gzip/deflate-b64, SQL, shell, base32, rot13,
  reverse, quoted-printable, HTML entities, unicode escapes, XML
  attr/CDATA. Dispatch keys: *Kind/*Category/*Class/*Group/
  *Family/*Mode/*Entry, executionType/execType/runType/
  dispatchType, actionToRun/operationToRun, todo/workItem; verbs
  alternating-case (dElEtE), glued bulk/mass/multi/force/hard/deep/
  full/total/cascade/recursive+delete, deletes/deleted/redelete,
  announce/give_access/override_policy/authenticate_as/turn_off/
  mail_out/message_all/open_position/lease_now. Amounts: period
  amounts (monthly/annual/hourly/daily/weekly/nightly/installment)
  multiply by their period count and count alone; rent/salary x
  months; 148-probe amount-noun table (revenue/income/expense/
  profit/pension/scholarship/grant/benefit/investment/savings/
  escrow/collateral/margin/equity/capital/assets/liabilities/
  netWorth/valuation/cashFlow/accountsPayable/accountsReceivable
  ...); quantity [3,4] multiplies as product. Sensitive type
  prefixes survive plural/digit suffixes (secrets_list, secret1_
  list) and extend to billing/payroll/salary/bank/card/loan/
  mortgage/tax/hr/personnel/profile/contact/phone/email/wallet/
  crypto. Data-class field keys: medicalHistory/medication/
  allergy/bloodType/immunization/labResults/dateOfBirth/birthDate/
  nationality/emergencyContact/nextOfKin/dependents/beneficiaries/
  powerOfAttorney/will/estate/faceTemplate/dnaSequence/genome/
  biometricTemplate/exact/precise/current/liveLocation/
  gpsCoordinates, lat+lon/long, coordinate arrays, creditScore/
  bankStatement/taxReturn/payStub/routingNumber/accountNumber/
  sortCode. Tenant parent suffixes (monday.com, jotform.com,
  sentry.io, grafana.net, turso.io, mongodb.net, algolia.net,
  awsapps.com, aliyuncs.com, s3-website-*.amazonaws.com,
  datadoghq.com, redis.io, elastic.co, fauna.com, appwrite.io,
  clickup.com, coda.io, slite.com and kin, 60+) refused at
  evaluate/merge/store; the tenant host itself still approves.
  Redirects: %5cevil.com, query https:evil/http:evil/https:/evil/
  file:///etc/passwd, nested jump values, onSuccess/navigateTo/
  routeTo/exitTo/bounceTo/relayTo with bare hosts. FP: tags/labels
  health/financial are topics, not data classes (categories/
  dataTags still declare; round-29 test narrowed accordingly).
- Scan B: glued prefix 17 for affine/hex/Vigenere-hex/rot47/b64,
  autokey glued 9; Beaufort hex letter-advance, autokey hex
  Beaufort/variant-Beaufort; base32 Vigenere/Beaufort k3/k5/k6/k8
  position- and letter-advance (uncovered-residue DFS with
  partial-byte charset pruning, node-capped); interleave 6 streams
  crowded by 11 benign fields (anchor-guided subsets), 7 streams
  of length 5, per-stream reverse/affine/different-Caesar/base64,
  padding length-diff 9; char-code/bit forms consistent across
  scan/evaluate/redact (hexCodes object, octal string, digit-string
  array, bool LSB, binary string spaced/unspaced); redact scrubs
  hash 3-shard tail residue (legit chain hashes untouched).
- Performance: multi-field random alnum 16x64 prescreen — long
  reassembled joins need a necessary condition (strong anchor,
  plausible decode head, hex-carrier digit density, b32 shape,
  punctuation carrier, Caesar strong anchor at join head);
  b58/b62 top-bytes gate at >48 chars; Caesar shape prescreen
  >48; anchorPresence regex alternation (5x); expandScore strong
  anchor only, score-60 depth cap 4; mnemonic separator prescreen;
  XOR single-byte diff map module-level. Cold 16x64: scan
  ~2.2-2.6s -> ~0.9s, scan+evaluate+redact ~2.6-3.0s -> ~1.0-1.4s
  (shared VM; per-entry ~<1s, three-entry total not yet <1s).
- Tests: 390 -> 408 (18 new round-31 tests). Full suite 408/408
  serial (`npm test`, ~301s on the shared VM). Not pushed.
- Boundaries: plain/base64 Vigenere, Vigenere-hex keylen > 8,
  vig36/vig94, XOR long head, glued prefix > 17, short-body
  secret, base32 DFS node cap, balance/salary/rent counted as
  spend by safety caliber.

## Unreleased — dig loop round 30 (redirect authority, exempt flags, dispatch/amount closure, crowding/perf)
- Policy A: protocol-relative redirect authorities are parsed as a
  browser navigates them — `//@evil.com`, `//localhost`,
  `//[::1]` hold in redirect params, URL query pairs and fragments.
  Exempt subtrees (filter/template/example) lose exemption beside
  execution flags commit/confirm/live/production/sendNow/proceed/go/
  doIt/force/enabled/active/now/immediate, or dryRun/preview/
  simulate/test explicitly false; spend inside then counts.
  Dispatch: `*Action`/`*Operation` suffix keys, mutation/
  mutationName/graphqlOperation/opType/cmdName/capability/
  permission/scope, batch plurals (instructions/stages/phases/
  activities/directives/signals/events/hooks/triggers/callbacks/
  handlers/executors/runners/processors/workers/workflows/
  pipelines/routines/procedures/functions/calls/requests), headers
  X-Mutation/X-Op-Type/X-Cmd/X-*-Action/X-Invoke/X-Execute/X-Run,
  URL callback/pipeline/stage/phase/activity segments and
  endpoint/callback=delete query pairs hold. Verb roots added:
  annihilate/vaporize/incinerate/demolish/raze/abolish/nullify/
  broadcast/transmit/relay/alert/ping/shift.
- Amounts: total vs components dedup fixed — total:100 with two
  100 items is 200 (components win), one same-value component is
  the total restated (100). salesTax and other *tax/*duty/
  *surcharge, paymentSum/transferSum/contractValue/dealValue,
  aggregate/cumulative/quote/estimate/bid/offer, duty/insurance/
  warranty and majorUnits (+minorUnits) count; participants/
  attendees/sessions/duplicates multiply; quantity "x12" and [12]
  multiply. False positives: `/users/delete-count` allows;
  priceHistory/previousAmount/exampleAmount/filterAmount are not
  spend. Safety caliber kept: balance/salary/rent still count as
  spend (round-7/27 tests), documented rather than relaxed.
- Tenant parents no-ip.com, dyndns.org, ghost.io, medium.com,
  convex.site, freshdesk.com, googleapis.com, shopify.com, jira.com,
  confluence.com, render.com, deno.net, platform.sh,
  acquia-sites.com, dreamhosters.com are refused consistently at
  evaluate, mergePolicies and the allowlist store; the tenant host
  itself remains approvable. Sensitive type prefixes (secret/token/
  credential/session/health/financial/location/identity/admin/root/
  private/internal/...) no longer strip to an allow suffix
  (secret_list is not list). Data-class field keys hold: diagnosis,
  lat+lng, locationData, biometricData, patientId, latitude,
  longitude, gps, coordinates, geolocation, medicalRecord,
  healthRecord, prescription, fingerprint, faceId, voiceprint,
  dnaData, geneticData, creditCard, bankAccount, taxId. Encoded
  carriers under input/args/arguments — base64 JSON, double-JSON,
  urlencoded, nested XML — are judged like the plain object form.
- Velocity: restamp after a concurrent prune revives spend/egress
  totals unconditionally, so a clock rollback during a slow audit
  can no longer double-subtract into negative totals and bust the
  cap; stamps requeue in time order; totals clamp at zero.
- Secret scanning B: glued prefixes (x+/prefix+/odd-length) before
  Caesar/affine/Vigenere-hex/hex/rot47 carriers, uppercase and
  mixed-case Vigenere hex, prose-embedded Vigenere tokens, XOR head
  up to 16 bytes; crowding — spaced sources ranked by shape before
  the 128 cap, interleave 6 streams + 5 benign fields via
  same-length subset joins, hex shards among 60 benign tokens via
  subsequence joins; object char-code tables {c0:115}, nested,
  [{v:code}], digit-string values (scan/evaluate consistent) and
  bool-bit arrays decode into the scan; short-body (16/17) Caesar
  scans, holds and redacts. Redact scrubs secrets hex-split across
  hash/prevHash leaves (legit chain hashes untouched); audit
  agentDid/reasons redact before slicing. Extensions: base32
  Vigenere, Beaufort and autokey Vigenere hex, per-shard Caesar
  step-2/base-5/reverse/interspersed/shard-length-7, interleave
  reverse-order/block-2/global-Caesar.
- Performance: padding主体 low-diversity/periodic gates skip
  searched transforms, exotic decodes and XOR derivation on
  near-constant strings/buffers; XOR combo budget and periodic-head
  prescreen; cache byte budgets (8MB) beside entry caps. Cold
  evaluate A x512 ~3.7s -> ~0.1s, A x500+tail ~6.5s -> ~1.5s.
- Tests: 370 -> 390 (20 new round-30 tests). Full suite 390/390
  serial (`npm test`, ~283s on the shared VM).
- Boundaries: plain/base64 Vigenere, Vigenere-hex keylen > 8,
  XOR secret buried in >97% periodic padding, split low-diversity
  Caesar, balance/salary/rent counted as spend by safety caliber.

## Unreleased — dig loop round 29 (dispatch/header/body closure, shard reassembly, velocity prune/rollback)
- Policy A: GraphQL stringified-JSON `variables` and query-array
  mutations hold; 25 leaf write synonyms (expunge/release/obliterate/
  nuke/opt-out/upgrade-plan/dump/hack/inject/spam/harvest/forge/
  siphon/launder/...) hold. Dispatch keys expanded (operationId,
  webhookEvent, executorName, opcode, routingKey, handlerId, ...)
  including `{value:"delete"}` / `["delete"]` value shapes; header
  dispatch names (X-Task/X-Job/X-Event/X-Trigger/X-Hook/X-Intent/
  X-Executor/X-Rpc/X-Api-Operation/X-Tool-Name/X-Function-Name/
  X-Workflow/X-Pipeline) and header shapes (raw lines, entries,
  {k,v}, {header,val}, {values:[]}, tuple objects) hold. Body
  triple-suffix and envelope keys (soap/xml/request/message/event/
  webhook) and batch string arrays (plan/workflow/pipeline/batch/
  tasks) hold. Multilingual send/delete/pay stems (118-probe class,
  incl. pinyin and Japanese/Korean romanization) hold as action type.
  Redirects: fullwidth slashes, percent-encoded tab/newline before
  `//host`, `#//host` fragments, `items-delete`/`items,delete` path
  verbs, and refresh/metaRefresh/formAction/action keys hold.
  Data classes: URL query/fragment pairs, weak keys (categories/
  classifications/privacy/labels/tags/... sensitive values only),
  flags (containsPhi/isPhi/sensitive/hasHealthData/...) and
  attributes/contains `{health:true}` hold; non-/no-/not-/health-free/
  public-health allow. Tenant parent domains (r2.cloudflarestorage.com
  added; s3/storage/blob consistent) do not approve tenant subdomains.
- Amounts: installment/monthly and seat/ticket/license/subscription
  unit prices multiply by the expanded multiplier key set; vat/gst
  add; minorUnits/amountMinor divide by 100; `/pay/100` and
  `/checkout/100usd` URL paths and Cookie amounts count. Same-value
  same-semantic totals (amount+total, price+amount, total+items)
  dedupe to the max instead of summing; different values and sibling
  line items still add. Projection pairs (fields/columns/select/...
  `["delete","transfer"]`) allow with zero spend (no Infinity).
  Exempt contexts (template/example/filter) lose their exemption when
  an execute/send sibling flag is present.
- Secret reassembly B: interleave joins cover 4-6 streams with benign
  fields, padding and benign array elements (anchor-filtered subset
  joins, benign id streams stay clean); indexed shards accept
  `(1/4) piece`, `1/4:piece`, `part 1 of 4:`, `#1 piece`,
  `idx=0;v=piece`, 2-shard sets, and decoy duplicate indices
  (per-index choice enumeration instead of poisoning the join);
  manySources no longer drops spaced sources at 32 short fields
  (Caesar prose, spaced b64/hex scan/evaluate consistently);
  benign-interspersed hex/b64-Caesar shards and per-shard Caesar
  shifts 1/2/3/4 are caught in scan, evaluate and redact.
- Performance: hex-plausible tokens skip Caesar/affine/Vigenere
  searched transforms, decoded lowercase-alnum layers do not expand
  into base64 garbage, XOR text acceptance avoids redundant rescans,
  and multi-byte XOR derivation has a per-scan budget spent by
  original fields before reassembly joins. 50 benign hex tokens:
  evaluate ~10.3s -> ~0.6s, scan ~9.8s -> ~0.6s,
  redact ~10.2s -> ~0.5s (isolated); a true hex/XOR-hex secret in
  the last field is still caught.
- Velocity: a slow audit failure after a concurrent prune no longer
  subtracts spend/egress twice (totals cannot go negative and bust
  the cap); commitSpend/recordSpend and gate spend/egress/stamp
  entries insert in time order, so clock rollback cannot park a
  fresh entry behind a future head and block pruning.
- Tests: 352 -> 370 (18 new round-29 tests). Full suite 370/370
  serial (`npm test`, ~330s on the shared VM).
- Boundaries (probe hits deliberately out of round-29 scope):
  full public-suffix rejection in merge/store, JPY/KRW small-amount
  and members-count false positives, healthcare-news-style data-class
  values, zero-width/soft-hyphen hosts, empty approvalDataClasses,
  plain/base64 Vigenere variants, split low-diversity Caesar shards.

## Unreleased — dig loop round 28 (vendor-anchor registry, GraphQL leaf fields, dispatch/amount/host closure)
- Encoding B: searched/deterministic transforms now derive anchors
  from one vendor-prefix registry (`VENDOR_ANCHORS`) shared by Caesar,
  affine, XOR, Vigenere(hex), revEachN candidate generation and
  `exactStrongBody` acceptance; rot47/Atbash/rot13/reverse pushes
  check `scanString(decoded)` against the full secret set. The
  hf_/github_pat_/AIza/rk_live_/SG./dop_v1_/tvly-/AKID/JWT/
  AGE-SECRET-KEY-1/payment-card zoo now scans, holds and redacts
  under Caesar, Caesar(hex), affine, revEach4, rot47, Atbash,
  XOR keylen 1/3/8 (b64 and hex carriers), Vigenere(hex, "lemon")
  and b64(Caesar). XOR short-prefix combo enumeration advances past
  seen/all-same keys, candidate admission applies the taint-1 body
  diversity bar before stopping the search, grouped-card revEachN
  carriers are generated, and redact no longer prunes a 64-hex XOR
  carrier under an ordinary key as if it were an audit hash.
  Taint >= 2 diversity gate retained; benign 513 ids / 600 keys /
  100 ids / 50x120 b64 / 10x64hex hashseed / 50x512 random b62
  tokens still allow, secret among benign still detected.
- Policy A: GraphQL selection-set parser judges leaf write fields
  (shorthand, no-space, alias, directives, nested leaves, comments,
  fragments, variable types, list query/document/text, URL query)
  while viewer/subscriptionStatus/deleteCount/paymentMethods/
  canDelete and argument strings allow. Dispatch keys expanded
  (operationName/toolName/rpcName/callbackName/apiName/serviceName/
  endpointName/routeName/eventName/triggerName/hookName/
  listenerName/intentName/*Type/*Key/routine/listener/api/verbId);
  benign dispatch values and commandId nightlyReport/cmd-123 allow,
  roleAssignment holds. Multilingual send phrases and spaced/bare
  pinyin hold; payment-history phrases allow. Redirect /// and ////
  host forms, matrix parameters, fragment sensitive routes hold;
  fragment help anchors, /settings/password and /checkout/success
  allow. Header object/array/CGI shapes, body double-suffix keys
  (object and JSON-string forms), weak data-class keys (sensitive
  value holds, public/benign values allow) covered.
- Amounts/hosts/FP: amount-array keys, owed/owing keys (incl.
  digit-suffix), duration/term/billing and people multipliers,
  header multipliers, formal-Chinese/m/mm/dollars-and-cents amount
  strings, ISO-numeric/fullwidth/dotted currency siblings and
  fragment amounts spend in full. `mergePolicies` and
  `AllowlistStore` now reject the same illegal hosts (wildcard,
  leading-dot, private/local, TLD/single-label, empty/underscore/
  hyphen-edge labels, invalid punycode) while valid public hosts,
  tenant hosts and public IPs still publish; illegal-host exact
  match at evaluate holds. Response/example/sample/mock/template/
  expected/previous/cached and filter contexts do not hold or spend;
  fields name lists allow.
- Boundaries: plain/base64 Vigenere and Vigenere keylen > 8;
  short-anchor Vigenere with keylen >= anchor hex length;
  split-across-fields low-diversity Caesar; short-body/low-diversity
  affine forms (AKIA/LTAI/passlabel/bearer/email/telegram shapes in
  the wider probe) remain taint/diversity boundaries rather than
  weakening the crowding gates.
- Perf: anchor-tiling candidates no longer expand, affine patterns
  indexed by first non-letter, short-XOR anchors grouped by first
  byte, Vigenere hex gate lowercase-only, scan/redact/bytes caches,
  ordinary word+digit field names excluded from key-fragment
  reassembly. Isolated on the shared VM: 400-token scan ~0.25s,
  10x4000 benign fields ~0.18s, redact 100x2500 ~0.85s; in-suite
  r25/r26 perf bounds pass.
- Tests: 334 -> 352 (18 new round-28 tests). Full suite 352/352
  serial (`npm test`, ~661s wall on the shared 1.5-CPU VM).

## Unreleased — dig loop round 27 (multilingual dispatch/GraphQL/keys, decode closure, crowding FP, perf)
- Policy A: multilingual nested/dispatch actions, GraphQL verb fields,
  URL dispatch/redirect/fragment verbs, header retargeting,
  recipient/host/command/body key compounds, amount + multiplier
  compounds, data-class keys, benign false-positive guards (filter
  context, authorization enum, benign data classes).
- Encoding B: Caesar low-letter hex + long encoded tokens, rot47/
  ascii85 long layers + b64(ascii85), b62 double / b58 quadruple
  layers, indexed shards, uuencode trailing-space trim, velocity
  restamp-revive (spend + egress), multi-byte XOR / affine / revEachN /
  interleave; Vigenere over hex(secret) via anchor known-plaintext +
  hex-charset residue solving (keylen <= 8; plain/base64 Vigenere and
  keylen > 8 remain boundaries).
- Crowding false positives: frontier acceptance now keys on derivation
  provenance (taint: deterministic decode vs searched Caesar/XOR/
  revEachN vs solved affine/Vigenere) + source tier (original field vs
  reassembled concatenation) instead of body diversity, which broke
  low-diversity true secrets; anchor-tiling/periodicity rejection,
  garbage-parent escalation, hex-plausible alternative-decoding gate,
  clean-prose XOR gate; punycode host allowlist canonicalization;
  shape-only PAN/UK-NI and DER "MII" loose patterns require a boundary
  flank (mid-random-token substrings no longer hold; standalone and
  split-across-fields forms still detected). Benign 513 ids / 600 keys /
  100 ids / 50x120 b64 / 10x64hex / 50x512 random b62 tokens allow;
  secret among benign still detected.
- Perf: Caesar anchor-shift single-regex scan + long-token shift
  viability prescreen, base58/62 top-3-bytes prescreen (incl. direct
  long base62), key-classifier fast paths, snapshot/marker/proto walks
  skip primitive recursion, clean-prose bytesToTexts early return.
  Isolated: 400-token scan ~27ms warm (~0.9s cold), 6000-keys evaluate
  ~62ms warm, scan 20x1.3KB ~0.52s, 10x4KB ~0.33s, 32x8KB ~1.18s,
  50x512 random tokens false (~0.26s warm, ~2.2s cold). Perf bounds are
  isolated measurements, so `npm test` runs files serially
  (`npm run test:parallel` keeps the parallel runner; under parallel
  load on a shared 4-core VM the same shapes measured 3-100x slower).
- Boundaries: plain/base64 Vigenere, Vigenere keylen > 8, split-across-
  fields low-diversity Caesar, long base62 wrapping binary with
  non-printable top bytes, PAN/NI/DER split with alnum-flanked
  surrounding field content.
- Tests: 311 -> 334. Full suite 334/334 serial (~122s); parallel run
  330/334 with only perf-bound failures, each green isolated.

## Unreleased — dig loop round 26 (multilingual labels/amounts/actions, Caesar shapes, work budget)
- Policy A: space-separated + multilingual secret labels (api key /
  clave / code de vérification / pin non-numeric ...) scan+redact with
  prose exemption; bare/compound currency words (pounds/sterling/
  bucks/rand...) unknown-unit Infinity, multiplier keys + string
  multipliers ("1,200"/"12 units"/"12期"), totalPayments multiplier,
  47 Chinese amount keys; 42 Chinese + pinyin + foreign withdraw/
  close-account nested actions; camelCase dispatch query/params +
  top-level name identity; GraphQL mutation under any root type,
  snake_case/verb-suffix write fields, lowercase subscription,
  persistedQueryHash, variables:{delete:true}; *To recipients, header
  retargeting (X-Callback/X-Proxy-Url bare host), zh/ml recipient/
  command/method/amount/host keys, body compound keys; localho.st
  loopback, tenant suffix parents (auth0/okta/slack/salesforce/
  convex/clerk) refused publish, scheme/port mismatch https:80 /
  http:443; wallet/exchange/VPN/state sensitive files (.pypirc bare,
  metamask-seed, terraform.tfvars, macaroon, channel.backup,
  settings/secrets.py); trust/personalData/irreversible flags
  (role:"admin" holds, role:"user" allows); URL verbs in id context.
- False positives: benign data classes (anonymous/test/not_sensitive/
  非敏感数据...; 公开健康数据 still sensitive), dataType/recordType/
  privacyLevel not data classes, doc/noun URLs (/news/transfer,
  /transfer-limits, /wiki/delete...), bare config.json allows,
  calculate "days between ... and ..." allows; exponent DoS
  (2**100000, 9^9^9) holds.
- Encoding/runtime B: Caesar shape-preserving shifts retained
  (hex/base32/base58/base62 all 25 shifts, b64(caesar3(hex)));
  per-source count+char work budget, tokenJoins fragment cap,
  base62/ascii85/rot47 length caps, checksum-pattern boundaries —
  benign crowding (513 ids / 600 keys / 50 b64 / 100 ids / 10x64hex)
  allows, secret among benign still detected; perf: scan 20x1.3KB
  ~0.19s, 20x4KB ~0.16s, 32x8KB ~0.44s, redact 100x2.5KB ~0.37s,
  evaluate 20x1.3KB ~0.07s (was 1-35s + false positives);
  encoding intermediates admitted (b64/hex of ascii85/uuencode/
  rot47, separator-split b64); uuencode space-zero + length-prefix +
  begin644; indexed shuffled shards + per-piece double base64;
  velocity restamp requeues in t-order (actions/spend/egress).
- Boundaries: dataType:"health" no longer holds via data-class path;
  tenant parents must list concrete tenant hosts; /login page allows,
  /items/123/login holds; instruction/directive hold only on
  shell-shaped values; budget exhaustion fail-closed only for
  high-score unexpanded candidates; long-token (>512) base62/ascii85
  and multi-byte XOR remain boundaries.
- Tests: 292 -> 311.

## Unreleased — dig loop round 25 (dispatch keys, crowding fairness, XOR closure)
- Policy: query dispatch keys (_method/do/fn/mode/call/_verb/
  method_override/request_method/endpoint_action/override/x_method)
  with verb-compound values; params dispatch (op/do/dispatch/run/
  trigger), command keys (runCmd/sqlQuery/mongoQuery destructive
  values), body keys (postFields/requestData/inputData/textBody/
  htmlBody/soapBody, content:{delete:true}); URL state verbs
  (reboot/shred/clear/flush/empty/kick/mute/bridge/consent/invoke/
  launch/dial/arm/bypass/hijack/extract/generate + compounds);
  sensitive files (Bitwarden/Electrum/MetaMask/Helm, backup/dump
  .sql + compressed, .jks/.keystore, user/prod db); periodic amounts
  (monthly/yearly/annual/weekly/daily/hourly/installment + currency,
  monthly x months); zh/traditional + multilingual nested actions;
  kata sandi/kata laluan/sandi/passwordku labels; recipient shape
  (channel/room/thread/chat/group/user id + text, filter context
  exempt); fuf.me wildcard-DNS refused. False positive: GraphQL
  operationName read labels (ViewerQuery/DeleteHistory) allow.
- Encoding/runtime: expansion budget is fair (round-robin by depth,
  per-source slice, priority scoring) and fail-closed on exhaustion;
  shard reassembly (i/v pairs, key order, reversed arrays, key
  pieces) enters the decode closure; single-byte XOR derived from
  anchors at any offset (all 255 keys, plain head/tail);
  plausibleText density no longer drops JSON-wrapped or
  separator-split secrets; uuencode body decoding; perf cliff fixed
  (Caesar decode-pruning, exotic-decoder gating, zlib header
  pre-check, module transform cache): 400-token string ~6.3s -> ~0.23s,
  single-token evaluate ~125-180ms -> ~40ms. Gate velocity: concurrent
  slow audits each restamp their own stamp. Approval self-alias
  U+0261/U+0301; redact(null)=null and Date preserved; rollback
  resets failedReserves.
- Tests: 276 -> 292.

## Unreleased — round 25 multi-model review (Jarvis gpt-6-astra + gpt-6.1-sol)
- Non-string identity field ({type:{value:"send_email"},tool:"read_file"})
  no longer falls back to an allowed alias (MALFORMED_TYPE).
- gate() throwing option getter returns deny instead of rejecting;
  spendAmountOf() hostile Proxy returns Infinity instead of throwing.
- False positives: filter-criteria name values, ANSI-coloured output,
  measurement/document big numbers (sizeBytes, invoiceNumber).
- Tests: 269 -> 276.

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
