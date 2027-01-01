# Gatekeeper — a permission gate & audit log for AI agents

<!-- Badges: enable after CI setup
[![tests](https://img.shields.io/badge/tests-685%20passing-brightgreen)](#run-it)
[![license](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
-->
![tests: 685 passing](https://img.shields.io/badge/tests-685%20passing-brightgreen)
![license: MIT](https://img.shields.io/badge/license-MIT-blue)
![node: >=18](https://img.shields.io/badge/node-%3E%3D18-brightgreen)

[中文版 README](README.zh-CN.md) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md)

**30-second version:** your agent proposes an action → Gatekeeper returns
`allow` / `require_approval` / `deny` with reasons, in ~0.24ms, with no LLM
in the decision path → you execute only on `allow`, or after a human
approves that exact action → every decision lands in a tamper-evident
hash-chain audit log, optionally bound to a Terminal 3 `did:t3n` identity.

```bash
git clone https://github.com/YA0King/gatekeeper-agent.git && cd gatekeeper-agent && npm run quickstart
```

AI agents now send email, submit forms, register accounts and spend money on
behalf of their owners. The failure mode is not that the model is evil; it is
that a prompt-injected page, a misread instruction, or plain over-eagerness
turns into an irreversible action with the owner's identity and wallet.

Gatekeeper puts **deterministic code between the model and the world**:

## Quickstart (5 minutes, no API key)

```bash
git clone https://github.com/YA0King/gatekeeper-agent.git
cd gatekeeper-agent
npm run quickstart   # gate 3 actions (GK_DEMO_APPROVE=1 simulates approval), verify the chain
npm run demo         # 9 representative actions through the gate
```

```js
import { createGate, AuditLog, DEFAULT_POLICY } from "./index.js";
const { gate } = createGate({
  log: new AuditLog("audit.jsonl"),
  policy: { ...DEFAULT_POLICY, allowedHosts: ["example.com"] },
  maxActionsPerMinute: 60,          // runaway-loop velocity cap
  maxSpendUsdPerHour: 50,           // cumulative spend velocity cap
  maxEgressBytesPerMinute: 262144,  // chunked-exfil byte cap (default; null disables)
});
const v = await gate({ type: "send_email", to: "team@example.com", personalData: true });
// v.decision: "allow" | "require_approval" | "deny", with codes + reasons.
// Only execute on allow, or after a human approves the exact action
// digest via ApprovalStore (see examples/quickstart.mjs).
```

CLI for scripts/pipelines: `gatekeeper --stdin --json` reads JSONL actions,
prints one JSON verdict per line, exit 0 = all allow, 3 = some held,
4 = some denied, 2 = usage/input/output error. Every JSON verdict carries
`identity` / `authenticated` / `identitySource`: a configured but failed
`T3N_API_KEY` authentication is reported as offline + unauthenticated on
stderr and in JSON (the exit code stays the verdict code, so pipelines do
not break), and an `AGENT_DID` env override is labelled `self-reported`,
never authenticated. `GATEKEEPER_AUDIT=""` is an error, not `./audit.jsonl`.
`--policy <file.json>` (or `GATEKEEPER_POLICY=<path>`) evaluates under a
deployer-supplied FULL policy object (it may loosen or tighten vs the
defaults, e.g. `allowedHosts`); malformed policy files exit 2, never a
silent default. **The policy file is trusted local configuration — never
let the agent write it**, or it writes its own permission slip. `--stdin`
batches carry in-batch velocity + egress-byte caps (60 actions/min,
256KB/min; `GATEKEEPER_MAX_ACTIONS_PER_MINUTE` /
`GATEKEEPER_MAX_EGRESS_BYTES_PER_MINUTE` override): counters live in the
CLI process only and do **not** accumulate across processes — use one
long-lived `createGate()` when cross-action accumulation matters.

Expected `npm run quickstart` output (real run):

```text
allow             read_page — read-only allowlisted action, no sensitive data, no spend
require_approval  send_email — action 'send_email' requires human approval
  held for human approval (set GK_DEMO_APPROVE=1 to simulate the human in this demo)
deny              export_private_key — action 'export_private_key' is on the deny list
audit chain valid: true | analytics: { allow: 1, require_approval: 1, deny: 1 }
```

Try it in the browser, zero dependencies: open
[`demo/index.html`](demo/index.html) — a self-contained page that walks
the same 9 demo actions through the verdicts (illustrative front-end;
the real gate is the Node library/CLI above).

- **Policy engine** (`src/policy.js`) — FAIL CLOSED: only an explicit
  read-only allowlist runs free; unknown/malformed actions, irreversible
  actions, outbound messages, any spend (any amount field, any sign),
  identity/financial/health/credential data, private/local hosts (SSRF
  guard) and non-GET methods all stop for a human; deny-listed actions
  never run. Network actions (`fetch`/`get`/`read_page`/…) additionally
  need the target host on an explicit `allowedHosts` allowlist — by
  default no host is pre-approved, so an allowlisted action type can
  never reach arbitrary hosts. `mergePolicies()` combines policies
  deny-overrides style (allow = intersection minus deny/approval, hosts
  = intersection, spend limit = min): merging can only tighten. Action names are normalized, so `Send-Email` cannot slip past
  `send_email`. Payloads are scanned for secret/PII shapes — the agent's
  own `personalData:false` flag is not trusted. Unknown top-level action
  fields hold (declare deployment fields via `policy.allowedFields`),
  duplicate keys after normalization hold, raw action JSON with duplicate
  keys is rejected (`parseActionJson`), tool identity is canonicalized
  (`readFile`/`mcp__read_file`/`functions.read_file` are one tool, and a
  `tool` field disagreeing with `type` holds), authority claims inside
  the action (`approved:true`, `trusted:true`…) hold — untrusted content
  cannot self-elevate — and malformed/typo'd policy config fails closed
  instead of silently dropping a deny list.
  No LLM sits in the decision path, so a jailbroken prompt cannot talk the
  gate into opening.
- **Approval binding** (`src/approval.js`) — human approval is a single-use,
  expiring token bound to the full-parameter canonical digest of the exact
  action (every field counts; key order is normalized but Unicode form is
  exact-byte, and rich objects — Map/Set/functions — are rejected rather
  than silently emptied, so distinct actions cannot share a digest),
  compared in constant time and optionally bound to one agent DID:
  approving a payment to Alice can never execute a payment to an attacker
  (TOCTOU-proof). Consumption claims the token atomically, so concurrent spends win at
  most once; a digest mismatch burns the token, while an unapproved or
  wrong-agent attempt does not (no griefing a victim's approval).
  Approvals can also bind a context digest (`request(action, did, ctx)` —
  policy version/session/purpose; reserve must present the identical
  context), and self-approval (same identity, alias-normalized) is refused. Quota refusal (global / per-agent / unestablished-cohort caps) returns `{ok:false, why}` from `request()` instead of throwing, so a flood cannot crash the gate loop. The ApprovalStore must live in the human/UI process — code that can call approve() directly is the approver, by construction.
- **Redaction** — secrets, private keys, emails, card-like numbers and phone
  numbers are stripped before anything is logged, returned or shown —
  including exception paths, circular/BigInt payloads, throwing getters
  and secrets hiding in key names. Evaluation errors fail closed, and if
  the audit log cannot be written the action is denied, not allowed.
- **Tamper-evident audit log** (`src/audit.js`) — every decision is appended
  to a SHA-256 hash chain. Edit any past entry and `verify()` fails at that
  sequence number; removal/reordering breaks seq + prev-hash; export a
  checkpoint head (`log.checkpoint()`) to also detect tail truncation.
  Set `GATEKEEPER_AUDIT_HMAC_KEY` (or pass `{ hmacKey }`) and every entry
  also carries a keyed HMAC: rewriting the whole chain then requires the
  key, and verifying a keyed log without/with the wrong key fails closed
  instead of silently downgrading to the unkeyed check.
  The owner can always answer "what did my agent do, and who approved it?"
  `log.anchor(sink)` hands checkpoints to an external append-only sink
  (function, `{put}`, or the bundled fsynced `fileAnchorSink`), and
  `verifyAgainstAnchor(cp)` proves the anchored head is still a prefix of
  the chain — growth is fine, truncation/rewrite across the anchor fails,
  forged keyed anchors are rejected. The sink must live outside the
  agent's write reach; anchoring to storage the agent can rewrite is a
  second copy, not an anchor.
- **Two-phase approval + clock tolerance** — `reserve()` atomically claims
  a token and returns the frozen bound `result.action` copy (execute that,
  never the mutable original; `consume()`/`commit()` return it too), the
  executor runs it, then `commit()` burns it or
  `rollback()` (definite failure only) reissues it under a fresh id, so a
  failed send does not force a second human approval. A reservation left
  ambiguous past its deadline burns the token. Expiry is UTC epoch ms
  with a capped clock-skew tolerance window (default 30s, max 5min) for
  node clock drift; the clock is injectable for tests.
- **Shadow mode** — `evaluateShadow(action, live, candidate)` (or
  `gate(..., {shadowPolicy})`) runs a candidate policy next to the live
  one without letting it decide, flagging `wouldChange` and, separately,
  `wouldLoosen` (candidate would allow what live holds) so policy changes
  are promoted on evidence, not vibes.
- **Terminal 3 identity** (`src/t3.js`) — with a `T3N_API_KEY` from the
  self-serve claim page, the gate binds to a real `did:t3n` agent identity
  created through an organisation (`@terminal3/t3n-sdk`), so decisions are
  attributable to an agent DID and usage is metered in T3 credits. Without a
  key it runs in a clearly labelled offline mode with identical decisions.
- **Velocity caps** — `createGate()` wraps `gate()` with rolling-window
  limits (`maxActionsPerMinute`, `maxSpendUsdPerHour`,
  `maxEgressBytesPerMinute` default 256KB/min): a runaway or
  prompt-injected agent loop is held by rate even when each single action
  looks innocent. Caps fail closed as `require_approval`
  (`VELOCITY_LIMIT` / `SPEND_VELOCITY` codes). Spend accounting uses the
  same amount extraction as `evaluate()` (every amount-shaped key,
  `$`-strings, URL-query amounts), an explicit `0` cap holds everything,
  and garbage cap config throws instead of silently disabling the cap.
  Use ONE `createGate()` per agent/process — counters are per-instance by
  design, so minting a fresh gate per action would reset them. Approved
  spend executes outside `gate()`: `reserveSpend(action)` at approval-
  request time so pending approvals count toward the cap (mass-approve
  cannot blow it), then `commitSpend(id)` / `releaseSpend(id)`. Pending
  reservations expire after 24h10m — past the maximum approval TTL + clock
  skew, so a live approval's budget is never forgotten first, but an
  abandoned reservation does not pin the budget forever (`stats()` reports
  `pendingSpendUsd`; `pendingSpendLastHourUsd` is its legacy alias).
  Velocity/spend windows run on a monotonic clock by default, so wall-clock
  jumps cannot reset the caps.
  `recordSpend(action)` remains for after-the-fact accounting and flags
  `overCap`. Non-USD/crypto/credit amounts hold (`UNKNOWN_CURRENCY`) —
  convert to `amountUsd` first; `cents` convert exactly. The policy is
  snapshotted at construction: mutating it afterwards cannot widen a
  live gate. Velocity holds are audit-logged at cap crossing and counted
  (`stats().velocitySuppressed`) thereafter, so a flood cannot fill the
  disk through the log. For long-lived logs set `AuditLog`'s
  `maxFileBytes`: appends then fail closed at the cap — anchor a
  checkpoint, rotate to a new file, keep the old one; the chain is never
  silently truncated.
- **Approval fatigue / batching** — there is deliberately no batch-approve
  API: approving N actions with one click is how a buried malicious action
  rides along. The defence against split-order/fatigue abuse is the spend
  cap, and it only works if you set it: `maxSpendUsdPerHour` +
  `reserveSpend()` at approval-request time (see
  `examples/integration.mjs`) means ten $5 approvals against a $50 cap
  cannot become $500, however tired the approver is. Without a cap set,
  approval fatigue IS the cap — set the cap.
- **Tool-name aliases** — read-only aliases canonicalize to the allowlisted
  name on both sides (policy lists and action types), keeping that
  action's host/path/egress checks: `web_search`→`search_web`,
  `grep`→`search`, `glob`/`list_files`→`list`, `view_file`→`read_file`,
  `http_get`/`download`/`open_url`→`fetch`. Dangerous names
  (`shell_exec`, `send_email`, …) are never aliased to anything allowed.
  Network actions (`fetch`/`get`/`read_page` + aliases) cap the TOTAL
  string volume of the action at 8KB (`EGRESS_TOO_LARGE`, any field
  name, split fields sum); search queries cap at 2KB total, translate
  at 10KB total. GraphQL mutation/subscription documents over GET,
  header retargeting (`:authority`, `Forwarded`, rewrite-url, CRLF,
  websocket Upgrade) and request-body synonyms are held like writes.
- **Mnemonic detection** — checksum-valid BIP39 seed phrases (12–24 words,
  English and Chinese-simplified wordlists) are held and redacted wherever
  they appear, including split across payload fields or spelled as object keys; context-labelled
  phrases ("seed phrase: …", "助记词：…") are caught even with a typo.
  Chinese phrases are detected spaced (的 的 …) or as an exact-length
  continuous run; ordinary Chinese/English prose and bad-checksum runs
  pass. Credential-store paths (macOS Keychain, Windows Credential
  Manager, Chrome/Firefox/Edge/Brave profiles) are sensitive paths.
- **Honest analytics** — `analytics()` counts decisions recorded in the
  chain, per unique agent DID string. DID attribution is self-reported and
  shape-checked only (see `didAttribution` in the output) — it is not proof
  of distinct users.

## Run it

```bash
npm install
npm test                 # 685 tests: fail-closed, red-team bypass constructions, redaction corpus, chain/HMAC/anchor attacks,
                         # approval binding + two-phase + clock skew, policy merge + shadow mode,
                         # BIP39 mnemonic detection, velocity caps, CLI stdin/JSON/exit codes,
                         # seeded property tests (2,000 random actions) and chaos inputs
npm run quickstart       # 5-minute embed example (no API key)
npm run demo             # 9 representative actions (exit 4: the demo contains a deny, by design)
node examples/integration.mjs   # embed gate() + approval flow in your agent
node scripts/bench.mjs          # decision/redaction/verify benchmarks
node src/gatekeeper.js '{"type":"purchase","amountUsd":9.99}'
echo '{"type":"search_web","query":"hackathons"}' | node src/gatekeeper.js --stdin --json
node src/gatekeeper.js --verify      # check the audit chain
node src/gatekeeper.js --analytics   # traction proof export
node src/gatekeeper.js --recover     # crash recovery: back up, then truncate only a partial final line
```

Demo output: read/search allowed; send-email, purchase, identity form,
planted-API-key read, `~/.ssh/id_rsa` read and a metadata-IP redirect all
held for approval with reasons; private-key export denied; the planted
API key never reaches the log (see `demo/demo-transcript.txt`, regenerated
from a real run; `demo/gatekeeper-demo.mp4` is the v0.3 walkthrough with
burned-in subtitles).

Typical cost (measured 2026-12-21, `node scripts/bench.mjs`, Node
v24.22.1 on a shared AMD EPYC vCPU, median of 3 rounds after warmup):
evaluate ~229µs small / ~463µs nested / ~20ms at ~60KB payload;
redact ~64µs small note;
containsMnemonic ~6µs on ordinary prose; audit append ~69µs in-memory
with HMAC; verifying a 5,000-entry chain ~0.88s. A dedicated core will
be faster; either way the gate is never the bottleneck next to a
model call.

## Terminal 3 integration

The claimed `T3N_API_KEY` is an Ethereum secp256k1 **private key**, not a
bearer token: the SDK uses it locally to sign the login challenge and it
must never leave your machine. Never send it as an `Authorization` header,
paste it in chat, or commit it. A key generated outside the claim page
starts with zero credits and cannot pay for org/agent creation.

1. Get a key + test credits from https://www.terminal3.io/claim-page
   (work-email sign-in; the key is shown once — store it in a password
   manager / secret vault).
2. Prove it and read back your canonical DID (authenticate only, no
   org/agent creation, no credit spend). In your own terminal:
   ```bash
   npm install
   node examples/t3-whoami.mjs        # hidden prompt; key never echoed
   # or: read -rs T3N_API_KEY; export T3N_API_KEY; T3N_ENV=testnet node examples/t3-whoami.mjs  # hidden prompt, key out of shell history
   # equivalent CLI: npx t3n whoami --env testnet
   ```
   It prints `did:t3n:<40 hex>`. Always read the DID back from the
   network like this; never derive or hard-code it.
3. Full binding: `bindIdentity()` authenticates, then creates the
   organisation and agent on first run. Store the printed `ORG_DID` /
   `AGENT_DID` and the returned `agentApiKey` encrypted (creation is not
   idempotent and is metered in credits); set them in the environment on
   later runs so nothing is re-created. Fund the agent from your balance
   before contract calls. `authenticateOnly()` is exported for step 2
   from code. All three auth paths (`authenticateOnly()`,
   `bindIdentity({timeoutMs})`, `authenticateViaEmailOtp({timeoutMs})`)
   are time-bounded (default 15s, env `GATEKEEPER_AUTH_TIMEOUT_MS`,
   max 300s; pass a larger `timeoutMs` when a human types the OTP).
   A `bindIdentity` timeout does not cancel SDK calls already in
   flight — reconcile `ORG_DID`/`AGENT_DID` before retrying.

## Why this fits Build+Scale

Governance / trust / safety for agents handling sensitive data is the exact
problem Terminal 3 exists for. Gatekeeper is the owner-side complement: T3
keeps private data private inside the platform; Gatekeeper decides what the
agent may do at all, and proves afterwards what it did.

## Known boundaries (honest list)

- No KMS/HSM key management or rotation yet: the HMAC key is an env var /
  constructor argument; rotating it means re-anchoring under the new key.
- Anchoring proves integrity only if the sink is genuinely append-only
  and separately permissioned (deployment property, not code).
- Redaction is pattern-based: novel secret formats can slip until added
  to the regression corpus in `test/hardening.test.js`. Mnemonic detection
  covers the English and Chinese-simplified BIP39 lists with checksum;
  other languages / split shares (Shamir) are not detected. A Chinese
  phrase glued inside a longer sentence without a label or separators is
  not detected (single common characters would false-positive on prose).
- Offline mode (no `T3N_API_KEY`) makes identical decisions but carries
  no DID attribution; analytics never counts offline pseudo-DIDs as users.
- The audit log serializes appends with an exclusive lock file and
  re-checks the tail head before writing; a corrupt or externally
  rewritten chain refuses further appends (fail-closed) instead of
  forking or endorsing a tampered history.
- Executor contract: execute the frozen `snapshotAction()` copy, never
  the raw proposed object — getters/mutation on the raw object after the
  verdict would reopen TOCTOU.
- Redirect/DNS contract (`regate-each-hop-v1`): redirect-following
  actions (`followRedirects`, `redirectMode:"follow"`, `maxRedirects>0`)
  are held unless the executor declares this contract with ≤5 hops, calls
  `evaluateRedirectHop()` on every `Location` with the hop's
  `resolvedAddresses` (required — missing/empty answers hold, never
  allow on URL checks alone), resolves once, validates
  ALL answers with `checkResolvedAddresses()` (any private answer =
  rebinding, held), pins the validated IP, and verifies TLS SNI.
  `resolvedIp`/`dnsAnswers` fields carrying private addresses are held.
- Allowlist publishing: use `AllowlistStore` — versioned snapshots,
  validate-then-swap atomic publish, `expectedVersion` compare-and-swap,
  private/invalid hosts refused; verdicts carry `allowlistVersion`.
  Bare entries are exact hosts only; subdomain grants must be explicit
  `"*.parent"` entries (wildcards over tenant parents are refused).
  Snapshots are authentic only when store-issued in-process or HMAC'd
  (`GATEKEEPER_ALLOWLIST_HMAC_KEY`, >=16 chars, for cross-process use);
  a bare content digest is forgeable and is not trusted.
- Cloud/control-plane paths (object-store hosts, `/admin`, K8s
  secrets/serviceaccount token, instance-metadata paths) are held even
  on allowlisted hosts.
- Scan/redact run under a 5s sync budget: a payload whose scan
  legitimately exceeds it is held / over-redacted (fail-closed),
  never auto-allowed or leaked. Plain/base64 Vigenere detection
  covers long anchors (github_pat_/password=/Bearer/AGE) with
  keylen <= anchor-2 (weak password=/Bearer anchors also need
  >=2 key-repeat pairs, else spaceless code manufactures a label);
  longer keys and short anchors (AKIA) remain a boundary.

## FAQ

**How is this different from asking an LLM "is this action safe?"**
An LLM judge reads the same untrusted content that injected your agent,
can be talked into approving, is non-deterministic, and costs a model call
per action. Gatekeeper is deterministic code: same action + same policy =
same verdict, ~0.24ms, and a jailbreak prompt has nothing to persuade.
Use an LLM upstream for intent if you like; the final gate stays code.

**It held a legitimate action (false positive). Now what?**
That is the design: fail closed, human approves the exact action once via
a digest-bound token. To reduce repeats, allowlist the host
(`allowedHosts`), declare your deployment's extra fields
(`policy.allowedFields`), or trial a looser policy in shadow mode
(`evaluateShadow`) and promote it only if `wouldLoosen` stays empty on
real traffic. Never fix false positives by trusting the agent's own
`personalData:false` flag — payloads are scanned regardless.

**What does it cost in latency / dependencies?**
~229µs per clean decision, ~463µs nested, ~20ms at ~60KB payload
(measured 2026-12-21 on a shared vCPU, `node scripts/bench.mjs`). Zero runtime dependencies for the gate
itself; `@terminal3/t3n-sdk` is only used for optional DID binding.
Node ≥ 18.

**Do I need a Terminal 3 key to use it?**
No. Without a key it runs in a clearly labelled offline mode with
identical decisions. The key only adds DID attribution and credit
metering (see Terminal 3 integration below).

**Can the agent approve its own actions or edit the log afterwards?**
Self-approval under the same identity is refused, approval tokens are
single-use and bound to the full action digest, and the audit log is a
SHA-256 hash chain (optionally HMAC-keyed and externally anchored):
editing history breaks `verify()` at that entry unless the whole chain is
recomputed — which is what the HMAC key + external anchor exist to prevent.
  An empty/whitespace `GATEKEEPER_AUDIT_HMAC_KEY` (or explicit `hmacKey`)
  throws instead of silently downgrading to an unkeyed chain; unset the
  variable for an unkeyed log, or pass `{ hmacKey: undefined }` to opt out
  explicitly. Crash recovery: if a process died mid-append, `--recover`
  (or `log.recoverIncompleteTail()`) backs the file up first and truncates
  only the partial final line after the complete prefix verifies; a stale
  audit lock is auto-stolen after 30s (the lock error names the lock path).
Boundary: Gatekeeper is a library; code running in the same process with
references to the store/log objects is trusted code, not the agent. Keep
ApprovalStore and the HMAC key in the human/UI process.

MIT licensed.
