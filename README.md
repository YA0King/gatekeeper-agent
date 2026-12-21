# Gatekeeper — a permission gate & audit log for AI agents

AI agents now send email, submit forms, register accounts and spend money on
behalf of their owners. The failure mode is not that the model is evil; it is
that a prompt-injected page, a misread instruction, or plain over-eagerness
turns into an irreversible action with the owner's identity and wallet.

Gatekeeper puts **deterministic code between the model and the world**:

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
  context), and an agent can never approve its own action.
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
  a token, the executor runs the action, then `commit()` burns it or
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
- **Honest analytics** — `analytics()` counts only decisions that actually
  happened, per unique agent DID. No synthetic users, ever.

## Run it

```bash
npm install
npm test                 # 71 tests: fail-closed, red-team bypass constructions, redaction corpus, chain/HMAC/anchor attacks,
                         # approval binding + two-phase + clock skew, policy merge + shadow mode,
                         # seeded property tests (2,000 random actions) and chaos inputs
npm run demo             # 9 representative agent actions through the gate
node examples/integration.mjs   # embed gate() + approval flow in your agent
node scripts/bench.mjs          # decision/redaction/verify benchmarks
node src/gatekeeper.js '{"type":"purchase","amountUsd":9.99}'
node src/gatekeeper.js --verify      # check the audit chain
node src/gatekeeper.js --analytics   # traction proof export
```

Demo output: read/search allowed; send-email, purchase, identity form,
planted-API-key read, `~/.ssh/id_rsa` read and a metadata-IP redirect all
held for approval with reasons; private-key export denied; the planted
API key never reaches the log (see `demo/demo-transcript.txt`, regenerated
from a real run; `demo/gatekeeper-demo.mp4` is the v0.3 walkthrough with
burned-in subtitles).

Typical cost (this repo's bench, `node scripts/bench.mjs`): ~53µs per
clean decision, ~98µs nested, ~5ms at the 64KB payload cap; audit append
~0.18ms in-memory with HMAC; verifying a 5,000-entry chain ~0.47s.
The gate is never the bottleneck next to a model call.

## Terminal 3 integration

1. Get a key + test credits from the claim page linked at
   https://docs.terminal3.io/developers/adk/get-started/prerequisites/request-test-tokens
2. `export T3N_API_KEY=... T3N_ENV=testnet`
3. First run creates the organisation and agent; store the printed
   `ORG_DID` / `AGENT_DID` (creation is not idempotent) and the agent apiKey
   encrypted. Fund the agent from your balance before contract calls.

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
  to the regression corpus in `test/hardening.test.js`.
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
  `evaluateRedirectHop()` on every `Location`, resolves once, validates
  ALL answers with `checkResolvedAddresses()` (any private answer =
  rebinding, held), pins the validated IP, and verifies TLS SNI.
  `resolvedIp`/`dnsAnswers` fields carrying private addresses are held.
- Allowlist publishing: use `AllowlistStore` — versioned snapshots,
  validate-then-swap atomic publish, `expectedVersion` compare-and-swap,
  private/invalid hosts refused, content digest per snapshot; verdicts
  carry `allowlistVersion`. Subdomains of an allowlisted host are
  allowed; list exact hosts if a tenant subdomain is not trusted.
- Cloud/control-plane paths (object-store hosts, `/admin`, K8s
  secrets/serviceaccount token, instance-metadata paths) are held even
  on allowlisted hosts.

MIT licensed.
