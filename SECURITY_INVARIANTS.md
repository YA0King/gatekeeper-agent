# Security invariants

Gatekeeper is a deterministic, fail-closed permission gate for AI agents.
These invariants are the contract the dig loop (reviews/dig-loop-20261221.md)
tests against; a change that breaks one is a vulnerability, not a refactor.

## Decision

- **Fail closed.** Unknown action types, malformed policy, un-snapshotable
  actions (hostile Proxy, cycles, depth/budget overflow), unparseable
  amounts, and unknown currencies/data classes hold for approval or deny —
  never allow.
- **Snapshot once.** The action is snapshotted exactly once; decision,
  audit digest, and approval digest all see the same frozen copy. Getters
  cannot flip between check and execution. Executors must run the frozen
  copy (`reserve()` returns it), not the caller's original.
- **No LLM in the decision path.** Verdicts are deterministic policy +
  shape checks, reproducible offline.
- **Deny overrides.** Merging policies can only tighten. Allowlist entries
  that are public suffixes (co.uk, github.io, run.app, …), private hosts,
  or carry path/port/userinfo are refused, never truncated into approval.
  Bare entries are exact hosts only; subdomain grants are explicit
  `"*.parent"` entries (never over a tenant parent). Allowlist snapshots
  are authentic only when store-issued in-process or HMAC-verified;
  an unkeyed content digest is never a trust check.
- **Spend is counted at full value.** Amount aliases, spelled-out amounts,
  unit-price × quantity, multipliers/installments, cents conversion, and
  non-USD units (unknown USD value = hold) all count. Velocity caps count
  allowed spend and egress bytes in a rolling window; pending approvals
  reserve budget.

## Secrets and PII

- **Encoded is still secret.** The decode closure covers base64/hex
  (including split across fields and URL segments), UTF-16, gzip/deflate,
  base32/58, UTF-7, quoted-printable, escape/char-code forms, rot13/
  Caesar/Atbash, reversal, single-byte XOR, entities, homoglyph skeleton,
  and invisible-character stripping, to depth 10 within scan budgets.
  Budget overflow holds; it never silently skips unscanned material.
- **Checksum-gated shapes.** IBAN (mod-97 + country length), CN resident
  ID, BTC legacy/WIF (base58check), and cards (Luhn) require valid
  checksums, so separator-stripped prose and bare digests do not hold.
- **Redaction is an exit boundary.** It never throws a secret back, keeps
  container shape (verdicts/audit entries stay objects with array
  reasons), and if the detector still sees residue after per-leaf
  scrubbing it blanks string leaves rather than leaking a recoverable
  representation. Approver identities and key names are redacted too.
- **Mnemonics need checksum.** BIP39 English/Chinese phrases are held and
  redacted only when the checksum verifies (or a label names the phrase),
  so ordinary wordlist prose passes.

## Approval

- **Single-use, bound, human.** A token binds the exact action digest,
  agent DID, and optional context (policy/session/purpose). Reserve is
  atomic; digest probing burns the token; wrong-agent/context probes are
  capped; rollback re-issues under a fresh id with a rollback limit; a
  lapsed reservation burns. The agent cannot approve its own action
  (alias-normalized). Clock reads are validated finite and read once per
  method — a flipping clock cannot burn or resurrect tokens. Not-yet-valid
  (clock rollback) tokens are kept, not deleted.

## Audit

- **Hash-chained, tamper-evident.** Entries chain by SHA-256 (optional
  HMAC); removal, reorder, truncation, same-size tamper with restored
  mtime, duplicate-key lines, and malformed entries are detected by
  verify/analytics/append tail checks. Anchors checkpoint head+count;
  malformed anchors are refused.
- **Audit-first.** If the decision cannot be logged (including async log
  adapters and entries without a committed seq/hash), the verdict is deny.
  CLI exit codes mirror verdicts and never fail open.
- **File safety.** Audit/anchor/policy files are regular files only
  (no symlink/FIFO/device/hardlink), created 0600, appended under lock
  with stale/future-mtime lock stealing, fsynced; `--recover` backs up
  to a random O_EXCL 0600 file before truncating only a verified partial
  tail. Oversized actions are truncated in the log with a byte marker.

## Identity

- **Authenticate, never create on read paths.** CLI/gate identity uses
  authenticateOnly; org/agent creation (bindIdentity, spends credits) is
  explicit only. Self-reported DIDs are labelled as such; failed
  authentication is reported offline/unauthenticated, never silent.

## Known boundaries (documented, not hidden)

- CLI batch velocity/egress caps are per-process; cross-process
  accumulation needs a long-lived createGate().
- Prefix-less vendor keys (Vercel/Cohere-style) rely on sensitive-key and
  entropy-shape checks.
- Bare 64-hex is treated as a digest shape, not a private key, unless a
  label/key name says otherwise.
- Scan budgets (nodes/chars/decode expansion) hold oversized payloads
  instead of deep-scanning them; a secret only in the unscanned tail is
  caught by the oversized hold, not located.
