## P1

- **Approval can authorize a different action after redaction.** `actionDigest()` hashes `redact(action)`, so distinct values that redact to the same placeholder have the same approval digest. Example: request approval for `{type:"send_email", to:"alice@example.com"}`, then consume it with `to:"attacker@example.com"`. Both addresses redact to `[REDACTED]`, so the changed action passes the digest check.

- **Credentials inside serialized JSON strings leak into audit entries.** The generic secret regex misses quoted keys because it expects the key to be followed directly by whitespace or `:`. Example: `{type:"search", query:'{"password":"hunter2"}'}` is neither redacted nor flagged by `scanPayload`; the plaintext reaches the audit log.

- **The audit chain can be fully rewritten without detection if no external checkpoint is checked.** It uses an unkeyed SHA-256 chain, and `verify()` accepts any internally consistent chain when `expectedHead` is omitted. An attacker who can rewrite the log can alter entries and recompute all hashes. `checkpoint()` helps only when its head is stored somewhere the attacker cannot modify and supplied to `verify()`.

- **Allowlisted fetch actions can reach arbitrary hosts by default.** `fetch` is auto-allowed, while `allowedHosts` defaults to `null`; there is no host restriction. If the executor fetches the supplied URL, an agent can target localhost or cloud metadata endpoints. Set an explicit host allowlist or require approval for unrestricted fetches.

## Verdict

No P0 found. **P1 fixes are needed** for approval binding and audit redaction; the fetch finding depends on the executor’s network access and defaults.
