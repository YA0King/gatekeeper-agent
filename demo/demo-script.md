# Demo video script (v0.3, ≤90s, terminal + burned subtitles)

1. (0:00) "My AI agent can send email, submit forms and spend money for me.
   One prompt injection and it does it for someone else. This is Gatekeeper."
2. (0:10) Run `npm run demo` — 9 actions. ALLOW: reading and searching pass
   instantly; the gate does not slow down safe work.
3. (0:25) REQUIRE_APPROVAL: email with personal data, a $9.99 purchase, an
   identity form — each held, each with reasons and machine-readable codes.
4. (0:40) Red-team cases: a planted API key, reading ~/.ssh/id_rsa, and a
   redirect to the cloud metadata IP — all held. DENY: private-key export
   never runs.
5. (0:58) `grep REDACTED audit.jsonl` — the key was stripped before logging.
   `--verify` — hash chain intact; edit one line, verify fails at that entry.
6. (1:15) "71 tests, deterministic rules, no LLM in the decision path — a
   jailbreak can't talk the gate open. With a Terminal 3 key, every decision
   binds to a did:t3n identity and meters in credits."
