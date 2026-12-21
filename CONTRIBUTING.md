# Contributing to Gatekeeper

Thanks for helping make AI agents safer to run. Gatekeeper is a
deterministic permission gate: **no LLM in the decision path, fail
closed by default, honest analytics only.** Contributions that keep
those three properties are very welcome.

## Quick start for contributors

```bash
git clone https://github.com/YA0King/gatekeeper-agent
cd gatekeeper-agent
npm install
npm test            # full suite must pass before and after your change
npm run quickstart  # sanity: allow / require_approval / deny + chain verify
```

Node ≥ 18. The gate itself has zero runtime dependencies;
`@terminal3/t3n-sdk` is only for optional Terminal 3 DID binding.

## What we especially want

- **Bypass constructions**: a concrete action payload that slips a
  secret, spend, or irreversible action past the gate. Add it as a
  failing test first (`test/`), then fix. Red-team cases are the
  highest-value contribution.
- **Redaction corpus**: new secret/PII shapes (with fake values only —
  never commit a real key, token, or personal data).
- **False-positive reports**: a legitimate action that was held, with
  the verdict codes/reasons. Fixes must not trust agent-supplied flags
  (e.g. `personalData:false`); payloads are always scanned.
- **Docs/examples**: clearer quickstart, integration recipes for agent
  frameworks, translations.

## Ground rules

1. **Fail closed.** Unknown/malformed input holds or denies; a change
   that lets anything new run free needs a test proving it is
   read-only, non-sensitive, and host-allowlisted where applicable.
2. **Merging only tightens.** Policy composition must never widen
   permissions.
3. **No synthetic traction.** `analytics()` counts only decisions that
   actually happened, per unique agent DID. No fake users, ever.
4. **Secrets never land in the repo, logs, or issues.** Use obviously
   fake values in tests. A claimed `T3N_API_KEY` is a private key —
   never paste it anywhere.
5. **Tests with every fix.** New behaviour needs a regression test;
   `npm test` green is the bar. Note the new test count in your PR if
   it changes (README/CHANGELOG mention it).
6. **Honest boundaries.** If a fix is partial (e.g. one language, one
   encoding layer), say so in README "Known boundaries" rather than
   overselling.

## Pull requests

- One concern per PR; describe the attack or use case, not just the diff.
- Update `CHANGELOG.md` under an "Unreleased" heading.
- Keep the public API backward compatible within 0.x unless the change
  is a security tightening (call it out explicitly).

## Security reports

Found a bypass that would let an agent spend, exfiltrate, or act
irreversibly without approval? Please open an issue with a minimal
reproduction using fake data, or contact the maintainer privately if
the bypass is severe. Do not test against anyone else's deployment —
only your own copy.

MIT licensed; by contributing you agree your work is under the same license.
