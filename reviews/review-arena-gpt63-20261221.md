# Arena GPT-6.3 cross-review — Gatekeeper (2026-12-21)

Credential note: the review was run by the parent agent in Arena
(gpt-6.3-astra-medium, quota restored 2026-12-21 12:18 CST). The verbatim
Arena text lives in the parent handoff and was NOT pasted into this file;
this is the implementation record of the items handed down, each
constructed locally before fixing. Do not cite this file as Arena原文.

Items handed down and disposition (all constructed, all previously allow):
1. Unknown-field rejection — {read_file, evilUnknown} allowed.
   Fix: top-level schema (KNOWN_FIELDS) + policy.allowedFields extension;
   unknown -> UNKNOWN_FIELD hold.
2. Duplicate keys — {type:read_file, Type:send_email} allowed; raw JSON
   duplicate keys silently last-wins. Fix: normalized-duplicate detection
   at every level (DUPLICATE_KEY) + parseActionJson() strict parser used
   by the CLI, rejects duplicate keys at any depth.
3. Tool identity normalization — {type:read_file, tool:send_email} and
   toolName:shell_exec allowed; readFile/mcp__ aliases were unknown.
   Fix: canonical normalizeType (camelCase, separators, mcp_/functions_/
   tools_ prefixes unify; deny/approval lists apply to aliases) +
   TOOL_MISMATCH hold when tool/toolName/action/function/operation
   disagrees with type.
4. Approval context binding — token bound only to action digest + optional
   DID. Fix: optional context digest (policy version/session/purpose)
   required identically at reserve/consume; self-approval rejected.
5. Config fail-closed — typo'd policy keys (denyAction, allowedHost)
   silently vanished while allows kept working; malformed lists crashed
   into generic hold. Fix: unknown policy keys and malformed field types
   -> MALFORMED_POLICY; mergePolicies throws on unknown keys.
6. Untrusted content cannot self-elevate — {approved:true, trusted:true,
   role:system} allowed. Fix: TRUST_CLAIM hold for authority-asserting
   keys at any depth; instruction text in content fields never changes
   the decision (tested both directions).

Regression: test/arena-gpt63.test.js (6 tests). Suite 65 -> 71, all pass.
One pre-existing test updated: innocent key names (shipping/author/monkey)
now declared via allowedFields, per the new schema contract.
Demo video overlay still says 65 tests — re-record/overlay before upload.
