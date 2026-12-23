// Gatekeeper public API. Deterministic permission gate + tamper-evident
// audit + digest-bound human approval for AI agents. No LLM in the path.
// Round 36: DDNS/builder tenant parents, keys.json/*_key + public-
// cert FP, language/*Body code carriers, nested/app schemes, fetch
// plain-text body, name identity, schemeless webhooks, type-enum
// join FP, plain/b64 long-anchor Vigenere (unconstrained-residue
// branching), glpat Caesar, 5s scan budget fail-closed, approval
// quota {ok:false}, bindIdentity/OTP timeout.
export { evaluate, evaluateShadow, redact, scanPayload, snapshotAction, snapshotDigest, isSensitiveKey, isPrivateHost, normalizeHost, normalizeType, mergePolicies, DEFAULT_POLICY, MAX_DEPTH, DEPTH_EXCEEDED, SNAPSHOT_ERROR, AllowlistStore, normalizeAllowlistEntry, isMalformedAllowlistEntry, isDeniedAction, checkResolvedAddresses, evaluateRedirectHop, parseActionJson, containsMnemonic, spendAmountOf, withScanDeadline, SCAN_BUDGET_MS, MAX_SNAPSHOT_STRING } from "./src/policy.js";
export { AuditLog, actionDigest, canonical, digestEqual, fileAnchorSink, readAnchors } from "./src/audit.js";
export { ApprovalStore } from "./src/approval.js";
export { gate, createGate } from "./src/gatekeeper.js";
export { bindIdentity, authenticateOnly, authenticateViaEmailOtp } from "./src/t3.js";
