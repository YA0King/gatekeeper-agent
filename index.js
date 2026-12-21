// Gatekeeper public API. Deterministic permission gate + tamper-evident
// audit + digest-bound human approval for AI agents. No LLM in the path.
export { evaluate, evaluateShadow, redact, scanPayload, snapshotAction, snapshotDigest, isSensitiveKey, isPrivateHost, normalizeHost, normalizeType, mergePolicies, DEFAULT_POLICY, MAX_DEPTH, DEPTH_EXCEEDED, SNAPSHOT_ERROR, AllowlistStore, checkResolvedAddresses, evaluateRedirectHop, parseActionJson, containsMnemonic, spendAmountOf } from "./src/policy.js";
export { AuditLog, actionDigest, canonical, digestEqual, fileAnchorSink, readAnchors } from "./src/audit.js";
export { ApprovalStore } from "./src/approval.js";
export { gate, createGate } from "./src/gatekeeper.js";
export { bindIdentity, authenticateOnly, authenticateViaEmailOtp } from "./src/t3.js";
