// Type declarations for gatekeeper-agent (hand-written, zero-build).
export type Decision = "allow" | "require_approval" | "deny";
export interface Verdict { decision: Decision; reasons: string[]; codes: string[]; allowlistVersion?: number; snapshotDigest?: string | null; seq?: number; hash?: string; shadow?: { decision: Decision; wouldChange: boolean; wouldLoosen: boolean }; }
export interface Policy {
  allowActions: string[]; denyActions?: string[]; approvalActions?: string[];
  maxAutoAmountUsd?: number; approvalDataClasses?: string[];
  allowedHosts?: string[] | { version: number; hosts: readonly string[]; digest: string; mac?: string } | null; // bare entry = exact host; "*.parent" = explicit subdomain grant (round41)
  maxPayloadBytes?: number; allowedFields?: string[]; redirectContract?: string;
}
// Partial policy for mergePolicies()/AllowlistStore.policy(): merging
// takes fragments, evaluate() takes a full Policy (allowActions req).
export type PartialPolicy = Partial<Policy>;
export declare const DEFAULT_POLICY: Readonly<Policy & { allowActions: readonly string[]; denyActions: readonly string[]; approvalActions: readonly string[]; approvalDataClasses: readonly string[]; allowedFields: readonly string[] }>;
export declare function evaluate(action: unknown, policy?: Policy): Verdict;
export declare function evaluateShadow(action: unknown, livePolicy: Policy | undefined, candidatePolicy: Policy): Verdict & { shadow: { decision: Decision; reasons: string[]; codes: string[] }; wouldChange: boolean; wouldLoosen: boolean };
export declare function redact(value: unknown): unknown;
export declare function scanPayload(action: unknown): boolean;
export declare function containsMnemonic(text: string): boolean;
export declare function spendAmountOf(action: unknown): number;
export declare function snapshotAction(value: unknown): unknown;
export declare function snapshotDigest(value: unknown): string | null; // frozen plain-data copy, or DEPTH_EXCEEDED/SNAPSHOT_ERROR marker
export declare function isSensitiveKey(key: string, value?: unknown): boolean;
export declare function isPrivateHost(host: string): boolean;
export declare function normalizeHost(raw: unknown): string | null;
export declare function normalizeAllowlistEntry(raw: unknown): string | null;
export declare function isMalformedAllowlistEntry(raw: unknown, opts?: { allowServiceParent?: boolean; allowTenantParent?: boolean }): boolean;
export declare function isDeniedAction(action: unknown, policy?: Policy): boolean;
export declare function normalizeType(t: unknown): string;
export declare function mergePolicies(...policies: PartialPolicy[]): Policy;
export declare function parseActionJson(text: string): unknown;
export declare function checkResolvedAddresses(addresses: string[] | string): Verdict;
export declare function evaluateRedirectHop(opts: { from?: string; location: string; policy?: Policy; resolvedAddresses?: string[]; hop?: number; maxHops?: number }): Verdict & { hop?: number; host?: string };
export declare const MAX_DEPTH: number;
export declare const SCAN_BUDGET_MS: number;
export declare const MAX_SNAPSHOT_STRING: number;
export declare function withScanDeadline<T>(ms: number, fn: () => T): T;
export declare const DEPTH_EXCEEDED: Readonly<{ __gatekeeper_depth_exceeded: true }>;
export declare const SNAPSHOT_ERROR: Readonly<{ __gatekeeper_snapshot_error: true }>;
export declare class AllowlistStore {
  constructor(hosts?: string[], version?: number, opts?: { key?: string });
  current(): Readonly<{ version: number; hosts: readonly string[]; digest: string; mac?: string }>;
  publish(hosts: string[], opts?: { expectedVersion?: number }): Readonly<{ version: number; hosts: readonly string[]; digest: string; mac?: string }>;
  policy(base?: PartialPolicy): Policy;
}
export declare class AuditLog {
  constructor(path?: string | null, opts?: { hmacKey?: string; maxFileBytes?: number } | string);
  append(e: { agentDid?: string; action: unknown; decision: Decision; reasons: string[]; approver?: string | null }): { seq: number; hash: string; [k: string]: unknown };
  verify(expectedHead?: string | null): { ok: boolean; entries?: number; head?: string; keyed?: boolean; at?: number; why?: string };
  checkpoint(): { entries: number; head: string; keyed: boolean; exportedAt: string; headMac?: string };
  anchor(sink: ((cp: unknown) => unknown) | { put(cp: unknown): unknown } | { append(cp: unknown): unknown }): Promise<unknown>;
  verifyAgainstAnchor(cp: unknown): { ok: boolean; why?: string; anchoredEntries?: number; entries?: number; head?: string };
  recoverIncompleteTail(): { ok: boolean; why?: string; droppedChars?: number; entries?: number; head?: string };
  analytics(): { totalDecisions: number; uniqueAgentDids: number; didAttribution: string; byDecision: Record<string, number>; chainValid: boolean; stale: boolean; keyed: boolean; head: string; generatedAt: string };
}
export declare function actionDigest(action: unknown): string;
export declare function canonical(value: unknown): string;
export declare function digestEqual(a: string, b: string): boolean;
export declare function fileAnchorSink(path: string): { put(cp: unknown): void };
export declare function readAnchors(path: string): Array<{ entries: number; head: string; [k: string]: unknown }>;
export declare class ApprovalStore {
  constructor(ttlMs?: number | { ttlMs?: number; clockSkewMs?: number; reserveTtlMs?: number; maxPending?: number; now?: () => number }, opts?: { clockSkewMs?: number; reserveTtlMs?: number; maxPending?: number; now?: () => number });
  request(action: unknown, agentDid?: string | null, context?: unknown): string | { ok: false; why: string }; // {ok:false} for hostile/un-digestible actions and quota refusal (round36)
  approve(id: string, approver: string): { ok: boolean; why?: string };
  reserve(id: string, action: unknown, agentDid?: string | null, context?: unknown): { ok: boolean; why?: string; reservationId?: string; approver?: string; action?: unknown };
  commit(reservationId: string): { ok: boolean; why?: string; approver?: string; action?: unknown };
  rollback(reservationId: string): { ok: boolean; why?: string; id?: string };
  consume(id: string, action: unknown, agentDid?: string | null, context?: unknown): { ok: boolean; why?: string; approver?: string; action?: unknown };
  readonly size: number;
  pendingCount(): number;
}
export interface GateOptions { policy?: Policy; shadowPolicy?: Policy | null; log: AuditLog; identity?: { agentDid?: string; mode?: string }; }
export declare function gate(action: unknown, opts: GateOptions): Promise<Verdict>;
export declare function createGate(opts: GateOptions & { maxActionsPerMinute?: number; maxSpendUsdPerHour?: number | null; maxEgressBytesPerMinute?: number | null; now?: () => number }): {
  gate(action: unknown): Promise<Verdict>;
  reserveSpend(action: unknown): { ok: boolean; id: string | null; amt: number; why?: string; action?: unknown; snapshotDigest?: string | null };
  commitSpend(id: string): { ok: boolean; amt?: number; why?: string };
  releaseSpend(id: string): { ok: boolean; why?: string };
  recordSpend(action: unknown): { ok: boolean; overCap: boolean; actionsLastMinute: number; spendLastHourUsd: number; velocitySuppressed: number; action?: unknown; snapshotDigest?: string | null };
  stats(): { actionsLastMinute: number; spendLastHourUsd: number; committedSpendLastHourUsd: number; pendingSpendUsd: number; pendingSpendLastHourUsd: number; egressBytesLastMinute: number; velocitySuppressed: number; denySuppressed: number };
};
export declare function bindIdentity(opts?: { env?: string; timeoutMs?: number }): Promise<{ mode: string; env?: string; tenantDid?: string; orgDid?: string; agentDid?: string | null; agentApiKey?: string; note?: string; [k: string]: unknown }>;
export declare function authenticateOnly(opts?: { apiKey?: string; env?: string; timeoutMs?: number }): Promise<{ mode: string; env?: string; tenantDid: string | null; note?: string }>;
export declare function authenticateViaEmailOtp(opts: { email?: string; getOtpCode: () => Promise<string>; env?: string; timeoutMs?: number }): Promise<{ mode: string; env: string; tenantDid: string; balance: unknown }>;
