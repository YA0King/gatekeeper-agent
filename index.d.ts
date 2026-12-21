// Type declarations for gatekeeper-agent (hand-written, zero-build).
export type Decision = "allow" | "require_approval" | "deny";
export interface Verdict { decision: Decision; reasons: string[]; codes: string[]; allowlistVersion?: number; seq?: number; hash?: string; shadow?: { decision: Decision; wouldChange: boolean; wouldLoosen: boolean }; }
export interface Policy {
  allowActions: string[]; denyActions?: string[]; approvalActions?: string[];
  maxAutoAmountUsd?: number; approvalDataClasses?: string[];
  allowedHosts?: string[] | { version: number; hosts: readonly string[]; digest: string } | null;
  maxPayloadBytes?: number; allowedFields?: string[];
}
export declare const DEFAULT_POLICY: Policy;
export declare function evaluate(action: unknown, policy?: Policy): Verdict;
export declare function evaluateShadow(action: unknown, livePolicy: Policy, candidatePolicy: Policy): Verdict & { shadow: { decision: Decision; reasons: string[]; codes: string[] }; wouldChange: boolean; wouldLoosen: boolean };
export declare function redact<T>(value: T): T;
export declare function scanPayload(action: unknown): boolean;
export declare function containsMnemonic(text: string): boolean;
export declare function snapshotAction<T>(value: T): Readonly<T>;
export declare function isSensitiveKey(key: string): boolean;
export declare function isPrivateHost(host: string): boolean;
export declare function normalizeHost(raw: unknown): string | null;
export declare function normalizeType(t: unknown): string;
export declare function mergePolicies(...policies: Policy[]): Policy;
export declare function parseActionJson(text: string): unknown;
export declare function checkResolvedAddresses(addresses: string[] | string): Verdict;
export declare function evaluateRedirectHop(opts: { from?: string; location: string; policy?: Policy; resolvedAddresses?: string[]; hop?: number; maxHops?: number }): Verdict & { hop?: number; host?: string };
export declare const MAX_DEPTH: number;
export declare const DEPTH_EXCEEDED: Readonly<{ __gatekeeper_depth_exceeded: true }>;
export declare const SNAPSHOT_ERROR: Readonly<{ __gatekeeper_snapshot_error: true }>;
export declare class AllowlistStore {
  constructor(hosts?: string[], version?: number);
  current(): Readonly<{ version: number; hosts: readonly string[]; digest: string }>;
  publish(hosts: string[], opts?: { expectedVersion?: number }): Readonly<{ version: number; hosts: readonly string[]; digest: string }>;
}
export declare class AuditLog {
  constructor(path?: string | null, opts?: { hmacKey?: string } | string);
  append(e: { agentDid?: string; action: unknown; decision: Decision; reasons: string[]; approver?: string | null }): { seq: number; hash: string; [k: string]: unknown };
  verify(expectedHead?: string | null): { ok: boolean; entries?: number; head?: string; keyed?: boolean; at?: number; why?: string };
  checkpoint(): { entries: number; head: string; keyed: boolean; exportedAt: string; headMac?: string };
  anchor(sink: ((cp: unknown) => unknown) | { put(cp: unknown): unknown } | { append(cp: unknown): unknown }): Promise<unknown>;
  verifyAgainstAnchor(cp: unknown): { ok: boolean; why?: string; anchoredEntries?: number; entries?: number; head?: string };
  analytics(): { totalDecisions: number; uniqueAgentDids: number; byDecision: Record<string, number>; chainValid: boolean; keyed: boolean; head: string; generatedAt: string };
}
export declare function actionDigest(action: unknown): string;
export declare function canonical(value: unknown): string;
export declare function digestEqual(a: string, b: string): boolean;
export declare function fileAnchorSink(path: string): { put(cp: unknown): void };
export declare function readAnchors(path: string): Array<{ entries: number; head: string; [k: string]: unknown }>;
export declare class ApprovalStore {
  constructor(ttlMs?: number | { ttlMs?: number; clockSkewMs?: number; reserveTtlMs?: number; maxPending?: number; now?: () => number }, opts?: { clockSkewMs?: number; reserveTtlMs?: number; maxPending?: number; now?: () => number });
  request(action: unknown, agentDid?: string | null, context?: unknown): string;
  approve(id: string, approver: string): { ok: boolean; why?: string };
  reserve(id: string, action: unknown, agentDid?: string | null, context?: unknown): { ok: boolean; why?: string; reservationId?: string; approver?: string };
  commit(reservationId: string): { ok: boolean; why?: string; approver?: string };
  rollback(reservationId: string): { ok: boolean; why?: string; id?: string };
  consume(id: string, action: unknown, agentDid?: string | null, context?: unknown): { ok: boolean; why?: string; approver?: string };
}
export interface GateOptions { policy?: Policy; shadowPolicy?: Policy | null; log: AuditLog; identity?: { agentDid?: string; mode?: string }; }
export declare function gate(action: unknown, opts: GateOptions): Promise<Verdict>;
export declare function createGate(opts: GateOptions & { maxActionsPerMinute?: number; maxSpendUsdPerHour?: number | null; now?: () => number }): {
  gate(action: unknown): Promise<Verdict>;
  stats(): { actionsLastMinute: number; spendLastHourUsd: number };
};
export declare function bindIdentity(): Promise<{ mode: string; agentDid?: string; [k: string]: unknown }>;
export declare function authenticateOnly(opts?: { apiKey?: string; env?: string }): Promise<{ did: string; [k: string]: unknown }>;
export declare function authenticateViaEmailOtp(opts: { email?: string; getOtpCode: () => Promise<string>; env?: string }): Promise<{ did: string; [k: string]: unknown }>;
