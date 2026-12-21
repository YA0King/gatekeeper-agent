export declare function assertKeyFormat(apiKey: string): string;
export declare function authenticateViaEmailOtp(opts: { email?: string; getOtpCode: () => Promise<string>; env?: string }): Promise<{ mode: string; env: string; tenantDid: string; balance: unknown }>;
export declare function authenticateOnly(opts?: { apiKey?: string; env?: string }): Promise<{ mode: string; env?: string; tenantDid: string | null; note?: string }>;
export declare function bindIdentity(): Promise<{ mode: string; env?: string; tenantDid?: string; orgDid?: string; agentDid?: string | null; agentApiKey?: string; note?: string; [k: string]: unknown }>;
