// Terminal 3 (T3N) identity binding, per @terminal3/t3n-sdk 5.49:
// T3nClient needs wasmComponent + trustAnchor + EthSign handler, then
// handshake() before authenticate(createEthAuthInput(address)).
// T3N_API_KEY is an Ethereum secp256k1 PRIVATE KEY issued by the claim page
// (https://www.terminal3.io/claim-page, work-email sign-in, shown once).
// It is used ONLY locally to sign the login challenge: never send it as a
// bearer token, never log it, never commit it. Without a key: clearly
// labelled offline mode, identical decisions.

const KEY_RE = /^0x[0-9a-fA-F]{64}$/;

export function assertKeyFormat(apiKey) {
  if (typeof apiKey !== "string" || !KEY_RE.test(apiKey.trim())) {
    throw new Error("T3N_API_KEY must be a 0x-prefixed 32-byte hex private key (value not shown)");
  }
  return apiKey.trim();
}

async function connect(apiKey, env) {
  const sdk = await import("@terminal3/t3n-sdk");
  sdk.setEnvironment(env);
  const address = sdk.eth_get_address(apiKey);
  const client = new sdk.T3nClient({
    trustAnchor: await sdk.resolveTrustAnchor(env),
    wasmComponent: await sdk.loadWasmComponent(),
    handlers: { EthSign: sdk.metamask_sign(address, undefined, apiKey) },
  });
  await client.handshake();
  const did = await client.authenticate(sdk.createEthAuthInput(address));
  const tenantDid = typeof did === "object" ? did.value ?? String(did) : did;
  if (!/^did:t3n:[0-9a-fA-F]{40}$/.test(tenantDid)) {
    throw new Error("authenticate() did not return a did:t3n DID");
  }
  return { client, tenantDid };
}

async function connectEmailOtp(email, getOtpCode, env) {
  const sdk = await import("@terminal3/t3n-sdk");
  sdk.setEnvironment(env);
  const client = new sdk.T3nClient({
    trustAnchor: await sdk.resolveTrustAnchor(env),
    wasmComponent: await sdk.loadWasmComponent(),
    handlers: {},
  });
  await client.handshake();
  const did = await client.authenticate(sdk.createEmailOtpAuthInput({ email, getOtpCode }));
  const tenantDid = typeof did === "object" ? did.value ?? String(did) : did;
  if (!/^did:t3n:[0-9a-fA-F]{40}$/.test(tenantDid)) throw new Error("authenticate() did not return a did:t3n DID");
  return { client, tenantDid };
}

/**
 * Keyless path: email-OTP login. DID is keyed on the email, so the same
 * address used for Google (OIDC) claim sign-in resolves to the same DID.
 * No private key needed. getOtpCode() must return the code from the inbox;
 * never log it. Credits: claim credits are linked to the claimed key, so
 * check balance before assuming org/agent creation can be paid from here.
 */
export async function authenticateViaEmailOtp(opts = {}) {
  if (!opts || typeof opts !== "object") throw new TypeError("options object required");
  for (const k of Object.keys(opts)) if (!["email","getOtpCode","env"].includes(k)) throw new TypeError(`unknown option '${k.slice(0,64)}' (config fail-closed)`);
  const { email = process.env.T3N_EMAIL, getOtpCode, env = process.env.T3N_ENV || "testnet" } = opts;
  if (typeof email !== "string" || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim()) || typeof getOtpCode !== "function")
    throw new Error("valid email and getOtpCode callback required");
  const { client, tenantDid } = await connectEmailOtp(email.trim().toLowerCase(), getOtpCode, env);
  let balance = null;
  try { balance = await client.getBalance?.(); } catch { balance = null; }
  return { mode: "t3n-email-otp", env, tenantDid, balance };
}

/** Authenticate only: prove the key, read back the canonical DID. No writes, no credits spent on org/agent creation. */
export async function authenticateOnly(opts = {}) {
  if (!opts || typeof opts !== "object") throw new TypeError("options object required (pass {apiKey}, not a bare key string)");
  for (const k of Object.keys(opts)) if (!["apiKey","env"].includes(k)) throw new TypeError(`unknown option '${k.slice(0,64)}' (config fail-closed)`);
  const { apiKey = process.env.T3N_API_KEY, env = process.env.T3N_ENV || "testnet" } = opts;
  if (!apiKey) return { mode: "offline", tenantDid: null, note: "T3N_API_KEY not set; offline mode" };
  const { tenantDid } = await connect(assertKeyFormat(apiKey), env);
  return { mode: "t3n", env, tenantDid };
}

export async function bindIdentity() {
  const apiKey = process.env.T3N_API_KEY;
  if (!apiKey) return { mode: "offline", agentDid: null, note: "T3N_API_KEY not set; offline mode" };
  const env = process.env.T3N_ENV || "testnet";
  const { client, tenantDid } = await connect(assertKeyFormat(apiKey), env);
  let orgDid = process.env.ORG_DID;
  if (!orgDid) {
    const org = await client.createOrganisation("Gatekeeper");
    orgDid = typeof org === "object" ? org.value ?? String(org) : org;
    console.error("[t3] organisation created; store ORG_DID=" + orgDid + " (creation is not idempotent)");
  }
  let agentDid = process.env.AGENT_DID;
  let agentApiKey;
  if (!agentDid) {
    const agent = await client.createAgent(orgDid, "Gatekeeper Agent");
    agentDid = typeof agent.agentDid === "object" ? agent.agentDid.value ?? String(agent.agentDid) : agent.agentDid;
    // Shown once by the network: hand it to the caller to store encrypted.
    // Never printed here; treat the return value as a secret.
    agentApiKey = agent.apiKey;
    console.error("[t3] agent created; store AGENT_DID=" + agentDid + " and the returned agentApiKey encrypted (not printed)");
  }
  return { mode: "t3n", env, tenantDid, orgDid, agentDid, ...(agentApiKey ? { agentApiKey } : {}) };
}
