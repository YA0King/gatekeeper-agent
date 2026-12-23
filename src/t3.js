// Terminal 3 (T3N) identity binding, per @terminal3/t3n-sdk 5.49:
// T3nClient needs wasmComponent + trustAnchor + EthSign handler, then
// handshake() before authenticate(createEthAuthInput(address)).
// T3N_API_KEY is an Ethereum secp256k1 PRIVATE KEY issued by the claim page
// (https://www.terminal3.io/claim-page, work-email sign-in, shown once).
// It is used ONLY locally to sign the login challenge: never send it as a
// bearer token, never log it, never commit it. Without a key: clearly
// labelled offline mode, identical decisions.

const KEY_RE = /^0x[0-9a-fA-F]{64}$/;
// Round-45: env was passed to the SDK unvalidated (any string, incl.
// control chars / non-strings from opts). Environment names are
// short lowercase identifiers (testnet/mainnet/...).
function assertEnv(env) {
  if (typeof env !== "string" || !/^[a-z][a-z0-9-]{0,31}$/.test(env))
    throw new TypeError("env must be a short lowercase environment name (config fail-closed)");
  return env;
}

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
  for (const k of Object.keys(opts)) if (!["email","getOtpCode","env","timeoutMs"].includes(k)) throw new TypeError(`unknown option '${k.slice(0,64)}' (config fail-closed)`);
  const { email = process.env.T3N_EMAIL, getOtpCode, env = process.env.T3N_ENV || "testnet", timeoutMs } = opts;
  assertEnv(env);
  const limit = resolveTimeoutMs(timeoutMs);
  // Round-45: control characters / oversized email rejected, not
  // handed to the SDK (header/log injection surface).
  if (typeof email !== "string" || email.trim().length > 254
      || /[\u0000-\u001f\u007f]/.test(email)
      || !/^[^\s@]{1,64}@[^\s@]+\.[^\s@]+$/.test(email.trim()) || typeof getOtpCode !== "function")
    throw new Error("valid email and getOtpCode callback required");
  if (limit === 0) throw new Error("authenticateViaEmailOtp timed out after 0ms");
  // Bounded like authenticateOnly (round36): default 15s, env
  // GATEKEEPER_AUTH_TIMEOUT_MS, max 300s. The bound covers the OTP
  // callback too, so a human typing a code should pass a larger
  // timeoutMs; a hung SDK/network/callback must not hang the caller.
  return withTimeout((async () => {
    const { client, tenantDid } = await connectEmailOtp(email.trim().toLowerCase(), getOtpCode, env);
    let balance = null;
    try { balance = await client.getBalance?.(); } catch { balance = null; }
    return { mode: "t3n-email-otp", env, tenantDid, balance };
  })(), limit, "authenticateViaEmailOtp");
}

function resolveTimeoutMs(v) {
  const raw = v === undefined ? process.env.GATEKEEPER_AUTH_TIMEOUT_MS : v;
  if (raw === undefined || raw === null || raw === "") return 15_000;
  const n = typeof raw === "string" ? (/^\d+$/.test(raw.trim()) ? Number(raw.trim()) : NaN) : raw;
  if (!Number.isInteger(n) || n < 0 || n > 300_000)
    throw new TypeError("timeoutMs must be an integer 0..300000 (config fail-closed)");
  return n;
}
async function withTimeout(promise, timeoutMs, label) {
  if (timeoutMs === 0) { promise.catch(() => {}); throw new Error(label + " timed out after 0ms"); }
  let timer;
  try {
    return await Promise.race([
      promise,
      new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(label + " timed out after " + timeoutMs + "ms")), timeoutMs); }),
    ]);
  } finally { clearTimeout(timer); promise.catch(() => {}); } // late rejection must not crash the CLI
}

/** Authenticate only: prove the key, read back the canonical DID. No writes, no credits spent on org/agent creation. Bounded by timeoutMs (default 15s, env GATEKEEPER_AUTH_TIMEOUT_MS): a hung SDK/network must not hang the CLI. */
export async function authenticateOnly(opts = {}) {
  if (!opts || typeof opts !== "object") throw new TypeError("options object required (pass {apiKey}, not a bare key string)");
  for (const k of Object.keys(opts)) if (!["apiKey","env","timeoutMs"].includes(k)) throw new TypeError(`unknown option '${k.slice(0,64)}' (config fail-closed)`);
  const { apiKey = process.env.T3N_API_KEY, env = process.env.T3N_ENV || "testnet", timeoutMs } = opts;
  assertEnv(env);
  const limit = resolveTimeoutMs(timeoutMs);
  if (!apiKey) return { mode: "offline", tenantDid: null, note: "T3N_API_KEY not set; offline mode" };
  const key = assertKeyFormat(apiKey);
  if (limit === 0) throw new Error("authenticateOnly timed out after 0ms");
  const { tenantDid } = await withTimeout(connect(key, env), limit, "authenticateOnly");
  return { mode: "t3n", env, tenantDid };
}

export async function bindIdentity(opts = {}) {
  if (!opts || typeof opts !== "object" || Array.isArray(opts)) throw new TypeError("options object required");
  for (const k of Object.keys(opts)) if (!["env","timeoutMs"].includes(k)) throw new TypeError(`unknown option '${k.slice(0,64)}' (config fail-closed)`);
  const limit = resolveTimeoutMs(opts.timeoutMs);
  const apiKey = process.env.T3N_API_KEY;
  if (!apiKey) return { mode: "offline", agentDid: null, note: "T3N_API_KEY not set; offline mode" };
  const env = assertEnv(opts.env || process.env.T3N_ENV || "testnet");
  const key = assertKeyFormat(apiKey);
  if (limit === 0) throw new Error("bindIdentity timed out after 0ms");
  // Bounded like authenticateOnly (round36). Timeout does not cancel
  // the underlying SDK calls: a createOrganisation/createAgent that
  // lands after the bound still happened (creation is not
  // idempotent), so reconcile ORG_DID/AGENT_DID before retrying.
  return withTimeout(bindIdentityInner(key, env), limit, "bindIdentity");
}

async function bindIdentityInner(apiKey, env) {
  const { client, tenantDid } = await connect(apiKey, env);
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
