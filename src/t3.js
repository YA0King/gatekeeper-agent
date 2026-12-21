// Terminal 3 (T3N) identity binding, per @terminal3/t3n-sdk 5.49 README:
// T3nClient needs wasmComponent + trustAnchor + EthSign handler, then
// handshake() before authenticate(createEthAuthInput(address)).
// T3N_API_KEY is the ETH private key issued by the claim page
// (https://www.terminal3.io/claim-page, work-email sign-in, shown once).
// Without a key: clearly-labelled offline mode, identical decisions.
export async function bindIdentity() {
  const apiKey = process.env.T3N_API_KEY;
  if (!apiKey) return { mode: "offline", agentDid: null, note: "T3N_API_KEY not set; offline mode" };
  const sdk = await import("@terminal3/t3n-sdk");
  const env = process.env.T3N_ENV || "sandbox";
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
  let orgDid = process.env.ORG_DID;
  if (!orgDid) {
    const org = await client.createOrganisation("Gatekeeper");
    orgDid = typeof org === "object" ? org.value ?? String(org) : org;
    console.error("[t3] organisation created; store ORG_DID=" + orgDid + " (creation is not idempotent)");
  }
  let agentDid = process.env.AGENT_DID;
  if (!agentDid) {
    const agent = await client.createAgent(orgDid, "Gatekeeper Agent");
    agentDid = typeof agent.agentDid === "object" ? agent.agentDid.value ?? String(agent.agentDid) : agent.agentDid;
    console.error("[t3] agent created; store AGENT_DID=" + agentDid + " and its apiKey securely (not printed)");
  }
  return { mode: "t3n", tenantDid, orgDid, agentDid };
}
