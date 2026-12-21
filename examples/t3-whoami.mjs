// Prove a Terminal 3 key locally and print the canonical did:t3n.
// The key signs the login challenge on this machine only; it is never
// sent to the server, logged, or written to a file.
//
// Usage (key stays out of shell history via the hidden prompt):
//   node examples/t3-whoami.mjs            # prompts, input hidden
//   T3N_ENV=testnet node examples/t3-whoami.mjs
// Or, in your own terminal only:
//   export T3N_API_KEY=0x...               # your claimed private key
//   node examples/t3-whoami.mjs
// Equivalent CLI:  npx t3n whoami --env testnet   (reads T3N_API_KEY)
import { authenticateOnly } from "../src/t3.js";

async function promptHidden(label) {
  if (!process.stdin.isTTY) return null;
  process.stdout.write(label);
  process.stdin.setRawMode(true);
  process.stdin.resume();
  let buf = "";
  return new Promise((resolve) => {
    const onData = (chunk) => {
      for (const ch of chunk.toString()) {
        if (ch === "\r" || ch === "\n") {
          process.stdin.setRawMode(false);
          process.stdin.pause();
          process.stdin.off("data", onData);
          process.stdout.write("\n");
          resolve(buf);
          return;
        }
        if (ch === "\u0003") process.exit(130);
        if (ch === "\u007f") buf = buf.slice(0, -1);
        else buf += ch;
      }
    };
    process.stdin.on("data", onData);
  });
}

let apiKey = process.env.T3N_API_KEY;
if (!apiKey) apiKey = await promptHidden("Paste T3N_API_KEY (hidden, local signing only): ");
if (!apiKey) {
  console.error("No key provided. Claim one at https://www.terminal3.io/claim-page and paste it here, in your own terminal — never in chat.");
  process.exit(2);
}
try {
  const { tenantDid, env } = await authenticateOnly({ apiKey });
  console.log("authenticated DID:", tenantDid, `(env=${env})`);
  console.log("Next: set ORG_DID/AGENT_DID after first bindIdentity() run; creation is not idempotent and spends credits.");
} catch (e) {
  console.error("authentication failed:", e.message);
  process.exit(1);
} finally {
  apiKey = null;
}
