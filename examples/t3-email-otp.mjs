// ============================================================
// Terminal 3 email-OTP login — keyless DID proof: the node
// emails a one-time code to the claim sign-in address; type it
// at the prompt (code is not logged). No private key involved.
// Run:  T3N_EMAIL=you@example.com node examples/t3-email-otp.mjs
// Expected output:
//   OTP code from inbox (not logged): ******
//   authenticated DID: did:t3n:<40 hex chars> (env=testnet)
//   balance: <credits or "unavailable">
// ============================================================
// Keyless DID proof via email OTP — no private key involved.
// Usage: T3N_EMAIL=you@example.com node examples/t3-email-otp.mjs
// Node emails a one-time code; type it at the hidden prompt. Prints DID.
import { authenticateViaEmailOtp } from "../src/t3.js";
import readline from "node:readline";

const email = process.env.T3N_EMAIL;
if (!email) { console.error("Set T3N_EMAIL to the claim sign-in email"); process.exit(2); }
const getOtpCode = () => new Promise((resolve) => {
  const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
  const onData = (c) => { if (!["\n","\r"].includes(String(c))) process.stderr.write("\b \b"); }; // mask echo
  process.stdin.on("data", onData);
  rl.question("OTP code from inbox (hidden, not logged): ", (a) => { process.stdin.off("data", onData); rl.close(); resolve(a.trim()); });
});
try {
  const r = await authenticateViaEmailOtp({ email, getOtpCode });
  console.log("authenticated DID:", r.tenantDid, `(env=${r.env})`);
  console.log("balance:", r.balance ?? "unavailable");
} catch (e) { console.error("authentication failed:", e.message); process.exit(1); }
