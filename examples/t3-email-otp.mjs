// Keyless DID proof via email OTP — no private key involved.
// Usage: T3N_EMAIL=you@example.com node examples/t3-email-otp.mjs
// Node emails a one-time code; type it at the hidden prompt. Prints DID.
import { authenticateViaEmailOtp } from "../src/t3.js";
import readline from "node:readline";

const email = process.env.T3N_EMAIL;
if (!email) { console.error("Set T3N_EMAIL to the claim sign-in email"); process.exit(2); }
const getOtpCode = () => new Promise((resolve) => {
  const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
  rl.question("OTP code from inbox (not logged): ", (a) => { rl.close(); resolve(a.trim()); });
});
try {
  const r = await authenticateViaEmailOtp({ email, getOtpCode });
  console.log("authenticated DID:", r.tenantDid, `(env=${r.env})`);
  console.log("balance:", r.balance ?? "unavailable");
} catch (e) { console.error("authentication failed:", e.message); process.exit(1); }
