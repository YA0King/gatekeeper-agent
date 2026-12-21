// Micro-benchmarks: decision latency, redaction, chain verify at scale.
import { evaluate, redact, DEFAULT_POLICY } from "../src/policy.js";
import { AuditLog } from "../src/audit.js";
const bench = (name, n, fn) => { const t = performance.now(); for (let i = 0; i < n; i++) fn(i); const ms = performance.now() - t;
  console.log(`${name}: ${n} ops in ${ms.toFixed(1)}ms (${(ms / n * 1000).toFixed(1)}us/op, ${Math.round(n / ms * 1000)} ops/s)`); };
bench("evaluate clean search", 20000, () => evaluate({ type: "search_web", query: "free hackathons" }));
bench("evaluate nested action", 20000, () => evaluate({ type: "read_page", host: "example.com", params: { url: "https://example.com/x", total: 0 } }, { ...DEFAULT_POLICY, allowedHosts: ["example.com"] }));
bench("redact 1KB note", 20000, () => redact({ note: "hello ".repeat(170) }));
bench("evaluate 60KB payload", 200, () => evaluate({ type: "summarize", text: "word ".repeat(12000) }));
const log = new AuditLog(null, { hmacKey: "bench" });
bench("audit append (in-memory, HMAC)", 5000, (i) => log.append({ agentDid: "did:t3n:bench", action: { type: "search_web", q: i }, decision: "allow", reasons: [] }));
bench("audit verify 5000 entries", 20, () => log.verify());
