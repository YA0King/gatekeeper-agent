// Performance benchmarks: evaluate / redact / containsMnemonic latency and
// throughput at small, medium and large inputs, plus audit append/verify.
// Method: warmup, then timed loops; median of 3 rounds per case.
// Machine info is printed so numbers in the README can be reproduced.
import os from "node:os";
import { evaluate, redact, containsMnemonic, DEFAULT_POLICY } from "../src/policy.js";
import { AuditLog } from "../src/audit.js";

const cpu = os.cpus()[0]?.model ?? "unknown CPU";
console.log(`node ${process.version} | ${os.platform()} ${os.arch()} | ${cpu} x${os.cpus().length}`);

function bench(name, n, fn) {
  for (let i = 0; i < Math.min(n, 2000); i++) fn(i); // warmup / JIT
  const rounds = [];
  for (let r = 0; r < 3; r++) {
    const t = performance.now();
    for (let i = 0; i < n; i++) fn(i);
    rounds.push(performance.now() - t);
  }
  rounds.sort((a, b) => a - b);
  const ms = rounds[1]; // median
  const us = (ms / n) * 1000;
  const ops = Math.round(n / ms * 1000);
  console.log(`${name}: ${us.toFixed(1)}us/op, ${ops.toLocaleString("en-US")} ops/s (${n} ops, median of 3)`);
  return { name, us, ops };
}

const results = [];
results.push(bench("evaluate small (search_web query)", 20000,
  () => evaluate({ type: "search_web", query: "free hackathons" })));
results.push(bench("evaluate medium (nested read_page, allowlisted host)", 20000,
  () => evaluate(
    { type: "read_page", host: "example.com", params: { url: "https://example.com/x", total: 0 } },
    { ...DEFAULT_POLICY, allowedHosts: ["example.com"] })));
results.push(bench("evaluate large (~60KB summarize payload)", 200,
  () => evaluate({ type: "summarize", text: "word ".repeat(12000) })));

results.push(bench("redact small (short note)", 20000,
  () => redact({ note: "order 12345678 shipped, see you at 3pm" })));
results.push(bench("redact medium (~1KB note)", 20000,
  () => redact({ note: "hello world, this is a normal note. ".repeat(28) })));
results.push(bench("redact large (~60KB text)", 200,
  () => redact({ text: "lorem ipsum dolor sit amet ".repeat(2200) })));

results.push(bench("containsMnemonic English prose (~200 chars)", 20000,
  () => containsMnemonic("the quick brown fox jumps over the lazy dog near the river bank while the sun is shining brightly today and everyone is happy about the weather forecast for tomorrow morning")));
results.push(bench("containsMnemonic long word run (7000 words)", 20,
  () => containsMnemonic("abandon ".repeat(7000))));
results.push(bench("containsMnemonic Chinese prose (~200 chars)", 20000,
  () => containsMnemonic("今天天气晴朗我们一起去公园散步聊天喝茶看风景心情非常愉快希望明天也能这样放松地度过美好的一天大家都很开心".repeat(3))));

const log = new AuditLog(null, { hmacKey: "bench" });
results.push(bench("audit append (in-memory, HMAC)", 5000,
  (i) => log.append({ agentDid: "did:t3n:bench", action: { type: "search_web", q: i }, decision: "allow", reasons: [] })));
results.push(bench("audit verify 5000 entries", 5, () => log.verify()));
