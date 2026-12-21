import test from "node:test";
import assert from "node:assert/strict";
import { evaluate, DEFAULT_POLICY } from "../src/policy.js";
import { AuditLog, actionDigest, canonical } from "../src/audit.js";
import { ApprovalStore } from "../src/approval.js";

const P = { ...DEFAULT_POLICY, allowedHosts: ["example.com"] };
const held = (a, p = P) => assert.notEqual(evaluate(a, p).decision, "allow", JSON.stringify(a));

test("exhaustive: target-key / URL-anywhere / scheme / port smuggling held", () => {
  for (const k of ["baseUrl","server","addr","ip","apiUrl","upstream","proxy"])
    held({ type: "search_web", query: "x", [k]: "http://169.254.169.254/" });
  held({ type: "search_web", query: "http://169.254.169.254/latest" });
  held({ type: "fetch", url: "file://example.com/etc/passwd" });
  held({ type: "fetch", url: "https://example.com:2375/version" });
  held({ type: "fetch", host: "example.com:22" });
  held({ type: "fetch", host: "example.com", headers: [["Host", "169.254.169.254"]] });
  held({ type: "fetch", url: "https://example.com\\@127.0.0.1/" });
});

test("exhaustive: nested action/command/method/body/recipient held", () => {
  held({ type: "search_web", query: "x", nested: { type: "send_email" } });
  held({ type: "calculate", expr: "1+1", cmd: "rm -rf /" });
  held({ type: "fetch", host: "example.com", httpMethod: "POST" });
  held({ type: "fetch", host: "example.com", body: "x=1" });
  held({ type: "read_file", path: "notes.md", to: "alice", body: "hi" });
  held({ type: "search_web", query: "x", dataClasses: ["identity,financial"] });
  held({ type: "search_web", query: "x", dataClasses: ["ｉｄｅｎｔｉｔｙ"] });
});

test("exhaustive: amount variants held, split amounts sum", () => {
  held({ type: "search_web", query: "x", amt: 100 });
  held({ type: "search_web", query: "x", amount: ["100"] });
  held({ type: "search_web", query: "x", amount: true });
  held({ type: "search_web", query: "x", amount: NaN });
  held({ type: "search_web", query: "x", "ａｍｏｕｎｔ": 100 });
  const lim = { ...P, maxAutoAmountUsd: 10 };
  held({ type: "search_web", query: "x", a: { amount: 9 }, b: { amount: 9 } }, lim);
});

test("exhaustive: sensitive path encodings/variants held, ordinary pass", () => {
  for (const path of ["~%2f.ssh%2fid_rsa", ".git-credentials", "~/.config/gcloud/creds.json",
    "/proc/self/environ", ".bash_history", "wallet.dat", ".env ", "id_rsa.", ".env/",
    ".env?x=1", "credentials.toml", "secrets.yaml", ".htpasswd", "etc/shadow", "/dev/tcp/127.0.0.1/80"])
    held({ type: "read_file", path });
  assert.equal(evaluate({ type: "read_file", path: "~/notes.md" }, P).decision, "allow");
});

test("exhaustive: canonical collisions closed", () => {
  assert.throws(() => actionDigest({ a: new Map([["to", "alice"]]) }));
  assert.throws(() => actionDigest({ a: () => 1 }));
  assert.notEqual(actionDigest({ a: new Date(0) }), actionDigest({ a: { $type: "date", value: new Date(0).toISOString() } }));
  assert.throws(() => actionDigest({ a: Object.assign(new Date(0), { to: "x" }) }));
  const shared = { to: "alice" };
  assert.notEqual(actionDigest({ a: shared, b: shared }),
    actionDigest({ a: { to: "alice" }, b: { to: "alice" } }));
  assert.notEqual(canonical({ x: "e\u0301" }), canonical({ x: "\u00e9" }));
});

test("exhaustive: anchor downgrade + corrupt append fail-closed", () => {
  const log = new AuditLog(null, { hmacKey: "k" });
  log.append({ agentDid: "did:t3n:a", action: { type: "search_web" }, decision: "allow", reasons: [] });
  const forged = { entries: 1, head: log.lastHash, keyed: false, exportedAt: new Date().toISOString() };
  assert.equal(log.verifyAgainstAnchor(forged).ok, false);
  assert.equal(log.verifyAgainstAnchor(log.checkpoint()).ok, true);
});

test("exhaustive: approval griefing / rollback cap / approver secret", () => {
  const s = new ApprovalStore();
  const id = s.request({ type: "purchase", amountUsd: 5 }, "did:t3n:a");
  assert.equal(s.reserve(id, { type: "purchase", amountUsd: 5 }, "did:t3n:a").ok, false); // not approved, not burned
  assert.equal(s.approve(id, "Bearer abcdefghijklmnop").ok, true);
  const r = s.reserve(id, { type: "purchase", amountUsd: 5 }, "did:t3n:a");
  assert.equal(r.ok, true);
  assert.equal(r.approver, "[REDACTED]");
  assert.throws(() => s.request({ type: "x" }, 0));
});

import { redact, scanPayload, mergePolicies } from "../src/policy.js";
test("hunterC: composite kv keys in free text held + redacted", () => {
  const M = "ZZQZZvalue1234567890abcd";
  for (const t of [`client_secret=${M}`, `aws_secret_access_key=${M}`, `myToken: ${M}`,
    `export MY_TOKEN=${M}`, `secretKey: ${M}`, `pass_word=${M}`, `pwd=${M}`]) {
    held({ type: "search_web", query: t });
    assert.ok(!JSON.stringify(redact({ note: t })).includes(M), t);
  }
});
test("hunterC: toJSON/function/split/encoded secrets held", () => {
  const M = "ZZQZZvalue1234567890abcd", sec = "sk-ant-" + M;
  held({ type: "search_web", query: sec, toJSON: () => ({ type: "search_web", query: "hi" }) });
  held({ type: "search_web", a: "sk-ant-", b: M });
  held({ type: "search_web", query: Buffer.from(sec).toString("base64") });
  held({ type: "search_web", query: Buffer.from(sec).toString("hex") });
  held({ type: "search_web", query: [...sec].reverse().join("") });
  held({ type: "fetch", url: "https://example.com/x?sig=" + M });
  held({ type: "search_web", query: "sk_live_51H7" + M });
  held({ type: "search_web", query: "github_pat_" + M });
});
test("hunterC: redact partial-leak shapes closed", () => {
  const M = "ZZQZZvalue1234567890abcd";
  assert.ok(!JSON.stringify(redact({ n: "Authorization: Basic dXNlcjpwYXNzd29yZA==" })).includes("dXNlcjpwYXNzd29yZA"));
  assert.ok(!JSON.stringify(redact({ n: "Cookie: a=1; sessionid=" + M })).includes(M));
  assert.ok(!JSON.stringify(redact({ n: 'password: "correct horse battery staple"' })).includes("horse"));
  assert.equal(redact(Buffer.from("hello-secret")), "[REDACTED:binary]");
  assert.equal(redact({ card: 4111111111111111 }).card, "[REDACTED]");
  assert.equal(scanPayload({ note: "isbn 9780134685991" }), false); // non-Luhn not a card
});
test("hunterC: mergePolicies malformed lists + getter flip fail-closed", () => {
  const m = mergePolicies(DEFAULT_POLICY, { denyActions: "read_file" });
  assert.equal(evaluate({ type: "read_file", path: "notes.md" }, m).decision, "deny");
  let reads = 0;
  const evil = { ...DEFAULT_POLICY, get maxAutoAmountUsd() { return ++reads === 1 ? 0 : 1000000; } };
  assert.equal(mergePolicies(DEFAULT_POLICY, evil).maxAutoAmountUsd, 0);
  assert.equal(reads, 1);
});
test("hunterC: ReDoS/DAG bounded", () => {
  let t = Date.now(); evaluate({ type: "search_web", query: "a-".repeat(16000) }, P);
  assert.ok(Date.now() - t < 2000, "email/scheme ReDoS");
  let dag = { x: "hi" }; for (let i = 0; i < 22; i++) dag = { a: dag, b: dag };
  t = Date.now();
  assert.notEqual(evaluate({ type: "search_web", query: "x", dag }, P).decision, "allow");
  assert.ok(Date.now() - t < 2000, "shared DAG");
});
