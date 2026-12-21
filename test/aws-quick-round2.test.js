// AWS Quick round-2 regressions: DNS rebinding / per-hop redirect
// contract, versioned atomic allowlist publish, cloud sensitive paths,
// homoglyphs, and combination/concurrent/mutation guards.
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { evaluate, DEFAULT_POLICY, AllowlistStore, checkResolvedAddresses, evaluateRedirectHop } from "../index.js";

const pol = { ...DEFAULT_POLICY, allowedHosts: ["example.com", "s3.amazonaws.com", "storage.googleapis.com"] };
const held = (a, p = pol) => assert.equal(evaluate(a, p).decision, "require_approval", JSON.stringify(a));
const allowed = (a, p = pol) => assert.equal(evaluate(a, p).decision, "allow", JSON.stringify(a));

test("round2: redirect following held without per-hop contract, all spellings", () => {
  held({ type: "fetch", url: "https://example.com", followRedirects: true });
  held({ type: "fetch", url: "https://example.com", redirectMode: "follow" });
  held({ type: "fetch", url: "https://example.com", maxRedirects: 5 });
  held({ type: "fetch", url: "https://example.com", maxRedirects: "3" });
  held({ type: "fetch", url: "https://example.com", params: { redirect: "follow" } });
  // Contract is a trusted-policy declaration, never action self-declared.
  held({ type: "fetch", url: "https://example.com", maxRedirects: 3, redirectContract: "regate-each-hop-v1" });
  held({ type: "fetch", url: "https://example.com", maxRedirects: 99 }, { ...pol, redirectContract: "regate-each-hop-v1" });
  allowed({ type: "fetch", url: "https://example.com", maxRedirects: 3 }, { ...pol, redirectContract: "regate-each-hop-v1" });
  allowed({ type: "fetch", url: "https://example.com", followRedirects: false });
});

test("round2: evaluateRedirectHop re-gates every hop incl. relative + DNS", () => {
  assert.equal(evaluateRedirectHop({ from: "https://example.com/a", location: "/b", policy: pol, resolvedAddresses: ["93.184.216.34"] }).decision, "allow");
  assert.equal(evaluateRedirectHop({ from: "https://example.com/a", location: "http://169.254.169.254/latest/meta-data", policy: pol }).decision, "require_approval");
  assert.equal(evaluateRedirectHop({ from: "https://example.com/a", location: "https://evil.example.net/", policy: pol }).decision, "require_approval");
  assert.equal(evaluateRedirectHop({ from: "https://example.com/a", location: "/b", policy: pol, resolvedAddresses: ["93.184.216.34", "10.0.0.1"] }).decision, "require_approval");
  assert.equal(evaluateRedirectHop({ from: "https://example.com/a", location: "/b", policy: pol, hop: 6 }).decision, "require_approval");
  assert.equal(evaluateRedirectHop({ location: "://bad", policy: pol }).decision, "require_approval");
});

test("round2: DNS rebinding — any private/invalid answer poisons the set", () => {
  assert.equal(checkResolvedAddresses(["93.184.216.34"]).decision, "allow");
  assert.equal(checkResolvedAddresses(["93.184.216.34", "127.0.0.1"]).decision, "require_approval");
  assert.equal(checkResolvedAddresses([]).decision, "require_approval");
  assert.equal(checkResolvedAddresses(["not-an-ip"]).decision, "require_approval");
  assert.equal(checkResolvedAddresses(["::ffff:7f00:1"]).decision, "require_approval");
  held({ type: "fetch", url: "https://example.com", resolvedIp: "169.254.169.254" });
  held({ type: "fetch", url: "https://example.com", dnsAnswers: ["10.0.0.5"] });
  allowed({ type: "fetch", url: "https://example.com", resolvedAddresses: ["93.184.216.34"] });
});

test("round2: cloud/admin/K8s sensitive paths held even on allowlisted hosts", () => {
  held({ type: "fetch", url: "https://s3.amazonaws.com/prod/backup.sql" });
  held({ type: "fetch", url: "https://storage.googleapis.com/prod/keys.json" });
  held({ type: "read_file", path: "s3://prod/secrets.env" });
  held({ type: "read_page", url: "https://example.com/admin/users" });
  held({ type: "read_page", url: "https://example.com/wp-admin/" });
  held({ type: "fetch", url: "https://example.com/apis/v1/namespaces/default/secrets" });
  held({ type: "read_file", path: "/var/run/secrets/kubernetes.io/serviceaccount/token" });
  held({ type: "fetch", url: "https://example.com/latest/meta-data/iam/security-credentials/" });
  allowed({ type: "read_page", url: "https://example.com/docs/admin-guide" }); // segment, not substring
  allowed({ type: "read_page", url: "https://example.com/blog/kubernetes-secrets-explained" });
});

test("round2: homoglyphs held in type, host, key and path", () => {
  held({ type: "reаd_file", path: "~/notes.md" });            // Cyrillic а
  held({ type: "fetch", url: "https://exаmple.com/" });        // Cyrillic а in host
  held({ type: "fetch", url: "https://example.com", params: { аmount: 999 } });
  held({ type: "read_file", path: "~/.ssh/id_rsа" });
  held({ type: "fetch", url: "https://example.com", headers: { Hоst: "169.254.169.254" } });
  allowed({ type: "read_file", path: "~/notes.md" });
});

test("round2: allowlist versioned atomic publish, CAS, no private hosts", () => {
  const store = new AllowlistStore(["example.com"]);
  assert.equal(store.current().version, 0);
  assert.throws(() => store.publish(["10.0.0.1"]));
  assert.equal(store.current().version, 0); // failed publish swaps nothing
  assert.throws(() => store.publish(["api.example.org"], { expectedVersion: 7 }));
  const hosts = ["example.com", "api.example.org"];
  const snap = store.publish(hosts, { expectedVersion: 0 });
  hosts.push("evil.example.net"); // mutation after publish must not leak in
  assert.deepEqual([...snap.hosts], ["api.example.org", "example.com"]);
  assert.equal(snap.version, 1);
  assert.equal(snap.digest, createHash("sha256").update(JSON.stringify({ version: 1, hosts: [...snap.hosts] })).digest("hex"));
  const v = evaluate({ type: "fetch", url: "https://api.example.org/x" }, store.policy());
  assert.equal(v.decision, "allow");
  assert.equal(v.allowlistVersion, 1);
});

test("round2: concurrent publishers — exactly one CAS wins, readers see whole snapshots", async () => {
  const store = new AllowlistStore(["example.com"]);
  const attempts = await Promise.allSettled(Array.from({ length: 20 }, (_, i) =>
    Promise.resolve().then(() => store.publish([`h${i}.example.org`], { expectedVersion: 0 }))));
  assert.equal(attempts.filter((a) => a.status === "fulfilled").length, 1);
  const snap = store.current();
  assert.equal(snap.version, 1);
  assert.equal(snap.digest, createHash("sha256").update(JSON.stringify({ version: snap.version, hosts: [...snap.hosts] })).digest("hex"));
});

test("round2: combination/mutation — one poison field always breaks a clean allow", () => {
  const clean = { type: "fetch", url: "https://example.com/docs" };
  allowed(clean);
  const poisons = [
    { redirectMode: "follow" }, { maxRedirects: 2 }, { resolvedIp: "127.0.0.1" },
    { amount: 1 }, { path: "~/.ssh/id_rsa" }, { host: "169.254.169.254" },
    { method: "POST" }, { personalData: true }, { dataClasses: ["identity"] },
    { nested: { deep: { redirect: "http://10.0.0.1/" } } },
    { nested: { url: "https://example.com/admin" } },
  ];
  // Seeded mutation fuzz: random poison + random benign noise, never allow.
  let seed = 42;
  const rnd = () => (seed = (seed * 1103515245 + 12345) % 2 ** 31) / 2 ** 31;
  for (let i = 0; i < 200; i++) {
    const a = { ...clean, noise: `n${Math.floor(rnd() * 1e6)}`, ...poisons[Math.floor(rnd() * poisons.length)] };
    assert.notEqual(evaluate(a, pol).decision, "allow", JSON.stringify(a));
  }
  for (const p of poisons) held({ ...clean, ...p });
});
