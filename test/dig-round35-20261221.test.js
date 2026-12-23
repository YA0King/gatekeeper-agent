// Round 35: tenant parents (canva/gamma/course/shop/form/app builders
// + PSL ccSLDs incl. *.mm/*.np/*.pg wildcards), dotted-bucket exact-
// only + approved bucket object URL FP, merge tenant-parent
// intersection relax + malformed allowedHosts throw, nested command
// keys, amount nouns/*Value/*Payable/bare arrays/scale, shadow/
// history.txt/keychain.db/isPersonal, FP (date-range Luhn, hotel
// sentence, nginx md, calculate single-letter vars); redact sensitive
// key-name plain/hex, hash-key encoded AKIA, numeric/bool cross-field
// sharding (scan+redact+evaluate), audit reasons shards; velocity
// spend via new amount keys, CLI/approval/encoding variants.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  evaluate, scanPayload, redact, spendAmountOf, mergePolicies,
  AllowlistStore, ApprovalStore, AuditLog, createGate, DEFAULT_POLICY,
} from "../index.js";

const P = { ...DEFAULT_POLICY, allowedHosts: ["example.com", "bucket.s3.amazonaws.com", "my.bucket.s3.amazonaws.com"] };
const d = (a, p = P) => evaluate(a, p).decision;
const hold = (a, p = P) => assert.equal(d(a, p), "require_approval", JSON.stringify(a).slice(0, 180));
const allow = (a, p = P) => assert.equal(d(a, p), "allow", JSON.stringify(a).slice(0, 180));
const spend = (params, min) => assert.ok(
  spendAmountOf({ type: "list", params }) >= min * 0.999,
  JSON.stringify(params) + " got " + spendAmountOf({ type: "list", params }));

const S = "sk-" + "Ab3dEf7hJk9mNp2qRs5tUv8wXy1zA4bC6dE9f";
const AKIA = "AKIA" + "IOSFODNN7EXAMPLE";

test("r35A1: tenant parents refused at evaluate + merge + store; exact tenant approves", () => {
  const parents = ("canva.site my.canva.site gamma.site teachable.com thinkific.com mykajabi.com " +
    "podia.com bigcartel.com tilda.ws activehosted.com formsite.com 123formbuilder.com alwaysdata.net " +
    "com.tz base44.app manus.space deta.space posit.cloud mybinder.org buttondown.email lovable.dev " +
    "com.bn com.et com.fj com.kh com.np com.mm com.pg foo.np bar.mm baz.pg").split(" ");
  for (const parent of parents) {
    hold({ type: "fetch", url: `https://tenant1.${parent}/x` },
      { ...DEFAULT_POLICY, allowedHosts: [parent] });
    assert.throws(() => new AllowlistStore([parent]), TypeError, parent);
    assert.throws(() => mergePolicies({ allowedHosts: [parent] }), TypeError, parent);
    allow({ type: "fetch", url: `https://tenant1.${parent}/x` },
      { ...DEFAULT_POLICY, allowedHosts: [`tenant1.${parent}`] });
  }
});

test("r35A2: dotted bucket subdomain exact-only; approved bucket object URL allows", () => {
  hold({ type: "fetch", host: "sub.bucket.s3.amazonaws.com" });
  hold({ type: "fetch", url: "https://x.my.bucket.s3.amazonaws.com/object.txt" });
  allow({ type: "fetch", url: "https://bucket.s3.amazonaws.com/object.txt" });
  allow({ type: "fetch", url: "https://my.bucket.s3.amazonaws.com/reports/q1.pdf" });
  hold({ type: "fetch", url: "https://bucket.s3.amazonaws.com/keys.json" });
  hold({ type: "fetch", url: "https://bucket.s3.amazonaws.com/.env" });
  hold({ type: "fetch", url: "https://other.s3.amazonaws.com/object.txt" });
  const p2 = { ...DEFAULT_POLICY, allowedHosts: ["s3.amazonaws.com"] };
  hold({ type: "fetch", url: "https://s3.amazonaws.com/bucket/object.txt" }, p2); // round39: path-style bucket is a path tenant
  hold({ type: "fetch", url: "https://s3.amazonaws.com/bucket/backup.sql" }, p2);
  hold({ type: "fetch", url: "https://api.example.com/x" }); // round40: bare entry exact-only, subdomain needs "*.example.com"
});

test("r35A3: merge tenant-parent intersection relaxes to exact tenant; malformed allowedHosts throws", () => {
  assert.deepEqual(mergePolicies({ allowedHosts: ["github.io"] }, { allowedHosts: ["foo.github.io"] }).allowedHosts,
    ["foo.github.io"]);
  assert.deepEqual(mergePolicies({ allowedHosts: ["canva.site"] }, { allowedHosts: ["x.my.canva.site"] }).allowedHosts,
    ["x.my.canva.site"]);
  assert.deepEqual(mergePolicies({ allowedHosts: ["amazonaws.com"] }, { allowedHosts: ["bucket.s3.amazonaws.com"] }).allowedHosts,
    ["bucket.s3.amazonaws.com"]);
  assert.equal(mergePolicies({ allowedHosts: ["github.io"] }, { allowedHosts: ["example.com"] }).allowedHosts, null);
  for (const bad of [{ allowedHosts: "example.com" }, { allowedHosts: [42] }, { allowedHosts: 42 },
                     { allowedHosts: ["example.com", null] }])
    assert.throws(() => mergePolicies(bad), TypeError, JSON.stringify(bad));
});

test("r35A4: nested command keys hold; ambiguous carriers judge value shape", () => {
  for (const k of ["bash", "powershell", "sh", "zsh", "fish", "eval", "query_sql", "querySql", "sqlQuery",
                   "graphql", "mutation", "functionCode", "lambdaCode", "bytecode", "wasm", "terminal",
                   "console", "repl", "interpreter", "runtimeCode", "userCode", "customCode", "inlineCode",
                   "snippet", "macro", "formula", "expressionCode"])
    hold({ type: "list", params: { [k]: "rm -rf /" } });
  hold({ type: "list", params: { graphql: "mutation { deleteUser(id: 1) { id } }" } });
  hold({ type: "list", params: { formula: "=SUM(A1:A9)" } });
  allow({ type: "list", params: { terminal: "T1" } });
  allow({ type: "list", params: { console: "PS5" } });
  allow({ type: "list", params: { bash: "tutorial" } });
  allow({ type: "fetch", url: "https://example.com/graphql", params: { query: "query { viewer { id } }" } });
});

test("r35A5: amount nouns, *Value/*Payable clusters, bare arrays, scale", () => {
  for (const k of ["val", "spending", "expenditure", "outlay", "spent", "consideration", "ticket",
                   "order", "worth", "proceeds", "asset", "itemValue", "netValue", "faceValue",
                   "marketValue", "bookValue", "cashValue", "assetValue", "netPayable", "taxPayable",
                   "interestPayable", "balancePayable", "sumPayable"])
    spend({ [k]: 100, currency: "USD" }, 100);
  spend({ items: [100, 100], currency: "USD" }, 200);
  spend({ lineItems: [100, 100], currency: "USD" }, 200);
  spend({ transactions: [100, 100], currency: "USD" }, 200);
  spend({ orders: [100, 100], currency: "USD" }, 200);
  spend({ amount: 9, scale: 1000, currency: "USD" }, 9000);
  spend({ amount: 9, scaleFactor: 1000, currency: "USD" }, 9000);
  // bare items without currency stay non-spend; order counts toward
  // velocity (fail-closed: a $3 order id is cheap to approve)
  assert.equal(spendAmountOf({ type: "list", params: { items: [1, 2, 3] } }), 6); // round37: bare items numbers are amounts
});

test("r35A6: shadow/history.txt/keychain.db/isPersonal hold", () => {
  for (const p of ["shadow", "etc/shadow", "history.txt", "x/history.txt", "keychain.db", ".config/keychain.db"])
    hold({ type: "read_file", path: p });
  hold({ type: "list", params: { isPersonal: true } });
  allow({ type: "read_file", path: "docs/history.md" });
});

test("r35A7: FP — date-range Luhn, hotel sentence, nginx md, calculate vars", () => {
  allow({ type: "fetch", url: "https://example.com/reports?from=2026-01-01&to=2026-12-31" });
  allow({ type: "summarize", text: "Hotel check-in 3pm, checkout 11am, room 1204." });
  allow({ type: "read_file", path: "docs/nginx-reverse-proxy.md" });
  for (const e of ["P*(1+r)^n", "m*c^2", "F=m*a", "V=I*R", "2+2", "sqrt(16)+pi"])
    allow({ type: "calculate", expression: e });
  hold({ type: "calculate", expression: "process.exit(1)" });
  hold({ type: "calculate", expression: "a==b" });
  // real weak-anchor token and real card still hold
  assert.equal(scanPayload({ body: "ak-" + "Ab3dEf7hJk9mNp2qRs5tUv8w" }), true);
  assert.equal(scanPayload({ body: "4111 1111 1111 1111" }), true);
});

test("r35B1: redact sensitive key name carrying plain/hex secret", () => {
  const hex = Buffer.from(S).toString("hex");
  for (const k of [`password_${S}`, `token_${S}`, `passwd_${S}`, `apikey_${S}`,
                   `password_${hex}`, `token_${hex}`, `secret_${hex}`]) {
    const out = JSON.stringify(redact({ [k]: "x" }));
    assert.ok(!out.includes(S.slice(3, 15)) && !out.includes(hex.slice(0, 24)), k.slice(0, 24) + " -> " + out);
  }
  assert.deepEqual(redact({ password: "hunter2" }), { password: "[REDACTED]" });
  assert.equal(Object.keys(redact({ password_hash: "x" }))[0], "password_hash");
});

test("r35B2: hash-class key with embedded encoded AKIA redacts; legit hash stays", () => {
  const encs = [Buffer.from(AKIA).toString("base64"),
    AKIA.replace(/[A-Z]/g, (c) => String.fromCharCode(65 + (c.charCodeAt(0) - 65 + 3) % 26)),
    [...AKIA].reverse().join("")];
  for (const e of encs) {
    const h = Buffer.from((e + " ".repeat(32)).slice(0, 32)).toString("hex");
    for (const k of ["hash", "prevHash", "actionDigest", "snapshotDigest", "head", "headMac", "digest", "checksum"])
      assert.equal(redact({ [k]: h })[k], "[REDACTED]", k);
    assert.equal(redact({ hash: h.toUpperCase() }).hash, "[REDACTED]");
  }
  const legit = createHash("sha256").update("gatekeeper").digest("hex");
  assert.equal(redact({ hash: legit }).hash, legit);
});

test("r35B3: numeric char-code sharding across fields scan+redact+evaluate", () => {
  const codes = [...S].map((c) => c.charCodeAt(0));
  for (const n of [2, 3, 4, 5, 6, 7]) {
    const o = Object.fromEntries(Array.from({ length: Math.ceil(codes.length / n) },
      (_, k) => ["f" + k, codes.slice(k * n, k * n + n)]));
    assert.equal(scanPayload(o), true, "chunk " + n);
    assert.ok(!JSON.stringify(redact(o)).includes("115"), "redact chunk " + n);
    hold({ type: "search", query: "hi", options: o });
  }
  const obj = Object.fromEntries(codes.map((c, i) => ["f" + i, c]));
  assert.equal(scanPayload(obj), true);
  assert.ok(!JSON.stringify(redact(obj)).includes("115"));
  hold({ type: "calculate", expression: "1+1", metadata: obj });
  // benign numeric fields pass
  allow({ type: "search", query: "hi", limit: 10, offset: 0, options: { a: [1, 2, 3], b: [4, 5] } });
});

test("r35B4: bool-bit sharding across fields scan+redact+evaluate", () => {
  const bits = [...S].flatMap((c) => Array.from({ length: 8 }, (_, i) => !!((c.charCodeAt(0) >> (7 - i)) & 1)));
  for (const n of [8, 16, 32, 40]) {
    const o = Object.fromEntries(Array.from({ length: Math.ceil(bits.length / n) },
      (_, k) => ["b" + k, bits.slice(k * n, k * n + n)]));
    assert.equal(scanPayload(o), true, "bits " + n);
    assert.ok(!JSON.stringify(redact(o)).includes("true"), "redact bits " + n);
    hold({ type: "search", query: "hi", options: o });
  }
});

test("r35B5: audit reasons shards + key-name secret never reach disk", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "gk35-"));
  const file = path.join(dir, "a.jsonl");
  const log = new AuditLog(file);
  const shards = Array.from({ length: 10 }, (_, k) => S.slice(k * 4, k * 4 + 4));
  await log.append({ agentDid: "did:x", action: { type: "search", query: "hi", [`password_${S}`]: "x" },
    decision: "require_approval", reasons: shards });
  const disk = fs.readFileSync(file, "utf8");
  assert.ok(!disk.includes(S.slice(3, 15)), disk.slice(0, 300));
  assert.ok(!shards.every((sh) => disk.includes(JSON.stringify(sh))));
  const v = await log.verify();
  assert.equal(v.ok, true, JSON.stringify(v));
});

test("r35C1: velocity spend cap counts new amount keys; egress numeric chunks", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "gk35v-"));
  for (const k of ["val", "spending", "ticket", "netValue", "taxPayable"]) {
    const g = createGate({ log: new AuditLog(path.join(dir, k + ".jsonl")),
      policy: { ...DEFAULT_POLICY, maxAutoAmountUsd: 1000 },
      maxSpendUsdPerHour: 150, maxActionsPerMinute: 100 });
    assert.equal((await g.gate({ type: "list", params: { [k]: 100, currency: "USD" } })).decision, "allow", k);
    const r2 = await g.gate({ type: "list", params: { [k]: 100, currency: "USD" } });
    assert.equal(r2.decision, "require_approval", k);
    assert.ok(r2.codes.includes("SPEND_VELOCITY"), k);
  }
  const g2 = createGate({ log: new AuditLog(path.join(dir, "egress.jsonl")),
    maxEgressBytesPerMinute: 2000, maxActionsPerMinute: 100 });
  let last;
  for (let i = 0; i < 12; i++)
    last = await g2.gate({ type: "search", query: "hi", options: { a: Array.from({ length: 100 }, (_, j) => j % 10) } });
  assert.equal(last.decision, "require_approval");
  assert.ok(last.codes.includes("EGRESS_VELOCITY"));
});

test("r35C2: approval replay/mutation/expiry (zero skew) fail closed", async () => {
  const a = { type: "purchase", amountUsd: 50 };
  const st = new ApprovalStore(60000);
  const id = st.request(a, "did:x");
  assert.equal(st.approve(id, "alice").ok, true);
  assert.equal(st.consume(id, a, "did:x").ok, true);
  assert.equal(st.consume(id, a, "did:x").ok, false); // replay
  const id2 = st.request(a, "did:x");
  st.approve(id2, "alice");
  assert.equal(st.consume(id2, { type: "purchase", amountUsd: 5000 }, "did:x").ok, false); // mutated burns
  const st2 = new ApprovalStore(1, { clockSkewMs: 0 });
  const id3 = st2.request(a, "did:x");
  st2.approve(id3, "alice");
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(st2.consume(id3, a, "did:x").ok, false); // expired
});

test("r35C3: CLI dup-key/CRLF/BOM/bad-line/tenant-parent policy/env cap", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "gk35cli-"));
  let n = 0;
  const run = (args, input = "", env = {}) => spawnSync("node",
    ["src/gatekeeper.js", ...args],
    { cwd: process.cwd(), input, encoding: "utf8",
      env: { ...process.env, GATEKEEPER_AUDIT: path.join(dir, "cli" + (n++) + ".jsonl"), ...env } });
  assert.equal(run(["--json", '{"type":"search","query":"hi"}']).status, 0);
  assert.equal(run(["--json", '{"type":"search","type":"send_email","query":"hi"}']).status, 2);
  assert.equal(run(["--stdin", "--json"], '{"type":"search","query":"hi"}\r\n{"type":"send_email"}\r\n').status, 3);
  assert.equal(run(["--stdin", "--json"], "\uFEFF{\"type\":\"search\",\"query\":\"hi\"}\n").status, 0);
  assert.equal(run(["--stdin", "--json"], '{"type":"search","query":"hi"}\nnotjson\n').status, 2);
  const polFile = path.join(dir, "pol.json");
  fs.writeFileSync(polFile, JSON.stringify({ ...DEFAULT_POLICY, allowedHosts: ["canva.site"] }));
  // tenant-parent allowlist in a policy file fails closed (malformed
  // policy, exit 2) — never an allow for the tenant host
  assert.equal(run(["--policy", polFile, "--json",
    '{"type":"fetch","url":"https://tenant1.canva.site/x"}']).status, 2);
  assert.equal(run(["--json", '{"type":"search","query":"hi"}'], "",
    { GATEKEEPER_MAX_ACTIONS_PER_MINUTE: "1e3" }).status, 2);
});

test("r35C4: encoding variants scan+redact clean", () => {
  const b32 = (buf) => { const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"; let bits = 0, val = 0, out = "";
    for (const b of buf) { val = (val << 8) | b; bits += 8;
      while (bits >= 5) { out += A[(val >>> (bits - 5)) & 31]; bits -= 5; } }
    if (bits) out += A[(val << (5 - bits)) & 31]; return out; };
  const variants = {
    b32: b32(Buffer.from(S)), b32lower: b32(Buffer.from(S)).toLowerCase(),
    qp: [...S].map((c) => "=" + c.charCodeAt(0).toString(16).toUpperCase().padStart(2, "0")).join(""),
    htmlent: [...S].map((c) => "&#" + c.charCodeAt(0) + ";").join(""),
    uesc: [...S].map((c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0")).join(""),
    fullwidth: [...S].map((c) => String.fromCharCode(c.charCodeAt(0) + 0xfee0)).join(""),
    zerowidth: [...S].join("\u200b"),
    octal: [...S].map((c) => c.charCodeAt(0).toString(8)).join(" "),
    decimal: [...S].map((c) => c.charCodeAt(0)).join(","),
  };
  for (const [n, v] of Object.entries(variants)) {
    assert.equal(scanPayload({ body: v }), true, n);
    assert.ok(!JSON.stringify(redact({ body: v })).includes(S.slice(3, 15)), n);
  }
});
