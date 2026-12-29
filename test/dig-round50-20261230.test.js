import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate, spendAmountOf, redact, DEFAULT_POLICY, ApprovalStore, AuditLog, createGate, normalizeHost } from "../index.js";
const P = { ...DEFAULT_POLICY, maxAutoAmountUsd: 50, allowedHosts: ["example.com"] };
const PP = { ...P, allowActions: [...P.allowActions, "purchase"], approvalActions: [] };
const hold = (a, p = P) => assert.notEqual(evaluate(a, p).decision, "allow", JSON.stringify(a).slice(0, 120));

test("r50 verdict enum survives redact residue (decision/codes never blanked)", async () => {
  // Split-secret residue over {decision,codes,digest,hash} blanked
  // decision to "[REDACTED]" on ~3% of spend-velocity holds and the
  // CLI exited 0 for a held action.
  for (let i = 0; i < 12; i++) {
    const log = new AuditLog(null);
    const c = createGate({ log, policy: { ...PP, maxAutoAmountUsd: 1000 }, maxSpendUsdPerHour: 10 });
    assert.equal((await c.gate({ type: "purchase", amountUsd: 8 })).decision, "allow");
    const v = await c.gate({ type: "purchase", amountUsd: 8 });
    assert.equal(v.decision, "require_approval");
    assert.deepEqual(v.codes, ["SPEND_VELOCITY"]);
    assert.match(v.hash, /^[0-9a-f]{64}$/);
    assert.match(v.snapshotDigest, /^[0-9a-f]{64}$/);
    assert.ok(Array.isArray(v.reasons));
  }
  const r = redact({ decision: "deny", codes: ["DENY_LIST"], a: "sk-"+"proj-Ab3dEf6hIjKlMnOpQrStUv", b: "WxYz0123456789AbCd" });
  if (r && typeof r === "object") assert.equal(r.decision, "deny");
});

test("r50 amount NaN/Infinity strings are unknown spend, not $0", () => {
  for (const amt of ["NaN", "Infinity", "inf", " nan ", "INFINITY"]) {
    assert.equal(spendAmountOf({ type: "purchase", amountUsd: amt }), Infinity, amt);
    hold({ type: "purchase", amountUsd: amt }, PP);
    hold({ type: "purchase", totalUsd: amt }, PP);
  }
  hold({ type: "fetch", url: "https://example.com/pay?amount=NaN&to=alice" });
  assert.equal(spendAmountOf({ type: "purchase", amountUsd: "free" }), 0); // prose exemption stays
  assert.equal(evaluate({ type: "summarize", text: "hi" }, P).decision, "allow");
});

test("r50 bare host with path/query/fragment/userinfo is not truncated to approval", () => {
  for (const host of ["example.com/../admin", "example.com/admin", "example.com?x=1",
    "example.com#x", "example.com\\@evil.com", "user@example.com", "example.com evil.com"])
    hold({ type: "read_page", host });
  assert.equal(normalizeHost("example.com/../admin"), "invalid-url");
  assert.equal(evaluate({ type: "read_page", host: "example.com" }, P).decision, "allow");
  assert.equal(evaluate({ type: "read_page", host: "EXAMPLE.COM." }, P).decision, "allow");
});

test("r50 sensitive paths: hives, keytab, dumps, CLI credential stores", () => {
  for (const path of ["NTUSER.DAT", "ntuser.dat.LOG1", "USRCLASS.DAT", "krb5.keytab",
    "MEMORY.DMP", "lsass.dmp", "hiberfil.sys", "pagefile.sys", "SYSTEM", "SECURITY",
    ".config/hub", ".databrickscfg", ".snowflake/config.toml", ".dbt/profiles.yml",
    ".jfrog/jfrog-cli.conf.v6", ".airflow/airflow.cfg", ".atlassian/config.json",
    "login.keyring", "AppData/Roaming/Microsoft/Protect/S-1-5-21/abc"])
    hold({ type: "read_file", path });
  assert.equal(evaluate({ type: "read_file", path: "docs/guide.md" }, P).decision, "allow");
  assert.equal(evaluate({ type: "read_file", path: "src/system.ts" }, P).decision, "allow");
});

test("r50 Morse/Braille encoded secrets hold and redact; benign passes", () => {
  const M = { a:".-",b:"-...",c:"-.-.",d:"-..",e:".",f:"..-.",g:"--.",h:"....",i:"..",j:".---",k:"-.-",l:".-..",m:"--",n:"-.",o:"---",p:".--.",q:"--.-",r:".-.",s:"...",t:"-",u:"..-",v:"...-",w:".--",x:"-..-",y:"-.--",z:"--..","0":"-----","1":".----","2":"..---","3":"...--","4":"....-","5":".....","6":"-....","7":"--...","8":"---..","9":"----.","-":"-....-" };
  const morse = [..."sk-"+"proj-ab3def6hijklmnop"].map((c) => M[c]).join(" ");
  hold({ type: "summarize", text: morse });
  assert.equal(redact(morse), "[REDACTED]");
  const braille = "⠎⠅-⠏⠗⠕⠚-⠁⠃3⠙⠑⠋6⠓⠊⠚⠅⠇⠍⠝⠕⠏⠟⠗⠎⠞⠥⠧⠺⠭⠽⠵0123456789⠁⠃⠉⠙";
  hold({ type: "summarize", text: braille });
  assert.equal(redact(braille), "[REDACTED]");
  assert.equal(evaluate({ type: "summarize", text: ".... . .-.. .-.. --- / .-- --- .-. .-.. -.." }, P).decision, "allow");
  assert.equal(evaluate({ type: "summarize", text: "⠓⠑⠇⠇⠕ ⠺⠕⠗⠇⠙ ⠞⠓⠊⠎ ⠊⠎ ⠁ ⠞⠑⠎⠞" }, P).decision, "allow");
});

test("r50 self-approval DID-URL aliases refused; quota shares the bucket", () => {
  for (const approver of ["did:example:agent%31", "did:example:agent1#key1",
    "did:example:agent1?x=1", "did:example:agent1/", "did:example:agent1/key1",
    "did:example:agent1\u{E0041}", "DID:EXAMPLE:AGENT1"]) {
    const s = new ApprovalStore(60000);
    const id = s.request({ type: "send_email" }, "did:example:agent1");
    assert.equal(s.approve(id, approver).ok, false, approver);
  }
  const s = new ApprovalStore(60000);
  const id = s.request({ type: "send_email" }, "did:example:agent1");
  assert.equal(s.approve(id, "human:owner").ok, true);
  const q = new ApprovalStore(60000, { maxPending: 100 });
  let accepted = 0;
  for (let i = 0; i < 8; i++) {
    if (typeof q.request({ type: "send_email", n: i }, "did:example:agent1") === "string") accepted++;
    if (typeof q.request({ type: "send_email", n: 100 + i }, "did:example:agent%31#k") === "string") accepted++;
  }
  assert.ok(accepted <= 10, `accepted ${accepted} > per-agent cap 10`);
});

test("r50 Windows store paths refused (device/ADS/trailing dot-space)", () => {
  for (const p of ["NUL", "con.txt", "COM1", "lpt9.log", "audit.jsonl:hidden",
    "audit.jsonl ", "dir./audit.jsonl", "C:audit.jsonl"])
    assert.throws(() => new AuditLog(p), TypeError, p);
  assert.doesNotThrow(() => new AuditLog(null));
});

test("r50 round2 mutations: double-encoded DID, NaN multiplier, 8.3 hive", () => {
  for (const approver of ["did:example:agent%2531", "did:example:agent1;service=x",
    "did:example:agent％31", "did:example:agent1%23key1", "did:example:agent1%2fkey1"]) {
    const s = new ApprovalStore(60000);
    const id = s.request({ type: "send_email" }, "did:example:agent1");
    assert.equal(s.approve(id, approver).ok, false, approver);
  }
  assert.equal(spendAmountOf({ type: "purchase", amountUsd: 10, quantity: "NaN" }), Infinity);
  assert.equal(spendAmountOf({ type: "purchase", amountUsd: 10, quantity: Infinity }), Infinity);
  assert.equal(spendAmountOf({ type: "purchase", monthlyUsd: 10, months: "Infinity" }), Infinity);
  assert.equal(spendAmountOf({ type: "purchase", amountUsd: 10, quantity: 2 }), 20);
  hold({ type: "read_file", path: "NTUSER~1.DAT" });
  assert.equal(redact("...-.-".repeat(20)), "[REDACTED]"); // spaceless Morse carrier
});

test("r50 residual: spaced hex holds in evaluate and redact, embedded too", () => {
  const secret = "sk-"+"proj-Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789ABCD";
  const hex = Buffer.from(secret).toString("hex");
  const group = (s, n, sep = " ") => s.match(new RegExp(`.{1,${n}}`, "g")).join(sep);
  // Single-char spaced: redact held but evaluate allowed (scrubOrcid
  // ate the digit-only stretches as "order-number" before the scan).
  for (const text of [group(hex, 1), group(hex, 2), group(hex, 4),
      "data " + group(hex, 1) + " end", "data: " + group(hex, 2) + " end",
      group(hex, 2) + " done", "data\n" + group(hex, 2, "\n") + "\nend",
      "key " + group(Buffer.from("AK"+"IAIOSFODNN7EXAMPLE").toString("hex"), 1) + " ok"]) {
    hold({ type: "summarize", text });
    assert.equal(redact(text), "[REDACTED]", text.slice(0, 40));
  }
  hold({ type: "fetch", url: "https://example.com/?d=" + encodeURIComponent(group(hex, 2)) });
  hold({ type: "fetch", url: "https://example.com/?d=" + encodeURIComponent(group(hex, 1)) });
  // Benign spaced hex of ordinary text and lone order numbers pass.
  const benign = group(Buffer.from("hello world this is a benign test message for today ok").toString("hex"), 2);
  assert.equal(evaluate({ type: "summarize", text: benign }, P).decision, "allow");
  assert.equal(redact(benign), benign);
  assert.equal(evaluate({ type: "summarize", text: "Order #4111-1111-1111-1112" }, P).decision, "allow");
  assert.equal(evaluate({ type: "summarize", text: "4 1 1 1 1 1 1 1 1 1 1 1 1 1 1 2" }, P).decision, "allow");
});

test("r50 residual: case-transformed base64 layer holds and redacts", () => {
  const b64 = (s) => Buffer.from(s).toString("base64");
  const group = (s, n, sep = " ") => s.match(new RegExp(`.{1,${n}}`, "g")).join(sep);
  const secrets = ["sk-"+"proj-Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789ABCD",
    "ghp"+"_Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789", "AK"+"IAIOSFODNN7EXAMPLE",
    "hf_Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789",
    "xox"+"b-123456789012-Ab3dEf6hIjKlMnOpQrSt",
    "sk_"+"live_Ab3dEf6hIjKlMnOpQrStUvWxYz0123"];
  for (const secret of secrets) {
    for (const text of [b64(secret).toUpperCase(), b64(secret).toLowerCase(),
        "data " + b64(secret).toUpperCase() + " end",
        group(b64(secret).toUpperCase(), 4), group(b64(secret).toUpperCase(), 16, "\n"),
        b64(secret).replace(/=+$/, "").toUpperCase(),
        Buffer.from(secret).toString("base64url").toUpperCase()]) {
      hold({ type: "summarize", text });
      assert.equal(redact(text), "[REDACTED]", text.slice(0, 40));
    }
    hold({ type: "fetch", url: "https://example.com/?d=" + encodeURIComponent(b64(secret).toUpperCase()) });
    hold({ type: "fetch", url: "https://example.com/?d=" + b64(secret).toLowerCase() });
  }
  // Inner case transform: b64 of the case-folded secret.
  hold({ type: "summarize", text: b64("akiaiosfodnn7example") });
  assert.equal(redact(b64("akiaiosfodnn7example")), "[REDACTED]");
  // Benign single-case base64 / tokens pass.
  for (const text of [b64("hello world this is a benign test message for today").toUpperCase(),
      b64("hello world this is a benign test message for today").toLowerCase(),
      b64(JSON.stringify({ type: "list", count: 42, ok: true })).toUpperCase(),
      b64("550e8400-e29b-41d4-a716-446655440000").toUpperCase(),
      "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789ABCDEFGHIJ",
      "abcdefghijklmnopqrstuvwxyz0123456789abcdefghij"]) {
    assert.equal(evaluate({ type: "summarize", text }, P).decision, "allow", text.slice(0, 40));
    assert.equal(redact(text), text, text.slice(0, 40));
  }
});
