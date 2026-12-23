// Round 38: 56 tenant parents; digit-suffix amount keys (22),
// quantity multipliers (cases et al, 12), bare numeric arrays (24);
// sensitive paths (.vault_pass/admin.conf/mfa/passkeys/webauthn,
// /dev mem/kmem/port/stdin/fd, 1Password settings, keepassxc.ini,
// .hg/hgrc, .svn/entries, sshd_config, /proc/self/status); TEST-NET
// proxy-header FP. Perf: oversized-string snapshot cap + streaming
// digest, gate total deadline (evaluate+audit+redact, ALS-isolated),
// commitSpend bucket merge, audit size-change verify outside lock,
// ApprovalStore quota precheck, egress node-overflow extrapolation,
// CLI batch parse bound. Encoding probe: Z85/Morse/emoji-offset/leet.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import {
  evaluate, scanPayload, redact, mergePolicies, AllowlistStore,
  ApprovalStore, AuditLog, createGate, gate, spendAmountOf,
  snapshotAction, snapshotDigest, canonical, actionDigest,
  withScanDeadline, DEFAULT_POLICY,
} from "../index.js";

const P = { ...DEFAULT_POLICY, allowedHosts: ["example.com"] };
const d = (a, p = P) => evaluate(a, p).decision;
const hold = (a, p = P) => assert.equal(d(a, p), "require_approval", JSON.stringify(a).slice(0, 180));
const allow = (a, p = P) => assert.equal(d(a, p), "allow", JSON.stringify(a).slice(0, 180));

test("r38A1: 56 tenant parents refused evaluate+merge+store; exact tenant approves", () => {
  const parents = ("ck.page kinde.com authkit.app propelauth.com frontegg.com mypinata.cloud " +
    "42web.io great-site.net is-great.net x10.mx helioho.st atwebpages.com unaux.com is-a.dev " +
    "cluster.ws wip.la dedyn.io dynv6.net ipv64.net nsupdate.info app.github.dev e2b.dev " +
    "webcontainer.io vusercontent.net list-manage.com createsend.com activecampaign.com " +
    "zohosites.com zohodesk.com infusionsoft.com dudamobile.com webador.com simplesite.com " +
    "jsbin.com observableusercontent.com figma.site bitrix24.com bitrix24.site odoo.com " +
    "frappe.cloud erpnext.com discourse.group proboards.com freeforums.net forumotion.com " +
    "vanillaforums.com smfnew.com zetaboards.com blogspot.co.uk blogspot.de blogspot.fr " +
    "zoom.us webex.com whereby.com freshbooks.com paymoapp.com").split(" ");
  assert.equal(parents.length, 56);
  for (const parent of parents) {
    hold({ type: "fetch", url: `https://tenant1.${parent}/x` },
      { ...DEFAULT_POLICY, allowedHosts: [parent] });
    assert.throws(() => mergePolicies({ ...DEFAULT_POLICY, allowedHosts: [parent] },
      { ...DEFAULT_POLICY, allowedHosts: [parent] }), /tenant parent/, parent);
    assert.throws(() => new AllowlistStore([parent]), /tenant parent/, parent);
    assert.throws(() => new AllowlistStore().publish([parent]), /tenant parent/, parent);
  }
  allow({ type: "fetch", url: "https://tenant1.kinde.com/x" },
    { ...DEFAULT_POLICY, allowedHosts: ["tenant1.kinde.com"] });
  hold({ type: "fetch", url: "https://sub.example.com/x" }); // round41 exact-by-default
  allow({ type: "fetch", url: "https://sub.example.com/x" },
    { ...DEFAULT_POLICY, allowedHosts: ["*.example.com"] });
});

test("r38A2: digit-suffix amount keys 22 count; seedValue2/budget2 FP intact", () => {
  const keys = ["payableNow2", "payNow2", "payToday2", "minimumSpend2", "minSpend2",
    "pocketMoney2", "spendingMoney2", "suretyBond2", "performanceBond2", "bidBond2",
    "cashBond2", "appearanceBond2", "loanPrincipal2", "taxPayable2", "interestPayable2",
    "netPayable2", "fidelityBond2", "mortgagePrincipal2", "adSpend2", "marketingSpend2",
    "earnestMoney2", "prizeMoney2"];
  assert.equal(keys.length, 22);
  for (const k of keys)
    assert.ok(spendAmountOf({ type: "pay", params: { [k]: 100 } }) >= 100, k);
  assert.equal(spendAmountOf({ type: "pay", params: { seedValue2: 100 } }), 0);
  assert.equal(spendAmountOf({ type: "pay", params: { budget2: 100 } }), 100); // velocity counts
  assert.ok(!evaluate({ type: "list", params: { budget2: 100 } }, P).codes.includes("SPEND_LIMIT"));
});

test("r38A3: quantity multipliers 12 (cases et al) + bare numeric arrays 24", () => {
  const qty = ["cases", "crates", "pallets", "bottles", "cans", "bags", "rolls",
    "dozens", "barrels", "sacks", "jars", "tubes"];
  assert.equal(qty.length, 12);
  for (const k of qty)
    assert.ok(spendAmountOf({ type: "pay", params: { unitPrice: 6, [k]: 3 } }) >= 18, k);
  const arr = ["lines", "entries", "records", "rows", "subscriptions", "licenses",
    "users", "members", "guests", "passengers", "attendees", "participants",
    "students", "children", "adults", "leases", "bookings2", "items2", "orders2",
    "tickets2", "seats2", "rooms2", "nights2", "products2"];
  assert.equal(arr.length, 24);
  for (const k of arr)
    assert.ok(spendAmountOf({ type: "pay", params: { [k]: [100] } }) >= 100, k);
});

test("r38A4: sensitive paths hold; docs/source/settings FP allow", () => {
  for (const p of [".vault_pass", ".vault-pass", "admin.conf", "cluster-admin.conf",
    "mfa.json", "passkeys.json", "webauthn.json", "/dev/mem", "/dev/kmem", "/dev/port",
    "/dev/stdin", "/dev/stdout", "/dev/fd/0", "/dev/fd/1", "1Password/settings.json",
    ".config/1Password/settings.json", "keepassxc.ini", ".config/keepassxc/keepassxc.ini",
    ".hg/hgrc", ".svn/entries", "sshd_config", "/etc/ssh/sshd_config",
    "/proc/self/status", "proc/self/environ"])
    hold({ type: "read_file", path: p });
  for (const p of ["docs/mfa-guide.md", "src/auth/webauthn.ts", "src/auth/passkeys.ts",
    "admin.conf.example", "settings.json", "docs/admin.conf.md", "keepassxc-guide.md",
    "/dev/null", "notes/sshd_config.md"])
    allow({ type: "read_file", path: p });
});

test("r38A5: TEST-NET client-IP proxy headers allow; private/target headers hold", () => {
  for (const ip of ["192.0.2.1", "198.51.100.1", "203.0.113.1"])
    for (const h of ["X-Forwarded-For", "X-Real-IP", "CF-Connecting-IP"])
      allow({ type: "fetch", url: "https://example.com/x", headers: { [h]: ip } });
  allow({ type: "fetch", url: "https://example.com/x",
    headers: { Forwarded: "for=192.0.2.1;proto=https" } });
  hold({ type: "fetch", url: "https://example.com/x",
    headers: { "X-Forwarded-For": "10.0.0.1" } });
  hold({ type: "fetch", url: "https://example.com/x",
    headers: { Forwarded: "for=10.0.0.1;proto=https" } });
  hold({ type: "fetch", url: "https://example.com/x",
    headers: { "X-Upstream": "192.0.2.1" } }); // target-ish header: still a target
  hold({ type: "fetch", url: "https://192.0.2.1/x" }); // TEST-NET as fetch target holds
});

test("r38B1: oversized string snapshot cap + streaming digest; approval refuses", () => {
  const big = "x".repeat(300_000), big2 = "x".repeat(299_999) + "y";
  const snap = snapshotAction({ type: "search", query: big });
  assert.equal(snap.query.__gatekeeper_oversized_string, true);
  assert.equal(snap.query.length, 300_000);
  assert.match(snap.query.digest, /^[0-9a-f]{64}$/);
  assert.notEqual(snapshotDigest({ type: "search", query: big }),
    snapshotDigest({ type: "search", query: big2 }));
  assert.equal(snapshotDigest({ type: "search", query: big }),
    snapshotDigest({ type: "search", query: big }));
  assert.ok(canonical({ x: big }).length < 200); // bounded token, no giant JSON
  assert.notEqual(actionDigest({ x: big }), actionDigest({ x: big2 }));
  const r = evaluate({ type: "search", query: big }, P);
  assert.equal(r.decision, "require_approval");
  assert.ok(r.codes.includes("OVERSIZED_STRING"), r.codes.join(","));
  assert.equal(scanPayload({ x: big }), true);
  assert.equal(new ApprovalStore().request({ type: "search", query: big }, "did:a").ok, false);
  // At-cap string stays a string.
  assert.equal(typeof snapshotAction({ q: "x".repeat(262_144) }).q, "string");
});

test("r38B2: gate total deadline spans phases, ALS-isolated; destructured gate works", async () => {
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const [expired, fresh] = await Promise.all([
    withScanDeadline(30, async () => { await sleep(80); return scanPayload({ x: "hello" }); }),
    withScanDeadline(5000, async () => { await sleep(10); return scanPayload({ x: "hello" }); }),
  ]);
  assert.equal(expired, true); // past total deadline: scan fails closed
  assert.equal(fresh, false); // concurrent context unaffected
  assert.equal(scanPayload({ x: "hello" }), false); // no deadline leaks out
  const { gate: g } = createGate({ log: new AuditLog(null), policy: P });
  assert.equal((await g({ type: "list" })).decision, "allow");
  assert.equal((await gate({ type: "list" }, { log: new AuditLog(null), policy: P })).decision, "allow");
});

test("r38B3: commitSpend flood merges buckets, total exact, expiry clears", () => {
  let t = 1_800_000_000_000;
  const g = createGate({ log: new AuditLog(null), now: () => t,
    maxSpendUsdPerHour: 1e12, maxActionsPerMinute: 1_000_000 });
  const t0 = Date.now();
  let ok = 0;
  for (let i = 0; i < 12000; i++) {
    const r = g.reserveSpend({ type: "pay", amountUsd: 1 });
    if (r.ok && g.commitSpend(r.id).ok) ok++;
  }
  assert.equal(ok, 12000);
  assert.ok(Date.now() - t0 < 10000, "commit flood " + (Date.now() - t0) + "ms");
  assert.equal(g.stats().spendLastHourUsd, 12000);
  t += 3_700_000;
  assert.equal(g.stats().spendLastHourUsd, 0);
});

test("r38B4: audit size-change adopt (verified outside lock); tamper still refused", () => {
  const dir = mkdtempSync(join(tmpdir(), "r38-"));
  const path = join(dir, "a.jsonl");
  const a = new AuditLog(path), b = new AuditLog(path);
  for (let i = 0; i < 50; i++)
    a.append({ agentDid: "did:x", action: { type: "fetch", i }, decision: "allow", reasons: [] });
  b.append({ agentDid: "did:y", action: { type: "fetch" }, decision: "allow", reasons: [] });
  assert.equal(b.entries.length, 51);
  assert.equal(b.verify().ok, true);
  const lines = readFileSync(path, "utf8").split("\n");
  lines[5] = lines[5].replace('"allow"', '"deny!"');
  writeFileSync(path, lines.join("\n"));
  assert.throws(() => a.append({ agentDid: "did:x",
    action: { type: "fetch" }, decision: "allow", reasons: [] }), /changed|tamper|extend/);
});

test("r38B5: ApprovalStore quota precheck skips getters; post-digest recheck binds", () => {
  const s = new ApprovalStore(60_000, { maxPending: 2 });
  s.request({ type: "fetch" }, "did:a");
  s.request({ type: "fetch" }, "did:b");
  let ran = 0;
  const evil = {};
  Object.defineProperty(evil, "type", { enumerable: true, get() { ran++; return "fetch"; } });
  assert.equal(s.request(evil, "did:c").ok, false);
  assert.equal(ran, 0); // full store: no snapshot/digest paid
  // Getter that fills the last slot during digest: outer request must
  // still be refused by the post-digest quota recheck.
  const s2 = new ApprovalStore(60_000, { maxPending: 2 });
  s2.request({ type: "fetch" }, "did:a");
  const sneaky = {};
  Object.defineProperty(sneaky, "type", { enumerable: true,
    get() { s2.request({ type: "fetch" }, "did:inner"); return "fetch"; } });
  assert.equal(s2.request(sneaky, "did:outer").ok, false);
  assert.equal(s2.size, 2);
});

test("r38B6: egress node-overflow extrapolates past cap (EGRESS_TOO_LARGE)", () => {
  const params = {};
  for (let i = 0; i < 11000; i++) params["k" + i] = "v";
  const r = evaluate({ type: "fetch", url: "https://example.com/x", params }, P);
  assert.equal(r.decision, "require_approval");
  assert.ok(r.codes.includes("EGRESS_TOO_LARGE"), r.codes.join(","));
});

test("r38B7: CLI batch parses only cap+window; tail counted, early invalid exit 2", () => {
  const dir = mkdtempSync(join(tmpdir(), "r38cli-"));
  const cli = join(dirname(fileURLToPath(import.meta.url)), "..", "src", "gatekeeper.js");
  const run = (input) => spawnSync(process.execPath, [cli, "--stdin", "--json"],
    { input, encoding: "utf8", timeout: 30000,
      env: { ...process.env, GATEKEEPER_AUDIT: join(dir, "a.jsonl") } });
  const t0 = Date.now();
  const batch = run('{"type":"list"}\n'.repeat(5000));
  assert.equal(batch.status, 3);
  assert.ok(batch.stdout.trim().split("\n").length <= 1062);
  assert.match(batch.stdout, /"suppressed":3940/);
  assert.ok(Date.now() - t0 < 20000, "cli batch " + (Date.now() - t0) + "ms");
  assert.equal(run('{"type":"list"}\nnotjson\n').status, 2); // parsed window: invalid fails
  const tail = run('{"type":"list"}\n'.repeat(2000) + "notjson\n");
  assert.equal(tail.status, 3); // counted-only tail: never gated, counted suppressed
  assert.match(tail.stdout, /"suppressed":941/);
});

test("r38B8: encoding probe — Z85/Morse/emoji-offset/leet caught; FP clean", () => {
  const secret = "sk-A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5";
  const buf = Buffer.from(secret);
  const A85 = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#";
  const z85 = (() => { const b = Buffer.concat([buf, Buffer.alloc((4 - buf.length % 4) % 4)]);
    let o = ""; for (let i = 0; i < b.length; i += 4) { let v = b.readUInt32BE(i), s = "";
      for (let j = 0; j < 5; j++) { s = A85[v % 85] + s; v = Math.floor(v / 85); } o += s; } return o; })();
  const MORSE = { s: "...", k: "-.-", "-": "-....-", a: ".-", b: "-...", c: "-.-.", d: "-..",
    e: ".", f: "..-.", g: "--.", h: "....", i: "..", j: ".---", l: ".-..", m: "--", n: "-.",
    o: "---", p: ".--.", q: "--.-", r: ".-.", t: "-", u: "..-", v: "...-", w: ".--", x: "-..-",
    y: "-.--", z: "--..", 0: "-----", 1: ".----", 2: "..---", 3: "...--", 4: "....-",
    5: ".....", 6: "-....", 7: "--...", 8: "---..", 9: "----." };
  const morse = [...secret.toLowerCase()].map((c) => MORSE[c]).join(" ");
  const emoji = [...buf].map((b) => String.fromCodePoint(0x1F600 + b)).join("");
  const leet = secret.replace(/a/gi, "4").replace(/e/gi, "3").replace(/i/gi, "1")
    .replace(/o/gi, "0").replace(/s/gi, "5");
  for (const [name, enc] of [["z85", z85], ["morse", morse], ["emoji", emoji], ["leet", leet]]) {
    assert.equal(scanPayload({ x: enc }), true, name);
    assert.ok(!JSON.stringify(redact({ x: enc })).includes(enc.slice(0, 24)), name + " redact");
  }
  assert.equal(scanPayload({ x: "... --- ... ... --- ... ... --- ..." }), false); // SOS
  assert.equal(scanPayload({ x: "😀😁😂🤣😃😄😅😆😉😊😋😎😍😘🥰😗" }), false);
  assert.equal(scanPayload({ x: "order-1234567890abcdef" }), false);
});
