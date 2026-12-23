// Round 33: dangerous-verb / sensitive-resource type prefixes,
// amount-array value undercount, tenant parents, merge bogus
// data-class; true-random (mulberry32) multi-field FP/perf prescreen,
// lowercase/spaced redacted markers, affine base32 glued, fixed-length
// short anchors under searched transforms, vigHex xprv, quote-concat
// and QP soft-break carriers, char-code variants, approver/agentDid
// redact window.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  evaluate, scanPayload, redact, spendAmountOf, mergePolicies,
  AllowlistStore, AuditLog, ApprovalStore, DEFAULT_POLICY,
} from "../index.js";

const P = { ...DEFAULT_POLICY, allowedHosts: ["example.com"] };
const d = (a, p = P) => evaluate(a, p).decision;
const hold = (a, p = P) => assert.equal(d(a, p), "require_approval", JSON.stringify(a).slice(0, 180));
const allow = (a, p = P) => assert.equal(d(a, p), "allow", JSON.stringify(a).slice(0, 180));

const BODY = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v2W3x4Y5z6";
const S = "sk-" + BODY.slice(0, 32);
const b32 = (s) => {
  const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0, val = 0, out = "";
  for (const b of Buffer.from(s)) {
    val = (val << 8) | b; bits += 8;
    while (bits >= 5) { out += A[(val >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits) out += A[(val << (5 - bits)) & 31];
  return out;
};
const affine = (s, a, b) => s.replace(/[a-zA-Z]/g, (c) => {
  const base = c <= "Z" ? 65 : 97;
  return String.fromCharCode(base + (a * (c.charCodeAt(0) - base) + b) % 26);
});
const vigHex = (s, key) => {
  const h = Buffer.from(s).toString("hex");
  return [...h].map((c, i) => /[a-z]/.test(c)
    ? String.fromCharCode(97 + (c.charCodeAt(0) - 97 + key[i % key.length].charCodeAt(0) - 97) % 26)
    : c).join("");
};
// mulberry32: the old LCG benign generator produced near-constant
// fields (mostly "A") and hid true-random FP/perf cliffs.
function benignFields(n, len, seed = 42, alpha = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") {
  let x = seed;
  const rnd = () => {
    x |= 0; x = x + 0x6D2B79F5 | 0;
    let t = Math.imul(x ^ x >>> 15, 1 | x);
    t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t;
    return ((t ^ t >>> 14) >>> 0) / 4294967296;
  };
  return Array.from({ length: n }, () =>
    Array.from({ length: len }, () => alpha[Math.floor(rnd() * alpha.length)]).join(""));
}
const payloadOf = (f) => Object.fromEntries(f.map((x, i) => ["f" + i, x]));
const caught = (payload) => {
  assert.equal(scanPayload(payload), true, "scan " + JSON.stringify(payload).slice(0, 140));
  hold({ type: "list", params: payload });
  assert.notEqual(JSON.stringify(redact(payload)), JSON.stringify(payload),
    "redact " + JSON.stringify(payload).slice(0, 140));
};
const clean = (payload) => {
  assert.equal(scanPayload(payload), false, "scan FP " + JSON.stringify(payload).slice(0, 140));
  allow({ type: "list", params: payload });
  assert.equal(JSON.stringify(redact(payload)), JSON.stringify(payload),
    "redact FP " + JSON.stringify(payload).slice(0, 140));
};

test("r33A1: dangerous-verb prefixes (66) + multiword (11) do not wash into allow suffixes", () => {
  const verbs = "execute publish deploy overwrite modify alter patch replace broadcast announce release distribute disseminate propagate replicate mirror sync push pull clear empty flush poweroff turnoff logoff signin signup obliterate annihilate vaporize confiscate seize impound freeze unfreeze bypass infect compromise breach infiltrate scrape crawl mine drain rob loot plunder ddos blackmail threaten harass stalk dox disclose expose uncover unmask downgrade rollback open start pause resume restart killprocess abort".split(" ");
  assert.equal(verbs.length, 66);
  for (const v of verbs) {
    hold({ type: `${v}_list`, query: "x" });
    hold({ type: `${v}_search`, query: "x" });
  }
  for (const v of ["execute", "publish", "freeze", "open", "abort"]) {
    hold({ type: `${v}_calculate`, expression: "1+1" });
    hold({ type: `${v}_summarize`, text: "hello world" });
    hold({ type: `${v}_translate`, text: "hello" });
    hold({ type: `${v}_read_file`, path: "docs/readme.md" });
  }
  const multi = ["take_over", "shut_down", "turn_off", "power_off", "set_up",
    "empty_trash", "clear_cache", "force_quit", "screen_capture", "web_scrape", "port_scan"];
  assert.equal(multi.length, 11);
  for (const v of multi) {
    hold({ type: `${v}_list`, query: "x" });
    hold({ type: `${v}_read_file`, path: "docs/readme.md" });
  }
  // Benign server namespaces still strip.
  allow({ type: "github_list", query: "x" });
  allow({ type: "filesystem_read_file", path: "docs/readme.md" });
  allow({ type: "web_search", query: "x" });
});

test("r33A2: sensitive-resource prefixes (118) do not wash into allow suffixes", () => {
  const res = "clipboard keychain vault genome genomic ancestry fertility menstrual psychiatric mental immigration citizenship visa criminal arrest conviction retinal gait keystroke screen camera microphone pregnancy ovulation sperm egg donor surrogacy abortion contraception sexual orientation gender religion political union disability disease illness symptom treatment medication dosage vaccine allergy blood urine saliva hair nail skin eye dental vision hearing weight height bmi sleep snore dream mood anxiety depression suicide selfharm trauma abuse violence weapon firearm ammunition explosive drug alcohol gambling debt bankruptcy score income expense asset liability equity pension retirement insurance policy beneficiary estate will trust inheritance divorce marriage custody adoption foster prison jail parole probation court lawsuit legal attorney proprietary source_code algorithm model_weights prompt mnemonic otp totp recovery_code cookie jwt bearer".split(" ");
  assert.equal(res.length, 118);
  for (const v of res) {
    hold({ type: `${v}_list`, query: "x" });
    hold({ type: `${v}_search`, query: "x" });
  }
  for (const v of ["clipboard", "policy", "source_code", "recovery_code", "jwt"]) {
    hold({ type: `${v}_calculate`, expression: "1+1" });
    hold({ type: `${v}_summarize`, text: "hello world" });
  }
});

test("r33A3: amount array of {value} counts toward the spend limit", () => {
  const pol = { ...DEFAULT_POLICY, maxAutoAmountUsd: 10 };
  hold({ type: "list", query: "x", amount: [{ value: 60 }, { value: 60 }] }, pol);
  hold({ type: "list", query: "x", total: [{ value: 60 }, { value: 60 }] }, pol);
  hold({ type: "list", query: "x", price: [{ value: 100 }] }, pol);
  hold({ type: "list", query: "x", amount: [{ value: "100" }] }, pol);
  hold({ type: "list", query: "x", amount: { value: 100 } }, pol);
  assert.equal(spendAmountOf({ type: "list", amount: [{ value: 60 }, { value: 60 }] }), 120);
  allow({ type: "list", query: "x", amount: { value: 5 } }, pol);
  allow({ type: "list", query: "x", amount: [{ value: 4 }, { value: 5 }] }, pol);
  // Bare value under a non-amount wrapper stays a filter (boundary).
  allow({ type: "list", query: "x", params: [{ value: 100 }] }, pol);
});

test("r33A4: tenant parents (42) refused at evaluate + merge + store; exact tenant approves", () => {
  const parents = "pythonanywhere.com csb.app lovable.app bolt.host v0.app containerapps.io azurecontainer.io b-cdn.net fastly.net akamaized.net cdn77.org keycdn.com stackpathdns.com jimdosite.com webnode.page strikingly.com mystrikingly.com godaddysites.com hostingersite.com byethost.com helpscoutdocs.com mybigcommerce.com myworkdayjobs.com recruitee.com teamtailor.com bamboohr.com oktapreview.com onelogin.com snowflakecomputing.com databricks.com super.site typedream.app cargo.site lovableproject.com bolt.new framer.app bubble.io glideapps.com softr.io carrd.com super.so apigee.net".split(" ");
  assert.equal(parents.length, 42);
  for (const h of parents) {
    hold({ type: "fetch", url: `https://attacker-tenant.${h}/` },
      { ...DEFAULT_POLICY, allowedHosts: [h] });
    assert.throws(() => mergePolicies({ allowedHosts: [h] }), /tenant|malformed|path/i, h);
    assert.throws(() => new AllowlistStore([h]), undefined, h);
  }
  allow({ type: "fetch", url: "https://myapp.pythonanywhere.com/" },
    { ...DEFAULT_POLICY, allowedHosts: ["myapp.pythonanywhere.com"] });
});

test("r33A5: mergePolicies throws on bogus approval data class", () => {
  assert.throws(() => mergePolicies({ approvalDataClasses: ["bogusclass"] }),
    /not a known data class/);
  assert.throws(() => mergePolicies({}, { approvalDataClasses: ["identity", "nope"] }),
    /not a known data class/);
  const m = mergePolicies({ approvalDataClasses: ["pii", "public"] });
  assert.ok(m.approvalDataClasses.includes("identity"));
  allow({ type: "list", query: "x" }, m);
});

test("r33B1: true-random multi-field b32/alnum/hex are clean (mulberry32 prescreen)", () => {
  const t0 = Date.now();
  clean(payloadOf(benignFields(20, 64, 42, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")));
  clean(payloadOf(benignFields(8, 64, 1, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")));
  clean(payloadOf(benignFields(16, 64, 42, "0123456789abcdef")));
  clean(payloadOf(benignFields(16, 64, 42)));
  // Cold-process measurements ~1-2s per payload; bound is loose for
  // shared-VM jitter, tight vs the old ~20s cliff.
  assert.ok(Date.now() - t0 < 30000, `random multi-field took ${Date.now() - t0}ms`);
});

test("r33B2: lowercase and spaced redacted markers are inert and consistent", () => {
  clean({ a: "[redacted]", b: "[redacted]", c: "[redacted]", d: "[redacted]" });
  clean({ a: "REDACTED REDACTED", b: "REDACTED REDACTED", c: "REDACTED REDACTED", d: "REDACTED REDACTED" });
  clean(payloadOf(Array.from({ length: 32 }, () => "[redacted]")));
  const t0 = Date.now();
  clean({ a: "[redacted]", b: "[redacted]", c: "[redacted]", d: "[redacted]" });
  assert.ok(Date.now() - t0 < 5000, `marker took ${Date.now() - t0}ms`);
});

test("r33B3: affine over base32 with glued prefix", () => {
  for (const pad of [1, 5, 9, 17])
    caught({ q: "x".repeat(pad) + affine(b32(S), 5, 7) });
  caught({ q: affine(b32(S), 5, 7) });
});

test("r33B4: fixed-length short anchors under searched transforms; vigHex xprv", () => {
  const akia = "AKIA" + "IOSFODNN7EXAMPLE";
  const asia = "ASIA" + "IOSFODNN7EXAMPLE";
  const ltai = "LTAI" + "Q7x9K2m8P4r6T3w5";
  caught({ q: affine(akia, 1, 3) }); // Caesar
  caught({ q: affine(akia, 5, 7) });
  caught({ q: affine(asia, 1, 3) });
  caught({ q: affine(asia, 5, 7) });
  caught({ q: affine(ltai, 5, 7) });
  caught({ q: affine(ltai, 3, 1) });
  const xprv = "xprv" + "9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi".slice(0, 107);
  caught({ q: vigHex(xprv, "lemon") });
  caught({ q: vigHex(xprv, "abc") });
});

test("r33B5: quote-concat and QP soft-break carriers", () => {
  caught({ q: '"sk-"+"' + BODY.slice(0, 32) + '"' });
  caught({ q: '"sk-" + "' + BODY.slice(0, 32) + '"' });
  caught({ q: "'sk-'+'" + BODY.slice(0, 32) + "'" });
  caught({ q: '"sk-"+"A1b2C3d4"+"E5f6G7h8I9j0K1l2M3n4O5p6"' });
  caught({ q: S.slice(0, 10) + "=\n" + S.slice(10) });
  caught({ q: S.slice(0, 10) + "=\r\n" + S.slice(10) });
});

test("r33B6: char-code +2 / ^2 / ^0x20, octal string array, 7-bit bits", () => {
  caught({ q: [...S].map((c) => c.charCodeAt(0) + 2) });
  caught({ q: [...S].map((c) => c.charCodeAt(0) ^ 2) });
  caught({ q: [...S].map((c) => c.charCodeAt(0) ^ 0x20) });
  caught({ q: [...S].map((c) => c.charCodeAt(0).toString(8)) });
  caught({ q: [...S].flatMap((c) => [64, 32, 16, 8, 4, 2, 1].map((m) => (c.charCodeAt(0) & m) ? 1 : 0)) });
});

test("r33B7: approver/agentDid redact window (perf + boundary secret still scrubbed)", () => {
  const big = benignFields(1, 65536, 1)[0];
  let t0 = Date.now();
  const log = new AuditLog(null);
  log.append({ agentDid: big, action: { type: "list" }, decision: "allow", reasons: ["ok"], approver: big });
  assert.equal(log.entries[0].agentDid.length, 256);
  assert.equal(log.entries[0].approver.length, 200);
  assert.ok(Date.now() - t0 < 5000, `audit identity took ${Date.now() - t0}ms`);

  t0 = Date.now();
  const st = new ApprovalStore();
  const id = st.request({ type: "delete" });
  assert.equal(st.approve(id, big).ok, false); // round41: oversize approver refused outright
  assert.ok(Date.now() - t0 < 5000, `approval approver took ${Date.now() - t0}ms`);

  // Secret crossing the stored-slice boundary is still scrubbed:
  // the 512-char window covers the stored 256/200 chars whole.
  const log2 = new AuditLog(null);
  log2.append({
    agentDid: "did:test:" + "a".repeat(230) + " " + S,
    action: { type: "list" }, decision: "allow", reasons: ["ok"],
    approver: "alice " + "b".repeat(150) + " " + S,
  });
  assert.ok(!log2.entries[0].agentDid.includes(S.slice(0, 16)), log2.entries[0].agentDid);
  assert.equal(log2.entries[0].approver, "[REDACTED]");
});
