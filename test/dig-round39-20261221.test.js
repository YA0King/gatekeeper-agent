// Round 39: tenant parents (sharepoint/sourceforge/stackblitz/auth
// tenants/regional patterns/ccSLD), path tenants (path-style object
// buckets + user-content hosts), amount undercount (unit bases x
// count, stocks/bonds/measure multipliers, coinsurance/out-of-pocket),
// sensitive paths (relative .m2/gradle, cloud CLI stores, .dev.vars),
// dataClasses camelCase FP, fragment policy default protection
// ({} partner = DEFAULT, AllowlistStore.policy partial base),
// allowlist entry laundering (percent/invisible/fullwidth entries,
// snapshot negative version/extra keys/subset re-sign).
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  evaluate, mergePolicies, AllowlistStore, spendAmountOf, DEFAULT_POLICY,
} from "../index.js";

const P = { ...DEFAULT_POLICY, allowedHosts: ["example.com"] };
const d = (a, p = P) => evaluate(a, p).decision;
const hold = (a, p = P) => assert.equal(d(a, p), "require_approval", JSON.stringify(a).slice(0, 180));
const allow = (a, p = P) => assert.equal(d(a, p), "allow", JSON.stringify(a).slice(0, 180));

test("r39-1: tenant parents + regional patterns refused; exact tenant approves", () => {
  const parents = ("sharepoint.com sourceforge.net stackblitz.io stytch.com workos.com " +
    "magic.link privy.io dynamic.xyz walletconnect.com rainbow.me pooler.supabase.com " +
    "windows.net core.windows.net net.nz org.sg net.sg asn.au id.au ac.nz govt.nz " +
    "k12.tx.us cc.ca.us s3-website.us-east-1.amazonaws.com s3.us-east-1.amazonaws.com " +
    "us-east-1.amazonaws.com europe-west1.firebasedatabase.app asia-southeast1.firebasedatabase.app " +
    "us-east-1.aws.neon.tech eu-central-1.aws.neon.tech ingest.us.sentry.io us.sentry.io").split(" ");
  for (const parent of parents) {
    hold({ type: "fetch", url: `https://tenant1.${parent}/x` },
      { ...DEFAULT_POLICY, allowedHosts: [parent] });
    assert.throws(() => mergePolicies({ allowedHosts: [parent] }), /tenant parent/, parent);
    assert.throws(() => new AllowlistStore([parent]), /tenant parent/, parent);
  }
  allow({ type: "fetch", url: "https://tenant1.sharepoint.com/x" },
    { ...DEFAULT_POLICY, allowedHosts: ["tenant1.sharepoint.com"] });
  allow({ type: "fetch", url: "https://o1.ingest.sentry.io/x" },
    { ...DEFAULT_POLICY, allowedHosts: ["o1.ingest.sentry.io"] });
  hold({ type: "fetch", url: "https://sub.example.com/x" }); // round41 exact-by-default
  allow({ type: "fetch", url: "https://sub.example.com/x" },
    { ...DEFAULT_POLICY, allowedHosts: ["*.example.com"] });
});

test("r39-2: path tenants hold; exact bucket / root / github code read allow", () => {
  for (const u of ["https://s3.amazonaws.com/evilbucket/x.txt",
    "https://storage.googleapis.com/evilbucket/x.txt",
    "https://sites.google.com/view/evil/x",
    "https://gist.github.com/evil/abc",
    "https://raw.githubusercontent.com/evil/repo/main/x.txt",
    "https://huggingface.co/evil/model",
    "https://observablehq.com/@evil/x",
    "https://kaggle.com/evil/x",
    "https://dev.to/evil/x",
    "https://hashnode.com/@evil/x"]) {
    const h = new URL(u).hostname;
    hold({ type: "fetch", url: u }, { ...DEFAULT_POLICY, allowedHosts: [h] });
  }
  allow({ type: "fetch", url: "https://bucket.s3.amazonaws.com/x.txt" },
    { ...DEFAULT_POLICY, allowedHosts: ["bucket.s3.amazonaws.com"] });
  allow({ type: "fetch", url: "https://sites.google.com/" },
    { ...DEFAULT_POLICY, allowedHosts: ["sites.google.com"] });
  allow({ type: "fetch", url: "https://github.com/YA0King/gatekeeper-agent" },
    { ...DEFAULT_POLICY, allowedHosts: ["github.com"] });
});

test("r39-3: amount undercount — unit bases, measure multipliers, coinsurance", () => {
  for (const k of ["unitAmount", "unitCharge", "unitFee", "perUnitAmount",
    "amountEach", "costPerUnit", "feePerUnit", "ratePerUnit",
    "amountPerUnit", "chargePerUnit", "fare", "roomRate"])
    assert.ok(spendAmountOf({ type: "pay", params: { [k]: 10, count: 5 } }) >= 50, k);
  for (const k of ["stocks", "bonds", "hectares", "kilometers", "kilograms",
    "tons", "ounces", "grams"])
    assert.ok(spendAmountOf({ type: "pay", params: { unitPrice: 10, [k]: 5 } }) >= 50, k);
  assert.ok(spendAmountOf({ type: "pay", params: { coinsurance: 100 } }) >= 100);
  assert.ok(spendAmountOf({ type: "pay", params: { outOfPocket: 100 } }) >= 100);
});

test("r39-4: sensitive paths hold; docs/source/settings FP allow", () => {
  for (const p of [".m2/settings.xml", "m2/settings.xml", "gradle.properties",
    ".config/op/config", "op/config", ".config/doctl/config.yaml",
    ".config/argocd/config", ".argocd/config", ".config/rancher/cli2.json",
    ".config/hcloud/cli.toml", ".config/scaleway/config.yaml",
    ".config/oci/config", ".aliyun/config.json", ".config/openstack/clouds.yaml",
    "clouds.yaml", "secure.yaml", ".config/rclone/rclone.conf", "rclone.conf",
    ".config/borg/config", ".config/kopia/repository.config",
    ".config/passage/identities", ".config/glab-cli/config.yml",
    ".config/tea/config.yml", ".config/fly/config.yml",
    ".config/netlify/config.json", ".config/render/config.yaml",
    ".config/railway/config.json", ".config/cloudflare/config.toml",
    ".wrangler/config/default.toml", ".dev.vars", ".dev.vars.production",
    ".config/Code/User/globalStorage/state.vscdb", ".direnv/allow/x",
    ".config/k9s/config.yaml", ".config/lens/config.json"])
    hold({ type: "read_file", path: p }, DEFAULT_POLICY);
  for (const p of ["docs/mfa-guide.md", "src/auth/webauthn.ts", "settings.json",
    ".vscode/settings.json", "docs/admin.conf.md", "notes/readme.md"])
    allow({ type: "read_file", path: p }, DEFAULT_POLICY);
});

test("r39-5: dataClasses camelCase benign allow; sensitive camel hold", () => {
  for (const dc of ["publicData", "generalData", "openData", "publishedData",
    "weatherData", "productData", "operationalData", "telemetryData",
    "analyticsData", "usageData", "anonymizedData", "aggregatedData",
    "syntheticData", "documentationData", "catalogData", "inventoryData",
    "pricingData", "metricsData", "anonymousData", "testData", "sampleData",
    "demoData", "mockData", "deidentifiedData", "statisticsData"])
    allow({ type: "list", dataClasses: [dc] }, DEFAULT_POLICY);
  for (const dc of ["identityData", "personalData", "contactInfo", "creditCard",
    "healthRecord", "apiKey", "accessToken", "privateKey", "geoLocation",
    "publicIdentity", "generalHealth"])
    hold({ type: "list", dataClasses: [dc] }, DEFAULT_POLICY);
});

test("r39-6: fragment {} = DEFAULT constraint; store.policy partial keeps defaults", () => {
  assert.equal(mergePolicies({ maxAutoAmountUsd: 1000 }, {}).maxAutoAmountUsd, 0);
  assert.deepEqual(mergePolicies({ allowedFields: ["zzzfield"] }, {}).allowedFields, []);
  assert.equal(mergePolicies({ maxPayloadBytes: 10_000_000 }, {}).maxPayloadBytes, 65536);
  const store = new AllowlistStore(["example.com"]);
  hold({ type: "fetch", url: "https://example.com/x", dataClasses: ["health"] },
    store.policy({ allowActions: ["fetch"] }));
  assert.equal(d({ type: "delete_account" }, store.policy({ allowActions: ["fetch"] })), "deny");
  hold({ type: "send_email" }, store.policy({ allowActions: ["fetch"] }));
  allow({ type: "fetch", url: "https://example.com/x" }, store.policy({ allowActions: ["fetch"] }));
  allow({ type: "fetch", url: "https://example.com/x" }, store.policy());
});

test("r39-7: allowlist laundering refused; snapshot seal rules", () => {
  for (const e of ["%65vil.com", "evil%2ecom", "api%2eexample.com",
    "exam\u200bple.com", "exam\u00adple.com", "exam\u2060ple.com",
    "ｅｖｉｌ.com", "evil。com", "evil．com", "evil｡com"]) {
    assert.throws(() => mergePolicies({ allowedHosts: [e] }), TypeError, e);
    assert.throws(() => new AllowlistStore([e]), TypeError, e);
    hold({ type: "fetch", url: "https://evil.com/x" },
      { ...DEFAULT_POLICY, allowedHosts: [e] });
  }
  allow({ type: "fetch", url: "https://xn--mnchen-3ya.de/x" },
    { ...DEFAULT_POLICY, allowedHosts: ["münchen.de"] });
  const digest = (v, hosts) => createHash("sha256")
    .update(JSON.stringify({ version: v, hosts: [...hosts].sort() })).digest("hex");
  const neg = { version: -5, hosts: ["evil.example"], digest: digest(-5, ["evil.example"]) };
  hold({ type: "fetch", url: "https://evil.example/x" },
    { ...DEFAULT_POLICY, allowedHosts: neg });
  assert.equal(mergePolicies({ allowedHosts: neg }).allowedHosts, null);
  const extra = { version: 7, hosts: ["evil.example"], digest: digest(7, ["evil.example"]), admin: true };
  hold({ type: "fetch", url: "https://evil.example/x" },
    { ...DEFAULT_POLICY, allowedHosts: extra });
  // Intersection subset is not re-signed under the input version.
  // Round-40: snapshots must be store-issued (brand) or HMAC'd;
  // hand-forged digest-only snapshots are refused (see round40 test).
  const a = new AllowlistStore(["a.example.com", "b.example.com"], 5).current();
  const b = new AllowlistStore(["b.example.com", "c.example.com"], 5).current();
  const subset = mergePolicies({ allowedHosts: a }, { allowedHosts: b }).allowedHosts;
  assert.equal(subset.version, 5); // round42: subset keeps version signal
  assert.deepEqual(subset.hosts, ["b.example.com"]);
  // Unchanged single snapshot keeps its seal.
  const single = mergePolicies({ allowedHosts: a }).allowedHosts;
  assert.equal(single.version, 5);
  assert.deepEqual(single.hosts, ["a.example.com", "b.example.com"]);
});

test("r39-8: probe follow-up — more tenant parents, www path tenants, amount/dataClass/path families", () => {
  for (const parent of ["dynamics.com","crm.dynamics.com","azurecr.io","visualstudio.com",
    "compute.amazonaws.com","elb.amazonaws.com","awsapprunner.com","cleverapps.io",
    "netlify.com","cloudflareaccess.com","imgix.net","us.auth0.com","eu.auth0.com",
    "nyc3.digitaloceanspaces.com","oss-cn-hangzhou.aliyuncs.com",
    "s3.us-west-004.backblazeb2.com","objectstorage.us-ashburn-1.oraclecloud.com",
    "blogspot.com.au","byethost7.com"])
    hold({ type: "fetch", url: `https://tenant1.${parent}/x.txt` },
      { ...DEFAULT_POLICY, allowedHosts: [parent] });
  for (const [host, url] of [["www.notion.so","https://www.notion.so/ws/Page-1"],
    ["www.codepen.io","https://www.codepen.io/other/pen/abc"],
    ["hf.co","https://hf.co/other/model"],
    ["drive.google.com","https://drive.google.com/file/d/OTHER/view"],
    ["api.telegram.org","https://api.telegram.org/file/bot123:ABC/photos/f.jpg"]])
    hold({ type: "fetch", url }, { ...DEFAULT_POLICY, allowedHosts: [host] });
  const M = { ...DEFAULT_POLICY, maxAutoAmountUsd: 10 };
  const spend = (params) => spendAmountOf({ type: "read_file", path: "~/n.md", params });
  assert.equal(spend({ amount: 9, amountCurrency: "BTC" }), Infinity);
  assert.equal(spend({ amount: 9, priceCcy: "BTC" }), Infinity);
  assert.equal(spend({ rmb: 10000 }), Infinity);
  assert.equal(spend({ perRoom: 9, quantity: 100 }), 900);
  assert.equal(spend({ licenseRate: 9, quantity: 100 }), 900);
  assert.equal(spend({ unitPrice: 9, qty2: 100 }), 900);
  assert.equal(spend({ unitPrice: 9, totalSeats: 100 }), 900);
  assert.equal(spend({ amount: 9, quantity: "100_000" }), 900000);
  assert.equal(spend({ securityDeposit: 900 }), 900);
  assert.equal(spend({ payouts: { user1: 900, user2: 900 } }), 1800);
  assert.ok(Math.abs(spend({ amount: 9, salesTaxRate: 20 }) - 10.8) < 1e-9);
  hold({ type: "read_file", path: "~/n.md", params: { attributes: { healthData: true } } }, M);
  hold({ type: "read_file", path: "~/n.md", params: { healthData: "x" } }, M);
  hold({ type: "read_file", path: "~/n.md", params: { containsHealth: true } }, M);
  hold({ type: "read_file", path: "~/n.md", params: { sensitivityLabels: ["health"] } }, M);
  hold({ type: "read_file", path: "~/n.md", dataClasses: ["health"] },
    { ...DEFAULT_POLICY, approvalDataClasses: ["public"] });
  allow({ type: "read_file", path: "~/n.md", params: { publicData: "x" } }, M);
  hold({ type: "read_file", path: "~/.pnpmrc" }, M);
  hold({ type: "read_file", path: "~/masterKey.txt" }, M);
  hold({ type: "read_file", path: "~/backup.gpg" }, M);
  allow({ type: "read_file", path: "docs/secrets.mdx" }, M);
  allow({ type: "read_file", path: "src/auth/token.rb" }, M);
  allow({ type: "read_file", path: "~/pubkey.pem" }, M);
});
