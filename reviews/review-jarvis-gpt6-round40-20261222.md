I found five concrete weaknesses. I did not find a new approval-token replay/binding bypass: `ApprovalStore` snapshots and re-digests the action before atomically claiming the token, and wrong digest probes burn the token. The allowlist intersection/default-deny behavior and DNS/redirect helper checks also appear sound in the reviewed paths.

## 1. High — tool/type identity mismatch permits a network executor under a local-read verdict

**File/function:** `src/policy.js`, `evaluateInner()`

The mismatch check explicitly permits differing identities when both normalized types are allowlisted:

```js
&& !(allow.includes(normalizeType(action[k])) && allow.includes(type))
```

Thus `type: "read_file"` can be paired with `tool: "fetch"`. Checks that depend on `NETWORK_ACTIONS.has(type)` use `read_file`, while an executor dispatching on `tool` can perform a network fetch.

### Repro

```js
// repro-type-confusion.mjs
import { evaluate } from "./index.js";

const policy = {
  allowActions: ["read_file", "fetch"],
  denyActions: [],
  approvalActions: [],
  approvalDataClasses: [],
  allowedHosts: ["example.com"],
  maxAutoAmountUsd: 0,
  maxPayloadBytes: 65_536,
  allowedFields: [],
};

const action = {
  type: "read_file",
  tool: "fetch",
  url: "https://example.com/" + "a".repeat(9000),
};

const v = evaluate(action, policy);

console.log(v);
console.log("expected: require_approval (tool/type mismatch and network URL > 8192 bytes)");
console.log("actual:  ", v.decision, v.codes);
```

**Expected:** `require_approval`, including a tool/type mismatch or network-egress reason.

**Actual:** `allow`. The 9 KB URL is below the general 65 KB payload limit, but the network-specific 8 KB URL limit is not applied because the selected `type` is `read_file`.

### Fix

Treat every recognized action identity field as a binding, not as an independent hint. If `type`, `tool`, `toolName`, `action`, `function`, `operation`, etc. are present, normalize each and require all nonempty values to be identical. Do not exempt the case where both values are allowlisted.

Alternatively, select one canonical dispatch identity before evaluation and run **all** type-specific checks against that identity; the executor must receive the same canonical identity.

---

## 2. High — `filter`/object-query subtrees bypass secret scanning and can egress credentials

**File/function:** `src/policy.js`, `scanPayloadSnap()` and its inner `walk()`

The scanner exits early for filter-like subtrees:

```js
if (!exemptSuppressed &&
    (inFilter || FILTER_KEYS.has(nk0) || ...)) {
  countOnly(v, depth);
  return;
}
```

`countOnly()` counts bytes but does not inspect secret values or encoded carriers. The same exemption exists in `collectNested()`. A search executor may serialize `filter` or object-form `query` to the provider, allowing a secret under that subtree while the root action remains auto-allowed.

### Repro

```js
// repro-filter-secret.mjs
import { evaluate, scanPayload } from "./index.js";

const secret = "sk-proj-Aa1Bb2Cc3Dd4Ee5Ff6Gg7Hh8I";

const policy = {
  allowActions: ["search_web"],
  denyActions: [],
  approvalActions: [],
  approvalDataClasses: [],
  allowedHosts: null,
  maxAutoAmountUsd: 0,
  maxPayloadBytes: 65_536,
  allowedFields: [],
};

const action = {
  type: "search_web",
  filter: {
    apiKey: secret,
  },
};

console.log("scanner result:", scanPayload(action)); // expected true
const v = evaluate(action, policy);

console.log(v);
console.log("expected: require_approval with SECRET_SHAPED");
console.log("actual:  ", v.decision, v.codes);
```

**Expected:** `scanPayload(action) === true` and `evaluate(...).decision === "require_approval"`.

**Actual:** `scanPayload(action) === false`; evaluation returns `allow`.

### Fix

Do not use the semantic `filter`/`response` exemption to skip the secret/PII scanner. Separate the traversals:

- semantic classification may treat a response description or read filter specially;
- secret/PII detection must still inspect every request-side value and key that can be serialized or sent;
- encoded and split-across-field scanning must also run inside those subtrees.

At minimum, remove the early return from `scanPayloadSnap.walk()` and replace it with a flag that suppresses only action/target interpretation, not string/key scanning. Request-side `filter`, object-form `query`, `params`, and similar structures should not be exempt from secret detection.

---

## 3. High — equal-value `amount`/`price` deduplication undercounts real spend

**File/function:** `src/policy.js`, `collectNested()` final amount-deduplication block

The deduplication logic drops one same-valued `amount`/`price` pair at the same object chain:

```js
const pair =
  (ka.startsWith("price") && kb.startsWith("amount")) ||
  (kb.startsWith("price") && ka.startsWith("amount"));

if (pair && chainEq(...)) {
  drop.add(j);
}
```

This assumes equal `amount` and `price` fields are restatements. They can instead be independent charges. Both `evaluate()` and `spendAmountOf()` use this collector, so an auto-spend limit can be bypassed.

### Repro

```js
// repro-spend-undercount.mjs
import { evaluate, spendAmountOf } from "./index.js";

const policy = {
  allowActions: ["purchase"],
  denyActions: [],
  approvalActions: [],
  approvalDataClasses: [],
  allowedHosts: null,
  maxAutoAmountUsd: 100,
  maxPayloadBytes: 65_536,
  allowedFields: [],
};

const action = {
  type: "purchase",
  amount: 100,
  price: 100,
  currency: "USD",
};

console.log("spendAmountOf:", spendAmountOf(action)); // expected 200
const v = evaluate(action, policy);

console.log(v);
console.log("expected: require_approval (actual spend is $200 > $100)");
console.log("actual:  ", v.decision, v.codes);
```

**Expected:** `spendAmountOf(action) === 200` and `require_approval`.

**Actual:** `spendAmountOf(action) === 100`; evaluation returns `allow`.

### Fix

Do not deduplicate independent amount-like fields solely because their numeric values match. Safer options are:

1. count all amount-bearing fields conservatively;
2. only deduplicate a formally defined alias pair when the schema proves they represent the same field; or
3. treat multiple conflicting amount aliases as ambiguous and require approval.

The fix must apply both to `evaluate()`’s auto-approval calculation and `spendAmountOf()`’s velocity accounting.

---

## 4. High — `AuditLog.verify()` validates only the in-memory chain, not the backing file

**File/function:** `src/audit.js`, `AuditLog.verify()`

After construction, `verify()` iterates over `this.entries` and never rereads `this.path`. A same-size edit to the audit file is therefore invisible to an already-open `AuditLog` object. `analytics()` and append have additional disk checks, but callers using the public `verify()` API can receive `ok: true` for a tampered file.

### Repro

```js
// repro-audit-verify-disk-tamper.mjs
import { AuditLog } from "./index.js";
import {
  mkdtempSync, readFileSync, writeFileSync
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const dir = mkdtempSync(join(tmpdir(), "gatekeeper-"));
const path = join(dir, "audit.jsonl");

const log = new AuditLog(path);
log.append({
  action: { type: "read_file", path: "notes.txt" },
  decision: "allow",
  reasons: [],
});

const before = readFileSync(path, "utf8");
if (!before.includes('"decision":"allow"')) throw new Error("unexpected audit encoding");

// Same-length replacement: "allow" -> "deny "
writeFileSync(path, before.replace('"decision":"allow"', '"decision":"deny "'));

const actual = log.verify();
const fresh = new AuditLog(path).verify();

console.log("expected existing-handle verify: { ok: false }");
console.log("actual existing-handle verify:  ", actual);
console.log("fresh-handle verify:             ", fresh);
```

**Expected:** the existing handle should report `{ ok:false }`.

**Actual:** the existing handle reports `{ ok:true, entries:1, ... }`. A freshly constructed handle detects the tamper.

### Fix

Make `verify()` verify the current backing file whenever `this.path` is set:

- safely reread the file using the same regular-file/no-symlink checks;
- reject blank or malformed lines rather than filtering them out;
- parse and verify the on-disk entries;
- compare the disk chain’s sequence/head/content to the in-memory state, or replace the in-memory state with the verified snapshot;
- perform the read under an appropriate lock or use an fd-based consistent read.

Do not make `verify()` rely solely on `this.entries` for file-backed logs.

---

## 5. Medium-High — crash recovery truncates hardlinked audit files

**File/function:** `src/audit.js`, `AuditLog.recoverIncompleteTail()`; also the file-backed `AuditLog` constructor

Normal append uses `openRegularSync()`, which rejects hardlinks with `st.nlink > 1`. Recovery does not. `recoverIncompleteTail()` eventually calls:

```js
truncateSync(this.path, ...)
```

without checking the inode link count. A recovery operation on a hardlinked audit path truncates every hardlink to that inode.

### Repro

```js
// repro-audit-recover-hardlink.mjs
import { AuditLog } from "./index.js";
import {
  mkdtempSync, appendFileSync, linkSync, statSync
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const dir = mkdtempSync(join(tmpdir(), "gatekeeper-"));
const audit = join(dir, "audit.jsonl");
const victim = join(dir, "important-linked-file");

const log = new AuditLog(audit);
log.append({
  action: { type: "read_file", path: "notes.txt" },
  decision: "allow",
  reasons: [],
});

// Simulate a crash-interrupted final line.
appendFileSync(audit, '{"partial":');
linkSync(audit, victim);

const before = statSync(victim).size;
const recovered = new AuditLog(audit).recoverIncompleteTail();
const after = statSync(victim).size;

console.log("expected: recovery refused with ok:false; victim unchanged");
console.log("actual recovery:", recovered);
console.log("victim truncated:", after < before);
```

**Expected:** `{ ok:false }`, with no change to the hardlinked file.

**Actual:** recovery returns `ok:true` and truncates the linked inode, so `victim` is shortened too.

### Fix

Before any recovery truncation, open the audit path with the same no-follow regular-file helper and verify:

- regular file;
- `st.nlink === 1`;
- the opened fd still refers to the expected inode after lock acquisition.

Use `ftruncateSync()` on that validated fd, followed by `fsyncSync()`, instead of path-based `truncateSync()`. The constructor should also reject an existing audit file with `nlink > 1`, not only append/recovery.

---

### Areas that appeared sound in this review

- Approval digest binding, single-use reservation, wrong-agent/context handling, and snapshot handoff.
- Redirect-hop DNS checks and private-address rejection in the public helper APIs.
- `mergePolicies()`’s deny/approval union, allowlist intersection, minimum spend cap, and default-policy fragment handling.
- Proxy/getter snapshot failures generally hold or deny rather than allowing.
- Redaction generally preserves verdict/audit container shape and has a final residue-scrubbing path.
