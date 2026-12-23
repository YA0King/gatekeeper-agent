## Findings

### 1. High — Approved actions containing `Date` objects remain mutable

**File/function:** `src/policy.js:snapshotAction`; `src/approval.js:ApprovalStore.reserve` / `commit`

`snapshotAction()` clones a `Date`, but does not freeze its internal `[[DateValue]]`. `Object.freeze(date)` would not solve this either: `setTime()` still mutates it. `ApprovalStore.reserve()` returns that mutable clone, and `commit()` does not re-check its digest after the executor receives it.

An executor can therefore reserve an approved action, mutate a `Date` field, and commit/run the altered action under the original approval.

```js
// node --input-type=module repro.mjs
import { ApprovalStore } from "./index.js";
import { actionDigest } from "./index.js";

const store = new ApprovalStore();

const action = {
  type: "read_file",
  path: "notes.txt",
  effectiveAt: new Date("2025-01-01T00:00:00.000Z"),
};

const id = store.request(action, "did:agent:alice");
console.log("request:", typeof id === "string");

console.log("approve:", store.approve(id, "did:human:reviewer"));

const r = store.reserve(id, action, "did:agent:alice");
console.log("reserve:", r.ok);
console.log("expected frozen Date:", true);
console.log("actual frozen Date:", Object.isFrozen(r.action.effectiveAt));

const approvedDigest = actionDigest(r.action);

// The executor mutates the supposedly frozen approved action.
r.action.effectiveAt.setTime(Date.parse("2035-01-01T00:00:00.000Z"));

console.log("digest unchanged:", approvedDigest === actionDigest(r.action));
console.log("expected commit:", { ok: false, reason: "approved action was mutated" });
console.log("actual commit:", store.commit(r.reservationId));
```

**Actual:** `Object.isFrozen(...)` is `false`; the date changes; `commit()` returns `{ok:true,...}`.

**Fix:** Make `snapshotAction()` reject `Date` values, or convert them to immutable primitive ISO strings during snapshotting. The safest fix is:

```js
if (value instanceof Date) return SNAPSHOT_ERROR;
```

If Date support is required, convert once to an ISO string and make `snapshotDigestOf()`, `approvalDigest()`, audit serialization, and evaluation all use that same primitive representation.

---

### 2. High — `createGate().recordSpend()` is vulnerable to amount getter TOCTOU

**File/function:** `src/gatekeeper.js:createGate` → returned object `recordSpend`

`recordSpend(action)` snapshots and measures the action, but it does not bind the measured spend to the action that will actually execute. A getter can return a low amount while accounting, then return a high amount when the executor uses the action.

This bypasses the hourly spend cap.

```js
// node --input-type=module repro.mjs
import { createGate } from "./index.js";

let reads = 0;
const action = {
  type: "read_file",
  path: "report.txt",
  get amountUsd() {
    reads++;
    return reads === 1 ? 1 : 1000;
  },
};

const gate = createGate({
  log: { append() {} },
  maxActionsPerMinute: 100,
  maxSpendUsdPerHour: 10,
});

const accounted = gate.recordSpend(action);
const executedAmount = action.amountUsd; // 1000, on the second read

console.log({
  accounted,
  executedAmount,
  expected: "overCap=true / execution must be held",
  actual: "overCap=" + accounted.overCap,
});
```

**Actual:** `recordSpend()` accounts for `$1` and returns `ok: true`, while the subsequent execution-visible amount is `$1000`.

**Fix:** Do not accept an unbound mutable action in post-execution accounting. Either:

1. Snapshot once and return the frozen snapshot for execution:

```js
recordSpend(action) {
  const snap = snapshotAction(action);
  const amt = spendAmountOf(snap);
  return { ..., action: snap };
}
```

and require the executor to execute the returned `action`; or

2. Require a previously issued snapshot/digest reservation and reject `recordSpend()` unless the supplied action matches that digest.

The same snapshot must be used for policy evaluation, spend reservation, approval binding, execution, and accounting.

---

### 3. High — Bare host values silently discard non-standard ports

**File/function:** `src/policy.js:normalizeHostRaw`; `collectNested` host handling in `evaluateInner`

`normalizeHostRaw()` strips a trailing `:port` from a bare host:

```js
h = h.replace(/:\d+$/, "");
```

The port validation later in `collectNested()` only examines complete URL strings and a separate `port` field. Therefore, a target supplied as `host: "example.com:8080"` becomes `example.com` and can match an allowlist entry for `example.com`.

If the executor treats `host` as an authority, this permits access to an unapproved service port.

```js
// node --input-type=module repro.mjs
import { evaluate, DEFAULT_POLICY } from "./index.js";

const policy = {
  ...DEFAULT_POLICY,
  allowedHosts: ["example.com"],
};

const verdict = evaluate(
  { type: "read_page", host: "example.com:8080" },
  policy
);

console.log("expected:", "require_approval");
console.log("actual:", verdict.decision);
console.log("normalized host:", (await import("./index.js")).normalizeHost("example.com:8080"));
console.log("codes:", verdict.codes);
```

**Actual:** `decision` is `allow`; `normalizeHost("example.com:8080")` is `"example.com"`.

**Fix:** Do not use the port-stripping host normalizer for action authorities. When processing target fields:

- parse an authority explicitly;
- reject userinfo, paths, and malformed authority syntax;
- reject ports other than 80/443, or bind the port into the allowlist decision;
- retain the existing port-stripping behavior only for already-validated bare allowlist entries.

For example, a bare `host` value containing `:` should produce `INVALID_URL` unless it is a valid bracketed IPv6 literal or an explicitly permitted port.

---

### 4. Medium/High — `AuditLog.verify()` verifies only stale in-memory entries

**File/function:** `src/audit.js:AuditLog.verify`

For a path-backed log, `verify()` hashes `this.entries` only. It does not reload or compare the current file. A process can load a valid log, the file can then be modified, and the original object will still report a valid chain.

This also affects `verifyAgainstAnchor()`, which uses the same in-memory entries.

```js
// node --input-type=module repro.mjs
import { AuditLog } from "./index.js";
import {
  mkdtempSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const dir = mkdtempSync(join(tmpdir(), "gatekeeper-audit-"));
const path = join(dir, "audit.jsonl");

const log = new AuditLog(path);
log.append({
  action: { type: "read_file", path: "notes.txt" },
  decision: "allow",
  reasons: [],
});

const original = readFileSync(path, "utf8");
writeFileSync(path, original.replace('"decision":"allow"', '"decision":"deny"'));

console.log("expected:", false);
console.log("actual loaded-object verify:", log.verify().ok);

const reloaded = new AuditLog(path);
console.log("fresh-object verify:", reloaded.verify().ok);
```

**Actual:** The already-loaded object reports `true`; a fresh object reports `false`.

**Fix:** For path-backed logs, `verify()` must validate the current regular file, not only the cached entries. Under a lock or equivalent stable-file protocol:

1. reopen the file with the existing regular-file/no-follow checks;
2. reload and parse every entry;
3. verify the complete chain and HMAC;
4. compare the resulting head/count with the in-memory state or replace the state.

`verifyAgainstAnchor()` should call the same on-disk verification path rather than using cached entries directly.

---

### 5. Medium — Blank lines are silently removed from audit files

**File/function:** `src/audit.js:AuditLog` constructor

The constructor uses:

```js
const lines = raw.split("\n").filter((l) => l.trim());
```

Thus an attacker can insert arbitrary blank/whitespace-only lines anywhere without changing the parsed chain, and `verify()` still succeeds. This is an undetected modification to the audit file and makes line-oriented tooling disagree about the file’s structure.

```js
// node --input-type=module repro.mjs
import { AuditLog } from "./index.js";
import {
  mkdtempSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const dir = mkdtempSync(join(tmpdir(), "gatekeeper-audit-"));
const path = join(dir, "audit.jsonl");

const log = new AuditLog(path);
log.append({
  action: { type: "read_file", path: "notes.txt" },
  decision: "allow",
  reasons: [],
});

const raw = readFileSync(path, "utf8");
writeFileSync(path, raw.replace("\n", "\n   \n"));

const reloaded = new AuditLog(path);

console.log("expected:", false);
console.log("actual:", reloaded.verify().ok);
```

**Actual:** `verify()` returns `{ok:true}`.

**Fix:** Do not filter blank lines from a nonempty JSONL audit file. Treat any blank or whitespace-only line as malformed corruption, including a blank final line if the format requires every line to be a committed entry. If a trailing newline is allowed, remove only that delimiter—not arbitrary empty records.

---

## Areas that appear sound

- `mergePolicies()` is deny/approval-union plus allowlist-intersection based; I did not find a new widening bypass in the shown implementation.
- `AllowlistStore` correctly snapshots, validates, rejects private hosts, public suffixes, tenant parents, ports, and malformed entries before publication.
- `checkResolvedAddresses()` and `evaluateRedirectHop()` fail closed on missing DNS answers, private answers, invalid addresses, and excessive redirect hops.
- Approval tokens are otherwise single-use and digest-bound; the mutable `Date` object is the concrete exception.
- Prototype pollution, duplicate JSON keys, hostile snapshot proxies, oversized scan inputs, and unknown action fields generally take the hold/deny path rather than allowing execution.
