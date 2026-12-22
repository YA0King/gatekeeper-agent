# Jarvis gpt-6-astra review — Gatekeeper 269, round 25 (2026-12-22)

- Model: gpt-6-astra (Jarvis chat.py, 1 call)
- Tokens: input 121585, output 4616, total 126201
- Fed: src/policy.js + src/gatekeeper.js + src/approval.js + src/audit.js + index.js (bip39 wordlists omitted)
- Below is the model output verbatim.

## Findings

### 1. A non-string `type` can be ignored when an allowed `tool` is present

**Severity: High**  
**Location:** `src/policy.js` — `evaluateInner()`, action type selection; `collectNested()` nested type checks

```js
import { evaluate } from "./index.js";

console.log(evaluate({
  type: { value: "send_email" },
  tool: "read_file"
}));
```

**Expected:** `require_approval` because the action contains a malformed type and a possible send action.  
**Predicted actual:** `allow`.

`evaluateInner()` ignores the object-valued `type` and falls back to `tool: "read_file"`. `collectNested()` only unwraps object-valued action types below the root, so it never sees the nested `"send_email"`. The top-level fields are recognized, and no mismatch is raised. An executor that accepts an object form such as `{type:{value:...}}` could run the send action under the read-only verdict.

### 2. `gate()` can reject instead of returning a fail-closed verdict when an option getter throws

**Severity: Medium**  
**Location:** `src/gatekeeper.js` — `gate()`, option destructuring after option-name validation

```js
import { gate } from "./index.js";

try {
  console.log(await gate(
    { type: "read_file" },
    { get policy() { throw new Error("boom"); } }
  ));
} catch (e) {
  console.log("rejected:", e.message);
}
```

**Expected:** A structured deny or approval verdict.  
**Predicted actual:** `gate()` rejects with `"boom"`.

`Object.keys(opts)` succeeds, then destructuring `{ policy = DEFAULT_POLICY, ... }` invokes the getter outside a `try` block. Callers that rely on a returned verdict can fail to enforce the gate if they mishandle rejected promises.

### 3. `spendAmountOf()` can throw on a hostile proxy instead of reporting unknown spend

**Severity: Medium**  
**Location:** `src/policy.js` — `spendAmountOf()`, prototype check before its `try` block

```js
import { spendAmountOf } from "./index.js";

const action = new Proxy({}, {
  getPrototypeOf() { throw new Error("boom"); }
});

console.log(spendAmountOf(action));
```

**Expected:** `Infinity`, consistent with the helper’s fail-closed handling of unknown spend.  
**Predicted actual:** throws `"boom"`.

`Object.getPrototypeOf(action)` runs before the function’s `try`. A caller using this exported helper for spend accounting can therefore get an exception instead of the fail-closed amount.

## Three significant benign false-positive risks

1. **Luhn-valid numbers in ordinary text are treated as card data.**  
   Input: `evaluate({ type: "search_web", query: "Explain why 4111111111111111 is used as a Stripe test card" })`  
   **Predicted:** `require_approval` with `SECRET_SHAPED`.

2. **A benign data-class phrase containing a sensitive class is held.**  
   Input: `evaluate({ type: "read_file", dataClasses: ["public identity"] })`  
   **Predicted:** `require_approval` with `DATA_CLASS`; `normalizeDataClass()` finds `identity` despite the `public` qualifier.

3. **An identifier-shaped large number can be treated as spend.**  
   Input: `evaluate({ type: "read_file", invoiceNumber: 1234567890123 })`  
   **Predicted:** likely `require_approval` with `SPEND_LIMIT`, since `invoiceNumber` contains `number` but is not exempted as a non-amount key and the numeric value is parsed as spend.
