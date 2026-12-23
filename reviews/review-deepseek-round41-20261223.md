Policy for repros:  
```js
const p = { allow:["read_file"], approval:["send_email"], deny:["delete_file"] };
```

Ranked identity-dispatch gaps:

1. **`functionCall.name` / `toolUse.name` are never cross-checked when an earlier field supplies `type`.**  
```js
evaluate({ type:"read_file", functionCall:{ name:"send_email" } }, p);
// type = "read_file"; mismatch loop ignores functionCall; name block ignores it;
// deny/approval/unknown checks only see "read_file".
// Executor dispatching on functionCall.name runs send_email with no approval.
```
```js
evaluate({ tool:"read_file", toolUse:{ name:"delete_file" } }, p);
// type from tool = "read_file"; deny check only sees read_file.
// Executor dispatching toolUse.name runs deny-listed delete_file.
```
This is the highest-risk construction: nested framework identities are extraction sources only when no earlier identity exists, never mismatch-checked when both exist.

2. **`name` is ignored entirely when `action.type` is absent and `type` comes from an alias.**  
The `name` guard is `typeof action.name === "string" && action.type != null`, so:
```js
evaluate({ tool:"read_file", name:"send_email" }, p);
// type = "read_file"; action.type is null/undefined, so the name block is skipped.
// No TOOL_MISMATCH, no APPROVAL_ACTION. Executor dispatching name runs send_email.
```
```js
evaluate({ tool:"read_file", name:"delete_file" }, p);
// Same: deny-list check only tests type, so delete_file is not denied.
```
This is a full bypass for executors that prefer `name` over `tool`.

3. **Both-allowlisted `name` mismatch still passes when `type` is present.**  
Round40 fixed the `tool` loop, but the separate `name` block keeps `!allow.includes(ntName)`:
```js
const p2 = { allow:["read_file","send_email"], approval:[], deny:[] };
evaluate({ type:"read_file", name:"send_email" }, p2);
// ntName = "send_email" is allowlisted, so !allow.includes(...) is false.
// No TOOL_MISMATCH; executor dispatching name runs a different action than gated type.
```
Less severe than 1–2 because both are allowlisted, but it violates the same dispatch-binding invariant Round40 was fixing.

4. **Non-string identity checks miss `name`, nested identities, and aliased spellings.**  
The `MALFORMED_TYPE` loop uses exact keys `type,tool,toolName,tool_name,action,function,operation`; it omits `name`, `functionCall.name`, `toolUse.name`, and alias variants:
```js
evaluate({ type:"read_file", name:{ value:"send_email" } }, p);
// name is non-string, so name block is skipped; malformed loop excludes "name".
// Executor that unwraps name.value runs send_email.
```
```js
evaluate({ type:"read_file", functionCall:{ name:{ value:"delete_file" } } }, p);
// No MALFORMED_TYPE for nested object; no mismatch/deny check on it either.
```
This is inconsistent with the aliased `TOOL_MISMATCH` loop and directly contradicts the comment’s “present-but-non-string identity field must not be silently ignored.”

5. **Homoglyph guard is only on `action.type`, not alias-derived `type`.**  
```js
evaluate({ type:"read_file", tool:"reаd_file" }, p); // Cyrillic "а"
// HOMOGLYPH_TYPE checks action.type only (ASCII), so tool is not checked.
```
If `normalizeType(tool)` folds the homoglyph to `read_file`, mismatch may pass while the executor dispatches on the raw alias. Also `{ tool:"reаd_file" }` has no `action.type` so the homoglyph guard is skipped entirely.

Other excerpt bug: deny/unknown/approval checks are keyed only to the selected `type`; they do not inspect other identity fields. That is the root cause of 1–2. The malformed-identity loop’s exact-key list also disagrees with the alias-normalized mismatch loop, so non-string aliases can rely on `normalizeType` coercion instead of being rejected as malformed.