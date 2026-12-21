## 发现

以下结论基于给出的源码静态审查。严重度按绕过权限控制或泄露敏感数据的实际影响排序。

### 高危：审批摘要忽略 `Date` 对象上的自有字段

位置：[audit.js](</workspace/src/audit.js>) `canonical()` 的 Date 分支

`canonical()` 遇到 `Date` 后只摘要时间戳，直接忽略它的自有属性。JavaScript 的 `Date` 可以附加可枚举字段，而 `ApprovalStore.request()` 和 `reserve()` 都用 `actionDigest()` 绑定动作。

构造：

```js
const approved = { type: "send_email", options: Object.assign(new Date(0), { to: "alice@example.com" }) };
const swapped  = { type: "send_email", options: Object.assign(new Date(0), { to: "attacker@example.com" }) };
```

`actionDigest(approved) === actionDigest(swapped)`。若执行器读取 `options.to`，批准 Alice 的动作后可以换成发送给攻击者的动作，再通过 `reserve()`。这直接破坏审批绑定。

### 高危：摘要把共享引用和独立对象当成同一动作

位置：[audit.js](</workspace/src/audit.js>) `canonical()` 的 `seen` 处理

`seen` 在递归返回时删除，所以规范化表示的是对象结构，不包含引用关系。共享引用和两份内容相同的独立对象会得到相同摘要。

构造：

```js
const shared = { to: "alice@example.com" };
const approved = { type: "send_email", a: shared, b: shared };
const swapped = {
  type: "send_email",
  a: { to: "alice@example.com" },
  b: { to: "alice@example.com" },
};
```

两者摘要相同。若执行器会观察 `a === b`，或修改 `a` 后再读取 `b`，批准的动作语义与实际执行语义可以不同。审批摘要应绑定执行器实际使用的不可变快照，或在规范化时拒绝共享引用。

### 高危：审批人身份未脱敏，能从审批接口和审计日志泄露凭据

位置：[approval.js](</workspace/src/approval.js>) `approve()` / `reserve()`；[audit.js](</workspace/src/audit.js>) `append()`

`approve()` 只清理控制字符并截断审批人字符串；`reserve()` 原样返回它。审计日志的 `approver` 字段也只清理控制字符，没有调用 `redact()`。

构造：

```js
store.approve(id, "Bearer abcdefghijklmnop");
```

批准成功后，`reserve()` 的结果会返回完整字符串；若调用方把该值写入审计，令牌也会以明文落盘。类似地，传入 `"sk-abcdefghijklmnopq"` 会把看起来像 API key 的值记录下来。

### 高危：超过 20,000 字符的 PEM 私钥可避开秘密扫描

位置：[policy.js](</workspace/src/policy.js>) `SECRET_PATTERNS` 中的私钥正则、`scanPayload()`

私钥正则最多允许 `BEGIN` 与 `END` 之间 20,000 个字符。超出上限后，正则不会匹配；如果内容不含其他可识别的秘密模式、敏感键名或个人数据标记，`scanPayload()` 可能返回 `false`，允许动作通过。

构造：把下列内容放进允许类型 `summarize` 的普通字符串字段，填充字符使用 Base64 字符，使正文长度为 20,001 个字符：

```text
-----BEGIN PRIVATE KEY-----
AAAAAAAA...（共 20,001 个字符）...AAAAAAAA
-----END PRIVATE KEY-----
```

在默认 65,536 字符限制内，正文长度可保持在上限以内。预期结果是 PEM 没被识别为秘密，动作有机会自动允许。

### 中危：载荷限制按 UTF-16 字符数计算，非 ASCII 内容可超出配置字节上限

位置：[policy.js](</workspace/src/policy.js>) `collectNested()` 的 `bytes += v.length`

`maxPayloadBytes` 名称和注释表示字节上限，但实际累计的是 JavaScript UTF-16 代码单元数量。

构造：在允许动作的普通字符串字段放入 `"😀".repeat(20000)`。`length` 是 40,000，低于默认 65,536；UTF-8 编码后约 80,000 字节，超出默认上限。预期结果是超限载荷仍可能通过 `PAYLOAD_TOO_LARGE` 检查。

### 中危：审计文件的外部修改检测只比较文件大小

位置：[audit.js](</workspace/src/audit.js>) `AuditLog.append()` 的 `fileSize` 检查

追加时只比较当前文件大小与加载时记录的大小。同字节数的篡改不会触发检查。进程随后按内存里的旧 `lastHash` 追加，导致文件链断裂；攻击者至少可以让审计日志变为不可用，并触发后续 fail-closed 拒绝。

构造：进程启动并加载日志后，在不改变文件字节数的前提下替换某条记录里的一个字符，然后让该进程追加下一条记录。预期结果是追加成功，但重启后 `verify()` 报链校验失败。

### 中危：多个进程同时首次创建审计文件时，可能写出分叉链

位置：[audit.js](</workspace/src/audit.js>) 构造函数和 `append()` 的 `fileSize` 检查

若两个进程都在文件尚不存在时创建 `AuditLog`，两者的 `fileSize` 都是 `null`。第一个进程写入后，第二个进程拿到锁时不会检查文件大小，因为检查条件要求 `fileSize !== null`。第二个进程会基于 Genesis 再写一条自己的 `seq: 0` 记录。

构造：同时启动两个进程，各自创建 `AuditLog("audit.jsonl")`，然后分别追加一条记录。预期结果是文件含两条 `seq: 0` 记录，重载验证失败。锁本身没有覆盖“首次创建文件”的并发情况。

### 中危：允许的公共主机可以通过重定向访问私网

位置：[policy.js](</workspace/src/policy.js>) `evaluateInner()` 的主机检查

代码检查动作里出现的 URL 主机名，但无法知道执行器后续是否跟随 HTTP 重定向，也没有要求每一跳重新检查目标。若执行器自动跟随重定向，允许列表里的公共站点可以把请求转向云元数据或内网服务。

构造：把 `allowedHosts` 配置为 `["public.example"]`，动作目标为 `https://public.example/redirect`；该端点返回 `302 Location: http://169.254.169.254/latest/meta-data/`。门禁只看到 `public.example`，预期仍可能放行。实际 SSRF 是否成立取决于执行器是否跟随重定向，以及它是否对每一跳重新执行私网检查。

## 审查边界

审批摘要碰撞、秘密扫描长度上限、载荷计量单位和审计并发问题都能由这份源码直接复现。重定向 SSRF 需要结合执行器行为确认；若执行器保证不跟随重定向，或逐跳重新检查主机，则该路径不成立。
