# Gatekeeper — AI agent 的权限守门员与审计日志

![tests: 591 passing](https://img.shields.io/badge/tests-591%20passing-brightgreen)
![license: MIT](https://img.shields.io/badge/license-MIT-blue)
![node: >=18](https://img.shields.io/badge/node-%3E%3D18-brightgreen)

[English README](README.md) · [更新日志](CHANGELOG.md) · [参与贡献](CONTRIBUTING.md)

**30 秒看懂：** agent 提议动作 → Gatekeeper 约 0.24ms 返回
`allow`（放行）/ `require_approval`（等真人批准）/ `deny`（拒绝）并附
理由，决策路径里没有 LLM → 只在放行时执行，或真人批准了那个精确动作
后执行 → 每条裁决进入防篡改哈希链审计日志，可绑定 Terminal 3 的
`did:t3n` 身份。

```bash
git clone https://github.com/YA0King/gatekeeper-agent.git && cd gatekeeper-agent && npm run quickstart
```

AI agent 现在会替主人发邮件、填表单、注册账号、花钱。真正的风险不是模型
作恶，而是被提示注入的网页、误读的指令或过度积极，变成了用主人身份和
钱包执行的不可逆动作。

Gatekeeper 在**模型与真实世界之间放一层确定性代码**：模型提议，代码
裁决，决策路径里没有 LLM，越狱提示词说服不了守门员开门。

## 快速开始（5 分钟，无需 API key）

```bash
git clone https://github.com/YA0King/gatekeeper-agent.git
cd gatekeeper-agent
npm run quickstart   # 守门 3 个动作（GK_DEMO_APPROVE=1 模拟审批）、验证审计链
npm run demo         # 9 个代表性动作过守门员
```

```js
import { createGate, AuditLog, DEFAULT_POLICY } from "./index.js";
const { gate } = createGate({
  log: new AuditLog("audit.jsonl"),
  policy: { ...DEFAULT_POLICY, allowedHosts: ["example.com"] },
  maxActionsPerMinute: 60,          // 失控循环速率上限
  maxSpendUsdPerHour: 50,           // 累计支出速率上限
  maxEgressBytesPerMinute: 262144,  // 分块外泄字节上限（默认；null 关闭）
});
const v = await gate({ type: "send_email", to: "team@example.com", personalData: true });
// v.decision: "allow" | "require_approval" | "deny"，附 codes 与 reasons。
// 只在 allow 时执行，或真人通过 ApprovalStore 批准了该动作的精确摘要后执行
//（见 examples/quickstart.mjs）。
```

CLI 供脚本/流水线使用：`gatekeeper --stdin --json` 读 JSONL 动作，逐行
输出 JSON 裁决，退出码 0 = 全部放行、3 = 有拦截待审批、4 = 有拒绝、2 = 用法/输入/输出错误。`npm run demo` 含一个 deny 动作，退出码 4 是设计如此。

`npm run quickstart` 预期输出（真实运行）：

```text
allow             read_page — read-only allowlisted action, no sensitive data, no spend
require_approval  send_email — action 'send_email' requires human approval
  held for human approval (set GK_DEMO_APPROVE=1 to simulate the human in this demo)
deny              export_private_key — action 'export_private_key' is on the deny list
audit chain valid: true | analytics: { allow: 1, require_approval: 1, deny: 1 }
```

浏览器零依赖体验：打开 [`demo/index.html`](demo/index.html)，自包含
页面走一遍同样的 9 个演示动作与裁决（示意前端；真正的守门员是上面的
Node 库/CLI）。

## 功能

- **策略引擎**（`src/policy.js`）— 默认拒绝（FAIL CLOSED）：只有显式
  只读白名单可自由运行；未知/畸形动作、不可逆动作、外发消息、任何支出
  （任何金额字段、任何符号）、身份/财务/健康/凭据数据、私有/本地主机
  （SSRF 防护）和非 GET 方法全部停下来等真人；黑名单动作永不运行。
  网络动作（`fetch`/`get`/`read_page` 等）还要求目标主机在显式
  `allowedHosts` 白名单内——默认不预批准任何主机。`mergePolicies()`
  以 deny 优先方式合并策略，合并只会收紧。动作名做规范化，
  `Send-Email` 绕不过 `send_email`。载荷会扫描密钥/PII 形态，不信任
  agent 自己的 `personalData:false` 标记。未知顶层字段拦截、规范化后
  重复键拦截、重复键的原始 JSON 拒绝（`parseActionJson`）、工具身份
  规范化、动作内自称已批准（`approved:true` 等）拦截、写错的策略
  配置默认拒绝而不是悄悄丢掉黑名单。
- **审批绑定**（`src/approval.js`）— 真人批准是一次性、会过期、绑定
  完整参数规范摘要的令牌，常量时间比较，可绑定单个 agent DID：
  批准给 Alice 的付款永远执行不了给攻击者的付款（防 TOCTOU）。
  消费是原子认领，并发最多成功一次；摘要不匹配烧毁令牌，未批准或
  错 agent 的尝试不烧（防骚扰）。审批可绑定上下文摘要，agent 不能
  批准自己的动作。两阶段 `reserve()`/`commit()`/`rollback()` 让执行
  失败不必重新审批；过期用 UTC 毫秒加有上限的时钟偏差容忍。
- **脱敏** — 密钥、私钥、邮箱、卡号形态、手机号在记录/返回/展示前
  剥离，包括异常路径、循环/BigInt 载荷、抛错的 getter 和藏在键名里
  的密钥。中文敏感键名（助记词/私钥/密码/验证码/身份证/银行卡）
  按名脱敏。评估出错默认拒绝；审计日志写不进去时动作被拒绝而非放行。
- **防篡改审计日志**（`src/audit.js`）— 每条裁决追加到 SHA-256 哈希
  链，改任何历史条目 `verify()` 在该序号失败；删除/重排破坏序号与
  前哈希；导出检查点头（`log.checkpoint()`）可发现尾部截断。设置
  `GATEKEEPER_AUDIT_HMAC_KEY` 后每条带密钥 HMAC，重写整链需要密钥；
  该变量为空/纯空白（或显式传空 `hmacKey`）会抛错，绝不静默降级为
  无密钥链（不用密钥请 unset，或显式传 `{ hmacKey: undefined }`）。
  崩溃恢复：进程在追加中途死亡时，`--recover` 先备份再只截断残缺的
  最后一行（完整前缀验证通过才截）；残留审计锁 30 秒后自动窃取，
  锁错误信息含锁路径。CLI 每条 JSON 裁决带 `identity` /
  `authenticated` / `identitySource`：配置了 `T3N_API_KEY` 但认证失败
  会在 stderr 与 JSON 中明示 offline/未认证（退出码仍为裁决码），
  `AGENT_DID` 覆盖标注为 self-reported。
  无密钥/错密钥验证默认拒绝。`log.anchor(sink)` 把检查点交给外部
  只追加存储，`verifyAgainstAnchor(cp)` 证明锚点头仍是链的前缀。
  主人永远能回答「我的 agent 做了什么、谁批准的」。
- **影子模式** — `evaluateShadow(action, live, candidate)` 让候选策略
  与现行策略并行评估但不裁决，标记 `wouldChange` 与更危险的
  `wouldLoosen`，策略变更凭证据上线。
- **Terminal 3 身份**（`src/t3.js`）— 用自助 claim 页的 `T3N_API_KEY`
  把守门员绑定到真实 `did:t3n` agent 身份，裁决可归属到 DID，用量
  以 T3 credits 计量。无 key 时以明确标注的离线模式运行，裁决相同。
- **速率上限** — `createGate()` 滚动窗口限制（`maxActionsPerMinute`、
  `maxSpendUsdPerHour`、`maxEgressBytesPerMinute` 默认 256KB/分钟）：
  失控或被注入的 agent 循环即使每条动作单独看无害，也会被速率拦下
  （`VELOCITY_LIMIT` / `SPEND_VELOCITY` / `EGRESS_VELOCITY`）。CLI
  `--policy <file.json>`（或 `GATEKEEPER_POLICY`）用部署者提供的完整
  策略对象裁决（可放宽可收紧，如 `allowedHosts`），畸形策略文件
  exit 2 不静默回退默认；**策略文件是可信本地配置，绝不能让 agent
  写它**。`--stdin` 批内有速率+字节上限（60/分钟、256KB/分钟，
  env 可调），计数只在该 CLI 进程内、跨进程不累计——要跨动作累计
  用长驻进程的单个 `createGate()`。没有批量审批 API（防审批疲劳
  夹带）：拆单兜底靠支出帽，必须设 `maxSpendUsdPerHour` 并在申请
  审批时 `reserveSpend()`（见 `examples/integration.mjs`），不设帽
  则审批疲劳就是帽。只读工具别名归一（`web_search`→`search_web`、
  `grep`→`search`、`glob`/`list_files`→`list`、`view_file`→`read_file`、
  `http_get`/`download`/`open_url`→`fetch`），危险名不放行；网络动作
  网络动作按动作总字符串量限 8KB（`EGRESS_TOO_LARGE`，任意字段名、分拆求和）；search 总量 2KB、translate 总量 10KB。
- **助记词检测** — 校验和有效的 BIP39 助记词（12–24 词，英文与中文
  简体词表）无论出现在哪都会被拦截并脱敏，包括拆在多个载荷字段里；
  带上下文标签的（"seed phrase: …"、"助记词：…"）即使有错词也拦。
  中文助记词支持空格/顿号分隔与整段连续汉字两种形态；普通中英文
  句子和校验和不对的词串放行。凭据库路径（macOS Keychain、Windows
  凭据管理器、Chrome/Firefox/Edge/Brave 浏览器 profile）属敏感路径。
- **诚实统计** — `analytics()` 统计链上记录的裁决，按唯一 agent DID
  字符串计数。DID 归属是自报且仅做形状校验（见输出 `didAttribution`），
  不证明是不同用户。

## 运行

```bash
npm install
npm test                 # 591 个测试：默认拒绝、红队绕过构造、脱敏语料、链/HMAC/锚点攻击、
                         # 审批绑定+两阶段+时钟偏差、策略合并+影子模式、
                         # BIP39 助记词检测（英文+中文）、速率上限、CLI stdin/JSON/退出码、
                         # 种子属性测试（2000 个随机动作）与混沌输入
npm run quickstart       # 5 分钟嵌入示例（无 API key）
npm run demo             # 9 个代表性 agent 动作过守门员
node examples/integration.mjs   # 在你的 agent 里嵌入 gate() + 审批流
node scripts/bench.mjs          # 裁决/脱敏/验证基准
node src/gatekeeper.js '{"type":"purchase","amountUsd":9.99}'
echo '{"type":"search_web","query":"hackathons"}' | node src/gatekeeper.js --stdin --json
node src/gatekeeper.js --verify      # 检查审计链
node src/gatekeeper.js --analytics   # 导出真实用量证明
node src/gatekeeper.js --recover     # 崩溃恢复：先备份，再只截断残缺的最后一行
```

## Terminal 3 集成

claim 到的 `T3N_API_KEY` 是以太坊 secp256k1 **私钥**，不是 bearer
token：SDK 在本地用它签登录挑战，它绝不能离开你的机器。不要把它放进
`Authorization` 头、粘进聊天或提交到仓库。claim 页之外生成的 key
credits 为零，付不起 org/agent 创建。

1. 在 https://www.terminal3.io/claim-page 领取 key + 测试 credits
   （工作邮箱登录；key 只显示一次，存进密码管理器/保险库）。
2. 验证并读回你的规范 DID（只认证，不建 org/agent，不花 credits）。
   在你自己的终端：
   ```bash
   npm install
   node examples/t3-whoami.mjs        # 隐藏输入，key 不回显
   # 或：read -rs T3N_API_KEY; export T3N_API_KEY; T3N_ENV=testnet node examples/t3-whoami.mjs  # 隐藏输入，key 不进 shell 历史
   ```
   输出 `did:t3n:<40 位十六进制>`。DID 永远从网络读回，不要推导或写死。
3. 完整绑定：`bindIdentity()` 先认证，首次运行创建组织与 agent。
   把输出的 `ORG_DID` / `AGENT_DID` 和返回的 `agentApiKey` 加密保存
   （创建非幂等且按 credits 计量），后续运行放进环境变量避免重复创建。
   三条认证路径（`authenticateOnly()`、`bindIdentity({timeoutMs})`、
   `authenticateViaEmailOtp({timeoutMs})`）都有时间上限（默认 15 秒，
   环境变量 `GATEKEEPER_AUTH_TIMEOUT_MS`，最大 300 秒；真人输 OTP 时
   传更大的 `timeoutMs`）。`bindIdentity` 超时不取消已发出的 SDK
   调用，重试前先核对 `ORG_DID`/`AGENT_DID`。审批配额拒绝（全局/
   单 agent/未建立 cohort 上限）由 `request()` 返回 `{ok:false, why}`
   而非抛错，洪泛打不崩守门循环。

## 已知边界（诚实清单）

- 尚无 KMS/HSM 密钥管理与轮换：HMAC key 是环境变量/构造参数，轮换
  意味着用新 key 重新锚定。
- 锚定只在存储真的是只追加且独立授权时证明完整性（部署属性，非代码）。
- 脱敏基于模式：新密钥格式在加入 `test/hardening.test.js` 回归语料前
  可能漏过。助记词检测覆盖英文与中文简体 BIP39 词表加校验和；其他
  语言/分片（Shamir）不检测。中文助记词若无标签、无分隔地粘连在更长
  句子中间，不检测（单个常用汉字会对普通中文误报，这是取舍边界）。
- 离线模式（无 `T3N_API_KEY`）裁决相同但无 DID 归属；统计永不把
  离线伪 DID 算作用户。
- 审计日志用独占锁文件串行追加并在写入前复查链尾；损坏或被外部
  重写的链拒绝继续追加（默认拒绝），不分叉、不背书被篡改的历史。
- 执行器契约：执行冻结的 `snapshotAction()` 副本，永不执行原始提议
  对象——裁决后原始对象上的 getter/变更会重开 TOCTOU。
- 重定向/DNS 契约（`regate-each-hop-v1`）：跟随重定向的动作除非
  执行器声明该契约（≤5 跳、每跳 `evaluateRedirectHop()` 并传入该跳
  `resolvedAddresses`（必填，缺失/为空拦截，不凭 URL 检查放行）、
  解析一次、`checkResolvedAddresses()` 验证全部答案、钉住已验证 IP、
  验证 TLS SNI）否则拦截。携带私有地址的 `resolvedIp`/`dnsAnswers`
  字段拦截。
- 白名单发布用 `AllowlistStore`：版本化快照、先验证后原子切换、
  `expectedVersion` 比较交换、私有/无效主机拒绝、每快照内容摘要；
  裁决携带 `allowlistVersion`。白名单主机的子域名默认放行；不信任
  租户子域名时请列精确主机。
- 云/控制面路径（对象存储主机、`/admin`、K8s secrets/serviceaccount
  token、实例元数据路径）即使在白名单主机上也拦截。
- 扫描/脱敏有 5 秒同步预算：合法扫描超过预算的载荷会被拦截/
  过度脱敏（默认拒绝），永不自动放行或泄露。明文/base64 Vigenere
  检测覆盖长锚点（github_pat_/password=/Bearer/AGE）且密钥长
  <= 锚点长-2（弱锚点 password=/Bearer 还需 >=2 个密钥重复对，
  否则无空格代码会制造标签）；更长密钥与短锚点（AKIA）仍是边界。

## 常见问题（FAQ）

**和直接让 LLM 判断「这个动作安全吗」有什么区别？**
LLM 裁判读的是同一份注入了你 agent 的不可信内容，能被说服批准，
结果不确定，每个动作还要一次模型调用。Gatekeeper 是确定性代码：
同一动作加同一策略永远同一裁决，约 0.24ms，越狱提示词无处下口。
上游可以用 LLM 理解意图，最后一道门必须是代码。

**误报了，正常动作被拦怎么办？**
这是设计：默认拒绝，真人用摘要绑定令牌批准那个精确动作一次。
减少重复拦截：把主机加入 `allowedHosts`、用 `policy.allowedFields`
声明部署字段，或先用影子模式（`evaluateShadow`）试跑更宽松的策略，
真实流量上 `wouldLoosen` 为空再上线。不要靠信任 agent 自己的
`personalData:false` 标记来消误报——载荷照样扫描。

**性能与依赖成本？**
干净裁决约 229µs、嵌套约 463µs、约 60KB 载荷约 20ms
（2026-12-21 在共享 vCPU 上实测，`node scripts/bench.mjs`，
Node v24.22.1，预热后 3 轮取中位数；独占核心会更快）。守门员本身零运行时依赖；
`@terminal3/t3n-sdk` 只用于可选的 DID 绑定。Node ≥ 18。

**必须有 Terminal 3 key 才能用吗？**
不用。无 key 时以明确标注的离线模式运行，裁决相同；key 只增加
DID 归属与 credits 计量（见上文 Terminal 3 集成）。

**agent 能自己批准自己、或事后改日志吗？**
不能。agent 永不能批准自己的动作；批准令牌一次性且绑定完整动作
摘要；审计日志是 SHA-256 哈希链（可加 HMAC 密钥与外部锚定），
改历史会在该条目让 `verify()` 失败。

MIT 许可证。
