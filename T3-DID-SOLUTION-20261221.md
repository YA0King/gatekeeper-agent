# T3 DID 跑通方案（2026-12-21 穷尽）

## 结论：两条真路，推荐 A（零用户操作）

### A. 重新 claim 新 key + Codespace 同会话粘贴跑 whoami/bind（推荐，父代理浏览器任务执行）
官方文档实证：claim 页「issues a fresh key together with metered test credits every time you visit」
（docs.terminal3.io/developers/agents/provision-org-agent 第2步）。旧 key 困保险库不用管，
新 key 带新 credits、新 DID，合法自有身份，非刷量（只建一个 org+一个 agent）。

父代理浏览器任务指令（一个任务内完成，key 不出浏览器会话、不进聊天/文件）：
1. 云端浏览器打开 https://www.terminal3.io/claim-page ，用 xv Google 登录（已登录态优先），
   Industry/Role 沿用上次 Technology / Software Engineer，claim 新 key，点 Copy（不截图不读出 key 值）。
2. 同浏览器打开 GitHub YA0King/gatekeeper-agent → Codespaces 新建（或已有），等终端。
3. 终端：`npm install` 后运行隐藏输入脚本 `node examples/t3-whoami.mjs`，在提示处 Ctrl+V 粘贴，
   回车，记录打印的 `did:t3n:...`（公开标识，可回报）。
4. 继续建 org/agent 拿 AGENT_DID：用 bindIdentity 一次性脚本（env 传 key 同样粘贴方式，
   或 `npx t3n whoami --env testnet` 先验）。agentApiKey 只存保险库安全卡，不回报明文；
   若无法安全保存，宁可只做到 whoami+org，agent 后补。
5. 完事删除该 Codespace（清 key 残留/终端历史），回报 DID/ORG_DID/AGENT_DID。
6. 更新 DoraHacks DID 答复 + README 填真实 DID，推仓同步 src/t3.js、examples/t3-email-otp.mjs、index.js。

风险：Codespace 终端粘贴 key 进进程内存，删除 Codespace 后残留清。剪贴板在云端浏览器内闭环。

### B. Email-OTP 无钥登录（已写代码，用户只需报 6 位码或父代理 Gmail 取码）
SDK 5.49.0 实证 `createEmailOtpAuthInput({email,getOtpCode})`：DID 按邮箱键，
同邮箱 Google OIDC 登录解析同一 DID。已实现 `authenticateViaEmailOtp()` +
`examples/t3-email-otp.mjs`，71/71 过。
跑法：`T3N_EMAIL=xvguanghan520@gmail.com node examples/t3-email-otp.mjs` → 邮箱收码 → 输入 → 打印 DID+balance。
注意：claim credits 绑在 key 上，邮箱会话 balance 未实测，可能为 0，org/agent 创建可能付不起；
且 Gmail 验证码在连接器里是 [credential:] 占位、不能读原文喂本地进程，
所以 B 需用户把码发来（码可走聊天，用户此前许可）或用户自己输。省事程度不如 A。

### 已排除
- 保险库 bearer 发 key：等于传私钥，禁止。
- 自生成 key：零 credits，建不了 org/agent，假身份不做。
- OIDC Google id_token 本地流：需自建 OAuth client+nonce 回调，比 A/B 都重。
- Workload OIDC：需机器身份 provider，未配置。
- 用户 Windows 终端粘 key：可行但用户操作最多，A 已覆盖。

## 已执行
- src/t3.js 新增 authenticateViaEmailOtp（handshake+email OTP+balance 尝试）
- examples/t3-email-otp.mjs、index.js 导出
- npm test 71/71；无邮箱退出码 2 实测
- 未触发真实 OTP（避免无码等待/骚扰邮箱），未 claim 新 key（需浏览器，父代理执行 A）
