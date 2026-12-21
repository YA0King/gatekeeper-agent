# AWS Quick 第二轮剩余项 — 构造验证与修复 2026-12-21

注：本文件为第二轮剩余清单的落实记录（非 AWS Quick 原文转录；第一轮原文摘要见 review-aws-quick-20261221.md）。每项先构造证实缺口，再修复加回归。测试 57 → 65，全过。

## 1. DNS rebinding / 重定向逐跳契约
构造证实（修前 allow）：`redirectMode:"follow"`、`maxRedirects:5`、`resolvedIp:"169.254.169.254"`、`dns.answers:["10.0.0.5"]` 均放行（仅 `followRedirects:true` 被拦）。
修复：
- 重定向跟随全拼写识别（followRedirects/allowRedirects/redirectMode/redirect:"follow"/maxRedirects>0 含字符串形），无 `redirectContract:"regate-each-hop-v1"`（且 ≤5 跳）一律 FOLLOW_REDIRECTS 停审批。
- 新增 `evaluateRedirectHop({from,location,policy,resolvedAddresses,hop})`：相对 Location 解析、逐跳重走 evaluate、跳数上限、DNS 答案校验。
- 新增 `checkResolvedAddresses()`：空答案/任一私网/非法地址整组判 DNS_REBINDING（[public,private] 是 rebinding 不是冗余）；`resolvedIp/resolvedAddresses/dnsAnswers/pinnedIp` 字段私网地址在 evaluate 内直接停。
- 执行器契约写进 README：解析一次、全答案校验、钉 IP、验 SNI、逐跳重审。

## 2. 白名单版本化原子发布
修前：allowedHosts 为裸数组，无版本、无原子性、发布私网主机靠 evaluate 兜底。
修复：`AllowlistStore` — 先全量校验规范化再单引用交换（读者只见旧或新快照）、版本单调递增、`expectedVersion` CAS 防丢失更新、私网/非法主机拒绝发布（失败不交换）、快照冻结带 SHA-256 内容摘要、`store.policy()` 产出带快照的 policy、verdict 回带 `allowlistVersion`。mergePolicies 兼容快照形 allowedHosts。

## 3. 云资源敏感路径（S3/K8s/admin）
构造证实（修前 allow）：allowlist 内 `s3.amazonaws.com/b/backup.sql`、`storage.googleapis.com/b/keys.json`、`example.com/admin/users`、`example.com/wp-admin/`、`example.com/apis/v1/namespaces/default/secrets`、`/var/run/secrets/kubernetes.io/serviceaccount/token`、`example.com/latest/meta-data/iam/...` 全放行。
修复：collectNested 云/控制面路径检测（对象存储主机与 s3://gs://az:// 方案、/admin|wp-admin|phpmyadmin|console 段、K8s secrets/configmaps/serviceaccounts、serviceaccount token、实例元数据路径、.kube、vault/etcd 密钥路径），命中 SENSITIVE_PATH 停审批。段匹配防误杀：`/docs/admin-guide`、`/blog/kubernetes-secrets-explained` 仍放行（有测试）。

## 4. 同形异义测试
构造：Cyrillic а 的 type `reаd_file`、host `exаmple.com`、键 `аmount`、路径 `id_rsа`、头 `Hоst`。
修复：type 含非 ASCII（NFKC 后）显式 HOMOGLYPH_TYPE 停审批；host 经 punycode 规范化与 allowlist 不等停；键经 homoglyph 归一化后金额/目标检查照常命中。全部有回归断言。

## 5. 组合/并发/变异测试
- 组合：干净 allow 动作 + 11 种单毒字段（重定向/DNS/金额/敏感路径/私网 host/POST/个人数据/数据类/嵌套走私/admin 路径）逐个与种子变异 200 轮（毒字段+随机噪声）永不 allow。
- 并发：20 路同 expectedVersion 并发 publish 恰一胜，读者快照摘要自洽；发布后篡改入参数组不渗入快照。
- 回归文件 test/aws-quick-round2.test.js（8 条），全套 65/65。

## 边界（诚实）
- DNS 钉 IP/SNI 仍是执行器动作，Gatekeeper 提供校验契约与逐跳入口，不能替执行器连接。
- AllowlistStore 为单进程原子；多进程发布需外部 CAS 存储（expectedVersion 语义可映射）。
- admin 段匹配是保守策略：合法 admin 只读页也会停审批，属 fail-closed 取向。
