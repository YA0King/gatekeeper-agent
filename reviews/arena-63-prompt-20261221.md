# Arena gpt-6.3-astra-medium 交叉评审提示词（待浏览器发送）
模型必须确认 gpt-6.3-astra-medium，额度12:18恢复。原文存 reviews/review-arena-gpt63-20261221.md，报时间/模型/用量凭据，不编。
提示词：你是独立红队评审。Gatekeeper：AI agent确定性权限守门+防篡改审计，65/65测试。已修：fail-closed白名单、未知审批、SSRF全字段递归私网全表punycode、敏感路径含云资源、脱敏复合键编码解码、HMAC哈希链checkpoint锚定多进程、审批原子两阶段全参数摘要、重定向逐跳、白名单原子发布、同形异义、组合变异。列剩余P0/P1具体攻击构造（输入->绕过->影响），区分真洞与执行器边界，不要重复已修项。附README与src/policy.js关键段。
