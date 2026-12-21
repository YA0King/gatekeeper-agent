# Model reviews (2026-12-21)
- gpt-6-astra via Jarvis: real review, 8,596 tokens, 4 P1s — all fixed + regression tests. `review-gpt6astra-20261221.md`
- gpt-6.3-astra via Jarvis: paused (API error verbatim: "gpt-6.3-astra 暂停供应"), 0 tokens. Arena 6.3 quota resets 2026-12-21 12:18 CST — cross-check there after reset.
- deepseek-v4.1-flash-1017 via Bailian: two calls (4,789 + 9,244 tokens) returned empty content (reasoning consumed budget). Recorded unusable, not retried.
- AWS Quick Smart (Opus/Sol), 2026-12-21 02:53-02:56 CST, usage 0->0 min: 4 P0 + 6 P1 architecture review (`review-aws-quick-20261221.md`). Round-2 fixes landed same night; round-3 (clock tolerance, two-phase consumption, external anchoring, shadow mode, property/chaos tests, redaction corpus) landed in v0.3.0, 33/33 tests.
- TODO after Arena quota reset 2026-12-21 12:18 CST: cross-review v0.3.0 with gpt-6.3-astra-medium on Arena, archive verbatim review + token/quota evidence here before submission.

## 2026-12-21 穷尽挖掘轮
- Jarvis gpt-6-astra 真评审: review-jarvis-gpt6-round2-20261221.md, 24,378 tokens (input 18,467/output 5,911), 8 条发现已逐条修复+回归。
- AWS Quick Smart: 需父代理浏览器派发 (子代理无活浏览器), 待办。
- Arena gpt-6.3-astra-medium: 额度 2026-12-21 12:18 CST 恢复后交叉评审, 待办。
- 本地三猎手 + 自测 PoC: 见 ~/workspace/gatekeeper-exhaustive-vuln-20261221.md
