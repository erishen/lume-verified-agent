# 官方 MCP SDK 路径（2027-01-01，`make demo-mcp-sdk`）

> 诚实口径：官方 SDK 承担**协议层**（initialize 版本协商 / capabilities / JSON-RPC 2.0 schema 校验 /
> tools/list、tools/call、ping、优雅关闭），策略引擎、受限工具宿主、网关侧 collector、执行宿主回执、
> 可信根存储仍复用**同一份参考实现**。这是 SDK-based 适配路径，不是生产级 MCP server
> （无 OAuth / resources / prompts / 生产权限模型）。

## 1. 架构

```
[官方 MCP Client]  Client + StdioClientTransport
      │  initialize / tools/list / tools/call（SDK schema 校验）
      ▼
[官方 MCP Server]  Server + StdioServerTransport  (gateway/mcp-sdk-gateway.mjs)
      │  转发 initialize(clientInfo) + tools/call 到同一参考网关运行时
      ▼
[参考网关运行时]  mcp-tool-gateway.mjs
      ├─ scripts/policy-engine.sh（服务端注册表授权，拒绝客户端自述权限）
      ├─ 受限工具宿主（read_data / generate_program / machine_verify / execute）
      ├─ gateway/evidence-collector.mjs（provenance 四层 + 绑定）
      ├─ gateway/execution-receipt.mjs（执行宿主 Ed25519 回执）
      └─ gateway/trustroot-apply.mjs（--trustroot 时接入 TR-2）
```

**关键实现点**：官方 SDK 的 `Server` 自己处理 initialize 握手；SDK 网关通过覆写
`InitializeRequestSchema` 把 `clientInfo` 转发给参考网关，否则 collector 因无 clientInfo
而不落 evidence。`StdioServerTransport` 的 `onclose` 在客户端关闭 stdin 时不一定触发，
故显式监听 `process.stdin.on("end"/"close")` → 关闭参考网关 stdin → 触发 `writeEvidence("stdin-EOF")`。

## 2. 代码

| 文件 | 角色 |
|---|---|
| `package.json` | `@modelcontextprotocol/sdk` ^1.32.3 |
| `gateway/mcp-sdk-gateway.mjs` | 官方 SDK Server + StdioServerTransport，协议层转发到参考运行时 |
| `gateway/mcp-sdk-client.mjs` | 官方 SDK Client + StdioClientTransport，自主闭环 + `--spoof` / `--deny` / `--client-log` |
| `scripts/test-mcp-sdk.mjs` | 11 断言端到端验收 |

## 3. 结果（11/11 断言）

| 断言 | 结果 |
|---|---|
| S1 官方 SDK Client ↔ SDK Gateway 握手 + tools/list 4 工具 + collector 独立落证据 | ✓ |
| S2 自主闭环（含负值 REJECT → 修复 → PASS → execute `mean = 27.5`） | ✓ |
| S3 `verify-contract` CONTRACT INTACT（`server_authority=true`） | ✓ |
| S4 provenance 四层 + `binding_ok` + 执行宿主回执 `--pub` → RECEIPT OK | ✓ |
| S5 `evaluate-plugins --task autonomous-loop` → ACCEPT | ✓ |
| S6 客户端独立会话日志 ↔ 网关观察 → CLIENT LOG OK | ✓ |
| S7 `--spoof`：伪造权限 → DENY + CONTRACT INTACT | ✓ |
| S8 `--deny`：执行未验证程序 → DENY + CONTRACT INTACT | ✓ |

**结论**：同一份语言无关契约（MC-1）+ provenance + 执行宿主回执 + 独立验收，可以跑在官方 MCP SDK 之上；
手写 JSON-RPC 的参考网关与官方 SDK 路径**共享同一套策略与证据运行时**，无分叉。产物 `evidence/mcp-sdk/result.json`。
