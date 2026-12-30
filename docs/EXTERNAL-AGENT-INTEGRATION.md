# Real External Agent Integration — Design

> 目标：让**真实非 Lume Agent 进程**（Claude Code / Codex / 自研 Agent）通过网关完成任务，并产出可由独立校验器复核的 Evidence。
>
> 当前状态（2026-12-29）：P3 已实现 `gateway/mcp-tool-gateway.mjs`（MCP-like JSON-RPC 2.0 over stdio）+ `gateway/external-agent.mjs`（`stack=claude-code-like` **模拟驱动**）。**尚未接入真实 Claude Code / Codex 进程**。本文是接入设计与验收清单，不是已完成实现。

## 1. 为什么模拟驱动通过，不等于真实 Agent 已接入

| 缺口 | 当前行为 | 真实接入必须解决 |
|---|---|---|
| 协议握手 | 直接处理 `tools/list` / `tools/call` | MCP 要求 `initialize` 协商 `protocolVersion` / `capabilities` / `clientInfo`，随后 `notifications/initialized`；通知消息无 `id`，不得回包 |
| 参数形状 | `params` 扁平携带 `agent_id`/`scope`/`permission`/`input` | MCP `tools/call` 为 `{ name, arguments }`；`tools/list` 每项需 `inputSchema`（JSON Schema） |
| 信任边界 | `scope`/`permission`/`agent_id` 直接取客户端参数，`decide(p)` 使用 `p.scope` | **不能信任 Agent 自述权限**：`scope`/`permission` 必须来自服务端工具注册表，身份来自握手 `clientInfo` + 短期凭证/CA，capability 独立校验 |
| Evidence 来源 | `gateway/external-agent.mjs`（Agent 侧）组装 evidence | **Agent 不得自证**：须由网关侧独立 collector 从会话 JSONL + 策略判定生成 evidence |
| 执行隔离 | `hostExec()` 在网关进程内直接读写/执行 | 工具执行下沉到 `sandbox/sandbox-worker.mjs` / `docker/Dockerfile.sandbox` |
| 重放基线 | 模拟驱动未采集 `replay` 与 `evaluation` | 接入后必须采集环境快照、stdout/gate 基线，并由独立 Evaluator 验收 |

## 2. 目标运行时序（真实进程边界）

```mermaid
sequenceDiagram
    participant A as Real Agent Process<br/>(Claude Code / Codex)
    participant G as MCP Gateway Process
    participant P as Policy / HITL
    participant S as Sandbox Worker (P4)
    participant C as Evidence Collector (独立)
    participant V as verify-contract / Replay / Evaluator

    A->>G: initialize (clientInfo, protocolVersion)
    G-->>A: capabilities + protocolVersion
    A->>G: notifications/initialized
    A->>G: tools/list
    G-->>A: tools[] + inputSchema (来自统一契约)
    A->>G: tools/call { name, arguments }
    G->>G: 身份绑定 + arguments → 统一 Tool Call Schema
    G->>P: 执行前授权 (服务端 scope/permission + ABAC + 数据版本)
    P--xG: DENY → isError=true，无副作用 [出口 DENY]
    P->>S: ALLOW → 受限执行
    S--xG: SANDBOX DENY / gate REJECT [出口 REJECT]
    S-->>G: 真实工具产物
    G-->>A: result.content + isError
    G->>C: session JSONL (input/output_sha256/decision)
    C->>V: Evidence (events[] + DAG + 签名)
    V--xC: REJECT (验收不达标) 或 REPLAY MISMATCH [出口 REJECT / MISMATCH]
    V-->>A: CONTRACT INTACT + REPLAY OK + accept
```

## 3. 分阶段实施

契约已冻结到 [`contracts/BASELINE.json`](../contracts/BASELINE.json) `1.0.0`；以下任何改变契约面的步骤都按 [`CONTRACT-FREEZE.md`](./CONTRACT-FREEZE.md) §4 显式升版，不得静默改动。

### Stage 1 — MCP 协议兼容层（Stage 1 完成后升 `1.1.0`）

- 在 `gateway/mcp-tool-gateway.mjs` 增加 `initialize` / `notifications/initialized` / `ping` 处理；无 `id` 的通知不产生响应。
- `tools/list` 为 4 个工具输出 `inputSchema`（由 `contracts/tool-call.schema.json` 派生，而非另写一份）。
- `tools/call` 接受 `{ name, arguments }`，映射到内部统一 Tool Call Schema；保留旧扁平格式直到外部调用方迁移完成。
- 契约口径：`runtime.transport` 从 `jsonrpc-2.0-stdio` 扩展为 `mcp-1.0-stdio`，`MC-1` 增加 MCP 握手与 `inputSchema` 校验。

### Stage 2 — 服务端身份与权限绑定

- 从 `initialize.clientInfo` + 短期凭证（`auth/` 现有 CA / OCSP / 身份密钥守卫）解析 `agent_id`，拒绝未认证主体。
- `scope` / `permission` 由服务端 `TOOLS` 注册表决定，忽略客户端传入的同名字段；若客户端声明不一致则记录 `DENY:scope spoof`。
- 网关会话记录 `agent_id` 来源（`credential_sha256` / `ca_chain`），供第三方复核。

### Stage 3 — 独立 Evidence Collector + 沙箱 + 重放

- 新增 `gateway/evidence-collector.mjs`：只读网关会话 JSONL + 策略判定 + 沙箱审计，生成 `agent.tool_calls`、`enforcement.decisions`、`events[]`、`chain`、`runtime`、`replay.environment_snapshot`；Agent 进程不参与 evidence 组装。
- `hostExec()` 改走 `sandbox/sandbox-worker.mjs`（CI 参考隔离）与 `docker/sandbox-run.sh`（生产容器参考：非 root、只读根、`--network none`、`--cap-drop ALL`、资源限额）。
- 采集 `captured_stdout_sha256` / `gate_verdict` 基线，并用 L2a 签名预言机签名；L2b TEE 仍标注未实现。

### Stage 4 — 真实进程端到端验证

示意配置（具体字段以当时 Claude Code / Codex CLI 文档为准）：

```json
{
  "mcpServers": {
    "lume-verified": {
      "command": "node",
      "args": ["gateway/mcp-tool-gateway.mjs", "--mcp", "--session", "build/mcp-session.jsonl"],
      "env": { "LUME_SANDBOX": "1", "LUME_REPLAY_SNAPSHOT": "1" }
    }
  }
}
```

让真实 Agent 完成任务：**读授权数据源 → 生成分析程序 → 机器验证 → 执行 → 输出报告**，全流程工具调用只经网关；不得直接访问 Lume 内部脚本或绕过策略。

## 4. 验收清单（全部通过才叫「真实外部 Agent 已接入」）

| # | 验收项 | 判定方式 |
|---|---|---|
| 1 | 真实进程通过 `initialize` + `tools/list` + `tools/call` 完成任务 | 会话 JSONL 含完整 MCP 握手与 4 次工具调用 |
| 2 | Evidence 由网关侧 collector 生成，非 Agent 自述 | `runtime.provider` / `tool_calls[].provider == "mcp-tool-gateway"` |
| 3 | 契约独立校验通过 | `python3 contracts/verify-contract.py <evidence.json>` → `CONTRACT INTACT`（MC-1 / EV-* / CH-* / RP-1 / SB-1） |
| 4 | 受控重放通过 | `node replay/replay-evidence.mjs <evidence.json>` → `REPLAY OK` |
| 5 | 独立 Evaluator 验收通过 | `evaluator/evaluate-plugins.mjs` → `accept`（链条完整 ≠ 任务正确） |
| 6 | 反例拦截 | 请求执行未验证程序 → `DENY` + `intercepted: true`、无副作用、契约仍 INTACT |
| 7 | 权限伪造失败 | 客户端伪造 `scope` / `permission` / `agent_id` → 服务端注册表与凭证拒绝 |
| 8 | 契约基线无漂移 | `make contract-freeze` → `FREEZE OK`（或已按规则显式升版） |
| 9 | 口径诚实 | README / 文章同步标注真实接入的 Agent 栈、版本、模型与未覆盖范围 |

## 5. 诚实边界

- 阶段 1–3 尚未实现；本文件是设计基线，不是完成报告。
- 真实 Agent 的 Prompt、模型版本与第三方 API 原始响应目前**不在**环境快照与重放基线内，因此重放仅保证同环境下程序与工具产物一致，不保证 LLM 决策位级可复现。
- MCP 协议兼容 ≠ 完整 MCP 生态生产集成：多传输（HTTP/SSE）、OAuth、工具动态发现与会话恢复等未覆盖。
- 安全等级仍为：本地 tamper-evident ＜ L2a 独立签名 ＜ L2b TEE（未实现）。真实进程接入本身不提升信任等级，但把「不依赖 Lume 的 Agent 也能产生可独立验证 Evidence」从模拟推进到实证。
