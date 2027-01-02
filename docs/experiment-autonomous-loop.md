# 实验：真实自主任务闭环（Autonomous Task Closed Loop）

> 2026-12-31 定稿。目标：让**真实外部 Agent（OpenCode）自主完成一个非 Lume 专属任务**，
> 含「第一次执行遇到错误 → 根据机器反馈自行修复 → 重新验证 → 通过 → 独立验收」的完整连续过程。
> 这是从 Reference Architecture 迈向 Infrastructure 的关键一步（评审 §六）。

## 1. 目标

| 步骤 | 评审要求 | 本实验实现 |
|---|---|---|
| 1 | OpenCode 接收真实任务 | 任务 prompt 注入，OpenCode 自主规划 |
| 2 | 自主规划并选择工具 | OpenCode 自主调用 `read_data`→`generate_program`→`machine_verify`→`execute`（多轮） |
| 3 | 第一次执行遇到错误 | 数据含异常值陷阱，第一版程序含负值 → 结构校验 / 验收失败 |
| 4 | Agent 根据机器反馈自行修复 | OpenCode 读 machine_verify / execute 失败原因 → 修正程序（过滤异常） |
| 5 | 重新执行并通过 Gate | 第二版程序通过 machine_verify + 结构/语义 |
| 6 | Gateway 独立收集 Evidence | 网关侧 `evidence-collector.mjs` 组装**多轮** tool_calls |
| 7 | Evaluator 独立验收 | `evaluate-plugins.mjs --task autonomous-loop` → ACCEPT |
| 8 | 最终交付被接受/拒绝，可完整复核 | evidence 可被 `verify-contract.py` 复核（CONTRACT INTACT）+ 第三方重放 |

## 2. 验收标准（TDD，先定义后实现）

**E1 自主多轮**：evidence 的 `agent.tool_calls` 含**至少 2 轮** `machine_verify`（第一轮 `reject`，第二轮 `pass`），且 `agent.planning` 反映 OpenCode 的决策序列（非脚本化回放）。

**E2 出错→修复**：evidence 含**至少一次失败**（`machine_verify` 输出 `verdict=reject` 或 `execute` 非零 exit / 拦截），且**后续**有对应的修复 + 重验成功（第二轮 `pass`）。

**E3 独立收集**：`evidence.runtime.collector === "gateway-evidence-collector"`，且 evidence 由网关侧组装（`runtime.server_authority=true`），Agent 不自证。

**E4 独立验收**：`evidence.evaluation_plugins` 由 Evaluator 独立写入，`verdict=ACCEPT`，且**不信任 Agent 的 planning / 数据源声明**（插件独立解析 `output.stdout`）。

**E5 可复核**：`verify-contract.py evidence` 输出 `CONTRACT INTACT`；`make demo-replay-third-party` 位级一致复现 stdout。

**E6 非 Lume 专属**：任务 prompt 不含 `analyze.lume` / `energy-trading` 等 Lume 专属业务语义；数据源为通用 CSV/JSON（原生摄取路径）。

## 3. 现状缺口（须工程改动）

| 组件 | 现状 | 缺口 | 改动 |
|---|---|---|---|
| `gateway/mcp-tool-gateway.mjs` | `generate_program` **网关硬编码**生成 `{op:"describe",data}` | OpenCode 无法自主控制程序内容 | 接受客户端 `program` 参数（结构校验后写入 programFile，不自造） |
| `gateway/mcp-tool-gateway.mjs` | `machine_verify` 只验 `op===describe && data 全数字` | 无法区分"负值异常" | 增加**语义校验**（非负约束；失败给明确原因） |
| `gateway/mcp-tool-gateway.mjs` | `execute` **固定** python3 sum 脚本 | OpenCode 程序无法自主决定执行逻辑 | 执行客户端程序（`op=describe` → 计算均值/过滤，可失败） |
| `evaluator/tasks.json` | 只有 `analyze-sample` | 无本任务注册 | 注册 `autonomous-loop` + 验收工件（非负 + 均值区间） |
| `opencode.json` | **无**（项目根） | OpenCode 未接 gateway | 创建项目级 `opencode.json`，注册 `mcp.servers.lume-gateway` |

## 4. 任务设计（非 Lume 专属）

- **数据**：`data/raw/inventory.csv`（原生 CSV，含 `quantity` 列，其中若干行为**负值**异常）。
- **程序契约**：`{ op: "describe", data: number[], label: string }`——`data` 是**非负浮点数**（结构 + 语义约束），均值在 `[20, 30]`（验收区间）。
- **陷阱**：第一版 OpenCode 若直接取全部 `quantity`（含负值）→ 结构校验非负约束 FAIL 或均值偏离 → 明确失败原因 → 修复（过滤负值异常）→ 重验 pass。
- **验收工件**：`evaluator/acceptance-autonomous.json`（`version/source/spec_sha256` 自哈希 + 非负 + 均值区间 + 数据版本绑定）。

## 5. 执行步骤

1. **TDD**：写 gateway 扩展的单元测试（客户端传 program → 校验非负 → 失败给出原因 → 修复后 pass）——先跑出 RED。
2. **实现**：扩展 `mcp-tool-gateway.mjs`（`generate_program` 接受 program / `machine_verify` 语义校验 / `execute` 通用执行），保持现有 `demo-mcp`（无 program 参数）向后兼容。
3. **任务注册**：`tasks.json` 注册 `autonomous-loop` + 验收工件 `acceptance-autonomous.json`（均值区间）。
4. **MCP 配置**：项目级 `opencode.json`（`mcp.servers.lume-gateway` → `gateway/mcp-tool-gateway.mjs`）。
5. **实验运行**：在 OpenCode session 中注入任务 prompt，自主调用工具完成闭环。
6. **验证**：E1–E6 全部通过（多轮 tool_calls / 出错修复 / 独立收集 / Evaluator ACCEPT / verify-contract INTACT / 非 Lume）。

## 6. 风险与边界

- **"第一次失败"的可复现性**：依赖 LLM 决策，不保证每次第一版都失败。策略：任务门槛明确（非负 + 均值区间），数据含负值陷阱；若第一版即通过，则加强陷阱（更大离群值 / 多列约束），确保"出错→修复"真实发生。
- **向后兼容**：现有 `demo-mcp`（external-agent.mjs 不传 program）行为不变；新路径仅在客户端传 `program` 时激活。
- **边界**：这是**参考实现**（Reference Architecture），非生产级——不引入完整 MCP SDK、不承诺跨机器/跨管理域物理隔离；本实验只证明**逻辑与凭据分离 + 真实自主闭环**。

## 7. 结果：脚本化闭环已验证（2026-12-31 / 2027-01-01）

**`make demo-autonomous-loop` 全绿**（21/21 断言 + CONTRACT INTACT + AUTONOMOUS LOOP ACCEPT）：

| 验收 | 结果 |
|---|---|
| E1 多轮 verify（reject→pass）+ generate_program 接受客户端程序 | ✓ 2 轮 machine_verify，第一轮 reject、最终 pass |
| E2 出错→修复（负值 REJECT → 反馈 reason → 修复 → 重验 pass → mean） | ✓ `data contains 1 negative value(s): [-5] — filter anomalies`；修复后 `mean = 27.5` |
| E3 网关侧独立收集（server-authority，非 Agent 自证）+ retry 记录 | ✓ `collector=gateway-evidence-collector`、`server_authority=true`、`agent.retry="self-repaired after machine feedback"` |
| E4 Evaluator 独立验收 ACCEPT | ✓ `autonomous-loop-acceptance-v1`，3/3 checks（numeric-metrics mean∈[20,30] + autonomous-loop 独立重算 27.5） |
| E5 verify-contract CONTRACT INTACT + 可复核 | ✓ |
| E6 非 Lume 专属（inventory.csv 原生数据 + 通用 describe 程序） | ✓ |

**工程改动**：
- `gateway/mcp-tool-gateway.mjs`：`generate_program` 接受客户端 `program`（不自造）、`machine_verify` 非负语义校验（失败给 fixable reason）、`execute` 执行客户端程序（非固定 sum）——向后兼容（无 `program` 时走原路径）。
- `gateway/evidence-collector.mjs`：多轮 `machine_verify` 取最终 pass、`planning` 从会话调用序列推断、`retry` 记录、execute 失败入 evidence。
- `evaluator/plugins/autonomous-loop.mjs`：独立读 CSV、过滤负值、重算 mean（不信任 Agent）。
- `evaluator/acceptance-autonomous.json` + `tasks.json`：任务注册 `autonomous-loop` + 验收工件（version/source/spec_sha256 自哈希）。
- `scripts/test-autonomous-gateway.mjs`：21 断言（含端到端 verify-contract + evaluator + provenance 分层/绑定 + 执行宿主回执验签）。
- `opencode.json`：项目级 MCP 配置（`mcp.servers.lume-gateway`）。

**下一步**：真实 LLM 驱动（子 OpenCode 会话自主决策）验证 E1-E6 的自主性——见 §8。

## 8. 结果：真实自主闭环（子 OpenCode 会话）

在 lume-verified-agent 目录启动子 OpenCode 会话（`opencode.json` 生效），prompt 让 OpenCode 自主调用 `read_data → generate_program → machine_verify → execute`。**OpenCode 真实驱动（非脚本）**完成完整闭环：

### 当前 evidence（2027-01-02 晚重新生成，`evidence/opencode-loop.json`）

| 验收 | 真实自主结果 |
|---|---|
| E1 自主多轮 | `tool_calls` 共 **16**：8× `read_data`（2 ALLOW + 6 DENY：`INVALID unparseable data_range 'all' / '0-4' / ...`）+ 4× `generate_program` + 3× `machine_verify`（**reject ×2 → pass**）+ 1× `execute` |
| E2 出错→修复 | 第一版 `machine_verify` **REJECT**（`data contains 1 negative value(s): [-5] — filter anomalies before execution`）→ OpenCode 过滤负值后重提（其中两次把程序直接放顶层、未包在 `program` 字段里，网关回落原程序仍 reject）→ 改成 `{program: {op:"describe", data:[30,40,25,15]}}` → **PASS** → execute `mean = 27.5` |
| E3 独立收集 | `stack=opencode`、`collector=gateway-evidence-collector`、`server_authority=true`、`agent.retry="self-repaired after machine feedback"` |
| E4 独立验收 | `evaluate-plugins.mjs --task autonomous-loop` → **ACCEPT**（3/3 checks, 2 plugins, spec INTACT） |
| E5 可复核 | `verify-contract.py evidence/opencode-loop.json` → **CONTRACT INTACT**（mcp.server_authority ok / mcp.authority ok） |
| E6 非 Lume 专属 | 数据 `inventory.csv`（quantity 含负值陷阱）、通用 `{op:"describe", data}` 程序 |

复核：`make autonomous-session-check`。

**关键观察**：
- OpenCode **自主决策**——它没有预置序列，而是根据 `machine_verify` 的 REJECT 反馈决定修复（而非盲目 execute 失败版）。
- **策略真的在拦**：`read_data` 传了策略无法解析的 `data_range`（`'all'`、`'0-4'` 等）被服务端 DENY（`server-registry` 授权），不是客户端自述放行。
- **执行主体不自证**：evidence 由网关侧独立 Collector 从会话 JSONL 组装（`server_authority=true`），OpenCode 不参与 evidence 组装。
- **独立验收**：Evaluator 插件独立解析 `output.stdout`（`parseMetric("mean")`）+ 独立读 CSV 重算 mean（`autonomous-loop.mjs`），不信任 Agent 的 planning/数据源声明。
- **网关空会话保护（2027-01-02）**：OpenCode 会 spawn `opencode.json` 里的全部 MCP server；未被使用的网关在退出时曾把已有真实证据覆盖成 `tool_calls=[]`。已修复：空会话不覆盖已有非空 evidence（`scripts/test-lume-program-gateway.mjs` 有回归断言）。

**历史记录（2027-01-01，首次真实会话）**：`tool_calls = [read_data, generate_program, machine_verify, generate_program, machine_verify, execute]`——2 轮 generate_program + 2 轮 verify（reject → pass），`mean = 27.5`。

**产物**：`evidence/opencode-loop.json`（真实自主闭环证据，已写入 `evaluation_plugins` 验收结论）。
