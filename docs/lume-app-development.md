# 用 OpenCode 开发 Lume 应用（多文件 + 机器验证 + 独立验收）

> 2027-01-02。前序：`docs/experiment-lume-source-loop.md`（真实 OpenCode 提交单文件 Lume 源码）。
> 本文记录把「能写 Lume 程序」提升到「能写像样的 Lume 应用」所做的强化，以及一次真实会话结果。

## 强化了什么

| 强化点 | 之前 | 现在 | 位置 |
|---|---|---|---|
| 语言知识 | Agent 靠猜语法，真实会话 17 次 REJECT | 新 MCP 工具 **`lume_reference`**：语法速查（含 13 条常见坑）+ 已授权数据模块 schema（列名/类型/行数/样例），写码前先读 | `docs/lume-agent-cheatsheet.md`、`gateway/mcp-tool-gateway.mjs`、`policy-engine.sh`（`lume_reference` 只读 ALLOW） |
| 被拒后的诊断 | 只回 `FAIL: ...: type check rejected the program`，编译器行号错误被丢弃 | `machine_verify` 的 reject 返回 `reason` + **`diagnostics`**（行号级错误，如 `lume: line 41: invalid assignment target`） | 网关重跑 `--check` 并汇总 gate 回显的编译器/解释器输出 |
| 应用形态 | 只能提交单文件程序 | `generate_program` 接受 **`modules`**（`{ "lib/clean.lume": "..." }`）写为多文件应用，入口 `import "lib/clean.lume" as clean;`；模块路径白名单校验（拒绝 `..` 逃逸） | `gateway/mcp-tool-gateway.mjs` |
| 参数防呆 | 漏 `program` 包装时静默回落到 describe 示例程序（真实会话踩过：执行了示例 `mean = 36`） | 顶层直接给 `lang`/`source` → 显式报错并提示正确包装 | `gateway/mcp-tool-gateway.mjs` |
| 验收标准 | 每个新任务要手写插件 | `independent-recompute` 支持 **`filter`**（如 `QUANTITY:gt:0` 独立过滤异常行）+ `new-acceptance.mjs --filter`；新增多文件应用任务 `lume-inventory-clean`（验收规格本身由模板生成） | `evaluator/plugins/independent-recompute.mjs`、`evaluator/acceptance-lume-inventory-clean.json` |
| 应用夹具 | 只有单文件 `programs/analyze-external.lume` | 多文件应用 `programs/apps/inventory-report/{main.lume, lib/clean.lume}`：清洗负值异常库存 + 4 指标 + 类别聚合 + 2 条 `//@semantic` | `programs/apps/`、`scripts/test-lume-app-fixtures.mjs`、`make demo-lume-app` |
| Agent 项目说明 | 靠临时 prompt | 仓库根 `AGENTS.md`：工具表、语法硬约束、输出契约、gate 迭代流程；`opencode.json` 新增 `lume-gateway-app`（库存数据模块） | `AGENTS.md`、`opencode.json` |

## 第二轮强化（同日）

| 强化点 | 之前 | 现在 |
|---|---|---|
| 被拒后「怎么改」 | reject 只有原因文本 | reject 带 **`hints`**（诊断 → 可执行修改建议：数组下标赋值、`while` 括号、`any` 类型、`push` 重新赋值、语义悬空/未兑现、native 后端拒绝等），并写入 `reason` |
| 可参考写法 | 只有速查 | `lume_reference` 同时返回 **`examples`**（`docs/lume-agent-examples.md`：过滤+分组、派生指标+最大类别、多文件模块，均经三后端验证） |
| 验收表达力 | 分组行固定 `{group} {count} {sum} {min} {max}` | `independent-recompute` 支持 **`derive`**（`REVENUE = PRICE * UNITS` 派生列）与分组格式 **`{mean}`**；新增 **`text-lines`** 插件（报告行精确匹配，如 `top_category = Online`） |
| 验收模板 CLI | `--metric/--recompute/--group/--filter` | 新增 `--derive`、`--line`、`--group-format` |
| 应用夹具 | 1 个（库存清洗） | 第 2 个：`programs/apps/orders-revenue/`（多文件 + 派生收入 + 最大类别）与任务 `lume-orders-revenue`（规格由模板生成） |

### 第二轮真实 OpenCode 会话（订单收入应用，非脚本）

配置：`opencode run --standalone --auto --title "lume-orders-app"`（MCP server `lume-gateway-orders`，
数据模块 `data/generated/orders.lume`）。

| 项 | 结果 |
|---|---|
| 工具调用 | **4** 次：`lume_reference` → `generate_program`（含 `modules`）→ `machine_verify` → `execute` |
| machine_verify | **首次即 PASS，0 次 REJECT**（2 条 `//@semantic` 均通过） |
| 最终输出 | `rows = 4` / `total_revenue = 14039.5` / `mean_units = 19.75` / `--- by category ---` / `Online: 2 items, 5513.5 revenue` / `Retail: 1 items, 5418 revenue` / `Wholesale: 1 items, 3108 revenue` / `top_category = Online` |
| 证据 | `stack=opencode`、`program_lang=lume`、`retry="single-pass"`、P4 受限 Worker |
| 契约校验 | `verify-contract.py evidence/opencode-lume-orders.json` → **CONTRACT INTACT** |
| 独立验收 | `--task lume-orders-revenue` → **PLUGIN EVALUATION ACCEPT**（7/7：派生列求和 + 分组收入 + 精确行 `top_category = Online`） |

## 真实 OpenCode 会话（2027-01-02，非脚本）

配置：`opencode run --standalone --auto --title "lume-app-loop"`（CLI v2.7.0，模型 sensenova-6.8-flash-lite），
只允许使用 MCP server `lume-gateway-app`；任务：写多文件库存清洗应用（库文件 + 入口 + 语义不变量），
`lume_reference → generate_program → machine_verify → execute`。

### 第一轮（强化前：无 `lume_reference` / 无诊断）

| 项 | 结果 |
|---|---|
| 工具调用 | 11 次：`lume_reference` 1、`generate_program` 3、`machine_verify` 3、`execute` 2、`read_data` 1 |
| 踩坑 1 | 第一次 `generate_program` 漏了 `program` 包装 → 网关静默回落 describe 示例 → 执行出 `mean = 36`（已修为显式报错） |
| 踩坑 2 | `lume: line 41: invalid assignment target`（Lume 不支持数组下标赋值）→ 被拒 1 次 → Agent 新增 `set_int` 重建数组后通过 |
| 最终 | gate PASS → 沙箱 execute → `CONTRACT INTACT` + `PLUGIN EVALUATION ACCEPT`（7/7） |

### 第二轮（强化后：`lume_reference` + 诊断 + 防呆 + `AGENTS.md`）

| 项 | 结果 |
|---|---|
| 工具调用 | **5** 次：`lume_reference` → `read_data` → `generate_program`（含 `modules`）→ `machine_verify` → `execute` |
| machine_verify | **首次即 PASS，0 次 REJECT**（2 条 `//@semantic` 均通过；三后端逐字一致；fuzz clean） |
| 最终输出 | `rows = 4` / `total_quantity = 110` / `mean_quantity = 27.5` / `negative_count = 1` / `--- by category ---` / `Electronics: 1 items, 30 units` / `Food: 2 items, 65 units` / `Home: 1 items, 15 units` |
| 执行 | `execute` ALLOW，P4 受限 Worker（`native-restricted-worker`） |
| 证据 | `stack=opencode`、`program_lang=lume`、`retry="single-pass gate pass"`、`collector=gateway-evidence-collector`、`server_authority=true` |
| 契约校验 | `python3 contracts/verify-contract.py evidence/opencode-lume-app.json` → **CONTRACT INTACT** |
| 独立验收 | `node evaluator/evaluate-plugins.mjs evidence/opencode-lume-app.json --task lume-inventory-clean` → **PLUGIN EVALUATION ACCEPT**（7/7 checks，spec INTACT） |

## 自己复现

```bash
make demo-lume-app        # 夹具：多文件应用过 gate → 执行 → 独立验收 ACCEPT；未清洗实现 REJECT
make demo-lume-program    # 网关端到端 38 断言（含 lume_reference / 诊断 / modules / 路径逃逸 / 漏包装）
make check-acceptance     # 验收注册表全量体检（6 个任务）

# 真实 OpenCode 会话（需 OpenCode CLI）
/Applications/OpenCode.app/Contents/Resources/opencode-cli run --standalone --auto --title "lume-app-loop" \
  "请只使用 MCP 服务器 lume-gateway-app 提供的工具…（见 docs/lume-app-development.md 的任务描述）"
make lume-app-session-check      # 复核库存应用会话：CONTRACT INTACT + lume-inventory-clean ACCEPT
make lume-orders-session-check   # 复核订单收入应用会话：CONTRACT INTACT + lume-orders-revenue ACCEPT
```

## 诚实边界

- `lume_reference` 是速查不是编译器：复杂程序仍会撞到语言边界（如数组下标不可赋值），此时 `diagnostics` 给行号级错误，仍需要「被拒 → 修 → 再验」的迭代。
- 多文件应用仍是**单入口 + 纯计算**：不支持 `server {}` / `run()` / 网络（语义层拒绝），不是通用后端应用框架。
- 验收标准仍由任务作者定义（`spec_sha256` 只保证工件未被篡改）；`lume-inventory-clean` 是第 6 个任务夹具，不代表任意 Lume 应用自动可验收。
- 会话证据/构建产物在本地产物目录（gitignored），本文记录结果摘要与复现命令。
- 仍为参考实现：沙箱是原生受限进程（非内核级容器隔离）；L2b TEE 未实现。
