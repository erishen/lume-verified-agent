# Evaluator 插件 API（PLUGIN-API.md）

> P2 通用化（2026-12-31）定稿。Evaluator 从「CSV 数值检查器」升级为**可插拔的通用任务验收框架**：
> Evaluator 只提供统一接口 + 注册表 + 验收规格工件化，不同任务类型注册自己的插件集。
> 校验：`make demo-eval-plugins`（4 插件 ACCEPT）+ `make demo-eval-task`（注册表解析）
> + `make demo-eval-task-tamper`（规格篡改 REJECT）+ `make demo-eval-plugins-reject`（域规则/预言机 REJECT）。

## 1. 统一插件接口

每个插件是一个 ESM 模块（`evaluator/plugins/<name>.mjs`），导出唯一函数：

```js
export function evaluate(ctx) -> { plugin, checks }
```

`ctx`（依赖注入，Evaluator 运行器提供；插件不自行解析路径/读取证据）：

| 字段 | 类型 | 说明 |
|---|---|---|
| `evidence` | object | 当前证据（含 `output.stdout`、`chain` 等） |
| `criteria` | object | 当前验收规格工件（见 §3） |
| `config` | object | 本插件在规格里的 `config`（如 checks/rules/tolerance） |
| `parseMetric(name)` | fn | 从 `evidence.output.stdout` 独立解析 `name = <数值>`（不信任 Agent 判断） |
| `readData(path)` | fn | 解析 lume 平行数组数据源（`export let NAME: type = [...]`）为 `{NAME: [...]}` |
| `readRaw(path)` | fn | 读文件原文（用于 sha256 数据版本绑定重算） |

返回 `checks[]`，每个 check 记录：

```js
{ name: "plugin:check_name", ok: true|false, actual, expected, why }
```

- `ok` 独立判定（不信任 Agent 的 planning / 工具调用 / 数据源声明）。
- `why` 是给人看的理由，也是「链完整但任务不正确」的审计点（EV-7）。
- 插件**不写证据**——运行器聚合所有插件 checks 得出 `evidence.evaluation_plugins`。

## 2. 任务注册表（`evaluator/tasks.json`）

不同任务类型把自己的验收规格映射进来：

```json
{ "tasks": { "analyze-sample": { "criteria": "evaluator/acceptance-plugins.json", "description": "..." } } }
```

运行器 `--task <type>` 解析注册表取规格（`--criteria <file>` 仍可用，向后兼容）。
**快速新增任务**：`node scripts/new-acceptance.mjs --task <name> --data <module> --metric ... --recompute ... --group ...` 生成规格 + 注册（带 `spec_sha256`）；`node scripts/check-acceptance.mjs` 体检；见 `docs/acceptance-template.md`。
**业务任务**（如新能源预测/量化回测）注册自己的规格与插件；Evaluator 框架不感知业务语义。

## 3. 验收规格工件（可签名、可版本化）

`acceptance-*.json` 是**独立工件**，自描述：

| 字段 | 说明 |
|---|---|
| `criteria_id` | 规格标识（稳定） |
| `version` | 语义化版本（改动规格须升版） |
| `source` | 来源/出处（谁定义、在哪定义） |
| `spec_sha256` | **自哈希**：`sha256(canon({version, source, criteria_id, task, plugins}))`（排除自身，避免自引用） |
| `plugins[]` | 插件集（module + config） |

运行器重算 `spec_sha256`，不匹配 → **标准不可信，无论指标是否通过一律 REJECT**（`spec_sha256_ok: false`）。
这封住「标准本身的可信度」开放问题（TODO P2-4）：改动验收标准但忘了升版/重签 → 显式失败，
不会静默改变验收口径。

## 4. 现有插件

| 插件 | 作用 | 通用性 |
|---|---|---|
| `data-shape` | 数据形态/完整性（列、行数、NaN、数据版本绑定 sha256） | 通用（P2 新增） |
| `numeric-metrics` | 数值指标断言（eq/range） | 通用 |
| `domain-rules` | 领域规则（业务约束 + 类别聚合一致性） | 通用（业务约束由规格定义） |
| `oracle-diff` | 独立预言机差分（独立数据源 + 独立实现重算） | 通用 |
| `energy-trading` | **真实领域闭环**：新能源预测 MAE/RMSE + 交易 return/drawdown + 数据版本绑定 | **业务具体**（独立于框架） |
| `autonomous-loop` | 自主闭环验收：独立读 CSV 过滤负值重算 mean | 通用（任务夹具） |
| `python-oracle` | **跨语言独立 Oracle**：python3 独立实现读原始数据源重算指标（`evaluator/oracles/sales_oracle.py`），与证据输出比对 | 通用（第二任务夹具 `sales-analysis`） |
| `independent-recompute` | **声明式独立重算**：配置 `metrics`（count/sum/mean/min/max + 列名 + round）、`filter`（独立过滤异常行）、`derive`（派生列 mul/add/sub/div）与 `group`（分组聚合逐行比对，格式支持 `{group} {count} {sum} {min} {max} {mean}`），无需写插件代码 | 通用（模板插件，`scripts/new-acceptance.mjs` 生成） |
| `text-lines` | **报告行精确匹配**：配置 `lines`（必须出现的完整 stdout 行），用于 `top_category = Online` 这类非数值结论 | 通用（模板插件 `--line`） |
| `lume-sales` | Lume 源码任务验收：独立重算 sales 指标 + 类别聚合 | 任务夹具（`lume-program-analysis`） |

## 4.1 真实领域闭环（P2 动作 1-3，2026-12-31）

`energy-trading` 是**真实领域 Evaluator**：`programs/energy-trading.lume`（agent 程序，走完整链）
→ `energy-trading.mjs`（**独立实现**重算指标 + 业务约束 + 版本绑定）→ `make demo-eval-energy`：

- **独立预言机**：从 `data/raw/energy_forecast.lume` 用独立实现重算 `rows/mae/rmse/return_pct/max_drawdown_pct`，与 agent 输出逐项比对（tol 0.02）。
- **业务约束**：MAE ≤ 4.0 MW、return ≥ 0.5%、drawdown ≥ -1.0%（验收规格定义，非插件硬编码）。
- **数据版本追踪**：内容寻址 `energy-forecast-v1@<sha12>` 绑定 agent 输出 + `evidence.data_source.version`；数据更新 → 版本漂移 → 独立 REJECT（`binding:evidence.version`）。
- **反例**：`make demo-eval-energy-reject`（漂移版本 → REJECT）验证「链完整但数据版本漂移」被拒绝。

诚实口径：参考数据夹具（6 日），非真实行情/实盘；指标定义与 agent 程序对齐，双实现交叉验证。

## 5. 诚实口径

插件表达的是**可形式化的领域规则与独立预言机**；复杂业务决策仍需更丰富的领域规则、
独立数据与测试预言机，不替代人工验收。`evidence.evaluation_plugins` 让第三方可独立重跑
对比（EV-7），但「链完整 ≠ 任务正确」——完整 Evidence 只是正确 Agent 的必要条件。
