# 实验：真实 OpenCode 会话提交 Lume 源码（lang=lume）自主闭环

> 2027-01-02。前序实验（`docs/experiment-autonomous-loop.md`）验证了真实 OpenCode 提交受约束
> `{op:"describe"}` 程序；本实验验证**真实 Lume 源码**路径：OpenCode 自主写 Lume 代码 →
> 网关调用 lume-core 机器验证门 → 被拒后按 reason 修复 → 通过 → 执行 → 独立验收。

## 配置

项目级 `opencode.json` 增加第二个 MCP server `lume-gateway-lume`（独立 session/evidence/program 文件）：

```
node gateway/mcp-tool-gateway.mjs
  --session build/opencode-lume-session.jsonl
  --evidence evidence/opencode-lume-loop.json
  --program build/opencode-lume-program.json
  --verified-program build/opencode-lume-program.json
  --data build/opencode-lume-data.json
```

运行方式（OpenCode CLI v2.7.0，`opencode run --standalone --auto`，模型 sensenova-6.8-flash-lite），
prompt 要求只使用 `lume-gateway-lume` 的工具：写 Lume 程序（数据源 `data/generated/sales.lume`，
输出 `rows / total_units / mean_price` + 按类别聚合 + 至少一条 `//@semantic`），
`generate_program → machine_verify → execute`，被拒时按 reason 修复。

## 真实结果（2027-01-02，非脚本）

### 第三轮（2027-01-02 晚，重新生成，当前 `evidence/opencode-lume-loop.json`）

> 因 evidence 被 `make clean` 清掉后重新跑的真实会话；同时把 `make clean` 改为只清 `build/`（`evidence/` 默认保留）。

| 项 | 结果 |
|---|---|
| 工具调用总数 | **4**：`lume_reference` → `generate_program` → `machine_verify` → `execute`（全部 ALLOW） |
| machine_verify 轮次 | 1 轮：**首版即 PASS**（类型检查 / interp+text+llvm 三后端逐字节一致 / 语义核对 / parser fuzz） |
| 最终输出 | `rows = 10` / `total_units = 1265` / `mean_price = 148.546` / 三类聚合（`Electronics: 4 items, 420 units` · `Tools: 3 items, 660 units` · `Home: 3 items, 185 units`） |
| 执行 | `execute` ALLOW，在 P4 受限 Worker 中运行（`isolation.level=native-restricted-worker`） |
| 契约校验 | `verify-contract.py` → **CONTRACT INTACT** |
| 独立验收 | `--task lume-program-analysis` → **PLUGIN EVALUATION ACCEPT**（8/8 checks，2 plugins，spec INTACT） |

本轮没有 REJECT 轮次（模型一次写对）。更早一次同晚会话里 OpenCode 把参数传成 `{name, arguments}` 嵌套，网关按「无 `program` 字段」回落到 describe 示例程序（执行出 `mean = 36`）；OpenCode 读网关返回后自行改成 `{program: {lang: "lume", source}}` 重提并通过——说明 prompt 明确「必须 `{program: ...}` 包装」更稳。该次证据已被本轮重新生成覆盖。

### 第二轮（执行下沉 P4 受限 Worker 之后，历史记录）

| 项 | 结果 |
|---|---|
| 工具调用总数 | **11**：4× generate_program、5× machine_verify、1× execute（ALLOW） |
| machine_verify 轮次 | 5 轮：**3 次 REJECT → 最终 PASS** |
| REJECT 原因 | `text refused to compile (exit 1)` · `text binary exited non-zero`（×2，native 后端段错误——纯解释器发现不了） |
| 最终输出 | `rows = 10` / `total_units = 1265` / `mean_price = 148.546` / `count = 10` / 三类聚合 |
| 执行 | `execute` ALLOW，**在 P4 受限 Worker 中运行**：`sandbox.allowed=true`、`isolation.level=native-restricted-worker`、`env_allowlist=[PATH,LANG]`、`path_allowlist=[./data,./programs,./build]`、`cpu_seconds=5` / `wall_ms=5000` / `stdout=65536B` |
| 契约校验 | `verify-contract.py` → **CONTRACT INTACT**（含 `sandbox.*` 检查：level / boundaries / limits / consistency） |
| 独立验收 | `--task lume-program-analysis` → **PLUGIN EVALUATION ACCEPT**（8/8 checks） |

### 第一轮（下沉沙箱之前，历史记录）

| 项 | 结果 |
|---|---|
| 工具调用总数 | **49**：24× generate_program、23× machine_verify、3× execute（其中 2 次 DENY、1 次 ALLOW） |
| machine_verify 轮次 | 23 轮：**17 次 REJECT → 最终 PASS**（另有多次中途 pass 后继续改） |
| REJECT 原因（真实 gate 输出） | `type check rejected`（字符串绑定/`push` 类型标注）· `text refused to compile` · `text binary exited non-zero` · `interp and text disagree` · `semantic 'nonneg_rows' refers to no name defined` · `semantic 'nonneg_rows' is never claimed by the program's output` |
| 最终输出 | `rows = 10` / `total_units = 1265` / `mean_price = 148.546` / `--- by category ---` / `Electronics: 4 items, 420 units` / `Tools: 3 items, 660 units` / `Home: 3 items, 185 units` |
| 证据 | `stack=opencode`、`program_lang=lume`、`collector=gateway-evidence-collector`、`server_authority=true`、`agent.retry="self-repaired after machine feedback"` |
| 执行宿主回执 | `gate_verdict=pass`，回执绑定 gateway observation（seq/program/stdout/exit） |
| 契约校验 | `python3 contracts/verify-contract.py evidence/opencode-lume-loop.json` → **CONTRACT INTACT** |
| 独立验收 | `node evaluator/evaluate-plugins.mjs evidence/opencode-lume-loop.json --task lume-program-analysis` → **PLUGIN EVALUATION ACCEPT**（8/8 checks，spec INTACT） |

## 关键观察

- **机器教 Agent 改**：17 次 REJECT 的 reason 全部来自真实机器验证门（类型检查 / 后端编译 / 后端一致性 / 语义声明），OpenCode 每次都据此修改源码再提交，最终通过——不是脚本回放。
- **验证门抓到了真实代码问题**：`interp and text disagree`、`text binary exited non-zero` 是 native 后端才暴露的问题，纯解释器执行发现不了。
- **策略不接受客户端自述已验证程序**：两次 execute 被 `DENY:program '...' is not the verified program`，原因是 Agent 在参数里传了 `verified_program`（先传了源码 sha、又传了源码字符串），覆盖了服务端默认的已验证程序路径；第三次不传该参数即 `ALLOW`。这是执行前授权的正确行为（客户端不能声明自己已验证），也说明 prompt 可以明确「不要传 verified_program」。
- **执行主体不自证**：evidence 由网关侧 collector 从会话 JSONL 组装（`server_authority=true`），OpenCode 不参与 evidence 组装；Evaluator 插件独立读 `data/generated/sales.lume` 重算。
- **参数包装是真实易错点**：`generate_program` 只认 `{program: {lang, source, modules?}}`；漏包装时网关向后兼容脚本化驱动（回落 describe 示例），真实 Agent 会因此先执行出示例结果再自行纠正——prompt 应显式要求包装结构。

## 诚实边界

- 会话记录与证据文件（`evidence/`、`build/`）是本地产物，已 gitignore；本文件记录结果摘要，可按上方命令复现重跑。
- 仍为**参考实现**：Lume 源码执行已下沉 P4 受限 Worker（`sandbox/sandbox-worker.mjs --lume-bin`：环境白名单、路径白名单、`RLIMIT_CPU/FSIZE`、墙钟超时、stdout 上限、Secret Isolation；审计写入 evidence.sandbox），但 Worker 是原生受限进程而非内核级容器隔离（Docker 配置为生产参考、未在 CI 执行）；验收依赖任务专属 `acceptance-lume.json`。
- 「第一轮失败」不是必然：本次 17 次 REJECT 是模型真实行为；不同模型/提示词下轮次可能更少。
- 不引入完整 MCP SDK / OAuth；L2b TEE 未实现。
