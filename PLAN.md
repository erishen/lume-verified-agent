# lume-verified-agent — Verified Agent 演示（规划）

> 状态：**规划阶段（骨架）**。本文档是《Verified Execution 落地》一文的延伸——
> 把「程序级验证执行链」升级为「**Agent 级可审计执行链**」。
>
> 目标：让一个真正的 Agent 完成一个有实际意义的任务（数据分析脚本），
> 并把 **planning → tool_calls → codegen → verify → build → execute → evidence**
> 全链路记录成**可审计、可复现、可反查**的证据链。

---

## 1. 一句话

给定一个真实任务（分析一份数据），Agent 规划并生成 `.lume` 分析脚本，
脚本过机器 gate（复用 lume-core 三后端验证门）后执行，全程把
「Agent 决策 → 工具调用 → 生成代码 → 验证判定 → 构建产物 → 执行结果」
串成一条证据链，经宿主 `/evidence`（agent 维度）暴露。

## 2. 与上一代的对应（lume-verified-exec → lume-verified-agent）

| 层级 | lume-verified-exec（程序级） | lume-verified-agent（Agent 级） | 复用 / 新建 |
|---|---|---|---|
| **Planning** | —（无） | Agent 的任务分解 / 决策记录（为什么这么做） | **新建** |
| **Tool Calls** | —（无） | 每步工具调用 `{name, input_hash, output_hash, status}` | **新建** |
| **Code Generation** | AI/LLM 生成 `.lume` 程序 | 同上（Agent 生成分析脚本） | 复用 |
| **Code Verification** | 三后端一致 + fuzz + `//@semantic` | 同上 | **全复用**（gate） |
| **Verified Execution** | 构建清单 + 证据链 + `/evidence` | 同上 + **agent 维度**（model/run_id/完整审计） | 扩展 |

> 关键：程序级链条证明「这份产物是被验过的」；Agent 级链条**再加一层**——
> 「这个 Agent 的这次运行，为什么生成这份代码、用了什么输入/工具、产出什么结果、
> 能不能完整复现和审计」。这正是文章第五节说的「Agent 可信执行基础设施」。

## 3. 链条不变量（Agent 级）

每条 Agent 执行证据必须满足：

```
agent.chain =
   agent.run_id == evidence.agent.run_id
&& codegen.program_sha == manifest.program.sha256     （生成代码 = 被验代码）
&& manifest.gate.verdict == "pass"                    （机器验证通过）
&& evidence.build.manifest_sha256 == sha256(manifest) （构建产物未变）
&& evidence.execute.output_sha == recompute(execute)  （执行结果可复现）
&& evidence.tool_calls[].output_hash == recompute(...)（每步工具调用可追溯）
```

任何一环被改（agent 决策、程序、清单、gate 判定、工具调用、执行输出），
`verify-chain` 重算即断链——每次运行都能回答：**这个 Agent 为什么执行、
用了什么输入和工具、执行的代码是否经过验证、实际产生什么结果、能否复现和审计。**

## 4. 数据流

```
┌───────────────────────────────────────────────────────────────┐
│ ① Agent（LLM 或脚本回放）                                        │
│    任务：分析 data/sample.csv → planning 决策 → 生成 analyze.lume │
│    tool_calls: read(data) · validate(data) · generate(program)  │
└───────────────┬───────────────────────────────────────────────┘
                │ analyze.lume + agent.plan.json
┌───────────────▼───────────────────────────────────────────────┐
│ ② Verify Gate（现有，全复用）                                    │
│    verify-ai-lume.sh: --check · 全后端跑 · 两两 stdout diff · fuzz│
│    verify-ai-semantics.sh: 声明/定义/输出 结构核对               │
└───────────────┬───────────────────────────────────────────────┘
                │ verdict(pass) + per-leg outputs
┌───────────────▼───────────────────────────────────────────────┐
│ ③ Verified Build Artifact                                      │
│    build/manifest.json: program.sha256 · gate.verdict · 每腿哈希│
└───────────────┬───────────────────────────────────────────────┘
                │ manifest.sha256
┌───────────────▼───────────────────────────────────────────────┐
│ ④ Agent Runtime（宿主 lume / lume-core 解释执行）               │
│    执行 analyze.lume（读 data/sample.csv）→ 输出报告              │
└───────────────┬───────────────────────────────────────────────┘
                │ evidence/<run_id>.json（Agent 级审计记录）
┌───────────────▼───────────────────────────────────────────────┐
│ ⑤ Agent Evidence（/evidence 扩展）                              │
│    agent.run_id · planning · tool_calls · codegen · verify ·     │
│    build · execute · output —— 完整可复现 + 可反查                │
└───────────────────────────────────────────────────────────────┘
```

## 5. 任务：数据分析脚本（有实际意义）

**输入**：`data/sample.csv`——一份小型但真实的数据集（如若干商品/类别的
销量与价格，或几组测量值）。**不涉金融/合规**，可安全公开。

**输出**：Agent 生成的 `analyze.lume` 读 CSV → 计算描述统计（count/sum/mean/
min/max、按类别聚合）→ 打印报告。脚本声明 `//@semantic`（如列数/非空断言），
过三后端 gate。

**为什么这个任务**：它完整展示 planning→codegen→verify→execute→evidence
闭环，且能展示「Agent 用工具读数据、生成代码、机器验证、执行产出报告」的
真实链路——不是 hello world。

## 6. 复用清单（避免重造轮子）

| 需要 | 现成来源 |
|---|---|
| 类型检查 + 三后端一致 + fuzz + 语义核对 | `lume-core/scripts/verify-ai-lume.sh` + `verify-ai-semantics.sh` |
| 构建清单 + 每腿 stdout sha256 | `lume-verified-exec/scripts/build-manifest.sh`（可包装复用） |
| 执行 + 证据链 + `/evidence` 端点 | `lume-verified-exec/scripts/run-verified.sh` + agent-httpd `/evidence` |
| Agent 规划/工具调用记录 | **新建**（agent 决策 JSON + tool_calls 记录） |
| 宿主运行时（HTTP/工具/SQLite/P2P） | `work/lume/lume`（agent-httpd） |
| 语言本体 | `work/lume/lume-core`（bin/lume-core） |

## 7. 验收场景

1. **agent 全链完整**：`make demo` 跑通 planning→tool_calls→codegen→gate→
   build→execute→evidence→verify-chain，`CHAIN INTACT`，/evidence 含 agent 维度。
2. **must-reject + 回喂**：Agent 生成一个语义悬空脚本 → gate 拒 →
   counter-example 落盘供回喂。
3. **篡改检测**：改 agent 决策 / 程序 / 清单任一环 → verify-chain 断链并指出断点。
4. **诚实标注**：明确写出「固定语料差分一致 + 静态结构核对，**不是**业务正确性证明；
   sha256 重算非签名」。

## 8. 待定决策

- **A. 生成环节**：脚本化回放（canned agent 决策 + 程序，`make demo` 无需 LLM）先行，
  再上真实 LLM（`make demo-llm`，OpenAI 兼容端点）。
- **B. 证据存储**：独立 `evidence/*.json` 追加（审计友好，同上一代）。
- **C. 形态**：独立 CLI + `/evidence` 端点（agent 维度，复用宿主）。
- **D. 示例数据**：中性数据分析集（不涉金融/合规）。

> 建议默认：A=脚本回放先行、B=独立 JSON 追加、C=独立 CLI + `/evidence`、
> D=中性数据。与上一代一致。
