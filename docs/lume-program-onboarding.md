# Lume 源码程序经 MCP 网关（P3 扩展）

> 2027-01-02。扩展点：外部 Agent 通过 MCP 网关提交的不再只是 `{op:"describe", data:number[]}`
> 契约，而是**真实 Lume 源码**（`lang=lume`），由 lume-core 的机器验证门判定，通过才执行。

## 为什么

之前的真实 OpenCode 接入只能提交受约束的 describe 程序，网关硬编码执行逻辑——验证的是
「契约内的程序」，不是「Agent 写的代码」。本次扩展把 lume-core 的
`scripts/verify-ai-lume.sh`（类型检查 + 三后端差分 + 语义核对 + parser fuzz）接进网关，
让「AI 写 Lume 代码 → 机器验证 → 受控执行 → 独立验收」成为可复现的一条链。

## 契约

`generate_program` 的 `program` 现在接受两种形态：

| 形态 | 说明 |
|---|---|
| `{ op: "describe", data: number[] }` | 原有受约束程序（向后兼容，`make demo-autonomous-loop`） |
| `{ lang: "lume", source: "<Lume 源码>", label? }` | 真实 Lume 源码；源码写入 `build/<program>.lume`，JSON 包装写入 program 文件 |

`machine_verify` 对 `lang=lume` 调用 lume-core 机器验证门：

- `verify-ai-lume.sh`：类型检查、解释器 + text + llvm 三后端逐字节一致、语义声明核对（`//@semantic`）、parser fuzz；
- 通过 → `verdict: "pass"`，附 `gate_output`；失败 → `verdict: "reject"`，`reason` 取第一条 `FAIL:` 行作为可修复诊断（反例回喂）。

`execute` 只执行**已通过 gate** 的 Lume 程序；未通过/被拒 → 执行前拦截，无副作用。执行下沉 P4 受限 Worker（`--lume-bin` 由服务端传入，客户端不可指定），审计写入 `evidence.sandbox`。

## 验收（`evaluator/acceptance-lume.json`，task `lume-program-analysis`）

- `numeric-metrics`：`rows = 10`、`total_units = 1265`（eq）；
- `lume-sales` 插件：独立读取 `data/generated/sales.lume`，重算 rows / total_units / mean_price（≈148.55）与三类聚合（`Electronics: 4 items, 420 units` 等），与证据 stdout 逐项比对；
- 规格带 `spec_sha256` 自哈希，篡改即 REJECT。

## 多文件应用开发（OpenCode）

见 `docs/lume-app-development.md`：`lume_reference` 工具（语法速查 + 数据模块 schema）、`generate_program` 的 `modules`（多文件）、reject 的 `diagnostics`（行号级诊断）、`lume-inventory-clean` 应用验收任务、`AGENTS.md` 与 `make demo-lume-app`。

## 复现

```bash
make demo-lume-program
# 23 断言：语义悬空 REJECT / 类型错误 REJECT / 未过 gate 的 execute 被拦截 /
# 真实分析程序 gate PASS → execute → CONTRACT INTACT → PLUGIN EVALUATION ACCEPT
```

## 诚实边界

- 仍是**参考实现**：Lume 源码执行经 `sandbox/sandbox-worker.mjs --lume-bin`（P4 受限 Worker：环境/路径白名单、`RLIMIT_CPU/FSIZE`、5s 墙钟超时、64KB stdout 上限、Secret Isolation），审计对象写入 `evidence.sandbox` 并由 verify-contract 校验；Worker 是原生受限进程，非内核级容器隔离（Docker 配置为生产参考、未在 CI 执行）。执行宿主容器化路径（`--exec-host-url`）目前只支持 describe 程序。
- 验收标准仍依赖**任务专属** `acceptance-*.json` 与独立插件；`lume-program-analysis` 是第三个任务夹具，不代表任意 Lume 任务的通用验收。
- 真实 OpenCode 会话驱动 `lang=lume` 的自主「写代码 → 被拒 → 修复」链路已完成一次实跑（2027-01-02，23 轮 machine_verify，17 次 REJECT → PASS，CONTRACT INTACT + ACCEPT），见 `docs/experiment-lume-source-loop.md`；`make demo-autonomous-loop` 的网关侧回放结论不变。
- 不引入完整 MCP SDK / OAuth；L2b TEE 未实现。
