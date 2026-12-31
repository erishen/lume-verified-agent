# Contract Freeze — `lume-verified-agent-contracts/1.1.0`

> 冻结日期：2026-12-30（1.1.0 增补 MCP 握手与网关侧证据采集，见 `docs/EXTERNAL-AGENT-INTEGRATION.md` Stage 1–3）。基线清单见 [`contracts/BASELINE.json`](../contracts/BASELINE.json)。
>
> 目的：为**真实外部 Agent 接入**提供可依赖的稳定契约面。冻结的是契约（schema、不变量定义、独立校验器），不是 demo 实现。

## 1. 版本标识

| 标识 | 值 | 说明 |
|---|---|---|
| Baseline | `lume-verified-agent-contracts/1.0.0` | 本仓库契约面的发布版本号 |
| Evidence Contract | `lume-agent-evidence/1.0` | `evidence.contract = { name, version }`；schema 约束 `^[0-9]+\.[0-9]+$` |
| Unified Tool Call Schema | `lume-unified-tool-call/1` | `contracts/tool-call.schema.json` 的 `title`，网关 `tools/list` 回传同一标识 |
| Transport | `jsonrpc-2.0-stdio` | MCP-like 参考传输；非完整 MCP SDK |

## 2. 冻结文件（SHA-256 pin）

`make contract-freeze` 重算下列文件的 sha256 并与 `contracts/BASELINE.json` 比对，任何漂移即 `FREEZE BROKEN`（当前基线 `1.1.0`，`1.0.0` 为 2026-12-29 初版）：

| 文件 | 角色 |
|---|---|
| `contracts/evidence.schema.json` | Evidence 结构契约 |
| `contracts/tool-call.schema.json` | 统一工具调用契约（外部 Agent ↔ Gateway） |
| `contracts/chain-invariants.md` | 语言无关不变量清单 |
| `contracts/verify-contract.py` | 独立契约校验器 |
| `contracts/fuzz-contract.mjs` | 跨栈属性测试（canonical / sha256 / verdict） |

**不在冻结范围内**：`gateway/`、`sandbox/`、`evaluator/`、`replay/`、`redteam/`、`scripts/` 等实现可独立演进，只要产出的 evidence 仍满足 1.x 契约。

## 3. 不变量家族

| 家族 | 覆盖 |
|---|---|
| `EV-1..EV-7` | 事件唯一性、parent 链/DAG、单根、单汇聚、事件哈希、事件顺序、独立 Evaluator 与插件判定 |
| `CH-1..CH-3` | `chain.source_sha256` / `gate_verdict` / `execution_run_id` 绑定 |
| `AG-1..AG-5` | 多 Agent 分支、独立验证、权限隔离、result 汇聚 |
| `PO-1` | 执行前策略授权；未授权 → 拦截且无副作用 |
| `HT-1` | HITL 审批绑定 `run_id + verify event + task_hash + params_hash` |
| `RC-1` | 失败恢复：`retry_of` 链接 + `resume_from` 检查点 |
| `AU-1..AU-7` | 身份认证、CA 链与吊销、列级授权与下推、数据版本绑定、OCSP 与短命证书、ABAC、列级加密 |
| `MC-1` | 外部 Agent / MCP-like Gateway：统一 Schema、provider、`decisions ↔ tool_calls`、DENY 拦截 |
| `RP-1` | 重放环境快照与捕获基线（`CONTRACT INTACT` 仍可 `REPLAY MISMATCH`） |
| `SB-1` | 沙箱环境/路径白名单、资源限额、Secret Isolation |
| `RT-1` | 独立 Red Team 攻击记录完整、统计自洽、0 bypass |
| `TR-1..TR-2` | 可信时间戳签名 + `evidence_sha` 重算、append-only / 只读存储标记 |

## 4. 兼容性规则（1.x）

1. **允许新增可选字段**：不改变已有字段的 `required`、`const`、`enum`、哈希规范化方式，也不放宽任何不变量。
2. **收紧校验必须版本门控**：新校验规则只能在新 baseline 版本启用，避免同一 1.0 evidence 在不同时间得到不同结论。
3. **破坏性变更升 2.0**：重命名/删除必填字段、改变 `events[]` 哈希规范、改变 `contract.version` 主版本，均需升主版本并给出迁移说明。
4. **升版流程**：修改契约文件 → 重算 `contracts/BASELINE.json` 哈希与 baseline 版本 → 跑全量回归（`make contract-freeze`、`make contract`、`make fuzz-contract`、`make demo-mcp`、`make demo-replay`、`make demo-sandbox`、`make demo-redteam`）→ 同步文章/README 口径。不得只改哈希不升版。

## 5. 稳定版本的边界（诚实口径）

- 冻结保证的是**接口与契约稳定性**，不是安全认证：契约通过只说明 `CONTRACT INTACT`（记录一致），不证业务正确性，也不证系统不可攻破。
- 信任等级仍分三档，不可混同：**本地防篡改检测**（sha256 / append-only / `chmod 0444`）＜ **独立存储 + 签名验证**（L2a 签名预言机）＜ **远程可信执行环境证明**（L2b TEE，未实现）。
- 独立 Red Team 的 14/14 blocked 属**可复现攻击回归测试**，覆盖已知攻击路径；不替代模糊测试覆盖的不变量与独立渗透测试。
- **信任域分离尚未完成**：Evidence 的可信度不能只依赖 Evidence 自己声明的可信度。L2a 远端签名预言机是拆分信任域的第一步，但 Policy Engine、Independent Evaluator 与 Replay 目前仍与主执行链同宿主 / 同管理域——逻辑独立 ≠ 安全信任域独立。后续需把关键验证组件拆到独立进程、独立机器甚至独立管理域。
- P3 是 MCP-like JSON-RPC 参考网关，尚未接入真实 Claude Code / Codex 进程；真实外部 Agent 端到端方案见 [`docs/EXTERNAL-AGENT-INTEGRATION.md`](./EXTERNAL-AGENT-INTEGRATION.md)。
