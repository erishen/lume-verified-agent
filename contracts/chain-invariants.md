# Chain invariants（语言无关）

> 契约的第二半（与 `evidence.schema.json` 配对）。这些不变量**语言无关**——
> 任何语言/宿主的 `VerificationAdapter` 产出的 evidence 都必须满足；`verify-contract`
> 只按此清单重算，不信任任何语言实现细节。

## 1. 结构（schema 覆盖）

evidence 顶层必须带 `contract = { name: "lume-agent-evidence", version: "x.y" }`，
并有 `agent`、`events[]`、`chain`。事件 `type` 枚举：`planning | tool_call | codegen |
verify | approval | build | execute | recovery | result`。

## 2. 事件不变量

| id | 不变量 | 规则 | 违反即 |
|---|---|---|---|
| EV-1 | `events.unique` | event_id 全局唯一，sequence 严格单调递增 | 重复/乱序事件 |
| EV-2 | `events.parent` | 线性链：`parent_event_id` 逐一链接（root=null → … → result）；**或** DAG：任一 `parent_event_ids` 引用都存在 | 断链 |
| EV-3 | `events.root` | 线性/DAG 均恰有**一个根**（`planning`，parent 为空） | 多根/无根 |
| EV-4 | `events.merge` | 多 Agent（DAG）时恰有**一个 result 汇聚**（`merged:true`）；线性链恰有**一个 result** | 多汇聚 |
| EV-5 | `events.hash` | 每事件 `input_hash = sha256(data)`、`output_hash = sha256(output)` | 事件被改 |
| EV-6 | `events.order` | 事件序列符合链序：planning 首、result 尾、verify 在 build 前、execute 在 build 后 | 乱序 |

## 3. 链不变量（顶层 chain）

| id | 不变量 | 规则 |
|---|---|---|
| CH-1 | `chain.source` | `chain.source_sha256 == sha256(程序原文)`（契约 `source` 字段） |
| CH-2 | `chain.gate` | `chain.gate_verdict == verify 事件的 verdict`（通过哪道门） |
| CH-3 | `chain.run` | `chain.execution_run_id == agent/run_id`（本次运行绑定） |

## 4. 多 Agent（若存在 `agents[]`）

| id | 不变量 | 规则 |
|---|---|---|
| AG-1 | `agents.present` | 第二 Agent 记录在案（agent_id + policy） |
| AG-2 | `agents.branch` | 该 Agent 有独立 `planning` 分支（从根 fork） |
| AG-3 | `agents.verify` | 该 Agent 独立 `verify`（真实判定） |
| AG-4 | `agents.isolation` | 该 Agent **不继承** execute 权限（其 execute 被拦截 / policy 不含 exec） |
| AG-5 | `agents.merge` | result 为多 parent 汇聚（`parent_event_ids` 含主链 + 复核） |

## 5. 授权 / 审批 / 恢复（若启用）

| id | 不变量 | 规则 |
|---|---|---|
| PO-1 | `enforcement` | `authorized` 由 policy-engine 在执行前判定；未授权 → 拦截（无副作用）+ `denial` |
| HT-1 | `approval` | approval 绑定 `run_id + approves(verify event) + task_hash + params_hash`；重算不一致 → 断链 |
| RC-1 | `recovery` | 原始 execute `failed` + 重试 execute `retry_of` 链接 + `resume_from` 检查点 + 重试 exit 0 |

## 6. 深化机制不变量（认证 / 网关 / 沙箱 / 重放 / 攻防 / 可信根 / 验收）

`verify-contract.py` 实际校验（与实现一致；条件式——存在对应字段才校验）：

| id | 不变量 | 规则 |
|---|---|---|
| AU-1 | 身份认证 | `authentication` 存在时：`verified` 与 `per_tool` 逻辑一致，签名/有效期字段存在 |
| AU-2 | 信任链 | 多级 CA（根 CA → 中间 CA → Agent）：`trust_chain` 多级时逐级校验 |
| AU-3 | 列级授权 | `read_data` 的 capability 列 ⊆ 角色授权列（`role_cols`） |
| AU-4 | 数据版本绑定 | capability 的 `data-ver=<version>@<sha12>` 与数据源一致；数据更新后旧授权失效 |
| AU-5 | OCSP + 短命证书 | 短命标记与证书 payload 一致 |
| AU-6 | ABAC | `abac_context` 存在时：`abac_rule` / `abac_decision` 自洽 |
| AU-7 | 列级加密 | `column_crypto` 存在时：`decrypted_cols` ⊆ 角色授权列 |
| MC-1 | MCP 网关 | 外部 Agent / MCP-like Tool Gateway 接入自洽：统一 Tool Call Schema、授权来自服务端注册表 |
| SB-1 | 沙箱隔离 | 环境/路径白名单 + 资源限制 + 密钥守卫自洽（受限 worker） |
| RP-1 | Evidence Replay | 环境快照完整 + 捕获时 stdout / gate 基线与 evidence 一致；第三方独立环境复核（不同构建）位级一致复现 stdout_sha256 |
| RT-1 | Red Team | 独立 Red Team Evidence：攻击记录完整、outcome 合法、统计自洽、**0 bypass** |
| TR-1 | 可信时间戳 | payload 签名 + `evidence_sha` 重算一致（篡改即断） |
| TR-2 | 可信根存储 | `trustroot` 存在时：append-only 日志标记 + 只读存储标记 + run_id 绑定 |
| EV-7 | 独立 Evaluator | 插件记录完整，verdict 与所有 checks 一致——**链完整 ≠ 任务正确**；验收规格工件（version/source/spec_sha256）自哈希重算，`spec_sha256_ok:false` → 标准不可信一律 reject |

## 7. 诚实边界

- 不变量只证**记录一致**（sha256 重算），不证业务正确性/形式化验证。
- 默认 **tamper-evident**；`LUME_EVIDENCE_KEY` 时加 HMAC（来源认证）；
  Attestation（L2）见 `docs/design-p2.md` §3，为附加字段，不改本清单。
