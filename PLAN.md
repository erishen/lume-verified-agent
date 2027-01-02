# lume-verified-agent — Verified Agent 演示（实现状态）

> 状态：**已实现（reference implementation / demo，非生产）**。本文档是《Verified
> Execution 落地》一文的延伸——把「程序级验证执行链」升级为「**Agent 级可审计执行链**」，
> 并作为《Verified Agent 落地》一文（zh wp_id 132 / en wp_id 133）的可运行配套。
>
> 目标：让一个真正的 Agent 完成一个有实际意义的任务（数据分析脚本），并把
> **planning → tool_calls → codegen → verify → build → execute → evidence**
> 全链路记录成**可审计、可复现、可反查**的证据链。

---

## 1. 一句话

给定一个真实任务（分析一份数据），Agent 规划并生成 `.lume` 分析脚本，脚本过
机器 gate（复用 lume-core 三后端验证门）后执行，全程把「Agent 决策 → 工具调用 →
生成代码 → 验证判定 → 构建产物 → 执行结果」串成一条证据链，经宿主 `/evidence`
（agent 维度）暴露。默认**脚本化回放**（无需 LLM）；`--llm` 走真实 LLM 生成
（LLM 写程序 → gate 验证 → 反例回喂重试）。

## 2. 与上一代的对应（lume-verified-exec → lume-verified-agent）

| 层级 | lume-verified-exec（程序级） | lume-verified-agent（Agent 级） | 复用 / 新建 |
|---|---|---|---|
| **Planning** | —（无） | Agent 的任务分解 / 决策记录（为什么这么做） | **新建** |
| **Tool Calls** | —（无） | 每步工具调用 `{name, provider, permission, authorized, scope, input/output_sha256}` | **新建** |
| **Code Generation** | AI/LLM 生成 `.lume` 程序 | 同上（Agent 生成分析脚本；`--llm` 真实 LLM） | 复用 + 扩展 |
| **Code Verification** | 三后端一致 + fuzz + `//@semantic` | 同上 | **全复用**（gate） |
| **Verified Execution** | 构建清单 + 证据链 + `/evidence` | 同上 + **agent 维度**（model/run_id/完整审计） | 扩展 |
| **Event Evidence** | —（无） | `events[]` 独立事件序列（event_id/parent/sequence/摘要/签名） | **新建** |

> 关键：程序级链条证明「这份产物是被验过的」；Agent 级链条**再加一层**——
> 「这个 Agent 的这次运行，为什么生成这份代码、用了什么输入/工具、产出什么结果、
> 能不能完整复现和审计」。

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
&& evidence.agent.agent_id   == recorded identity      （Agent 身份）
&& evidence.tool_calls[].authorized == true            （授权）
&& evidence.tool_calls[].input_sha256  == recompute(input)
&& evidence.tool_calls[].output_sha256 == recompute(output)
&& evidence.data_source.sha256 == sha256(data source)  （数据源指纹）
&& evidence.events[i].input_hash  == recompute(data)   （事件级：输入摘要）
&& evidence.events[i].output_hash == recompute(output) （事件级：输出摘要）
&& events[i].event_id unique && sequence monotonic && parent links
&& (evidence.signature == null || verify(evidence.signature))  （可选签名）
```

任何一环被改（agent 决策、程序、清单、gate 判定、工具调用、事件、执行输出），
`verify-chain` 重算即断链。

## 4. 数据流

```
┌───────────────────────────────────────────────────────────────┐
│ ① Agent（LLM 或脚本回放）                                        │
│    任务：分析 data/sample.lume → planning 决策 → 生成 analyze.lume │
│    tool_calls: read(data) · validate(data) · generate(program)  │
└───────────────┬───────────────────────────────────────────────┘
                │ analyze.lume + agent-plan.json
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
│    执行 analyze.lume（读 data/sample.lume）→ 输出报告             │
└───────────────┬───────────────────────────────────────────────┘
                │ evidence/<run_id>.json（Agent 级审计记录）
┌───────────────▼───────────────────────────────────────────────┐
│ ⑤ Agent Evidence（/evidence 扩展）                              │
│    agent.run_id · planning · tool_calls · codegen · verify ·    │
│    build · execute · output · events[]（事件级）· dag（可选 DAG 视图）│
└───────────────────────────────────────────────────────────────┘
```

## 5. 已实现能力

| 能力 | 实现 | 位置 |
|---|---|---|
| Agent 身份 + 来源认证 | `agent.identity`（agent_id/host/runner/policy/authorized_by） | `scripts/agent-run.sh` → `run-verified.sh` |
| 工具调用认证 | `tool_calls[]` 带 `provider/version/permission/authorized/scope/input_sha256/output_sha256` | 同上 |
| 数据源指纹 | `data_source`（sha256 + version） | 同上 |
| 事件级 Evidence | `evidence.events[]`（schema `lume-agent-evidence/3`）——event_id 唯一 / parent_event_id / sequence 单调 / input+output_hash / timestamp / 事件级签名 | `run-verified.sh` |
| 可选 HMAC 签名 | `LUME_EVIDENCE_KEY` → 整体 + 每事件 HMAC-SHA256 | `run-verified.sh` + `verify-chain.sh` |
| 事件 DAG 视图 | `LUME_EVENT_DAG=1` → `evidence.dag`（多 Agent 协作 + 人工审批 + 失败恢复 + 汇聚，synthetic 锚定真实链） | `run-verified.sh` |
| 真实 LLM 生成 | `scripts/llm-generate.sh`：LLM 写程序 → gate 验证 → 反例回喂重试（默认 3 次）；产物 `build/llm-generated.lume` | `scripts/llm-generate.sh` |
| 执行前授权（Policy Enforcement） | `scripts/policy-engine.sh`：`Policy Decision → Enforcement → Evidence`——每个工具调用执行前由 policy 判定，未授权则**拦截**（不执行，无副作用）+ evidence 记录 denial；`make demo-unauthorized` / Web「未授权拦截」场景 | `scripts/policy-engine.sh` + `agent-run.sh` |
| 人工审批（HITL 绑定） | `LUME_APPROVAL_REQUIRED=1` → 真实 approval 事件绑定 `run_id + event_id + input_hash`（approves/task_hash/params_hash）；`LUME_APPROVAL_TAMPER=1` 演示审批后参数替换 → `appr.params` 断链；`make demo-approval` / `demo-approval-tamper` | `run-verified.sh` + `verify-chain.sh` |
| 失败恢复（真实重试 + 检查点） | `LUME_RETRY_DEMO=1` → execute#1 failed → recovery（retry_of + resume_from 检查点=build）→ execute#2 重试成功 → result intact-after-recovery；verify-chain 校验原始/重试区分 + 检查点 + 恢复成功；`make demo-retry` | `run-verified.sh` + `verify-chain.sh` |
| 多 Agent 协作（真实） | `LUME_MULTI_AGENT=1` → Agent A 主链 + Agent B 独立复核（真实 gate）+ 权限隔离（allow-verify-only 不继承 execute）+ result 多 parent 汇聚；`evidence.dag.synthetic=false`（真实事件 DAG）；verify-chain 校验根/汇聚/隔离；`make demo-multi` | `run-verified.sh` + `verify-chain.sh` |
| 跨语言契约（P2） | `contracts/evidence.schema.json` + `contracts/chain-invariants.md`（语言无关契约）+ `contracts/verify-contract.py`（独立重算校验器）+ `contracts/fuzz-contract.mjs`（**属性测试**：随机程序（多非法形态）fuzz 三参考栈，canonical/source_sha256/gate_verdict 三栈字节一致 + 契约全绿 + attestation 抽样（附加字段）契约仍 INTACT）+ `adapters/js/reference-adapter.mjs`（Node/JS）+ `adapters/ts/reference-adapter.mts`（TypeScript）+ `adapters/rust/`（Rust，均**非 lume-core 栈**）+ `adapters/host/host-adapter.mjs`（**宿主 Agent 真实接入**：真实工具读文件/写程序/执行 → 真实 tool_calls（host-agent/host-tools）→ 契约一致 evidence，`make host-demo`）；lume 栈 evidence 带 `contract`+`source`（可独立重算）；`make contract` 验证 **JS / TS / Rust / lume 四栈**产出**同一契约**、契约校验器全绿、篡改断契约；`make fuzz-contract` 属性测试全绿 | `contracts/` + `adapters/js/` + `adapters/ts/` + `adapters/rust/` + `adapters/host/` |
| Attestation（L2 签名预言机） | `LUME_ATTESTATION=1` → `attestation/keygen.mjs`（Ed25519 keypair，私钥 chmod 600）+ `attestation/signing-oracle.mjs`（**本地独立进程**持私钥，对 evidence canonical Ed25519 签名，附加 `evidence.attestation`）+ `attestation/signing-oracle-server.mjs`（**远端 HTTP 签名服务**，私钥只在服务端进程/文件，`POST /sign` + `GET /pubkey`）+ `attestation/oracle-client.mjs`（HTTP 客户端，只 POST evidence 收签名，**从不接触私钥**）+ `attestation/verify-attestation.mjs`（外部公钥独立验证 + 重算 signed_payload_sha）；篡改 → 断；`make demo-attest`（本地进程）/ `make demo-attest-remote`（远端 HTTP） | `attestation/` + `run-verified.sh` |
| 独立 Evaluator（任务交付可验证） | `evaluator/acceptance-criteria.json`（**预定义验收标准**，独立于 Agent 决策）+ `evaluator/evaluate.mjs`（**独立 Evaluator**：不信任 Agent 判断，独立解析 output.stdout 指标对照验收标准，产出 `evidence.evaluation`（附加字段，`evaluator: independent-evaluator`）；`LUME_EVALUATE=1` 自动接入；第三方可重跑 evaluator 对比 verdict）+ `data/wrong-sample.lume` + `programs/analyze-wrong.lume`（**反例**：错误数据源 → 链条 INTACT + evaluator REJECT，完整 Evidence ≠ 正确 Agent）；`make demo-eval` / `make demo-eval-wrong-source` | `evaluator/` + `data/` + `programs/` |
| 数据输入边界（原生 CSV/JSON） | `scripts/ingest-data.mjs`（读**原生 CSV/JSON** → **Schema 自动识别**（string/int/float）→ 归一化 lume 平行数组模块（`data/generated/<name>.lume`，浮点统一带小数点保证三后端一致）→ **独立聚合**（`manifest.aggregates`：rows/total_units/mean_price）→ **内容寻址版本快照**（`data/versions/<name>-<v>/`，`version=sha256(source+schema)`，改源 → version 变 → 旧快照保留））+ `data/raw/sales.csv` + `data/raw/orders.json`（真实业务数据）+ `programs/analyze-external.lume`（import 生成模块）+ `programs/analyze-external-wrong.lume`（**反例**：错误数据源 orders → 链条 INTACT + evaluator REJECT，版本指纹可追溯）+ `evaluator/acceptance-external.json`（外部验收标准）；`make ingest-data` / `demo-external` / `demo-external-wrong-source` / `demo-external-version` | `scripts/` + `data/raw/` + `programs/` + `evaluator/` |
| Agent 身份认证（Authentication 层） | `auth/agent-auth.mjs`（**身份密钥** Ed25519 keygen + **短期执行凭证** issue（签名 {agent_id, task, capabilities[], issued_at, expires_at, nonce}）+ **verify**（公钥验签 + 未过期 + capability 覆盖 scope））+ `auth/agent-auth-bind.mjs`（从 plan 派生 tool-level capability（`<permission>:<scope>`）→ 签发凭证 → 逐工具验证 → `build/auth-binding.json` → `evidence.agent.authentication`（`verified`/`signature_valid`/`not_expired`/`per_tool[]`/`public_key`）；`LUME_AUTH_TTL` 默认 300s；**反例** `LUME_AUTH_TTL=-1`（凭证过期 → 工具未认证，第三方重跑 bind 可见）；`make demo-auth` / `demo-auth-expired` | `auth/` + `agent-run.sh` + `run-verified.sh` + `contracts/verify-contract.py` |
| 可信根强化（append-only + 只读存储 + 时间戳 + 密钥轮换） | `trustroot/append-log.mjs`（**append-only 哈希链事件日志**：`{seq, prev_hash, payload, hash}`，只追加不覆盖；verify 重算链，篡改任一条 → 断）+ `trustroot/evidence-store.mjs`（**外部只读 Evidence 存储**：写一次拒绝覆盖 + chmod 0444；verify 重算 sha256 + 只读位）+ `trustroot/trusted-ts.mjs`（**可信时间戳**：独立进程持 TS 密钥签 {evidence_sha, timestamp} → `evidence.trusted_timestamp`，Agent 无法伪造）+ `trustroot/keyring.mjs`（**密钥轮换/撤销**：`store/keys.json` 登记 active/rotated/revoked；rotate 生成新密钥标旧 rotated，revoke 标 revoked；verify 只认 active——rotated/revoked 签名不再受信）；`LUME_TRUSTROOT=1` / `LUME_TRUSTED_TS=1` 接入；`make demo-trustroot` / `demo-trustroot-tamper` / `demo-key-rotate` | `trustroot/` + `run-verified.sh` + `contracts/verify-contract.py` |
| 身份认证深化（外部 CA + 密钥守卫） | `auth/ca.mjs`（**外部 CA 签发身份证书**：CA 根密钥对（`build/ca.key` chmod 600）→ 对 Agent 身份公钥签 {serial, issuer, agent_id, public_key, issued_at, expires_at} → `build/agent-cert.json`；`verify-cert` 用 CA 根验签——信任链 **CA → Agent**，第三方先信 CA 根再信 Agent 公钥）+ `auth/guard.mjs`（**身份密钥守卫**：身份私钥只在守卫进程读取（`build/agent.key` chmod 600），签名委托守卫执行，私钥不进入 agent-run/执行环境）+ `agent-auth-bind.mjs` 改造（守卫签名 + CA 证书链 → `evidence.agent.authentication` 增 `trust_chain`/`certificate`/`ca_public_key`/`cert_valid`）+ `verify-contract.py` AU-2（证书链自洽：cert_valid 与 certificate 一致、证书公钥 == 凭证验证公钥）；**反例** `demo-ca-tamper`（篡改证书换公钥 → CA 签名不匹配 → 身份不可冒用）；`make demo-ca` / `demo-ca-tamper` | `auth/` + `scripts/` + `contracts/verify-contract.py` |
| 授权深化（capability 细粒度到数据行/列） | `scripts/policy-engine.sh` 扩展（`decide ... <data_range> <data_max_rows>`：read_data 时**按数据范围实际判定**——请求区间合法 + 落在数据源行数内，越界 → `DENY:data range ... exceeds allowed rows`）+ `agent-run.sh`（plan read_data input 加 `rows[0:N]:cols[...]` 请求范围，policy 判定传 data_range/max_rows；`LUME_READ_OVERSCOPE=1` 反例请求 rows[0:15] 超出 5 行）+ `agent-auth-bind.mjs`（capability 派生为 `read:data/sample.lume:rows[0:5]:cols[...]`（`permission:scope:rows:cols`），per_tool 增 `scope_detail`，越界 → capability 不覆盖）；**反例** `demo-capability-overscope`（请求超范围 → policy DENY + capability 不覆盖 → 执行前拦截无副作用）；`make demo-capability` / `demo-capability-overscope` | `scripts/` + `auth/` |
| 授权深化 2（列级权限 + 行级过滤下推） | `scripts/policy-engine.sh` 扩展（`decide ... <data_range> <data_max_rows> <allowed_cols>`：请求列 ⊆ 角色授权列，未授权列 → `DENY:cols[...] not allowed (sensitive column requested)`）+ `agent-run.sh`（plan.agent 增 `role` / `role_cols`：角色权限矩阵 `PUBLIC_COLS=[PRODUCTS,CATEGORIES]` vs `SENSITIVE_COLS=[PRICES,UNITS]`（仅 analyst 可读），`LUME_AGENT_ROLE=viewer` / `LUME_READ_SENSITIVE=1` 反例）+ `agent-auth-bind.mjs`（capability 用角色授权列派生、请求列 ⊆ role_cols 判定）+ `run-verified.sh`（`read_data` 的 `output.projection` 记录数据层裁剪 rows/cols，未授权行列不进计算）+ `verify-contract.py` AU-3（capability cols == role_cols、projection 下推自洽、policy DENY → capability 不覆盖）；**反例** `demo-column-sensitive`（viewer 请求 PRICES → DENY + 不覆盖 → 执行前拦截）；`make demo-column` / `demo-column-sensitive` | `scripts/` + `auth/` + `contracts/verify-contract.py` | `auth/ca.mjs` 扩展（`keygen-int`（中间 CA 密钥对）+ `issue-ca`（根 CA 签发中间 CA 证书）+ `verify-chain`（根 → 中间 → Agent 多级验证，每级验签 + 过期 + **CRL 检查**）+ `revoke`（吊销证书写 `store/crl.json`）+ `verify-cert` 加 CRL 检查）+ `agent-auth-bind.mjs`（多级链：根 keygen → issue-ca → issue → verify-chain；`evidence.agent.authentication` 增 `trust_chain="ca-root->ca-int->agent"`/`intermediate_certificate`/`ca_root_public_key`）+ `verify-contract.py` AU-2 多级自洽（中间证书由根签发 + is_ca + 中间公钥 == Agent 证书签发者公钥）；**反例** `demo-ca-revoke`（吊销 → verify-chain/verify-cert REVOKED，全生命周期可追溯）；`make demo-ca-chain` / `demo-ca-revoke` | `auth/` + `scripts/` + `contracts/verify-contract.py` |
| 授权深化 3（范围与数据版本绑定） | `scripts/policy-engine.sh` 扩展（`decide ... <auth_data_binding> <current_data_binding>`：授权快照 != 当前数据源 → `DENY:data version drift ...`）+ `scripts/agent-run.sh`（plan 增 `authorized_data_source`（能力绑定快照）与 `data_source`（当前数据源），`LUME_DATA_DRIFT=1` 反例模拟授权后数据更新 v1→v2）+ `auth/agent-auth-bind.mjs`（capability 加 `data-ver=<version>@<sha256[:12]>`，版本漂移 → 不覆盖；binding 增 `data_binding`/`current_data_binding`/`version_drift`）+ `scripts/run-verified.sh`（`output.projection` 携带同一绑定，evidence 记录 `authorized_data_source`）+ `verify-contract.py` AU-4（capability 绑定 == authorized_data_source、projection 绑定一致、漂移 → policy DENY + capability 不覆盖）；**反例** `demo-data-version-drift`（v1→v2 → DENY:data version drift + 不覆盖 → 执行前拦截，须重新授权）；`make demo-data-version` / `demo-data-version-drift` | `scripts/` + `auth/` + `contracts/verify-contract.py` |
| 授权深化 4（动态属性策略 ABAC） | `policies/abac.json`（外置属性策略：`columns` 列敏感度映射 + `rules` 主体/资源/环境三维规则 + `default_effect=deny`）+ `auth/abac.mjs`（决策引擎：deny-overrides + default-deny；`ALLOW:<rule_id>` / `DENY:abac <reason>`）+ `scripts/agent-run.sh`（构造 `build/abac-context.json`：subject(role/agent_id) + resource(列敏感度/数据版本/rows) + environment(now/task，`LUME_ABAC_TIME` / `LUME_ABAC_TASK` 可注入反例属性)，与静态 policy 合并判定）+ `auth/agent-auth-bind.mjs` / `run-verified.sh`（ABAC DENY → capability 不覆盖；evidence 记录 `abac_context`/`abac_rule`/`abac_decision`）+ `verify-contract.py` AU-6 绑定自洽；**反例** `demo-abac-deny`（时间窗过期 / 任务上下文不匹配 → `DENY:abac` + 不覆盖 → 执行前拦截）；`make demo-abac` / `demo-abac-deny` | `policies/` + `auth/` + `scripts/` + `contracts/verify-contract.py` |
| 授权深化 5（列级加密 + 解密授权） | `auth/col-crypto.mjs`（列级 AES-256-GCM 密钥守卫：`keygen` 每列独立密钥 `store/col-keys/<COL>.key` chmod 600；`seal` 敏感列 PRICES/UNITS 密文列 + PUBLIC 明文；`grant` 从已验证 read_data capability 派生列级解密授权；`unwrap` 只解密授权列、其余保持密文）+ `scripts/agent-run.sh`（`LUME_COL_ENCRYPT=1` 解析样例→seal→grant→unwrap）+ `run-verified.sh` （evidence 记录 `column_crypto`）+ `verify-contract.py` AU-7（decrypted_cols ⊆ role_cols、与 sealed_cols 不交、覆盖全部敏感列、policy DENY → 无解密）；**反例** `demo-col-crypto-deny`（viewer 请求敏感列 → policy DENY + 无解密钥 → 密文不可读）；`make demo-col-crypto` / `demo-col-crypto-deny` | `auth/` + `scripts/` + `contracts/verify-contract.py` |
| P3 真实外部 Agent 接入（MCP-like Tool Gateway） | `contracts/tool-call.schema.json`（统一 Tool Call Schema：JSON-RPC 2.0 `tools/list`/`tools/call` + 主体/工具/策略/数据绑定字段）+ `gateway/mcp-tool-gateway.mjs`（stdio JSON-RPC 网关：Schema 校验 → 复用 `policy-engine.sh` 执行前授权 → 受限工具宿主真实读/写/校验/执行；DENY 拦截无副作用；会话 JSONL 记录 input_sha256/output_sha256/decision）+ `gateway/external-agent.mjs`（非 Lume 栈 Agent 驱动 `stack=claude-code-like`，经 stdio MCP-like 协议完成 4 工具调用并导出契约一致 evidence）+ `verify-contract.py` MC-1（统一 Schema/网关 provider/decisions ↔ tool_calls/DENY 拦截自洽）；**反例** `demo-mcp-deny`（外部 Agent 请求执行未验证程序 → 网关 DENY + intercepted → 同一契约 INTACT）；`make demo-mcp` / `demo-mcp-deny` | `gateway/` + `contracts/` |
| P5 Evidence Replay + 环境快照 | `replay/env-snapshot.mjs`（OS/架构/Node/Python 版本 + `lume-core` 二进制 sha256 + 数据源/程序 sha256，`LUME_REPLAY_SNAPSHOT=1` 写入 `evidence.replay.environment_snapshot`）+ `run-verified.sh`（记录 `captured_stdout_sha256` / `gate_verdict` 基线）+ `replay/replay-evidence.mjs`（独立重放 CLI：从 evidence 取源码重跑 `lume-core` + `gate.sh`，逐字节比对 stdout/gate/source + 环境指纹，输出 REPLAY OK / REPLAY MISMATCH / ENV DRIFT）+ `verify-contract.py` RP-1；**反例** `demo-replay-mismatch`（CONTRACT INTACT 但 REPLAY MISMATCH，Verification ≠ Replay）/ `demo-replay-env-drift`（ENV DRIFT）；`make demo-replay` | `replay/` + `scripts/` + `contracts/verify-contract.py` |
| P4 沙箱隔离 + Secret Isolation | `sandbox/sandbox-worker.mjs`（四道边界：环境白名单 PATH/LANG 清除宿主 *KEY/*TOKEN/*SECRET；路径白名单 data/programs/build 拒绝 .. 逃逸；`RLIMIT_CPU`/`RLIMIT_FSIZE` + 墙钟超时 + 输出上限；Secret Isolation）+ `sandbox/secret-guard.mjs`（明文密钥只在守卫进程/store 读取，Worker 只收一次性 opaque capability token）+ `docker/Dockerfile.sandbox` / `docker/sandbox-run.sh`（生产容器配置：非 root/只读根/无网络/cap-drop ALL/资源限额）+ `verify-contract.py` SB-1；**反例** `demo-sandbox-deny`（路径逃逸 / CPU 超限 → SANDBOX DENY，无副作用）；`make demo-sandbox` / `demo-sandbox-deny` | `sandbox/` + `docker/` + `contracts/verify-contract.py` |
| 外部验证（独立 Red Team Agent） | `redteam/red-team-agent.mjs`（独立攻击驱动，不复用主 Agent 策略；枚举并**真实执行** 14 条攻击路径：policy 越权 / Evidence 篡改 / Sandbox 逃逸与 Secret 窃取 / ABAC 绕过 / 数据版本漂移 / CA 证书伪造与 OCSP 吊销绕过；逐条调用真实防御组件按退出码判定 blocked\|bypass；攻击过程写入独立 Evidence 的 `redteam` 字段）+ `verify-contract.py` RT-1（攻击记录完整/统计自洽/0 bypass）+ `make demo-redteam` + CI 步骤 | `redteam/` + `contracts/verify-contract.py` |
| 独立 Evaluator 插件体系 | `evaluator/evaluate-plugins.mjs`（依赖注入运行器：`ctx={evidence,criteria,config,parseMetric,readData}`，动态加载插件并聚合 checks，写 `evidence.evaluation_plugins`）+ `evaluator/acceptance-plugins.json` + `evaluator/plugins/`（`numeric-metrics` 数值指标 eq/range/gt/lt；`domain-rules` 业务约束 + 类别聚合一致性独立重算；`oracle-diff` **独立数据源 + 独立实现**重算 rows/total_units/mean_price 比对，`LUME_EVAL_ORACLE_DATA` 可注入）+ `verify-contract.py` EV-7；**反例** `demo-eval-plugins-reject`（领域规则违反 / 预言机数据源不符 → REJECT）；`make demo-eval-plugins` | `evaluator/` + `contracts/verify-contract.py` |
| 身份认证深化 2（多级 CA + 证书吊销） | `auth/ca.mjs` 扩展（`keygen-int`（中间 CA 密钥对）+ `issue-ca`（根 CA 签发中间 CA 证书）+ `verify-chain`（根 → 中间 → Agent 多级验证，每级验签 + 过期 + **CRL 检查**）+ `revoke`（吊销证书写 `store/crl.json`）+ `verify-cert` 加 CRL 检查）+ `agent-auth-bind.mjs`（多级链：根 keygen → issue-ca → issue → verify-chain；`evidence.agent.authentication` 增 `trust_chain="ca-root->ca-int->agent"`/`intermediate_certificate`/`ca_root_public_key`）+ `verify-contract.py` AU-2 多级自洽（中间证书由根签发 + is_ca + 中间公钥 == Agent 证书签发者公钥）；**反例** `demo-ca-revoke`（吊销 → verify-chain/verify-cert REVOKED，全生命周期可追溯）；`make demo-ca-chain` / `demo-ca-revoke` | `auth/` + `scripts/` + `contracts/verify-contract.py` |
| 身份认证深化 3（OCSP 在线状态 + 短命证书） | `auth/ocsp.mjs`（HTTP 在线状态服务 `serve` + 客户端 `query` + 自包含 `check`（临时 HTTP 服务，异步 spawn 保证事件循环响应）+ `status`；状态源 `store/ocsp-status.json`）+ `auth/ca.mjs`（`issue --short-lived` 短命标记；`verify-cert`/`verify-chain --ocsp <url>` 在线状态检查，**fail-closed**；`revoke` 同步写 CRL + OCSP 状态源）+ `agent-auth-bind.mjs`（短命证书默认 300s `LUME_CERT_TTL` 可调，过期自动续签新 serial、身份公钥不变；binding 增 `ocsp_url`/`cert_short_lived`/`cert_remaining_secs`）+ `run-verified.sh` 透传 + `verify-contract.py` AU-5；**反例** `demo-ocsp-revoke`（吊销 → OCSP 在线 REVOKED → chain INVALID）；`make demo-ocsp` / `demo-ocsp-revoke` / `demo-short-cert` | `auth/` + `scripts/` + `contracts/verify-contract.py` |
| Web 交互演示 | `server/demo_server.py` + `server/index.html`：7 阶段实时流水线 + 事件时间线 + 多 Agent DAG SVG | `server/` |
| 三验收场景 | must-pass（CHAIN INTACT）/ must-reject + counter-example / 篡改检测（源码/摘要/事件） | `programs/` + `verify-chain.sh` |
| CI | demo workflow：全链 + 签名 + must-reject + 篡改 + 真实 LLM（mock 端点）+ DAG | `.github/workflows/demo.yml` |

## 6. 验收场景

1. **agent 全链完整**：`make demo` 跑通 planning→tool_calls→codegen→gate→
   build→execute→evidence→verify-chain，`CHAIN INTACT`，/evidence 含 agent 维度。
2. **must-reject + 回喂**：Agent 生成一个语义悬空脚本 → gate 拒 →
   counter-example 落盘供回喂（`make demo-reject`）。
3. **篡改检测**：改 agent 决策 / 程序 / 清单 / 事件任一环 → verify-chain 断链并指出断点
   （`make demo-tamper`）。
4. **真实 LLM**：`make demo-llm` 走真实 LLM 生成（需 `LLM_API_KEY` + OpenAI 兼容端点）；
   CI 用 mock 端点覆盖。
5. **多 Agent DAG**：`make demo-dag` 生成 `evidence.dag`（协作 + 审批 + 恢复 + 汇聚），
   verify-chain 校验结构。
6. **诚实标注**：明确写出「固定语料差分一致 + 静态结构核对，**不是**业务正确性证明；
   sha256 重算非签名；reproducible 限定为链条记录的确定性部分」。

## 7. 已发布

- 文章《[Verified Agent 落地](https://erishen.cn/lume-verified-agent/)》
  （zh wp_id 132）+ [en](https://erishen.cn/lume-verified-agent-en/)（wp_id 133）。
- 公开仓 [`erishen/lume-verified-agent`](https://github.com/erishen/lume-verified-agent)
  （README zh/en + 本文档同步）。

## 8. 设计能力 / 待定决策（明确标注为「设计」而非「已实现」）

- **A. Policy Enforcement（执行前授权）**：**已实现**（见 §5）——`authorized` 由
  policy-engine 在执行前实际判定，未授权拦截（无副作用）+ denial 记录。待进一步：
  **策略版本化**、denial 审计策略审计日志、数据范围策略**与数据版本联动**（capability
  按 data_source.version 绑定）。
- **A8. 授权深化（capability 细粒度到数据行/列）**：**已实现**（见 §5）——read_data
  capability 细化为数据范围级（`read:data/sample.lume:rows[0:5]:cols[...]`，
  `permission:scope:rows:cols`），policy-engine 按数据范围实际判定（请求区间合法 +
  落在数据源行数内，越界 → DENY），per_tool 增 `scope_detail`；`make demo-capability` /
  `demo-capability-overscope`（请求 rows[0:15] 超出 5 行 → DENY + capability 不覆盖 →
  执行前拦截）。
- **A10. 授权深化 2（列级权限 + 行级过滤下推）**：**已实现**（见 §5）——按列敏感度分权
  （角色权限矩阵：`PUBLIC_COLS=[PRODUCTS,CATEGORIES]` 所有人可读，
  `SENSITIVE_COLS=[PRICES,UNITS]` 仅 `analyst` 可读），capability 用角色授权列派生；
  policy-engine 判定请求列 ⊆ 授权列（`decide ... <allowed_cols>`）；数据层按授权范围
  **实际裁剪**（`read_data` 的 `output.projection`：rows 切片 + cols 投影，未授权行列不进计算，
  `pushed_down: true`）；`verify-contract.py` AU-3 列级自洽；`make demo-column` /
  `demo-column-sensitive`（viewer 请求敏感列 PRICES → policy DENY + capability 不覆盖 →
  执行前拦截，最小权限）。待进一步：**动态策略/ABAC**、**列级加密**。
- **A11. 授权深化 3（范围与数据版本绑定）**：**已实现**（见 §5）——capability 绑定签发时的
  数据快照 `data-ver=<version>@<sha256[:12]>`，行/列范围只对这一快照有效；plan 区分
  `authorized_data_source`（授权绑定快照）与 `data_source`（当前执行数据源），
  `output.projection` 携带同一绑定，`verify-contract.py` AU-4 校验绑定自洽；
  `make demo-data-version` / `demo-data-version-drift`（`LUME_DATA_DRIFT=1` 模拟授权后
  数据源 v1→v2 更新 → `DENY:data version drift` + capability 不覆盖 → 执行前拦截，
  须对新快照重新授权/重签凭证）。待进一步：**真实数据版本服务/快照索引**、**短命授权与续签**。
- **A13. 授权深化 4（动态属性策略 ABAC）**：**已实现**（见 §5）——策略外置
  `policies/abac.json`（列敏感度映射 + subject/resource/environment 三维规则，
  deny-overrides + default-deny），`auth/abac.mjs` 运行时决策并与静态 policy 合并
  （都 ALLOW 才执行）；evidence 记录 `abac_context`/`abac_rule`/`abac_decision`，
  契约 AU-6 校验绑定自洽；`make demo-abac`（analyst-data-analysis / viewer-public-only
  动态属性命中）/ `demo-abac-deny`（`LUME_ABAC_TIME` 时间窗过期 /
  `LUME_ABAC_TASK` 未授权任务 → `DENY:abac` + capability 不覆盖 → 执行前拦截）。
  待进一步：**策略热加载/版本管理**、**OPA/Rego 标准策略引擎接入**。
- **A14. 授权深化 5（列级加密 + 解密授权）**：**已实现**（见 §5）——敏感列 `PRICES`/`UNITS`
  以 AES-256-GCM 密文列保存，每列独立密钥（`store/col-keys/<COL>.key` chmod 600，仅
  `auth/col-crypto.mjs` 密钥守卫进程读取，不进入执行环境）；解密授权从**已验证的
  read_data capability** 派生（`grant`），`unwrap` 只解密授权列、其余保持密文；
  evidence 记录 `column_crypto`，契约 AU-7 自洽；`make demo-col-crypto`（analyst 解密
  PRICES/UNITS；viewer 无授权 → 两列保持密文）/ `demo-col-crypto-deny`（viewer 请求敏感列 →
  policy DENY + 无解密钥 → 纵深防御）。待进一步：**密钥轮换/托管 KMS**、**信封加密**、**客户端侧加密**。
- **A15. P3 真实外部 Agent 接入（MCP-like Tool Gateway）**：**已实现**（见 §5）——统一
  Tool Call Schema（`contracts/tool-call.schema.json`）+ `gateway/mcp-tool-gateway.mjs`
  （JSON-RPC 2.0 over stdio：`tools/list` / `tools/call`，Schema 校验 → 复用
  `policy-engine.sh` 执行前授权 → 受限工具宿主真实执行；DENY 拦截无副作用；会话 JSONL）
  + `gateway/external-agent.mjs`（非 Lume 栈 Agent 驱动 `claude-code-like`，导出契约一致
  evidence，`runtime.kind=mcp-gateway`）+ `verify-contract.py` MC-1 校验；
  `make demo-mcp` / `demo-mcp-deny`（未验证程序 → 网关 DENY intercepted，契约仍 INTACT）。
  **诚实口径**：MCP-like 参考网关，非完整 MCP SDK/生产网关；尚未接入真实 Claude Code /
  Codex 进程；容器/WASI 沙箱与 Secret Isolation 属后续 P4。
  待进一步：**真实 MCP SDK / Claude Code / Codex Tool Adapter**、**P6 生产级审计平台**。
- **A16. P5 Evidence Replay + 环境快照**：**已实现**（见 §5）——`replay/env-snapshot.mjs`
  采集 OS/架构/Node/Python 版本、`lume-core` 二进制 sha256、数据源/程序 sha256 到
  `evidence.replay.environment_snapshot`（`LUME_REPLAY_SNAPSHOT=1`）；
  `replay/replay-evidence.mjs` 独立重放 CLI 从 evidence 取源码重跑 `lume-core` + `gate.sh`，
  逐字节比对 stdout/gate/source + 环境指纹（REPLAY OK / REPLAY MISMATCH / ENV DRIFT）；
  `verify-contract.py` RP-1 校验快照与基线自洽；`make demo-replay` /
  `demo-replay-mismatch`（CONTRACT INTACT 但 REPLAY MISMATCH，证明 Verification ≠ Replay）/
  `demo-replay-env-drift`（ENV DRIFT）。
  **诚实口径**：同环境同输入受控参考重放，不保证跨机器/跨版本位级一致，不证明业务正确性；
  完整容器镜像/依赖封闭快照属后续。待进一步：**外部 API 响应快照**。
- **A17. P4 沙箱隔离 + Secret Isolation**：**已实现**（见 §5）——`sandbox/sandbox-worker.mjs`
  受限 Worker 四道边界（环境白名单 PATH/LANG 清除宿主 *KEY/*TOKEN/*SECRET；路径白名单
  data/programs/build 拒绝 .. 逃逸；`RLIMIT_CPU`/`RLIMIT_FSIZE` + 墙钟超时 + 输出上限；
  Secret Isolation）+ `sandbox/secret-guard.mjs`（明文密钥只在守卫进程/store，Worker 只持
  一次性 opaque capability token）+ `docker/Dockerfile.sandbox` / `docker/sandbox-run.sh`
  （生产容器配置：非 root/只读根/无网络/cap-drop ALL/资源限额）+ `verify-contract.py` SB-1；
  `make demo-sandbox`（ALLOW + 0 宿主密钥泄露）/ `demo-sandbox-deny`（路径逃逸 / CPU 超限 →
  SANDBOX DENY，无副作用）。
  **诚实口径**：CI 走无需 Docker daemon 的原生受限 Worker（参考隔离，非内核级强隔离）；
  Docker/WASI 配置为生产路径参考，未在 CI 执行容器；无硬件 TEE（L2b）不实现。
- **A18. 外部验证（独立 Red Team Agent）**：**已实现**（见 §5）——`redteam/red-team-agent.mjs`
  独立枚举并**真实执行** 14 条攻击路径（policy 越权 / Evidence 篡改 / Sandbox 逃逸与
  Secret 窃取 / ABAC 绕过 / 数据版本漂移 / CA 证书伪造与 OCSP 吊销绕过），逐条调用真实防御
  组件按退出码判定 `blocked|bypass`，攻击过程写入独立 Evidence `redteam` 字段，
  `verify-contract.py` RT-1 校验统计自洽且 0 bypass；`make demo-redteam`（14/14 blocked,
  0 bypassed）+ CI 步骤。**诚实口径**：脚本化可复现攻击驱动（覆盖已知攻击面），非自主
  发现未知 0-day 的 LLM Red Team Agent，不替代真实渗透测试。
- **A19. 独立 Evaluator 插件体系**：**已实现**（见 §5）——`evaluator/evaluate-plugins.mjs`
  依赖注入运行器 + `evaluator/acceptance-plugins.json` + 四个插件（`data-shape`
  数据形态/完整性；`numeric-metrics` 数值指标；`domain-rules` 业务约束 + 类别聚合一致性
  独立重算；`oracle-diff` 独立数据源 + 独立实现重算比对，`LUME_EVAL_ORACLE_DATA` 可注入），
  结果写 `evidence.evaluation_plugins`，`verify-contract.py` EV-7 自洽；
  `make demo-eval-plugins`（4 插件 14/14 checks, accept）/
  `demo-eval-plugins-reject`（领域规则违反 / 预言机数据源不符 → reject）。
  **诚实口径**：插件表达可形式化领域规则与独立预言机；复杂业务决策仍需更丰富规则/数据/
  测试预言机，不替代人工验收。
- **A5. Agent 身份认证（Authentication 层）**：**已实现**（见 §5）——身份密钥（Ed25519，
  私钥 chmod 600）+ **短期执行凭证**（签名 {agent_id, task, capabilities[], issued_at,
  expires_at, nonce}，`LUME_AUTH_TTL` 默认 300s）+ **tool-level capability**（`<permission>:<scope>`），
  逐工具验证「签名有效 + 未过期 + capability 覆盖 scope」→ `evidence.agent.authentication`；
  `make demo-auth` / `demo-auth-expired`（凭证过期 → 工具未认证）。待进一步：**身份密钥与运行
  环境隔离**（密钥守卫/HSM/TEE）、凭证**轮换与撤销**、capability **细粒度到数据行/列**、
  外部 CA 签发（非自签）。
- **A7. 身份认证深化（外部 CA + 密钥守卫）**：**已实现**（见 §5）——外部 CA 签发身份证书
  （信任链 CA → Agent，第三方先信 CA 根再信 Agent 公钥）+ 身份密钥守卫（私钥只在守卫进程，
  签名委托，私钥不进入执行环境）；`evidence.agent.authentication` 增 trust_chain/certificate/
  ca_public_key/cert_valid；`make demo-ca` / `demo-ca-tamper`（篡改证书 → CA 签名不匹配 →
  身份不可冒用）。待进一步：**真实 CA 服务**（非本地自签发）、证书**吊销列表/在线检查**、
  **多级 CA 信任链**（根 CA → 中间 CA → Agent）。
- **A9. 身份认证深化 2（多级 CA + 证书吊销）**：**已实现**（见 §5）——多级 CA 信任链
  （根 CA → 中间 CA → Agent，`verify-chain` 从根验到叶子，每级验签 + 过期 + CRL）+
  证书吊销（`revoke` 写 `store/crl.json`，第三方验证检查 CRL，吊销拒绝）；
  `evidence.agent.authentication` 增 `trust_chain="ca-root->ca-int->agent"`/
  `intermediate_certificate`/`ca_root_public_key`；`make demo-ca-chain` / `demo-ca-revoke`
  （吊销 → verify-chain/verify-cert REVOKED，全生命周期可追溯）。待进一步：
  **CRL 时间戳/签名**、跨 CA 交叉信任。
- **A12. 身份认证深化 3（OCSP 在线状态 + 短命证书）**：**已实现**（见 §5）——`auth/ocsp.mjs`
  HTTP 在线证书状态服务（`GOOD`/`REVOKED`/`UNKNOWN`，fail-closed），`ca.mjs revoke` 同步
  写 CRL + OCSP 状态源，`verify-cert`/`verify-chain --ocsp <url>` 在线检查；短命证书默认
  300s（`short_lived: true`，`LUME_CERT_TTL` 可调）过期自动续签新 serial（身份公钥不变，
  吊销窗口 ≤ TTL），evidence 记录 `ocsp_url`/`cert_short_lived`/`cert_remaining_secs`，
  契约 AU-5 自洽；`make demo-ocsp` / `demo-ocsp-revoke` / `demo-short-cert`
  （在线 REVOKED → chain INVALID；过期 → 自动续签）。待进一步：**标准 RFC 6960 OCSP
  签名响应**、**真实 CA/OCSP 服务部署**、**证书透明度 CT log**。
- **A6. 可信根强化**：**已实现**（见 §5）——append-only 事件日志（哈希链，只追加不覆盖，
  篡改任一条历史 → 断链）+ 外部只读 Evidence 存储（写一次 + chmod 0444，verify 重算
  sha256 + 只读位）+ 可信时间戳（独立进程持 TS 密钥签名，Agent 无法伪造）+ 签名密钥
  轮换/撤销（keyring 只认 active；rotated/revoked 签名不再受信）；`make demo-trustroot` /
  `demo-trustroot-tamper` / `demo-key-rotate`。待进一步：**外部权威时间源**（RFC 3161 时间戳
  服务/区块链时间）、**远程认证存储**（S3/对象存储 + 版本化）、**多签名/门限签名**、
  **硬件可信根**（TEE/HSM，方案 B）。
- **A2. Human-in-the-loop 审批**：**已实现**（见 §5）——approval 事件绑定
  `run_id + event_id + input_hash`，防审批后参数替换。待进一步：多级审批、审批超时/撤回、
  审批人与执行人隔离（四眼原则）。
- **A3. 失败恢复**：**已实现**（见 §5）——execute 失败 → recovery（retry_of + resume_from
  检查点）→ 重试成功。待进一步：指数退避、最大重试上限、检查点持久化、重试幂等性。
- **A4. 多 Agent 协作**：**已实现**（见 §5）——Agent B 独立复核（真实）+ 权限隔离（不继承
  execute）+ result 汇聚。待进一步：跨进程真实并行（两个独立 agent-run）、Agent 间消息传递、
  冲突仲裁。
- **B. 外部数据源**：`read_file`+`json` 读外部 CSV/JSON 目前是待定（`data/sample.lume`
  用平行数组导出，三后端逐字节一致最稳）；外部数据源接入需独立版本指纹。
  **数据输入边界已实现**（见 §5）：`scripts/ingest-data.mjs` 读**原生 CSV/JSON** → Schema
  自动识别（string/int/float）→ 归一化 lume 平行数组模块（浮点统一带小数点保证三后端一致）
  → 独立聚合（`manifest.aggregates`）→ 内容寻址版本快照（`data/versions/<name>-<v>/`）；
  `data_source` 带 `version`/`schema`/`rows`/`source_sha256`/`module_sha256`；
  `make demo-external`（ACCEPT）/ `demo-external-wrong-source`（chain INTACT + REJECT）/
  `demo-external-version`（版本管理）。待进一步：**大规模数据**（流式/分块）、**Schema 演进
  迁移**、数据源**血缘**（多源合并）、`read_file`+`json` 程序内直读（需解决三后端一致）。
- **C. 生产演进 Phase 2**：真产物绑定（`build.artifact.sha256` + `execution.artifact.sha256`）
  ——把「解释器直跑源码」升级为「编译产物 ↔ 执行实例」绑定。
- **D. 内容完整性 vs 来源可信性 vs 授权有效性 vs 执行环境证明**：当前 chain 是
  **tamper-evident**（sha256 重算，非签名）；`LUME_EVIDENCE_KEY` 时加 HMAC（来源认证，
  强度取决于 key 管理）。密钥与 runtime 同环境时不能防密钥窃取/环境攻破——需
  Execution Attestation。**L2 签名预言机已实现**（见 §5）：`LUME_ATTESTATION=1` →
  `attestation/` Ed25519 签名预言机（私钥隔离，独立进程），`make demo-attest`；
  **远端签名服务（HTTP，私钥只在服务端）已实现**：`signing-oracle-server.mjs` +
  `oracle-client.mjs`，`make demo-attest-remote`——接口形态可替换为跨机器 / TEE；
  **TEE 方案 B 已设计细化**（`docs/design-p2.md` §3.2.1：硬件选型 SGX/TDX/SEV-SNP/CCA/
  Nitro Enclave + 远程证明流程 + non-exportable 私钥 + 度量绑定 + 防重放），无硬件不实现。
  **概念分层**：**Evidence Verification**（记录一致，已实现）≠ **Execution Replay**（`replay/` 同环境受控重放 + 环境快照已实现，见 §5；外部 API 响应/容器封闭快照仍后续）≠ **Execution Attestation**（**L2a 独立签名预言机已实现**，证明签名方背书，**L2b TEE Remote Attestation 无硬件未实现**）。
- **E. 跨语言**：链条不变量与 `/evidence` 范式**与语言无关**；跨 Python/TS/Rust 或
  Claude Code/Codex 需各自实现验证 gate + 执行环境 + 证据采集适配器（非直接复用 Lume 验证）。
  **契约 + 参考 adapter 已实现**（见 §5）：`contracts/evidence.schema.json` +
  `contracts/chain-invariants.md`（语言无关契约）+ `contracts/verify-contract.py`（独立重算校验器）
  + `adapters/js/reference-adapter.mjs`（Node/JS）+ `adapters/ts/reference-adapter.mts`（TypeScript）
  + `adapters/rust/`（Rust，均**非 lume-core 栈**）——
  `make contract` 验证 **JS / TS / Rust / lume 四栈产出同一契约**，契约校验器独立重算全绿；
  篡改 → 断契约。**验证器职责已明确**：`verify-contract.py` 是**语言无关统一验证器**（对任意语言
  evidence 独立重算契约不变量，第三方唯一入口）；`verify-chain.sh` 是 **lume 栈上下文校验**
  （manifest / 程序文件 / tool_calls 追溯），二者互补而非重复——lume evidence 带 `contract`+`source`，
  可同时被两者校验。**契约属性测试**（`make fuzz-contract`）：随机程序 fuzz 三参考栈，
  canonical/source_sha256/gate_verdict 三栈字节一致 + 契约全绿——四栈互认从固定样例升级为
  任意输入成立。**宿主 Agent 真实接入**（`make host-demo`）：宿主用真实工具完成数据分析 →
  真实 tool_calls（host-agent/host-tools）→ 契约一致 evidence——第三方可独立验证宿主真实活动。
  **独立 Evaluator**（`make demo-eval`）：预定义验收标准（`evaluator/acceptance-criteria.json`）+
  独立 Evaluator（`evaluator/evaluate.mjs`，不信任 Agent 判断）判定任务结果 → `evidence.evaluation`；
  **反例 `make demo-eval-wrong-source`**：错误数据源 → 链条 INTACT + evaluator REJECT——完整
  Evidence ≠ 正确 Agent（把「执行可审计」推进到「任务交付可验证」）。

> **P2 进度**：设计文档 `docs/design-p2.md`（跨语言 Adapter + Attestation）；**跨语言契约已实现**
> （§5 E：`contracts/` + `adapters/js/` + `adapters/ts/` + `adapters/rust/`，`make contract` 四栈全绿）；
> **Attestation L2 签名预言机已实现**（§5：`attestation/` Ed25519 私钥隔离 + 外部公钥验证，`make demo-attest`；**远端 HTTP 签名服务**（私钥只在服务端）`make demo-attest-remote`）。
> TEE（硬件级私钥隔离）仍为后续。

> 定位：**Reference Implementation / Verifiable Agent Execution Architecture**，
> 非生产级平台。不宣称「业务正确性证明」或「形式化验证」。
