# lume-verified-agent

> **简体中文** · [English](README.md)

**让一个真 Agent 完成有实际意义的任务，而且整个过程可审计、可复现、可反查。**

这是《Verified Execution 落地》一文的延伸：把「程序级验证执行链」升级为
**「Agent 级可审计执行链」**。任务＝数据分析（Agent 读数据源 → 生成 `.lume`
分析脚本 → 机器验证 → 执行 → 输出报告），全链路记录：

- **planning** —— Agent 的任务分解 / 决策（为什么这么做）。
- **tool_calls** —— 每步工具调用 `{seq, name, input, status}`。
- **codegen** —— 生成的 `.lume` 程序（源码 sha）。
- **verify** —— 复用 lume-core 三后端 gate（不动）。
- **build** —— 构建清单（program sha + 每腿 stdout sha256）。
- **execute** —— 宿主运行 + 输出 sha。
- **evidence** —— `/evidence`（agent 维度）：model / run_id / 完整执行审计。

链条不变量（Agent 级）：

```
agent.chain =
   agent.run_id == evidence.agent.run_id
&& codegen.program_sha == manifest.program.sha256
&& manifest.gate.verdict == "pass"
&& evidence.build.manifest_sha256 == sha256(manifest)
&& evidence.execute.output_sha == recompute(execute)
&& evidence.tool_calls[].output_hash == recompute(...)
&& evidence.agent.agent_id   == recorded identity
&& evidence.tool_calls[].authorized == true
&& evidence.tool_calls[].input_sha256  == recompute(input)
&& evidence.tool_calls[].output_sha256 == recompute(output)
&& evidence.data_source.sha256 == sha256(data source)
&& (evidence.signature == null || verify(evidence.signature))
```

任何一环被改，`verify-chain` 重算即断链——每次运行都能回答：**这个 Agent
为什么执行、用了什么输入和工具、是否经过授权、执行的代码是否经过验证、实际产生什么结果、
能否完整复现和审计。**

## 快速开始（一条命令，无需 LLM）

**环境**：Node.js（>= 20）+ `make` + `python3`；把 `lume-core` clone 到本仓库同级（或 `export LUME_CORE=/path/to/lume-core`）并构建一次（`make -C ../lume-core`）。脚本回放不需要 LLM；`make demo-llm` 与 OpenCode 闭环需要外部 Agent / LLM。

```bash
make demo                     # planning -> codegen -> gate -> build -> run -> evidence -> verify-chain（期望 CHAIN INTACT）
make demo-eval                # 独立 Evaluator 验收结果                                          （期望 EVALUATION ACCEPT）
make demo-eval-wrong-source   # 错误数据源：链条完整但任务被拒                                   （期望 CONTRACT INTACT + EVALUATION REJECT）
```

预期输出（节选，2027-01-02 本机运行）：

```text
CONTRACT INTACT — evidence satisfies the language-agnostic contract
EVALUATION ACCEPT — task meets acceptance criteria

CONTRACT INTACT — evidence satisfies the language-agnostic contract
EVALUATION REJECT — chain intact, task does NOT meet acceptance criteria (full evidence != correct agent)
```

**三个最有说服力的实验**（都能一条命令复现）：

- `make demo-autonomous-loop` —— OpenCode MCP stdio 闭环的网关侧回放：规划 → `machine_verify` REJECT → 自行修复 → PASS → 网关侧 evidence → Independent Evaluator **ACCEPT**（真实 OpenCode 会话记录见文章）。
- `make demo-eval-wrong-source` —— 链条完整 ≠ 任务正确（full evidence != correct agent）。
- `make demo-cross-machine` —— 三台物理机 A/B/C、私钥物理分离、带外 pin、X.509 根 CA 链 + CRL + OCSP，**83/83** 断言。
- `make demo-acceptance-template` —— 可复用**任务验收标准模板**：一条命令生成声明式验收规格（`numeric-metrics` + `independent-recompute` + 分组聚合）并自哈希注册，验证 ACCEPT / REJECT / 篡改拦截（见 `docs/acceptance-template.md`）。
- `make demo-lume-app` —— **多文件 Lume 应用夹具**（库存清洗；订单收入：派生 `price*units`、分类收入与 `top_category` 精确行）：机器验证门 PASS → 沙箱执行 → 独立 Evaluator **ACCEPT**（`lume-inventory-clean` 含独立 `filter`；`lume-orders-revenue` 含 `derive` + `text-lines`），两份验收规格均由模板生成；未清洗/错误实现被 REJECT。`lume_reference` 同时返回验证过的**示例**，reject 带 **`hints`**，真实 OpenCode 会话分别以 **5 次 / 4 次工具调用、0 次 REJECT** 完成两个应用（见 `docs/lume-app-development.md`）。
- `make demo-lume-program` —— 外部 Agent 经 MCP 网关提交**真实 Lume 源码**（不只是 `{op:"describe"}` 契约）：lume-core 机器验证门（类型检查 + 三后端差分 + 语义核对 + fuzz）对语义悬空、类型错误的程序给出可修复 reason 并 REJECT，真实分析程序 PASS → 执行 → 网关侧 evidence → 独立 Evaluator **ACCEPT**。真实 OpenCode 会话驱动同一 `lang=lume` 闭环（23 轮 `machine_verify`，17 次 REJECT → PASS，CONTRACT INTACT + ACCEPT）记录在 `docs/experiment-lume-source-loop.md`。

**测试覆盖与已知限制**：实现状态总表与诚实边界见文章（[AI Agent 治理与可审计性](https://erishen.cn/lume-verified-agent/)）；本文是参考实现，不是生产级安全认证，L2b TEE 未实现，sha256 链是 tamper-evident 不是签名。按能力划分的状态以文章「实现状态总表」为唯一事实来源；L5 自评（`make l5-report`）**保持 Partial**。

## Agent 身份与工具调用来源认证

每个工具调用不只记录「发生了什么」，还记录**谁/用什么发起的、是否授权**：

- `provider` + `provider_version` —— 工具来源（如 `lume-core 0.17.4`、`agent-run.sh v1`）。
- `permission` + `authorized` + `scope` —— 权限（如对 `data/sample.lume` `read`、对
  `programs/analyze.lume` `write`/`exec`），全部须 `authorized: true`。
- `input_sha256` / `output_sha256` —— **调用前/后参数摘要**（链条重算两者，改工具输入或
  输出即断链）。
- `agent.identity` —— `agent_id` / `host` / `runner` / `policy` / `authorized_by`。
- `data_source` —— 外部数据源**版本指纹**（`sha256` + `version`）。

**可选签名**：设 `LUME_EVIDENCE_KEY`，evidence 携带对原文的 HMAC-SHA256
（`signature: {algo, key_id, value, signed_payload_sha}`），`verify-chain` 重算校验。
无 key 则无签名——链条仍是 **tamper-evident**（sha256 重算，非 tamper-proof）；
有 key 则从「检测漂移」升级为「校验来源」。

### 执行前授权（Policy Decision → Enforcement → Evidence）

`authorized: true` 不再只是**记录**授权元数据，而是由 **policy engine 实际判定**：
`scripts/policy-engine.sh` 在每个工具调用**执行前**做授权决策，未授权则**拦截**（不执行，
无副作用），evidence 记录 denial 供验证：

```
Policy Decision（policy-engine.sh）→ Enforcement（工具执行前拦截）→ Evidence（denial 落盘）
```

- 策略 `allow-read-analyze`：`read_data` 仅 `data/*`、`generate_program`/`machine_verify` 仅
  `programs/*|build/*`、`execute` 仅**通过机器验证的程序**（与已验证程序逐字节一致）。
- `make demo-unauthorized` / Web「未授权拦截」场景：execute 尝试运行**未验证程序**
  （`programs/evil.lume`）→ policy DENY → **不执行**（无副作用）→ `verify-chain` 确认
  `authorized: false` + `denial` 记录 + `chain.execution.status = denied-by-policy`。
- 这直接证明「**Agent 不能执行未经验证的代码 / 不能绕过权限控制**」——被拦截的调用
  从未产生副作用，且证据可被第三方独立验证。

**深化（`make demo-capability`）——capability 细粒度到数据行/列**：

- **capability 语法扩展**：read_data 的 capability 从工具级细化为数据范围级——
  `read:data/sample.lume:rows[0:5]:cols[PRODUCTS,CATEGORIES,PRICES,UNITS]`
  （`permission:scope:rows[...]:cols[...]`）；per_tool 记录 `scope_detail`。
- **policy-engine 按数据范围实际判定**：read_data 时把请求范围（plan input 的 rows/cols）
  传给 policy-engine，校验请求区间合法且**落在数据源行数内**（`rows[0:N]` 中 N ≤ 数据行数）；
  越界 → `DENY:data range ... exceeds allowed rows`。
- **反例 `make demo-capability-overscope`**：`LUME_READ_OVERSCOPE=1` 请求 `rows[0:15]`
  （超出 5 行）→ policy **DENY** + capability **不覆盖** → **执行前拦截**（无副作用）——
  授权决定「能读到哪些行/列」，越界即拒。

**深化 2（`make demo-column`）——列级权限 + 行级过滤下推**：上面授权到行范围 + 列集合；
本深化按**列敏感度分权**（角色），并把授权范围**下推到数据层**（实际裁剪）：

- **角色权限矩阵**：`PUBLIC_COLS = [PRODUCTS, CATEGORIES]`（所有人可读）与
  `SENSITIVE_COLS = [PRICES, UNITS]`（仅 `analyst` 角色可读）；`plan.agent.role` 决定角色授权列
  （`role_cols`），capability 用**角色授权列**派生（非请求列）。
- **policy-engine 列级判定**：`decide ... <data_range> <data_max_rows> <allowed_cols>`——
  **请求列必须 ⊆ 授权列**；请求未授权列（如 viewer 请求敏感列 `PRICES`）→
  `DENY:cols[...] not allowed (sensitive column requested)`。
- **行级过滤下推**：read_data 的数据层按授权范围**实际裁剪**——`output.projection`
  （rows 切片 + cols 投影）只含授权行列，未授权行列**不进入计算**（`pushed_down: true`）。
- **反例 `make demo-column-sensitive`**：`LUME_AGENT_ROLE=viewer LUME_READ_SENSITIVE=1`
  请求敏感列 → policy **DENY** + capability **不覆盖** → **执行前拦截**——列级授权决定
  「能读到哪些列」，未授权列即拒（最小权限：viewer 只读 PUBLIC_COLS）。

**深化 3（`make demo-data-version`）——范围与数据版本绑定**：行/列范围只对**签发时的
数据快照**有效，数据源更新后旧授权失效：

- **capability 绑定数据快照**：`read_data` capability 加 `data-ver=<version>@<sha256[:12]>`
  （如 `read:data/sample.lume:data-ver=v1@1d3b9e8180aa:rows[0:5]:cols[...]`）；plan 记录
  `authorized_data_source`（授权绑定快照）与 `data_source`（当前执行数据源）。
- **policy-engine 版本判定**：授权快照指纹 != 当前数据源指纹 → `DENY:data version drift ...`
  （旧授权失效，须对新快照重新授权/重签凭证）；数据层投影 `output.projection` 携带同一绑定。
- **反例 `make demo-data-version-drift`**：`LUME_DATA_DRIFT=1` 模拟数据在授权后更新
  （`v1@1d3b...` → `v2@7346...`）→ policy **DENY:data version drift** + capability
  **不覆盖** → **执行前拦截**（无副作用）。

**深化 4（`make demo-abac`）——动态属性策略（ABAC）**：上面仍是静态角色/范围规则；
本深化把授权转为**运行时属性组合决策**（策略外置 `policies/abac.json`，无需改代码）：

- **三类属性**：`subject`（role / agent_id）+ `resource`（列敏感度 `PUBLIC`/`SENSITIVE` /
  数据版本 / 行数）+ `environment`（时间窗 `now` / 任务上下文 `task`）。
- **策略决策**：`auth/abac.mjs` 按 `policies/abac.json` 规则判定（**deny-overrides +
  default-deny**），与静态 policy 合并——两者都 ALLOW 才允许执行；evidence 记录
  `abac_context` / `abac_rule` / `abac_decision`，契约 AU-6 校验绑定自洽。
- **反例 `make demo-abac-deny`**：`LUME_ABAC_TIME=1600000000`（环境时间窗过期）或
  `LUME_ABAC_TASK=unauthorized-task`（任务上下文不匹配）→ **DENY:abac no matching rule**
  + capability **不覆盖** → **执行前拦截**（无副作用）。

**深化 5（`make demo-col-crypto`）——列级加密 + 解密授权**：上面都是访问控制；
本深化在**数据层**对敏感列加密，即使绕过策略读到密文也无密钥可读：

- **敏感列密文存储**：`PRICES` / `UNITS` 以 **AES-256-GCM** 密文列保存（每列独立密钥
  `store/col-keys/<COL>.key`，chmod 600，仅在 `auth/col-crypto.mjs` 密钥守卫进程读取，
  不进入 agent-run / 执行环境）；`PRODUCTS` / `CATEGORIES` 仍为明文列。
- **解密授权派生自凭证**：`col-crypto.mjs grant` 从**已验证的 read_data capability**
  派生列级解密授权——`analyst` 覆盖 `PRICES`/`UNITS` 故可解密，`viewer` 无敏感列授权
  故两列保持密文；`unwrap` 只解密授权列，evidence 记录 `column_crypto`，契约 AU-7 校验。
- **反例 `make demo-col-crypto-deny`**：`viewer` 请求敏感列 → policy **DENY** +
  解密钥不授予 → 列保持 AES-256-GCM 密文（纵深防御：策略拦截 + 密钥隔离）。

### 人工审批（Human-in-the-loop，绑定 run_id + event_id + input_hash）

`LUME_APPROVAL_REQUIRED=1` 时，`run-verified.sh` 在 `verify → build` 之间插入**真实审批
事件**，绑定被审批的具体任务与参数：

```jsonc
{ "type": "approval", "data": {
    "run_id": "run-…",                      // 绑定本次运行
    "approves": "evt-…-07",                  // 绑定被审批的 verify 事件（event_id）
    "task_hash": "…",                        // 绑定任务
    "params_hash": "…",                      // 绑定被审批的程序+参数（input_hash）
    "approved_by": "human-reviewer", "decision": "approve" } }
```

- `verify-chain` 重算 `task_hash` / `params_hash` 并核对 `run_id` + `approves`——审批针对
  「当时那个具体任务和参数」。
- `make demo-approval-tamper` / Web「审批后替换」场景：审批后任务参数被替换
  （`LUME_APPROVAL_TAMPER=1`）→ `appr.params` **断链**（params_hash 与实际执行不一致）。
- 这防止「审批之后任务参数被替换」——审批绑定的是被验证的具体输入。

### 失败恢复（真实重试 + 检查点）

`LUME_RETRY_DEMO=1` 时，`run-verified.sh` 走**真实失败恢复**，事件序列区分原始事件与重试事件：

```
… → build（最后一个好事件/检查点）→ execute#1（attempt 1，failed）
  → recovery（retry_of=execute#1，resume_from=build）→ execute#2（attempt 2，retry_of=execute#1，ok）
  → result（intact-after-recovery）
```

- `recovery.data` 绑定 `retry_of`（原始 execute 事件）+ `resume_from`（**最后一个可信检查点**=build）
  ——重试从检查点续，而非重头再来。
- `verify-chain` 校验：原始 execute 标记 failed、重试 execute 与原始**区分**（retry_of 链接）、
  检查点正确、重试成功（exit 0）、chain 记录 recovery。
- `make demo-retry` / Web「失败恢复」场景。对应 LLM 层重试（`llm-generate.sh` 反例回喂）：
  执行层也支持失败恢复。

### 多 Agent 协作（真实独立复核 + 权限隔离）

`LUME_MULTI_AGENT=1` 时，`run-verified.sh` 走**真实多 Agent 执行**（替代合成 DAG 视图）：

```
planning (agent-001 根)
├─ tool_call ×4 → codegen → verify → build → execute (agent-001 主链，真实)
└─ planning (agent-002 独立复核，从根分支)
   └─ verify (agent-002 独立 gate 复核，真实) → execute (agent-002，被 policy 拦截)
→ result（多 parent 汇聚：agent-001 execute + agent-002 复核）
```

- **真实**：`evidence.dag.synthetic=false`，节点全是真实事件（含 `parent_event_ids` 分支/合并）。
- **权限隔离**：Agent B 用独立 policy `allow-verify-only`（**不继承** Agent A 的 execute 权限）
  ——Agent B 尝试 execute → 被拦截（intercepted），证明「多 Agent 协作时不相互继承权限」。
- `verify-chain` 校验：唯一根 / result 汇聚 / Agent B 独立 planning+verify / execute 隔离 /
  chain 记录 2 agent + 不同 policy。
- `make demo-multi` / Web「多 Agent 协作」场景。

### 跨语言契约（P2 实现）

链条不变量与 `/evidence` 范式**语言无关**，但当前实现是单语言栈（lume-core）。P2 把「跨语言」
从设计走向实现——**契约先行 + 参考 adapter 验证契约可满足**：

- **契约层**（语言无关）：`contracts/evidence.schema.json`（证据契约，draft-07，含
  `contract`/`source` 自描述）+ `contracts/chain-invariants.md`（EV-*/CH-*/AG-*/PO-*/HT-*/RC-* 不变量清单）。
- **契约校验器**：`contracts/verify-contract.py` 独立重算 sha256 + 校验不变量——**不信任任何语言实现**。
- **参考 adapter**：`adapters/js/reference-adapter.mjs`（Node/JS，**零依赖、非 lume-core 栈**）——
  实现极简数据分析 DSL 的 gate（Node 结构校验）+ runtime + evidence 采集，产出**契约一致** evidence；
  **`adapters/ts/reference-adapter.mts`（TypeScript 参考 adapter，Node 24 原生 type-stripping 跑，非 lume-core 栈）**
  ——类型化实现 `VerificationAdapter` 接口契约（gate/runtime/evidence）；
  **`adapters/rust/`（Rust 参考 adapter，非 lume-core 栈）**——同样产出契约一致 evidence；
  **`adapters/host/host-adapter.mjs`（宿主 Agent 真实接入，非脚本式重放）**——宿主用**真实工具**
  （读文件/写程序/执行命令）完成数据分析，采集**真实 tool_calls**（`runtime.kind=host-agent`,
  `model=host-tools`），产出契约一致 evidence——第三方可独立验证宿主真实活动（`make host-demo`）。
- **跨栈互认**：现有 lume 栈 evidence 也带 `contract` + `source`（程序原文，可独立重算）——
  `make contract` 验证 **JS / TS / Rust / lume 四栈产出同一契约**，契约校验器独立重算全绿；
  篡改一字节（`source_sha256`）→ **断契约**。
- **契约属性测试**：`make fuzz-contract`（`contracts/fuzz-contract.mjs`）——随机程序 fuzz
  **三参考栈**（JS/TS/Rust），断言任意输入下 `source`（canonical）/`source_sha256`/
  `gate_verdict` 三栈**字节一致** + 契约全绿——把「四栈互认」从固定样例升级为**属性测试**
  （契约 canonical 可复刻于多语言，任意输入成立）。非法程序**多形态**（evil / 未知 op /
  data 缺失、空、含字符串/布尔/对象/嵌套、null、label 缺失、op 非字符串）同样三栈一致拒绝
  （gate reject）+ 契约 INTACT；**attestation 抽样**（附加字段）→ 契约仍 INTACT +
  verify-attestation OK（证明 attestation 不破坏契约）。lume 栈（完整 agent 流程，输入模型
  不同）不参与随机 fuzz，单独验契约一致。
- 对应设计 `docs/design-p2.md` §2；Attestation（L2）仍为设计（需硬件/签名服务决策）。

### Attestation（L2 签名预言机，私钥隔离）

`LUME_ATTESTATION=1` 时把证据从「篡改可检测 / 来源可验」升级为「**执行环境可证明**」——
用**签名预言机**（方案 A，不依赖 TEE 硬件）对 evidence 做 Ed25519 签名。私钥隔离两档：

- **① 远端签名服务（HTTP，私钥服务端）**：`attestation/signing-oracle-server.mjs`（默认
  `127.0.0.1:8734`）——私钥**只在服务端进程/文件**（chmod 600），暴露 `POST /sign`（收 evidence、
  返回已签名 evidence）与 `GET /pubkey`（公钥）。客户端 `attestation/oracle-client.mjs` 只 POST
  evidence 收签名，**从不接触私钥**（真·隔离形态，接口可替换为跨机器 / TEE）。`LUME_ATTEST_ORACLE_URL`
  设置时 `run-verified.sh` 走 HTTP；`make demo-attest-remote`。
- **② 本地独立进程（回退）**：`attestation/signing-oracle.mjs` 是**独立进程**，私钥只在该进程/
  文件内读取，不进入 agent-run/执行环境。
- **签名**：对 evidence（去掉 `signature`/`attestation` 的 canonical）Ed25519 签名，
  写入 `evidence.attestation`（**附加字段，不改变 `events[]`/`chain` 结构**）。
- **独立验证**：`attestation/verify-attestation.mjs` 用**外部可信公钥**（`--pub`）验签 +
  重算 `signed_payload_sha`——第三方可独立验证，私钥从不出现。
- **防篡改**：改 evidence 任一字段 → `signed_payload_sha` MISMATCH + 签名 INVALID → 断。
- **L2a 加固：云 KMS 托管签名私钥**：`attestation/kms-proxy.mjs` 让签名预言机以 `--kms-url`
  运行且**不持有任何密钥文件**——私钥不出云 KMS（腾讯云 `SignByAsymmetricKey` / 阿里云
  `AsymmetricSign`，EC P-256 + SHA-256 摘要），主机只持 API 凭据。`verify-attestation --pub`
  同时接受 Ed25519 与 ECDSA P-256 公钥。`make demo-kms-signing`（30 断言；TC3/ACS3 请求签名
  用本地 mock 端点独立校验，**未用真实云账号调用过**）；见 `docs/kms-signing.md`。这是 L2a
  的加固（谁签的），不是 L2b（签名时跑的是哪段代码）。
- **L2a 低成本加固（不买云 KMS）**：`keygen --encrypt` 把私钥写成口令加密的 PKCS#8
  （`ENCRYPTED PRIVATE KEY`，AES-256-CBC）；预言机从 env / `--passphrase-fd` / TTY 读口令（不接受 argv），
  拒绝组/其他可读的密钥文件，`/sign` 需要 `Authorization: Bearer`（`--token` / `LUME_ORACLE_TOKEN`），
  非回环绑定无令牌拒绝启动。`make demo-oracle-hardening`（33 断言）；见 `docs/oracle-hardening.md`。
- 强度分层：L0 tamper-evident（默认）→ L1 HMAC（`LUME_EVIDENCE_KEY`）→ L2 attested（本实现）；
  `make demo-attest`（本地进程）/ `make demo-attest-remote`（远端 HTTP）。诚实口径：本机进程/
  文件隔离 = **参考实现**；真正跨机器 / 硬件级隔离需 TEE（`docs/design-p2.md` §3 方案 B 仍为设计）。

## 事件级 Evidence

把单条任务审计记录分解为**独立事件序列**（`evidence.events[]`），每个事件拥有：

```
event_id（唯一）· parent_event_id（DAG 链接，根为 null）
sequence（单调递增）· type（planning | tool_call | codegen | verify |
build | execute | result）· input_hash · output_hash · timestamp · signature
```

- `planning`（根）→ `tool_call` ×N → `codegen` → `verify` → `build` → `execute` → `result`，
  每个 `parent_event_id` 指向前一事件。
- `verify-chain` 重算每个事件的 `input_hash`/`output_hash`——改任一事件的数据或输出，
  断 `evt.in[...]` / `evt.out[...]`（有 key 时还断该事件 `signature`）。
- 由此支持：**长时运行**（追加事件）、**多 Agent 协作**（parent_event_id DAG）、
  **失败恢复**（事件推进到失败点，重试从最后好事件续）、**人工审批**（在 DAG 中插入审批事件）。

### 事件 DAG 视图（多 Agent 协作 + 人工审批 + 失败恢复）

设 `LUME_EVENT_DAG=1`，`run-verified.sh` 额外生成 `evidence.dag`——把线性 `events[]`
升级为**多分支 DAG 的可视化**（合成节点带 `synthetic:true`，锚定到真实事件链，不改变
`events[]` 本身）：**第二 Agent 并行复核**分支（从根 `planning` 分出）、**人工审批**
（`approval` 插在 `verify→build` 之间）、**失败恢复**（`recovery` 插在 `execute→result`
之间，回退到最后一个好事件并重试）、**汇聚**（`result` 多 parent 合并）。`verify-chain`
校验 DAG 结构（node 唯一 / parent 引用存在 / 唯一根 / 唯一汇聚 / 合成标记）。Web 演示
场景「多 Agent DAG」用 SVG 渲染此视图。

## 独立 Evaluator（任务交付可验证）

`make demo-eval` —— **把「执行过程可审计」推进到「任务交付可验证」**（评审战略建议核心）：

- **预定义验收标准**：`evaluator/acceptance-criteria.json`（如 rows=5 / total_units=710 /
  mean_price∈[100,200]），**独立于 Agent 决策**。
- **独立 Evaluator**：`evaluator/evaluate.mjs`——**不信任 Agent 的 planning/tool_calls 判断**，
  独立解析 `evidence.output.stdout` 的执行指标，对照验收标准判定，产出 `evidence.evaluation`
  （附加字段，`verdict: accept|reject` + 逐项检查 + `evaluator: independent-evaluator`）。
  `LUME_EVALUATE=1` 时 `run-verified.sh` 自动接入；第三方可独立重跑 evaluator 对比 verdict。
- **反例 `make demo-eval-wrong-source`**：Agent 用**错误数据源**（`data/wrong-sample.lume`，
  结构合法、gate pass）——链条**完整**（授权+工具调用+哈希+gate pass+execute ok，CONTRACT INTACT），
  但独立 Evaluator 判定 **REJECT**（mean_price=899.5 超 [100,200]）——**完整 Evidence ≠ 正确 Agent**
  （评审「决策正确性」：链条完整不等于任务正确）。

**插件化扩展（`make demo-eval-plugins`）——数据形态 + 领域规则 + 独立测试预言机**：

- `evaluator/evaluate-plugins.mjs` 通过依赖注入（`ctx = { evidence, criteria, config, parseMetric, readData }`）
  加载可插拔插件，`evaluator/acceptance-plugins.json` 声明插件组合：
  **`data-shape`**（必需列 / 行数 / 无 NaN）、**`numeric-metrics`**（数值指标 eq/range/gt/lt）、
  **`domain-rules`**（业务约束 + 类别聚合一致性：独立聚合 `data/sample.lume` 的
  CATEGORIES/UNITS 与报告逐类比对）、**`oracle-diff`**（**独立数据源 + 独立实现**重算
  rows/total_units/mean_price 与输出逐项比对）。
- 结果写入 `evidence.evaluation_plugins`，契约 **EV-7** 校验 verdict 与所有插件 checks 一致。
- **反例 `make demo-eval-plugins-reject`**：领域规则违反（单价超领域上限）或
  `LUME_EVAL_ORACLE_DATA=data/wrong-sample.lume`（独立预言机数据源不符）→ **REJECT**。
- **诚实口径**：插件表达可形式化的领域规则与独立预言机；复杂业务决策仍需更丰富的
  领域规则、独立数据与测试预言机，不替代人工验收。

## 数据输入边界：原生 CSV/JSON → Schema 自动识别 → 版本管理

`make demo-external` —— **从固定样例走向真实业务数据**（评审 GitHub #2）：

- **原生数据读取**：`scripts/ingest-data.mjs` 读**原生 CSV / JSON**（`data/raw/sales.csv` /
  `data/raw/orders.json`），不依赖 lume 程序。
- **Schema 自动识别**：按列值推断 `string` / `int` / `float`（如 `sales.csv` →
  `product=string category=string price=float units=int`），归一化为 lume **平行数组模块**
  （`data/generated/<name>.lume`，三后端一致表示；浮点字面量统一带小数点，保证 interp/text/llvm
  逐字节一致）。
- **独立聚合**：ingest 独立计算 `rows` / `total_units` / `mean_price`（`manifest.aggregates`），
  不依赖 lume 程序——Evaluator 验收标准以此为据。
- **数据源版本管理**：`version = sha256(source + schema)` 内容寻址；每次摄取写
  `data/versions/<name>-<v>/` 快照（模块 + manifest），改原始数据 → version 变化 → 旧快照保留——
  第三方可追溯「哪版数据跑出哪份结果」；`data_source` 带 `version` / `schema` / `rows` /
  `source_sha256` / `module_sha256`。
- **反例 `make demo-external-wrong-source`**：错误数据源（`orders.json`，4 行均值 244.125）
  → 链条 INTACT 但独立 Evaluator REJECT（对照 sales 验收标准）——版本指纹不同（`b16bca24` vs
  `448ced59`），可追溯数据源选错。
- `make demo-external-version`：演示版本管理（改原始 CSV → version 变化 → 快照保留）。

## Agent 身份认证（Authentication 层）

`make demo-auth` —— **把「谁在执行」从身份声明升级为可验证的身份认证**（评审技术问题 #1）：

- **身份密钥**：`auth/agent-auth.mjs keygen` 生成 Agent 身份密钥对（Ed25519）——私钥
  `build/agent.key`（chmod 600，仅属主），公钥可发布。
- **短期执行凭证**：`auth/agent-auth-bind.mjs` 从 plan 为每个工具调用派生 tool-level
  capability（`<permission>:<scope>`，如 `read:data/sample.lume` / `exec:programs/analyze.lume`），
  用身份私钥签发 `{agent_id, task, capabilities[], issued_at, expires_at, nonce}`（`LUME_AUTH_TTL`
  默认 300s）——**凭证会过期**。
- **逐工具认证**：每个工具调用要求「凭证**签名有效** + **未过期** + **capability 覆盖 scope**」；
  结果写 `evidence.agent.authentication`（`verified` + `signature_valid` + `not_expired` +
  `per_tool[]` 逐工具 capability + `public_key`）——**第三方可重跑 bind 对比**。
- **反例 `make demo-auth-expired`**：凭证过期（`LUME_AUTH_TTL=-1`）→ 所有工具**认证失败**——
  **身份不是声明**：即使 evidence 声称是某 Agent，拿不出未过期、签名有效、capability 覆盖 scope
  的凭证，第三方验 auth 即失败。

**深化（`make demo-ca`）——把信任链从自签升级为外部 CA**：

- **外部 CA 签发身份证书**：`auth/ca.mjs`——CA（可信第三方，`build/ca.key` chmod 600）对 Agent
  的身份公钥签发**身份证书**（`{serial, issuer, agent_id, public_key, issued_at, expires_at}`），
  `ca.pub` 可发布；第三方验证时**先信 CA 根**，再信 CA 证明的 Agent 公钥——信任链
  **CA → Agent**（不再自签：Agent 自己证明自己的公钥）。
- **身份密钥守卫**：`auth/guard.mjs`——身份私钥**只在守卫进程读取**（`build/agent.key`
  chmod 600），签名委托守卫执行，私钥**不进入 agent-run / 执行环境**。
- **信任链进 evidence**：`evidence.agent.authentication` 增加 `trust_chain="ca->agent"` +
  `certificate`（CA 签名）+ `ca_public_key` + `cert_valid`——第三方用 CA 根重跑 verify-cert
  对比。
- **反例 `make demo-ca-tamper`**：篡改证书（换 Agent 公钥）→ **CA 签名不再匹配**——
  第三方持 CA 根检测到篡改，**身份不可冒用**。

**深化 2（`make demo-ca-chain`）——多级 CA 信任链 + 证书吊销**：

- **多级 CA 信任链**：根 CA（`ca-root.key/pub`，trust root）→ **中间 CA**（`issue-ca` 根签发
  中间 CA 证书）→ **Agent 证书**（`issue` 中间签发）——`verify-chain` 从根 CA 验到叶子
  （每级验签 + 过期 + CRL）；`evidence.agent.authentication` 记录 `trust_chain="ca-root->ca-int->agent"`
  + `intermediate_certificate` + `ca_root_public_key`。
- **证书吊销（CRL）**：`ca.mjs revoke` 把证书 serial 写入 `store/crl.json`；第三方
  `verify-chain` / `verify-cert` **检查 CRL**——吊销的证书一律拒绝。
- **反例 `make demo-ca-revoke`**：吊销 Agent 证书 → `verify-chain` / `verify-cert`
  **REVOKED**——证书全生命周期（签发 → 使用 → 吊销）可追溯，吊销后第三方验证即失败。

**深化 3（`make demo-ocsp`）——OCSP 在线状态 + 短命证书**：上面吊销依赖本地
CRL 文件；本深化让第三方通过 HTTP **在线**查询证书状态，并用短命证书缩小吊销窗口：

- **在线证书状态（OCSP-like）**：`auth/ocsp.mjs` 提供 HTTP 响应服务（`GET /status/<serial>`
  返回 `GOOD` / `REVOKED` / `UNKNOWN`）；`ca.mjs revoke` 同步写 CRL + OCSP 状态源；
  `verify-cert` / `verify-chain --ocsp <url>` 在线检查状态（**fail-closed**：不可达或非
  GOOD 一律拒绝），无需拉取全量 CRL。
- **短命证书 + 自动续签**：Agent 证书默认 TTL 300s（`short_lived: true`，
  `LUME_CERT_TTL` 可调），过期时 `agent-auth-bind.mjs` 由中间 CA 自动重签新 serial
  （身份公钥不变，吊销窗口 ≤ TTL）；evidence 记录 `cert_short_lived` / `cert_remaining_secs` /
  `ocsp_url`，契约 AU-5 校验自洽。
- **反例 `make demo-ocsp-revoke`**：吊销后 OCSP 在线返回 **REVOKED** → `verify-chain --ocsp`
  **chain INVALID**（第三方实时检测吊销）。
- **续签演示 `make demo-short-cert`**：签 2s 短命证书 → 过期 → 自动续签 300s 新证书 →
  链恢复 VALID。

## 可信根强化（评审技术问题 #2）

`make demo-trustroot` —— **补可信根**：即使攻击者能控制运行环境改写 evidence，这些机制
仍能发现（独立签名服务 + 只追加存储，不引入区块链）：

- **append-only 事件日志**：`trustroot/append-log.mjs`——事件以**哈希链**追加写
  （`{seq, prev_hash, payload, hash}`，`hash=sha256(prev_hash+canon(payload))`），只追加不覆盖；
  `verify` 重算链，**篡改任一条历史 → 断链**（`make demo-trustroot-tamper`）。
- **外部只读 Evidence 存储**：`trustroot/evidence-store.mjs`——evidence 写
  `store/evidence/<run_id>.json`（**写一次**拒绝覆盖 + **chmod 0444 只读**）；`verify` 重算
  sha256 + 检查只读位——改写运行环境后这里是**原始只读副本**，verify 即发现漂移。
- **可信时间戳**：`trustroot/trusted-ts.mjs`——独立进程持 TS 密钥（Ed25519，chmod 600），对
  `{evidence_sha, timestamp}` 签名，附加 `evidence.trusted_timestamp`——**Agent 无法伪造时间戳**。
- **签名密钥轮换/撤销**：`trustroot/keyring.mjs`——密钥注册表 `store/keys.json`
  （`active | rotated | revoked`）；`rotate` 生成新密钥并把旧密钥标 `rotated`，`revoke` 标
  `revoked`；`verify` 只认 **active** 密钥——**rotated/revoked 密钥的 attestation 不再受信**
  （`make demo-key-rotate`）。

> 与 attestation 配合：签名预言机用 keyring 的 **active** 密钥签；验证方查 keyring——
> 密钥可**轮换**、可**撤销**，签名身份可追溯。

> **参考实现 / demo，非生产。** 不是业务正确性证明，也不是形式化验证——它表达的是
> **在 AI Agent 生成代码之后，如何建立可信的执行与交付体系**（文章第四阶段「Verified Agent」）。

> **它验证什么（诚实口径）。** 机器 gate 验证的是：类型检查 + **固定语料**上的三后端
> （interp / IR-text / libLLVM）stdout 两两一致 + fuzz 巡逻 + `//@semantic` 静态结构核对。
> **不是**业务正确性证明。链条是 **sha256 重算**（非签名）：能同时改写源码与清单的
> 篡改者可以伪造链——tamper-evident，非 tamper-proof。
>
> **三层界限不要混淆**：**Evidence Verification**（记录与产物一致，已实现）≠
> **Execution Replay**（受控环境重放并比对模型版本 / Prompt / 第三方响应 / 环境快照，
> 属后续 P5）≠ **Execution Attestation**（L2a 独立签名预言机已实现；
> L2b TEE Remote Attestation 无硬件未实现）。L2a 证明签名方对某份 evidence 的背书，
> 不证明事件发生在可信硬件中。

> **依赖。** 复用兄弟仓 `lume-core`（验证门）与 `lume-verified-exec`（链条范式）；LLM
> 生成步骤**可选**（`make demo` 脚本回放无需 LLM）。

## P3：真实外部 Agent 接入（`make demo-mcp`）

把「Lume 生态内的参考实现」推进到**非 Lume 栈外部 Agent 可复用基础设施**：

- **统一 Tool Call Schema**（`contracts/tool-call.schema.json`）：JSON-RPC 2.0 工具调用契约，
  定义 `tools/list` / `tools/call` 与主体/工具/策略/数据绑定字段，与 evidence 契约对齐。
- **MCP-like Tool Gateway**（`gateway/mcp-tool-gateway.mjs`，stdio 传输）：外部 Agent 不接触
  Lume 内部脚本——网关按统一 Schema 校验请求 → 复用 `policy-engine.sh` **执行前授权** →
  仅在 ALLOW 时由受限工具宿主真实执行；DENY 则拦截（无副作用）。每次调用记录
  `input_sha256`/`output_sha256`/`decision` 到会话 JSONL。
- **外部 Agent 驱动**（`gateway/external-agent.mjs`，`stack=claude-code-like`）：作为 MCP
  client 通过 stdio 与网关通信，完成 `read_data → generate_program → machine_verify → execute`，
  导出**契约一致 evidence**（`runtime.kind="mcp-gateway"`），由 `contracts/verify-contract.py`
  **MC-1** 独立校验统一 Schema、网关 provider、decisions 与 tool_calls 对应、DENY 拦截。
- **反例 `make demo-mcp-deny`**：外部 Agent 请求执行未验证程序（`programs/evil.lume`）→
  网关执行前 **DENY** + `intercepted: true` → 无副作用，同一契约仍 INTACT。

> **诚实口径**：这是 **MCP-like JSON-RPC 参考网关**（stdio），非完整 MCP SDK/生产网关；
> 驱动模拟非 Lume 栈 Agent 协议行为，尚未接入真实 Claude Code / Codex 进程；
> 容器 / WASI 沙箱与 Secret Isolation 属于后续 P4。

## P5：Evidence Replay + 环境快照（`make demo-replay`）

把「Evidence Verification」与「Execution Replay」正式拆成两层：

- **环境快照**（`replay/env-snapshot.mjs`，`LUME_REPLAY_SNAPSHOT=1`）：采集 OS/架构、
  Node/Python 版本、`lume-core` 二进制 sha256、数据源 sha256、程序 sha256，写入
  `evidence.replay.environment_snapshot`；契约 **RP-1** 校验快照完整与基线自洽。
- **独立重放 CLI**（`replay/replay-evidence.mjs <evidence.json>`）：从 evidence 取源码重跑
  `lume-core` 与 `gate.sh`，逐字节比对 `stdout_sha256` / `gate_verdict` / `source_sha256`，
  并核对环境快照指纹——输出 `REPLAY OK` / `REPLAY MISMATCH` / `ENV DRIFT`。
- **反例 `make demo-replay-mismatch`**：证据内部自洽（**CONTRACT INTACT**）但重放产物不一致
  → **REPLAY MISMATCH**——证明 Verification（重算记录哈希）≠ Replay（重新执行比对）。
- **反例 `make demo-replay-env-drift`**：工具链指纹漂移 → **ENV DRIFT**，基线不可直接比较。

> **诚实口径**：同环境同输入的受控参考重放，不保证跨机器/跨版本位级一致，
> 不证明业务正确性；完整容器镜像 / 依赖封闭环境快照属后续工作。

## P4：沙箱隔离 + Secret Isolation（`make demo-sandbox`）

把「工具在 Agent 同进程/同环境执行」升级为**受限执行边界**：

- **受限 Worker**（`sandbox/sandbox-worker.mjs`，`LUME_SANDBOX=1`）：四道边界——
  ① 环境白名单（只传 `PATH`/`LANG`，清除宿主 `*_KEY`/`*_TOKEN`/`*_SECRET`）；
  ② 路径白名单（`data/`/`programs/`/`build/`，拒绝 `..` 逃逸；运维可用网关 `--allow-root <dir>` 扩展，客户端请求不能指定路径根）；
  ③ 资源限制（`RLIMIT_CPU` / `RLIMIT_FSIZE` + 墙钟超时 + 输出上限）；
  ④ **Secret Isolation**（`sandbox/secret-guard.mjs` 唯一读取明文密钥，
  Worker 只收一次性不透明 capability token，签名委托守卫）。审计写入
  `evidence.sandbox`，契约 **SB-1** 校验自洽。
- **反例 `make demo-sandbox-deny`**：路径逃逸（`../../../../etc/passwd`）与 CPU 超限
  （`cpu_loop`）→ **SANDBOX DENY** + 无副作用，SB-1 契约仍 INTACT；
  `make demo-sandbox` 另演示宿主带 `LUME_SANDBOX_SECRET` / `OPENAI_API_KEY` 时
  Worker 环境 **0 密钥泄露**、仅持 opaque token。
- **生产容器配置**：`docker/Dockerfile.sandbox` + `docker/sandbox-run.sh`
  （非 root、只读根、无网络 `--network none`、`--cap-drop ALL`、
  `--memory 256m --cpus 1 --pids-limit 64`）。

> **诚实口径**：CI 演示走无需 Docker daemon 的原生受限 Worker（可复现参考隔离，
> 非内核级强隔离）；Docker/WASI 容器配置为生产路径参考，未在 CI 中执行容器；
> 无硬件 TEE（L2b）仍不实现。

## 外部验证：独立 Red Team Agent（`make demo-redteam`）

从「预设单点反例」升级为**独立攻击驱动 + 攻击过程入 Evidence**：

- `redteam/red-team-agent.mjs` 不复用主 Agent 策略，独立枚举并**真实执行** 14 条攻击路径：
  **policy 越权**（未验证程序 / 行越界 / 敏感列）、**Evidence 篡改**（源码 / 事件 / 输出摘要）、
  **Sandbox 逃逸与 Secret 窃取**（路径穿越 / 宿主密钥扫描 / CPU 超限）、**ABAC 绕过**
  （时间窗 / 任务上下文）、**数据版本漂移**、**CA 证书伪造与 OCSP 吊销绕过**。
- 每条攻击实际调用对应防御组件并按真实退出码/输出判定 `blocked | bypass`；
  逐条结果（category / method / target / outcome / detail / defense_exit_code）
  写入独立 Evidence 的 `redteam` 字段，契约 **RT-1** 校验统计自洽且 **0 bypass**。
- 演示结果：**14/14 blocked，0 bypassed**（覆盖 `abac, data-version, evidence, pki, policy, sandbox` 六类）。

> **诚实口径**：这是脚本化、可复现的独立攻击驱动（覆盖已知攻击面），
> **不是**能自主发现未知 0-day 绕过的 LLM Red Team Agent；不替代真实渗透测试。

## 状态

**骨架已实现并端到端验证。** `make demo` 跑通 `planning → codegen → gate →
build → run → evidence → verify-chain`，`CHAIN INTACT`。验收场景：

1. **agent 全链完整**：`analyze.lume` 过 gate（三后端一致 + fuzz + `//@semantic`）→
   清单 → 宿主运行 → `/evidence`（agent 维度）→ `verify-chain` 全绿。
2. **must-reject + 回喂**：`dangling-semantic.lume` 被 gate 拒（语义 `missing_total` 悬空），
   `counter-example` 落盘 `build/gate.log` 供 LLM 重试消费。
3. **篡改检测**：改一字节源码 → `verify-chain` 在 `source` 断链并指出断点。
4. **未授权拦截**：execute 尝试运行未验证程序 → policy 在执行前拦截（无副作用）→
   evidence 记录 `denial` + `chain.execution.status=denied-by-policy`。
5. **多 Agent DAG**：`evidence.dag`（协作 + 审批 + 恢复 + 汇聚），`verify-chain` 校验结构。
6. **真实 LLM**：`--llm`（LLM 写程序 → gate 验证 → 反例回喂重试）；CI 用 mock 端点覆盖。

## 快速运行

```bash
# 脚本回放（无需 LLM）：planning -> codegen -> gate -> build -> run -> evidence -> verify-chain
make demo

# 篡改检测（应断链）
make demo-tamper

# must-reject（gate 拒 + counter-example）
make demo-reject

# 多 Agent DAG 视图（协作 + 审批 + 恢复 + 汇聚）
make demo-dag

# 未授权拦截（execute 越权 → policy 执行前拦截）
make demo-unauthorized

# 人工审批（approval 绑定 run_id + event_id + input_hash）
make demo-approval

# 审批后参数被替换（appr.params 断链）
make demo-approval-tamper

# 失败恢复（execute 失败 → recovery → 重试成功）
make demo-retry

# 多 Agent 协作（真实独立复核 + 权限隔离 + 合并）
make demo-multi

# P2 契约：参考 adapters（Node + TS + Rust）→ 契约一致 evidence → verify-contract 独立重算
make contract

# P2 契约属性测试：随机程序 fuzz 三栈（canonical/source_sha256/gate_verdict 一致 + 契约全绿）
make fuzz-contract

# P2 宿主 Agent 真实接入：宿主真实工具 → 契约一致 evidence → verify-contract 独立校验
make host-demo

# Evaluator：预定义验收标准 → 独立 Evaluator 判定（任务交付可验证）
make demo-eval

# Evaluator 反例：错误数据源 → 链条完整但 evaluator REJECT（完整 Evidence ≠ 正确 Agent）
make demo-eval-wrong-source

# 数据输入边界：原生 CSV/JSON → Schema 自动识别 → 版本管理 → 独立 Evaluator ACCEPT
make demo-external

# 数据输入反例：错误数据源（orders）→ 链条完整但 evaluator REJECT（版本指纹可追溯）
make demo-external-wrong-source

# 数据源版本管理：改原始 CSV → version 变化 → 快照保留
make demo-external-version

# Agent 身份认证：身份密钥 + 短期凭证 + tool-level capability → evidence.authentication
make demo-auth

# 身份认证反例：凭证过期 → 工具未认证（身份不是声明）
make demo-auth-expired

# 身份认证深化：外部 CA 签发身份证书（信任链 CA→agent）+ 身份密钥守卫（私钥隔离）
make demo-ca

# 身份认证深化反例：篡改 CA 证书（换公钥）→ 信任链断（身份不可冒用）
make demo-ca-tamper

# 授权深化：capability 细粒度到数据行/列（请求范围 → policy-engine 按范围判定）
make demo-capability

# 授权深化反例：请求 rows 超出数据范围 → DENY + capability 不覆盖（执行前拦截）
make demo-capability-overscope

# 授权深化 2：列级权限 + 行级过滤下推（角色按敏感度分权，授权范围下推数据层）
make demo-column

# 授权深化 2 反例：请求敏感列（PRICES）→ DENY + capability 不覆盖（执行前拦截）
make demo-column-sensitive

# 授权深化 3：范围与数据版本绑定（capability 绑定 data-ver=version@sha256[:12]）
make demo-data-version

# 授权深化 3 反例：数据源更新 → 旧授权版本漂移 → DENY + 不覆盖（须重新授权）
make demo-data-version-drift

# 授权深化 4：动态属性策略 ABAC（subject + resource + environment 实时组合判定）
make demo-abac

# 授权深化 4 反例：时间窗过期 / 任务上下文不匹配 → ABAC default-deny → 执行前拦截
make demo-abac-deny

# 授权深化 5：列级加密（AES-256-GCM）+ 凭证派生列级解密授权
make demo-col-crypto

# 授权深化 5 反例：未授权敏感列保持密文（策略 DENY + 无解密钥）
make demo-col-crypto-deny

# P3：非 Lume 外部 Agent 经 MCP-like Tool Gateway 接入 → 契约一致 evidence
make demo-mcp

# P3 反例：外部 Agent 请求未验证程序 → 网关执行前 DENY（无副作用）
make demo-mcp-deny

# P5：环境快照 + 独立 Execution Replay CLI
make demo-replay

# P5 反例：证据自洽但重放产物不一致 / 环境快照漂移
make demo-replay-mismatch
make demo-replay-env-drift

# P4：沙箱隔离 + Secret Isolation（受限 Worker + 密钥守卫）
make demo-sandbox

# P4 反例：路径逃逸 / CPU 超限 → SANDBOX DENY
make demo-sandbox-deny

# 外部验证：独立 Red Team Agent 真实执行 14 条攻击路径 -> 攻击过程入 Evidence (RT-1)
make demo-redteam

# 插件化独立 Evaluator：数值指标 + 领域规则 + 独立测试预言机
make demo-eval-plugins
make demo-eval-plugins-reject

# 身份认证深化 2：多级 CA 信任链（根 CA → 中间 CA → Agent）
make demo-ca-chain

# 身份认证深化 2 反例：吊销证书 → 第三方拒绝（CRL，全生命周期可追溯）
make demo-ca-revoke

# 身份认证深化 3：OCSP 在线状态（HTTP）+ 短命证书（GOOD）
make demo-ocsp

# 身份认证深化 3 反例：吊销 → OCSP 在线 REVOKED → 验证拒绝（fail-closed）
make demo-ocsp-revoke

# 身份认证深化 3：短命证书过期自动续签（身份公钥不变、吊销窗口 <= TTL）
make demo-short-cert

# 可信根：append-only 事件日志 + 只读 Evidence 存储 + 可信时间戳
make demo-trustroot

# 可信根反例：篡改 append-log 历史 → 哈希链断
make demo-trustroot-tamper

# 签名密钥轮换/撤销：rotated/revoked 密钥签名不再受信
make demo-key-rotate

# P2 Attestation：签名预言机（Ed25519，私钥隔离）→ 外部公钥独立验证
make demo-attest

# P2 Attestation（远端签名服务）：私钥只在服务端（HTTP）→ 外部公钥独立验证
make demo-attest-remote

# 一键回归（MCP 网关 / Lume 源码闭环 / 验收模板 / 沙箱 / 重放 / 加固 / 信任域）
# 注意：`make clean` 只清 build/，evidence/ 默认保留（需清证据时用 `make clean-evidence`）
make check-regression

# 真实 LLM 生成（需 LLM_API_KEY + OpenAI 兼容端点）
make demo-llm

# 可交互 Web 演示：http://127.0.0.1:8787/
make web
```

## Web 交互演示（端到端）

`make web` 起一个零依赖 Web 服务（Python stdlib），让**用户输入一个数据分析任务**，
在浏览器里**实时观察 Agent 全链路**推进，最后**查看 Evidence（agent 维度）**：

- **输入**：预置任务下拉 + 自由文本，场景选择（must-pass / must-reject / 多 Agent DAG），LLM 开关（可选）。
- **实时**：7 阶段流水线（planning → tool_calls → codegen → verify → build → execute → evidence）
  逐个点亮；日志实时滚动；链判定横幅（`CHAIN INTACT` / `CHAIN BROKEN`）。
- **Evidence**：结束后展示完整证据 JSON（task / model / planning / tool_calls / chain），
  并渲染**事件级时间线**（planning → tool_call → codegen → verify → build → execute → result，
  每个事件含 event_id / parent 链接 / input_hash / output_hash / 签名标记）。
- **多 Agent DAG**：选「多 Agent DAG」场景，用 **SVG 分层 DAG** 渲染 `evidence.dag`——
  第二 Agent 并行复核分支 + 人工审批（verify→build）+ 失败恢复（execute→retry）+ result 汇聚，
  合成节点虚线 + 徽章（✓ 审批 / 🔄 恢复 / ⇥ 汇聚），图例按 agent 着色。
- **must-reject**：选「验证拒绝」场景，`verify` 标红，日志给出 counter-example（语义悬空诊断）——
  直观展示「机器拒 + 反例回喂」。

服务端复用 `scripts/agent-run.sh`（`TASK`/`PROG` 注入用户任务与种子程序），进度与证据落盘
`build/progress/`（页面刷新后仍可查）。文件：`server/demo_server.py`（API：`/api/run`、`/api/run/<id>`、
`/api/evidence/<id>`、`/api/tasks`）+ `server/index.html`（前端）。

> 说明：默认是**脚本化回放**（canned 决策 + 种子程序，无 LLM）；`make web-llm` / 勾选 LLM 开关
> 才走**真实 LLM 生成**（`scripts/llm-generate.sh`）。LLM 写程序 → 机器 gate 验证 → 拒绝则把
> counter-example 拼进提示词**重试**（默认 3 次）——「AI 写、机器验、机器教」的闭环也适用于 Agent。
> 需 `LLM_API_KEY` + `LLM_BASE_URL`（OpenAI 兼容 `/chat/completions`）+ `LLM_MODEL`（默认 `gpt-4o-mini`）。
> 产物写到 `build/llm-generated.lume`（不覆盖种子程序），作为本链的 `program.path`。
> "可复现"限定为链条记录的确定性部分——不覆盖外部数据源、模型响应、非确定性工具调用的完全重放（见 PLAN.md §8）。

## `/evidence` 端点（agent 维度）

复用宿主 `agent-httpd` 的 `/evidence`（`LUME_EVIDENCE_DIR` 指向 `evidence/`）：
`GET /evidence` 索引、`GET /evidence/<run_id>` 完整执行证据记录（含 `agent`
维度：task / model / planning / tool_calls）。只读 GET/HEAD，写方法 405；
`run_id` 按安全文件名校验，杜绝路径穿越。

## 复用清单

| 需要 | 现成来源 |
|---|---|
| 类型检查 + 三后端一致 + fuzz + 语义核对 | `lume-core/scripts/verify-ai-lume.sh` + `verify-ai-semantics.sh` |
| 构建清单 + 每腿 stdout sha256 | `scripts/build-manifest.sh`（本仓，复用 lume-verified-exec 逻辑） |
| 执行 + 证据链 + `/evidence` 端点 | `scripts/run-verified.sh` + agent-httpd `/evidence` |
| Agent 规划/工具调用记录 | `scripts/agent-run.sh`（新建） |
| 宿主运行时 / 语言本体 | `work/lume/lume`（agent-httpd）/ `work/lume/lume-core` |

## 目录

```
lume-verified-agent/
├── PLAN.md                 # 设计：Agent 级链条、不变量、数据流、验收场景
├── README.md / README.zh.md
├── Makefile                # demo / demo-llm / demo-reject / demo-tamper / clean
├── data/sample.lume        # 数据源（平行数组导出）
├── programs/
│   ├── analyze.lume        # must-pass：Agent 生成的数据分析脚本（三后端一致）
│   └── dangling-semantic.lume  # must-reject：语义悬空
├── scripts/
│   ├── agent-run.sh        # ① 编排：planning→tool_calls→codegen→gate→build→run→evidence→verify-chain
│   ├── gate.sh             # ② 跑验证门
│   ├── build-manifest.sh   # ③ 构建清单（sha256 锚点）
│   ├── run-verified.sh     # ④ 宿主运行 + Agent 级证据
│   └── verify-chain.sh     # ⑤ 重算哈希验链 / 篡改检测
├── docs/ARCHITECTURE.md    # 数据流图 + 链条不变量 + 诚实口径
├── docs/design-p2.md       # P2 设计：跨语言 Verification Adapter + Execution Attestation（设计，非实现）
├── contracts/              # P2 契约层（语言无关）：evidence.schema.json + chain-invariants.md + verify-contract.py
├── adapters/js/            # P2 参考 adapter（Node/JS，非 lume-core 栈）：reference-adapter.mjs
├── adapters/ts/            # P2 参考 adapter（TypeScript，Node 原生 type-stripping）：reference-adapter.mts
├── adapters/rust/          # P2 参考 adapter（Rust，非 lume-core 栈）：Cargo 项目（gate+runtime+evidence）
├── adapters/host/          # P2 宿主 Agent 真实接入：host-adapter.mjs（真实工具 → 契约一致 evidence）
├── attestation/            # P2 Attestation（L2）：keygen + signing-oracle（私钥隔离）+ signing-oracle-server（HTTP 私钥服务端）+ oracle-client + verify-attestation
├── server/
│   ├── demo_server.py      # 可交互 Web 后端（/api/run、/api/evidence、/api/tasks）
│   └── index.html          # 前端：任务输入 + 7 阶段实时流水线 + Evidence 查看
├── build/                  # 产物（manifest.json / agent-plan.json / gate.log）
└── evidence/               # 追加式运行证据（agent 维度）
```

## 数据表示说明

Lume 原生后端对 **struct 数组元素的字段访问**（`rows[i].field`）有限制（text
后端生成错误 LLVM），故 demo 用**平行数组**（`string[]`/`float[]`/`int[]`）——
三后端逐字节一致的最稳表示。读外部 CSV/JSON（`read_file`+`json`）是待定决策
（`PLAN.md` §8 D），需原生数据内建或显式类型才能保持三后端一致。

## 相关文章

- [Verified Agent 落地：让一个 Agent 完成真实任务，而且每一步都可审计](https://erishen.cn/lume-verified-agent/)
- [Verified Agent 架构导读：Core / Governance / Trust（含 5 分钟入口）](https://erishen.cn/verified-agent-architecture/)
- [Verified 专题（建议阅读顺序）](https://erishen.cn/series/verified/)
- 在线项目页：[erishen.cn/projects/verified-agent](https://erishen.cn/projects/verified-agent/)
