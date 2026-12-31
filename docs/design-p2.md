# P2 设计 — 跨语言 Verification Adapter + Execution Attestation

> 状态：**设计文档 + 实现状态标注**。本文档保留设计契约的叙述；**实现已落地**（参考实现口径）：
> - **跨语言契约**（§2）——`contracts/evidence.schema.json` + `contracts/chain-invariants.md` +
>   `contracts/verify-contract.py`（语言无关独立重算）+ **三个参考 adapter**：
>   `adapters/js/`（Node/JS）+ `adapters/ts/`（TypeScript）+ `adapters/rust/`（Rust），均非 lume-core 栈；
>   lume 栈 evidence 带 `contract`+`source`（可独立重算）。`make contract` 验证 **Python/JS/TS/Rust
>   四栈产出同一契约**，篡改断契约（commit `d197356`/`615a97c`/`5acbbed`）。
> - **Execution Attestation**（§3，方案 A）——`attestation/` 签名预言机 Ed25519：**本地独立进程**
>   （`signing-oracle.mjs`）+ **远端 HTTP 服务**（`signing-oracle-server.mjs`，私钥只在服务端，
>   客户端 `oracle-client.mjs` 从不接触私钥）。`make demo-attest` / `make demo-attest-remote`
>   （commit `7f349b1`/`390ba9a`）。
> - **方案 B（TEE 硬件级隔离）仍为设计**——本机进程/HTTP 服务隔离 = 参考实现；
>   真·跨机器 / 硬件级私钥隔离需 TEE（诚实口径）。
>
> 本文档描述两件事的**设计契约**；实现状态见上（对应 `PLAN.md` §5 已实现表 + §8 D/E）。

---

## 0. 一句话

把当前**单语言、tamper-evident** 的参考实现，扩展为：
1. **跨语言 Verification Adapter**——不同语言/宿主产出的 Agent 证据遵循**同一份契约**
   （schema + 链条不变量），校验器语言无关地重算。
2. **Execution Attestation**——把「sha256 重算（tamper-evident）+ 可选 HMAC（来源认证）」
   升级为「**执行环境证明**（attested）」，私钥/度量离开被证明的执行环境。

两者都不改变 `events[]` 证据链的**结构与可验证性**，只在契约层和环境层扩展。

---

## 1. 现状与缺口

### 1.1 现状（已实现，见 `docs/ARCHITECTURE.md`）

```
planning → tool_calls → codegen → verify → build → execute → evidence
```

- **验证**：复用 lume-core 三后端 gate（interp / IR-text / libLLVM stdout pairwise 一致
  + `//@semantic` 结构检查）。
- **证据**：`events[]` 独立事件（event_id / parent / sequence / input_hash / output_hash /
  timestamp / 可选 HMAC signature）+ `chain` 不变量 + `agents`（多 Agent 协作）。
- **安全强度**：`sha256` 重算 = **tamper-evident**（可重写源码+manifest 者能伪造）；
  设 `LUME_EVIDENCE_KEY` 时加 HMAC-SHA256 = **来源认证**（强度取决于 key 管理）。

### 1.2 缺口（P2 要回答的两个问题）

| 缺口 | 当前 | 目标 | 评审点名 |
|---|---|---|---|
| **跨语言** | 验证 gate 是 lume-core（单一语言栈）；跨 Python/TS/Rust 无法复用 | 各语言/宿主实现**契约一致的 adapter**，校验器语言无关 | P2 跨语言 |
| **环境证明** | 密钥与 runtime 同环境，HMAC 不能防密钥窃取/环境攻破 | 私钥/度量离开被证明环境（TEE / 远端签名） | P2 Attestation |

---

## 2. 跨语言 Verification Adapter 设计

### 2.1 核心思想：契约先行，适配器后置

链条不变量与 `/evidence` 范式**本身语言无关**（都是 sha256 重算 + JSON schema）。
跨语言的关键不是「复用 lume 验证器」，而是「各语言各自实现 gate + 执行环境 +
证据采集，但产出**同一份契约**」，这样 `verify-chain` 可以语言无关地校验。

```
lume-verified-agent/
  contracts/                     # 契约层（语言无关）
    evidence.schema.json         # 证据 schema（版本化，/events、/chain、/agents）
    chain-invariants.md          # 链条不变量清单（谁对谁哈希、唯一根、单汇聚）
  adapters/                      # 适配器层（每语言一个）
    python/     gate.py + runtime.py + evidence.py
    typescript/ gate.ts + runtime.ts + evidence.ts
    rust/       gate.rs + runtime.rs + evidence.rs
  verifiers/
    verify-chain.py              # 语言无关校验器（只消费契约 + evidence JSON）
```

### 2.2 Adapter 接口契约

每个语言实现**同一组签名**（伪代码，语言无关）：

```ts
interface VerificationAdapter {
  // ① gate：调用本语言/宿主自己的验证器，产出统一判定
  gate(program: Program): GateVerdict
  //    GateVerdict = { verdict: "pass"|"reject", gate: string, version: string,
  //                    evidence_sha256: string }   // 语言无关地表示「通过哪道门」

  // ② runtime：在本语言执行环境中运行程序，采集可复现产物
  execute(program: Program, args: string[]): ExecResult
  //    ExecResult = { stdout_sha256: string, exit: number,
  //                   stdout_lines: string[] }     // stdout_sha256 为契约核心

  // ③ evidence：把 plan / tool_calls / gate / exec 组装成契约一致的 Evidence
  evidence(input: AgentInput): Evidence
  //    Evidence = { agent, task, model, planning, tool_calls,
  //                 events: Event[], chain: Chain, agents?: AgentMeta[] }
}
```

### 2.3 契约不变量（各语言必须一致）

`verify-chain` 语言无关地校验（与现有 `verify-chain.sh` 同逻辑，但消费契约）：

| 不变量 | 规则 |
|---|---|
| `events.unique` | event_id 唯一、sequence 单调 |
| `events.parent` | 线性链：parent_event_id 逐一链接（root null → result） |
| `events.dag.*` | 多 Agent：唯一根（planning）、单汇聚（result）、parent 引用存在 |
| `events.hash` | 每事件 input_hash / output_hash = sha256(data) / sha256(output) |
| `chain.source` | chain.source_sha256 与 program sha256 一致 |
| `chain.gate` | chain.gate_verdict 与 verify 事件 verdict 一致 |
| `agents.*` | 权限隔离（不继承 execute）+ 独立复核 + 汇聚 |

**契约 canonical 规范**（`sha256` 的输入序列化，P0-1）：`sort_keys` + 紧凑分隔符 +
**`ensure_ascii=False`（字面 UTF-8）** + **ECMAScript 数字格式**——权威定义与四栈实现见
[`contracts/CANONICAL.md`](../contracts/CANONICAL.md)，校验 `make contract` / `make fuzz-contract` / `make golden`。


### 2.4 跨语言边界（诚实声明）

- 跨语言**不是**「复用 lume 验证门」——lume-core 的 `verify-ai-lume.sh` / `verify-ai-semantics.sh`
  只适用于 Lume 程序栈。
- 每个 adapter 的 gate 是**语言自身/宿主自身**的验证器（TS → `tsc` + 运行时校验；
  Rust → `cargo` + 测试；宿主 Agent → 其自带验证门）。
- 契约保证的是「**证据可被第三方独立校验**」，不是「跨语言程序互相验证」——
  `verify-chain` 只信任契约一致，不信任语言实现细节。

---

## 3. Execution Attestation 设计

### 3.1 强度分层（升级路径）

```
L0  tamper-evident      sha256 重算（默认）            —— 已实现
L1  origin-verifiable   可选 HMAC-SHA256（LUME_EVIDENCE_KEY）—— 已实现
L2  attested            私钥/度量离开执行环境          —— 方案 A 已实现 / 方案 B 设计
```

- **L0**：篡改者能重写源码+manifest 就能伪造。仅防意外/低级篡改。
- **L1**：来源认证，但 key 与 runtime 同环境 → 密钥被环境攻破即失效。
- **L2**：被证明的**执行环境本身**不可被进程内攻破（TEE）或私钥不落执行环境（签名预言机）。

### 3.2 L2 两种方案（方案 A 已实现 / 方案 B 设计）

```
方案 A — Signing Oracle（远端签名，不依赖硬件）—— ✅ 已实现（7f349b1 / 390ba9a）
  Evidence ──▶ 签名服务（私钥隔离，不在执行环境）
                  │  签名 + 验证者公钥 + signed_payload_sha
                  ▼
  evidence.attestation = {
    algo: "signing-oracle",
    signer: "https://attest.example.com",   // 参考实现：本地进程 / 远端 HTTP 服务
    key_id: "...",
    signature: "...",            // Ed25519，私钥在服务端（本地进程或远端 HTTP）
    signed_payload_sha: "..." }

方案 B — TEE Remote Attestation（硬件证明）—— 📋 设计（无硬件，细化见 §3.2.1）
  Execution（enclave 内）──▶ 本地证明 quote（PCR/度量 + 代码哈希）
                                  ▼
  evidence.attestation = {
    algo: "tee-quote",
    tee: "SGX|SEV|TrustZone",
    quote: "...",                 // 硬件签名
    measurement: { program_sha256, runtime_version },
    verifier: "attestation-service" }
```

#### 3.2.1 方案 B（TEE）细化——硬件选型与远程证明流程（设计，未实现）

**硬件选型**（主流 TEE 平台；无真实硬件 → 纯设计，不实现）：

| 平台 | 机制 | 证明类型 | 适用/备注 |
|---|---|---|---|
| Intel SGX | CPU enclave | ECDSA/EPID quote | 需 SGX 硬件 + 驱动；较成熟 |
| Intel TDX | VM 信任域 | TD quote | 较新；云厂商（Azure/阿里）支持 |
| AMD SEV-SNP | VM 信任域 | SNP report | 支持较广（AWS/GCP/Azure） |
| ARM CCA | Realm 管理 | RMM 证明 | 移动/嵌入；较新 |
| AWS Nitro Enclave | 托管 enclave | attestation document | 云托管；常配合 KMS 解封私钥 |
| Azure Confidential Computing | 托管 | SGX/SEV-SNP quote | 云托管；无需自管硬件 |

**远程证明流程**（enclave 内签名 evidence）：

```
① TEE 启动 → enclave 生成 non-exportable 私钥（CPU 禁止导出）+ 本地证明 quote
     quote 含：enclave 度量（代码哈希 + runtime 版本 + 公钥）+ 新鲜度（nonce/计数器）
② evidence 组装 → 在 TEE 内对 canonical（去 signature/attestation）Ed25519 签名
③ evidence.attestation = {
     algo:"tee-quote", tee:"<SGX|SEV|CCA|...>", quote:"...",
     measurement:{ program_sha256, runtime_version, public_key },
     verifier:"attestation-service" }   // 附加字段，不改 events[]/chain（§3.3）
④ 验证端：校验 quote（硬件签名 + 度量匹配 + 新鲜度）→ 用 quote 内绑定公钥验签 evidence
```

**关键属性**（对比方案 A）：
- **私钥永不离开 TEE**（non-exportable）——比方案 A 的「服务端文件 chmod 600」更强；
  方案 A 是**软件隔离**（私钥不落执行环境），方案 B 是**硬件隔离**（执行环境本身不可攻破）。
- **度量绑定**：quote 的 measurement 绑定程序/运行时哈希——证明「签名的是被验证的那份代码」。
- **防回滚/重放**：quote 含 nonce/新鲜度，验证端校验。
- **接口一致**：`attestation` 结构同构（附加字段），验证端 L2 校验交给 attestation 验证器，
  `verify-contract` / `verify-chain` 不因 L2 方案改变。

**诚实口径**：无真实 TEE 硬件 / 云托管 → 方案 B 为纯设计，不实现。生产取舍——方案 A
运维简单（一个签名服务），方案 B 更强但需硬件/托管 + 证明服务运维；TEE 的**度量新鲜度 /
证明服务信任链**是独立课题。

### 3.3 Attestation 不改变证据链结构

- `attestation` 是 `evidence` 的**附加字段**，不改变 `events[]` / `chain` 结构。
- `verify-chain` 在 L0/L1 校验通过后，**若存在 attestation** 再校验其签名/quote
  （交给 attestation 验证器），不重做链校验。
- 分层决策：默认 L0；`LUME_EVIDENCE_KEY` → L1；`LUME_ATTESTATION=1` + 服务/TEE → L2。

---

## 4. 跨语言 + Attestation 组合（端到端）

```
[宿主 A: Python]  gate(runtime校验) → execute → evidence.py ─┐
[宿主 B: TS]      gate(tsc)          → execute → evidence.ts ─┤  契约一致
[宿主 C: Rust]    gate(cargo)        → execute → evidence.rs ─┘
                                                                  │
                                            契约 schema + chain-invariants（语言无关）
                                                                  │
                                        verify-chain（语言无关）──┤ sha256 重算 + 契约
                                                                  └ attestation 校验（若 L2）
```

- 三个宿主各自产出**契约一致的 evidence**（可被同一 `verify-chain` 校验）。
- 若宿主在 TEE/签名环境下执行，`evidence.attestation` 附加环境证明，
  第三方既可独立重算（L0/L1），也可验证环境（L2）。

---

## 5. 边界与非目标

- **不宣称**：业务正确性证明、形式化验证（同 `docs/ARCHITECTURE.md` Honest scope）。
- **不做**：让 Lume 验证器直接验证 TS/Rust 程序（语言栈不同，非目标）。
- **不承诺**：TEE 硬件实现；`attestation` 只描述契约，实现取决于硬件/服务可用性。
- **保持**：`events[]` / `chain` / `agents` 结构与现有实现兼容（契约向后兼容）。

---

## 6. 落地步骤与状态

1. **契约先行** ✅ —— `contracts/evidence.schema.json` + `contracts/chain-invariants.md`
   （`d197356`）。
2. **参考 adapter 验证契约可满足** ✅ —— 三个参考 adapter（Node/JS `615a97c` 前的 `d197356`、
   Rust `615a97c`、TypeScript `5acbbed`），均非 lume-core 栈，`make contract` 四栈互认。
3. **attestation 设计评审与实现** ✅（方案 A）——本地独立进程（`7f349b1`）+ 远端 HTTP 服务
   （`390ba9a`）；方案 B（TEE）评审通过但未实现，保持设计（硬件可用性待定）。
4. **CI 契约测试** ✅ —— 各语言 adapter 产出 fixture evidence → 同一 `verify-contract` 校验通过
   （CI demo workflow：JS/TS/Rust + lume 栈全 INTACT）。

> 实现状态见文档头部；方案 B（TEE）与跨机器远端签名服务为**后续**（需硬件/部署决策）。
