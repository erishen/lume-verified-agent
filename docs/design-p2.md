# P2 设计 — 跨语言 Verification Adapter + Execution Attestation

> 状态：**设计文档（非实现）**。对应 `PLAN.md` §8 D/E 的「待定决策」，评审路线图 P2
> （跨语言 / Attestation）——设计而非实现。
>
> 本文档描述两件事的**设计契约**，不改动任何行为；实现与否由后续决策（见 §6）。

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
L2  attested            私钥/度量离开执行环境          —— 设计（本文档）
```

- **L0**：篡改者能重写源码+manifest 就能伪造。仅防意外/低级篡改。
- **L1**：来源认证，但 key 与 runtime 同环境 → 密钥被环境攻破即失效。
- **L2**：被证明的**执行环境本身**不可被进程内攻破（TEE）或私钥不落执行环境（签名预言机）。

### 3.2 L2 两种方案（设计契约）

```
方案 A — Signing Oracle（远端签名，不依赖硬件）
  Evidence ──▶ 签名服务（私钥隔离，不在执行环境）
                  │  签名 + 验证者公钥 + signed_payload_sha
                  ▼
  evidence.attestation = {
    algo: "signing-oracle",
    signer: "https://attest.example.com",
    key_id: "...",
    signature: "...",            // HMAC/Ed25519，私钥在服务端
    signed_payload_sha: "..." }

方案 B — TEE Remote Attestation（硬件证明）
  Execution（enclave 内）──▶ 本地证明 quote（PCR/度量 + 代码哈希）
                                  ▼
  evidence.attestation = {
    algo: "tee-quote",
    tee: "SGX|SEV|TrustZone",
    quote: "...",                 // 硬件签名
    measurement: { program_sha256, runtime_version },
    verifier: "attestation-service" }
```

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

## 6. 落地步骤（后续，需另行决策）

1. **契约先行**：`contracts/evidence.schema.json` + `contracts/chain-invariants.md`。
2. **一个参考 adapter**（建议 TS 或 Rust，独立于 lume-core 栈）验证契约可满足。
3. **attestation 设计评审**：确认 L2 方案 A/B 的取舍（硬件可用性 / 签名服务运维成本）。
4. **CI 契约测试**：各语言 adapter 产出 fixture 证据 → 同一 `verify-chain` 校验通过。

> 本文档只到「设计」为止；实现需单独确认（与 PLAN §8 D/E 的待定口径一致）。
