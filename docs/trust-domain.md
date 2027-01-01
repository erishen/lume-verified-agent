# 信任域边界（Trust Domain）

> P1 动作 5（2026-12-31）。演进目标：`[Agent/Gateway/Sandbox]` ──契约──▶
> `[Policy/Evaluator/Replay]` ──签名──▶ `[Signing Oracle / Immutable Store / External Verifier]`。
> 逻辑独立 ≠ 信任域独立：本文件明确执行侧与验证侧的边界、已实现的分离、与演进路径。
> 校验：`make demo-trust-domain`（信任域边界自检 + 远端签名预言机私钥隔离）。

## 1. 两个信任域

| 域 | 组件 | 信任假设 | 职责 |
|---|---|---|---|
| **执行侧** | `scripts/agent-run.sh` · `gateway/` · `sandbox/` · `adapters/` · `scripts/{gate,run-verified,policy-engine}.sh` | 执行环境可能被污染（Agent 不可信、工具可能越权） | 生成代码、执行、采集证据、策略判定、沙箱隔离 |
| **验证侧** | `contracts/verify-contract.py` · `attestation/{verify-attestation.mjs,lib.mjs}` · `evaluator/evaluate-plugins.mjs` · `replay/{replay-evidence.mjs,third-party-verify.mjs}` | **不信任执行侧**：只消费契约 + evidence + 外部公钥 | 契约重算、验签、独立验收、独立重放复核 |

**边界规则**：验证侧**不依赖执行侧代码**（import/require 检查）、**不引用私钥**、验证用**外部可信公钥**（`--pub`）、**私钥只在签名预言机服务端**。

## 2. 已实现的分离（`make demo-trust-domain` 验证）

1. **验证侧逻辑独立**：7 个验证侧组件（verify-contract / canonical / verify-attestation / lib / evaluate-plugins / replay ×2）只依赖标准库 + 契约层，**不 import 执行侧**（agent-run / gateway / sandbox / adapters / auth 执行侧）——自检 `scripts/trust-domain-check.mjs`。
2. **L2a 远端签名预言机**（私钥服务端隔离）：
   - `attestation/signing-oracle-server.mjs`：HTTP 服务（`GET /pubkey`、`POST /sign`），私钥**只在服务端进程**读取。
   - `attestation/oracle-client.mjs`：客户端 POST evidence、收 attestation，**从不接触私钥**（无 `--key`）。
   - `attestation/verify-attestation.mjs`：验证强制 `--pub`（**外部可信公钥**），不默认信任嵌入公钥。
3. **第三方独立复核**：`replay/third-party-verify.mjs` 用第三方自己的 lume-core 构建重放，验证执行产物位级一致（评审 P2，见 TODO 备注）。

## 3. 演进路径（信任域完全独立）

已实现的是**逻辑 + 凭据**分离。信任域完全独立仍需（后续演进，非本轮）：

| 阶段 | 现状 | 目标 |
|---|---|---|
| 1. 签名预言机分离 | **2027-01-01 跨物理机器**：attestation/TS 私钥只在腾讯云 B（0700 root），A 从不接触（§9） | 独立 PKI / HSM 托管 |
| 2. 执行宿主分离 | **2027-01-01 容器化 + 跨物理机器**：`exec-host.key` 只在本机 A，B 只持带外公钥（§5、§9） | WASI / 硬件 TEE |
| 3. 验证侧独立进程 | **2027-01-01 跨物理机器**：B 上 `unshare -n` + nobody + 只读 bundle 隔离验证（§4、§9） | 硬件 TEE / 第三方运维者 |
| 4. 不可变存储 | **2027-01-01 网关证据接入 TR-2 + 远端不可变存储**（append-only 日志 + 0444 只读存储，同宿主及腾讯云 B，§7、§9） | 内容寻址归档 / 多副本共识 |

**诚实口径**：验证侧逻辑独立 + 私钥服务端 + 外部公钥已达成；**2027-01-01 跨物理机器信任根分离已落地**（§9，本机 ↔ 腾讯云，两台真实物理机、不同内核/root 域、私钥物理分离）；但跨机传输仍依赖 SSH 凭据（非 HSM / 独立 PKI），远端隔离为 OS 命名空间（非硬件 TEE）。

## 4. 跨管理域分离（容器化，2027-01-01，`make demo-cross-domain`）

把上表第 1–3 行推进到**跨管理域**：用真实容器隔离（不同文件系统 / 进程 / 网络命名空间、不同 UID、无共享文件除显式只读挂载）：

| 域 | 形态 | 隔离手段 |
|---|---|---|
| **执行侧** | Host | 经 HTTP 请求签名（客户端从不接触私钥） |
| **签名预言机** | `node:24-slim` 容器（`lume-oracle-crossdomain`，`127.0.0.1:8735`） | 私钥**只挂载到此容器**（`-v oracle-key:/key:ro`），其余容器无此挂载 |
| **验证侧 · 契约** | `python:3.12-slim` 容器 | `--network none --read-only --cap-drop ALL --security-opt no-new-privileges --user <uid>`，bundle 只读挂载 |
| **验证侧 · 验签/验收** | `node:24-slim` 容器 | 同上；**信任根带外**：`--pub trusted-pub.pem` 来自预言机 `/pubkey` 端点，而非 evidence 内嵌 `public_key` |
| **验证侧 · 执行宿主回执** | `node:24-slim` 容器 | 同上；`verify-receipt --pub exec-host-pub.pem`（外部执行宿主公钥，来自执行侧发布，不取自 evidence 内嵌 `public_key`）——绑定 Gateway Observation ↔ Server Execution Record |

**验证侧 bundle 只含**：`contracts/{verify-contract.py,canonical.py}` · `attestation/{verify-attestation.mjs,verify-receipt.mjs,lib.mjs}` · `evaluator/{evaluate-plugins.mjs,tasks.json,acceptance-*.json,plugins/*}` · `data/raw/inventory.csv` · `evidence.json` · `trusted-pub.pem` · `exec-host-pub.pem`——**无执行侧代码、无 `.key`、无 `PRIVATE KEY`**（脚本断言）。

**结果（20/20 断言）**：

| 断言 | 结果 |
|---|---|
| C1 执行侧经 HTTP 调预言机容器签名（私钥只在预言机容器） | ✓ `signer=remote-signing-oracle`，`/pubkey` 可达 |
| C2 验证容器（python）`verify-contract` | ✓ **CONTRACT INTACT** |
| C3 验证容器（node）`verify-attestation --pub` 外部公钥 | ✓ **ATTESTATION OK** |
| C3b 验证容器（node）`verify-receipt --pub` 外部执行宿主公钥 | ✓ **RECEIPT OK**（Gateway Observation ↔ Server Execution Record 绑定：seq/program/stdout/exit/gate） |
| C4 验证容器（node）`evaluate-plugins --task autonomous-loop` | ✓ **ACCEPT** |
| C5 篡改 evidence（`source` 改一行）→ 契约 FAIL + 验签 BROKEN | ✓ |
| C5b 篡改执行记录（`output.stdout_sha256`）→ 回执 **RECEIPT BROKEN** | ✓ |
| C6 伪造签名（攻击者密钥，内嵌攻击者公钥）→ 验签 BROKEN（外部 `--pub` 不认） | ✓ |
| C6b 伪造执行宿主回执（攻击者密钥重签）→ **RECEIPT BROKEN** | ✓ |
| C7 无 `--pub` → 拒绝（exit 2） | ✓ |
| C8 bundle / 验证容器无执行侧代码、无私钥 | ✓ |

**执行宿主签名回执（2027-01-01）**：网关在授权 `execute` 时由执行宿主（`gateway/execution-receipt.mjs`，私钥 `--exec-key` 只在网关进程，chmod 600）对执行记录签名——payload `{seq, program_sha256, data_sha256, stdout_sha256, exit, gate_verdict, executed_at, host}`——写入 `evidence.execution.receipt`；`provenance.binding` 标注 `execution_receipt_present/self_consistent/bound`。验证侧用**外部执行宿主公钥**（`--pub`）独立验签（`attestation/verify-receipt.mjs`），不信任 evidence 内嵌 `public_key`。这把 **Gateway Observation**（seq/授权）与 **Server Execution Record**（程序/数据/stdout/exit/gate）用执行宿主签名绑定为同一次执行。

**诚实口径**：容器在同一宿主内核上——分离的是**管理域**（文件系统/网络/进程命名空间、UID、只读挂载、验证侧 `--network none`），**不是独立物理机器**；跨物理机器的信任根分离（不同主机/不同运维者）仍需真实多机部署。产物 `evidence/cross-domain/result.json`，脚本 `scripts/test-cross-domain.mjs`。

## 5. 执行宿主管理域分离（容器化，2027-01-01，`make demo-exec-host-domain`）

把 `execute` 从网关进程拆到**独立执行宿主容器**（上表阶段 2 的推进）：

| 域 | 形态 | 隔离手段 |
|---|---|---|
| **网关（Host）** | `mcp-tool-gateway.mjs --exec-host-url` | 只做策略/观察；**从不持有执行宿主签名私钥**（`--exec-key` 未生成，断言 X4） |
| **执行宿主** | `node:24-slim` 容器（`lume-exechost`，`127.0.0.1:8736`） | `gateway/execution-host-server.mjs`：`POST /execute` 自行重算 program/data/stdout/exit 并签名回执；`GET /pubkey` 带外公钥；私钥**只挂载到此容器** |
| **验证侧** | 外部 `--pub`（从 `/pubkey` 带外获取） | `attestation/verify-receipt.mjs` 验签 + 核对 seq/program/stdout/exit/gate |

**结果（16/16 断言）**：X1 执行宿主容器 + `/pubkey` 可达；X2 网关经 HTTP 完成自主闭环（verify REJECT → 修复 → PASS → execute `mean = 27.5`）；X3 回执 `host=execution-host-container`、seq 与网关观察一致、`execution_receipt_bound=true`、公钥与带外 `/pubkey` 一致；X4 网关未生成签名私钥；X5 `verify-receipt --pub` → **RECEIPT OK**；X6 篡改执行记录 → **RECEIPT BROKEN**；X7 `verify-contract` CONTRACT INTACT + `evaluate-plugins --task autonomous-loop` ACCEPT。

**诚实口径**：执行宿主与网关/验证侧是不同容器管理域（文件系统/网络/UID/密钥分离），但仍在同一宿主内核——**不是独立物理机器**；跨物理机器的执行宿主部署仍需真实多机。产物 `evidence/execution-host-domain/result.json`，脚本 `scripts/test-execution-host-domain.mjs`。

## 6. 执行宿主密钥轮换 / 撤销（带外 keyring，2027-01-01，`make demo-exec-key-rotation`）

把密钥轮换/撤销机制从 attestation 密钥扩展到**执行宿主签名密钥**（`docs/trust-domain.md` 边界「执行宿主公钥带外分发/轮换」）：

| 机制 | 说明 |
|---|---|
| **keyring 命名空间** | `trustroot/keyring.mjs --prefix exec-host-key --name exec-host`：同一套 active/rotated/revoked 状态机，独立 key_id 命名空间（`exec-host-key-N`）与密钥文件 |
| **回执 key_id** | 网关 `--exec-key-id`（执行宿主 `--key-id`）写入 `receipt.key_id` |
| **验证侧 keyring 信任根** | `attestation/verify-receipt.mjs --keyring <keys.json>`：按 `receipt.key_id` 查注册表，**只信任 status=active**（rotated / revoked / unknown → RECEIPT BROKEN）；`--pub` 直接公钥模式保留向后兼容 |

**结果（13/13 断言）**：K1 keyring init → `exec-host-key-1` active；K2 网关 key-1 签回执 → `--keyring` RECEIPT OK；K3 rotate → key-1 rotated / key-2 active；K4 旧回执（key-1）→ RECEIPT BROKEN（rotated 不受信）；K5 新回执（key-2）→ RECEIPT OK；K6 revoke key-2 → RECEIPT BROKEN；K7 未知 key_id → RECEIPT BROKEN；K8 `--pub` 模式向后兼容。

**诚实口径**：keyring 文件在本地（带外信任根）；**跨机器分发/同步 keyring 仍是后续**（需真实多机/配置分发）。产物 `evidence/exec-key-rotation/result.json`，脚本 `scripts/test-exec-key-rotation.mjs`。

## 7. 网关证据接入可信根存储（TR-2，2027-01-01，`make demo-gateway-trustroot`）

主链（`run-verified.sh` `LUME_TRUSTROOT=1`）已接入 TR-2；网关证据此前只有本地文件。本轮把同一套可信根机制接到网关证据（`mcp-tool-gateway --trustroot`）：

| 机制 | 说明 |
|---|---|
| **TR-2 标记** | `evidence.trustroot = { run_id, append_log: true, store: true }` → `verify-contract` TR-2 三字段校验通过 |
| **append-only 事件日志** | `gateway/trustroot-apply.mjs` 调 `trustroot/append-log.mjs append`（哈希链，改写历史即断） |
| **只读 Evidence 存储** | `trustroot/evidence-store.mjs write`（写一次 + `chmod 0444`） |
| **可信时间戳** | `trustroot/trusted-ts.mjs stamp`（独立 TS 密钥签名，Agent 不可伪造） |

**结果（10/10 断言）**：T1 网关 `--trustroot` 写证据 → `trustroot` 标记（run_id/append_log/store）；T2 `verify-contract` **CONTRACT INTACT**；T3 append-log verify → **APPEND-LOG INTACT**；T4 evidence-store verify → **INTACT**（0444 只读）；T5 trusted-ts verify `--pub` → **VALID**；T6 篡改 append-log 历史 → **APPEND-LOG BROKEN**；T7 篡改只读存储副本 → **evidence-store BROKEN**（sha256 mismatch）。

**诚实口径**：存储仍在**同宿主本地**（`store/gw-evidence` + `build/gw-append-log.jsonl`）；**跨机器不可变存储 / 内容寻址归档仍是后续**。产物 `evidence/gateway-trustroot/result.json`，脚本 `scripts/test-gateway-trustroot.mjs`。

## 8. 客户端会话日志 ↔ 网关观察交叉校验（2027-01-01，`make demo-client-log-crosscheck`）

`evidence.agent.tool_calls`（client-event）与 `evidence.enforcement.decisions`（gateway-observation）此前都由网关侧 collector 从**同一份网关 session JSONL** 组装——二者共享数据源，绑定校验存在自指性。本轮引入**客户端独立会话日志**：

| 层 | 来源 | 说明 |
|---|---|---|
| **client session log** | `gateway/client-session-log.mjs`（`external-agent.mjs --client-log` 调用时写出） | 客户端进程独立记录自己发出的 `tools/call`：`{seq, name, input_sha256, emitted_at}` |
| **client-event** | `evidence.agent.tool_calls`（网关侧 collector） | 由网关组装，需与客户端日志逐条一致 |
| **gateway-observation** | `evidence.enforcement.decisions`（网关侧 collector） | 网关自己记录的授权判定 |

验证侧 `attestation/verify-client-log.mjs verify <evidence> --client-log <client.jsonl>`（纳入 `trust-domain-check` 验证侧 **9 组件**）逐条交叉核对 seq / name / input_sha256 / decision。

**结果（9/9 断言）**：L1 客户端日志 4 条调用；L2 `CLIENT LOG OK`；L3 `verify-contract` CONTRACT INTACT + `binding_ok`；L4 伪造客户端调用 → BROKEN；L5 篡改客户端 input_sha256 → BROKEN；L6 网关删掉客户端声称的发过调用 → BROKEN；L7 客户端漏记网关观察到的调用 → BROKEN；L8 DENY 路径两侧一致 → CLIENT LOG OK。

**诚实口径**：客户端日志由客户端进程自己写，能打破「client-event 与 gateway-observation 同源自指」，但**敌意客户端可改写自己的日志**——本机制检测的是两份日志的分歧，**不是客户端侧防篡改**。产物 `evidence/client-log-crosscheck/result.json`，脚本 `scripts/test-client-log-crosscheck.mjs`。

## 9. 跨物理机器信任根分离（2027-01-01，`make demo-cross-machine`）

上表阶段 1–4 此前均为**同宿主内核**的容器管理域分离；本轮在**两台真实物理机**上落地信任根分离：

| 物理机 | 域 | 密钥与信任根 | 隔离 |
|---|---|---|---|
| **A：本机 macOS（Darwin arm64）** | 执行侧 | `exec-host.key`（chmod 600，只在 A），签 execution.receipt | 网关 + 工具宿主 |
| **B：腾讯云 `B_HOST`（Ubuntu x86_64）** | 独立验证侧 + 信任根 | `attest.key` / `ts.key` / `root.key` / `ca.key` + `ca-db`（0700 root，只在 B）+ `exec-keys.json`（带外注册 A 的 exec-host 公钥，active/rotated/revoked） | `unshare -n`（无网络）+ `setpriv --reuid=65534`（nobody）+ 0444 只读 verify-side bundle（无执行侧代码/无私钥） |

**结果（83/83 断言）**：M1 物理机身份不同（hostname/kernel/machine-id）；M2 私钥分机持有；M3 带外公钥注册 active；M4 B 签 attestation + 可信时间戳；M5 B 隔离验证 CONTRACT INTACT / ATTESTATION OK / RECEIPT OK / VALID / ACCEPT / append-log / store；M6 篡改证据 → 全部 BROKEN；M7 keyring 轮换为攻击者密钥 → 旧回执 RECEIPT BROKEN；**M8 根清单 pin**：B 的 `root.key` 签 `root-manifest.json`（attest.pub/ts.pub/exec-keys.json 摘要），A 用首次带外登记并持久化的 `root.pub` 验签 + 核对摘要，负例（篡改清单 / 错误 pin / 注入 keyring / B 轮换根密钥）全 BROKEN，恢复后重新 OK；**M9 PKI 升级**：B 的根 CA（`ca.key` 0700 root，只在 B）给 attest / ts / root-leaf 签叶子证书（含有效期，notBefore 回拨 10 分钟容忍时钟偏差），根清单携带 `signer_cert` 并绑定 CA，A 以带外 pin 的 `root-ca.crt` 做证书链 + 有效期 + 摘要校验，`attest.crt`/`ts.crt` 公钥 == 验签用 `.pub`，负例（过期 / 攻击者 CA / 篡改清单 / B 轮换根 CA）全 BROKEN，恢复后重新 OK；**M10 CRL 吊销**：CA 持久化数据库 + `root-ca.crl`（CA 签名，摘要入根清单），验证侧 `-crl_check` 拒绝被吊销 `attest.crt`（`certificate revoked`），攻击者 CRL / 旧 CRL 均被拒，重新签发（新序列号）后重新 OK；**M11 OCSP 在线吊销**：B 上响应器（仅 127.0.0.1，经 SSH 隧道访问）用同一 CA 数据库生成 CA 签名 OCSP 响应，A 以 pin 的根 CA 校验响应签名——`OCSP GOOD` / 吊销后即时 `OCSP REVOKED` / 攻击者 issuer → `OCSP CHECK FAILED` / 重签 → `OCSP GOOD`；**M12 指纹带外比对 + enrollment 记录**：A/B 两侧独立计算根 CA 证书指纹并比对一致，首次带外登记持久化（`build/pinned-root-ca.enrollment.json`），pin 证书被替换 / 记录被篡改 → `ENROLLMENT BROKEN`；**M13 第三方见证者（阿里云 ECS，不同云厂商）**：C 有自己的见证密钥与独立 pin（带外登记），独立校验 B 的根清单 + 工件摘要 + CRL 并签见证回执（manifest sha256 / CA 指纹 / epoch），A 用 pin 的见证公钥验回执 → `WITNESS OK`，篡改回执 / 错误见证公钥 / 篡改清单 / 篡改工件 → 全 BROKEN / REJECTED；**M14 独立运维凭据**：见证角色在 C 上以专用非 root 用户 `witness` 运行、A 用独立 SSH 密钥（与 B 的 `id_rsa` 不同），B 的密钥不能以 witness 身份登 C，见证密钥未安装到 B，见证私钥/目录/登记记录归 witness 所有；**M15 移除共享密钥对 C 的授权**：C 的 root 改用独立 witness-admin 密钥（与 B 的 `id_rsa`、见证密钥都不同），共享 `id_rsa` 从 C 的 root authorized_keys 移除（保留备份），B 的 SSH 密钥彻底无法登录 C（root 与 witness 均 Permission denied）；**M16 根 CA 轮换的双 pin 过渡**：新 CA 带外指纹比对后登记为 next pin（`enroll --as next`），过渡期旧 pin + next pin 验签（`--next-ca` → `pin=next`），不带 next pin 的旧 pin 仍拒绝、攻击者 next pin 被拒、篡改 next 登记记录 → `ENROLLMENT BROKEN`，`promote-enrollment` 显式退役旧 pin（旧指纹入 history）。

**诚实口径**：两台不同物理机 / 内核 / root 域，执行侧与验证侧私钥物理分离；B 的信任根文件由根清单签名，A 以带外 pin 的根公钥 / 根 CA 证书验签（PKI 含有效期与证书链，attest/ts 公钥由叶子证书认证）；但根 CA 证书 pin 是首次登记（TOFU）、见证者 C 与 A/B 同一运维者（同一人持有 witness / witness-admin / B 三把密钥，工件由 A 中转；C 的 root 已不再信任共享密钥、见证角色用独立非 root 用户 + 独立 SSH 密钥）不是独立第三方运维者、无公网 OCSP 端点（无 TLS 终止/OCSP stapling）与第三方 CA，跨机传输真实性仍依赖 SSH 主机/用户密钥（非硬件信任根 / HSM），远端隔离是 OS 命名空间而非硬件 TEE。详见 `docs/cross-machine.md`，产物 `evidence/cross-machine/result.json`，脚本 `scripts/test-cross-machine.mjs` + `scripts/cross-machine-remote.sh`。
