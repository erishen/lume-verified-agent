# TODO — Integration-first next steps

> 来源：2026-12-31 三份外部评审 + 全仓库交叉核对（读透文章 ↔ 真实实现后的工程结论）。
> 方向：**从 Architecture-first 转向 Integration-first**。机制已经足够丰富，下一步不是继续横向增加 CA / OCSP / ABAC / TEE，而是把底层契约收敛做扎实、让真实外部 Agent 跑起来、让 Evaluator 在一个真实业务场景里证明自己。

## P0 — 技术收敛（底层契约做扎实）

### P0-1 跨语言 Canonical JSON 统一 ✅（已完成 2026-12-31）

**现状（已核实的 bug，不是推测）**
- `run-verified.sh` 的 `ev_hash`（events 的 `input_hash`/`output_hash`）用 `json.dumps(..., default=str)`，**`ensure_ascii` 默认 True** → 对象内非 ASCII 转 `\uXXXX`。
- `lib.mjs` / `adapters/js` / `adapters/ts` / `adapters/rust` 的 `canon` 用字面 UTF-8（字符串不转义）。
- 结论：**四栈互认只在 ASCII 内容下严格成立**。含中文的任务/输出/源码进入事件 `data`/`output` 时，Python 校验器与 JS/Rust 适配器算出不同哈希，收敛到 **EV-5**。
- 另：`run-verified.sh` **内部就有两套**——`ev_hash`（events，`ensure_ascii=True`）vs 顶层 `signature`（`ensure_ascii=False`）。

**修复（已完成）**
1. 规范：新建 `contracts/CANONICAL.md`——sort_keys + 紧凑分隔符 + **`ensure_ascii=False`（字面 UTF-8）** + **ECMAScript 数字格式**（RFC 8785 JCS 数字规则）+ 整数建议 <2^53 + NaN/Inf 禁止。
2. 实现对齐：新建 `contracts/canonical.py`（Python 共享：`ecma_num` 复刻 JS 数字 + `canon` + `sha`）；`verify-contract.py` / `run-verified.sh` 改用 canonical；Rust `main.rs` 加 `ecma_num` + 自定义 `canon`（serde_json 数字格式与 JS 不一致）；JS/TS 原生满足（JSON.stringify 字面 UTF-8 + ECMAScript 数字）。
3. Golden test：新建 `contracts/golden-canonical.mjs`（中文 / emoji / 浮点 / 负零 / 大数 / 指数 / 嵌套 → 四栈 source_sha256 逐字节一致 + Python/JS canon 字节级）+ `make golden`（CI Gate，已入 PHONY）。
4. 文档：`chain-invariants.md` 补深化家族（AU-1~7 / MC-1 / SB-1 / RP-1 / RT-1 / TR-1~2 / EV-7，与 verify-contract.py 一致）；`docs/design-p2.md` §2.3 引用 CANONICAL.md。

**验证（全绿）**：`make contract`（四栈 CONTRACT INTACT）✅ · `make fuzz-contract` 100/100 ✅ · `make golden`（非 ASCII + 数字格式四栈一致）✅ · `make demo` CHAIN INTACT ✅ · 现有 evidence 通过新 verify-contract ✅。

**相关文件**：`contracts/CANONICAL.md` · `contracts/canonical.py` · `contracts/golden-canonical.mjs` · `contracts/verify-contract.py` · `contracts/chain-invariants.md` · `scripts/run-verified.sh`（`ev_hash`） · `adapters/rust/src/main.rs` · `Makefile`（`golden`） · `docs/design-p2.md`

### P0-2 Evidence Schema / Attestation 命名统一 ✅（已完成 2026-12-31）

**现状（核实结论——修正原判断）**
- schema 顶层定义 `evidence.signature`（`algo/key_id/value/signed_payload_sha`）＝ **L1 来源认证（HMAC-SHA256，对称）**；实现写 `evidence.attestation`（`algo/signer/key_id/public_key/signed_payload_sha/signature`）＝ **L2a 独立背书（Ed25519，非对称）**。
- **不是「同一概念两条路径」**，而是**两个信任级**（L1 对称来源认证 vs L2a 非对称独立背书）。真实缺口：schema 顶层**未定义 `attestation`**（靠 additionalProperties 放行）。

**修复（已完成）**
1. `contracts/evidence.schema.json` 顶层**明确定义 `attestation`**（required `algo/signer/key_id/signed_payload_sha/signature`，`public_key` optional 且注明「信息性，验证一律以外部可信公钥为准」）——与 signing-oracle 实现一致。
2. `signature` 加 description：**L1 HMAC 来源认证，与 attestation（L2a Ed25519）是不同信任级**。
3. 签名覆盖字段在 `attestation.description` 写明：**payload = canonical(evidence 去 signature + attestation)**，避免签名字段进入被签名内容（无循环依赖，与 `attestationPayload`/`verify-attestation` 一致）。

**验证（全绿）**：`make demo-attest` ATTESTATION OK（Ed25519 验签 + signed_payload_sha 匹配）✅ · attestation evidence 满足新 schema（required 5 字段 + public_key optional）✅。

**相关文件**：`contracts/evidence.schema.json` · `attestation/signing-oracle.mjs` · `attestation/verify-attestation.mjs` · `attestation/lib.mjs`（`attestationPayload`） · `docs/design-p2.md` §3.2

### P0-3 Gateway canonical 排序修复 + 关键字段独立校验 ✅（已完成 2026-12-31）

**现状（核实结论）**
- 网关 `canon` 实际为 `JSON.stringify(sortKeys(o))`——**预排序，正确**（`sortKeys` 先递归排序对象再 stringify，非 `JSON.stringify(o, sortKeys(o))` replacer 误用；TODO 原记的「replacer 误用」为历史状态，全仓库已无此模式）。
- **真实缺口**：`tool_calls[].input_sha256` / `output_sha256` 未被契约校验（verify-contract.py 无摘要重算）。
- **语义差异**：mcp 网关摘要 = `sha(input)` / `sha(output)`（对象语义，可重算）；lume 栈摘要 = plan 声明（input）/ 文件哈希（output）——语义不同，契约不能对 lume 栈用 `sha(对象)` 重算。

**修复（已完成）**
1. 在 `verify-contract.py` 的 mcp-gateway 块加 **`tool_calls.digest`**：每个 mcp tool_call 的 `input_sha256 == sha(input)`、`output_sha256 == sha(output)`（契约 canonical，与网关 `canon` 预排序对齐）——改工具调用输入/输出即断链。lume 栈摘要语义（声明/文件哈希）在 chain-invariants.md 注明，不误报。
2. `chain-invariants.md` 补 `tool_calls.digest` 规则说明。

**验证（全绿）**：`make contract` 四栈 INTACT ✅ · mcp evidence digest ok ✅ · **篡改 input.rows → digest FAIL + CONTRACT BROKEN**（校验有效）✅。

**相关文件**：`contracts/verify-contract.py`（mcp-gateway 块） · `contracts/chain-invariants.md` · `gateway/mcp-tool-gateway.mjs`（已预排序，无需改）

## P1 — 真实接入（证明它不依赖 Lume）

**现状（已核实的边界）**
- `gateway/mcp-tool-gateway.mjs` + `gateway/external-agent.mjs` **已实现且可跑**（4 工具、MC-1 INTACT、`--deny` 拦截无副作用），网关复用主链 `policy-engine.sh`。
- 但：原始外部 Agent 驱动是**模拟**（`--stack claude-code-like` 占位）；**官方 MCP SDK 路径已补**（`make demo-mcp-sdk`，11/11，`docs/mcp-sdk.md`），仍非生产级 MCP server（无 OAuth/resources/prompts）；真实 Claude Code / Codex 进程接入仍属后续（已接入真实 OpenCode，见下文）。
- 边界 1：`scope`/`permission`/`agent_id` 目前可被客户端自述——真实接入必须来自服务端工具注册表 + 握手短期凭证/CA。
- 边界 2：Evidence 目前由 **Agent 侧**组装——真实接入必须由**网关侧独立 collector** 从会话 JSONL + 策略判定生成。
- 边界 3：Policy / Evaluator / 执行宿主仍同进程域——真实接入应逐步分离（见备注信任域）。

**动作**
1. 接入真实 Claude Code / Codex 进程，替换 `--stack claude-code-like` 占位。✅（已完成 2026-12-31：真实 Agent = **OpenCode**，用户指定——本地无 claude/codex CLI，OpenCode 桌面客户端作为真实外部 Agent 宿主接入）
2. 网关侧实现独立 Evidence collector（不信任 Agent 自组装）。✅（`evidence-collector.mjs`，collector=gateway-evidence-collector）
3. 权限/身份改为服务端派生（工具注册表 + 短期凭证/CA），禁止客户端自述。✅（TOOLS 注册表 + `--spoof`→DENY，authority_source=server-registry）
4. 增加真实工具调用与异常恢复（不只是 `--deny` 反例）。✅（OpenCode 真实调用 read_data→generate_program→machine_verify→execute 全成功；DENY 异常路径已有反例）
5. 逐步分离 Policy / Evaluator / 执行宿主（向信任域独立演进）。✅（2026-12-31：**信任域边界**——验证侧 7 组件不依赖执行侧代码/私钥、验证用外部 `--pub`、私钥只在签名预言机服务端；`make demo-trust-domain` 全绿。完整跨机器/跨管理域信任根分离仍属后续演进，见 `docs/trust-domain.md`）

**真实 OpenCode 接入成果（2026-12-31）**
- **接入方式**：项目级 `opencode.json` 配 `mcp.servers.lume-gateway`（local stdio `node gateway/mcp-tool-gateway.mjs --stack opencode --agent-id opencode-agent-001`），OpenCode 桌面客户端作为 **MCP 客户端** spawn gateway（`opencode mcp add` 自动写配置）。
- **真实调用**：OpenCode 会话（真实 Agent，非模拟脚本）通过 MCP stdio 自主调用 `read_data`（返回数据+sha256）→ `generate_program`（program_sha256）→ `machine_verify`（verdict=pass）→ `execute`（exit 0, n=5 sum=180）——4 工具全成功，服务端授权（policy-checked）。
- **Evidence 落地**：会话 JSONL（4 条 authorized=True, stack=opencode）→ 网关侧 collector 独立组装 `evidence/mcp-opencode.json` → `verify-contract.py` **CONTRACT INTACT**（含 `mcp.stack=opencode` 外部 Agent、`tool_calls.digest`、`mcp.decisions`、`mcp.authority`）。*（注：`evidence/` 是本地产物、已 gitignore；`make clean` 已改为只清 `build/`，`evidence/` 默认保留，需要清时用 `make clean-evidence`。2027-01-02 晚已重新生成真实会话证据：`opencode-loop.json` / `opencode-lume-loop.json` / `opencode-lume-app.json` / `opencode-lume-orders.json`，复核用 `make autonomous-session-check` / `lume-session-check` / `lume-app-session-check` / `lume-orders-session-check`；`mcp-opencode.json` 是 2026-12-31 的历史产物，重跑一次 `lume-gateway` 会话即可重新得到同类证据。）*
- **修复（真实接入健壮性）**：gateway 的 `process.on("SIGTERM/SIGINT")` 原注册在 `for await (stdin)` **之后**——`for await` 阻塞等待 stdin，循环后的注册代码到 EOF 才执行 = **信号处理永不生效**（MCP 长连接被外部终止时丢证据）。已把 writeEvidence + 信号注册移到循环**前**：SIGTERM/SIGINT/stdin-EOF 三路径都落 evidence（独立测试：SIGTERM → evidence written，tool_calls=1 落盘；`make demo-mcp`/`--deny`/`--spoof` 回归全绿）。
- **遗留（已解决 2027-01-01）**：新代码已生效——真实自主任务闭环（2027-01-01）用新 gateway（`opencode.json` 新会话 spawn，含信号处理 + `generate_program` 客户端程序 + `machine_verify` 非负语义 + `execute` 通用执行）。**官方 MCP SDK 路径已补（`make demo-mcp-sdk`，11/11，`docs/mcp-sdk.md`）**：`@modelcontextprotocol/sdk` 承担协议层，复用同一参考策略/证据运行时；诚实口径：非生产级 MCP server（无 OAuth/resources/prompts）。

**真实自主任务闭环成果（2027-01-01）**
- **完整闭环**：OpenCode 自主规划 → `read_data` → `generate_program`（第一版含负值）→ `machine_verify` **REJECT**（`data contains 1 negative value(s): [-5] — filter anomalies`）→ 据反馈**自行修复** → `generate_program`（过滤负值）→ `machine_verify` **PASS** → `execute` → `mean = 27.5`。
- **证据**：`evidence/opencode-loop.json`——`stack=opencode`、2 轮 `machine_verify`（reject→pass）、`agent.retry="self-repaired after machine feedback"`、网关侧 collector 独立收集（`server_authority=true`）。
- **独立验收**：`evaluator/acceptance-autonomous.json`（spec_sha256 自哈希）+ `autonomous-loop` 插件（独立读 CSV 重算 mean）→ **ACCEPT**（3/3 checks）；`verify-contract` **CONTRACT INTACT**。
- **工程改动**：`generate_program` 接受客户端 `program`（不自造）、`machine_verify` 非负语义校验（失败给 fixable reason）、`execute` 执行客户端程序；`evaluator/plugins/autonomous-loop.mjs`、`acceptance-autonomous.json`、`tasks.json` 注册；`scripts/test-autonomous-gateway.mjs`（21 断言）；`make demo-autonomous-loop` 全绿。
- **任务**：非 Lume 专属（`data/raw/inventory.csv` 原生 CSV，`quantity` 含负值陷阱 + 通用 describe 程序）。
- **相关文件**：`docs/experiment-autonomous-loop.md` · `evaluator/acceptance-autonomous.json` · `evaluator/plugins/autonomous-loop.mjs` · `gateway/mcp-tool-gateway.mjs` · `gateway/evidence-collector.mjs` · `opencode.json` · `scripts/test-autonomous-gateway.mjs` · `evidence/opencode-loop.json`

**相关文件**：`gateway/mcp-tool-gateway.mjs`（信号处理重构） · `gateway/evidence-collector.mjs` · `gateway/external-agent.mjs` · `contracts/tool-call.schema.json` · `auth/agent-auth-bind.mjs` · `opencode.json`（项目级 MCP 配置） · `evidence/mcp-opencode.json`（真实接入 evidence）

## P2 — 业务验证（真实领域闭环）✅（动作 1-5 全部完成 2026-12-31）

**现状（已核实的开放问题）**
- Evaluator 用固定 CSV 指标（rows=5 / total_units=710 / mean_price=151.5），`acceptance-criteria.json` **无来源 / 无签名 / 无版本化**——「标准本身的可信度」是最大开放问题。
- 插件已支持 `data-shape` / `numeric-metrics` / `domain-rules` / `oracle-diff`（数据形态 + 数值指标 + 领域规则 + 独立数据源交叉验证），但 demo 仍是 CSV 数值检查器；距真实业务的独立验收仍有距离。

**动作**
1. 找真实领域闭环（如新能源功率预测 / 量化策略回测，具体以业务侧为准）：数据源版本、预测误差（MAE/RMSE）、收益风险约束、偏差考核、独立聚合复算。✅（已完成 2026-12-31：新能源预测 + 交易策略——`data/raw/energy_forecast.lume` 参考数据，MAE/RMSE + return/drawdown + 数据版本）
2. 用 `domain-rules` + `oracle-diff` 实现**独立领域 Evaluator**，拒绝「链完整但数据源错/指标不符/版本漂移」的交付。✅（已完成 2026-12-31：`energy-trading` 插件独立重算 + 业务约束 + 版本绑定，10/10 checks）
3. 建立**数据版本 + 模型版本 + 策略版本**追踪（capability 已绑定 data-ver，需扩展到 model/strategy version）。✅（已完成 2026-12-31：数据版本内容寻址 `energy-forecast-v1@<sha12>` 绑定 agent 输出 + evidence.data_source，漂移→REJECT）
4. 把验收规格治理为**有来源、可签名、可版本化**的独立工件。✅（已完成 2026-12-31：`acceptance-plugins.json` 加 `version`/`source`/`spec_sha256` 自哈希，运行器重算校验）
5. Evaluator 通用化：从「CSV 数值检查器」走向**可插拔的通用任务验收**——不同任务类型注册自己的 `domain-rules` + `oracle-diff`，Evaluator 只提供统一验收框架（评审 P1「独立 Evaluator 扩展」）。✅（已完成 2026-12-31）

**动作 1-3 成果（真实领域闭环，业务场景 = 新能源预测 + 交易策略）**
- `programs/energy-trading.lume`：新能源 agent 程序（读 `data/raw/energy_forecast.lume`，算 MAE/RMSE/return_pct/max_drawdown_pct + data_version）——走完整 agent 链（planning→codegen→verify→build→run→evidence→CHAIN INTACT）。
- `evaluator/acceptance-energy.json`：真实领域验收规格工件（`version`/`source`/`spec_sha256`，引用 `energy-trading` 插件 + oracle_data + 业务约束阈值 + data_version）。
- `energy-trading.mjs` 修复：`binding:stdout.version` 原用 `parseMetric`（数字专用）解析内容寻址版本字符串 → 解析为空 FAIL；改为直接从 stdout 独立解析版本行（`data_version = <version>`）。
- 数据版本追踪：`energy-forecast-v1@<sha12>`（内容寻址）绑定 agent 输出 + `evidence.data_source.version`，与独立预言机重算一致；数据更新 → 版本漂移 → 独立 REJECT。
- Makefile：`demo-eval-energy`（真实闭环 ACCEPT）+ `demo-eval-energy-reject`（版本漂移 REJECT）。

**验证（全绿）**：`make demo-eval-energy` CONTRACT INTACT + ENERGY ACCEPT（10/10 checks, spec INTACT）✅ · `make demo-eval-energy-reject` 版本漂移 → REJECT（binding:evidence.version）✅ · 完整回归 contract 4×INTACT + fuzz 100/100 + golden + demo-eval-plugins/task + demo-mcp + demo CHAIN INTACT ✅。

**动作 4+5 成果（通用化框架，不涉及具体业务）**
- `evaluator/PLUGIN-API.md`：统一插件接口（`evaluate(ctx) -> {plugin, checks}`）+ ctx 依赖注入（parseMetric/readData/readRaw）+ check 记录 + 任务注册表 + 规格工件。
- `evaluator/tasks.json`：任务注册表（`--task <type>` 解析，不同任务注册自己的验收规格）。
- `evaluator/plugins/data-shape.mjs`：通用数据形态/完整性插件（列/行数/NaN/数据版本绑定 sha256）——示例领域插件，业务具体插件（`energy-trading`）独立于框架。
- `evaluate-plugins.mjs`：`--task` 注册表解析 + `spec_sha256` 防篡改校验 + `readRaw` 注入；`evidence.evaluation_plugins` 记录 `criteria_version`/`criteria_source`/`spec_sha256_ok`。
- Makefile：`demo-eval-task`（注册表 ACCEPT）+ `demo-eval-task-tamper`（规格篡改 REJECT）。

**验证（全绿）**：`make demo-eval-plugins` 4 插件 14/14 checks ACCEPT + spec INTACT + CONTRACT INTACT ✅ · `make demo-eval-task` TASK ACCEPT ✅ · `make demo-eval-task-tamper` 篡改标准 → REJECT（spec_sha256 MISMATCH）✅ · `make demo-eval-plugins-reject` 域规则/预言机 REJECT ✅。

**相关文件**：`evaluator/evaluate.mjs` · `evaluator/evaluate-plugins.mjs` · `evaluator/acceptance-criteria.json` · `evaluator/acceptance-plugins.json` · `evaluator/acceptance-energy.json` · `evaluator/tasks.json` · `evaluator/PLUGIN-API.md` · `evaluator/plugins/{data-shape,domain-rules,oracle-diff,numeric-metrics,energy-trading}.mjs` · `programs/energy-trading.lume` · `data/raw/energy_forecast.lume` · `auth/agent-auth-bind.mjs`（capability 绑定）

## 备注 — 信任域独立（架构演进方向，非本轮动作）

当前 `[Agent + Gateway + Policy + Evaluator + Replay + Store]` 仍同宿主/同管理域；逻辑独立 ≠ 信任域独立。演进目标：
`[Agent/Gateway/Sandbox]` ──契约──▶ `[Policy/Evaluator/Replay]` ──签名──▶ `[Signing Oracle / Immutable Store / External Verifier]`。
第一步是 L2a 远端签名预言机（已定义），后续把关键验证组件拆到独立进程/机器/管理域。✅（2026-12-31 部分完成：验证侧 7 组件独立于执行侧 + 私钥服务端 + 外部 `--pub` + 远端签名预言机，`make demo-trust-domain` + `docs/trust-domain.md`；**跨机器/跨管理域信任根分离仍属后续演进**）

✅（2027-01-01 **跨管理域分离 · 容器化**，`make demo-cross-domain`，20/20 断言）：签名预言机容器（私钥只挂载此容器）→ 执行侧经 HTTP 签名 → 验证侧独立容器（`--network none --read-only --cap-drop ALL --user <uid>`，bundle 只含验证侧组件+数据+evidence+外部公钥，**无执行侧代码、无私钥**）跑 `verify-contract`（CONTRACT INTACT）/ `verify-attestation --pub`（ATTESTATION OK，信任根带外来自 `/pubkey`）/ `evaluate-plugins --task autonomous-loop`（ACCEPT）；负例：篡改 `source`→契约 FAIL + 验签 BROKEN、攻击者密钥伪造→验签 BROKEN、无 `--pub`→拒绝。脚本 `scripts/test-cross-domain.mjs`，产物 `evidence/cross-domain/result.json`。**诚实口径**：容器同宿主内核——分离的是管理域（文件系统/网络/进程命名空间、UID、只读挂载、验证侧无网络），**非独立物理机器**；跨物理机器信任根分离仍需真实多机部署。

✅（2027-01-01 **执行宿主签名回执 · 证据来源绑定**）：`gateway/execution-receipt.mjs`（执行宿主 Ed25519 对 `{seq, program_sha256, data_sha256, stdout_sha256, exit, gate_verdict, executed_at, host}` 签名，私钥只在网关进程）→ `evidence.execution.receipt`；collector `provenance.binding` 标注 `execution_receipt_present/self_consistent/bound`；验证侧 `attestation/verify-receipt.mjs --pub` 外部执行宿主公钥独立验签（不信任内嵌 `public_key`）——把 **Gateway Observation ↔ Server Execution Record** 绑定为同一次执行。测试：`test-autonomous-gateway.mjs` 21 断言 + `test-cross-domain.mjs` 20 断言（含篡改/伪造回执负例）。

✅（2027-01-01 **执行宿主管理域分离 · 容器化**，`make demo-exec-host-domain`，16/16 断言）：`execute` 拆到独立执行宿主容器（`gateway/execution-host-server.mjs`，`lume-exechost`，私钥只挂载此容器）——网关（Host）`--exec-host-url` 经 HTTP 调用，执行宿主自行重算 program/data/stdout/exit 并签名回执；网关**从不持有签名私钥**（`--exec-key` 未生成）；验证侧外部 `--pub`（`/pubkey` 带外）`verify-receipt` → RECEIPT OK（篡改→BROKEN）；`verify-contract` CONTRACT INTACT + `evaluate-plugins` ACCEPT。脚本 `scripts/test-execution-host-domain.mjs`，产物 `evidence/execution-host-domain/result.json`。**诚实口径**：容器同宿主内核，分离管理域非物理机。

✅（2027-01-01 **更广泛的独立 Oracle 验收**，`make demo-oracle-broadening`，10/10 断言）：第二任务夹具 `data/raw/sales_with_returns.csv`（units 含退货负值 -30）+ 双 Oracle（`numeric-metrics` 范围约束 + **跨语言 `python-oracle`**：`evaluator/oracles/sales_oracle.py` 用 python3 独立读 CSV 过滤负值重算 `mean_units`）；`evaluator/acceptance-sales.json`（spec_sha256 自哈希）+ `tasks.json` 注册 `sales-analysis`；篡改证据输出 → REJECT（双 Oracle 均不通过）、篡改验收规格 → REJECT（spec_sha256 MISMATCH）。脚本 `scripts/test-oracle-broadening.mjs`，产物 `evidence/oracle-broadening/result.json`。**诚实口径**：第二个独立构造的参考任务夹具，证明验收机制可跨夹具/跨语言 Oracle 泛化，不代表任意真实任务被接受。

✅（2027-01-01 **执行宿主密钥轮换/撤销**，`make demo-exec-key-rotation`，13/13 断言）：`trustroot/keyring.mjs` 扩展 `--prefix/--name` 到 `exec-host-key-*` 命名空间（active/rotated/revoked）；网关 `--exec-key-id` 写入 `receipt.key_id`；`attestation/verify-receipt.mjs --keyring` 按 key_id 查注册表只信任 active（rotated/revoked/unknown → RECEIPT BROKEN），`--pub` 直接公钥模式保留。脚本 `scripts/test-exec-key-rotation.mjs`，产物 `evidence/exec-key-rotation/result.json`。**诚实口径**：keyring 本地带外信任根，跨机器分发/同步仍是后续。

✅（2027-01-01 **网关证据接入可信根存储（TR-2）**，`make demo-gateway-trustroot`，10/10 断言）：`mcp-tool-gateway --trustroot` + `gateway/trustroot-apply.mjs` 把网关证据接入 append-only 事件日志（哈希链）+ 只读 Evidence 存储（写一次 + 0444）+ 可信时间戳；`evidence.trustroot` 标记通过 `verify-contract` TR-2 校验；篡改日志历史 → APPEND-LOG BROKEN，篡改存储副本 → evidence-store BROKEN。脚本 `scripts/test-gateway-trustroot.mjs`，产物 `evidence/gateway-trustroot/result.json`。**诚实口径**：存储仍在同宿主本地，跨机器不可变存储仍是后续。

✅（2027-01-01 **客户端会话日志 ↔ 网关观察交叉校验**，`make demo-client-log-crosscheck`，9/9 断言）：`gateway/client-session-log.mjs`（`external-agent.mjs --client-log`）让客户端独立记录 `tools/call`；验证侧 `attestation/verify-client-log.mjs` 交叉核对 client-event / gateway-observation 的 seq/name/input_sha256/decision（伪造调用、篡改 input、网关漏记、客户端漏记均 BROKEN；DENY 路径两侧一致）；`trust-domain-check` 验证侧组件 8→9。脚本 `scripts/test-client-log-crosscheck.mjs`，产物 `evidence/client-log-crosscheck/result.json`。**诚实口径**：打破同源自指，但敌意客户端可改写自身日志——检测分歧而非客户端侧防篡改。

✅（2027-01-01 **跨物理机器信任根分离 · 本机 ↔ 腾讯云**，`make demo-cross-machine`，26/26 断言 + **2027-01-01 根清单 pin（M8，33/33）+ PKI 升级（M9，41/41）+ CRL 吊销（M10，46/46）+ OCSP 在线吊销（M11，51/51）+ 指纹带外比对与 enrollment（M12，55/55）+ 第三方见证者（M13，66/66）+ 独立运维凭据（M14，71/71）+ 移除共享密钥对 C 的授权（M15，75/75）+ 根 CA 轮换双 pin 过渡（M16，83/83）**）：两台真实物理机（本机 macOS arm64 执行侧 A ↔ 腾讯云 Lighthouse `B_HOST` Ubuntu x86_64 独立验证侧 + 信任根 B，不同内核/root/文件系统）。`exec-host.key` 只在 A、`attest.key`/`ts.key` 只在 B（0700 root），带外注册 A 的公钥到 B 的 `exec-keys.json`（active/rotated/revoked）；B 以 `unshare -n` + nobody(65534) + 0444 只读 verify-side bundle 跑 `verify-contract` / `verify-attestation --pub` / `verify-receipt --keyring` / `trusted-ts --pub` / `evaluate-plugins` + append-only 日志 + 只读存储；篡改证据与 keyring 轮换负例全 BROKEN。脚本 `scripts/test-cross-machine.mjs` + `scripts/cross-machine-remote.sh`，文档 `docs/cross-machine.md` + `docs/trust-domain.md` §9，产物 `evidence/cross-machine/result.json`。**根清单 pin（2027-01-01，M8）**：`trustroot/root-manifest.mjs`——B 的 `root.key`（0700 root，只在 B）签 `root-manifest.json`（`attest.pub`/`ts.pub`/`exec-keys.json` 的 sha256+bytes，epoch 递增）；A 首次带外 pin `root.pub`（`build/pinned-root.pub`，0444，跨轮持久化），每轮只用该 pin 验签并核对摘要；负例：篡改清单 / 错误 pin / 注入 keyring 条目 / B 轮换根密钥 → 全 BROKEN（恢复后重新 OK）。**PKI 升级（2027-01-01，M9）**：`trustroot/pki.mjs`——B 的根 CA（`ca.key` 0700 root，只在 B）给 `attest.key`/`ts.key`/`root.key` 签叶子证书（`attest.crt`/`ts.crt`/`root-leaf.crt`，含有效期，notBefore 回拨 10 分钟容忍两机时钟偏差），`root-manifest.json` 携带 `signer_cert` + `ca_cert_sha256` 绑定 CA；A 首次带外 pin `root-ca.crt`（`build/pinned-root-ca.crt`，0444，跨轮持久化），校验 `openssl verify` 证书链 + 有效期 → 证书公钥验签 → 摘要；`pki.mjs verify --pub` 证明 attest/ts 证书公钥 == 验签用 `.pub`；负例：过期 / 攻击者 CA / 篡改清单 / B 轮换 CA → 全 BROKEN（恢复后重新 OK）。**CRL 吊销（2027-01-01，M10）**：CA 持久化数据库（`$PRIV/ca-db`：index.txt/serial/crlnumber）+ `pki.mjs revoke`/`gen-crl` 签发 `root-ca.crl`（CA 签名，lastUpdate 回拨 10 分钟容忍时钟偏差，摘要入根清单 `artifacts.ca_crl`），验证侧 `openssl verify -CRLfile -crl_check` 拒绝被吊销叶子证书；负例：吊销 `attest.crt` → `certificate revoked`、攻击者 CRL → BROKEN、旧 CRL 对新清单 → `artifact ca_crl mismatch`、重新签发（新序列号）→ 重新 OK。**OCSP 在线吊销（2027-01-01，M11）**：`trustroot/ocsp.mjs`——B 上响应器（`serve`，仅 127.0.0.1:18080，不对外暴露）用同一 CA 数据库生成 CA 签名 OCSP 响应（带 nonce，`-ndays 1`），A 经 SSH 隧道（`ssh -N -L`）用 `check --ca <pin> --url` 校验响应签名 → `OCSP GOOD` / 吊销后即时 `OCSP REVOKED`（无需重拉 CRL）/ 攻击者 issuer → `OCSP CHECK FAILED` / 重签 → `OCSP GOOD`。**指纹带外比对 + enrollment 记录（2027-01-01，M12）**：`pki.mjs fingerprint` 在 A/B 两侧独立计算根 CA 证书指纹（`sha256:<hex>`，DER）供运维者带外比对；`pki.mjs enroll` 写 `build/pinned-root-ca.enrollment.json`（指纹 + pinned_at + subject + valid_to，持久化）；每轮 `verify-enrollment` 校验 pin 证书与登记一致——pin 证书被替换 / 记录被篡改 → `ENROLLMENT BROKEN`。**第三方见证者（2027-01-01，M13）**：`trustroot/witness.mjs` + `scripts/cross-machine-witness.sh`——第三台物理机 C（阿里云 ECS `C_HOST`，不同云厂商）有自己的见证密钥（`witness.key` 0700 root，只在 C）与独立 pin（`root-ca.crt` 带外送达 + C 侧 `enrollment.json`），独立跑 `root-manifest.mjs verify --root-ca --dir` + `pki.mjs verify-enrollment` 通过后签 `witness-receipt.json`（`lume-witness-receipt/1`：manifest sha256 / epoch / CA 指纹 / Ed25519 签名），不通过 → `WITNESS REJECTED`；A 首次 pin C 的见证公钥（`build/pinned-witness.pub`，0444，持久化），`witness.mjs verify` 验回执 + 核对清单字节/CA 指纹/epoch → `WITNESS OK`，篡改回执 / 错误见证公钥 / 篡改清单 / 篡改工件 → BROKEN / REJECTED。**独立运维凭据（2027-01-01，M14）**：C 上建专用非 root 用户 `witness`（uid 1001）+ 独立 ed25519 SSH 密钥（`build/witness-ssh.key`，0600，只在 A，与 B 用的 `id_rsa` 不同）；见证角色以 witness 用户运行，`witness.key`/`private/`/`enrollment.json` 归 witness 所有（0600/0700/0600），B 的 SSH 密钥不能以 witness 身份登 C（`Permission denied`），见证公钥未安装到 B。**移除共享密钥对 C 的授权（2027-01-01，M15）**：C 的 root 改用独立的 witness-admin ed25519 密钥（`build/witness-admin-ssh.key`，0600，只在 A，与 B 的 `id_rsa`、见证密钥都不同），从 C 的 `/root/.ssh/authorized_keys` 移除共享 `id_rsa` 行（保留 `authorized_keys.pre-separation` 备份）——B 的 SSH 密钥不能登录 C（root 与 witness 均 `Permission denied`），witness-admin 公钥未安装到 B。**根 CA 轮换双 pin 过渡（2027-01-01，M16）**：`pki.mjs enroll --as next` 登记 next pin、`verify-enrollment --as next` 校验、`promote-enrollment` 退役旧 pin（旧指纹入 `history`）；`root-manifest.mjs verify --root-ca <old> --next-ca <new>` 在过渡期用 next pin 验签（`pin=next`）；负例：不带 next pin 的旧 pin 仍拒绝、攻击者 next pin → `CA binding does not match`、篡改 next 登记记录 → `ENROLLMENT BROKEN`、promote 后旧 pin 被拒。测试驱动加 SSH 连接复用（ControlMaster）与瞬断重试（负例强制独立连接）。**诚实口径**：同一运维者仍持有 witness / witness-admin / B 三把密钥，C 拿到的 B 工件由 A 经 SSH 中转，不是独立第三方运维者；根公钥 pin 是首次登记（TOFU），首次 pin 本身仍经 SSH 带外完成，指纹比对是人工步骤；无公网 OCSP 端点（无 TLS 终止/OCSP stapling）与第三方 CA；跨机传输仍依赖 SSH 凭据（非独立 PKI/HSM），远端隔离为 OS 命名空间（非硬件 TEE）；L5 主项达成；**2027-01-01 L5 证据驱动自评**：`scripts/l5-report.mjs`（`make l5-report`）读 `evidence/<demo>/result.json` → `evidence/l5-report.json`，8 个子项证据全绿（L5.1 边界自检 + L5.2 cross-domain + L5.3 exec-host-domain + L5.4 exec-key-rotation + L5.5 gateway-trustroot + L5.6 client-log-crosscheck + L5.7 mcp-sdk + L5.8 cross-machine），评级**保持 Partial**（边界：独立第三方运维者 / 硬件信任根-HSM / 硬件 TEE / TOFU pin / 无公网 OCSP 端点 / 无第三方 CA），见 `docs/l5-assessment.md`；是否标 Implemented 待定（边界声明必须随评级出现）。

**第三方 Replay（独立环境复核，评审 P2）**：当前 Replay 是受控同环境重放（RP-1），跨机器 / 跨版本位级一致未保证。目标：第三方在**独立环境**重放执行并复核 Evidence。与信任域分离同属「验证机制本身可信」的演进。✅（2026-12-31：`replay/third-party-verify.mjs`——用第三方自己的 lume-core 构建（lume-core-asan 0.17.1，区别于主构建 0.17.5）重放 evidence.source，验证**执行产物位级一致**（stdout_sha256/gate_verdict/exit 复现）；`make demo-replay-third-party`（独立构建位级一致复现 OK）+ `demo-replay-third-party-reject`（篡改输出 → 第三方 MISMATCH）全绿。仍非完整容器镜像/依赖封闭的独立环境，属后续演进。）

**L2b / TEE 不优先（评审 P3）**：在真实外部 Agent 接入、跨语言契约、独立验收（P0 / P1 / P2）未完全闭环前，**不投入 TEE / 远程证明**——评审明确：继续堆叠硬件信任机制边际收益不高。L2a 签名预言机已是当前合理上限。
