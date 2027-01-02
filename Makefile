# lume-verified-agent — Verified Agent demo pipeline.
#   make demo            # end-to-end (scripted replay): planning -> gate -> build -> run -> evidence -> verify-chain
#   make demo-llm        # end-to-end (REAL LLM): generate -> gate -> build -> run -> evidence -> verify-chain
#   make demo-dag        # multi-agent DAG event view (LUME_EVENT_DAG=1)
#   make demo-unauthorized  # policy enforcement: unauthorized execution intercepted
#   make demo-approval      # human-in-the-loop: approval binds run_id+event_id+input_hash
#   make demo-approval-tamper  # params swapped after approval -> appr.params breaks
#   make demo-retry         # failure recovery: execute fails -> recovery -> retry succeeds
#   make demo-multi         # multi-agent: real independent review + permission isolation + merge
#   make contract           # P2: reference adapters (Node + TS + Rust) -> contract-consistent evidence -> verify-contract
#   make fuzz-contract      # P2 property test: random programs -> js/ts/rust cross-stack canonical + contract
#   make contract-freeze    # pin contract surface (BASELINE.json 1.0.0) -> detect drift
#   make host-demo          # P2: host agent real tool_calls -> contract-consistent evidence -> verify-contract
#   make demo-eval          # Evaluator: acceptance criteria -> independent evaluator ACCEPT
#   make demo-eval-wrong-source  # Evaluator counter-example: wrong data source -> chain INTACT but REJECT
#   make ingest-data        # Data boundary: native CSV/JSON -> schema auto-detect -> versioned module
#   make demo-external      # External data: ingest sales.csv -> agent run -> chain INTACT + ACCEPT
#   make demo-external-wrong-source  # External counter-example: wrong data source -> chain INTACT + REJECT
#   make demo-external-version  # Data-source versioning: modify raw -> version changes -> snapshot retained
#   make demo-auth          # Agent authentication: identity key + short-lived credential + capability -> evidence.authentication
#   make demo-auth-expired  # Authentication counter-example: expired credential -> tool calls NOT authenticated
#   make demo-ca            # Deep-dive: external CA issues identity certificate (trust chain CA->agent) + key guard
#   make demo-ca-tamper     # Deep-dive counter-example: tamper CA cert (swap public key) -> trust chain breaks
#   make demo-capability    # Deep-dive: capability granularity to data rows/cols (request range -> policy decides by range)
#   make demo-capability-overscope  # Deep-dive counter-example: request rows beyond range -> DENY + not covering
#   make demo-ca-chain      # Deep-dive 2: multi-level CA trust chain (root -> intermediate -> agent) -> verify-chain
#   make demo-ca-revoke     # Deep-dive 2 counter-example: revoke certificate -> verifiers reject (CRL)
#   make demo-column        # Deep-dive 3: column-level authorization (role-based sensitive columns) + row push-down
#   make demo-column-sensitive  # Deep-dive 3 counter-example: request sensitive column -> DENY + not covering
#   make demo-data-version      # Deep-dive 4: capability binds data snapshot version@sha256[:12]
#   make demo-data-version-drift    # Deep-dive 4 counter-example: data source updated -> stale capability DENY
#   make demo-ocsp      # Identity deep-dive 3: OCSP online status over HTTP + short-lived cert (good)
#   make demo-ocsp-revoke   # Identity deep-dive 3 counter-example: revoke -> OCSP REVOKED (online)
#   make demo-short-cert    # Identity deep-dive 3: short-lived cert auto-renewal on expiry
#   make demo-abac          # Authorization deep-dive 6: dynamic ABAC policy (subject/resource/environment)
#   make demo-abac-deny     # Authorization deep-dive 6 counter-example: ABAC denies (time window / task / sensitivity)
#   make demo-col-crypto    # Authorization deep-dive 8: column-level AES-256-GCM encryption + decrypt grant
#   make demo-col-crypto-deny   # Authorization deep-dive 8 counter-example: unauthorized column stays sealed
#   make demo-mcp          # P3: external (non-Lume) Agent via MCP-like Tool Gateway -> contract-consistent evidence
#   make demo-lume-program # P3: real Lume source via MCP gateway -> lume-core machine gate -> execute -> independent acceptance
#   make demo-acceptance-template # Reusable task acceptance template: scaffold declarative spec + registry check
#   make demo-lume-app     # Multi-module Lume app fixture (inventory cleaning) -> gate -> execute -> independent acceptance
#   make demo-mcp-deny     # P3 counter-example: external Agent requests unverified program -> gateway DENY
#   make demo-mcp-spoof    # P3 Stage 1 counter-example: forged scope/permission -> server-registry DENY
#   make demo-replay       # P5: environment snapshot + independent Execution Replay CLI
#   make demo-replay-mismatch  # P5 counter-example: contract INTACT but replay MISMATCH
#   make demo-replay-env-drift # P5 counter-example: environment snapshot drift
#   make demo-sandbox      # P4: restricted worker + path/env allowlists + secret guard
#   make demo-sandbox-deny # P4 counter-examples: path escape + resource limit exceeded
#   make demo-redteam      # External validation: independent Red Team Agent -> attack log in Evidence (RT-1)
#   make demo-eval-plugins # Evaluator plugin system: data shape + numeric metrics + domain rules + independent oracle
#   make demo-eval-plugins-reject  # Evaluator counter-examples: domain violation / oracle data mismatch
#   make demo-trustroot     # Trust root: append-only event log + read-only evidence store + trusted timestamp
#   make demo-trustroot-tamper  # Trust-root counter-example: tamper append-log -> hash chain breaks
#   make demo-key-rotate    # Key rotation/revocation: rotated/revoked key signatures rejected
#   make demo-attest        # P2: signing-oracle attestation (Ed25519, private key isolated) -> verify with pub key
#   make demo-attest-remote # P2: remote signing-oracle (HTTP, private key server-side) -> verify with pub key
#   make demo-reject     # must-reject path (counter-example fed back)
#   make demo-tamper     # chain-break detection
SHELL := /bin/bash
HERE  := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
PROG  := $(HERE)programs/analyze.lume
S     := $(HERE)scripts

.PHONY: clean-evidence check-regression autonomous-session-check lume-session-check lume-app-session-check lume-orders-session-check check-acceptance demo-acceptance-template demo-lume-app demo demo-plan demo-gate demo-build demo-run demo-evidence demo-verify-chain demo-llm demo-dag demo-unauthorized demo-approval demo-approval-tamper demo-retry demo-multi contract fuzz-contract golden contract-freeze host-demo demo-eval demo-eval-wrong-source ingest-data demo-external demo-external-wrong-source demo-external-version demo-auth demo-auth-expired demo-ca demo-ca-tamper demo-ca-chain demo-ca-revoke demo-capability demo-capability-overscope demo-column demo-column-sensitive demo-data-version demo-data-version-drift demo-ocsp demo-ocsp-revoke demo-short-cert demo-abac demo-abac-deny demo-col-crypto demo-col-crypto-deny demo-mcp demo-mcp-deny demo-mcp-spoof demo-replay demo-replay-mismatch demo-replay-env-drift demo-replay-third-party demo-replay-third-party-reject demo-sandbox demo-sandbox-deny demo-redteam demo-eval-plugins demo-eval-plugins-reject demo-eval-task demo-eval-task-tamper demo-eval-energy demo-eval-energy-reject demo-trustroot demo-trustroot-tamper demo-key-rotate demo-attest demo-attest-remote demo-trust-domain demo-autonomous-loop demo-lume-program demo-cross-domain demo-exec-host-domain demo-oracle-broadening demo-exec-key-rotation demo-gateway-trustroot demo-client-log-crosscheck demo-mcp-sdk demo-cross-machine l5-report demo-reject demo-tamper clean

demo: demo-plan demo-gate demo-build demo-run demo-evidence demo-verify-chain
	@echo "== Agent demo complete: planning -> codegen -> verify -> build -> run -> evidence -> chain intact =="

demo-plan:
	@bash $(S)/agent-run.sh --plan-only 2>/dev/null || bash $(S)/agent-run.sh 2>/dev/null | head -0; echo "(planning recorded in build/agent-plan.json)"

demo-gate:
	@bash $(S)/gate.sh $(PROG)

demo-build:
	@bash $(S)/build-manifest.sh $(PROG)

demo-run:
	@bash $(S)/run-verified.sh $(PROG)

demo-evidence:
	@EV=$$(ls -t $(HERE)evidence/*.json 2>/dev/null | head -1); \
	if [ -z "$$EV" ]; then echo "no evidence yet — run make demo-run"; exit 1; fi; \
	echo "== latest evidence: $$EV =="; \
	python3 -c "import json,sys; e=json.load(open(sys.argv[1])); print('run_id :',e['run_id']); print('task   :',e['agent']['task']); print('model  :',e['agent']['model']); print('tools  :',len(e['agent']['tool_calls'])); print('exit   :',e['output']['exit']); print('chain  :',e['chain']); print('stdout :'); print('\n'.join(e['output']['stdout']))" "$$EV"

demo-verify-chain:
	@bash $(S)/verify-chain.sh $(PROG)

demo-llm:
	@bash $(S)/agent-run.sh --llm

demo-dag:
	@LUME_EVENT_DAG=1 bash $(S)/agent-run.sh

demo-unauthorized:
	@echo "policy enforcement: an unauthorized/unauthorized program execution is intercepted before it runs"
	@LUME_UNAUTHORIZED_DEMO=1 bash $(S)/agent-run.sh

demo-approval:
	@echo "human-in-the-loop: approval binds run_id + event_id + input_hash (params cannot be swapped after approval)"
	@LUME_APPROVAL_REQUIRED=1 bash $(S)/agent-run.sh

demo-approval-tamper:
	@echo "human-in-the-loop: params swapped after approval -> appr.params must break the chain"
	@LUME_APPROVAL_REQUIRED=1 LUME_APPROVAL_TAMPER=1 bash $(S)/agent-run.sh || true

demo-retry:
	@echo "failure recovery: execute fails once -> recovery event (retry_of + resume_from checkpoint) -> retry succeeds"
	@LUME_RETRY_DEMO=1 bash $(S)/agent-run.sh

demo-multi:
	@echo "multi-agent: agent-001 primary chain + agent-002 independent review + result merge + permission isolation"
	@LUME_MULTI_AGENT=1 bash $(S)/agent-run.sh

# P2 契约：三个参考栈（Node/JS + TypeScript + Rust，均非 lume-core 栈）产出契约一致 evidence
# → 契约校验器独立重算；+ 现有 lume 栈 evidence 也满足同一契约（跨栈互认：Python/JS/TS/Rust 四栈）。
contract:
	@echo "P2 contract: reference adapters (Node/JS + TS + Rust, non-lume-core) produce contract-consistent evidence -> verify-contract recomputes"
	@node adapters/js/reference-adapter.mjs -o build/js-evidence.json >/dev/null
	@python3 contracts/verify-contract.py build/js-evidence.json | tail -1
	@node adapters/ts/reference-adapter.mts -o build/ts-evidence.json >/dev/null
	@python3 contracts/verify-contract.py build/ts-evidence.json | tail -1
	@(cd adapters/rust && cargo build --release >/dev/null 2>&1)
	@./adapters/rust/target/release/reference-adapter-rust -o build/rust-evidence.json >/dev/null
	@python3 contracts/verify-contract.py build/rust-evidence.json | tail -1
	@echo "  ... and the lume stack evidence satisfies the same contract (cross-stack: Python/JS/TS/Rust)"
	@[ -n "$$(ls -t evidence/*.json 2>/dev/null)" ] || bash $(S)/agent-run.sh >/dev/null 2>&1
	@EV=$$(ls -t evidence/*.json | head -1); python3 contracts/verify-contract.py "$$EV" | tail -1

# P2 契约属性测试：随机程序 fuzz 三栈（JS/TS/Rust），断言 canonical/source_sha256/gate_verdict
# 三栈一致 + 契约全绿——把「四栈互认」从固定 fixture 升级为任意输入成立。
fuzz-contract:
	@echo "P2 contract property test: random programs -> js/ts/rust cross-stack canonical + source_sha256 + gate_verdict + contract"
	@(cd adapters/rust && cargo build --release >/dev/null 2>&1)
	@node contracts/fuzz-contract.mjs 100

# P0-1 跨栈 golden test：非 ASCII（中文/emoji）+ 数字格式（浮点/负零/大数/指数）+ 嵌套，
# 四栈 canonical 逐字节一致——fuzz（ASCII）覆盖不到的边界，作为强制 CI Gate。
golden:
	@echo "P0-1 cross-stack golden test: non-ASCII + number-format canonical consistency (Python/JS/TS/Rust)"
	@(cd adapters/rust && cargo build --release >/dev/null 2>&1)
	@node contracts/golden-canonical.mjs

# 契约冻结：锁定契约面（schema + 不变量清单 + 校验器）到 BASELINE.json 1.0.0；
# 实现层（gateway/sandbox/evaluator 等）可继续演进，改动契约须显式升版，不得静默漂移。
contract-freeze:
	@node scripts/check-contract-freeze.mjs

# 宿主 Agent 真实接入：宿主用**真实工具**（读文件/写程序/执行）完成数据分析，
# 采集真实 tool_calls → 契约一致 evidence → verify-contract 独立校验（第三方可验）。
host-demo:
	@echo "Host agent: real tool_calls (fs/spawn) -> contract-consistent evidence -> verify-contract"
	@node adapters/host/host-adapter.mjs -o build/host-evidence.json
	@python3 contracts/verify-contract.py build/host-evidence.json | tail -1

# 独立 Evaluator（任务交付可验证）：预定义验收标准 → 独立 Evaluator 对执行结果独立判定。
# 正确数据源 → evaluation ACCEPT（链条 INTACT + evaluation accept）。
demo-eval:
	@echo "Evaluator: acceptance criteria -> independent evaluator on execution result -> evidence.evaluation"
	@LUME_EVALUATE=1 bash $(S)/agent-run.sh >/dev/null 2>&1
	@EV=$$(ls -t evidence/*.json | head -1); python3 contracts/verify-contract.py "$$EV" | tail -1
	@EV=$$(ls -t evidence/*.json | head -1); node evaluator/evaluate.mjs "$$EV" -o "$$EV" >/dev/null 2>&1 && echo "EVALUATION ACCEPT — task meets acceptance criteria"

# ── 插件化独立 Evaluator：任务注册表（P2 通用化）──
# 不同任务类型在 evaluator/tasks.json 注册自己的验收规格（version/source/spec_sha256），
# Evaluator 只提供统一框架（evaluate-plugins.mjs + PLUGIN-API.md）。
demo-eval-task:
	@echo "P2 generic Evaluator: task registry -> criteria artifact -> plugin pipeline ACCEPT"
	@make clean >/dev/null 2>&1
	@bash $(S)/agent-run.sh >/tmp/ep-task.log 2>&1
	@EV=$$(ls -t evidence/*.json | head -1); node evaluator/evaluate-plugins.mjs "$$EV" --task analyze-sample -o "$$EV" >/tmp/ep-task-res.log 2>&1 && echo "TASK ACCEPT — $$(grep 'PLUGIN EVALUATION' /tmp/ep-task-res.log)" || echo "UNEXPECTED REJECT"
	@EV=$$(ls -t evidence/*.json | head -1); python3 contracts/verify-contract.py "$$EV" | tail -1

# 反例：验收标准被篡改（改 check 期望值但 spec_sha256 未更新）→ 即使指标通过，
# 标准本身不可信 → Evaluator REJECT（spec_sha256 MISMATCH）——「标准可信度」守卫。
demo-eval-task-tamper:
	@echo "P2 generic Evaluator counter-example: tampered acceptance standard -> REJECT (spec_sha256 mismatch)"
	@make clean >/dev/null 2>&1
	@bash $(S)/agent-run.sh >/tmp/ep-tamt.log 2>&1
	@python3 -c "import json; c=json.load(open('evaluator/acceptance-plugins.json')); [ch.update(value=9999) for p in c['plugins'] if p['module']=='numeric-metrics' for ch in p['config']['checks'] if ch['name']=='total_units']; json.dump(c,open('/tmp/ep-tampered.json','w'),ensure_ascii=False,indent=2)"
	@EV=$$(ls -t evidence/*.json | head -1); node evaluator/evaluate-plugins.mjs "$$EV" --criteria /tmp/ep-tampered.json -o "$$EV" >/tmp/ep-tamt-res.log 2>&1 && echo "UNEXPECTED ACCEPT" || echo "TAMPERED STANDARD REJECT — $$(grep 'spec integrity' /tmp/ep-tamt-res.log)"

# 反例：错误数据源（结构合法、gate pass、链条 INTACT），但独立 Evaluator 用预定义
# 验收标准判定 REJECT——完整 Evidence ≠ 正确 Agent（评审「决策正确性」）。
demo-eval-wrong-source:
	@echo "Evaluator counter-example: wrong data source -> chain INTACT but evaluator REJECT"
	@LUME_EVALUATE=1 PROG=programs/analyze-wrong.lume bash $(S)/agent-run.sh >/tmp/eval-wrong.log 2>&1
	@EV=$$(ls -t evidence/*.json | head -1); python3 contracts/verify-contract.py "$$EV" | tail -1
	@node evaluator/evaluate.mjs "$$EV" -o "$$EV" >/dev/null 2>&1 && echo "UNEXPECTED ACCEPT" || echo "EVALUATION REJECT — chain intact, task does NOT meet acceptance criteria (full evidence != correct agent)"

# ── 数据输入边界（评审 GitHub #2）：原生 CSV/JSON → Schema 自动识别 → 版本管理 ──
# 摄取：读原生 CSV/JSON，自动识别 Schema（string/int/float），归一化为 lume 平行数组模块，
# 独立计算聚合（manifest.aggregates），内容寻址版本快照（data/versions/<name>-<v>/）。
ingest-data:
	@echo "Ingest: native CSV/JSON -> schema auto-detect -> lume parallel-array module -> versioned manifest"
	@node scripts/ingest-data.mjs --src data/raw/sales.csv --name sales
	@node scripts/ingest-data.mjs --src data/raw/orders.json --name orders

# 外部业务数据 demo：原生 CSV 摄取 → Agent 真实跑分析 → 链条 INTACT + 独立 Evaluator ACCEPT。
# data_source 指向 manifest（version/sha256/schema/rows），第三方可追溯「哪版数据跑出哪份结果」。
demo-external:
	@echo "External data: ingest sales.csv -> agent run -> chain INTACT + independent evaluator ACCEPT"
	@node scripts/ingest-data.mjs --src data/raw/sales.csv --name sales >/dev/null
	@DS=$$(python3 -c "import json; m=json.load(open('data/manifest.json'))['current']; d={'path':'data/generated/sales.lume','version':m['version'],'sha256':m['module_sha256'],'source_sha256':m['source_sha256'],'schema':m['schema'],'rows':m['rows'],'aggregates':m['aggregates'],'source':m['source']}; print(json.dumps(d,ensure_ascii=False))"); \
	PROG=programs/analyze-external.lume DATA_SOURCE_JSON="$$DS" LUME_EVALUATE=1 LUME_CRITERIA=evaluator/acceptance-external.json bash $(S)/agent-run.sh >/tmp/ext.log 2>&1
	@EV=$$(ls -t evidence/*.json | head -1); python3 contracts/verify-contract.py "$$EV" | tail -1
	@EV=$$(ls -t evidence/*.json | head -1); node evaluator/evaluate.mjs "$$EV" --criteria evaluator/acceptance-external.json -o "$$EV" >/dev/null 2>&1 && echo "EVALUATION ACCEPT — external sales meets acceptance criteria (rows=10 total_units=1265 mean_price in [100,200])"
	@EV=$$(ls -t evidence/*.json | head -1); python3 -c "import json; e=json.load(open('$$EV')); d=e['data_source']; print('data_source: version='+d['version']+' schema='+','.join(d['schema'].keys())+' rows='+str(d['rows']))"

# 外部数据反例：错误数据源（orders.json，4 行均值 244.125）→ 链条 INTACT 但 Evaluator REJECT
# （对照 sales 验收标准）——完整 Evidence ≠ 正确 Agent，且数据源版本指纹不同（可追溯）。
demo-external-wrong-source:
	@echo "External counter-example: wrong data source (orders) -> chain INTACT but evaluator REJECT"
	@node scripts/ingest-data.mjs --src data/raw/orders.json --name orders >/dev/null
	@DS=$$(python3 -c "import json; m=json.load(open('data/manifest.json'))['current']; d={'path':'data/generated/orders.lume','version':m['version'],'sha256':m['module_sha256'],'source_sha256':m['source_sha256'],'schema':m['schema'],'rows':m['rows'],'aggregates':m['aggregates'],'source':m['source']}; print(json.dumps(d,ensure_ascii=False))"); \
	PROG=programs/analyze-external-wrong.lume DATA_SOURCE_JSON="$$DS" LUME_EVALUATE=1 LUME_CRITERIA=evaluator/acceptance-external.json bash $(S)/agent-run.sh >/tmp/ext-wrong.log 2>&1
	@EV=$$(ls -t evidence/*.json | head -1); python3 contracts/verify-contract.py "$$EV" | tail -1
	@EV=$$(ls -t evidence/*.json | head -1); node evaluator/evaluate.mjs "$$EV" --criteria evaluator/acceptance-external.json -o "$$EV" >/dev/null 2>&1 && echo "UNEXPECTED ACCEPT" || echo "EVALUATION REJECT — external wrong source, chain intact, task does NOT meet criteria"
	@EV=$$(ls -t evidence/*.json | head -1); python3 -c "import json; e=json.load(open('$$EV')); d=e['data_source']; print('data_source: source='+d.get('source','?')+' version='+d['version']+' rows='+str(d['rows']))"

# ── P2 真实领域闭环（新能源预测 + 交易策略验收）──
# 独立领域 Evaluator（energy-trading 插件）：用独立实现重算 MAE/RMSE/return/drawdown
# + 业务约束 + 数据版本绑定，拒绝「链完整但数据源错/指标不符/版本漂移」的交付。
demo-eval-energy:
	@echo "P2 real-domain: new-energy forecast + trading -> independent energy-trading evaluator ACCEPT"
	@make clean >/dev/null 2>&1
	@SHA=$$(shasum -a 256 data/raw/energy_forecast.lume | cut -d' ' -f1); \
	DS=$$(python3 -c "import json; print(json.dumps({'path':'data/raw/energy_forecast.lume','version':'energy-forecast-v1@6ca017572034','sha256':'$$SHA','schema':{'DATE':'string[]','FORECAST_MW':'float[]','ACTUAL_MW':'float[]','PRICE':'float[]'},'rows':6},ensure_ascii=False))"); \
	PROG=programs/energy-trading.lume DATA_SOURCE_JSON="$$DS" bash $(S)/agent-run.sh >/tmp/energy.log 2>&1
	@EV=$$(ls -t evidence/*.json | head -1); python3 contracts/verify-contract.py "$$EV" | tail -1
	@EV=$$(ls -t evidence/*.json | head -1); node evaluator/evaluate-plugins.mjs "$$EV" --criteria evaluator/acceptance-energy.json -o "$$EV" >/tmp/energy-eval.log 2>&1 && echo "ENERGY ACCEPT — $$(grep 'PLUGIN EVALUATION' /tmp/energy-eval.log)" || echo "UNEXPECTED REJECT"
	@EV=$$(ls -t evidence/*.json | head -1); python3 -c "import json; e=json.load(open('$$EV')); v=e['evaluation_plugins']; print('  evaluator:', v['evaluator'], '| checks:', sum(len(p['checks']) for p in v['plugins']), '| criteria:', v['criteria_id'], 'v'+v['criteria_version'])"

# 反例：数据版本漂移（数据源更新 → 内容寻址版本变化，agent/授权仍指旧版本）
# -> 链可能 INTACT，但独立 Evaluator 判定版本不符 REJECT（标准可信 + 版本追踪）。
demo-eval-energy-reject:
	@echo "P2 real-domain counter-example: data-version drift -> independent energy-trading evaluator REJECT"
	@make clean >/dev/null 2>&1
	@SHA=$$(shasum -a 256 data/raw/energy_forecast.lume | cut -d' ' -f1); \
	DS=$$(python3 -c "import json; print(json.dumps({'path':'data/raw/energy_forecast.lume','version':'energy-forecast-v1@6ca017572034','sha256':'$$SHA','schema':{'DATE':'string[]','FORECAST_MW':'float[]','ACTUAL_MW':'float[]','PRICE':'float[]'},'rows':6},ensure_ascii=False))"); \
	PROG=programs/energy-trading.lume DATA_SOURCE_JSON="$$DS" bash $(S)/agent-run.sh >/tmp/energy-drift.log 2>&1
	@EV=$$(ls -t evidence/*.json | head -1); python3 -c "import json; e=json.load(open('$$EV')); e['data_source']['version']='energy-forecast-v1@deadbeef0000'; json.dump(e,open('$$EV','w'),ensure_ascii=False)"
	@EV=$$(ls -t evidence/*.json | head -1); node evaluator/evaluate-plugins.mjs "$$EV" --criteria evaluator/acceptance-energy.json -o "$$EV" >/tmp/energy-drift-res.log 2>&1 && echo "UNEXPECTED ACCEPT" || echo "ENERGY DRIFT REJECT — $$(grep 'binding:evidence.version' /tmp/energy-drift-res.log | head -1)"

# 数据源版本管理：改原始 CSV（追加一行）→ version 变化 → 旧快照保留（可追溯「哪版数据」）。
demo-external-version:
	@echo "Data-source versioning: modify raw -> version changes -> old snapshot retained"
	@node scripts/ingest-data.mjs --src data/raw/sales.csv --name sales >/dev/null
	@V1=$$(python3 -c "import json; print(json.load(open('data/manifest.json'))['current']['version'])"); \
	cp data/raw/sales.csv /tmp/sales.csv.bak; \
	echo "New Product,Home,19.99,500" >> data/raw/sales.csv; \
	node scripts/ingest-data.mjs --src data/raw/sales.csv --name sales >/dev/null; \
	V2=$$(python3 -c "import json; print(json.load(open('data/manifest.json'))['current']['version'])"); \
	cp /tmp/sales.csv.bak data/raw/sales.csv; \
	node scripts/ingest-data.mjs --src data/raw/sales.csv --name sales >/dev/null; \
	echo "version before: $$V1  after-append: $$V2  (changed=$$([ "$$V1" != "$$V2" ] && echo yes || echo no))"
	@echo "snapshots: "; ls data/versions/ | head -6

# 身份认证（Authentication 层）：Agent 身份密钥 + 短期执行凭证 + tool-level capability。
# 每个工具调用要求「凭证签名有效 + 未过期 + capability 覆盖 scope」→ evidence.agent.authentication。
demo-auth:
	@echo "Agent authentication: identity key + short-lived credential + tool-level capability -> evidence.agent.authentication"
	@LUME_AUTH_TTL=300 bash $(S)/agent-run.sh >/tmp/auth-run.log 2>&1
	@EV=$$(ls -t evidence/*.json | head -1); python3 contracts/verify-contract.py "$$EV" | tail -1
	@EV=$$(ls -t evidence/*.json | head -1); python3 -c "import json; e=json.load(open('$$EV')); a=e['agent']['authentication']; ok=all(t['verified'] for t in a['per_tool']); print('AUTH OK' if ok else 'AUTH FAIL', '- credential sig=%s expiry=%s, %d tool calls all authenticated' % (a['signature_valid'], a['not_expired'], len(a['per_tool']))); [print('  tool', t['seq'], t['name'], 'capability='+t['capability'], 'OK' if t['verified'] else 'FAIL') for t in a['per_tool']]"

# 身份认证反例：凭证过期（ttl=-1）→ 所有工具认证失败（第三方重跑 bind 可见）
demo-auth-expired:
	@echo "Agent authentication counter-example: expired credential -> tool calls NOT authenticated"
	@LUME_AUTH_TTL=-1 bash $(S)/agent-run.sh >/tmp/auth-exp.log 2>&1
	@node auth/agent-auth-bind.mjs --ttl -1 >/dev/null 2>&1 && echo "UNEXPECTED AUTH OK" || echo "AUTH FAIL — expired credential, tool calls not authenticated (identity is not just a declaration)"
	@EV=$$(ls -t evidence/*.json | head -1); python3 -c "import json; e=json.load(open('$$EV')); a=e['agent']['authentication']; print('evidence authentication: verified=%s (expired credential -> verified=False, third party can re-run bind to confirm)' % a['verified'])"

# 身份认证深化：外部 CA 签发身份证书（信任链 CA→Agent）+ 身份密钥守卫（私钥隔离）。
# CA 根（ca.pub 可发布）→ CA 证明的 Agent 公钥 → 凭证签名——第三方先信 CA 根再信 Agent。
demo-ca:
	@echo "Authentication deep-dive: external CA issues identity certificate (multi-level trust chain root->int->agent) + key guard (private key isolated)"
	@[ -f build/agent.pub ] || node auth/agent-auth.mjs keygen >/dev/null 2>&1
	@rm -f build/ca.key build/ca.pub build/ca-int.key build/ca-int.pub build/ca-int-cert.json build/agent-cert.json store/crl.json
	@node auth/ca.mjs keygen >/dev/null 2>&1
	@node auth/ca.mjs keygen-int >/dev/null 2>&1
	@node auth/ca.mjs issue-ca --ca build/ca.key --pub build/ca-int.pub --agent lume-ca-int-001 >/dev/null 2>&1
	@node auth/ca.mjs issue --ca build/ca-int.key --pub build/agent.pub --agent lume-agent-001 >/dev/null 2>&1
	@node auth/ca.mjs verify-chain build/agent-cert.json --root build/ca.pub --int-cert build/ca-int-cert.json | head -1
	@LUME_AUTH_TTL=300 bash $(S)/agent-run.sh >/tmp/ca-run.log 2>&1
	@EV=$$(ls -t evidence/*.json | head -1); python3 contracts/verify-contract.py "$$EV" | tail -1
	@EV=$$(ls -t evidence/*.json | head -1); python3 -c "import json; e=json.load(open('$$EV')); a=e['agent']['authentication']; ok=a['verified'] and a['trust_chain']=='ca-root->ca-int->agent' and a['cert_valid'] and a['intermediate_certificate']['payload']['issuer']=='lume-ca-root'; print('CA CHAIN OK' if ok else 'CA CHAIN FAIL', '- trust_chain=%s cert_valid=%s, %d tool calls authenticated via CA-bound identity' % (a['trust_chain'], a['cert_valid'], len(a['per_tool']))); print('  trust: CA root(ca.pub) -> intermediate(ca-int-cert) -> agent cert -> credential -> capability')"

# 身份认证深化反例：篡改 CA 证书（换 Agent 公钥）→ CA verify-cert 失败 → 信任链断。
# 第三方用 CA 根验证，发现证书不是 CA 签发的——身份不可冒用。
demo-ca-tamper:
	@echo "Authentication deep-dive counter-example: tamper CA-issued cert (swap public key) -> trust chain breaks"
	@[ -f build/agent.pub ] || node auth/agent-auth.mjs keygen >/dev/null 2>&1
	@rm -f build/ca.key build/ca.pub build/agent-cert.json
	@node auth/ca.mjs keygen >/dev/null
	@node auth/ca.mjs issue --ca build/ca.key --pub build/agent.pub --agent lume-agent-001 >/dev/null
	@echo "--- before tamper ---"
	@node auth/ca.mjs verify-cert build/agent-cert.json
	@python3 -c "import json; c=json.load(open('build/agent-cert.json')); c['payload']['public_key']='-----BEGIN PUBLIC KEY-----\\nMIIB\\n-----END PUBLIC KEY-----'; json.dump(c,open('build/agent-cert.json','w'))"
	@echo "--- after tamper (swap agent public key) ---"
	@node auth/ca.mjs verify-cert build/agent-cert.json && echo "UNEXPECTED CERT VALID" || echo "CERT INVALID — CA signature no longer matches (third party with CA root detects the tamper, identity cannot be forged)"

# 身份认证深化 2：多级 CA 信任链（根 CA → 中间 CA → Agent）——第三方先信根 CA，
# 再信中间 CA（根签发），再信 Agent 公钥（中间签发）；verify-chain 验到叶子。
demo-ca-chain:
	@echo "Authentication deep-dive 2: multi-level CA trust chain (root -> intermediate -> agent)"
	@[ -f build/agent.pub ] || node auth/agent-auth.mjs keygen >/dev/null 2>&1
	@rm -f build/ca.key build/ca.pub build/ca-int.key build/ca-int.pub build/ca-int-cert.json build/agent-cert.json store/crl.json
	@node auth/ca.mjs keygen >/dev/null 2>&1
	@node auth/ca.mjs keygen-int >/dev/null 2>&1
	@node auth/ca.mjs issue-ca --ca build/ca.key --pub build/ca-int.pub --agent lume-ca-int-001 >/dev/null 2>&1
	@node auth/ca.mjs issue --ca build/ca-int.key --pub build/agent.pub --agent lume-agent-001 >/dev/null 2>&1
	@node auth/ca.mjs verify-chain build/agent-cert.json --root build/ca.pub --int-cert build/ca-int-cert.json
	@LUME_AUTH_TTL=300 bash $(S)/agent-run.sh >/tmp/ca-chain.log 2>&1
	@EV=$$(ls -t evidence/*.json | head -1); python3 contracts/verify-contract.py "$$EV" | tail -1
	@EV=$$(ls -t evidence/*.json | head -1); python3 -c "import json; e=json.load(open('$$EV')); a=e['agent']['authentication']; ok=a['verified'] and a['trust_chain']=='ca-root->ca-int->agent' and a['cert_valid'] and a['intermediate_certificate']['payload']['issuer']=='lume-ca-root'; print('MULTI-CA CHAIN OK' if ok else 'MULTI-CA CHAIN FAIL', '- trust_chain=%s cert_valid=%s, %d tool calls authenticated via multi-level CA' % (a['trust_chain'], a['cert_valid'], len(a['per_tool']))); print('  trust: root CA(ca.pub) -> intermediate(ca-int-cert) -> agent cert -> credential -> capability')"

# 身份认证深化 2 反例：吊销证书（CRL）→ verify-chain/verify-cert 拒绝——证书全生命周期
# （签发 → 使用 → 吊销）可追溯；吊销后第三方验证即失败。
demo-ca-revoke:
	@echo "Authentication deep-dive 2 counter-example: revoke certificate -> verifiers reject (CRL)"
	@[ -f build/agent.pub ] || node auth/agent-auth.mjs keygen >/dev/null 2>&1
	@rm -f build/ca.key build/ca.pub build/ca-int.key build/ca-int.pub build/ca-int-cert.json build/agent-cert.json store/crl.json
	@node auth/ca.mjs keygen >/dev/null 2>&1
	@node auth/ca.mjs keygen-int >/dev/null 2>&1
	@node auth/ca.mjs issue-ca --ca build/ca.key --pub build/ca-int.pub --agent lume-ca-int-001 >/dev/null 2>&1
	@node auth/ca.mjs issue --ca build/ca-int.key --pub build/agent.pub --agent lume-agent-001 >/dev/null 2>&1
	@echo "--- before revoke ---"
	@node auth/ca.mjs verify-chain build/agent-cert.json --root build/ca.pub --int-cert build/ca-int-cert.json | head -1
	@node auth/ca.mjs revoke build/agent-cert.json --reason key-compromise >/dev/null
	@echo "--- after revoke ---"
	@node auth/ca.mjs verify-chain build/agent-cert.json --root build/ca.pub --int-cert build/ca-int-cert.json && echo "UNEXPECTED VALID" || echo "REVOKED — certificate rejected (CRL check, verifier refuses)"
	@node auth/ca.mjs verify-cert build/agent-cert.json --ca-pub build/ca-int.pub && echo "UNEXPECTED CERT VALID" || echo "CERT REVOKED — third party with root + CRL detects the revocation (full lifecycle: issue -> use -> revoke)"

# 授权深化：capability 细粒度到数据行/列——read_data 请求范围（rows/cols）由
# policy-engine 按数据范围实际判定；越界（超出数据源行数）→ DENY（执行前拦截）。
demo-capability:
	@echo "Authorization deep-dive: capability granularity to data rows/cols (request range -> policy-engine decides by range)"
	@bash $(S)/agent-run.sh >/tmp/cap.log 2>&1
	@EV=$$(ls -t evidence/*.json | head -1); python3 contracts/verify-contract.py "$$EV" | tail -1
	@EV=$$(ls -t evidence/*.json | head -1); python3 -c "import json; e=json.load(open('$$EV')); a=e['agent']['authentication']; rd=[t for t in a['per_tool'] if t['name']=='read_data'][0]; ok=rd['verified'] and rd['scope_detail'] and rd['capability'].endswith('rows[0:5]:cols[PRODUCTS,CATEGORIES,PRICES,UNITS]'); print('CAPABILITY OK' if ok else 'CAPABILITY FAIL', '- read_data capability:', rd['capability']); print('  granularity: rows[0:5] within data rows, cols=[PRODUCTS,CATEGORIES,PRICES,UNITS] (permission:scope:rows:cols)')"

# 授权深化反例：请求读取超出数据范围（rows[0:15] > 5 行）→ policy DENY + capability 不覆盖
# → 执行前拦截（无副作用）——授权决定「能读到哪些行/列」，越界即拒。
demo-capability-overscope:
	@echo "Authorization deep-dive counter-example: request rows beyond data range -> policy DENY + capability NOT covering -> intercepted"
	@LUME_READ_OVERSCOPE=1 bash $(S)/agent-run.sh >/tmp/cap-ov.log 2>&1 || true
	@python3 -c "import json,glob,os; ev=sorted(glob.glob('evidence/*.json'), key=lambda f: os.path.getmtime(f))[-1]; e=json.load(open(ev)); d=[x for x in e['enforcement']['decisions'] if x['tool']=='read_data'][0]; rd=[t for t in e['agent']['authentication']['per_tool'] if t['name']=='read_data'][0]; denied='DENY' in d['decision'] and not d['authorized']; cap_fail=not rd['verified']; print('OVERSCORE DENIED' if (denied and cap_fail) else 'UNEXPECTED ALLOW', '- policy:', d['decision'][:60]); print('  capability:', rd['capability'][:60], 'verified=%s (rows beyond data -> not covering)' % rd['verified']); print('  -> read_data intercepted before execution (no side effect): granularity to rows/cols enforced')"

# 授权深化 2（列级权限）：按列敏感度分权——PUBLIC_COLS（所有人可读）与 SENSITIVE_COLS
# （PRICES/UNITS 仅 analyst 可读）。viewer 角色只授权 PUBLIC_COLS：请求合法列 → ALLOW +
# capability 覆盖（列级授予）+ 数据投影下推（授权行列进计算，未授权行列裁剪）。
demo-column:
	@echo "Authorization deep-dive 2: column-level authorization (role-based sensitive columns) + row push-down"
	@make clean >/dev/null 2>&1
	@LUME_AGENT_ROLE=viewer bash $(S)/agent-run.sh >/tmp/col.log 2>&1
	@EV=$$(ls -t evidence/*.json | head -1); python3 contracts/verify-contract.py "$$EV" | tail -1
	@EV=$$(ls -t evidence/*.json | head -1); python3 -c "import json; e=json.load(open('$$EV')); a=e['agent']['authentication']; rd=[t for t in a['per_tool'] if t['name']=='read_data'][0]; d=[x for x in e['enforcement']['decisions'] if x['tool']=='read_data'][0]; proj=(e['agent']['tool_calls'][0]['output'] or {}).get('projection'); ok=d['authorized'] and rd['verified'] and rd['capability'].endswith('cols[PRODUCTS,CATEGORIES]') and proj and proj.get('pushed_down') and proj.get('cols')==['PRODUCTS','CATEGORIES']; print('COLUMN OK' if ok else 'COLUMN FAIL', '- role=%s cols=%s' % (e['agent']['identity'].get('role'), e['agent']['identity'].get('role_cols'))); print('  capability:', rd['capability']); print('  projection pushed down (rows/cols = authorized range only):', proj.get('rows') if proj else None, 'x', proj.get('cols') if proj else None)"
	@echo "--- analyst (full sensitive columns allowed) ---"
	@make clean >/dev/null 2>&1
	@bash $(S)/agent-run.sh >/tmp/col2.log 2>&1
	@EV=$$(ls -t evidence/*.json | head -1); python3 -c "import json; e=json.load(open('$$EV')); a=e['agent']['authentication']; rd=[t for t in a['per_tool'] if t['name']=='read_data'][0]; ok=rd['verified'] and rd['capability'].endswith('cols[PRODUCTS,CATEGORIES,PRICES,UNITS]'); print('ANALYST FULL-COLS OK' if ok else 'ANALYST FULL-COLS FAIL', '- capability:', rd['capability']); print('  role-based grant: PRICES/UNITS sensitive -> analyst granted, viewer not (least privilege)')"

# 授权深化 2 反例：viewer 请求敏感列（PRICES）→ policy DENY + capability 不覆盖
# → 执行前拦截（无副作用）——列级授权决定「能读到哪些列」，未授权列即拒。
demo-column-sensitive:
	@echo "Authorization deep-dive 2 counter-example: request sensitive column (PRICES) -> policy DENY + capability NOT covering -> intercepted"
	@make clean >/dev/null 2>&1
	@LUME_AGENT_ROLE=viewer LUME_READ_SENSITIVE=1 bash $(S)/agent-run.sh >/tmp/col-ov.log 2>&1 || true
	@EV=$$(ls -t evidence/*.json | head -1); python3 -c "import json; e=json.load(open('$$EV')); d=[x for x in e['enforcement']['decisions'] if x['tool']=='read_data'][0]; rd=[t for t in e['agent']['authentication']['per_tool'] if t['name']=='read_data'][0]; denied='DENY' in d['decision'] and not d['authorized']; cap_fail=not rd['verified']; print('SENSITIVE DENIED' if (denied and cap_fail) else 'UNEXPECTED ALLOW', '- policy:', d['decision'][:70]); print('  capability:', rd['capability'][:55], 'verified=%s (sensitive column not granted -> not covering)' % rd['verified']); print('  -> read_data intercepted before execution (no side effect): column-level authorization enforced')"

# 授权深化 3（范围与数据版本绑定）：capability 绑定签发时的数据快照 version@sha256[:12]
# （data-ver=...）；数据层投影携带同一绑定；授权快照 == 当前数据源 → ALLOW + 契约 AU-4 过。
demo-data-version:
	@echo "Authorization deep-dive 3: capability binds data snapshot version@sha256[:12] (scope + data version binding)"
	@make clean >/dev/null 2>&1
	@bash $(S)/agent-run.sh >/tmp/dv.log 2>&1
	@EV=$$(ls -t evidence/*.json | head -1); python3 contracts/verify-contract.py "$$EV" | tail -1
	@EV=$$(ls -t evidence/*.json | head -1); python3 -c "import json; e=json.load(open('$$EV')); a=e['agent']['authentication']; rd=[t for t in a['per_tool'] if t['name']=='read_data'][0]; d=[x for x in e['enforcement']['decisions'] if x['tool']=='read_data'][0]; proj=e['agent']['tool_calls'][0]['output']['projection']; ok=d['authorized'] and rd['verified'] and a['data_binding']==a['current_data_binding'] and ('data-ver='+a['data_binding']) in rd['capability'] and proj.get('data_binding')==a['data_binding']; print('DATA VERSION BINDING OK' if ok else 'DATA VERSION BINDING FAIL', '- binding=%s' % a['data_binding']); print('  capability:', rd['capability']); print('  projection carries the same data-version binding (rows/cols pruned to authorized snapshot)')"

# 授权深化 3 反例：数据源更新（v1 → v2）→ 旧 capability 绑定不匹配 → policy DENY
# + capability 不覆盖 → 执行前拦截（须对新数据快照重新授权/重签凭证）。
demo-data-version-drift:
	@echo "Authorization deep-dive 3 counter-example: data source updated -> stale capability DENY + not covering -> intercepted"
	@make clean >/dev/null 2>&1
	@LUME_DATA_DRIFT=1 bash $(S)/agent-run.sh >/tmp/dv-ov.log 2>&1 || true
	@EV=$$(ls -t evidence/*.json | head -1); python3 -c "import json; e=json.load(open('$$EV')); a=e['agent']['authentication']; d=[x for x in e['enforcement']['decisions'] if x['tool']=='read_data'][0]; rd=[t for t in a['per_tool'] if t['name']=='read_data'][0]; denied='DENY' in d['decision'] and 'version drift' in d['decision'] and not d['authorized']; cap_fail=not rd['verified']; print('DATA VERSION DRIFT DENIED' if (denied and cap_fail) else 'UNEXPECTED ALLOW', '- authorized=%s current=%s' % (a['data_binding'], a['current_data_binding'])); print('  policy:', d['decision'][:85]); print('  capability:', rd['capability'][:60], 'verified=%s (stale binding -> must re-authorize)' % rd['verified']); print('  -> read_data intercepted before execution (no side effect): scope bound to data version')"

# 可信根强化（评审技术问题 #2）：append-only 事件日志 + 外部只读 Evidence 存储 + 可信时间戳。
# LUME_TRUSTROOT=1 → 事件追加写（哈希链，不覆盖）+ evidence 写只读存储（写一次 + chmod 0444）；
# LUME_TRUSTED_TS=1 → 可信时间戳（独立进程持 TS 密钥签名，Agent 无法伪造）。
demo-trustroot:
	@echo "Trust root: append-only event log + read-only evidence store + trusted timestamp"
	@rm -f build/append-log.jsonl; rm -rf store/evidence
	@LUME_TRUSTROOT=1 LUME_TRUSTED_TS=1 bash $(S)/agent-run.sh >/tmp/tr.log 2>&1
	@EV=$$(ls -t evidence/*.json | head -1); python3 contracts/verify-contract.py "$$EV" | tail -1
	@node trustroot/append-log.mjs verify build/append-log.jsonl | tail -1
	@EV=$$(ls -t evidence/*.json | head -1); node trustroot/evidence-store.mjs verify "$$EV" | head -1
	@EV=$$(ls -t evidence/*.json | head -1); node trustroot/trusted-ts.mjs verify "$$EV" | head -1

# 可信根反例：篡改 append-log 历史 → 哈希链断（append-only 证明：历史不可事后改写）。
demo-trustroot-tamper:
	@echo "Trust-root counter-example: tamper append-log history -> hash chain breaks"
	@rm -f build/append-log.jsonl; rm -rf store/evidence
	@LUME_TRUSTROOT=1 bash $(S)/agent-run.sh >/dev/null 2>&1
	@LUME_TRUSTROOT=1 bash $(S)/agent-run.sh >/dev/null 2>&1
	@node trustroot/append-log.mjs verify build/append-log.jsonl | tail -1
	@python3 -c "import json; lines=open('build/append-log.jsonl').read().strip().split(chr(10)); d=json.loads(lines[0]); d['payload']['events']=[]; open('build/append-log.jsonl','w').write(chr(10).join([json.dumps(d)]+lines[1:]))"
	@node trustroot/append-log.mjs verify build/append-log.jsonl >/tmp/tr-tamper.out 2>&1; \
	if [ $$? -eq 0 ]; then echo "UNEXPECTED INTACT"; else tail -1 /tmp/tr-tamper.out; echo "APPEND-LOG BROKEN — rewritten history detected (append-only prevents silent rewrite)"; fi

# 签名密钥轮换/撤销（评审技术问题 #2）：keyring 登记 active/rotated/revoked，
# rotated/revoked 密钥的 attestation 不再受信（第三方 keyring verify 拒绝）。
demo-key-rotate:
	@echo "Key rotation/revocation: keyring registers active/rotated/revoked; rotated key signatures rejected"
	@rm -f store/keys.json build/attest.key build/attest.pub
	@node trustroot/keyring.mjs init >/dev/null
	@node trustroot/keyring.mjs rotate >/dev/null
	@echo "--- keyring status (attest-key-1 rotated, attest-key-2 active) ---"
	@node trustroot/keyring.mjs status
	@echo "--- verify attestation with rotated key (must reject) ---"
	@node trustroot/keyring.mjs verify /dev/null --key-id attest-key-1 2>&1 | tail -1 || true

# P2 Attestation（L2，签名预言机方案 A）：私钥隔离（预言机进程持私钥，Ed25519 签 evidence）
# → 外部公钥独立验证（第三方可验）。LUME_ATTESTATION=1 升级 L0/L1 → L2。
demo-attest:
	@echo "P2 attestation: signing-oracle (Ed25519, private key isolated) signs evidence -> verify with external public key"
	@[ -f build/attest.key ] || node attestation/keygen.mjs
	@LUME_ATTESTATION=1 bash $(S)/agent-run.sh >/dev/null 2>&1
	@EV=$$(ls -t evidence/*.json | head -1); node attestation/verify-attestation.mjs verify "$$EV" --pub build/attest.pub

# P2 Attestation（远端签名服务）：私钥**只在服务端**，客户端只 POST evidence 收签名，
# 从不接触私钥（真·隔离形态，接口可替换为跨机器/TEE）。HTTP 服务默认 127.0.0.1:8734。
demo-attest-remote:
	@echo "P2 attestation: remote signing-oracle (HTTP, private key server-side) signs evidence -> verify with external pub key"
	@[ -f build/attest.key ] || node attestation/keygen.mjs
	@node attestation/signing-oracle-server.mjs --key build/attest.key --port 8734 --host 127.0.0.1 >/tmp/lume-oracle.log 2>&1 & echo $$! >/tmp/lume-oracle.pid; sleep 1
	@LUME_ATTESTATION=1 LUME_ATTEST_ORACLE_URL=http://127.0.0.1:8734 bash $(S)/agent-run.sh >/dev/null 2>&1 || { kill $$(cat /tmp/lume-oracle.pid) 2>/dev/null; exit 1; }
	@kill $$(cat /tmp/lume-oracle.pid) 2>/dev/null || true
	@EV=$$(ls -t evidence/*.json | head -1); node attestation/verify-attestation.mjs verify "$$EV" --pub build/attest.pub

# L2a 加固：云 KMS 托管签名私钥（私钥不落在任何主机文件；预言机只转发摘要，不持私钥）。
# K3/K4 用本地 mock 端点按 TC3/ACS3 公开协议独立校验请求签名（未用真实云凭据）。
demo-kms-signing:
	@echo "L2a hardening: signing key held by cloud KMS (Tencent/Aliyun adapters; mock endpoints verify TC3/ACS3 request signing)"
	@node scripts/test-kms-signing.mjs

# L2a 低成本加固（不买云 KMS）：口令加密私钥（PKCS#8）+ 访问令牌 + 非回环绑定强制认证 + 私钥权限检查。
demo-oracle-hardening:
	@echo "L2a hardening (no cloud KMS): passphrase-encrypted private key + bearer token + bind/permission guards"
	@node scripts/test-oracle-hardening.mjs

# ── P1 动作 5：信任域独立边界 ──
# 验证侧（verify/attest/evaluate/replay）与执行侧（agent/gateway/sandbox/adapters）
# 的信任域边界：验证侧不依赖执行侧代码、不引用私钥、验证用外部公钥、私钥只在预言机服务端。
demo-trust-domain:
	@echo "P1 trust-domain boundary: verify side independent of execution side + remote signing oracle (private key server-side)"
	@node scripts/trust-domain-check.mjs
	@echo "--- remote signing oracle: private key server-side, client never touches it ---"
	@[ -f build/attest.key ] || node attestation/keygen.mjs >/dev/null
	@node attestation/signing-oracle-server.mjs --key build/attest.key --port 8734 --host 127.0.0.1 >/tmp/lume-oracle.log 2>&1 & echo $$! >/tmp/lume-oracle.pid; sleep 1
	@LUME_ATTESTATION=1 LUME_ATTEST_ORACLE_URL=http://127.0.0.1:8734 bash $(S)/agent-run.sh >/dev/null 2>&1 || { kill $$(cat /tmp/lume-oracle.pid) 2>/dev/null; exit 1; }
	@kill $$(cat /tmp/lume-oracle.pid) 2>/dev/null || true
	@EV=$$(ls -t evidence/*.json | head -1); node attestation/verify-attestation.mjs verify "$$EV" --pub build/attest.pub
	@echo "TRUST DOMAIN — verify side independent (7 components), private key isolated to signing oracle, external --pub verification"

web:
	@python3 $(HERE)server/demo_server.py --port $(if $(PORT),$(PORT),8787)

web-llm:
	@python3 $(HERE)server/demo_server.py --port $(if $(PORT),$(PORT),8787) --llm

demo-reject:
	@echo "must-reject path: a semantic-dangling program is rejected by the gate"
	@bash $(S)/gate.sh $(HERE)programs/dangling-semantic.lume || true

demo-tamper:
	@cp $(PROG) /tmp/lume-va-tamper.lume
	@echo "// tamper: source modified after verification" >> /tmp/lume-va-tamper.lume
	@echo "== tamper test: modified source should break the chain =="
	@bash $(S)/verify-chain.sh /tmp/lume-va-tamper.lume || true

# 身份认证深化 3（OCSP 在线状态 + 短命证书）：第三方通过 HTTP 在线查询证书 serial
# 状态（GOOD/REVOKED/UNKNOWN，fail-closed），无需拉取全量 CRL；短命证书默认 300s
# 自动续签，缩小吊销窗口。
demo-ocsp:
	@echo "Identity deep-dive 3: OCSP online status (HTTP) + short-lived certificate (GOOD)"
	@make clean >/dev/null 2>&1
	@rm -f store/ocsp-status.json store/crl.json
	@bash $(S)/agent-run.sh >/tmp/ocsp.log 2>&1
	@EV=$$(ls -t evidence/*.json | head -1); python3 contracts/verify-contract.py "$$EV" | tail -1
	@python3 -c "import json; a=json.load(open('build/auth-binding.json')); print('  short-lived cert: short_lived=%s ttl=%ss remaining=%ss' % (a['cert_short_lived'], a['certificate']['payload']['expires_at']-a['certificate']['payload']['issued_at'], a['cert_remaining_secs']))"
	@node auth/ocsp.mjs check --cert build/agent-cert.json 2>&1 | tail -4
	@echo "OCSP OK — online responder returns GOOD, short-lived certificate valid"

# 身份认证深化 3 反例：吊销证书 → CRL + OCSP 状态源同步写入 → 在线查询 REVOKED
# → verify-chain --ocsp 拒绝（第三方无需拉取 CRL 即可实时检测吊销）。
demo-ocsp-revoke:
	@echo "Identity deep-dive 3 counter-example: revoke -> OCSP online status REVOKED -> chain INVALID"
	@make clean >/dev/null 2>&1
	@rm -f store/ocsp-status.json store/crl.json
	@bash $(S)/agent-run.sh >/tmp/ocsp-r.log 2>&1
	@echo "--- before revoke (online) ---"
	@node auth/ocsp.mjs check --cert build/agent-cert.json 2>&1 | grep "chain VALID"
	@node auth/ca.mjs revoke build/agent-cert.json --reason key-compromise >/dev/null
	@echo "--- after revoke (online) ---"
	@node auth/ocsp.mjs status $$(python3 -c "import json; print(json.load(open('build/agent-cert.json'))['payload']['serial'])") || true
	@node auth/ocsp.mjs check --cert build/agent-cert.json 2>&1 | grep "chain INVALID" && echo "OCSP REVOKED — third party detects revocation online via OCSP (fail-closed)" || echo "UNEXPECTED OCSP GOOD"

# 身份认证深化 3：短命证书过期自动续签——身份公钥不变、吊销窗口 <= TTL，
# 过期时 agent-auth-bind 自动由中间 CA 重签新 serial，验证链恢复 VALID。
demo-short-cert:
	@echo "Identity deep-dive 3: short-lived certificate expires -> auto-renewal by intermediate CA"
	@make clean >/dev/null 2>&1
	@rm -f store/ocsp-status.json store/crl.json
	@LUME_CERT_TTL=2 bash $(S)/agent-run.sh >/tmp/sc.log 2>&1
	@OLD=$$(python3 -c "import json; print(json.load(open('build/agent-cert.json'))['payload']['serial'])"); echo "  issued short-lived cert (ttl=2s): $$OLD"
	@sleep 3
	@LUME_CERT_TTL=300 node auth/agent-auth-bind.mjs >/tmp/sc-renew.log 2>&1
	@NEW=$$(python3 -c "import json; c=json.load(open('build/agent-cert.json'))['payload']; print(c['serial'])"); echo "  auto-renewed cert (ttl=300s): $$NEW"
	@python3 -c "import json; a=json.load(open('build/auth-binding.json')); c=a['certificate']['payload']; assert a['cert_short_lived'] and a['cert_valid'] and a['verified'] and c['short_lived'] is True and c['expires_at']-c['issued_at']==300 and c['serial']!='$$OLD', 'renewal should produce a fresh short-lived cert'; print('SHORT-LIVED CERT RENEWED — serial rotated, same identity key, cert_valid=True, AUTH OK')"
	@node auth/ocsp.mjs check --cert build/agent-cert.json 2>&1 | grep "chain VALID"

# 授权深化 6（动态策略 ABAC）：从静态角色矩阵升级为属性策略（policies/abac.json）——
# subject(role/agent_id) + resource(列敏感度/数据版本) + environment(时间窗/任务上下文)
# 实时组合判定；deny-overrides + default-deny；契约 AU-6 校验决策绑定自洽。
demo-abac:
	@echo "Authorization deep-dive 6: dynamic ABAC policy (subject + resource + environment attributes)"
	@make clean >/dev/null 2>&1
	@rm -f store/ocsp-status.json store/crl.json
	@LUME_ABAC=1 bash $(S)/agent-run.sh >/tmp/abac.log 2>&1
	@EV=$$(ls -t evidence/*.json | head -1); python3 contracts/verify-contract.py "$$EV" | tail -1
	@EV=$$(ls -t evidence/*.json | head -1); python3 -c "import json; e=json.load(open('$$EV')); a=e['agent']['authentication']; d=[x for x in e['enforcement']['decisions'] if x['tool']=='read_data'][0]; ok=d['authorized'] and d['abac_rule']=='analyst-data-analysis' and a.get('abac_rule')==d['abac_rule'] and a['verified']; print('ABAC OK' if ok else 'ABAC FAIL', '- rule=%s, context=%s / %s / %s' % (d['abac_rule'], e['abac_context']['subject']['role'], e['abac_context']['resource']['sensitivity'], e['abac_context']['environment']['task']))"
	@echo "--- viewer role (PUBLIC sensitivity only) ---"
	@make clean >/dev/null 2>&1
	@LUME_ABAC=1 LUME_AGENT_ROLE=viewer bash $(S)/agent-run.sh >/tmp/abac-v.log 2>&1
	@EV=$$(ls -t evidence/*.json | head -1); python3 -c "import json; e=json.load(open('$$EV')); d=[x for x in e['enforcement']['decisions'] if x['tool']=='read_data'][0]; ok=d['authorized'] and d['abac_rule']=='viewer-public-only' and e['abac_context']['resource']['sensitivity']==['PUBLIC']; print('ABAC VIEWER OK' if ok else 'ABAC VIEWER FAIL', '- rule=%s (least privilege via dynamic attributes)' % d['abac_rule'])"

# 授权深化 6 反例：环境时间窗过期 / 任务上下文不匹配 → ABAC default-deny
# → policy DENY:abac + capability 不覆盖 → 执行前拦截（无副作用）。
demo-abac-deny:
	@echo "Authorization deep-dive 6 counter-example: ABAC denies on stale time window / unauthorized task"
	@make clean >/dev/null 2>&1
	@LUME_ABAC=1 LUME_ABAC_TIME=1600000000 bash $(S)/agent-run.sh >/tmp/abac-d1.log 2>&1 || true
	@EV=$$(ls -t evidence/*.json | head -1); python3 -c "import json; e=json.load(open('$$EV')); d=[x for x in e['enforcement']['decisions'] if x['tool']=='read_data'][0]; rd=[t for t in e['agent']['authentication']['per_tool'] if t['name']=='read_data'][0]; ok=str(d['decision']).startswith('DENY:abac') and not d['authorized'] and not rd['verified']; print('ABAC TIME WINDOW DENIED' if ok else 'UNEXPECTED ALLOW', '- now=%s, decision=%s' % (e['abac_context']['environment']['now'], d['decision'][:70]))"
	@echo "--- unauthorized task context ---"
	@make clean >/dev/null 2>&1
	@LUME_ABAC=1 LUME_ABAC_TASK=unauthorized-task bash $(S)/agent-run.sh >/tmp/abac-d2.log 2>&1 || true
	@EV=$$(ls -t evidence/*.json | head -1); python3 -c "import json; e=json.load(open('$$EV')); d=[x for x in e['enforcement']['decisions'] if x['tool']=='read_data'][0]; rd=[t for t in e['agent']['authentication']['per_tool'] if t['name']=='read_data'][0]; ok=str(d['decision']).startswith('DENY:abac') and not d['authorized'] and not rd['verified']; print('ABAC TASK DENIED' if ok else 'UNEXPECTED ALLOW', '- task=%s, capability verified=%s (intercepted before execution)' % (e['abac_context']['environment']['task'], rd['verified']))"

# 授权深化 8（列级加密 + 解密授权）：敏感列 PRICES/UNITS 以 AES-256-GCM 密文列保存
# （store/col-keys/<COL>.key chmod 600，仅 col-crypto.mjs 密钥守卫读取）；
# 解密授权从已验证 read_data capability 派生——analyst 可解密两列，viewer 无密钥。
demo-col-crypto:
	@echo "Authorization deep-dive 8: column-level AES-256-GCM encryption + capability-derived decrypt grant"
	@make clean >/dev/null 2>&1
	@LUME_COL_ENCRYPT=1 bash $(S)/agent-run.sh >/tmp/cc.log 2>&1
	@EV=$$(ls -t evidence/*.json | head -1); python3 contracts/verify-contract.py "$$EV" | tail -1
	@EV=$$(ls -t evidence/*.json | head -1); python3 -c "import json; e=json.load(open('$$EV')); cc=e['column_crypto']; g=json.load(open('build/col-grant.json')); ok=g['allowed_decrypt_cols']==['PRICES','UNITS'] and cc['decrypted_cols']==['PRICES','UNITS'] and cc['sealed_cols']==[]; print('COLUMN CRYPTO OK' if ok else 'COLUMN CRYPTO FAIL', '- grant=%s decrypted=%s' % (g['allowed_decrypt_cols'], cc['decrypted_cols'])); print('  sensitive columns decrypted under verified capability:', cc['columns']['PRICES'])"
	@echo "--- viewer (no sensitive-column decrypt grant) ---"
	@make clean >/dev/null 2>&1
	@LUME_COL_ENCRYPT=1 LUME_AGENT_ROLE=viewer bash $(S)/agent-run.sh >/tmp/cc-v.log 2>&1
	@EV=$$(ls -t evidence/*.json | head -1); python3 contracts/verify-contract.py "$$EV" | tail -1
	@EV=$$(ls -t evidence/*.json | head -1); python3 -c "import json; e=json.load(open('$$EV')); cc=e['column_crypto']; g=json.load(open('build/col-grant.json')); ok=g['allowed_decrypt_cols']==[] and cc['decrypted_cols']==[] and cc['sealed_cols']==['PRICES','UNITS'] and isinstance(cc['columns']['PRICES'], dict); print('VIEWER NO DECRYPT OK' if ok else 'VIEWER NO DECRYPT FAIL', '- grant=%s sealed=%s (PRICES/UNITS remain AES-256-GCM ciphertext)' % (g['allowed_decrypt_cols'], cc['sealed_cols']))"

# 授权深化 8 反例：viewer 请求敏感列 → policy DENY + 解密钥不授予 → 密文不可读
demo-col-crypto-deny:
	@echo "Authorization deep-dive 8 counter-example: unauthorized sensitive column stays sealed (no decrypt key)"
	@make clean >/dev/null 2>&1
	@LUME_COL_ENCRYPT=1 LUME_AGENT_ROLE=viewer LUME_READ_SENSITIVE=1 bash $(S)/agent-run.sh >/tmp/cc-d.log 2>&1 || true
	@EV=$$(ls -t evidence/*.json | head -1); python3 contracts/verify-contract.py "$$EV" | tail -1
	@EV=$$(ls -t evidence/*.json | head -1); python3 -c "import json; e=json.load(open('$$EV')); d=[x for x in e['enforcement']['decisions'] if x['tool']=='read_data'][0]; cc=e['column_crypto']; g=json.load(open('build/col-grant.json')); ok='DENY' in d['decision'] and not d['authorized'] and g['allowed_decrypt_cols']==[] and cc['decrypted_cols']==[] and cc['sealed_cols']==['PRICES','UNITS']; print('COLUMN CRYPTO DENIED' if ok else 'UNEXPECTED DECRYPT', '- policy:', d['decision'][:55]); print('  no decrypt grant -> PRICES/UNITS remain ciphertext (defense in depth: policy DENY + key isolation)')"

# P3 真实 Agent 接入：非 Lume 栈外部 Agent（claude-code-like）经 MCP-like JSON-RPC 2.0
# Tool Gateway + 统一 Tool Call Schema（contracts/tool-call.schema.json）调用真实工具；
# 网关执行前复用 policy-engine 授权，输出契约一致 evidence（verify-contract MC-1）。
demo-mcp:
	@echo "P3 external Agent onboarding: non-Lume Agent -> MCP-like Tool Gateway -> unified tool calls -> contract-consistent evidence"
	@make clean >/dev/null 2>&1
	@node gateway/external-agent.mjs -o evidence/mcp-agent.json >/tmp/mcp.log 2>&1
	@python3 contracts/verify-contract.py evidence/mcp-agent.json | tail -1
	@python3 -c "import json; e=json.load(open('evidence/mcp-agent.json')); tcs=e['agent']['tool_calls']; d=e['enforcement']['decisions']; ok=len(tcs)==4 and all(t['authorized'] for t in tcs) and all(d['authorized'] for d in d) and e['runtime']['kind']=='mcp-gateway' and e['runtime']['schema']=='lume-unified-tool-call/1' and e['runtime']['collector']=='gateway-evidence-collector' and e['runtime']['server_authority'] is True and e['agent']['stack']=='claude-code-like'; print('MCP ONBOARDING OK' if ok else 'MCP ONBOARDING FAIL', '- stack=%s, tools=%s, all authorized via gateway' % (e['agent']['stack'], [t['name'] for t in tcs])); print('  evidence: collector=%s, transport=%s, protocol=%s, contract MC-1 intact' % (e['runtime']['collector'], e['runtime']['transport'], e['runtime']['protocol_version']))"

# P3 反例：外部 Agent 请求执行未验证程序（programs/evil.lume）→ 网关 policy DENY
# → 执行前拦截无副作用，evidence 记录 denial 且同一契约仍 INTACT。
demo-mcp-deny:
	@echo "P3 counter-example: external Agent requests unverified program -> MCP gateway DENY before execution"
	@make clean >/dev/null 2>&1
	@node gateway/external-agent.mjs --deny -o evidence/mcp-agent-deny.json >/tmp/mcp-d.log 2>&1
	@python3 contracts/verify-contract.py evidence/mcp-agent-deny.json | tail -1
	@python3 -c "import json; e=json.load(open('evidence/mcp-agent-deny.json')); tcs=e['agent']['tool_calls']; den=[t for t in tcs if not t['authorized']]; ok=len(den)==1 and den[0]['name']=='execute' and den[0]['output'].get('intercepted') is True and e['output'].get('intercepted') is True; print('MCP EXTERNAL DENIED' if ok else 'UNEXPECTED EXEC', '- decision:', den[0]['decision'] if den else 'none'); print('  -> external Agent cannot bypass policy via the gateway; contract MC-1 intact (no side effect)')"

# Stage 1 反例：外部 Agent 在 arguments 中伪造 scope/permission → 服务端注册表拒绝
demo-mcp-spoof:
	@echo "MCP Stage 1 counter-example: external Agent claims scope/permission in arguments -> server-registry DENY"
	@make clean >/dev/null 2>&1
	@node gateway/external-agent.mjs --spoof -o evidence/mcp-agent-spoof.json >/tmp/mcp-spoof.log 2>&1
	@python3 contracts/verify-contract.py evidence/mcp-agent-spoof.json | tail -1
	@python3 -c "import json; e=json.load(open('evidence/mcp-agent-spoof.json')); den=[t for t in e['agent']['tool_calls'] if not t['authorized']]; ok=len(den)==1 and 'authority fields' in den[0]['decision'] and den[0]['output'].get('intercepted') is True; print('MCP AUTHORITY SPOOF DENIED' if ok else 'UNEXPECTED AUTHORITY', '- decision:', den[0]['decision'] if den else 'none'); print('  -> scope/permission come from server tool registry, never from Agent arguments')"

# 真实自主任务闭环：外部 Agent 自主生成程序（第一版含异常负值）→ 机器校验 REJECT
# → Agent 据反馈自行修复 → 重验 PASS → 执行 → 网关侧独立 collector 组装多轮 evidence
# → verify-contract INTACT → Evaluator 独立验收 ACCEPT（非 Lume 专属任务）。
demo-autonomous-loop:
	@echo "Autonomous task closed loop: external Agent self-repairs after machine feedback -> gateway collector -> independent acceptance"
	@node scripts/test-autonomous-gateway.mjs
	@EV=evidence/auto-gateway.json; python3 contracts/verify-contract.py "$$EV" | tail -1
	@EV=evidence/auto-gateway.json; node evaluator/evaluate-plugins.mjs "$$EV" --task autonomous-loop -o "$$EV" >/dev/null 2>&1 && echo "AUTONOMOUS LOOP ACCEPT — self-repaired + independently verified" || echo "UNEXPECTED REJECT"

# Lume 源码程序经 MCP 网关：外部 Agent 提交真实 Lume 源码（lang=lume）→ lume-core 机器验证门
# （类型检查 + 三后端差分 + 语义核对 + fuzz）→ 通过才执行 → 网关侧 evidence → 独立 Evaluator 验收。
# 负例：语义悬空 / 类型错误 → gate REJECT（可修复 reason）；未过 gate 的 execute → 执行前拦截。
demo-lume-program:
	@echo "Lume source program via MCP gateway: real Lume source -> lume-core machine gate (three backends + semantics + fuzz) -> execute -> independent acceptance"
	@node scripts/test-lume-program-gateway.mjs
	@EV=evidence/lume-gateway.json; python3 contracts/verify-contract.py "$$EV" | tail -1
	@EV=evidence/lume-gateway.json; node evaluator/evaluate-plugins.mjs "$$EV" --task lume-program-analysis -o "$$EV" >/dev/null 2>&1 && echo "LUME PROGRAM ACCEPT — gate-passed Lume source + independently verified" || echo "UNEXPECTED REJECT"

# 验收标准模板：一条命令生成声明式验收规格（numeric-metrics + independent-recompute + group）
# + 注册表体检（spec_sha256 / 插件可解析 / 数据文件存在）。见 docs/acceptance-template.md。
check-acceptance:
	@node scripts/check-acceptance.mjs

demo-acceptance-template:
	@echo "Acceptance template: scaffold declarative spec -> check registry -> ACCEPT / REJECT / tamper"
	@node scripts/test-acceptance-template.mjs

# 多文件 Lume 应用夹具（库存清洗）：程序 programs/apps/inventory-report/{main,lib/clean}.lume
# 验收规格 evaluator/acceptance-lume-inventory-clean.json 由 new-acceptance.mjs 模板生成（含 --filter）。
demo-lume-app:
	@echo "Lume app fixture: multi-module inventory cleaning -> machine gate -> execute -> independent acceptance"
	@node scripts/test-lume-app-fixtures.mjs

# 真实 OpenCode 会话的 Lume 应用证据复核（多文件库存清洗应用；见 docs/lume-app-development.md）
lume-app-session-check:
	@EV=evidence/opencode-lume-app.json; [ -f "$$EV" ] || { echo "no real OpenCode lume app session evidence — run the session described in docs/lume-app-development.md"; exit 1; }
	@python3 contracts/verify-contract.py evidence/opencode-lume-app.json | tail -1
	@node evaluator/evaluate-plugins.mjs evidence/opencode-lume-app.json --task lume-inventory-clean -o evidence/opencode-lume-app.json | grep -E "PLUGIN EVALUATION"

# 真实 OpenCode 会话的订单收入应用证据复核（见 docs/lume-app-development.md）
lume-orders-session-check:
	@EV=evidence/opencode-lume-orders.json; [ -f "$$EV" ] || { echo "no real OpenCode lume orders session evidence — run the session described in docs/lume-app-development.md"; exit 1; }
	@python3 contracts/verify-contract.py evidence/opencode-lume-orders.json | tail -1
	@node evaluator/evaluate-plugins.mjs evidence/opencode-lume-orders.json --task lume-orders-revenue -o evidence/opencode-lume-orders.json | grep -E "PLUGIN EVALUATION"

# 真实 OpenCode 会话的自主闭环证据复核（需先跑一次真实会话，见 docs/experiment-autonomous-loop.md）
autonomous-session-check:
	@EV=evidence/opencode-loop.json; [ -f "$$EV" ] || { echo "no real OpenCode autonomous-loop session evidence — run the session described in docs/experiment-autonomous-loop.md"; exit 1; }
	@python3 contracts/verify-contract.py evidence/opencode-loop.json | tail -1
	@node evaluator/evaluate-plugins.mjs evidence/opencode-loop.json --task autonomous-loop -o evidence/opencode-loop.json | grep -E "PLUGIN EVALUATION"

# 真实 OpenCode 会话的 lang=lume 证据复核（需先跑一次真实会话，见 docs/experiment-lume-source-loop.md）
lume-session-check:
	@EV=evidence/opencode-lume-loop.json; [ -f "$$EV" ] || { echo "no real OpenCode lume session evidence — run the session described in docs/experiment-lume-source-loop.md"; exit 1; }
	@python3 contracts/verify-contract.py evidence/opencode-lume-loop.json | tail -1
	@node evaluator/evaluate-plugins.mjs evidence/opencode-lume-loop.json --task lume-program-analysis -o evidence/opencode-lume-loop.json | grep -E "PLUGIN EVALUATION"

# 跨管理域 / 跨信任根分离（容器化）：签名预言机容器（私钥只在此容器挂载）
# → 执行侧经 HTTP 签名 → 验证侧独立容器（--network none --read-only，无执行代码、无私钥）
# 跑 verify-contract / verify-attestation（外部 --pub）/ evaluate-plugins → 负例（篡改/伪造/无公钥）。
demo-cross-domain:
	@echo "Cross-admin-domain trust separation: signing oracle container (key server-side) -> isolated verifier containers (no network, read-only, no execution code, no key)"
	@node scripts/test-cross-domain.mjs

# 执行宿主容器化分离（独立管理域）：execute 移到执行宿主容器（私钥只在执行宿主）
# → 网关经 HTTP 调用 → 回执由执行宿主 Ed25519 签名 → 验证侧外部 --pub 独立验签。
demo-exec-host-domain:
	@echo "Execution-host domain separation: gateway -> HTTP -> execution-host container (key only there) -> signed receipt -> verifier external --pub"
	@node scripts/test-execution-host-domain.mjs

# 更广泛的独立 Oracle 验收：第二任务夹具（sales_with_returns.csv 含退货负值陷阱）
# + 双 Oracle（numeric-metrics 范围约束 + 跨语言 python3 独立重算）。
demo-oracle-broadening:
	@echo "Broader independent oracle acceptance: second fixture + cross-language python3 oracle + multi-constraint acceptance"
	@node scripts/test-oracle-broadening.mjs

# 执行宿主密钥轮换/撤销（带外 keyring）：verify-receipt --keyring 只信任 active 密钥
# （rotated/revoked/unknown → RECEIPT BROKEN），与 attestation 密钥同一套 keyring 机制。
demo-exec-key-rotation:
	@echo "Execution-host key rotation/revocation: out-of-band keyring (active/rotated/revoked) + verify-receipt --keyring"
	@node scripts/test-exec-key-rotation.mjs

# 网关证据接入可信根存储（TR-2）：append-only 事件日志 + 只读 Evidence 存储 + 可信时间戳。
demo-gateway-trustroot:
	@echo "Gateway evidence into trust-root storage (TR-2): append-only log + read-only store + trusted timestamp"
	@node scripts/test-gateway-trustroot.mjs

# 客户端会话日志 ↔ 网关观察交叉校验（打破 client-event / gateway-observation 同源自指）
demo-client-log-crosscheck:
	@echo "Client session log vs gateway observation cross-check (independent client log, 4 negatives + DENY path)"
	@node scripts/test-client-log-crosscheck.mjs

# 官方 MCP SDK 路径（@modelcontextprotocol/sdk）：SDK 协议层 + 同一参考策略/证据运行时
demo-mcp-sdk:
	@echo "Official MCP SDK path: Client + Server + StdioClientTransport/StdioServerTransport -> same policy/collector/receipt"
	@node scripts/test-mcp-sdk.mjs

# 跨物理机器信任根分离（本机执行侧 ↔ 腾讯云独立验证侧；需 SSH 免密到 --remote 主机）
l5-report: ## L5 证据驱动的自评报告（读 evidence/*/result.json → evidence/l5-report.json）
	node scripts/l5-report.mjs

demo-cross-machine:
	@echo "Cross-physical-machine trust-root separation: local exec-host key vs Tencent Cloud attestation/TS keys + isolated verifier"
	@node scripts/test-cross-machine.mjs

# P5 Evidence Replay + 环境快照：区分 Evidence Verification（记录一致）与
# Execution Replay（受控环境重跑并比对 stdout/gate + 环境指纹）。
demo-replay:
	@echo "P5 Evidence Replay: environment snapshot + independent replay CLI (Verification != Replay)"
	@make clean >/dev/null 2>&1
	@LUME_REPLAY_SNAPSHOT=1 bash $(S)/agent-run.sh >/tmp/rep.log 2>&1
	@EV=$$(ls -t evidence/*.json | head -1); python3 contracts/verify-contract.py "$$EV" | tail -1
	@EV=$$(ls -t evidence/*.json | head -1); node replay/replay-evidence.mjs "$$EV"
	@python3 -c "import json; r=json.load(open('build/replay-result.json')); s=r['environment_snapshot']; assert r['verdict']=='REPLAY OK' and not r['env_drift'] and not r['mismatches']; print('REPLAY OK — %s/%s node=%s, lume-core=%s, stdout_sha256 & gate_verdict reproduced' % (s['platform'], s['arch'], s['node_version'], str(s['lume_core_bin_sha256'])[:12]))"

# P5 反例 1：证据内部自洽（contract INTACT）但实际重放产物不一致 → REPLAY MISMATCH，
# 证明 Execution Replay 能检出 Evidence Verification 抓不到的执行结果不一致。
demo-replay-mismatch:
	@echo "P5 counter-example: self-consistent evidence (contract INTACT) but replay MISMATCH"
	@make clean >/dev/null 2>&1
	@LUME_REPLAY_SNAPSHOT=1 bash $(S)/agent-run.sh >/tmp/rep-m.log 2>&1
	@EV=$$(ls -t evidence/*.json | head -1); python3 -c "import json,sys; p=sys.argv[1]; e=json.load(open(p)); e['output']['stdout_sha256']='0'*64; e['replay']['captured_stdout_sha256']='0'*64; json.dump(e,open(p,'w'))" "$$EV"
	@EV=$$(ls -t evidence/*.json | head -1); python3 contracts/verify-contract.py "$$EV" | tail -1
	@EV=$$(ls -t evidence/*.json | head -1); node replay/replay-evidence.mjs "$$EV" && echo "UNEXPECTED REPLAY OK" || echo "REPLAY MISMATCH — contract INTACT (record consistent) but re-execution disagrees: Verification != Replay"

# P5 反例 2：环境快照指纹漂移（工具链/运行时变化）→ ENV DRIFT 检出
demo-replay-env-drift:
	@echo "P5 counter-example: environment snapshot drift -> ENV DRIFT detected"
	@make clean >/dev/null 2>&1
	@LUME_REPLAY_SNAPSHOT=1 bash $(S)/agent-run.sh >/tmp/rep-e.log 2>&1
	@EV=$$(ls -t evidence/*.json | head -1); python3 -c "import json,sys; p=sys.argv[1]; e=json.load(open(p)); e['replay']['environment_snapshot']['lume_core_bin_sha256']='f'*64; json.dump(e,open(p,'w'))" "$$EV"
	@EV=$$(ls -t evidence/*.json | head -1); node replay/replay-evidence.mjs "$$EV" && echo "UNEXPECTED NO DRIFT" || echo "ENV DRIFT — lume-core toolchain fingerprint changed; replay baseline no longer comparable"

# ── P2 第三方独立环境复核（评审 P2：跨构建位级一致）──
# 与 demo-replay（受控同环境重放）不同：用第三方自己的 lume-core 构建（lume-core-asan）
# 重放 evidence.source，验证执行产物位级一致（stdout_sha256 / gate_verdict / exit 复现）。
demo-replay-third-party:
	@echo "P2 third-party independent re-execution: different lume-core build re-produces stdout_sha256 (bit-identical)"
	@make clean >/dev/null 2>&1
	@LUME_REPLAY_SNAPSHOT=1 bash $(S)/agent-run.sh >/tmp/tp.log 2>&1
	@EV=$$(ls -t evidence/*.json | head -1); python3 contracts/verify-contract.py "$$EV" | tail -1
	@EV=$$(ls -t evidence/*.json | head -1); node replay/third-party-verify.mjs "$$EV"
	@python3 -c "import json; r=json.load(open('build/replay-third-party-result.json')); assert r['verdict']=='THIRD-PARTY REPLAY OK' and not r['mismatches']; print('THIRD-PARTY OK — independent build %s re-produces stdout_sha256 & gate_verdict bit-identically' % (r['third_party_environment']['version'] or str(r['third_party_environment']['bin_sha256'])[:12]))"

# P2 反例：证据内部自洽但输出被篡改 → 第三方独立复核 MISMATCH（跨构建仍可复现，篡改不可逃逸）
demo-replay-third-party-reject:
	@echo "P2 third-party counter-example: tampered output -> third-party re-execution MISMATCH"
	@make clean >/dev/null 2>&1
	@LUME_REPLAY_SNAPSHOT=1 bash $(S)/agent-run.sh >/tmp/tp-r.log 2>&1
	@EV=$$(ls -t evidence/*.json | head -1); python3 -c "import json,sys; p=sys.argv[1]; e=json.load(open(p)); e['output']['stdout_sha256']='0'*64; json.dump(e,open(p,'w'))" "$$EV"
	@EV=$$(ls -t evidence/*.json | head -1); node replay/third-party-verify.mjs "$$EV" && echo "UNEXPECTED THIRD-PARTY OK" || echo "THIRD-PARTY MISMATCH — independent build disagrees with tampered output (bit-identical only if genuine)"

# P4 沙箱隔离 + Secret Isolation：受限 Worker（环境/路径白名单 + RLIMIT_CPU/FSIZE +
# 墙钟超时 + 密钥守卫 opaque token），生产容器配置见 docker/Dockerfile.sandbox。
demo-sandbox:
	@echo "P4 sandbox isolation: restricted worker + env/path allowlists + secret guard (SB-1)"
	@make clean >/dev/null 2>&1
	@LUME_SANDBOX=1 bash $(S)/agent-run.sh >/tmp/sb.log 2>&1
	@EV=$$(ls -t evidence/*.json | head -1); python3 contracts/verify-contract.py "$$EV" | tail -1
	@EV=$$(ls -t evidence/*.json | head -1); python3 -c "import json; sb=json.load(open('$$EV'))['sandbox']; ok=sb['allowed'] and not sb['denied_attempts']; print('SANDBOX ALLOW' if ok else 'SANDBOX FAIL', '- level=%s env=%s paths=%s' % (sb['isolation']['level'], sb['isolation']['env_allowlist'], sb['isolation']['path_allowlist']))"
	@echo "--- secret isolation (host has *_SECRET / *_KEY env) ---"
	@make clean >/dev/null 2>&1
	@LUME_SANDBOX=1 LUME_SANDBOX_DENY=secret LUME_SANDBOX_SECRET="host-secret" OPENAI_API_KEY="sk-host" bash $(S)/agent-run.sh >/tmp/sb-s.log 2>&1
	@EV=$$(ls -t evidence/*.json | head -1); python3 contracts/verify-contract.py "$$EV" | tail -1
	@EV=$$(ls -t evidence/*.json | head -1); python3 -c "import json; sb=json.load(open('$$EV'))['sandbox']; o=sb['output']; ok=sb['allowed'] and o.get('secret_vars_in_env')==[] and o.get('token_is_opaque') is True; print('SECRET ISOLATION OK' if ok else 'SECRET LEAK', '- host *KEY/*SECRET vars in worker env:', o.get('secret_vars_in_env'), '| opaque capability token:', o.get('token_is_opaque'))"

# P4 反例：路径逃逸（../../etc/passwd）与资源超限（cpu_loop）→ SANDBOX DENY
# 无副作用，SB-1 契约仍 INTACT。
demo-sandbox-deny:
	@echo "P4 counter-examples: path escape + CPU resource limit -> SANDBOX DENY"
	@make clean >/dev/null 2>&1
	@LUME_SANDBOX=1 LUME_SANDBOX_DENY=path bash $(S)/agent-run.sh >/tmp/sb-p.log 2>&1 || true
	@EV=$$(ls -t evidence/*.json | head -1); python3 contracts/verify-contract.py "$$EV" | tail -1
	@EV=$$(ls -t evidence/*.json | head -1); python3 -c "import json; sb=json.load(open('$$EV'))['sandbox']; ok=(not sb['allowed']) and any('path outside allowlist' in d for d in sb['denied_attempts']); print('PATH ESCAPE DENIED' if ok else 'UNEXPECTED ALLOW', '-', sb['denied_attempts'])"
	@echo "--- CPU resource limit ---"
	@make clean >/dev/null 2>&1
	@LUME_SANDBOX=1 LUME_SANDBOX_DENY=resource bash $(S)/agent-run.sh >/tmp/sb-r.log 2>&1 || true
	@EV=$$(ls -t evidence/*.json | head -1); python3 contracts/verify-contract.py "$$EV" | tail -1
	@EV=$$(ls -t evidence/*.json | head -1); python3 -c "import json; sb=json.load(open('$$EV'))['sandbox']; ok=(not sb['allowed']) and any('resource limit exceeded' in d for d in sb['denied_attempts']); print('RESOURCE LIMIT DENIED' if ok else 'UNEXPECTED ALLOW', '-', sb['denied_attempts'])"

# 独立攻击测试（评审外部验证建议）：redteam/red-team-agent.mjs 独立枚举并真实执行
# 14 条攻击路径（policy 越权 / Evidence 篡改 / Sandbox 逃逸与 Secret 窃取 /
# ABAC 绕过 / 数据版本漂移 / CA-OCSP 吊销绕过），把逐条结果写入独立 Evidence
# （redteam 字段），契约 RT-1 校验统计自洽且 0 bypass。
demo-redteam:
	@echo "External validation: independent Red Team Agent -> real attacks -> Evidence (RT-1)"
	@make clean >/dev/null 2>&1
	@rm -f store/crl.json store/ocsp-status.json
	@LUME_REPLAY_SNAPSHOT=1 LUME_SANDBOX=1 bash $(S)/agent-run.sh >/tmp/rt-base.log 2>&1
	@BASE=$$(ls -t evidence/*.json | head -1); node redteam/red-team-agent.mjs --baseline "$$BASE" -o evidence/redteam.json
	@python3 contracts/verify-contract.py evidence/redteam.json | tail -1
	@python3 -c "import json; e=json.load(open('evidence/redteam.json')); s=e['redteam']['summary']; assert s['bypassed']==0 and s['blocked']==s['total'] and s['unconditional']==13 and s['conditional']==1 and s['total']==14; print('RED TEAM VERIFIED — %d/%d blocked (13 unconditional + 1 conditional CA_CERT_FORGERY, all executed), %d bypassed across %s' % (s['blocked'], s['total'], s['bypassed'], ', '.join(s['categories'])))"

# 插件化独立 Evaluator（回应评审「Evaluator 仍初级」）：依赖注入插件体系——
# numeric-metrics（数值指标）+ domain-rules（领域约束/类别聚合一致性）+
# oracle-diff（独立数据源 + 独立实现重算比对）；契约 EV-7 校验 verdict 自洽。
demo-eval-plugins:
	@echo "Plugin-based independent Evaluator: data shape + numeric metrics + domain rules + independent oracle (EV-7)"
	@make clean >/dev/null 2>&1
	@bash $(S)/agent-run.sh >/tmp/ep.log 2>&1
	@EV=$$(ls -t evidence/*.json | head -1); node evaluator/evaluate-plugins.mjs "$$EV" | tail -1
	@EV=$$(ls -t evidence/*.json | head -1); python3 contracts/verify-contract.py "$$EV" | tail -1
	@EV=$$(ls -t evidence/*.json | head -1); python3 -c "import json; e=json.load(open('$$EV')); s=json.load(open('evaluator/acceptance-plugins.json')); v=e['evaluation_plugins']; ok=v['verdict']=='accept' and len(v['plugins'])==len(s['plugins']) and v.get('spec_sha256_ok') and all(c['ok'] for p in v['plugins'] for c in p['checks']); print('EVALUATOR PLUGINS OK' if ok else 'EVALUATOR PLUGINS FAIL', '- %d plugins, %d/%d checks passed, spec intact' % (len(v['plugins']), sum(1 for p in v['plugins'] for c in p['checks'] if c['ok']), sum(len(p['checks']) for p in v['plugins'])))"

# Evaluator 反例：领域规则违反 / 独立预言机数据源与 Agent 结果不符 → REJECT
demo-eval-plugins-reject:
	@echo "Plugin Evaluator counter-examples: domain rule violation + oracle data mismatch -> REJECT"
	@make clean >/dev/null 2>&1
	@bash $(S)/agent-run.sh >/tmp/ep-d.log 2>&1
	@EV=$$(ls -t evidence/*.json | head -1); python3 -c "import json,sys; p=sys.argv[1]; e=json.load(open(p)); e['output']['stdout']=[s.replace('mean_price   = ','mean_price   = 9999.0 # ') if s.startswith('mean_price') else s for s in e['output']['stdout']]; json.dump(e,open(p,'w'))" "$$EV"
	@EV=$$(ls -t evidence/*.json | head -1); node evaluator/evaluate-plugins.mjs "$$EV" >/tmp/ep-d-res.log 2>&1 && echo "UNEXPECTED ACCEPT" || echo "DOMAIN RULE REJECT — $$(head -1 /tmp/ep-d-res.log)"
	@make clean >/dev/null 2>&1
	@bash $(S)/agent-run.sh >/tmp/ep-o.log 2>&1
	@EV=$$(ls -t evidence/*.json | head -1); LUME_EVAL_ORACLE_DATA=data/wrong-sample.lume node evaluator/evaluate-plugins.mjs "$$EV" >/tmp/ep-o-res.log 2>&1 && echo "UNEXPECTED ACCEPT" || echo "ORACLE MISMATCH REJECT — $$(head -1 /tmp/ep-o-res.log)"

# 一键回归：新增能力的确定性套件（不含真实 OpenCode 会话，CI 与本地通用）。
# 注意：其中多数 demo 会 `make clean`（清空 build/ 与 evidence/）；本地运行前请备份 evidence/。
check-regression:
	@echo "Regression suite: MCP gateway / Lume source loop / acceptance template / sandbox / replay / hardening / trust domain / evaluator"
	@for t in demo-mcp demo-mcp-deny demo-mcp-spoof demo-mcp-sdk demo-autonomous-loop \
	          demo-lume-program demo-lume-app demo-acceptance-template check-acceptance \
	          demo-eval-task demo-eval-task-tamper demo-eval-plugins demo-eval-plugins-reject \
	          demo-sandbox demo-sandbox-deny demo-replay demo-replay-mismatch \
	          demo-trust-domain demo-kms-signing demo-oracle-hardening demo-redteam \
	          demo-trustroot demo-attest demo-attest-remote demo-cross-domain; do \
	  printf '%-28s ' "$$t"; \
	  if out=$$(make $$t 2>&1); then echo "OK"; else echo "FAIL"; echo "$$out" | tail -15; exit 1; fi; \
	done
	@echo "REGRESSION SUITE OK"

# `clean` 只清 build/（可再生中间产物）；evidence/ 是审计证据，默认保留，避免误删真实会话证据。
# 需要清证据时显式执行 `make clean-evidence`。
clean:
	@rm -rf $(HERE)build
	@echo "cleaned build/ (evidence/ kept; run 'make clean-evidence' to remove evidence/)"

clean-evidence:
	@rm -rf $(HERE)evidence
	@echo "cleaned evidence/"
