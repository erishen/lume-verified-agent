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
#   make host-demo          # P2: host agent real tool_calls -> contract-consistent evidence -> verify-contract
#   make demo-eval          # Evaluator: acceptance criteria -> independent evaluator ACCEPT
#   make demo-eval-wrong-source  # Evaluator counter-example: wrong data source -> chain INTACT but REJECT
#   make demo-attest        # P2: signing-oracle attestation (Ed25519, private key isolated) -> verify with pub key
#   make demo-attest-remote # P2: remote signing-oracle (HTTP, private key server-side) -> verify with pub key
#   make demo-reject     # must-reject path (counter-example fed back)
#   make demo-tamper     # chain-break detection
SHELL := /bin/bash
HERE  := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
PROG  := $(HERE)programs/analyze.lume
S     := $(HERE)scripts

.PHONY: demo demo-plan demo-gate demo-build demo-run demo-evidence demo-verify-chain demo-llm demo-dag demo-unauthorized demo-approval demo-approval-tamper demo-retry demo-multi contract fuzz-contract host-demo demo-eval demo-eval-wrong-source demo-attest demo-attest-remote demo-reject demo-tamper clean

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

# 反例：错误数据源（结构合法、gate pass、链条 INTACT），但独立 Evaluator 用预定义
# 验收标准判定 REJECT——完整 Evidence ≠ 正确 Agent（评审「决策正确性」）。
demo-eval-wrong-source:
	@echo "Evaluator counter-example: wrong data source -> chain INTACT but evaluator REJECT"
	@LUME_EVALUATE=1 PROG=programs/analyze-wrong.lume bash $(S)/agent-run.sh >/tmp/eval-wrong.log 2>&1
	@EV=$$(ls -t evidence/*.json | head -1); python3 contracts/verify-contract.py "$$EV" | tail -1
	@node evaluator/evaluate.mjs "$$EV" -o "$$EV" >/dev/null 2>&1 && echo "UNEXPECTED ACCEPT" || echo "EVALUATION REJECT — chain intact, task does NOT meet acceptance criteria (full evidence != correct agent)"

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

clean:
	@rm -rf $(HERE)build $(HERE)evidence
	@echo "cleaned build/ and evidence/"
