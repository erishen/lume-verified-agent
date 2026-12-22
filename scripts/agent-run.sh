#!/usr/bin/env bash
# agent-run.sh — Agent 级编排：planning → tool_calls → codegen → gate → build
# → run → evidence → verify-chain。
#   usage: agent-run.sh [--llm]        # TASK env 可选，注入用户任务描述
#   默认脚本化回放（canned agent 决策 + 种子程序，无需 LLM）；
#   --llm 走真实 LLM（llm-generate.sh，需 LLM_API_KEY）。
set -uo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
S="$HERE/scripts"
PROG="${PROG:-$HERE/programs/analyze.lume}"   # 可切换种子程序（must-pass / must-reject）
LLM=0
[ "${1:-}" = "--llm" ] && LLM=1
TASK="${TASK:-data-analysis}"   # 交互演示用：用户输入的任务描述流入 planning/evidence
# codegen 目标：LLM 模式生成到 build/llm-generated.lume；脚本回放用种子程序
CODEGEN="$PROG"
MODEL="scripted-replay"
if [ "$LLM" -eq 1 ]; then
  CODEGEN="$HERE/build/llm-generated.lume"
  MODEL="${LLM_MODEL:-llm}"
fi

# ① Agent 规划记录（planning + tool_calls）——真实 Agent 的决策快照
#    含 Agent 身份（identity）与工具调用来源认证元数据
#    （provider / provider_version / permission / authorized / scope / input）。
mkdir -p "$HERE/build"
python3 - "$HERE/build/agent-plan.json" "$TASK" "$CODEGEN" "$MODEL" <<'PY'
import json, sys, time, socket, hashlib, os
out, task, prog, model = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
def sha_file(p):
    with open(p, "rb") as f: return hashlib.sha256(f.read()).hexdigest()
def sha_json(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True).encode()).hexdigest()
rel = os.path.relpath(prog, os.path.dirname(os.path.dirname(prog)))
plan = {
    "schema": "lume-agent-plan/2",
    "agent": {
        "agent_id": "lume-agent-001",
        "agent_version": "v1",
        "host": socket.gethostname(),
        "runner": "agent-run.sh",
        "policy": "allow-read-analyze",       # 权限策略：读数据 + 生成/验证/执行分析程序
        "authorized_by": "policy-allow-read-analyze",
    },
    "task": task,
    "model": model,  # 脚本回放 "scripted-replay"；--llm 时 LLM_MODEL（真实模型）
    "planning": [
        {"step": 1, "intent": "interpret user task", "action": task},
        {"step": 2, "intent": "read data source", "action": "import data/sample.lume parallel arrays"},
        {"step": 3, "intent": "compute descriptive stats", "action": "count/total_units/mean_price"},
        {"step": 4, "intent": "aggregate by category", "action": "two-pass: unique categories + sum"},
        {"step": 5, "intent": "emit report", "action": "print rows/total_units/mean_price + per-category"},
    ],
    # 工具调用：来源认证（provider/version）+ 权限（permission/authorized/scope）
    # + 调用前参数摘要（input_sha256）。调用后摘要（output_sha256）由 run-verified.sh
    # 在执行后计算并写入 evidence（plan 只声明「打算怎么做」）。
    "tool_calls": [
        {"seq": 1, "name": "read_data", "provider": "lume-core", "provider_version": "0.17.4",
         "permission": "read", "authorized": True, "scope": "data/sample.lume",
         "input": {"source": "data/sample.lume"}, "status": "ok"},
        {"seq": 2, "name": "generate_program", "provider": "agent-run.sh", "provider_version": "v1",
         "permission": "write", "authorized": True, "scope": rel,
         "input": {"target": rel, "task": task}, "status": "ok"},
        {"seq": 3, "name": "machine_verify", "provider": "verify-ai-lume.sh", "provider_version": "0.17.4",
         "permission": "exec", "authorized": True, "scope": rel,
         "input": {"gate": "verify-ai-lume.sh", "program": rel}, "status": "pending"},
        {"seq": 4, "name": "execute", "provider": "lume-core", "provider_version": "0.17.4",
         "permission": "exec", "authorized": True, "scope": rel,
         "input": {"runtime": "lume-core-interp", "program": rel}, "status": "pending"},
    ],
    "data_source": {"path": "data/sample.lume", "version": "v1",
                    "sha256": sha_file(os.path.join(os.path.dirname(os.path.dirname(prog)), "data", "sample.lume"))},
    "generated_at": int(time.time()),
}
for tc in plan["tool_calls"]:
    tc["input_sha256"] = sha_json(tc["input"])
json.dump(plan, open(out, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
print("agent plan written:", out)
print("  task:", plan["task"], " model:", plan["model"], " tool_calls:", len(plan["tool_calls"]))
print("  agent_id:", plan["agent"]["agent_id"], " policy:", plan["agent"]["policy"])
PY

echo "== ② codegen + gate =="
if [ "$LLM" -eq 1 ]; then
  # 真实 LLM：生成到 build/llm-generated.lume（不覆盖种子程序），机器 gate 验证 + 反例回喂
  bash "$S/llm-generate.sh" "$CODEGEN" || { echo "ABORT: LLM generate/gate failed"; exit 1; }
  PROG="$CODEGEN"
else
  bash "$S/gate.sh" "$PROG" || { echo "ABORT: gate did not pass"; exit 1; }
fi

echo "== ③ build (manifest) =="
bash "$S/build-manifest.sh" "$PROG" || exit 1

echo "== ④ run (evidence) =="
bash "$S/run-verified.sh" "$PROG" || exit 1

echo "== ⑤ verify-chain =="
bash "$S/verify-chain.sh" "$PROG" || { echo "ABORT: chain broken"; exit 1; }

echo
echo "== Agent demo complete: planning -> codegen -> verify -> build -> run -> evidence -> CHAIN INTACT =="
