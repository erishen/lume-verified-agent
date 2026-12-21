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

# ① Agent 规划记录（planning + tool_calls）——真实 Agent 的决策快照
mkdir -p "$HERE/build"
python3 - "$HERE/build/agent-plan.json" "$TASK" <<'PY'
import json, sys, time
out, task = sys.argv[1], sys.argv[2]
plan = {
    "schema": "lume-agent-plan/1",
    "task": task,
    "model": "scripted-replay",  # 脚本回放；--llm 时由 llm-generate.sh 填真实模型
    "planning": [
        {"step": 1, "intent": "interpret user task", "action": task},
        {"step": 2, "intent": "read data source", "action": "import data/sample.lume parallel arrays"},
        {"step": 3, "intent": "compute descriptive stats", "action": "count/total_units/mean_price"},
        {"step": 4, "intent": "aggregate by category", "action": "two-pass: unique categories + sum"},
        {"step": 5, "intent": "emit report", "action": "print rows/total_units/mean_price + per-category"},
    ],
    "tool_calls": [
        {"seq": 1, "name": "read_data", "input": {"source": "data/sample.lume"}, "status": "ok"},
        {"seq": 2, "name": "generate_program", "input": {"target": "programs/analyze.lume"}, "status": "ok"},
        {"seq": 3, "name": "machine_verify", "input": {"gate": "verify-ai-lume.sh"}, "status": "pending"},
        {"seq": 4, "name": "execute", "input": {"runtime": "lume-core-interp"}, "status": "pending"},
    ],
    "generated_at": int(time.time()),
}
json.dump(plan, open(out, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
print("agent plan written:", out)
print("  task:", plan["task"], " model:", plan["model"], " tool_calls:", len(plan["tool_calls"]))
PY

echo "== ② codegen + gate =="
if [ "$LLM" -eq 1 ]; then
  bash "$S/llm-generate.sh" "$PROG" || { echo "ABORT: LLM generate/gate failed"; exit 1; }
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
