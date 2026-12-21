#!/usr/bin/env bash
# run-verified.sh — 步骤④：运行已验证程序，记录 Agent 级执行证据
# （evidence/<run_id>.json），链条回到验证构建清单 + Agent 维度。
#   usage: run-verified.sh <program.lume> [args...]
#   exit:  0 = evidence 写入；1 = 无已验证 manifest（先 build）
set -uo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
LC="${LUME_CORE:-$(cd "$HERE/../lume-core" && pwd)}"
BIN="${LUME_BIN:-$LC/bin/lume-core}"
[ $# -ge 1 ] || { echo "usage: $0 <program.lume> [args...]" >&2; exit 2; }
PROG="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"; shift
[ -f "$PROG" ] || { echo "FAIL: no such program: $PROG" >&2; exit 2; }
MANIFEST="$HERE/build/manifest.json"
[ -f "$MANIFEST" ] || { echo "ABORT: no $MANIFEST — run build-manifest.sh first (a program must be verified before it is executed)" >&2; exit 1; }
# Agent 规划记录（planning + tool_calls），可选
PLAN="$HERE/build/agent-plan.json"

sha() { shasum -a 256 | awk '{print $1}'; }
manifest_sha=$(sha < "$MANIFEST")
prog_sha=$(sha < "$PROG")
RUN="$HERE/build/run.raw"
"$BIN" "$PROG" "$@" > "$RUN" 2>/dev/null; rc=$?
tr -d '\r' < "$RUN" > "$HERE/build/run.norm"
out_sha=$(sha < "$HERE/build/run.norm")
ts=$(date +%s)
RUN_ID="run-$(date +%Y%m%d-%H%M%S)-$$"
mkdir -p "$HERE/evidence"
EV="$HERE/evidence/$RUN_ID.json"

REL="${PROG#"$HERE"/}"
python3 - "$MANIFEST" "$PROG" "$REL" "$manifest_sha" "$prog_sha" "$out_sha" "$rc" "$ts" "$RUN_ID" "$EV" "$HERE/build/run.norm" "$PLAN" "$@" <<'PY'
import json, sys, os
manifest_f, prog, rel, manifest_sha, prog_sha, out_sha, rc, ts, run_id, ev, norm_f, plan_f = sys.argv[1:14]
args = sys.argv[14:]
m = json.load(open(manifest_f))
plan = None
if plan_f and os.path.exists(plan_f):
    try: plan = json.load(open(plan_f))
    except Exception: plan = None
# 链条不变量（程序级 + Agent 级）
chain = {
    "source_sha256": m["program"]["sha256"],
    "build_manifest_sha256": manifest_sha,
    "gate_verdict": m["gate"]["verdict"],
    "execution_run_id": run_id,
}
evidence = {
    "schema": "lume-agent-evidence/1",
    "run_id": run_id,
    "execution_version": "v1",
    "program": {"path": rel, "sha256": prog_sha},
    "agent": {
        "task": (plan or {}).get("task", "data-analysis"),
        "model": (plan or {}).get("model", "scripted-replay"),
        "planning": (plan or {}).get("planning", []),
        "tool_calls": (plan or {}).get("tool_calls", []),
    },
    "input": {"args": args},
    "output": {"stdout_sha256": out_sha, "exit": int(rc), "stdout": open(norm_f).read().splitlines()[:20]},
    "build": {"manifest_sha256": manifest_sha, "program_sha256": m["program"]["sha256"], "gate_verdict": m["gate"]["verdict"]},
    "runtime": {"kind": "lume-core-interp", "agent_host_integration": "planned"},
    "chain": chain,
    "ran_at": int(ts),
}
json.dump(evidence, open(ev, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
print("evidence written:", ev)
print("  run_id   :", run_id)
print("  exit     :", rc)
print("  task     :", evidence["agent"]["task"], " model:", evidence["agent"]["model"])
print("  tool_calls:", len(evidence["agent"]["tool_calls"]))
print("  chain    :", "source(%s) -> build(%s) -> gate(%s) -> run(%s)" % (
    chain["source_sha256"][:12], chain["build_manifest_sha256"][:12],
    chain["gate_verdict"], chain["execution_run_id"]))
PY
echo "exit_code=$rc"
