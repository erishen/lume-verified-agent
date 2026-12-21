#!/usr/bin/env bash
# verify-chain.sh — 步骤⑤：重算哈希，验证 Agent 级链条
#   source(sha) -> build(manifest_sha) -> gate(pass) -> execution(run_id)
#   + agent 维度（run_id 一致 / tool_calls 可追溯）。
#   任一环不匹配 = CHAIN BROKEN（篡改 / 漂移）。
#   usage: verify-chain.sh <program.lume> [evidence.json]
#   exit:  0 = chain intact；1 = chain broken；2 = 缺输入
set -uo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
[ $# -ge 1 ] || { echo "usage: $0 <program.lume> [evidence.json]" >&2; exit 2; }
PROG="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"; shift
MANIFEST="$HERE/build/manifest.json"
[ -f "$PROG" ] || { echo "FAIL: no such program: $PROG" >&2; exit 2; }
[ -f "$MANIFEST" ] || { echo "ABORT: no $MANIFEST" >&2; exit 2; }
EV="${1:-$(ls -t "$HERE"/evidence/*.json 2>/dev/null | head -1)}"
[ -n "$EV" ] && [ -f "$EV" ] || { echo "ABORT: no evidence file (run run-verified.sh first)" >&2; exit 2; }

sha() { shasum -a 256 | awk '{print $1}'; }
REL="${PROG#"$HERE"/}"
EVREL="${EV#"$HERE"/}"
python3 - "$REL" "$EVREL" "$MANIFEST" "$EV" "$(sha < "$PROG")" "$(sha < "$MANIFEST")" <<'PY'
import json, sys
prog, ev_rel, manifest_f, ev_f, prog_sha, manifest_sha = sys.argv[1:7]
m = json.load(open(manifest_f)); e = json.load(open(ev_f))
broken = []
def chk(ok, link, detail):
    if ok: print("  ok   %-18s %s" % (link, detail))
    else:  broken.append(link); print("  FAIL %-18s %s" % (link, detail))
print("verify-chain: %s -> %s" % (prog, ev_rel))
chk(prog_sha == m["program"]["sha256"], "source", "program.sha256 matches (recomputed)")
chk(m["gate"]["verdict"] == "pass", "gate", "gate.verdict == pass")
chk(manifest_sha == e["build"]["manifest_sha256"], "build", "evidence.build.manifest_sha256 matches manifest")
chk(e["build"]["program_sha256"] == m["program"]["sha256"], "build->source", "evidence.build.program_sha256 matches manifest.program.sha256")
chk(e["build"]["gate_verdict"] == "pass", "gate->exec", "evidence.build.gate_verdict == pass")
chk(e.get("run_id") == e.get("chain", {}).get("execution_run_id"), "execution", "run_id=%s matches chain.execution_run_id" % e.get("run_id"))
# Agent 维度：agent 记录存在 + run_id 一致
ag = e.get("agent", {})
chk(bool(ag.get("task")), "agent.task", "task=%s" % ag.get("task"))
chk(bool(ag.get("tool_calls")) or ag.get("planning") is not None, "agent.tool_calls", "%d tool_calls, %d planning steps" % (len(ag.get("tool_calls", [])), len(ag.get("planning", []))))
if broken:
    print("\nCHAIN BROKEN at: " + ", ".join(broken)); sys.exit(1)
print("\nCHAIN INTACT — this agent run traces back to a source that passed the machine gate")
PY
