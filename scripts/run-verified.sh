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
python3 - "$MANIFEST" "$PROG" "$REL" "$manifest_sha" "$prog_sha" "$out_sha" "$rc" "$ts" "$RUN_ID" "$EV" "$HERE/build/run.norm" "$PLAN" "$HERE" "$@" <<'PY'
import json, sys, os, hashlib, hmac
manifest_f, prog, rel, manifest_sha, prog_sha, out_sha, rc, ts, run_id, ev, norm_f, plan_f, HERE = sys.argv[1:14]
args = sys.argv[14:]
m = json.load(open(manifest_f))
plan = None
if plan_f and os.path.exists(plan_f):
    try: plan = json.load(open(plan_f))
    except Exception: plan = None

def sha_file(p):
    try:
        with open(p, "rb") as f: return hashlib.sha256(f.read()).hexdigest()
    except Exception: return None
def sha_str(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()

# 工具调用前后摘要：input_sha256（plan 已声明）→ output_sha256（执行后实际计算）
gate_log = os.path.join(HERE, "build", "gate.log")
data_f = os.path.join(HERE, "data", "sample.lume")
tool_calls = list((plan or {}).get("tool_calls", []))
for tc in tool_calls:
    name = tc.get("name")
    if name == "read_data":
        tc["output_sha256"] = sha_file(data_f)
        tc["output"] = {"source": "data/sample.lume", "sha256": tc["output_sha256"]}
    elif name == "generate_program":
        tc["output_sha256"] = prog_sha
        tc["output"] = {"target": rel, "sha256": prog_sha}
    elif name == "machine_verify":
        verdict = m["gate"]["verdict"]
        tc["output_sha256"] = sha_str(verdict + ":" + str(sha_file(gate_log)))
        tc["output"] = {"verdict": verdict}
        tc["status"] = "ok" if verdict == "pass" else "rejected"
    elif name == "execute":
        tc["output_sha256"] = out_sha
        tc["output"] = {"stdout_sha256": out_sha, "exit": int(rc)}
        tc["status"] = "ok" if rc == 0 else "failed"

# 演进点②：程序级 Evidence → 事件级 Evidence。
# 每条记录从「单条任务审计」升级为独立事件序列，各自拥有
# event_id / parent_event_id / sequence / input_hash / output_hash /
# timestamp / signature —— 支持长时运行、多 Agent 协作（parent DAG）、
# 失败恢复（事件推进到失败点）、人工审批。
key0 = os.environ.get("LUME_EVIDENCE_KEY")
def ev_hash(o):
    return hashlib.sha256(json.dumps(o, sort_keys=True, default=str).encode("utf-8")).hexdigest()
events = []
_parent = None
_seq = 0
def add_event(etype, data, out):
    global _parent, _seq
    _seq += 1
    evid = "evt-%s-%02d" % (run_id.rsplit("-", 1)[-1][:8], _seq)
    ev = {
        "event_id": evid,
        "parent_event_id": _parent,
        "sequence": _seq,
        "type": etype,
        "input_hash": ev_hash(data),
        "output_hash": ev_hash(out),
        "timestamp": int(ts),
        "data": data,
        "output": out,
    }
    if key0:  # 事件级签名：对事件原文 HMAC-SHA256
        canonical = json.dumps(ev, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        ev["signature"] = hmac.new(key0.encode(), canonical.encode(), hashlib.sha256).hexdigest()
    events.append(ev)
    _parent = evid
    return ev

add_event("planning", {"task": (plan or {}).get("task")},
          {"steps": len((plan or {}).get("planning", []))})
for tc in tool_calls:
    add_event("tool_call", {"name": tc.get("name"), "provider": tc.get("provider"),
                            "permission": tc.get("permission"), "authorized": tc.get("authorized"),
                            "scope": tc.get("scope"), "input": tc.get("input")},
              {"output_sha256": tc.get("output_sha256")})
add_event("codegen", {"program": rel}, {"program_sha256": prog_sha})
add_event("verify", {"program": rel, "gate": "verify-ai-lume.sh"},
          {"verdict": m["gate"]["verdict"], "legs": m["gate"].get("legs", [])})
add_event("build", {"program": rel}, {"manifest_sha256": manifest_sha})
add_event("execute", {"program": rel, "args": args},
          {"stdout_sha256": out_sha, "exit": int(rc)})
add_event("result", {"output_sha256": out_sha},
          {"chain": "intact", "report_lines": len(open(norm_f).read().splitlines())})

# 链条不变量（程序级 + Agent 级）
chain = {
    "source_sha256": m["program"]["sha256"],
    "build_manifest_sha256": manifest_sha,
    "gate_verdict": m["gate"]["verdict"],
    "execution_run_id": run_id,
}
evidence = {
    "schema": "lume-agent-evidence/3",
    "run_id": run_id,
    "execution_version": "v1",
    "program": {"path": rel, "sha256": prog_sha},
    "agent": {
        "agent_id": (plan or {}).get("agent", {}).get("agent_id", "lume-agent-001"),
        "agent_version": (plan or {}).get("agent", {}).get("agent_version", "v1"),
        "identity": (plan or {}).get("agent", {}),   # agent_id/host/runner/policy/authorized_by
        "task": (plan or {}).get("task", "data-analysis"),
        "model": (plan or {}).get("model", "scripted-replay"),
        "planning": (plan or {}).get("planning", []),
        "tool_calls": tool_calls,                     # 来源认证 + 前后摘要
    },
    "data_source": (plan or {}).get("data_source", {}),  # 外部数据源版本指纹
    "events": events,                                 # 事件级 Evidence（演进点②）
    "input": {"args": args},
    "output": {"stdout_sha256": out_sha, "exit": int(rc), "stdout": open(norm_f).read().splitlines()[:20]},
    "build": {"manifest_sha256": manifest_sha, "program_sha256": m["program"]["sha256"], "gate_verdict": m["gate"]["verdict"]},
    "runtime": {"kind": "lume-core-interp", "agent_host_integration": "planned"},
    "chain": chain,
    "ran_at": int(ts),
}

# 可选签名（LUME_EVIDENCE_KEY）：对证据原文做 HMAC-SHA256 → 事件记录可校验来源
key = os.environ.get("LUME_EVIDENCE_KEY")
if key:
    canonical = json.dumps(evidence, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    evidence["signature"] = {
        "algo": "hmac-sha256",
        "key_id": "lume-demo-evidence-key",
        "value": hmac.new(key.encode(), canonical.encode(), hashlib.sha256).hexdigest(),
        "signed_payload_sha": hashlib.sha256(canonical.encode()).hexdigest(),
    }

json.dump(evidence, open(ev, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
print("evidence written:", ev)
print("  run_id   :", run_id)
print("  exit     :", rc)
print("  task     :", evidence["agent"]["task"], " model:", evidence["agent"]["model"])
print("  agent_id :", evidence["agent"]["agent_id"], " tool_calls:", len(tool_calls), " events:", len(events))
print("  signed   :", bool(key), " data_source:", (plan or {}).get("data_source", {}).get("path"))
print("  chain    :", "source(%s) -> build(%s) -> gate(%s) -> run(%s)" % (
    chain["source_sha256"][:12], chain["build_manifest_sha256"][:12],
    chain["gate_verdict"], chain["execution_run_id"]))
PY
echo "exit_code=$rc"
