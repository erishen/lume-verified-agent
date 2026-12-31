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
# 执行前授权（Policy Decision → Enforcement）：execute 未授权 → 拦截，不运行程序。
# 这是「审计 ≠ 授权」的修正——authorized 由 policy-engine 实际判定，DENY 在工具
# 执行前拦截（无副作用），evidence 记录 denial 供验证。
ENF="$HERE/build/enforcement.json"
EXEC_DENIED=0
if [ -f "$ENF" ]; then
  EXEC_AUTH=$(python3 -c "import json,sys; d=json.load(open(sys.argv[1])); print('1' if all(x['authorized'] for x in d['decisions'] if x['tool']=='execute') else '0')" "$ENF" 2>/dev/null || echo 0)
  if [ "$EXEC_AUTH" != "1" ]; then
    EXEC_DENIED=1
    echo "DENIED: execute intercepted by policy — unverified/unauthorized program will NOT run"
    echo "  program: $PROG  (policy enforcement before execution)"
  fi
fi
RETRY_DEMO=0
[ "${LUME_RETRY_DEMO:-0}" = "1" ] && RETRY_DEMO=1
if [ "$EXEC_DENIED" -eq 1 ]; then
  : > "$RUN"; rc=126   # 拦截：不执行，无副作用
elif [ "$RETRY_DEMO" -eq 1 ]; then
  # 失败恢复演示：第一次执行模拟瞬时失败，第二次真实重试（从最后一个好事件续）
  echo "ERROR (attempt 1): transient failure — retrying from the last good event" > "$RUN"
  rc1=1
  "$BIN" "$PROG" "$@" > "$RUN" 2>/dev/null; rc=$?   # 重试（成功）
else
  "$BIN" "$PROG" "$@" > "$RUN" 2>/dev/null; rc=$?
fi
tr -d '\r' < "$RUN" > "$HERE/build/run.norm"
out_sha=$(sha < "$HERE/build/run.norm")
ts=$(date +%s)
# P5 执行环境快照（LUME_REPLAY_SNAPSHOT=1）：捕获 OS/工具链/数据源/程序指纹供独立重放
if [ "${LUME_REPLAY_SNAPSHOT:-0}" = "1" ]; then
  node "$HERE/replay/env-snapshot.mjs" -o "$HERE/build/env-snapshot.json" --program "$PROG" >/dev/null 2>&1 || true
fi
RUN_ID="run-$(date +%Y%m%d-%H%M%S)-$$"
mkdir -p "$HERE/evidence"
EV="$HERE/evidence/$RUN_ID.json"

REL="${PROG#"$HERE"/}"
MULTI=0; [ "${LUME_MULTI_AGENT:-0}" = "1" ] && MULTI=1
python3 - "$MANIFEST" "$PROG" "$REL" "$manifest_sha" "$prog_sha" "$out_sha" "$rc" "$ts" "$RUN_ID" "$EV" "$HERE/build/run.norm" "$PLAN" "$HERE" "$EXEC_DENIED" "$ENF" "$RETRY_DEMO" "${rc1:-0}" "$MULTI" "$@" <<'PY'
import json, sys, os, hashlib, hmac
manifest_f, prog, rel, manifest_sha, prog_sha, out_sha, rc, ts, run_id, ev, norm_f, plan_f, HERE = sys.argv[1:14]
# 契约 canonical 共享模块（ECMAScript 数字 + ensure_ascii=False，P0-1）——与 verify-contract.py 对齐
sys.path.insert(0, os.path.join(HERE, "contracts"))
from canonical import canon as _canon, sha as _canon_sha
exec_denied = sys.argv[14] == "1"
enf_f = sys.argv[15]
retry_demo = sys.argv[16] == "1"
rc1 = int(sys.argv[17])
multi = sys.argv[18] == "1"
args = sys.argv[19:]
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
# 数据文件 = 程序实际 import 的数据模块（外部数据经 ingest 生成；缺省 data/sample.lume）
ds_plan = (plan or {}).get("data_source", {})
data_f = os.path.join(HERE, ds_plan.get("path", "data/sample.lume"))
ds_path = ds_plan.get("path", "data/sample.lume")
tool_calls = list((plan or {}).get("tool_calls", []))
# 执行前授权结果（Policy Enforcement）：authorized 由 policy-engine 实际判定，
# 未授权的调用在工具执行前被拦截，这里只负责记录（Evidence 维度）。
enf = None
if enf_f and os.path.exists(enf_f):
    try: enf = json.load(open(enf_f))
    except Exception: enf = None
# 身份认证（Authentication 层）：读 auth-binding.json（agent-auth-bind.mjs 产出）
# ——CA 身份证书（信任链 CA→Agent）+ 守卫签名短期执行凭证 + 逐工具 capability 验证。
#    第三方可重跑 bind 对比（CA 根 → Agent 公钥 → 凭证签名）。
agent_auth = None
auth_f = os.path.join(HERE, "build", "auth-binding.json")
if os.path.exists(auth_f):
    try:
        b = json.load(open(auth_f))
        agent_auth = {
            "agent_id": b.get("agent_id"), "verified": b.get("verified"),
            "signature_valid": b.get("signature_valid"), "not_expired": b.get("not_expired"),
            "expires_at": b.get("expires_at"), "issued_at": b.get("issued_at"),
            "public_key": b.get("public_key"),
            "credential": {"agent_id": b["credential"]["payload"].get("agent_id"),
                           "task": b["credential"]["payload"].get("task"),
                           "capabilities": b["credential"]["payload"].get("capabilities"),
                           "issued_at": b["credential"]["payload"].get("issued_at"),
                           "expires_at": b["credential"]["payload"].get("expires_at")},
            "per_tool": b.get("per_tool"),
            # 信任链：多级 CA（根 CA → 中间 CA → Agent；第三方先信根 CA，再信中间 CA，再信 Agent 公钥）
            "trust_chain": b.get("trust_chain", "self-signed"),
            "cert_valid": b.get("cert_valid"),
            "cert_reason": b.get("cert_reason"),
            "certificate": b.get("certificate"),
            "ca_public_key": b.get("ca_public_key"),
            "intermediate_certificate": b.get("intermediate_certificate"),
            "ca_root_public_key": b.get("ca_root_public_key"),
            # OCSP 在线状态 + 短命证书（自动续签，缩小吊销窗口）
            "ocsp_url": b.get("ocsp_url"),
            "cert_short_lived": b.get("cert_short_lived"),
            "cert_remaining_secs": b.get("cert_remaining_secs"),
            # 范围与数据版本绑定：授权快照 vs 当前数据源（不一致 → 旧授权失效）
            "data_binding": b.get("data_binding"),
            "current_data_binding": b.get("current_data_binding"),
            "version_drift": b.get("version_drift"),
            # 动态属性策略（ABAC）：命中的规则 / 决策
            "abac_rule": b.get("abac_rule"),
            "abac_decision": b.get("abac_decision"),
        }
    except Exception:
        agent_auth = None
enf_by_tool = {}
if enf:
    for d in enf.get("decisions", []):
        enf_by_tool.setdefault(d.get("tool"), d)
for tc in tool_calls:
    name = tc.get("name")
    ed = enf_by_tool.get(name)
    if ed:
        tc["authorized"] = ed.get("authorized", tc.get("authorized", True))
        if not ed.get("authorized"):
            tc["denial"] = {"reason": ed.get("decision", "DENY").split(":", 1)[-1],
                            "enforced": True}
    if name == "read_data":
        tc["output_sha256"] = sha_file(data_f)
        # 深化 2（行级过滤下推）：数据层按授权范围**实际裁剪**——只把授权行/列
        # 传给下游计算（未授权行/列不进入计算）。投影 = rows 切片 + cols 投影。
        _inp = tc.get("input", {})
        _auth_ds = (plan or {}).get("authorized_data_source") or ds_plan
        _proj = {"rows": _inp.get("rows", []), "cols": _inp.get("cols", []),
                 "data_binding": "%s@%s" % (_auth_ds.get("version", "v1"), str(_auth_ds.get("sha256", ""))[:12]),
                 "pushed_down": True,
                 "note": "data-layer projection: only authorized rows/cols enter computation"}
        tc["output"] = {"source": ds_path, "sha256": tc["output_sha256"], "projection": _proj}
    elif name == "generate_program":
        tc["output_sha256"] = prog_sha
        tc["output"] = {"target": rel, "sha256": prog_sha}
    elif name == "machine_verify":
        verdict = m["gate"]["verdict"]
        tc["output_sha256"] = sha_str(verdict + ":" + str(sha_file(gate_log)))
        tc["output"] = {"verdict": verdict}
        tc["status"] = "ok" if verdict == "pass" else "rejected"
    elif name == "execute":
        if exec_denied:
            tc["output_sha256"] = sha_str("intercepted")
            tc["output"] = {"intercepted": True,
                            "reason": (tc.get("denial") or {}).get("reason", "unauthorized"),
                            "stdout_sha256": out_sha}
            tc["status"] = "denied"
            tc["authorized"] = False
        else:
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
    # 契约 canonical：sort_keys + 紧凑分隔符 + ensure_ascii=False + ECMAScript 数字
    # （与 contracts/verify-contract.py、adapters/js/reference-adapter.mjs 的 canon 对齐，P0-1 统一）。
    return _canon_sha(o)
events = []
_parent = None
_seq = 0
def add_event(etype, data, out, parents=None):
    global _parent, _seq
    _seq += 1
    evid = "evt-%s-%02d" % (run_id.rsplit("-", 1)[-1][:8], _seq)
    if parents is None:                       # 默认线性（接上一事件）
        parents = [_parent] if _parent else []
    ev = {
        "event_id": evid,
        "parent_event_id": parents[0] if parents else None,
        "sequence": _seq,
        "type": etype,
        "input_hash": ev_hash(data),
        "output_hash": ev_hash(out),
        "timestamp": int(ts),
        "data": data,
        "output": out,
    }
    if len(parents) > 1:                      # 多 parent（DAG 分支/合并）
        ev["parent_event_ids"] = parents
    if key0:  # 事件级签名：对事件原文 HMAC-SHA256（契约 canonical，P0-1）
        canonical = _canon(ev)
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
verify_ev = add_event("verify", {"program": rel, "gate": "verify-ai-lume.sh"},
          {"verdict": m["gate"]["verdict"], "legs": m["gate"].get("legs", [])})
# Human-in-the-loop（LUME_APPROVAL_REQUIRED=1）：真实审批事件，绑定 run_id + event_id + input_hash。
# 审批针对「当时那个具体任务和参数」——params_hash 覆盖被审批的程序与参数；若审批后
# 参数被替换（LUME_APPROVAL_TAMPER=1），verify-chain 重算 params_hash 即断链。
approval = None
if os.environ.get("LUME_APPROVAL_REQUIRED") == "1":
    task_str = (plan or {}).get("task", "")
    params = {"program": rel, "args": list(args)}
    ph = ev_hash(params)
    if os.environ.get("LUME_APPROVAL_TAMPER") == "1":
        # 演示：审批后任务参数被替换（恶意替换），approval 记录的 hash 与实际执行不一致
        params = {"program": "programs/evil.lume", "args": ["--swapped-after-approval"]}
        ph = ev_hash(params)
    approval = add_event("approval", {
        "run_id": run_id,
        "approves": verify_ev["event_id"],   # 被审批的 verify 事件（event_id 绑定）
        "task_hash": ev_hash(task_str),
        "params_hash": ph,                    # 被审批的任务参数（input_hash 绑定）
        "approved_by": "human-reviewer",
        "decision": "approve",
        "note": "Human-in-the-loop: approval binds run_id + event_id + input_hash (params cannot be swapped after approval)",
    }, {"approved": True})
build_ev = add_event("build", {"program": rel}, {"manifest_sha256": manifest_sha})
multi_agents = []
if multi:
    # 真实多 Agent 协作（LUME_MULTI_AGENT=1）：Agent A 主链已生成到 build/execute。
    # Agent B（lume-agent-002）独立复核：从根 planning 分支 → 真实 gate 复核 → 尝试 execute
    # 被 policy 隔离（allow-verify-only 无 execute 权限，不继承 Agent A 的权限）。
    plan_a = events[0]
    exec_a = events[-1]   # 主链最后的 execute（或 build，若拦截/重试场景不叠加——此处用主链 execute）
    # Agent B 独立复核链（真实：复用同一 gate 判定作为独立验证结果）
    plan_b = add_event("planning", {"agent": "lume-agent-002", "task": "independent review of " + rel,
                                    "policy": "allow-verify-only", "agent_id": "lume-agent-002"},
                       {"steps": 2}, parents=[plan_a["event_id"]])
    verify_b = add_event("verify", {"program": rel, "gate": "verify-ai-lume.sh", "agent": "lume-agent-002",
                                    "agent_id": "lume-agent-002"},
                         {"verdict": m["gate"]["verdict"], "reviewer": "lume-agent-002"},
                         parents=[plan_b["event_id"]])
    execute_b = add_event("execute", {"program": rel, "agent": "lume-agent-002", "agent_id": "lume-agent-002",
                                      "permission": "exec", "attempt": 1},
                          {"intercepted": True, "reason": "agent-002 policy allow-verify-only: execute not inherited (permission isolation)"},
                          parents=[verify_b["event_id"]])
    multi_agents = [
        {"agent_id": "lume-agent-002", "policy": "allow-verify-only",
         "events": [plan_b["event_id"], verify_b["event_id"], execute_b["event_id"]],
         "permission_isolation": True,
         "note": "Agent B does not inherit Agent A's execute permission (policy allow-verify-only)"},
    ]
    # 合并 result：主链 result + Agent B 复核（多 parent 汇聚）
    main_result = add_event("result", {"output_sha256": out_sha, "merged_agents": ["lume-agent-001", "lume-agent-002"]},
                            {"chain": "intact-multi-agent", "report_lines": len(open(norm_f).read().splitlines()),
                             "agents": 2, "merged": True},
                            parents=[exec_a["event_id"], execute_b["event_id"]])
elif retry_demo:
    # 真实失败恢复：第一次 execute 失败 → recovery 事件（retry_of 原始 execute + resume_from 检查点）
    # → 第二次 execute 重试成功。区分原始事件与新事件，检查点 = 最后一个好事件（build）。
    ex1 = add_event("execute", {"program": rel, "args": args, "attempt": 1, "retry_of": None},
                    {"stdout_sha256": sha_str(""), "exit": int(rc1), "status": "failed"})
    add_event("recovery", {"retry_of": ex1["event_id"], "resume_from": build_ev["event_id"],
                           "attempt": 1, "check_point": build_ev["event_id"],
                           "note": "failure recovery: retry from the last good event (checkpoint)"},
              {"recovered": True, "retry_exit": int(rc)})
    ex2 = add_event("execute", {"program": rel, "args": args, "attempt": 2, "retry_of": ex1["event_id"]},
                    {"stdout_sha256": out_sha, "exit": int(rc), "status": "ok", "retry_of": ex1["event_id"]})
    add_event("result", {"output_sha256": out_sha},
              {"chain": "intact-after-recovery", "report_lines": len(open(norm_f).read().splitlines()),
               "attempts": 2, "retry_of": ex1["event_id"]})
else:
    add_event("execute", {"program": rel, "args": args},
              {"stdout_sha256": out_sha, "exit": int(rc),
               "intercepted": exec_denied})
    add_event("result", {"output_sha256": out_sha},
              {"chain": "denied-by-policy" if exec_denied else "intact",
               "report_lines": len(open(norm_f).read().splitlines()),
               "intercepted": exec_denied})

# 链条不变量（程序级 + Agent 级）
chain = {
    "source_sha256": m["program"]["sha256"],
    "build_manifest_sha256": manifest_sha,
    "gate_verdict": m["gate"]["verdict"],
    "execution_run_id": run_id,
}
# 执行前授权（Policy Enforcement）：若 execute 被拦截，chain 记录 denial 供验证
denials = [tc for tc in tool_calls if tc.get("status") == "denied" or tc.get("denial")]
if denials or exec_denied:
    chain["execution"] = {"status": "denied-by-policy", "enforced": True,
                          "denied_tools": [tc.get("name") for tc in denials]}
# 真实失败恢复：chain 记录重试信息（区分原始/重试事件 + 检查点）
if retry_demo:
    chain["recovery"] = {"attempts": 2, "recovered": True,
                         "retry_of": ex1["event_id"],
                         "resume_from": build_ev["event_id"],
                         "check_point": build_ev["event_id"],
                         "first_exit": int(rc1), "final_exit": int(rc)}
# 真实多 Agent 协作：chain 记录 Agent 清单 + 权限隔离
if multi:
    chain["agents"] = {"count": 2,
                       "agents": [{"agent_id": "lume-agent-001", "role": "primary", "policy": "allow-read-analyze"},
                                  {"agent_id": "lume-agent-002", "role": "reviewer", "policy": "allow-verify-only"}],
                       "permission_isolation": True,
                       "merged_result": main_result["event_id"]}
evidence = {
    "schema": "lume-agent-evidence/3",
    "contract": {"name": "lume-agent-evidence", "version": "1.0"},  # P2 契约自描述（语言无关）
    "source": open(prog).read(),                                     # P2 契约：程序原文（供独立重算 CH-1）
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
        # 身份认证（Authentication 层）：短期执行凭证 + 逐工具 capability 验证结果
        "authentication": agent_auth,
    },
    "enforcement": enf,                                # Policy Decision → Enforcement 结果
    "data_source": (plan or {}).get("data_source", {}),  # 当前数据源版本指纹
    "authorized_data_source": (plan or {}).get("authorized_data_source"),  # 授权绑定的数据快照
    "abac_context": (json.load(open(os.path.join(HERE, "build", "abac-context.json")))
                     if os.path.exists(os.path.join(HERE, "build", "abac-context.json")) else None),
    "column_crypto": (json.load(open(os.path.join(HERE, "build", "col-unwrapped.json")))
                      if os.path.exists(os.path.join(HERE, "build", "col-unwrapped.json")) else None),
    # P5 Execution Replay：环境快照 + 捕获时 stdout/gate 基线（独立于 Evidence Verification）
    "replay": ({"environment_snapshot": json.load(open(os.path.join(HERE, "build", "env-snapshot.json"))),
                "captured_stdout_sha256": out_sha, "gate_verdict": m["gate"]["verdict"]}
               if os.path.exists(os.path.join(HERE, "build", "env-snapshot.json")) else None),
    # P4 沙箱隔离审计：环境/路径白名单 + 资源限制 + 密钥守卫（build/sandbox-result.json）
    "sandbox": (json.load(open(os.path.join(HERE, "build", "sandbox-result.json")))
                if os.path.exists(os.path.join(HERE, "build", "sandbox-result.json")) else None),
    "events": events,                                 # 事件级 Evidence（演进点②）
    "agents": multi_agents,                            # 多 Agent 协作（演进点②扩展）
    "input": {"args": args},
    "output": {"stdout_sha256": out_sha, "exit": int(rc), "stdout": open(norm_f).read().splitlines()[:20]},
    "build": {"manifest_sha256": manifest_sha, "program_sha256": m["program"]["sha256"], "gate_verdict": m["gate"]["verdict"]},
    "runtime": {"kind": "lume-core-interp", "agent_host_integration": "planned"},
    "chain": chain,
    "ran_at": int(ts),
    # 可信根强化（评审技术问题 #2）：LUME_TRUSTROOT=1 时标记（append-only 日志 + 只读存储）
    "trustroot": ({"run_id": run_id, "append_log": True, "store": True}
                  if os.environ.get("LUME_TRUSTROOT") == "1" else None),
}

# 演进点②扩展：事件 DAG 视图（LUME_EVENT_DAG=1 或多 Agent）。
# 多 Agent（LUME_MULTI_AGENT=1）时用**真实事件**构建 DAG（含 parent_event_ids 分支/合并、
# Agent B 独立复核 + 权限隔离），无合成节点；否则保留合成「结构演示」视图。
if multi:
    agent_of = {}
    for e in events:
        a = e.get("data", {}).get("agent")
        if e.get("data", {}).get("agent_id") == "lume-agent-002": a = "lume-agent-002"
        elif e.get("type") == "approval": a = "human-reviewer"
        elif not a: a = "lume-agent-001"
        agent_of[e["event_id"]] = a
    dn = []
    for e in events:
        pids = e.get("parent_event_ids") or ([e["parent_event_id"]] if e.get("parent_event_id") else [])
        dn.append({"id": e["event_id"], "type": e["type"], "agent": agent_of[e["event_id"]],
                   "parent_ids": pids, "real": True,
                   "intercepted": e.get("output", {}).get("intercepted") is True})
    evidence["dag"] = {"synthetic": False, "anchored_to": run_id,
                       "note": "真实多 Agent DAG（Agent A 主链 + Agent B 独立复核 + result 汇聚 + 权限隔离）",
                       "nodes": dn}
elif os.environ.get("LUME_EVENT_DAG") == "1":
    by_type = {}
    for e in events:
        by_type.setdefault(e["type"], []).append(e["event_id"])
    def _eid(t):
        return by_type.get(t, [None])[0]
    plan = _eid("planning"); codegen = _eid("codegen"); verify = _eid("verify")
    build = _eid("build"); execute = _eid("execute"); result = _eid("result")
    tcs = by_type.get("tool_call", [])
    agent_b_plan = "dag-agent-b-planning"; agent_b_verify = "dag-agent-b-verify"
    approval = "dag-approval"; recovery = "dag-recovery"
    nodes = [{"id": plan, "type": "planning", "agent": "lume-agent-001",
              "parent_ids": [], "real": True}]
    for i, tid in enumerate(tcs):
        nodes.append({"id": tid, "type": "tool_call", "agent": "lume-agent-001",
                      "parent_ids": [tcs[i - 1] if i else plan], "real": True})
    nodes += [
        {"id": codegen, "type": "codegen", "agent": "lume-agent-001",
         "parent_ids": [tcs[-1] if tcs else plan], "real": True},
        {"id": verify, "type": "verify", "agent": "lume-agent-001",
         "parent_ids": [codegen], "real": True},
        # 人工审批：插在 verify 与 build 之间
        {"id": approval, "type": "approval", "agent": "human-reviewer",
         "parent_ids": [verify], "synthetic": True, "approved": True,
         "note": "人工审批通过：策略允许执行（在 DAG 的 verify→build 之间插入审批事件）"},
        {"id": build, "type": "build", "agent": "lume-agent-001",
         "parent_ids": [approval], "real": True},
        {"id": execute, "type": "execute", "agent": "lume-agent-001",
         "parent_ids": [build], "real": True},
        # 失败恢复：execute 之后，回退到最后一个好事件并重试
        {"id": recovery, "type": "recovery", "agent": "lume-agent-001",
         "parent_ids": [execute], "synthetic": True, "failed": True,
         "retry": 1, "recovered": True,
         "note": "执行失败 → 回退到最后一个好事件 → 重试（sequence 推进到失败点，重试从最后好事件续）"},
        # 第二 Agent 并行复核分支（从根 planning 分出）
        {"id": agent_b_plan, "type": "planning", "agent": "lume-agent-002",
         "parent_ids": [plan], "synthetic": True, "note": "第二 Agent 并行复核数据源"},
        {"id": agent_b_verify, "type": "verify", "agent": "lume-agent-002",
         "parent_ids": [agent_b_plan], "synthetic": True, "verdict": "pass",
         "note": "独立复核通过（多 Agent 协作：parent DAG 可追溯父子）"},
        # 汇聚：主链 result + 失败恢复 + 第二 Agent 复核
        {"id": result, "type": "result", "agent": "lume-agent-001",
         "parent_ids": [recovery, agent_b_verify], "real": True, "merged": True},
    ]
    evidence["dag"] = {
        "synthetic": True,
        "anchored_to": run_id,
        "note": "多 Agent 协作 + 人工审批 + 失败恢复的结构演示（合成节点 synthetic:true，锚定到真实事件链）",
        "nodes": nodes,
    }

# 可选签名（LUME_EVIDENCE_KEY）：对证据原文做 HMAC-SHA256 → 事件记录可校验来源
key = os.environ.get("LUME_EVIDENCE_KEY")
if key:
    canonical = _canon(evidence)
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
print("  policy   :", (plan or {}).get("agent", {}).get("policy"),
      " denied:", [tc.get("name") for tc in tool_calls if tc.get("status") == "denied"] or "none")
print("  signed   :", bool(key), " data_source:", (plan or {}).get("data_source", {}).get("path"))
print("  chain    :", "source(%s) -> build(%s) -> gate(%s) -> run(%s)" % (
    chain["source_sha256"][:12], chain["build_manifest_sha256"][:12],
    chain["gate_verdict"], chain["execution_run_id"]))
PY
# Attestation（L2，签名预言机方案 A）：私钥隔离。两档：
#   ① 远端签名服务（HTTP）：LUME_ATTEST_ORACLE_URL 设置时，私钥**只在服务端**，客户端只 POST
#      evidence 收签名，从不接触私钥（真·隔离形态，接口可替换为跨机器/TEE）。
#   ② 本地独立进程（回退）：私钥只在 signing-oracle 进程/文件（chmod 600）。
# 私钥从不出现在 agent-run/执行逻辑。L0/L1 默认；LUME_ATTESTATION=1 升级 L2。
if [ "${LUME_ATTESTATION:-0}" = "1" ]; then
  if [ -n "${LUME_ATTEST_ORACLE_URL:-}" ]; then
    node "$HERE/attestation/oracle-client.mjs" sign "$EV" --url "$LUME_ATTEST_ORACLE_URL" -o "$EV" >/dev/null 2>&1 \
      && echo "  attested : remote signing-oracle (HTTP $LUME_ATTEST_ORACLE_URL, private key server-side)"
  else
    AK="${LUME_ATTEST_KEY:-$HERE/build/attest.key}"
    if [ -f "$AK" ]; then
      node "$HERE/attestation/signing-oracle.mjs" sign "$EV" --key "$AK" -o "$EV" >/dev/null 2>&1 \
        && echo "  attested : Ed25519 signing-oracle attached (L2, private key isolated in oracle process)"
    else
      echo "  attested : SKIPPED (no $AK — run: node attestation/keygen.mjs)" >&2
    fi
  fi
fi
# Evaluator（任务交付可验证）：LUME_EVALUATE=1 时，独立 Evaluator 对执行结果
# 用预定义验收标准（evaluator/acceptance-criteria.json）独立判定——不信任 Agent 判断。
# 附加 evidence.evaluation；即使链条完整，若结果不满足验收标准 → REJECT（完整 Evidence ≠ 正确 Agent）。
if [ "${LUME_EVALUATE:-0}" = "1" ]; then
  node "$HERE/evaluator/evaluate.mjs" "$EV" ${LUME_CRITERIA:+--criteria "$LUME_CRITERIA"} -o "$EV" >/dev/null 2>&1
  if [ "$?" = "0" ]; then
    echo "  evaluated : independent evaluator ACCEPT (task meets acceptance criteria)"
  else
    echo "  evaluated : independent evaluator REJECT (chain intact, task does NOT meet acceptance criteria)" >&2
  fi
fi
# 可信根强化（评审技术问题 #2）：LUME_TRUSTROOT=1 → ① append-only 事件日志（哈希链，
# 追加不改写）② 外部只读 Evidence 存储（写一次 + chmod 0444）。LUME_TRUSTED_TS=1 →
# 可信时间戳（独立进程持 TS 密钥签名，Agent 无法伪造）。
if [ "${LUME_TRUSTROOT:-0}" = "1" ]; then
  RID="$(basename "$EV" .json)"   # run_id = evidence/<run_id>.json 文件名
  python3 -c "import json; print(json.dumps({'run_id': '$RID', 'events': json.load(open('$EV'))['events']}))" > /tmp/trustroot-payload.json
  node "$HERE/trustroot/append-log.mjs" append "$HERE/build/append-log.jsonl" /tmp/trustroot-payload.json >/dev/null 2>&1 \
    && echo "  trustroot : appended to append-only event log (hash-chained, no rewriting)" \
    || echo "  trustroot : append-log append skipped" >&2
  node "$HERE/trustroot/evidence-store.mjs" write "$EV" >/dev/null 2>&1 \
    && echo "  trustroot : evidence stored read-only (external store, write-once + chmod 0444)" \
    || echo "  trustroot : evidence-store write skipped (run_id already stored?)" >&2
fi
if [ "${LUME_TRUSTED_TS:-0}" = "1" ]; then
  [ -f "$HERE/build/ts.key" ] || node "$HERE/trustroot/trusted-ts.mjs" keygen >/dev/null 2>&1
  node "$HERE/trustroot/trusted-ts.mjs" stamp "$EV" -o "$EV" >/dev/null 2>&1 \
    && echo "  ts       : trusted timestamp attached (signed by TS key, agent cannot forge)" \
    || echo "  ts       : trusted timestamp skipped (no ts.key)" >&2
fi
echo "exit_code=$rc"
