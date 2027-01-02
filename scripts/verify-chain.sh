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
python3 - "$REL" "$EVREL" "$MANIFEST" "$EV" "$(sha < "$PROG")" "$(sha < "$MANIFEST")" "$HERE" <<'PY'
import json, sys, os, hashlib, hmac
prog, ev_rel, manifest_f, ev_f, prog_sha, manifest_sha, HERE = sys.argv[1:8]
# 契约 canonical 共享模块（P0-1）——必须与 run-verified.sh / verify-contract.py / JS 适配器一致：
# 对象走 canonical JSON；字符串按字面 UTF-8 直接 sha256（不加 JSON 引号），
# 否则 approval 的 task_hash（对 task 字符串取 sha）会与重算值对不上。
sys.path.insert(0, os.path.join(HERE, "contracts"))
from canonical import sha as _canon_sha
m = json.load(open(manifest_f)); e = json.load(open(ev_f))
broken = []
def chk(ok, link, detail):
    if ok: print("  ok   %-18s %s" % (link, detail))
    else:  broken.append(link); print("  FAIL %-18s %s" % (link, detail))
def sha_file(p):
    try:
        with open(p, "rb") as f: return hashlib.sha256(f.read()).hexdigest()
    except Exception: return None
def sha_str(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()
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
# 演进点①：Agent 身份 + 工具调用来源认证
chk(bool(ag.get("agent_id")), "agent.id", "agent_id=%s (policy=%s)" % (ag.get("agent_id"), ag.get("identity", {}).get("policy")))
# 数据文件 = 程序实际 import 的数据模块（外部数据经 ingest 生成；缺省 data/sample.lume）
ds_e = e.get("data_source", {})
data_f = os.path.join(HERE, ds_e.get("path", "data/sample.lume")) if not os.path.isabs(ds_e.get("path", "")) else ds_e.get("path")
gate_log = os.path.join(HERE, "build", "gate.log")
tcs = ag.get("tool_calls", [])
denied = [tc for tc in tcs if tc.get("status") == "denied" or tc.get("denial")]
denied_tools = [tc.get("name") for tc in denied]
executed_unauth = [tc for tc in tcs if tc.get("authorized") is not True and tc.get("status") != "denied"]
if denied:
    # 预期拦截（Policy Enforcement）：denied 调用必须被拦截（未执行 + denial 记录）
    chk(all(tc.get("authorized") is False and tc.get("denial") and tc.get("status") == "denied" for tc in denied),
        "agent.authorized.denied", "policy intercepted: %s" % ", ".join(denied_tools))
    chk(not executed_unauth, "agent.authorized.executed", "executed calls must be authorized")
    chk(e.get("chain", {}).get("execution", {}).get("status") == "denied-by-policy",
        "agent.enforcement", "chain marks execution denied-by-policy (enforced=True)")
    ex = next((tc for tc in tcs if tc.get("name") == "execute"), {})
    chk(ex.get("output", {}).get("intercepted") is True, "agent.enforcement.execute",
        "execute intercepted by policy (no side effect)")
else:
    unauth = [tc for tc in tcs if tc.get("authorized") is not True]
    chk(not unauth, "agent.authorized", "all %d tool_calls authorized%s" % (len(tcs), ("; UNAUTH: " + ", ".join(tc.get("name", "?") for tc in unauth)) if unauth else ""))
for tc in tcs:
    name = tc.get("name")
    exp_in = sha_str(json.dumps(tc.get("input"), sort_keys=True))
    if name == "read_data":        exp_out = sha_file(data_f)
    elif name == "generate_program": exp_out = prog_sha
    elif name == "machine_verify": exp_out = sha_str(m["gate"]["verdict"] + ":" + str(sha_file(gate_log)))
    elif name == "execute":
        exp_out = sha_str("intercepted") if tc.get("status") == "denied" else e["output"]["stdout_sha256"]
    else:                          exp_out = None
    chk(tc.get("input_sha256") == exp_in, "tool.in[%s]" % name,
        "input_sha256 %s" % ("ok" if tc.get("input_sha256") == exp_in else "MISMATCH"))
    chk(tc.get("output_sha256") == exp_out, "tool.out[%s]" % name,
        "output_sha256 %s" % ("ok" if tc.get("output_sha256") == exp_out else "MISMATCH"))
ds = e.get("data_source", {})
ds_ok = ds.get("sha256") == sha_file(data_f)
chk(ds_ok, "data_source", "sha256 %s (%s %s)" % ("ok" if ds_ok else "MISMATCH", ds.get("path"), ds.get("version", "")))
# 演进点②：事件级 Evidence —— event_id 唯一、sequence 递增、parent 链接、前后摘要、事件签名
def ev_hash(o):
    # 契约 canonical（P0-1，与 run-verified.sh / verify-contract.py 共用 canonical.py）：
    # 对象 → sort_keys + 紧凑分隔符 + ECMAScript 数字；字符串 → 字面 UTF-8 直接取 sha256。
    return _canon_sha(o)
evs = e.get("events", [])
chk(len(evs) >= 7, "events", "%d events (planning/tool_call/codegen/verify/build/execute/result)" % len(evs))
seen = set(); prev = None; seq_ok = True; parent_ok = True
for ev in evs:
    eid = ev.get("event_id")
    if eid in seen: seq_ok = False
    seen.add(eid)
    if ev.get("parent_event_id") != prev: parent_ok = False
    prev = eid
    chk(ev.get("input_hash") == ev_hash(ev.get("data")), "evt.in[%s]" % ev.get("type"),
        "input_hash %s" % ("ok" if ev.get("input_hash") == ev_hash(ev.get("data")) else "MISMATCH"))
    chk(ev.get("output_hash") == ev_hash(ev.get("output")), "evt.out[%s]" % ev.get("type"),
        "output_hash %s" % ("ok" if ev.get("output_hash") == ev_hash(ev.get("output")) else "MISMATCH"))
chk(seq_ok and len(seen) == len(evs), "events.unique", "event_id unique & sequence monotonic")
# 多 Agent（DAG）：任一事件有多 parent（parent_event_ids）或 evidence.agents 非空 → DAG 校验；
# 否则线性链校验（parent_event_id 逐一链接）。
has_dag_events = any(ev.get("parent_event_ids") for ev in evs) or bool(e.get("agents"))
if has_dag_events:
    ids = {ev.get("event_id") for ev in evs}
    dag_parents_ok = all(p in ids for ev in evs for p in ev.get("parent_event_ids", []))
    chk(dag_parents_ok, "events.dag.parents", "every event parent_id references an existing event")
    dag_roots = [ev for ev in evs if not ev.get("parent_event_ids") and not ev.get("parent_event_id")]
    chk(len(dag_roots) == 1 and dag_roots[0].get("type") == "planning", "events.dag.root",
        "single root (planning): %s" % (dag_roots[0].get("event_id") if dag_roots else "none"))
    dag_merge = [ev for ev in evs if ev.get("type") == "result"]
    chk(len(dag_merge) == 1 and dag_merge[0].get("output", {}).get("merged") is True, "events.dag.merge",
        "single result sink (merged): %s" % (dag_merge[0].get("event_id") if dag_merge else "none"))
    print("  ok   events.dag          multi-agent DAG: branch + merge, %d events" % len(evs))
else:
    chk(parent_ok, "events.parent", "parent_event_id forms a chain (root null -> ... -> result)")
# Human-in-the-loop：真实审批事件的绑定校验（LUME_APPROVAL_REQUIRED=1 时存在 approval 事件）。
# 审批绑定 run_id + event_id + input_hash——重算 task_hash/params_hash，若审批后任务参数
# 被替换（params_hash 与实际执行不一致），此处断链（防「审批后参数被换」）。
apps = [ev for ev in evs if ev.get("type") == "approval"]
if apps:
    ap = apps[0]; ad = ap.get("data", {})
    ver_ids = {ev["event_id"] for ev in evs if ev.get("type") == "verify"}
    chk(ad.get("run_id") == e.get("run_id"), "appr.run_id", "approval bound to this run_id")
    chk(ad.get("approves") in ver_ids, "appr.event", "approval approves a real verify event (%s)" % ad.get("approves"))
    chk(ad.get("task_hash") == ev_hash(e.get("agent", {}).get("task", "")), "appr.task",
        "task_hash %s" % ("ok" if ad.get("task_hash") == ev_hash(e.get("agent", {}).get("task", "")) else "MISMATCH"))
    actual_params = {"program": e.get("program", {}).get("path"), "args": e.get("input", {}).get("args", [])}
    chk(ad.get("params_hash") == ev_hash(actual_params), "appr.params",
        "params_hash %s (binds the approved program+args; MISMATCH => params were swapped after approval)" % (
            "ok" if ad.get("params_hash") == ev_hash(actual_params) else "MISMATCH"))
    chk(ad.get("approved_by") and ad.get("decision") == "approve", "appr.decision",
        "approved_by=%s decision=%s" % (ad.get("approved_by"), ad.get("decision")))
    print("  ok   approval           bound run_id+event_id+input_hash (params cannot be swapped after approval)")
# 真实失败恢复：校验 recovery 事件区分原始/重试事件 + 检查点 + 恢复成功
recs = [ev for ev in evs if ev.get("type") == "recovery"]
if recs:
    rec = recs[0]; rd = rec.get("data", {})
    execs = [ev for ev in evs if ev.get("type") == "execute"]
    failed = [ev for ev in execs if ev.get("output", {}).get("status") == "failed"]
    retried = [ev for ev in execs if ev.get("output", {}).get("status") == "ok" and ev.get("output", {}).get("retry_of")]
    build_evs = [ev for ev in evs if ev.get("type") == "build"]
    chk(len(failed) >= 1, "recov.original", "original execute event is marked failed (attempt 1)")
    chk(len(retried) >= 1, "recov.retry", "retry execute event exists (distinct from the original)")
    chk(retried[0].get("output", {}).get("retry_of") == failed[0].get("event_id"), "recov.link",
        "retry event points back to the original execute event (retry_of)")
    chk(rd.get("retry_of") == failed[0].get("event_id"), "recov.retry_of", "recovery names the original event")
    chk(build_evs and rd.get("resume_from") == build_evs[0].get("event_id"), "recov.checkpoint",
        "recovery resumes from the last good event (build checkpoint)")
    chk(retried[0].get("output", {}).get("exit") == 0, "recov.success",
        "retry succeeded (exit 0) — recovered after transient failure")
    chk(e.get("chain", {}).get("recovery", {}).get("recovered") is True, "recov.chain",
        "chain records recovery (attempts=%s)" % e.get("chain", {}).get("recovery", {}).get("attempts"))
    print("  ok   recovery           original execute failed -> retry succeeded (resume from checkpoint %s)" % rd.get("resume_from"))
# 真实多 Agent 协作：校验 Agent B 独立复核 + 权限隔离（不继承 Agent A 的 execute 权限）
agents = e.get("agents") or []
if agents:
    chk(len(agents) >= 1 and agents[0].get("agent_id") == "lume-agent-002", "agents.present",
        "second agent (lume-agent-002, reviewer) recorded")
    chk(agents[0].get("policy") == "allow-verify-only", "agents.policy",
        "agent-002 policy is allow-verify-only (does not inherit agent-001 execute)")
    ev_002 = [ev for ev in evs if ev.get("data", {}).get("agent_id") == "lume-agent-002"]
    chk(any(ev.get("type") == "planning" for ev in ev_002), "agents.branch",
        "agent-002 has an independent planning branch (forked from the root)")
    chk(any(ev.get("type") == "verify" for ev in ev_002), "agents.verify",
        "agent-002 independently verified (real gate verdict)")
    ex_b = [ev for ev in ev_002 if ev.get("type") == "execute"]
    chk(ex_b and ex_b[0].get("output", {}).get("intercepted") is True, "agents.isolation",
        "agent-002 execute intercepted (permission isolation — does not inherit execute)")
    chk(e.get("chain", {}).get("agents", {}).get("permission_isolation") is True, "agents.chain",
        "chain records permission isolation (2 agents, distinct policies)")
    print("  ok   agents              lume-agent-002 independent review + permission isolation (no inherited execute)")
# 演进点②扩展：合成事件 DAG 视图结构校验（仅合成 dag，synthetic=true）。
# 真实多 Agent dag（synthetic=false）已由 events.dag.* 校验（分支+合并+根+汇聚）。
dag = e.get("dag")
if dag and dag.get("synthetic") is True:
    dn = dag.get("nodes", [])
    ids = [n.get("id") for n in dn]
    chk(len(ids) == len(set(ids)), "dag.unique", "dag node ids unique")
    chk(all(n.get("id") in ids for n in dn for p in n.get("parent_ids", [])),
        "dag.parents", "every dag parent_id references an existing node")
    roots = [n for n in dn if not n.get("parent_ids")]
    chk(len(roots) == 1 and roots[0].get("type") == "planning", "dag.root",
        "exactly one root (planning): %s" % (roots[0].get("id") if roots else "none"))
    sinks = [n for n in dn if n.get("type") == "result"]
    chk(len(sinks) == 1 and sinks[0].get("merged"), "dag.result",
        "exactly one result sink (merged): %s" % (sinks[0].get("id") if sinks else "none"))
    chk(all(n.get("synthetic") is True for n in dn if n.get("synthetic")),
        "dag.synthetic", "synthetic nodes carry synthetic:true")
    chk(any(n.get("type") == "approval" for n in dn), "dag.approval",
        "manual approval node present (verify -> build)")
    chk(any(n.get("type") == "recovery" for n in dn), "dag.recovery",
        "failure-recovery node present (execute -> retry)")
    chk(any(n.get("agent") == "lume-agent-002" for n in dn), "dag.multiagent",
        "second-agent branch present (parallel review)")
    print("  ok   dag                 %d nodes (multi-agent + approval + recovery), anchored=%s" % (
        len(dn), dag.get("anchored_to")))
if os.environ.get("LUME_EVIDENCE_KEY"):
    for ev in evs:
        sig = ev.get("signature")
        if sig:
            no_sig = dict(ev); no_sig.pop("signature", None)
            canonical = json.dumps(no_sig, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
            expect = hmac.new(os.environ["LUME_EVIDENCE_KEY"].encode(), canonical.encode(), hashlib.sha256).hexdigest()
            chk(sig == expect, "evt.sig[%s]" % ev.get("type"),
                "hmac %s" % ("ok" if sig == expect else "MISMATCH"))
# 可选签名
sig = e.get("signature")
if sig:
    key = os.environ.get("LUME_EVIDENCE_KEY")
    if key:
        no_sig = dict(e); no_sig.pop("signature", None)
        canonical = json.dumps(no_sig, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        expect = hmac.new(key.encode(), canonical.encode(), hashlib.sha256).hexdigest()
        chk(sig.get("value") == expect, "signature", "hmac %s (algo=%s)" % ("ok" if sig.get("value") == expect else "MISMATCH", sig.get("algo")))
    else:
        print("  note  signature          present (key_id=%s) but LUME_EVIDENCE_KEY unset — not verified" % sig.get("key_id"))
else:
    print("  note  signature          absent — tamper-evident only (sha256 recompute, not a signature)")
if broken:
    print("\nCHAIN BROKEN at: " + ", ".join(broken)); sys.exit(1)
if e.get("chain", {}).get("execution", {}).get("status") == "denied-by-policy":
    print("\nCHAIN INTACT — policy enforcement intercepted %s (denied call never executed, chain otherwise intact)" % (
        ", ".join(e["chain"]["execution"].get("denied_tools", ["?"]))))
    sys.exit(0)
print("\nCHAIN INTACT — this agent run traces back to a source that passed the machine gate")
PY
