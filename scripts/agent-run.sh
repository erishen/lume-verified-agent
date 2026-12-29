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
# 列级加密模式（LUME_COL_ENCRYPT=1）：敏感列 PRICES/UNITS 加密为 AES-256-GCM 密文列，
# 列密钥只在 col-crypto.mjs 密钥守卫进程读取（store/col-keys，chmod 600）。
if [ "${LUME_COL_ENCRYPT:-0}" = "1" ]; then
  python3 - "$HERE/data/sample.lume" "$HERE/build/plain-cols.json" <<'PY'
import re, json, sys
s = open(sys.argv[1], encoding="utf-8").read()
cols = {}
for m in re.finditer(r'export let (\w+):\s*(string\[\]|float\[\]|int\[\])\s*=\s*\[([^\]]*)\]', s):
    name, typ, body = m.group(1), m.group(2), m.group(3)
    vals = [x.strip().strip('"') for x in body.split(",") if x.strip()]
    cols[name] = [float(v) if typ == "float[]" else (int(v) if typ == "int[]" else v) for v in vals]
json.dump(cols, open(sys.argv[2], "w", encoding="utf-8"), ensure_ascii=False, indent=2)
PY
  node "$HERE/auth/col-crypto.mjs" keygen >/dev/null
  node "$HERE/auth/col-crypto.mjs" seal "$HERE/build/plain-cols.json" -o "$HERE/build/sealed/sample.json" >/dev/null
fi
python3 - "$HERE/build/agent-plan.json" "$TASK" "$CODEGEN" "$MODEL" <<'PY'
import json, sys, time, socket, hashlib, os, re
out, task, prog, model = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
def sha_file(p):
    with open(p, "rb") as f: return hashlib.sha256(f.read()).hexdigest()
def sha_json(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True).encode()).hexdigest()
rel = os.path.relpath(prog, os.path.dirname(os.path.dirname(prog)))
# 外部数据源（评审 GitHub #2）：DATA_SOURCE_JSON 时用 manifest 版本指纹（path/version/sha256/schema/rows），
# 否则回退 data/sample.lume（固定样例）。
ds_env = os.environ.get("DATA_SOURCE_JSON")
if ds_env:
    data_source = json.loads(ds_env)
else:
    # 数据行数：读 data/sample.lume 的 PRODUCTS 平行数组长度（三后端一致的源）
    _src = open(os.path.join(os.path.dirname(os.path.dirname(prog)), "data", "sample.lume")).read()
    _m = re.search(r'PRODUCTS: string\[\] = \[([^\]]*)\]', _src)
    _rows = len(_m.group(1).split(",")) if _m else 0
    data_source = {"path": "data/sample.lume", "version": "v1",
                   "sha256": sha_file(os.path.join(os.path.dirname(os.path.dirname(prog)), "data", "sample.lume")),
                   "rows": _rows}
# 深化 3（范围与数据版本绑定）：capability 绑定签发时的数据快照（authorized_data_source）。
# 正常 == 当前 data_source；LUME_DATA_DRIFT=1 反例模拟「授权后数据源被更新为 v2」——
# 旧快照（v1/旧 sha256）与当前快照（v2/新 sha256）不一致 → 旧授权失效，须重新授权。
def snap(ds):
    return "%s@%s" % (ds.get("version", "v1"), str(ds.get("sha256", ""))[:12])
authorized_data_source = dict(data_source)
if os.environ.get("LUME_DATA_DRIFT") == "1":
    data_source = dict(data_source, version="v2",
                       sha256=hashlib.sha256(("drift:" + snap(authorized_data_source)).encode()).hexdigest())
ds_path = data_source.get("path", "data/sample.lume")
# 数据列（平行数组名）与请求读取范围（capability 细粒度到数据行/列）
data_cols = ["PRODUCTS", "CATEGORIES", "PRICES", "UNITS"]
data_rows = int(data_source.get("rows", 5))
# 反例：LUME_READ_OVERSCOPE=1 → Agent 请求读取超出数据范围的区间（越权，应 DENY）
req_rows = [0, data_rows + 10] if os.environ.get("LUME_READ_OVERSCOPE") == "1" else [0, data_rows]
# 深化 2（列级权限）：角色按敏感度分权——PUBLIC_COLS（所有人可读）与 SENSITIVE_COLS
# （PRICES/UNITS 仅 analyst 可读）。默认角色 analyst（全列）；LUME_AGENT_ROLE=viewer 反例。
role = os.environ.get("LUME_AGENT_ROLE", "analyst")
role_cols = {"analyst": data_cols, "viewer": ["PRODUCTS", "CATEGORIES"]}
allowed_cols = role_cols.get(role, data_cols)
# 请求列：默认请求角色授权列；LUME_READ_SENSITIVE=1 反例（viewer 请求敏感列 PRICES → 越权）
if os.environ.get("LUME_READ_SENSITIVE") == "1":
    req_cols = allowed_cols + ["PRICES"]
else:
    req_cols = list(allowed_cols)
plan = {
    "schema": "lume-agent-plan/2",
    "agent": {
        "agent_id": "lume-agent-001",
        "agent_version": "v1",
        "host": socket.gethostname(),
        "runner": "agent-run.sh",
        "policy": "allow-read-analyze",       # 权限策略：读数据 + 生成/验证/执行分析程序
        "authorized_by": "policy-allow-read-analyze",
        "role": role,                          # 列级权限：角色（analyst/viewer）
        "role_cols": allowed_cols,             # 角色授权列（PUBLIC_COLS + SENSITIVE_COLS 视角色）
    },
    "task": task,
    "model": model,  # 脚本回放 "scripted-replay"；--llm 时 LLM_MODEL（真实模型）
    "planning": [
        {"step": 1, "intent": "interpret user task", "action": task},
        {"step": 2, "intent": "read data source", "action": "import " + ds_path + " parallel arrays"},
        {"step": 3, "intent": "compute descriptive stats", "action": "count/total_units/mean_price"},
        {"step": 4, "intent": "aggregate by category", "action": "two-pass: unique categories + sum"},
        {"step": 5, "intent": "emit report", "action": "print rows/total_units/mean_price + per-category"},
    ],
    # 工具调用：来源认证（provider/version）+ 权限（permission/authorized/scope）
    # + 调用前参数摘要（input_sha256）。调用后摘要（output_sha256）由 run-verified.sh
    # 在执行后计算并写入 evidence（plan 只声明「打算怎么做」）。
    "tool_calls": [
        {"seq": 1, "name": "read_data", "provider": "lume-core", "provider_version": "0.17.4",
         "permission": "read", "authorized": True, "scope": ds_path,
         "input": {"source": ds_path, "rows": req_rows, "cols": req_cols}, "status": "ok"},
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
    "data_source": data_source,
    "authorized_data_source": authorized_data_source,   # capability 绑定的数据快照（版本+指纹）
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

echo "== ②b policy enforcement (execution-time authorization) =="
# Policy Decision → Enforcement：对每个工具调用做「执行前授权」判定，未授权则拦截。
# authorized 不再只是记录元数据，而是由 policy-engine.sh 实际判定；DENY 的调用
# 在工具执行前被拦截（不产生副作用）。execute 只允许运行通过 gate 的程序。
# LUME_UNAUTHORIZED_DEMO=1 演示越权：execute 尝试运行未验证程序 → DENY。
UNAUTH="${LUME_UNAUTHORIZED_DEMO:-0}"
python3 - "$HERE/build/agent-plan.json" "$HERE/build/enforcement.json" "$PROG" "$UNAUTH" "$S" <<'PY'
import json, sys, subprocess, os, time
plan_f, enf_f, prog, demo, S = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
HERE = os.path.dirname(os.path.dirname(plan_f))
plan = json.load(open(plan_f))
policy = plan["agent"].get("policy", "allow-read-analyze")
# 深化 6（动态策略 ABAC）：LUME_ABAC=1 时加载 policies/abac.json 属性策略，
# 按 subject/resource/environment 实时属性决策（默认 deny、deny-overrides）；
# LUME_ABAC_TIME 可注入环境时间（反例：过期时间窗 → DENY）。
abac_on = os.environ.get("LUME_ABAC") == "1"
abac_policy = json.load(open(os.path.join(HERE, "policies", "abac.json"))) if abac_on else None
col_sens = abac_policy.get("columns", {}) if abac_policy else {}
prog_norm = os.path.abspath(prog)
decisions = []
for tc in plan["tool_calls"]:
    tool = tc["name"]; scope = tc.get("scope", "")
    if demo == "1" and tool == "execute":
        scope = "programs/evil.lume"          # 越权：未经验证的程序
        tc["scope"] = scope
    # 判定用绝对路径（execute 须与已验证程序逐字节一致），记录保留原始 scope
    decide_scope = os.path.abspath(os.path.join(os.path.dirname(os.path.dirname(prog)), scope)) \
        if tool == "execute" and not os.path.isabs(scope) else scope
    # 深化：capability 细粒度到数据行/列——read_data 时把请求范围（rows/cols）传给
    # policy-engine 按数据范围实际判定（越界 → DENY）。
    data_range = ""
    data_max_rows = ""
    if tool == "read_data":
        _in = tc.get("input", {})
        _rows = _in.get("rows", []); _cols = _in.get("cols", [])
        if _rows or _cols:
            _r = "rows[%s:%s]" % (_rows[0], _rows[1]) if len(_rows) == 2 else ""
            _c = "cols[%s]" % ",".join(_cols) if _cols else ""
            data_range = ":".join(x for x in [_r, _c] if x)
        data_max_rows = str(plan.get("data_source", {}).get("rows", 5))
    # 深化 2（列级权限）：角色授权列集合（plan.agent.role_cols）传给 policy-engine，
    # 判定「请求列 ⊆ 授权列」——请求未授权列（如 viewer 请求敏感列 PRICES）→ DENY。
    allowed_cols = ",".join(plan.get("agent", {}).get("role_cols", []))
    # 深化 3（范围与数据版本绑定）：授权绑定的数据快照（authorized_data_source）与
    # 当前执行时数据源（data_source）的 version@sha256[:12] 指纹传给 policy-engine；
    # 不一致（数据源更新）→ DENY:data version drift（旧授权失效，须重新授权）。
    def _snap(ds):
        return "%s@%s" % (ds.get("version", "v1"), str(ds.get("sha256", ""))[:12])
    auth_binding = _snap(plan.get("authorized_data_source") or plan.get("data_source", {}))
    current_binding = _snap(plan.get("data_source", {}))
    r = subprocess.run(["bash", os.path.join(S, "policy-engine.sh"), "decide",
                        tool, decide_scope, policy, prog_norm, data_range, data_max_rows, allowed_cols,
                        auth_binding, current_binding],
                       capture_output=True, text=True)
    decision = r.stdout.strip()
    allowed = (decision == "ALLOW")
    # ABAC 动态属性决策（与静态 policy 合并：两者都 ALLOW 才允许执行）
    abac_rule = None
    abac_decision = None
    if abac_on and tool == "read_data":
        _in = tc.get("input", {})
        _cols = _in.get("cols", [])
        now = int(os.environ.get("LUME_ABAC_TIME", str(int(time.time()))))
        ctx = {
            "subject": {"role": plan["agent"].get("role"), "agent_id": plan["agent"].get("agent_id")},
            "resource": {"sensitivity": sorted(set(col_sens.get(c, "UNKNOWN") for c in _cols)),
                         "data_version": plan.get("data_source", {}).get("version"),
                         "rows": _in.get("rows", [])},
            "environment": {"now": now, "task": os.environ.get("LUME_ABAC_TASK", plan.get("task"))},
        }
        abac_ctx_file = os.path.join(os.path.dirname(plan_f), "abac-context.json")
        json.dump(ctx, open(abac_ctx_file, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
        ar = subprocess.run(["node", os.path.join(HERE, "auth", "abac.mjs"),
                             "decide", abac_ctx_file], capture_output=True, text=True)
        abac_decision = ar.stdout.strip()
        if not abac_decision.startswith("ALLOW:"):
            decision = abac_decision
            allowed = False
        else:
            abac_rule = abac_decision.split(":", 1)[1]
    decisions.append({"seq": tc["seq"], "tool": tool, "scope": scope,
                      "decision": decision, "authorized": allowed,
                      "data_range": data_range or None, "allowed_cols": allowed_cols or None,
                      "data_binding": auth_binding, "current_binding": current_binding,
                      "abac_rule": abac_rule, "abac_decision": abac_decision})
    tc["authorized"] = allowed
    if not allowed:
        tc["denial"] = {"reason": decision.split(":", 1)[1] if ":" in decision else decision,
                        "enforced": True}
enf = {"schema": "lume-agent-enforcement/1", "policy": policy,
       "verified_program": prog_norm, "decisions": decisions}
json.dump(enf, open(enf_f, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
json.dump(plan, open(plan_f, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
for d in decisions:
    flag = "ALLOW" if d["authorized"] else "DENY"
    print("  policy  %-18s %-42s -> %s" % (d["tool"], d["scope"][:42], flag))
denied = [d for d in decisions if not d["authorized"]]
print("  enforcement:", "all allowed" if not denied else
      "%d denied (will be intercepted before execution): %s" % (
          len(denied), ", ".join("%s(%s)" % (d["tool"], d["decision"].split(":", 1)[-1][:40]) for d in denied)))
PY

echo "== ②c sandbox isolation (P4: restricted worker + secret guard) =="
if [ "${LUME_SANDBOX:-0}" = "1" ]; then
  SB_DENY="${LUME_SANDBOX_DENY:-}"
  if [ "$SB_DENY" = "path" ]; then
    SB_REQ='{"tool":"read_data","action":"read","path":"../../../../etc/passwd"}'
  elif [ "$SB_DENY" = "secret" ]; then
    SB_REQ='{"tool":"inspect_env","action":"scan_secrets"}'
  elif [ "$SB_DENY" = "resource" ]; then
    SB_REQ='{"tool":"compute","action":"cpu_loop"}'
  else
    SB_REQ='{"tool":"read_data","action":"read","path":"data/sample.lume"}'
  fi
  printf '%s\n' "$SB_REQ" > "$HERE/build/sandbox-request.json"
  node "$HERE/sandbox/sandbox-worker.mjs" --request "$HERE/build/sandbox-request.json" \
    -o "$HERE/build/sandbox-result.json" >/dev/null 2>&1 || true
fi

echo "== ③ build (manifest) =="
bash "$S/build-manifest.sh" "$PROG" || exit 1

echo "== ③.5 agent identity authentication (credential + capability binding) =="
# 身份认证：用身份私钥签发**短期执行凭证**（capability=permission:scope），逐工具验证。
# LUME_AUTH_TTL 可调凭证有效期（默认 300s）；-1 用于反例（过期）。
node "$HERE/auth/agent-auth-bind.mjs" --ttl "${LUME_AUTH_TTL:-300}" \
  >/dev/null 2>&1 || { echo "WARN: agent auth binding failed (LUME_AUTH_TTL=${LUME_AUTH_TTL:-300})"; }
# 列级解密授权：从已验证的 read_data capability 派生列级解密钥授予，
# 只对授权列解密（未授权敏感列保持 AES-256-GCM 密文），写 build/col-unwrapped.json。
if [ "${LUME_COL_ENCRYPT:-0}" = "1" ]; then
  node "$HERE/auth/col-crypto.mjs" grant "$HERE/build/auth-binding.json" -o "$HERE/build/col-grant.json" >/dev/null
  node "$HERE/auth/col-crypto.mjs" unwrap "$HERE/build/sealed/sample.json" \
    --grant "$HERE/build/col-grant.json" > "$HERE/build/col-unwrapped.json"
fi

echo "== ④ run (evidence) =="
bash "$S/run-verified.sh" "$PROG" || exit 1

echo "== ⑤ verify-chain =="
bash "$S/verify-chain.sh" "$PROG" || { echo "ABORT: chain broken"; exit 1; }

echo
echo "== Agent demo complete: planning -> codegen -> verify -> build -> run -> evidence -> CHAIN INTACT =="
