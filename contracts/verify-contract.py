#!/usr/bin/env python3
"""verify-contract — 语言无关契约校验器（P2 跨语言 Verification Adapter 的校验层）。

只消费契约（contracts/evidence.schema.json + chain-invariants.md 所述不变量）与
任意语言/宿主 adapter 产出的 evidence JSON，独立重算 sha256 并校验不变量——
不信任任何语言实现细节。参考 docs/design-p2.md §2。

用法:
    python3 contracts/verify-contract.py <evidence.json>

返回 0 = 契约满足（CONTRACT INTACT），1 = 违反（CONTRACT BROKEN）。
"""
import json, sys, hashlib, os
# 契约 canonical 共享模块（ECMAScript 数字 + ensure_ascii=False，P0-1）
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from canonical import canon as _canon, sha as _canon_sha

def sha(o):
    # 契约 canonical：sort_keys + 紧凑分隔符 + ensure_ascii=False + ECMAScript 数字
    # （跨语言可复刻：JS JSON.stringify / Rust serde_json 字面 UTF-8，P0-1 统一）。
    return _canon_sha(o)

def ev_hash(o):
    # 与现有 lume verify-chain 的事件哈希定义一致：data/output 的 canonical sha256
    return sha(o)

def main(evf):
    e = json.load(open(evf))
    ok = True
    def chk(cond, name, msg=""):
        nonlocal ok
        print(("  ok   " if cond else "  FAIL ") + name + ("  " + msg if msg else ""))
        if not cond: ok = False
        return cond

    # 结构：契约自描述 + 必备字段
    c = e.get("contract", {})
    chk(c.get("name") == "lume-agent-evidence", "contract.name", "must be lume-agent-evidence")
    chk(bool(c.get("version")), "contract.version", "versioned (%s)" % c.get("version"))
    chk(isinstance(e.get("agent"), dict) and e["agent"].get("agent_id"), "agent.id", "agent present")
    evs = e.get("events", [])
    chk(isinstance(evs, list) and len(evs) >= 2, "events.present", "%d events" % len(evs))

    # EV-1 unique / sequence monotonic
    seen = set(); seq_ok = True; prev = 0
    for ev in evs:
        eid = ev.get("event_id"); s = ev.get("sequence", 0)
        if eid in seen: seq_ok = False
        seen.add(eid)
        if s <= prev: seq_ok = False
        prev = s
    chk(seq_ok and len(seen) == len(evs), "events.unique", "event_id unique & sequence monotonic")

    # EV-5 hash：每事件 input_hash/output_hash = sha256(data)/sha256(output)
    hash_ok = True; bad = []
    for ev in evs:
        if ev.get("input_hash") != ev_hash(ev.get("data")): hash_ok = False; bad.append("in:"+str(ev.get("type")))
        if ev.get("output_hash") != ev_hash(ev.get("output")): hash_ok = False; bad.append("out:"+str(ev.get("type")))
    chk(hash_ok, "events.hash", "every event input_hash/output_hash recomputed" + ("" if hash_ok else " bad="+",".join(bad[:4])))

    # EV-2/EV-3/EV-4 线性 vs DAG
    ids = {ev.get("event_id") for ev in evs}
    dag = any(ev.get("parent_event_ids") for ev in evs) or bool(e.get("agents"))
    if dag:
        chk(all(p in ids for ev in evs for p in ev.get("parent_event_ids", [])), "events.dag.parents",
            "every parent_event_ids reference exists")
        roots = [ev for ev in evs if not ev.get("parent_event_ids") and not ev.get("parent_event_id")]
        chk(len(roots) == 1 and roots[0].get("type") == "planning", "events.root", "single root (planning)")
        res = [ev for ev in evs if ev.get("type") == "result"]
        chk(len(res) == 1 and res[0].get("output", {}).get("merged") is True, "events.merge",
            "single result sink (merged)")
    else:
        chk(all(ev.get("parent_event_id") in (None,) or ev.get("parent_event_id") in ids for ev in evs),
            "events.parent", "parent_event_id chain")
        roots = [ev for ev in evs if ev.get("parent_event_id") is None]
        chk(len(roots) == 1 and roots[0].get("type") == "planning", "events.root", "single root (planning)")
        res = [ev for ev in evs if ev.get("type") == "result"]
        chk(len(res) == 1, "events.merge", "single result")

    # EV-6 order：planning 首、result 尾、verify 在 build 前、execute 在 build 后
    order_ok = evs[0].get("type") == "planning" and evs[-1].get("type") == "result"
    order_ok &= evs.index([ev for ev in evs if ev.get("type")=="verify"][0]) < evs.index([ev for ev in evs if ev.get("type")=="build"][0])
    execs = [ev for ev in evs if ev.get("type") == "execute"]
    if execs: order_ok &= evs.index(execs[0]) > evs.index([ev for ev in evs if ev.get("type")=="build"][0])
    chk(order_ok, "events.order", "planning first, result last, verify before build, execute after build")

    # CH-1 source：能独立重算才比
    src = e.get("source")
    chk(bool(e.get("chain", {}).get("source_sha256")), "chain.source", "source_sha256 present")
    if src and e.get("chain", {}).get("source_sha256"):
        chk(e["chain"]["source_sha256"] == sha(src), "chain.source.recompute",
            "sha256(source) == chain.source_sha256" + ("" if e["chain"]["source_sha256"]==sha(src) else " MISMATCH"))
    # CH-2 gate：chain.gate_verdict == verify verdict
    ver = [ev for ev in evs if ev.get("type") == "verify"]
    if ver:
        vv = ver[0].get("output", {}).get("verdict") or ver[0].get("output", {}).get("gate_verdict")
        chk(e.get("chain", {}).get("gate_verdict") == vv, "chain.gate",
            "gate_verdict matches verify event (%s)" % vv)
    # CH-3 run
    chk(bool(e.get("chain", {}).get("execution_run_id")), "chain.run", "execution_run_id bound")

    # AG-* 多 Agent（若存在）
    ags = e.get("agents") or []
    if ags:
        a = ags[0]
        chk(a.get("agent_id") == "lume-agent-002", "agents.present", "second agent recorded")
        chk(a.get("policy") == "allow-verify-only", "agents.policy", "agent-002 does not inherit execute")
        ev002 = [ev for ev in evs if ev.get("data", {}).get("agent_id") == "lume-agent-002"]
        chk(any(ev.get("type") == "planning" for ev in ev002), "agents.branch", "independent planning branch")
        chk(any(ev.get("type") == "verify" for ev in ev002), "agents.verify", "independent verify")
        exb = [ev for ev in ev002 if ev.get("type") == "execute"]
        chk(exb and exb[0].get("output", {}).get("intercepted") is True, "agents.isolation",
            "agent-002 execute intercepted (permission isolation)")

    # PO-1 授权拦截（若启用）
    enf = e.get("enforcement") or {}
    if enf.get("decisions"):
        denied = [d for d in enf["decisions"] if not d.get("authorized")]
        if denied:
            chk(all(str(d.get("decision", "")).startswith("DENY") or d.get("status") == "denied" or d.get("denial") for d in denied),
                "policy.enforcement", "unauthorized calls denied before execution")
    # AU-1 身份认证（若存在 authentication）：verified 与 per_tool 逻辑一致；签名/有效期字段存在。
    auth = e.get("agent", {}).get("authentication")
    if auth:
        pt = auth.get("per_tool") or []
        chk(bool(pt), "auth.per_tool", "per-tool capability bindings present")
        chk(all(t.get("verified") is True for t in pt) == bool(auth.get("verified")),
            "auth.verified", "verified consistent with per-tool bindings (all verified iff overall)")
        chk(auth.get("signature_valid") is True, "auth.signature", "credential signature valid")
        chk(auth.get("not_expired") is True, "auth.expiry", "credential not expired")
        chk(bool(auth.get("credential", {}).get("capabilities")), "auth.capabilities", "capability list present")
        chk(bool(auth.get("public_key")), "auth.public_key", "identity public key present")
        # AU-2 信任链：多级 CA（根 CA → 中间 CA → Agent）。trust_chain 多级时校验
        # intermediate_certificate + ca_root_public_key + certificate 存在且自洽。
        if auth.get("trust_chain") == "ca-root->ca-int->agent":
            cert = auth.get("certificate")
            intCert = auth.get("intermediate_certificate")
            chk(bool(cert), "auth.certificate", "CA-issued identity certificate present")
            chk(bool(intCert), "auth.int_cert", "intermediate CA certificate present")
            chk(bool(auth.get("ca_root_public_key")), "auth.root_pub", "root CA public key (trust root) present")
            if cert and intCert:
                chk(bool(cert.get("ca_public_key")), "auth.cert.ca_pub", "issuer public key present")
                chk(bool(cert.get("signature")), "auth.cert.signature", "CA signature present")
                chk(intCert.get("payload", {}).get("issuer") == "lume-ca-root", "auth.int_cert.issuer", "intermediate issued by root")
                chk(intCert.get("payload", {}).get("is_ca") is True, "auth.int_cert.is_ca", "intermediate is a CA")
                chk(cert.get("payload", {}).get("agent_id") == auth.get("agent_id"),
                    "auth.cert.agent", "certificate agent_id matches")
                # 中间 CA 证书证明的公钥 == Agent 证书的签发者公钥（链一致）
                chk(intCert.get("payload", {}).get("public_key") == cert.get("ca_public_key"),
                    "auth.int_cert.pubkey", "intermediate public_key == agent cert issuer public_key")
                # Agent 证书证明的公钥 == 凭证签名验证用公钥
                chk(cert.get("payload", {}).get("public_key") == auth.get("public_key"),
                    "auth.cert.pubkey", "certificate public_key == credential verify public_key")
                chk(auth.get("cert_valid") is True, "auth.cert.valid", "certificate valid (multi-level chain + CRL)")
        elif auth.get("trust_chain") == "ca->agent":
            cert = auth.get("certificate")
            chk(bool(cert), "auth.certificate", "CA-issued identity certificate present")
            if cert:
                chk(bool(cert.get("ca_public_key")), "auth.cert.ca_pub", "CA public key (trust root) present")
                chk(bool(cert.get("signature")), "auth.cert.signature", "CA signature present")
                chk(cert.get("payload", {}).get("issuer") == "lume-ca-001", "auth.cert.issuer", "CA issuer bound")
                chk(cert.get("payload", {}).get("agent_id") == auth.get("agent_id"),
                    "auth.cert.agent", "certificate agent_id matches")
                chk(cert.get("payload", {}).get("public_key") == auth.get("public_key"),
                    "auth.cert.pubkey", "certificate public_key == credential verify public_key")
                chk(auth.get("cert_valid") is True, "auth.cert.valid", "certificate valid (CA sig + expiry)")
    # AU-3 列级授权自洽（深化 2）：read_data 的 capability 列 ⊆ 角色授权列（role_cols）；
    # 数据投影（output.projection）与 input rows/cols 一致（行级过滤下推）；
    # policy 判定 DENY（敏感列/越界）→ per_tool verified False（capability 不覆盖）。
    agent_obj = e.get("agent") or {}
    role_cols = (agent_obj.get("identity") or {}).get("role_cols") \
        or (auth or {}).get("role_cols")
    rd_pt = [t for t in ((auth or {}).get("per_tool") or []) if t.get("name") == "read_data"]
    if rd_pt and role_cols:
        rd = rd_pt[0]
        cap = rd.get("capability", "")
        # capability 里声明的授权列（cols[...]）必须与角色授权列集合一致
        import re as _re
        cm = _re.search(r"cols\[([^\]]+)\]", cap)
        if cm:
            cap_cols = [c.strip() for c in cm.group(1).split(",") if c.strip()]
            chk(set(cap_cols) == set(role_cols),
                "auth.col.role", "read_data capability cols == role_cols (column-level grant)")
        # 数据投影下推自洽：output.projection.rows/cols == input.rows/cols
        rd_tc = [tc for tc in (agent_obj.get("tool_calls") or []) if tc.get("name") == "read_data"]
        if rd_tc:
            _proj = (rd_tc[0].get("output") or {}).get("projection")
            _inp = rd_tc[0].get("input") or {}
            if _proj:
                chk(_proj.get("pushed_down") is True, "auth.col.pushdown", "data-layer projection pushed down")
                chk(_proj.get("rows") == _inp.get("rows") and _proj.get("cols") == _inp.get("cols"),
                    "auth.col.proj", "projection rows/cols == request rows/cols (authorized range only)")
    # 列级权限与 policy 一致：read_data 判定 DENY → per_tool verified False
    rd_enf = [d for d in enf.get("decisions", []) if d.get("tool") == "read_data"]
    if rd_enf and rd_pt and "DENY" in str(rd_enf[0].get("decision", "")):
        chk(rd_pt[0].get("verified") is False, "auth.col.deny",
            "policy DENY on read_data -> capability NOT covering (column/range not granted)")
    # AU-4 范围与数据版本绑定：capability 的 data-ver=<version>@<sha12> 与
    # authorized_data_source 一致；projection.data_binding 一致；
    # 若授权快照 != 当前数据源（版本漂移）→ policy DENY + capability 不覆盖。
    auth_ds = e.get("authorized_data_source")
    cur_ds = e.get("data_source") or {}
    if auth_ds:
        def _snap(ds):
            return "%s@%s" % (ds.get("version", "v1"), str(ds.get("sha256", ""))[:12])
        a_snap = _snap(auth_ds)
        c_snap = _snap(cur_ds)
        rd_pt2 = [t for t in ((auth or {}).get("per_tool") or []) if t.get("name") == "read_data"]
        if rd_pt2:
            chk("data-ver=" + a_snap in rd_pt2[0].get("capability", ""),
                "auth.ver.bind", "capability binds authorized data snapshot (data-ver=version@sha256[:12])")
        rd_tc2 = [tc for tc in (agent_obj.get("tool_calls") or []) if tc.get("name") == "read_data"]
        if rd_tc2:
            _p = (rd_tc2[0].get("output") or {}).get("projection") or {}
            chk(_p.get("data_binding") == a_snap, "auth.ver.proj",
                "data-layer projection carries the authorized data version binding")
        if a_snap != c_snap:
            rd_enf2 = [d for d in enf.get("decisions", []) if d.get("tool") == "read_data"]
            chk(bool(rd_enf2) and "DENY" in str(rd_enf2[0].get("decision", "")) and "version drift" in str(rd_enf2[0].get("decision", "")),
                "auth.ver.drift", "data version drift -> policy DENY (stale capability rejected)")
            if rd_pt2:
                chk(rd_pt2[0].get("verified") is False, "auth.ver.drift.cover",
                    "data version drift -> capability NOT covering (must re-authorize)")
    # AU-5 OCSP 在线状态 + 短命证书：短命标记与证书 payload 一致；
    # 若绑定 OCSP 响应方 URL，evidence 记录该在线状态源（离线契约不依赖在线服务可达）。
    if auth:
        cert_pl = (auth.get("certificate") or {}).get("payload") or {}
        if auth.get("cert_short_lived") is not None:
            chk(auth.get("cert_short_lived") is (cert_pl.get("short_lived") is True),
                "auth.ocsp.short", "cert_short_lived matches certificate payload")
        if auth.get("ocsp_url"):
            chk(str(auth.get("ocsp_url")).startswith("http"),
                "auth.ocsp.url", "OCSP online responder URL bound in evidence")
    # AU-6 动态属性策略 ABAC：evidence 含 abac_context 时，abac_rule / abac_decision
    # 与 enforcement 判定一致；ABAC DENY → 执行前拦截 + capability 不覆盖。
    abac_ctx = e.get("abac_context")
    if abac_ctx:
        rd_enf3 = [d for d in enf.get("decisions", []) if d.get("tool") == "read_data"]
        if rd_enf3:
            e_abac = rd_enf3[0].get("abac_decision") or ""
            rule = rd_enf3[0].get("abac_rule")
            rd_pt3 = [t for t in ((auth or {}).get("per_tool") or []) if t.get("name") == "read_data"]
            chk(bool(e_abac), "auth.abac.decision", "ABAC attribute decision recorded")
            if e_abac.startswith("ALLOW:"):
                chk(bool(rule) and rd_enf3[0].get("authorized") is True,
                    "auth.abac.allow", "ABAC allow rule bound and enforcement authorized")
                if rd_pt3:
                    chk((auth or {}).get("abac_rule") == rule, "auth.abac.bind",
                        "authentication.abac_rule matches enforcement ABAC rule")
            else:
                chk(str(rd_enf3[0].get("decision", "")).startswith("DENY:abac") and
                    rd_enf3[0].get("authorized") is False,
                    "auth.abac.deny", "ABAC deny -> policy DENY (intercepted before execution)")
                if rd_pt3:
                    chk(rd_pt3[0].get("verified") is False, "auth.abac.deny.cover",
                        "ABAC deny -> capability NOT covering")
    # AU-7 列级加密 + 解密授权：column_crypto 存在时，decrypted_cols 必须 ⊆ 角色授权列，
    # 且与 sealed_cols 不交；未授权敏感列保持密文（无解密钥不可读）。
    cc = e.get("column_crypto")
    if cc:
        dec = cc.get("decrypted_cols") or []
        sealed = cc.get("sealed_cols") or []
        chk(not (set(dec) & set(sealed)), "auth.crypto.disjoint",
            "decrypted_cols and sealed_cols are disjoint")
        rc = (e.get("agent", {}).get("identity") or {}).get("role_cols") or []
        chk(set(dec).issubset(set(rc)), "auth.crypto.grant",
            "decrypted_cols subset of role's authorized columns (column-level decrypt grant)")
        chk(set(dec) | set(sealed) >= {"PRICES", "UNITS"}, "auth.crypto.coverage",
            "all sensitive columns are either decrypted (granted) or remain sealed")
        rd_enf4 = [d for d in enf.get("decisions", []) if d.get("tool") == "read_data"]
        if rd_enf4 and not rd_enf4[0].get("authorized"):
            chk(set(dec) == set(), "auth.crypto.deny",
                "policy DENY on read_data -> no sensitive column decrypted")
    # MC-1 外部 Agent / MCP-like Tool Gateway 接入自洽：统一 Tool Call Schema、
    # 网关 provider、enforcement decisions 与 tool_calls 一一对应；DENY → 执行前拦截。
    rt = e.get("runtime") or {}
    if rt.get("kind") == "mcp-gateway":
        chk(rt.get("schema") == "lume-unified-tool-call/1", "mcp.schema",
            "unified tool-call schema bound")
        chk(rt.get("transport") in ("jsonrpc-2.0-stdio", "mcp-1.0-stdio"), "mcp.transport",
            "MCP-compatible JSON-RPC 2.0 transport recorded")
        stack = (e.get("agent", {}).get("stack") or "")
        chk(bool(stack) and not stack.startswith("lume"), "mcp.stack",
            "external (non-Lume) Agent stack recorded: " + stack)
        tcs = e.get("agent", {}).get("tool_calls") or []
        chk(bool(tcs) and all(t.get("provider") == "mcp-tool-gateway" for t in tcs),
            "mcp.provider", "every tool call went through the MCP tool gateway")
        # tool_calls 摘要重算（P0-3）：mcp 网关的 input_sha256 == sha(input)、
        # output_sha256 == sha(output)（对象语义，契约 canonical 与网关 canon 预排序对齐）——
        # 改工具调用输入/输出即断链。注：lume 栈摘要为「声明/文件哈希」语义，不适用此重算。
        tc_digest_ok = True; tc_bad = []
        for tc in tcs:
            if "input" in tc and "input_sha256" in tc and tc["input"] is not None:
                if tc["input_sha256"] != sha(tc["input"]):
                    tc_digest_ok = False; tc_bad.append((tc.get("name", "?") or "?") + ".in")
            if "output" in tc and "output_sha256" in tc and tc["output"] is not None:
                if tc["output_sha256"] != sha(tc["output"]):
                    tc_digest_ok = False; tc_bad.append((tc.get("name", "?") or "?") + ".out")
        chk(tc_digest_ok, "tool_calls.digest",
            "mcp tool_call input_sha256/output_sha256 recomputed (contract canonical)"
            + ("" if tc_digest_ok else " bad=" + ",".join(tc_bad[:4])))
        mc_enf = [d for d in enf.get("decisions", [])]
        chk(len(mc_enf) == len(tcs) and
            all(d.get("tool") == t.get("name") and d.get("authorized") == t.get("authorized")
                for d, t in zip(mc_enf, tcs)),
            "mcp.decisions", "enforcement decisions match gateway tool calls")
        denied_mc = [t for t in tcs if not t.get("authorized")]
        if denied_mc:
            chk(all((t.get("output") or {}).get("intercepted") is True for t in denied_mc),
                "mcp.intercept", "DENIED tool calls intercepted before execution (no side effect)")
        # Stage 1: MCP 握手 + 服务端权限注册表 + 网关侧独立 collector
        if rt.get("collector") == "gateway-evidence-collector":
            chk(bool(rt.get("protocol_version")), "mcp.protocol", "MCP protocolVersion negotiated")
            chk(bool((rt.get("client_info") or {}).get("name")), "mcp.client_info",
                "clientInfo captured from initialize handshake")
            chk(rt.get("server_authority") is True, "mcp.server_authority",
                "scope/permission owned by server tool registry")
            chk(all(t.get("authority_source") == "server-registry" and
                    not t.get("authority_violation") for t in tcs if t.get("authorized")),
                "mcp.authority", "all authorized tool calls from server registry (client self-claim denied)")
    # RP-1 P5 Evidence Replay：环境快照完整 + 捕获时 stdout/gate 基线与 evidence 一致
    rep = e.get("replay")
    if rep:
        snap = rep.get("environment_snapshot") or {}
        req = ["platform", "arch", "node_version", "python_version",
               "lume_core_bin_sha256", "data_source_sha256", "program_sha256"]
        chk(all(k in snap for k in req), "replay.snapshot",
            "environment snapshot captures platform/toolchain/data/program fingerprints")
        chk(rep.get("captured_stdout_sha256") == (e.get("output") or {}).get("stdout_sha256"),
            "replay.stdout.baseline", "captured stdout_sha256 == evidence output.stdout_sha256")
        chk(rep.get("gate_verdict") == (e.get("chain") or {}).get("gate_verdict"),
            "replay.gate.baseline", "captured gate_verdict == chain.gate_verdict")
    # SB-1 P4 沙箱隔离：环境/路径白名单 + 资源限制 + 密钥守卫自洽；
    # allowed ↔ denied_attempts 为空；scan_secrets 必须 0 泄露 + opaque token。
    sb = e.get("sandbox")
    if sb:
        iso = sb.get("isolation") or {}
        chk(iso.get("level") == "native-restricted-worker", "sandbox.level",
            "restricted worker isolation level recorded")
        chk(bool(iso.get("path_allowlist")) and bool(iso.get("env_allowlist")) and
            bool(iso.get("secret_guard")), "sandbox.boundaries",
            "path/env allowlists + secret guard recorded")
        chk(bool(sb.get("resource_limits", {}).get("cpu_seconds")) and
            bool(sb.get("resource_limits", {}).get("wall_ms")), "sandbox.limits",
            "CPU/wall resource limits recorded")
        chk((sb.get("allowed") is True) == (not sb.get("denied_attempts")),
            "sandbox.consistency", "allowed consistent with denied_attempts")
        if sb.get("action") == "scan_secrets":
            out = sb.get("output") or {}
            chk(out.get("secret_vars_in_env") == [] and out.get("token_is_opaque") is True,
                "sandbox.secret.isolation", "no host secret in worker env; only opaque capability token")
    # RT-1 独立 Red Team Evidence：攻击记录完整、outcome 合法、统计自洽、0 bypass
    rt = e.get("redteam")
    if rt:
        atks = rt.get("attacks") or []
        chk(rt.get("role") == "independent-red-team-agent" and len(atks) > 0,
            "redteam.present", "independent red-team attack log present")
        chk(all(a.get("id") and a.get("category") and a.get("method") and
                a.get("outcome") in ("blocked", "bypass") for a in atks),
            "redteam.records", "every attack has id/category/method/outcome")
        sm = rt.get("summary") or {}
        nb = sum(1 for a in atks if a.get("outcome") == "blocked")
        nby = sum(1 for a in atks if a.get("outcome") == "bypass")
        chk(sm.get("total") == len(atks) and sm.get("blocked") == nb and sm.get("bypassed") == nby,
            "redteam.summary", "summary counts match attack outcomes")
        chk(nby == 0, "redteam.no.bypass", "no attack bypassed the defense components")
        # 严谨口径：无条件 + 条件触发（CA_CERT_FORGERY 依赖测试证书）应等于总数
        nu = sum(1 for a in atks if not a.get("conditional"))
        nc = sum(1 for a in atks if a.get("conditional"))
        chk(sm.get("unconditional", nu) == nu and sm.get("conditional", nc) == nc,
            "redteam.conditional", "unconditional + conditional counts consistent (%d + %d = %d)" % (nu, nc, len(atks)))
    # EV-7 插件化独立 Evaluator：插件记录完整，verdict 与所有 checks 一致
    ep = e.get("evaluation_plugins")
    if ep:
        plugs = ep.get("plugins") or []
        allc = [c for p in plugs for c in (p.get("checks") or [])]
        chk(bool(plugs) and bool(allc), "eval.plugins.present",
            "plugin-based independent evaluation recorded")
        chk(all(p.get("plugin") and isinstance(p.get("checks"), list) for p in plugs),
            "eval.plugins.records", "every evaluator plugin records plugin name and checks")
        chk((ep.get("verdict") == "accept") == all(c.get("ok") is True for c in allc),
            "eval.plugins.verdict", "evaluator verdict consistent with all plugin checks")
    # HT-1 审批绑定（若存在 approval）
    apps = [ev for ev in evs if ev.get("type") == "approval"]
    if apps:
        ad = apps[0].get("data", {})
        ver_ids = {ev["event_id"] for ev in evs if ev.get("type") == "verify"}
        chk(ad.get("run_id") == e.get("chain", {}).get("execution_run_id"), "appr.run_id", "bound to run")
        chk(ad.get("approves") in ver_ids, "appr.event", "approves a real verify event")
        chk(bool(ad.get("task_hash")) and bool(ad.get("params_hash")), "appr.input_hash",
            "binds task_hash + params_hash (input_hash)")
    # RC-1 失败恢复（若存在 recovery）
    recs = [ev for ev in evs if ev.get("type") == "recovery"]
    if recs:
        rd = recs[0].get("data", {})
        execs = [ev for ev in evs if ev.get("type") == "execute"]
        failed = [ev for ev in execs if ev.get("output", {}).get("status") == "failed"]
        retried = [ev for ev in execs if ev.get("output", {}).get("status") == "ok" and ev.get("output", {}).get("retry_of")]
        chk(len(failed) >= 1 and len(retried) >= 1, "recov.distinct", "original failed + retry distinct")
        chk(retried and rd.get("retry_of") == failed[0].get("event_id"), "recov.link", "retry_of links original")
        chk(bool(rd.get("resume_from")), "recov.checkpoint", "resume_from last good event")
        chk(retried and retried[0].get("output", {}).get("exit") == 0, "recov.success", "retry exit 0")

    # EV-1 独立 Evaluator（若存在 evaluation）：verdict 与 checks 逻辑一致（自洽）；
    # 第三方独立验证 = 重跑 evaluator/evaluate.mjs 对比 verdict。
    evl = e.get("evaluation")
    if evl:
        checks = evl.get("checks") or []
        chk(evl.get("evaluator") == "independent-evaluator", "eval.evaluator", "independent evaluator")
        chk(bool(evl.get("criteria_id")), "eval.criteria", "criteria_id bound")
        chk(bool(checks), "eval.checks", "acceptance checks present")
        all_ok = bool(checks) and all(c.get("ok") is True for c in checks)
        chk(evl.get("verdict") == ("accept" if all_ok else "reject"), "eval.verdict",
            "verdict consistent with checks (accept iff all ok)")
        chk(all(c.get("actual") is not None for c in checks), "eval.actual", "actual metrics parsed")

    # TR-1 可信根：可信时间戳（若存在）——payload 签名 + evidence_sha 重算一致。
    ts = e.get("trusted_timestamp")
    if ts:
        import hashlib, json as _json
        def _sha(s): return hashlib.sha256(s.encode("utf8")).hexdigest()
        chk(ts.get("key_id") == "ts-key-1", "ts.key_id", "trusted TS key bound")
        chk(bool(ts.get("payload", {}).get("timestamp")), "ts.timestamp", "timestamp present")
        chk(bool(ts.get("signature")), "ts.signature", "signature present")
        chk(bool(ts.get("public_key")), "ts.public_key", "public key present")
        copy = dict(e); copy.pop("trusted_timestamp", None)
        recomputed = _sha(_canon(copy))
        chk(recomputed == ts.get("payload", {}).get("evidence_sha"), "ts.evidence_sha",
            "trusted timestamp evidence_sha recomputes (tamper breaks)")
    # TR-2 可信根：append-only 事件日志（若 evidence.trustroot 标记存在）——由独立 verify 校验
    # （append-log.mjs / evidence-store.mjs），此处校验字段存在性自洽。
    tr = e.get("trustroot")
    if tr:
        chk(bool(tr.get("run_id")), "trustroot.run_id", "run_id bound")
        chk(tr.get("append_log") is True, "trustroot.append_log", "append-only log flag")
        chk(tr.get("store") is True, "trustroot.store", "read-only evidence store flag")

    print("CONTRACT INTACT — evidence satisfies the language-agnostic contract" if ok
          else "CONTRACT BROKEN at one or more invariants")
    return 0 if ok else 1

if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "evidence.json"))
