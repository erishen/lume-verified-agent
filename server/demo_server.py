#!/usr/bin/env python3
"""demo_server.py — 可交互端到端演示的 Web 后端（零依赖，Python stdlib）。

让用户在浏览器里输入一个数据分析任务，实时观察 Agent 全链路：
planning → tool_calls → codegen → verify → build → execute → evidence，
最后查看 Evidence JSON。

用法:
    python3 server/demo_server.py [--port 8787] [--llm]

复用 scripts/agent-run.sh（TASK 注入用户任务），SSE 语义通过轮询
/api/run/<run_id> 呈现；进度与证据都落盘（build/progress/），页面刷新后仍可查。

端点:
    GET  /                        交互式页面（server/index.html）
    GET  /api/tasks               预置任务 + 数据源信息
    POST /api/run {task, use_llm} 启动一次 Agent 运行，返回 {run_id}
    GET  /api/run/<run_id>        进度快照 {status, phases, log, chain, run_id}
    GET  /api/evidence/<run_id>   Evidence JSON（agent 维度）
"""
import argparse
import json
import os
import re
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # repo root
BUILD = os.path.join(HERE, "build")
PROGRESS_DIR = os.path.join(BUILD, "progress")
AGENT_RUN = os.path.join(HERE, "scripts", "agent-run.sh")

# 7 个可观察阶段（与文章/README 的 Agent 级链条一致）
STAGES = ["planning", "tool_calls", "codegen", "verify", "build", "execute", "evidence"]

# agent-run.sh stdout 行 → 阶段推进规则
PHASE_RULES = [
    (re.compile(r"agent plan written"),                 lambda s: _adv(s, "planning")),
    (re.compile(r"agent plan written"),                 lambda s: _adv(s, "tool_calls")),
    (re.compile(r"== ② codegen \+ gate ==|== ②"),       lambda s: _start(s, "codegen")),
    (re.compile(r"gate: PASS"),                          lambda s: _done(s, "codegen")),
    (re.compile(r"gate: PASS"),                          lambda s: _done(s, "verify")),
    (re.compile(r"gate: REJECT|ABORT: gate"),            lambda s: _fail(s, "codegen")),
    (re.compile(r"gate: REJECT|ABORT: gate"),            lambda s: _fail(s, "verify")),
    (re.compile(r"== ③ build \(manifest\) ==|== ③"),     lambda s: _start(s, "build")),
    (re.compile(r"manifest written"),                    lambda s: _done(s, "build")),
    (re.compile(r"== ④ run \(evidence\) ==|== ④"),       lambda s: _start(s, "execute")),
    (re.compile(r"evidence written"),                    lambda s: _done(s, "execute")),
    (re.compile(r"evidence written"),                    lambda s: _done(s, "evidence")),
    (re.compile(r"CHAIN INTACT"),                        lambda s: _chain(s, "intact")),
    (re.compile(r"CHAIN BROKEN"),                        lambda s: _chain(s, "broken")),
]


def _adv(state, stage):
    state["phases"][stage] = "done"


def _start(state, stage):
    if state["phases"][stage] == "pending":
        state["phases"][stage] = "running"


def _done(state, stage):
    state["phases"][stage] = "done"


def _fail(state, stage):
    state["phases"][stage] = "error"


def _chain(state, verdict):
    state["chain"] = verdict
    state["status"] = "done" if verdict == "intact" else "error"


class State:
    """单次运行的进度状态（内存 + 落盘 build/progress/<run_id>.json）。"""

    def __init__(self, run_id, task, use_llm, seed):
        self.run_id = run_id
        self.task = task
        self.use_llm = use_llm
        self.seed = seed
        self.prog = SEEDS.get(seed, SEEDS["analyze"])["path"]
        self.lock = threading.Lock()
        self.data = {
            "run_id": run_id,
            "task": task,
            "use_llm": use_llm,
            "seed": seed,
            "status": "running",          # running | done | error
            "phases": {s: "pending" for s in STAGES},
            "chain": None,                # intact | broken | None
            "log": [],
            "evidence_path": None,
            "started_at": int(time.time()),
        }
        self._save()

    def _save(self):
        os.makedirs(PROGRESS_DIR, exist_ok=True)
        with self.lock:
            path = os.path.join(PROGRESS_DIR, self.run_id + ".json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(self.data, f, ensure_ascii=False, indent=2)

    def snapshot(self):
        with self.lock:
            return json.loads(json.dumps(self.data))


def run_pipeline(state):
    """后台线程：跑 agent-run.sh，逐行解析进度。"""
    env = dict(os.environ)
    env["TASK"] = state.task
    env["PROG"] = state.prog
    if state.seed == "dag":
        env["LUME_EVENT_DAG"] = "1"   # 多 Agent DAG 演示（合成节点锚定真实链）
    if state.seed == "unauthorized":
        env["LUME_UNAUTHORIZED_DEMO"] = "1"   # 未授权演示：execute 越权 → policy 拦截
    if state.seed == "approval":
        env["LUME_APPROVAL_REQUIRED"] = "1"   # HITL：approval 绑定 run_id+event_id+input_hash
    if state.seed == "approval-tamper":
        env["LUME_APPROVAL_REQUIRED"] = "1"   # HITL：审批后参数被替换 → appr.params 断链
        env["LUME_APPROVAL_TAMPER"] = "1"
    if state.seed == "retry":
        env["LUME_RETRY_DEMO"] = "1"   # 失败恢复：execute 第一次失败 → recovery → 重试成功
    if state.seed == "multi":
        env["LUME_MULTI_AGENT"] = "1"   # 多 Agent：Agent A 主链 + Agent B 独立复核 + 权限隔离
    cmd = [AGENT_RUN]
    if state.use_llm:
        cmd.append("--llm")
    try:
        proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, bufsize=1, env=env, cwd=HERE,
        )
    except Exception as e:  # noqa: BLE001
        with state.lock:
            state.data["status"] = "error"
            state.data["log"].append(f"[server] cannot start pipeline: {e}")
        state._save()
        return

    for line in proc.stdout:
        line = line.rstrip("\n")
        with state.lock:
            state.data["log"].append(line)
            if len(state.data["log"]) > 500:
                state.data["log"] = state.data["log"][-500:]
            # 阶段推进（同一行可能命中多条规则，如 "gate: PASS" 同时完成 codegen 与 verify）
            for pat, fn in PHASE_RULES:
                if pat.search(line):
                    fn(state.data)
            # 记录 evidence 路径（execute 完成后）
            if line.startswith("evidence written:"):
                m = re.search(r"(evidence/[^ ]+\.json)", line)
                if m:
                    state.data["evidence_path"] = os.path.join(HERE, m.group(1))
        state._save()

    rc = proc.wait()
    with state.lock:
        if state.data["status"] == "running":
            state.data["status"] = "done" if rc == 0 else "error"
        state.data["log"].append(f"[server] pipeline exit={rc}")
    state._save()


# 内存注册表：run_id -> State（跨进程不持久化，重启后靠落盘 snapshot 兜底）
RUNS = {}


def load_from_disk(run_id):
    p = os.path.join(PROGRESS_DIR, run_id + ".json")
    if os.path.exists(p):
        try:
            with open(p, encoding="utf-8") as f:
                return json.load(f)
        except Exception:  # noqa: BLE001
            return None
    return None


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype="application/json; charset=utf-8"):
        data = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        if n == 0:
            return {}
        try:
            return json.loads(self.rfile.read(n).decode("utf-8"))
        except Exception:  # noqa: BLE001
            return {}

    def do_GET(self):
        u = urlparse(self.path)
        if u.path == "/":
            p = os.path.join(HERE, "server", "index.html")
            if os.path.exists(p):
                with open(p, "rb") as f:
                    self._send(200, f.read(), "text/html; charset=utf-8")
            else:
                self._send(404, {"error": "index.html missing"})
        elif u.path == "/api/tasks":
            self._send(200, TASKS)
        elif u.path.startswith("/api/run/"):
            run_id = u.path.rsplit("/", 1)[-1]
            st = RUNS.get(run_id) or load_from_disk(run_id)
            if st is None:
                self._send(404, {"error": "unknown run_id"})
            else:
                snap = st.snapshot() if hasattr(st, "snapshot") else st
                self._send(200, snap)
        elif u.path.startswith("/api/evidence/"):
            run_id = u.path.rsplit("/", 1)[-1]
            st = RUNS.get(run_id) or load_from_disk(run_id)
            if st is None:
                self._send(404, {"error": "unknown run_id"})
            else:
                snap = st.snapshot() if hasattr(st, "snapshot") else st
                ev_path = snap.get("evidence_path")
                if not ev_path or not os.path.exists(ev_path):
                    self._send(404, {"error": "no evidence yet (pipeline still running?)"})
                else:
                    with open(ev_path, encoding="utf-8") as f:
                        self._send(200, json.load(f))
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        u = urlparse(self.path)
        if u.path == "/api/run":
            body = self._body()
            task = (body.get("task") or "").strip()
            if not task:
                self._send(400, {"error": "task is required"})
                return
            use_llm = bool(body.get("use_llm"))
            seed = body.get("seed") or "analyze"
            if seed not in SEEDS:
                self._send(400, {"error": "unknown seed: %s (choose %s)" % (seed, ", ".join(SEEDS))})
                return
            run_id = "web-%d-%d" % (int(time.time()), os.getpid())
            st = State(run_id, task, use_llm, seed)
            RUNS[run_id] = st
            t = threading.Thread(target=run_pipeline, args=(st,), daemon=True)
            t.start()
            self._send(202, {"run_id": run_id, "status": "running", "seed": seed})
        else:
            self._send(404, {"error": "not found"})

    def log_message(self, *a):
        pass  # 静默访问日志


# 种子程序（must-pass / must-reject / multi-agent DAG 三个验收场景）
SEEDS = {
    "analyze": {"label": "正常执行（must-pass）", "path": os.path.join(HERE, "programs", "analyze.lume"),
                "desc": "三后端一致 + //@semantic 通过 → 全链 CHAIN INTACT"},
    "dangling": {"label": "验证拒绝（must-reject）", "path": os.path.join(HERE, "programs", "dangling-semantic.lume"),
                 "desc": "语义悬空 → gate 拒 + counter-example 回喂"},
    "dag": {"label": "多 Agent DAG（协作 + 审批 + 恢复）", "path": os.path.join(HERE, "programs", "analyze.lume"),
            "desc": "真实链上叠加多 Agent 协作 / 人工审批 / 失败恢复的事件 DAG 视图（LUME_EVENT_DAG=1）"},
    "unauthorized": {"label": "未授权拦截（policy enforcement）", "path": os.path.join(HERE, "programs", "analyze.lume"),
                     "desc": "execute 越权（未验证程序）→ policy 在执行前拦截 → evidence 记录 denial（LUME_UNAUTHORIZED_DEMO=1）"},
    "approval": {"label": "人工审批（HITL 绑定）", "path": os.path.join(HERE, "programs", "analyze.lume"),
                 "desc": "approval 事件绑定 run_id+event_id+input_hash，防审批后参数替换（LUME_APPROVAL_REQUIRED=1）"},
    "approval-tamper": {"label": "审批后替换（防替换断链）", "path": os.path.join(HERE, "programs", "analyze.lume"),
                        "desc": "审批后任务参数被替换 → appr.params 断链（LUME_APPROVAL_REQUIRED=1 + LUME_APPROVAL_TAMPER=1）"},
    "retry": {"label": "失败恢复（重试 + 检查点）", "path": os.path.join(HERE, "programs", "analyze.lume"),
              "desc": "execute 第一次失败 → recovery 事件（retry_of + resume_from 检查点）→ 重试成功（LUME_RETRY_DEMO=1）"},
    "multi": {"label": "多 Agent 协作（真实 + 权限隔离）", "path": os.path.join(HERE, "programs", "analyze.lume"),
              "desc": "Agent A 主链 + Agent B 独立复核（真实）+ result 汇聚 + 权限隔离（Agent B 不继承 execute，LUME_MULTI_AGENT=1）"},
}

TASKS = {
    "schema": "lume-agent-tasks/1",
    "data_source": {"path": "data/sample.lume", "rows": 5,
                    "note": "平行数组导出（string[]/float[]/int[]），三后端逐字节一致"},
    "scenarios": [
        {"id": "analyze", "label": SEEDS["analyze"]["label"], "desc": SEEDS["analyze"]["desc"]},
        {"id": "dangling", "label": SEEDS["dangling"]["label"], "desc": SEEDS["dangling"]["desc"]},
        {"id": "dag", "label": SEEDS["dag"]["label"], "desc": SEEDS["dag"]["desc"]},
        {"id": "unauthorized", "label": SEEDS["unauthorized"]["label"], "desc": SEEDS["unauthorized"]["desc"]},
        {"id": "approval", "label": SEEDS["approval"]["label"], "desc": SEEDS["approval"]["desc"]},
        {"id": "approval-tamper", "label": SEEDS["approval-tamper"]["label"], "desc": SEEDS["approval-tamper"]["desc"]},
        {"id": "retry", "label": SEEDS["retry"]["label"], "desc": SEEDS["retry"]["desc"]},
        {"id": "multi", "label": SEEDS["multi"]["label"], "desc": SEEDS["multi"]["desc"]},
    ],
    "presets": [
        {"label": "描述统计 + 按类别聚合",
         "task": "compute count, total units, mean price, and aggregate units by category"},
        {"label": "平均单价按类别",
         "task": "compute mean price per category and total units"},
        {"label": "总销量与类别占比",
         "task": "compute total units, category shares, and per-category unit counts"},
    ],
    "llm": {"available": bool(os.environ.get("LLM_API_KEY")),
            "model": os.environ.get("LLM_MODEL", ""),
            "note": "真实 LLM 生成需 LLM_API_KEY + LLM_BASE_URL（OpenAI 兼容 /chat/completions）+ LLM_MODEL；默认脚本回放（无 key 时 LLM 开关不可用）"},
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8787")))
    ap.add_argument("--llm", action="store_true", help="默认启用真实 LLM 生成（需 LLM_API_KEY）")
    args = ap.parse_args()
    os.makedirs(PROGRESS_DIR, exist_ok=True)
    if args.llm:
        TASKS["llm"]["available"] = True
    srv = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"lume-verified-agent interactive demo: http://127.0.0.1:{args.port}/")
    print("  repo:", HERE)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.shutdown()


if __name__ == "__main__":
    main()
