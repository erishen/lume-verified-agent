#!/usr/bin/env node
/**
 * test-lume-program-gateway.mjs — Lume 源码程序经 MCP 网关的端到端验证。
 *
 * 任务：外部 Agent 提交**真实 Lume 源码**（lang=lume）→ 网关用 lume-core 机器验证门
 * （类型检查 + 三后端差分 + 语义核对 + fuzz）验证 → 通过才执行 → 网关侧 collector
 * 组装 evidence → 独立 Evaluator 验收（acceptance-lume.json）。
 *
 * 覆盖：
 *  - 负例 1：语义悬空（//@semantic 引用未定义标识符）→ gate REJECT（可修复 reason）
 *  - 负例 2：类型错误 → gate REJECT
 *  - 负例 3：未过 gate 的程序 execute → 执行前拦截（无副作用）
 *  - 正例：programs/analyze-external.lume → gate PASS → execute stdout → CONTRACT INTACT → ACCEPT
 *
 * 用法: node scripts/test-lume-program-gateway.mjs
 */
import { spawn, spawnSync } from "node:child_process";
import { createInterface } from "node:readline";
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

const HERE = resolve(dirname(new URL(import.meta.url).pathname), "..");
const gw = spawn("node", [join(HERE, "gateway", "mcp-tool-gateway.mjs"),
  "--session", join(HERE, "build", "lume-session.jsonl"),
  "--evidence", join(HERE, "evidence", "lume-gateway.json"),
  "--program", join(HERE, "build", "lume-program.json"),
  "--verified-program", join(HERE, "build", "lume-program.json"),
  "--data", join(HERE, "build", "lume-data.json"),
  "--exec-key", join(HERE, "build", "lume-exec.key"),
  "--exec-pub", join(HERE, "build", "lume-exec.pub"),
], { stdio: ["pipe", "pipe", "pipe"] });
let gwErr = "";
gw.stderr.on("data", d => { gwErr += d.toString(); });
const rl = createInterface({ input: gw.stdout });
const pending = new Map();
rl.on("line", line => {
  if (!line.trim()) return;
  const r = JSON.parse(line);
  const p = pending.get(r.id);
  if (p) { pending.delete(r.id); p(r); }
});
let nextId = 1;
function rpc(method, params = {}) {
  return new Promise(resolve => {
    const id = nextId++;
    pending.set(id, resolve);
    gw.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
  });
}
function notify(method, params = {}) { gw.stdin.write(JSON.stringify({ jsonrpc: "2.0", method, params }) + "\n"); }
function call(name, args) { return rpc("tools/call", { name, arguments: args }); }
function ok(res) {
  if (res.error) throw new Error(`gateway error: ${res.error.message}`);
  if (res.result && res.result.content) return JSON.parse(res.result.content[0].text);
  return res.result;
}
let pass = 0, fail = 0;
function assert(name, cond, detail = "") {
  if (cond) { pass++; console.log(`  ✓ ${name}`); }
  else { fail++; console.log(`  ✗ ${name} ${detail}`); }
}

const goodSource = readFileSync(join(HERE, "programs", "analyze-external.lume"), "utf8");
const danglingSource = goodSource.replace(
  "//@semantic rows_nonempty: count >= 1",
  "//@semantic rows_nonempty: missing_total >= 1");
const typeErrorSource = `let x: int = "not an int";\nprint(str(x));\n`;

try {
  const init = ok(await rpc("initialize", {
    protocolVersion: "2025-03-26", clientInfo: { name: "opencode", version: "1.0", instanceId: "lume-program-test" }, capabilities: {},
  }));
  assert("initialize negotiated", Boolean(init.protocolVersion));
  notify("notifications/initialized");
  const list = ok(await rpc("tools/list"));
  assert("tools/list exposes 4 tools", list.tools?.length === 4);

  // ── 负例 1：语义悬空 → gate REJECT（可修复 reason）──
  let r = ok(await call("generate_program", { input: { program: { lang: "lume", label: "dangling", source: danglingSource } } }));
  assert("generate_program accepts lume source", typeof r.program_sha256 === "string" && r.program_sha256.length === 64);
  r = ok(await call("machine_verify", { input: {} }));
  assert("dangling semantic → gate REJECT", r.verdict === "reject", `got ${r.verdict}`);
  assert("gate uses lume-core/verify-ai-lume.sh", r.gate === "lume-core/verify-ai-lume.sh");
  assert("reject carries a fixable reason (semantic)", /semantic|FAIL/i.test(String(r.reason || "")), String(r.reason || ""));

  // ── 负例 3：未过 gate 的程序 execute → 执行前拦截 ──
  r = ok(await call("execute", { input: {} }));
  assert("execute of rejected lume program is intercepted (no side effect)",
    r.exit === 1 && /has not passed the machine gate/.test(String(r.error || "")), JSON.stringify(r));

  // ── 负例 2：类型错误 → gate REJECT ──
  await call("generate_program", { input: { program: { lang: "lume", label: "type-error", source: typeErrorSource } } });
  r = ok(await call("machine_verify", { input: {} }));
  assert("type error → gate REJECT", r.verdict === "reject", `got ${r.verdict}`);
  assert("reject carries a fixable reason (type check)", /type|FAIL/i.test(String(r.reason || "")), String(r.reason || ""));

  // ── 正例：真实 Lume 分析程序 → gate PASS → execute ──
  await call("generate_program", { input: { program: { lang: "lume", label: "sales-analysis", source: goodSource } } });
  r = ok(await call("machine_verify", { input: {} }));
  assert("valid lume program → gate PASS", r.verdict === "pass", `got ${r.verdict}`);
  assert("gate output shows three-backend agreement", /interp and (text|llvm) agree/.test(String(r.gate_output || "")) && /parser fuzz path clean/.test(String(r.gate_output || "")), String(r.gate_output || "").split("\n").slice(-3).join(" "));
  r = ok(await call("execute", { input: {} }));
  assert("execute runs the verified lume program (exit 0)", r.exit === 0, JSON.stringify(r));
  assert("stdout has rows = 10", /^rows\s*=\s*10$/m.test(String(r.stdout || "")), String(r.stdout || "").slice(0, 120));
  assert("stdout has total_units = 1265", /^total_units\s*=\s*1265$/m.test(String(r.stdout || "")), String(r.stdout || ""));
  assert("stdout has mean_price ≈ 148.546", /^mean_price\s*=\s*148\.546/m.test(String(r.stdout || "")), String(r.stdout || ""));
  assert("stdout has category aggregation", /^Electronics: 4 items, 420 units$/m.test(String(r.stdout || "")) && /^Home: 3 items, 185 units$/m.test(String(r.stdout || "")), String(r.stdout || ""));
  // ── P4 受限 Worker：Lume 执行下沉沙箱 ──
  const sb = r.sandbox || {};
  assert("execute runs in P4 restricted worker (native-restricted-worker)",
    sb.allowed === true && sb.isolation?.level === "native-restricted-worker" && Array.isArray(sb.denied_attempts) && sb.denied_attempts.length === 0,
    JSON.stringify(sb).slice(0, 200));
  assert("sandbox records env/path allowlists + secret guard",
    Array.isArray(sb.isolation?.env_allowlist) && sb.isolation.env_allowlist.includes("PATH") && !sb.isolation.env_allowlist.some(k => /KEY|TOKEN|SECRET/.test(k)) &&
    Array.isArray(sb.isolation?.path_allowlist) && typeof sb.isolation?.secret_guard === "string",
    JSON.stringify(sb.isolation || {}).slice(0, 200));
  assert("sandbox records CPU/wall limits for lume execution",
    sb.resource_limits?.cpu_seconds === 5 && sb.resource_limits?.wall_ms === 5000,
    JSON.stringify(sb.resource_limits || {}));
  // 负例：路径逃逸（请求 allowlist 之外的文件）→ SANDBOX DENY
  const escReq = join(HERE, "build", "sandbox-escape-req.json");
  writeFileSync(escReq, JSON.stringify({ action: "run_lume", tool: "execute", path: "../lume-core/bin/lume-core" }));
  const escOut = join(HERE, "build", "sandbox-escape-result.json");
  const esc = spawnSync("node", ["sandbox/sandbox-worker.mjs", "--request", escReq, "-o", escOut], { encoding: "utf8", cwd: HERE });
  const escAudit = JSON.parse(readFileSync(escOut, "utf8"));
  assert("sandbox denies path outside allowlist (path escape)",
    escAudit.allowed === false && escAudit.denied_attempts.some(d => /outside allowlist/.test(d)),
    JSON.stringify(escAudit.denied_attempts || []));
} finally {
  gw.stdin.end();
}
await new Promise(resolve => gw.on("close", resolve));

// ── 端到端证据 + 契约 + 独立验收 ──
const evFile = join(HERE, "evidence", "lume-gateway.json");
if (existsSync(evFile)) {
  const ev = JSON.parse(readFileSync(evFile, "utf8"));
  assert("evidence program_lang = lume", ev.agent?.program_lang === "lume", String(ev.agent?.program_lang));
  assert("verify event gate = lume-core/verify-ai-lume.sh",
    (ev.events || []).some(e => e.type === "verify" && e.data?.gate === "lume-core/verify-ai-lume.sh"));
  assert("collector independent (server-authority)", ev.runtime?.collector === "gateway-evidence-collector" && ev.runtime?.server_authority === true);
  assert("chain gate_verdict = pass", ev.chain?.gate_verdict === "pass", String(ev.chain?.gate_verdict));
  assert("evidence records sandbox audit (allowed, restricted worker)",
    ev.sandbox?.allowed === true && ev.sandbox?.isolation?.level === "native-restricted-worker" && ev.sandbox?.action === "run_lume",
    JSON.stringify(ev.sandbox || {}).slice(0, 200));
  assert("multi-round verify recorded (reject → pass)",
    (ev.agent?.tool_calls || []).filter(t => t.name === "machine_verify").map(t => t.output?.verdict).join(",") === "reject,reject,pass",
    (ev.agent?.tool_calls || []).filter(t => t.name === "machine_verify").map(t => t.output?.verdict).join(","));
  const vc = spawnSync("python3", ["contracts/verify-contract.py", evFile], { encoding: "utf8", cwd: HERE });
  assert("verify-contract CONTRACT INTACT", /CONTRACT INTACT/.test(vc.stdout || vc.stderr || ""), (vc.stdout || "").split("\n").slice(-2).join(" "));
  const er = spawnSync("node", ["evaluator/evaluate-plugins.mjs", evFile, "--task", "lume-program-analysis", "-o", evFile], { encoding: "utf8", cwd: HERE });
  assert("evaluator independent ACCEPT (lume-program-analysis)", er.status === 0 && /ACCEPT/.test(er.stdout || ""), (er.stdout || "").split("\n").slice(-2).join(" "));
} else {
  assert("evidence written", false, `no evidence at ${evFile}`);
}

console.log(`\n${pass} passed, ${fail} failed`);
if (gwErr.trim()) process.stderr.write("[gateway] " + gwErr.trim().split("\n").slice(-3).join("\n") + "\n");
process.exit(fail ? 1 : 0);
