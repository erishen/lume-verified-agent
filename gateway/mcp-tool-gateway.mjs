#!/usr/bin/env node
/**
 * mcp-tool-gateway.mjs — MCP-like Tool Gateway（P3：真实外部 Agent 接入）。
 *
 * 通过 JSON-RPC 2.0 over stdio 对外暴露统一 Tool Call Schema
 * （contracts/tool-call.schema.json）的工具调用接口，让**非 Lume 栈**外部 Agent
 * （Claude Code / Codex / 企业自研 Agent 等）无需了解 Lume 内部脚本即可调用：
 *   tools/list   → 暴露工具清单与 inputSchema
 *   tools/call   → ① schema 校验 ② policy-engine.sh 执行前授权 ③ 受限工具宿主真实执行
 *
 * DENY 时工具绝不执行（无副作用），返回 isError=true + decision + denial 记录；
 * 每次调用记录 input_sha256 / output_sha256 / authorized / decision 到 --session JSONL，
 * 供外部 Agent 导出契约一致 evidence（verify-contract.py 独立校验）。
 *
 * 用法: node gateway/mcp-tool-gateway.mjs --session build/mcp-session.jsonl
 *       [--verified-program build/external-program.json] [--policy allow-read-analyze]
 *
 * 诚实口径：MCP-like JSON-RPC 参考网关（stdio），非完整 MCP SDK/生产网关；
 * 工具宿主为受限本地参考实现，容器/WASI 沙箱属于后续 P4。
 */
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync, appendFileSync, mkdirSync, existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import { createInterface } from "node:readline";

const HERE = dirname(dirname(new URL(import.meta.url).pathname).replace(/^\/+/, "/"));
const argv = process.argv.slice(2);
const arg = (name, def) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : def; };
const sessionFile = arg("--session", join(HERE, "build", "mcp-session.jsonl"));
const policyDefault = arg("--policy", "allow-read-analyze");
const verifiedDefault = resolve(HERE, arg("--verified-program", "build/external-program.json"));
const dataFile = resolve(HERE, arg("--data", "build/external-data.json"));
const programFile = resolve(HERE, arg("--program", "build/external-program.json"));
mkdirSync(dirname(sessionFile), { recursive: true });
writeFileSync(sessionFile, "");   // 新会话

function canon(o) { return typeof o === "string" ? o : JSON.stringify(o, sortKeys(o)); }
function sortKeys(o) {
  if (o === null || typeof o !== "object") return o;
  if (Array.isArray(o)) return o.map(sortKeys);
  return Object.keys(o).sort().reduce((a, k) => (a[k] = sortKeys(o[k]), a), {});
}
function sha(o) { return createHash("sha256").update(canon(o), "utf8").digest("hex"); }

const TOOLS = [
  { name: "read_data", permission: "read", scope: "data", description: "read an authorized data source (policy-checked)" },
  { name: "generate_program", permission: "write", scope: "program", description: "generate an analysis program" },
  { name: "machine_verify", permission: "verify", scope: "program", description: "machine-verify the generated program" },
  { name: "execute", permission: "exec", scope: "program", description: "execute only the verified program" },
];

// 统一 Tool Call Schema 校验（contracts/tool-call.schema.json 的运行时子集）
function validateRequest(req) {
  if (!req || req.jsonrpc !== "2.0" || typeof req.id === "undefined") return "invalid JSON-RPC 2.0 request";
  if (!["tools/list", "tools/call"].includes(req.method)) return "unsupported method";
  if (req.method === "tools/call") {
    const p = req.params || {};
    for (const k of ["agent_id", "name", "scope", "permission", "input"])
      if (typeof p[k] === "undefined") return `missing required param '${k}'`;
    if (!TOOLS.some(t => t.name === p.name)) return `unknown tool '${p.name}'`;
  }
  return null;
}

// 执行前授权：复用同一 policy-engine（与 Lume 主链、ABAC/列级/版本绑定一致）
function decide(p) {
  const toolDef = TOOLS.find(t => t.name === p.name);
  const args = ["decide", p.name, p.scope, p.policy || policyDefault,
    p.verified_program || verifiedDefault, p.data_range || "", String(p.data_max_rows || ""),
    Array.isArray(p.allowed_cols) ? p.allowed_cols.join(",") : "",
    p.auth_data_binding || "", p.current_data_binding || ""];
  const r = spawnSync("bash", [join(HERE, "scripts", "policy-engine.sh"), ...args], { encoding: "utf8" });
  return (r.stdout || "").trim();
}

// 受限工具宿主：真实文件读 / 写 / 结构校验 / python3 执行
function hostExec(p) {
  if (p.name === "read_data") {
    const raw = readFileSync(dataFile, "utf8");
    const arr = JSON.parse(raw);
    return { source: dataFile, rows: arr.length, preview: arr.slice(0, 3), sha256: sha(raw) };
  }
  if (p.name === "generate_program") {
    const arr = JSON.parse(readFileSync(dataFile, "utf8"));
    const prog = { op: "describe", label: "external-agent-sample", data: arr };
    const src = canon(prog);
    mkdirSync(dirname(programFile), { recursive: true });
    writeFileSync(programFile, src);
    return { target: programFile, program_sha256: sha(src) };
  }
  if (p.name === "machine_verify") {
    const prog = JSON.parse(readFileSync(programFile, "utf8"));
    const ok = prog.op === "describe" && Array.isArray(prog.data) && prog.data.every(x => typeof x === "number");
    return { verdict: ok ? "pass" : "reject", program_sha256: sha(canon(prog)) };
  }
  if (p.name === "execute") {
    const script = "import sys,json; d=json.load(open(sys.argv[1])); print(json.dumps({'n':len(d),'sum':sum(d)}))";
    const r = spawnSync("python3", ["-c", script, dataFile], { encoding: "utf8" });
    return { stdout: (r.stdout || "").trim(), exit: r.status ?? 1 };
  }
  throw new Error("unknown tool");
}

function handle(req) {
  const schemaErr = validateRequest(req);
  if (schemaErr) return { jsonrpc: "2.0", id: req?.id ?? null, error: { code: -32600, message: schemaErr } };

  if (req.method === "tools/list")
    return { jsonrpc: "2.0", id: req.id, result: { tools: TOOLS, schema: "lume-unified-tool-call/1" } };

  const p = req.params;
  const toolDef = TOOLS.find(t => t.name === p.name);
  const decision = decide(p);
  const authorized = decision === "ALLOW";
  let output, isError = false;

  if (!authorized) {
    // 执行前拦截：不调用 hostExec，无副作用
    output = { intercepted: true, decision, tool: p.name, scope: p.scope };
    isError = true;
  } else {
    try {
      output = hostExec(p);
      if (output.verdict === "reject") isError = true;
    } catch (e) {
      output = { error: String(e.message || e) };
      isError = true;
    }
  }

  const record = {
    seq: 0,                       // 由 session 写入时编号
    name: p.name, provider: "mcp-tool-gateway", permission: p.permission,
    agent_id: p.agent_id, stack: p.stack || "external-agent/1",
    scope: p.scope, policy: p.policy || policyDefault,
    authorized, decision, input: p.input,
    input_sha256: sha(p.input || {}), output_sha256: sha(output),
    output, isError,
  };
  // 追加会话记录（JSONL，第三方可独立重放判定）
  const prev = existsSync(sessionFile) && readFileSync(sessionFile, "utf8").trim().split("\n").filter(Boolean);
  record.seq = (prev ? prev.length : 0) + 1;
  appendFileSync(sessionFile, JSON.stringify(record) + "\n");
  return {
    jsonrpc: "2.0", id: req.id,
    result: {
      content: [{ type: "text", text: JSON.stringify(output) }],
      isError, authorized, decision, tool_call: record,
    },
  };
}

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
for await (const line of rl) {
  if (!line.trim()) continue;
  let req;
  try { req = JSON.parse(line); } catch { process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "parse error" } }) + "\n"); continue; }
  process.stdout.write(JSON.stringify(handle(req)) + "\n");
}
