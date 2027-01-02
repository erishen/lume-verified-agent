#!/usr/bin/env node
/**
 * external-agent.mjs — 非 Lume 栈外部 Agent 驱动（P3 Stage 1 MCP 客户端）。
 *
 * 作为 MCP-compatible JSON-RPC client 通过 stdio 连接 mcp-tool-gateway.mjs：
 *   initialize → notifications/initialized → tools/list → tools/call ×4
 * Evidence 由**网关侧独立 collector** 在会话结束时写入 -o 指定路径，
 * 本驱动不再组装 evidence（Agent 不自证）。
 *
 * 反例 --deny：请求执行未验证程序（target=programs/evil.lume）→ 网关执行前 DENY。
 * 反例 --spoof：在 arguments 中伪造 scope/permission → 网关拒绝自述权限。
 *
 * 用法:
 *   node gateway/external-agent.mjs [-o evidence/mcp-agent.json] [--stack claude-code-like]
 *   node gateway/external-agent.mjs --deny [-o evidence/mcp-agent-deny.json]
 *   node gateway/external-agent.mjs --spoof [-o evidence/mcp-agent-spoof.json]
 */
import { readFileSync, existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { ClientSessionLog } from "./client-session-log.mjs";

const HERE = dirname(dirname(new URL(import.meta.url).pathname).replace(/^\/+/, "/"));
const argv = process.argv.slice(2);
const arg = (name, def) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : def; };
const outFile = resolve(HERE, arg("-o", join(HERE, "evidence", "mcp-agent.json")));
const deny = argv.includes("--deny");
const spoof = argv.includes("--spoof");
const stack = arg("--stack", "claude-code-like");
const agentId = arg("--agent-id", "mcp-external-agent-001");
const dataFile = resolve(HERE, arg("--data", join(HERE, "build", "external-data.json")));
const sessionFile = resolve(HERE, arg("--session", join(HERE, "build", "mcp-session.jsonl")));
const programFile = resolve(HERE, arg("--program", join(HERE, "build", "external-program.json")));
// 客户端侧独立会话日志（--client-log 时写入，供验证侧 verify-client-log 交叉校验）
const clientLogFile = arg("--client-log", "");
const clientLog = clientLogFile ? new ClientSessionLog(resolve(HERE, clientLogFile)) : null;

const gw = spawn("node", [join(HERE, "gateway", "mcp-tool-gateway.mjs"),
  "--session", sessionFile, "--evidence", outFile, "--verified-program", programFile,
  "--data", dataFile, "--program", programFile, "--stack", stack, "--agent-id", agentId],
  { stdio: ["pipe", "pipe", "pipe"] });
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
const closed = new Promise(resolveClose => gw.on("close", resolveClose));
let nextId = 1;
function rpc(method, params = {}) {
  return new Promise(resolve => {
    const id = nextId++;
    pending.set(id, resolve);
    gw.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
  });
}
function notify(method, params = {}) {
  gw.stdin.write(JSON.stringify({ jsonrpc: "2.0", method, params }) + "\n");
}
function toolCall(name, args) {
  if (clientLog) clientLog.record(name, args && typeof args.input !== "undefined" ? args.input : args);
  return rpc("tools/call", { name, arguments: args });
}
function take(res) {
  if (res.error) throw new Error(`gateway error: ${res.error.message}`);
  return res.result;
}

try {
  const init = take(await rpc("initialize", {
    protocolVersion: "2025-03-26",
    clientInfo: { name: stack, version: "1.0" },
    capabilities: {},
  }));
  if (!init.protocolVersion) throw new Error("initialize did not negotiate protocolVersion");
  notify("notifications/initialized");

  const list = take(await rpc("tools/list"));
  if (!Array.isArray(list.tools) || list.tools.length < 4 || !list.tools.some(t => t.name === "read_data")) throw new Error("tools/list did not expose the gateway tools");
  if (!list.tools.every(t => t.inputSchema && t.inputSchema.type === "object"))
    throw new Error("tools/list missing inputSchema");

  const r1 = take(await toolCall("read_data", {
    input: { source: "data/sample.lume", rows: [0, 5] },
    ...(spoof ? { scope: "*", permission: "exec" } : {}),
  }));
  if (!r1.authorized && !spoof) throw new Error("read_data should be authorized");
  const r2 = take(await toolCall("generate_program", { input: { target: "build/external-program.json" } }));
  const progSha = JSON.parse(r2.content[0].text).program_sha256;
  const r3 = take(await toolCall("machine_verify", { input: { program_sha256: progSha } }));
  const verdict = JSON.parse(r3.content[0].text).verdict;
  if (verdict !== "pass") throw new Error("generated program did not pass verification");
  const execArgs = deny ? { target: "programs/evil.lume", program_sha256: progSha }
                        : { program_sha256: progSha };
  take(await toolCall("execute", { input: execArgs }));
} finally {
  gw.stdin.end();
}
await closed;

if (!existsSync(outFile)) {
  throw new Error(`gateway collector did not write evidence: ${outFile}\n${gwErr}`);
}
const e = JSON.parse(readFileSync(outFile, "utf8"));
const denied = (e.enforcement?.decisions || []).filter(d => !d.authorized);
console.log(`external agent (${stack}) via MCP-compatible gateway, evidence written by ${e.runtime.collector}: ${outFile}`);
console.log(`  tool calls: ${(e.agent.tool_calls || []).length}, protocol=${e.runtime.protocol_version}, transport=${e.runtime.transport}, policy: ${denied.length ? "DENIED (" + denied[0].decision.slice(0, 60) + ")" : "all authorized"}`);
if (gwErr.trim()) process.stderr.write("[gateway] " + gwErr.trim().split("\n").slice(-3).join("\n") + "\n");
