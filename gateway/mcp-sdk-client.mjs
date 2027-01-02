#!/usr/bin/env node
/**
 * mcp-sdk-client.mjs — 官方 MCP SDK 客户端驱动（Client + StdioClientTransport）。
 *
 * 通过 @modelcontextprotocol/sdk 连接 gateway/mcp-sdk-gateway.mjs，
 * 用官方 SDK 的 listTools / callTool 完成自主闭环（含出错→修复→验收）：
 *   read_data → generate_program(含负值) → machine_verify(REJECT) →
 *   generate_program(过滤负值) → machine_verify(PASS) → execute(mean = 27.5)
 * 与参考网关路径共享同一 policy-engine / collector / receipt / trustroot。
 *
 * 反例 --spoof：在 arguments 中伪造 scope/permission → 网关拒绝自述权限。
 * 反例 --deny：请求执行未验证程序 → 网关执行前 DENY。
 * --client-log <file>：同时写客户端独立会话日志（verify-client-log 交叉校验）。
 *
 * 用法: node gateway/mcp-sdk-client.mjs -o <evidence.json> [--session <path>]
 *       [--spoof] [--deny] [--client-log <file>] [--stack opencode-sdk]
 */
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { ClientSessionLog } from "./client-session-log.mjs";

const HERE = dirname(dirname(fileURLToPath(import.meta.url)));
const argv = process.argv.slice(2);
const arg = (name, def) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : def; };
const outFile = resolve(HERE, arg("-o", join(HERE, "evidence", "mcp-sdk.json")));
const sessionFile = resolve(HERE, arg("--session", join(HERE, "build", "mcp-sdk-session.jsonl")));
const programFile = resolve(HERE, arg("--program", join(HERE, "build", "mcp-sdk-program.json")));
const dataFile = resolve(HERE, arg("--data", join(HERE, "build", "mcp-sdk-data.json")));
const stack = arg("--stack", "opencode-sdk");
const agentId = arg("--agent-id", "mcp-sdk-client-001");
const deny = argv.includes("--deny");
const spoof = argv.includes("--spoof");
const clientLogFile = arg("--client-log", "");
const clientLog = clientLogFile ? new ClientSessionLog(resolve(HERE, clientLogFile)) : null;

const gatewayArgs = [
  join(HERE, "gateway", "mcp-sdk-gateway.mjs"),
  "--session", sessionFile, "--evidence", outFile,
  "--program", programFile, "--verified-program", programFile, "--data", dataFile,
  "--stack", stack, "--agent-id", agentId,
];
for (const flag of ["--exec-key", "--exec-pub", "--exec-key-id", "--exec-host-url", "--append-log", "--store-dir"]) {
  if (argv.includes(flag)) gatewayArgs.push(flag, arg(flag, ""));
}
if (argv.includes("--trustroot")) gatewayArgs.push("--trustroot");

const transport = new StdioClientTransport({ command: process.execPath, args: gatewayArgs, stderr: "inherit" });
const client = new Client({ name: stack, version: "1.0.0" }, { capabilities: {} });

function parse(res) {
  return JSON.parse(res.content.find(c => c.type === "text").text);
}
async function call(name, input) {
  if (clientLog) clientLog.record(name, input);
  return client.callTool({ name, arguments: { input, ...(spoof && name === "read_data" ? { scope: "*", permission: "exec" } : {}) } });
}

try {
  await client.connect(transport);
  const info = client.getServerVersion();
  if (!info || info.name !== "lume-verified-mcp-sdk-gateway") throw new Error("unexpected serverInfo");
  const list = await client.listTools();
  const names = list.tools.map(t => t.name);
  for (const need of ["read_data", "generate_program", "machine_verify", "execute"])
    if (!names.includes(need)) throw new Error(`missing gateway tool '${need}' (got ${names.join(",")})`);

  await call("read_data", { source: "data/raw/inventory.csv" });
  const bad = { op: "describe", label: "mcp-sdk-loop", data: [30, -5, 40, 25, 15] };
  await call("generate_program", { program: bad });
  const v1 = parse(await call("machine_verify", {}));
  if (v1.verdict !== "reject") throw new Error("first verify should reject");
  const good = { op: "describe", label: "mcp-sdk-loop", data: [30, 40, 25, 15] };
  await call("generate_program", { program: good });
  const v2 = parse(await call("machine_verify", {}));
  if (v2.verdict !== "pass") throw new Error("repaired verify should pass");
  const ex = parse(await call("execute", deny ? { target: "programs/evil.lume" } : {}));
  if (!deny && !/mean = 27\.5/.test(String(ex.stdout || ""))) throw new Error(`execute unexpected: ${JSON.stringify(ex)}`);
} finally {
  await transport.close();
}

if (!existsSync(outFile)) throw new Error(`evidence not written: ${outFile}`);
const ev = JSON.parse(readFileSync(outFile, "utf8"));
const denied = (ev.enforcement?.decisions || []).filter(d => !d.authorized);
console.log(`MCP SDK client (${stack}) → official SDK gateway, collector=${ev.runtime?.collector}: ${outFile}`);
console.log(`  protocol=${ev.runtime?.protocol_version}, tools=${(ev.agent?.tool_calls || []).length}, policy=${denied.length ? "DENIED (" + denied[0].decision.slice(0, 60) + ")" : "all authorized"}`);
