#!/usr/bin/env node
/**
 * mcp-sdk-gateway.mjs — 官方 MCP SDK 网关层（@modelcontextprotocol/sdk）。
 *
 * 用官方 SDK `Server` + `StdioServerTransport` 处理 MCP 协议（initialize 版本协商、
 * capabilities 声明、JSON-RPC 2.0 schema 校验、tools/list、tools/call、ping、
 * notifications、优雅关闭），把工具调用委托给**同一份参考网关运行时**
 * （`mcp-tool-gateway.mjs`：同一 policy-engine、工具宿主、collector、执行宿主回执、
 * 可信根存储）——避免重复实现策略与证据逻辑。
 *
 * 这与手写 JSON-RPC 的参考网关形成对照：协议层由官方 SDK 承担，策略/证据层不变，
 * 证明同一套 Verified Agent 契约（MC-1）可以跑在官方 MCP SDK 之上。
 *
 * 诚实口径：官方 SDK 仅承担协议传输与 schema；工具宿主仍是受限参考实现
 * （非生产级 MCP server，无 OAuth / resources / prompts / 生产权限模型）。
 *
 * 用法: node gateway/mcp-sdk-gateway.mjs [透传给 mcp-tool-gateway.mjs 的参数...]
 */
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { InitializeRequestSchema, ListToolsRequestSchema, CallToolRequestSchema,
  LATEST_PROTOCOL_VERSION, SUPPORTED_PROTOCOL_VERSIONS } from "@modelcontextprotocol/sdk/types.js";
import { spawn } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(dirname(fileURLToPath(import.meta.url)));
const refArgs = process.argv.slice(2);
const child = spawn(process.execPath, [join(HERE, "gateway", "mcp-tool-gateway.mjs"), ...refArgs], {
  stdio: ["pipe", "pipe", "pipe"],
});
let childErr = "";
child.stderr.on("data", d => { childErr += d.toString(); });

// 转发 JSON-RPC 到参考网关运行时（同一 policy/collector/receipt/trustroot）
let nextId = 1;
const pending = new Map();
let childClosed = false;
child.stdout.on("data", buf => {
  for (const line of buf.toString().split("\n")) {
    if (!line.trim()) continue;
    let msg;
    try { msg = JSON.parse(line); } catch { continue; }
    const p = pending.get(msg.id);
    if (p) { pending.delete(msg.id); p(msg); }
  }
});
child.on("close", () => {
  childClosed = true;
  for (const [, p] of pending) p({ error: "reference gateway closed" });
  pending.clear();
});
function forward(method, params = {}) {
  if (childClosed) return Promise.reject(new Error("reference gateway closed"));
  return new Promise((resolve, reject) => {
    const id = nextId++;
    pending.set(id, msg => msg.error ? reject(new Error(msg.error.message || "gateway error")) : resolve(msg.result));
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
  });
}

const server = new Server(
  { name: "lume-verified-mcp-sdk-gateway", version: "1.1.1" },
  { capabilities: { tools: {} } },
);

// 官方 SDK 自己处理 initialize 握手；同时把 clientInfo 转发给参考网关，
// 否则参考网关 collector 的 clientInfo 为空、会话结束不会落 evidence。
server.setRequestHandler(InitializeRequestSchema, async (request) => {
  const requested = request.params.protocolVersion;
  const protocolVersion = SUPPORTED_PROTOCOL_VERSIONS.includes(requested) ? requested : LATEST_PROTOCOL_VERSION;
  await forward("initialize", request.params);
  return {
    protocolVersion,
    capabilities: { tools: {} },
    serverInfo: { name: "lume-verified-mcp-sdk-gateway", version: "1.1.1" },
  };
});

server.setRequestHandler(ListToolsRequestSchema, async () => {
  const res = await forward("tools/list");
  return { tools: res.tools.map(t => ({
    name: t.name,
    description: t.description,
    inputSchema: t.inputSchema,
  })) };
});

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  // 保留客户端原始 arguments（含可能的越权字段），由同一参考网关 policy-engine 判定
  const res = await forward("tools/call", request.params);
  return {
    content: res.content,
    ...(res.isError ? { isError: true } : {}),
    _meta: {
      authorized: res.authorized,
      decision: res.decision,
      tool_call: res.tool_call,
    },
  };
});

const transport = new StdioServerTransport();
let finalized = false;
async function shutdown() {
  if (finalized) return; finalized = true;
  // 关闭参考网关 stdin → 触发其 writeEvidence("stdin-EOF")（含信号/可信根写入）
  if (!childClosed) {
    const done = new Promise(res => child.once("close", res));
    child.stdin.end();
    await done;
  }
  try { await transport.close(); } catch { /* already closed */ }
}
// StdioServerTransport 的 onclose 在客户端关闭 stdin 时不一定触发；
// 显式监听 stdin 结束，保证参考网关 collector 在 MCP 长连接断开时仍落地证据。
process.stdin.on("end", () => { shutdown().finally(() => process.exit(0)); });
process.stdin.on("close", () => { shutdown().finally(() => process.exit(0)); });
transport.onclose = shutdown;
process.on("SIGTERM", () => { shutdown().finally(() => process.exit(0)); });
process.on("SIGINT", () => { shutdown().finally(() => process.exit(0)); });

try {
  await server.connect(transport);
} catch (e) {
  process.stderr.write(`[mcp-sdk-gateway] failed to connect: ${e.message}\n${childErr}\n`);
  child.kill();
  process.exit(1);
}
