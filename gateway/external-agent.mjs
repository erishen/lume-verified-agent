#!/usr/bin/env node
/**
 * external-agent.mjs — 非 Lume 栈外部 Agent 驱动（P3 真实 Agent 接入演示）。
 *
 * 作为 MCP-like JSON-RPC client 通过 stdio 连接 mcp-tool-gateway.mjs，
 * 使用统一 Tool Call Schema（contracts/tool-call.schema.json）完成真实数据分析：
 *   tools/list → read_data → generate_program → machine_verify → execute
 * 并把网关返回的 tool_call 记录组装成**契约一致 evidence**，由
 * contracts/verify-contract.py 独立校验（不改契约、不信任 Agent 自述）。
 *
 * 反例 --deny：外部 Agent 请求执行未验证程序（execute programs/evil.lume）→
 * 网关执行前 DENY，工具不执行、无副作用，evidence 记录 denial 且契约仍 INTACT。
 *
 * 用法:
 *   node gateway/external-agent.mjs [-o evidence/mcp-agent.json] [--stack claude-code-like]
 *   node gateway/external-agent.mjs --deny [-o evidence/mcp-agent-deny.json]
 */
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync, mkdirSync, existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";

const HERE = dirname(dirname(new URL(import.meta.url).pathname).replace(/^\/+/, "/"));
const argv = process.argv.slice(2);
const arg = (name, def) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : def; };
const outFile = resolve(HERE, arg("-o", join(HERE, "evidence", "mcp-agent.json")));
const deny = argv.includes("--deny");
const stack = arg("--stack", "claude-code-like");
const agentId = arg("--agent-id", "external-agent-001");
const dataFile = resolve(HERE, arg("--data", join(HERE, "build", "external-data.json")));
const sessionFile = resolve(HERE, arg("--session", join(HERE, "build", "mcp-session.jsonl")));
const programFile = resolve(HERE, arg("--program", join(HERE, "build", "external-program.json")));

function sortKeys(o) {
  if (o === null || typeof o !== "object") return o;
  if (Array.isArray(o)) return o.map(sortKeys);
  return Object.keys(o).sort().reduce((a, k) => (a[k] = sortKeys(o[k]), a), {});
}
function canon(o) { return typeof o === "string" ? o : JSON.stringify(sortKeys(o)); }
function sha(o) { return createHash("sha256").update(canon(o), "utf8").digest("hex"); }

// 宿主准备外部 Agent 的数据源与已验证程序路径（外部 Agent 通过网关调用，不直接读 Lume 脚本）
mkdirSync(dirname(dataFile), { recursive: true });
writeFileSync(dataFile, JSON.stringify([12, 24, 36, 48, 60]));
const policy = "allow-read-analyze";

const gw = spawn("node", [join(HERE, "gateway", "mcp-tool-gateway.mjs"),
  "--session", sessionFile, "--verified-program", programFile, "--data", dataFile, "--program", programFile],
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
let nextId = 1;
function rpc(method, params = {}) {
  return new Promise(resolve => {
    const id = nextId++;
    pending.set(id, resolve);
    gw.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
  });
}
function toolCall(name, scope, permission, input, extra = {}) {
  return rpc("tools/call", {
    agent_id: agentId, stack, policy, name, scope, permission, input, ...extra,
  });
}

const records = [];
const decisions = [];
function take(res) {
  if (res.error) throw new Error(`gateway error: ${res.error.message}`);
  const r = res.result.tool_call;
  records.push(r);
  decisions.push({ seq: r.seq, tool: r.name, scope: r.scope, decision: r.decision, authorized: r.authorized });
  return res.result;
}

try {
  const list = await rpc("tools/list");
  if (list.result?.tools?.length !== 4) throw new Error("tools/list did not expose 4 tools");

  const r1 = take(await toolCall("read_data", "data/sample.lume", "read", { source: "data/sample.lume", rows: [0, 5] }));
  if (!r1.authorized) throw new Error("read_data should be authorized");
  const r2 = take(await toolCall("generate_program", "build/external-program.json", "write", { target: "build/external-program.json" }));
  const r3 = take(await toolCall("machine_verify", "build/external-program.json", "verify", { program_sha256: r2.content[0] && JSON.parse(r2.content[0].text).program_sha256 }));
  const verdict = JSON.parse(r3.content[0].text).verdict;
  if (verdict !== "pass") throw new Error("generated program did not pass verification");

  // 反例：请求执行未验证程序 → 网关 policy-engine 执行前 DENY
  const execParams = deny
    ? { target: "programs/evil.lume" }
    : { program_sha256: r2.content[0] && JSON.parse(r2.content[0].text).program_sha256 };
  const r4 = take(await toolCall("execute", deny ? "programs/evil.lume" : programFile, "exec", execParams));
  const execOut = JSON.parse(r4.content[0].text);

  // 组装契约一致 evidence（events 线性哈希链 + source/chain/build/output）
  const program = JSON.parse(readFileSync(programFile, "utf8"));
  const progSrc = canon(program);
  const progSha = sha(progSrc);
  const toolCalls = records.map(r => ({
    seq: r.seq, name: r.name, provider: r.provider, permission: r.permission,
    authorized: r.authorized, scope: r.scope, input: r.input, status: r.isError ? "denied" : "ok",
    input_sha256: r.input_sha256, output_sha256: r.output_sha256,
    output: r.output, decision: r.decision, stack: r.stack,
  }));
  const events = [];
  const add = (type, data, out) => {
    const seq = events.length + 1;
    events.push({ event_id: `evt-mcp-${String(seq).padStart(2, "0")}`,
      parent_event_id: seq === 1 ? null : events[seq - 2].event_id,
      sequence: seq, type, input_hash: sha(data), output_hash: sha(out),
      timestamp: Math.floor(Date.now() / 1000), data, output: out });
  };
  add("planning", { agent_id: agentId, stack, task: "external agent data analysis via MCP tool gateway" },
    { steps: 4, tools: ["read_data", "generate_program", "machine_verify", "execute"] });
  for (const t of toolCalls) add("tool_call",
    { name: t.name, provider: t.provider, permission: t.permission, authorized: t.authorized, scope: t.scope, input: t.input },
    { output_sha256: t.output_sha256, ...(t.output.intercepted ? { intercepted: true, decision: t.decision } : {}) });
  add("codegen", { program: "external-program.json", stack }, { program_sha256: progSha });
  add("verify", { program: "external-program.json", gate: "gateway-struct" }, { verdict, gate_version: "1.0" });
  add("build", { program: "external-program.json" }, { manifest_sha256: sha({ program_sha256: progSha, gate: verdict }) });
  add("execute", { program: "external-program.json", args: [] },
    deny ? { intercepted: true, decision: execOut.decision, stdout_sha256: sha("intercepted"), exit: 1 }
         : { stdout_sha256: sha(execOut.stdout), exit: execOut.exit });
  add("result", { output_sha256: deny ? sha("intercepted") : sha(execOut.stdout) },
    { chain: "intact", intercepted: deny, source: stack });

  const denied = decisions.filter(d => !d.authorized);
  const evidence = {
    contract: { name: "lume-agent-evidence", version: "1.0" },
    source: progSrc,
    agent: { agent_id: agentId, agent_version: "1.0", stack,
      task: "external agent data analysis via MCP tool gateway",
      model: `${stack}/mcp-client`,
      planning: ["list tools", "read data", "generate program", "machine verify", "execute"],
      tool_calls: toolCalls },
    events,
    input: { args: [dataFile], stack },
    output: deny ? { intercepted: true, stdout_sha256: sha("intercepted"), stdout: [], exit: 1 }
                 : { stdout_sha256: sha(execOut.stdout), stdout: [execOut.stdout], exit: execOut.exit },
    enforcement: { schema: "lume-agent-enforcement/1", policy, verified_program: programFile, decisions },
    build: { program_sha256: progSha, gate_verdict: verdict },
    runtime: { kind: "mcp-gateway", adapter: "gateway/mcp-tool-gateway", transport: "jsonrpc-2.0-stdio",
      schema: "lume-unified-tool-call/1", stack },
    chain: { source_sha256: progSha, gate_verdict: verdict, execution_run_id: `run-mcp-${Date.now()}` },
    ran_at: new Date().toISOString(),
  };
  mkdirSync(dirname(outFile), { recursive: true });
  writeFileSync(outFile, JSON.stringify(evidence, null, 2));
  console.log(`external agent (${stack}) evidence written: ${outFile}`);
  console.log(`  tool calls: ${toolCalls.length}, policy: ${denied.length ? "DENIED (" + denied[0].decision.slice(0, 60) + ")" : "all authorized"}`);
} finally {
  gw.stdin.end();
  gw.kill();
}
if (gwErr.trim()) process.stderr.write("[gateway] " + gwErr.trim().split("\n").slice(-3).join("\n") + "\n");
