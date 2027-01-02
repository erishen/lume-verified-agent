#!/usr/bin/env node
/**
 * mcp-tool-gateway.mjs — MCP-compatible Tool Gateway（P3 Stage 1）。
 *
 * JSON-RPC 2.0 over stdio：initialize / notifications/initialized / ping /
 * tools/list / tools/call。统一 Tool Call Schema 由 contracts/tool-call.schema.json
 * 派生 inputSchema；scope / permission / agent_id 由**服务端注册表与握手身份**决定，
 * 拒绝客户端在 arguments 中自述权限（防越权伪造）。
 *
 * 证据由网关侧独立 collector（gateway/evidence-collector.mjs）在会话结束时
 * 从会话 JSONL 组装，外部 Agent 不参与 evidence 组装（不自证）。
 *
 * 用法: node gateway/mcp-tool-gateway.mjs --session build/mcp-session.jsonl
 *       [--evidence evidence/mcp-gateway.json] [--verified-program build/external-program.json]
 *       [--policy allow-read-analyze] [--stack claude-code-like]
 *
 * 诚实口径：MCP-compatible 参考网关（stdio），非完整 MCP SDK / 生产网关；
 * 工具宿主为受限参考实现，容器/WASI 沙箱属于 P4。
 */
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync, appendFileSync, mkdirSync, existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import { createInterface } from "node:readline";
import { collectEvidence } from "./evidence-collector.mjs";
import { ensureExecKey, signExecutionReceipt } from "./execution-receipt.mjs";
import { applyTrustroot } from "./trustroot-apply.mjs";

const HERE = dirname(dirname(new URL(import.meta.url).pathname).replace(/^\/+/, "/"));
const argv = process.argv.slice(2);
const arg = (name, def) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : def; };
const sessionFile = resolve(HERE, arg("--session", join(HERE, "build", "mcp-session.jsonl")));
const evidenceFile = resolve(HERE, arg("--evidence", join(HERE, "evidence", "mcp-gateway.json")));
const policyDefault = arg("--policy", "allow-read-analyze");
const stackDefault = arg("--stack", "external-agent/1");
const agentId = arg("--agent-id", "mcp-external-agent-001");
const verifiedDefault = resolve(HERE, arg("--verified-program", "build/external-program.json"));
const dataFile = resolve(HERE, arg("--data", "build/external-data.json"));
const programFile = resolve(HERE, arg("--program", "build/external-program.json"));
// 执行宿主签名回执：私钥只在网关进程读取（chmod 600）；验证侧用外部公钥独立验签
const execKeyFile = resolve(HERE, arg("--exec-key", "build/exec-host.key"));
const execPubFile = resolve(HERE, arg("--exec-pub", "build/exec-host.pub"));
// 执行宿主独立管理域（容器/独立机器）：execute 经 HTTP 调用执行宿主，回执由执行宿主私钥签名；
// 未设置时退回本地执行宿主签名（向后兼容）。
const execHostUrl = arg("--exec-host-url", "");
const execKeyId = arg("--exec-key-id", "exec-host-key-1");
// 可信根存储（TR-2）：网关证据同样接入 append-only 日志 + 只读存储 + 可信时间戳
const trustrootEnabled = argv.includes("--trustroot");
const trustrootLog = arg("--append-log", "build/gw-append-log.jsonl");
const trustrootStore = arg("--store-dir", "store/gw-evidence");
const schemaPath = resolve(HERE, "contracts", "tool-call.schema.json");
const PROTOCOL_VERSION = "2025-03-26";
const SCHEMA_ID = "lume-unified-tool-call/1";
const SERVER_INFO = { name: "lume-verified-mcp-gateway", version: "1.1.0" };
const CLIENT_AUTHORITY_FIELDS = ["agent_id", "scope", "permission"];
mkdirSync(dirname(sessionFile), { recursive: true });
writeFileSync(sessionFile, "");   // 新会话
const execKeys = execHostUrl ? null : ensureExecKey(execKeyFile, execPubFile);
let lastGateVerdict = null;
// 参考数据源由服务端准备，外部 Agent 不直接写入数据文件
if (!existsSync(dataFile)) writeFileSync(dataFile, JSON.stringify([12, 24, 36, 48, 60]));

// Lume 源码程序（lang=lume）：网关接受真实 Lume 程序，经 lume-core 机器验证门
// （类型检查 + 三后端差分 + 语义核对 + fuzz）验证后，在受限宿主内执行。
const LUME_CORE_DIR = process.env.LUME_CORE ? resolve(process.env.LUME_CORE) : resolve(HERE, "..", "lume-core");
const LUME_BIN = process.env.LUME_BIN || join(LUME_CORE_DIR, "bin", "lume-core");
const LUME_GATE = join(LUME_CORE_DIR, "scripts", "verify-ai-lume.sh");
const lumeSourceFile = programFile.replace(/\.json$/, "") + ".lume";
const tail = (s, n = 2000) => { const t = String(s || "").trim(); return t.length > n ? "…" + t.slice(-n) : t; };
function readProgramLang() {
  try { return JSON.parse(readFileSync(programFile, "utf8")).lang || "describe"; } catch { return "describe"; }
}

function canon(o) { return typeof o === "string" ? o : JSON.stringify(sortKeys(o)); }
function sortKeys(o) {
  if (o === null || typeof o !== "object") return o;
  if (Array.isArray(o)) return o.map(sortKeys);
  return Object.keys(o).sort().reduce((a, k) => (a[k] = sortKeys(o[k]), a), {});
}
function sha(o) { return createHash("sha256").update(canon(o), "utf8").digest("hex"); }

// 服务端工具注册表：scope / permission 只从这里取，不接受客户端自述。
const TOOLS = [
  { name: "read_data", permission: "read", scope: "data/sample.lume", description: "read an authorized data source (policy-checked)" },
  { name: "generate_program", permission: "write", scope: "build/external-program.json", description: "generate an analysis program" },
  { name: "machine_verify", permission: "verify", scope: "build/external-program.json", description: "machine-verify the generated program" },
  { name: "execute", permission: "exec", scope: programFile, description: "execute only the verified program" },
];

// 从统一契约派生 MCP tools/list 的 inputSchema（去掉服务端专属权限字段）
function toolInputSchema() {
  const schema = JSON.parse(readFileSync(schemaPath, "utf8"));
  const props = { ...(schema.properties?.params?.properties || {}) };
  for (const k of [...CLIENT_AUTHORITY_FIELDS, "agent_id", "stack", "policy"])
    delete props[k];
  return { type: "object", properties: props, required: ["input"], additionalProperties: false };
}

let clientInfo = null;
let protocolVersion = null;
let initialized = false;
const inputSchema = toolInputSchema();

function validateRequest(req) {
  if (!req || req.jsonrpc !== "2.0" || typeof req.method !== "string") return "invalid JSON-RPC 2.0 request";
  if (!["initialize", "notifications/initialized", "ping", "tools/list", "tools/call"].includes(req.method))
    return "unsupported method";
  if (req.method === "notifications/initialized") return null;
  if (typeof req.id === "undefined") return "missing request id";
  if (req.method === "initialize") {
    const p = req.params || {};
    if (!p.protocolVersion || !p.clientInfo || !p.clientInfo.name) return "initialize requires protocolVersion and clientInfo.name";
  }
  if (req.method === "tools/call") {
    const p = req.params || {};
    if (!p.name || !TOOLS.some(t => t.name === p.name)) return "missing or unknown tool name";
    if (!(p.arguments && typeof p.arguments === "object") && !(p.input && typeof p.input === "object"))
      return "tools/call requires arguments object";
  }
  return null;
}

// 执行前授权：复用同一 policy-engine（与 Lume 主链、ABAC/列级/版本绑定一致）
function decide(p) {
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
    // 客户端自主程序：网关只做结构校验并落盘，不自造程序（真实 Agent 自主生成）。
    const clientProg = p.input && typeof p.input.program !== "undefined" ? p.input.program : null;
    let prog;
    if (clientProg !== null) {
      if (clientProg && clientProg.lang === "lume") {
        // 真实 Lume 源码程序：结构校验（非空源码）后落盘；正确性交给机器验证门，不在网关里做业务判定
        if (typeof clientProg.source !== "string" || !clientProg.source.trim())
          throw new Error("generate_program: invalid lume program (lang=lume requires a non-empty source string)");
        prog = { lang: "lume", label: String(clientProg.label || "external-lume-program"), source: clientProg.source };
        writeFileSync(lumeSourceFile, clientProg.source);
      } else if (clientProg && clientProg.op === "describe" && Array.isArray(clientProg.data)) {
        prog = clientProg;
      } else {
        throw new Error("generate_program: invalid program (op=describe, data: number[], or lang=lume, source: string)");
      }
    } else {
      // 向后兼容：脚本化驱动（external-agent.mjs）不传 program → 网关按参考数据生成
      const arr = JSON.parse(readFileSync(dataFile, "utf8"));
      prog = { op: "describe", label: "external-agent-sample", data: arr };
    }
    const src = canon(prog);
    mkdirSync(dirname(programFile), { recursive: true });
    writeFileSync(programFile, src);
    return { target: programFile, program_sha256: sha(src) };
  }
  if (p.name === "machine_verify") {
    const prog = JSON.parse(readFileSync(programFile, "utf8"));
    if (prog.lang === "lume") {
      const src = readFileSync(lumeSourceFile, "utf8");
      const r = spawnSync("bash", [LUME_GATE, lumeSourceFile], {
        encoding: "utf8", env: { ...process.env, LUME_BIN }, timeout: 180000,
      });
      const out = `${r.stdout || ""}${r.stderr || ""}`;
      const program_sha256 = sha(canon(prog));
      if (r.status === 0) {
        return { verdict: "pass", gate: "lume-core/verify-ai-lume.sh", program_sha256,
          source_sha256: sha(src), gate_output: tail(out) };
      }
      // 反例回喂：把 gate 的第一条 FAIL 原因作为可修复的诊断返回给 Agent
      const failLine = out.split("\n").find(l => /^FAIL:/.test(l.trim())) || tail(out, 500);
      return { verdict: "reject", gate: "lume-core/verify-ai-lume.sh", program_sha256,
        source_sha256: sha(src),
        reason: r.status === 2 ? `machine gate could not run: ${failLine}` : failLine.trim(),
        gate_output: tail(out) };
    }
    const structural = prog.op === "describe" && Array.isArray(prog.data) && prog.data.every(x => typeof x === "number");
    if (!structural)
      return { verdict: "reject", reason: "invalid program structure (op=describe, data: number[])", program_sha256: sha(canon(prog)) };
    const neg = prog.data.filter(x => x < 0);
    if (neg.length)
      return { verdict: "reject", reason: `data contains ${neg.length} negative value(s): [${neg.join(", ")}] — filter anomalies before execution`, program_sha256: sha(canon(prog)) };
    return { verdict: "pass", program_sha256: sha(canon(prog)) };
  }
  if (p.name === "execute") {
    const prog = JSON.parse(readFileSync(programFile, "utf8"));
    if (prog.lang === "lume") {
      // 只执行通过机器验证门的程序：未验证/被拒 → 执行前拦截，无副作用
      if (lastGateVerdict !== "pass")
        return { error: `execute aborted: lume program has not passed the machine gate (gate_verdict=${lastGateVerdict || "none"})`, exit: 1, stdout: "" };
      // 下沉 P4 受限 Worker：环境白名单 + 路径白名单 + RLIMIT_CPU/FSIZE + 墙钟超时 + stdout 上限
      const sbReq = join(HERE, "build", "sandbox-request-lume.json");
      const sbOut = join(HERE, "build", "sandbox-lume-result.json");
      writeFileSync(sbReq, JSON.stringify({ action: "run_lume", tool: "execute", path: lumeSourceFile }));
      const sr = spawnSync("node", [join(HERE, "sandbox", "sandbox-worker.mjs"),
        "--request", sbReq, "--lume-bin", LUME_BIN, "-o", sbOut], { encoding: "utf8", cwd: HERE });
      let audit = null;
      try { audit = JSON.parse(readFileSync(sbOut, "utf8")); } catch { /* worker failed */ }
      const sandboxSummary = audit ? { action: audit.action, tool: audit.tool, allowed: audit.allowed,
        denied_attempts: audit.denied_attempts, isolation: audit.isolation, resource_limits: audit.resource_limits } : null;
      if (!audit || !audit.allowed) {
        return { error: `sandbox denied: ${(audit?.denied_attempts || [tail(sr.stderr || "sandbox worker failed", 300)]).join("; ")}`,
          exit: 1, stdout: "", sandbox: sandboxSummary };
      }
      const out = audit.output || {};
      return { stdout: String(out.stdout || ""), exit: out.exit ?? 1, sandbox: sandboxSummary,
        ...(out.exit !== 0 ? { error: tail(out.stderr || "lume execution failed", 500) } : {}) };
    }
    if (!(prog.op === "describe" && Array.isArray(prog.data)))
      return { error: "no verified program to execute", exit: 1, stdout: "" };
    const neg = prog.data.filter(x => x < 0);
    if (neg.length)
      return { error: `execute aborted: data contains ${neg.length} negative value(s)`, exit: 1, stdout: "" };
    const mean = prog.data.reduce((a, b) => a + b, 0) / prog.data.length;
    return { stdout: `mean = ${mean}`, exit: 0 };
  }
  throw new Error("unknown tool");
}

// MCP 参数 → 内部统一参数；权限字段全部由服务端注册表决定。
function normalizeToolParams(p) {
  const args = p.arguments || {};
  const toolDef = TOOLS.find(t => t.name === p.name);
  const spoof = CLIENT_AUTHORITY_FIELDS.some(k => typeof args[k] !== "undefined");
  const stack = (clientInfo && clientInfo.name) || p.stack || stackDefault;
  const input = typeof args.input !== "undefined" ? args.input : args;
  let scope = toolDef.scope;
  // 目标程序由服务端与已验证程序比对决定；客户端只能给 target 提示，不能声明 scope。
  const target = typeof args.target !== "undefined" ? args.target : (args.input && args.input.target);
  if (p.name === "execute" && typeof target !== "undefined") {
    if (resolve(HERE, String(target)) !== verifiedDefault) scope = String(target);
  }
  return {
    name: p.name,
    agent_id: (clientInfo && clientInfo.instanceId) || agentId,
    stack,
    policy: typeof args.policy !== "undefined" ? String(args.policy) : policyDefault,
    scope,
    permission: toolDef.permission,
    input,
    data_range: args.data_range,
    data_max_rows: args.data_max_rows,
    allowed_cols: args.allowed_cols,
    auth_data_binding: args.auth_data_binding,
    current_data_binding: args.current_data_binding,
    verified_program: args.verified_program,
    authority_violation: spoof,
    mcp_mode: typeof p.arguments !== "undefined",
  };
}

async function handle(req) {
  const schemaErr = validateRequest(req);
  if (schemaErr) return { jsonrpc: "2.0", id: req?.id ?? null, error: { code: -32600, message: schemaErr } };

  if (req.method === "notifications/initialized") {
    initialized = true;
    return null;   // JSON-RPC notification: no response
  }
  if (req.method === "initialize") {
    clientInfo = req.params.clientInfo;
    protocolVersion = req.params.protocolVersion;
    initialized = false;
    return { jsonrpc: "2.0", id: req.id,
      result: { protocolVersion: PROTOCOL_VERSION, capabilities: { tools: {} }, serverInfo: SERVER_INFO } };
  }
  if (req.method === "ping") return { jsonrpc: "2.0", id: req.id, result: {} };
  if (req.method === "tools/list") {
    return { jsonrpc: "2.0", id: req.id,
      result: { tools: TOOLS.map(t => ({ name: t.name, permission: t.permission, scope: t.scope,
        description: t.description, inputSchema })), schema: SCHEMA_ID, protocolVersion: PROTOCOL_VERSION } };
  }

  const p = normalizeToolParams(req.params);
  const decision = p.authority_violation
    ? "DENY:client authority fields (agent_id/scope/permission) not accepted"
    : decide(p);
  const authorized = decision === "ALLOW";
  let output, isError = false;
  let remoteReceipt = null;
  const prev = existsSync(sessionFile) && readFileSync(sessionFile, "utf8").trim().split("\n").filter(Boolean);
  const nextSeq = (prev ? prev.length : 0) + 1;

  if (!authorized) {
    // 执行前拦截：不调用 hostExec，无副作用
    output = { intercepted: true, decision, tool: p.name, scope: p.scope };
    isError = true;
  } else if (p.name === "execute" && execHostUrl && readProgramLang() !== "lume") {
    // 执行宿主独立管理域：HTTP 调用执行宿主容器（回执由执行宿主私钥签名）
    try {
      const body = { call_id: nextSeq, program: JSON.parse(readFileSync(programFile, "utf8")),
        data_raw: readFileSync(dataFile, "utf8"), gate_verdict: lastGateVerdict };
      const r = await fetch(execHostUrl.replace(/\/$/, "") + "/execute", {
        method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
      const j = await r.json();
      if (!r.ok) { output = { error: j.error || `execution host HTTP ${r.status}`, exit: 1, stdout: "" }; isError = true; }
      else {
        output = { stdout: j.stdout, exit: j.exit, ...(j.error ? { error: j.error } : {}) };
        remoteReceipt = j.receipt || null;
      }
    } catch (e) {
      output = { error: `execution host unreachable: ${e.message}`, exit: 1, stdout: "" };
      isError = true;
    }
  } else {
    try {
      output = hostExec(p);
      if (output.verdict === "reject") isError = true;
    } catch (e) {
      output = { error: String(e.message || e) };
      isError = true;
    }
  }

  if (p.name === "machine_verify" && output.verdict) lastGateVerdict = output.verdict;

  const record = {
    seq: nextSeq,                 // 由 session 写入时编号
    program_lang: readProgramLang(),
    name: p.name, provider: "mcp-tool-gateway", permission: p.permission,
    agent_id: p.agent_id, stack: p.stack, policy: p.policy,
    scope: p.scope, authority_source: p.mcp_mode ? "server-registry" : "legacy-client",
    authority_violation: p.authority_violation || false,
    authorized, decision, input: p.input,
    input_sha256: sha(p.input || {}), output_sha256: sha(output),
    output, isError,
  };
  // 执行宿主签名回执：把 Gateway Observation（seq/授权）与 Server Execution Record（程序/数据/stdout/exit/gate）绑定
  if (p.name === "execute" && authorized) {
    if (remoteReceipt) {
      record.execution_receipt = remoteReceipt;   // 执行宿主容器签名（私钥只在执行宿主）
    } else if (execKeys) {
      const progNow = JSON.parse(readFileSync(programFile, "utf8"));
      record.execution_receipt = signExecutionReceipt(execKeys.priv, execKeys.pub, {
        seq: record.seq,
        program_sha256: sha(canon(progNow)),
        data_sha256: sha(readFileSync(dataFile, "utf8")),
        stdout_sha256: sha(String(output.stdout || "")),
        exit: output.exit ?? (isError ? 1 : 0),
        gate_verdict: lastGateVerdict,
        executed_at: new Date().toISOString(),
        host: "gateway-tool-host",
      }, execKeyId);
    }
  }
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
// 信号处理必须在 for-await 之前注册：for-await 阻塞等待 stdin，循环后的代码到
// stdin EOF 才执行——注册放循环后等于永不生效（MCP 长连接被外部终止时丢证据）。
// SIGTERM/SIGINT（客户端/宿主终止进程）与 stdin EOF（客户端优雅关闭）都触发，
// 保证 MCP 长连接会话被外部中断时证据仍落地（真实 Agent 接入的健壮性）。
let finalized = false;
function writeEvidence(reason) {
  if (finalized) return; finalized = true;
  if (!clientInfo) return;
  try {
    const ev = collectEvidence({
      sessionFile, programFile, dataFile, policy: policyDefault,
      clientInfo, protocolVersion, serverInfo: SERVER_INFO,
      schema: SCHEMA_ID, transport: "mcp-1.0-stdio",
      evidenceFile,
    });
    process.stderr.write(`[gateway-collector] evidence written (${reason}): ${ev}\n`);
    if (trustrootEnabled) {
      const tr = applyTrustroot(ev, {
        appendLog: resolve(HERE, trustrootLog),
        storeDir: resolve(HERE, trustrootStore),
      });
      process.stderr.write(`[gateway-trustroot] append_log=${tr.append_log} store=${tr.store} trusted_ts=${tr.trusted_ts}\n`);
    }
  } catch (e) {
    process.stderr.write(`[gateway-collector] failed (${reason}): ${e.message}\n`);
    process.exitCode = 1;
  }
}
process.on("SIGTERM", () => { writeEvidence("SIGTERM"); process.exit(); });
process.on("SIGINT", () => { writeEvidence("SIGINT"); process.exit(); });
for await (const line of rl) {
  if (!line.trim()) continue;
  let req;
  try { req = JSON.parse(line); } catch { process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "parse error" } }) + "\n"); continue; }
  const res = await handle(req);
  if (res) process.stdout.write(JSON.stringify(res) + "\n");
}
writeEvidence("stdin-EOF");
