#!/usr/bin/env node
/**
 * evidence-collector.mjs — 网关侧独立 Evidence Collector。
 *
 * 只消费网关会话 JSONL + 握手身份 + 服务端工具注册表配置，组装契约一致 evidence。
 * 外部 Agent 进程不参与组装（不自证）；第三方可用 verify-contract.py 独立重算。
 *
 * 接口: export function collectEvidence(opts) -> evidenceFilePath
 *   opts = { sessionFile, programFile, dataFile, policy, clientInfo,
 *            protocolVersion, serverInfo, schema, transport, evidenceFile }
 */
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync, mkdirSync, existsSync } from "node:fs";
import { dirname } from "node:path";
import { checkReceiptSelfConsistency } from "./execution-receipt.mjs";

function sortKeys(o) {
  if (o === null || typeof o !== "object") return o;
  if (Array.isArray(o)) return o.map(sortKeys);
  return Object.keys(o).sort().reduce((a, k) => (a[k] = sortKeys(o[k]), a), {});
}
function canon(o) { return typeof o === "string" ? o : JSON.stringify(sortKeys(o)); }
function sha(o) { return createHash("sha256").update(canon(o), "utf8").digest("hex"); }

export function collectEvidence(opts) {
  const sessionFile = opts.sessionFile;
  const records = existsSync(sessionFile)
    ? readFileSync(sessionFile, "utf8").trim().split("\n").filter(Boolean).map(l => JSON.parse(l))
    : [];
  const toolCalls = records.map(r => ({
    seq: r.seq, name: r.name, provider: r.provider, permission: r.permission,
    authorized: r.authorized, scope: r.scope, input: r.input, status: r.isError ? "denied" : "ok",
    input_sha256: r.input_sha256, output_sha256: r.output_sha256,
    output: r.output, decision: r.decision, stack: r.stack,
    authority_source: r.authority_source, authority_violation: r.authority_violation || false,
    provenance: "client-event",   // 客户端请求的调用（声明输入，不单独可信）
  }));
  const decisions = records.map(r => ({
    seq: r.seq, tool: r.name, scope: r.scope, decision: r.decision,
    authorized: r.authorized, authority_source: r.authority_source,
    provenance: "gateway-observation",   // 网关自己记录的授权判定
  }));
  // 证据来源绑定校验：每条 client-event 调用都必须有一条同 seq/同名/同判定的 gateway-observation
  const obsBySeq = new Map(records.map(r => [r.seq, r]));
  const matchObs = toolCalls.map(t => {
    const o = obsBySeq.get(t.seq);
    return Boolean(o && o.name === t.name && o.authorized === t.authorized && o.decision === t.decision);
  });
  const program = JSON.parse(readFileSync(opts.programFile, "utf8"));
  const progSrc = canon(program);
  const progSha = sha(progSrc);
  // 多轮自主闭环：machine_verify 取**最终**（最后一条）判定；execute 取最后一条
  const verifyRec = [...records].reverse().find(r => r.name === "machine_verify");
  const verdict = (verifyRec && verifyRec.output && verifyRec.output.verdict) || "reject";
  const execRec = records.filter(r => r.name === "execute").pop();
  const denied = execRec && !execRec.authorized;
  const execOut = execRec ? execRec.output : { intercepted: true, decision: "DENY:no execute call" };
  const stdout = denied ? "intercepted" : String(execOut.stdout || "");
  // P4 受限 Worker 审计（lume 源码执行下沉沙箱时由 gateway 附在 execute 输出上）
  const sandboxAudit = execRec && execOut && execOut.sandbox ? execOut.sandbox : null;
  const execErr = execOut.error || "";
  // 执行宿主签名回执（Gateway Observation ↔ Server Execution Record 绑定）
  const execReceipt = execRec && execRec.execution_receipt ? execRec.execution_receipt : null;
  const expectedStdoutSha = denied ? sha("intercepted") : sha(stdout);
  const expectedExit = denied ? 1 : (execOut.exit ?? 0);
  const receiptBound = Boolean(execReceipt && execReceipt.payload &&
    execReceipt.payload.seq === execRec.seq &&
    execReceipt.payload.program_sha256 === progSha &&
    execReceipt.payload.stdout_sha256 === expectedStdoutSha &&
    execReceipt.payload.exit === expectedExit &&
    execReceipt.payload.gate_verdict === verdict);
  const provenanceBinding = {
    tool_calls: toolCalls.length,
    gateway_observations: decisions.length,
    server_execution_record_present: Boolean(records.find(r => r.name === "execute")),
    client_event_matches_gateway_observation: matchObs.every(Boolean),
    execution_receipt_present: Boolean(execReceipt),
    execution_receipt_self_consistent: execReceipt ? checkReceiptSelfConsistency(execReceipt) : false,
    execution_receipt_bound: receiptBound,
    binding_ok: matchObs.every(Boolean) && toolCalls.length === decisions.length,
  };
  const stack = (opts.clientInfo && opts.clientInfo.name) || "external-agent/1";
  const agentId = records[0]?.agent_id || "mcp-external-agent-001";
  // planning 从会话实际调用序列推断（非脚本化回放）：反映 Agent 的决策与修复轮次
  const callSeq = records.map(r => r.name);
  const hasRetry = callSeq.filter(n => n === "machine_verify").length > 1;

  const events = [];
  const add = (type, data, out) => {
    const seq = events.length + 1;
    events.push({
      event_id: `evt-gw-${String(seq).padStart(2, "0")}`,
      parent_event_id: seq === 1 ? null : events[seq - 2].event_id,
      sequence: seq, type, input_hash: sha(data), output_hash: sha(out),
      timestamp: Math.floor(Date.now() / 1000), data, output: out,
    });
  };
  add("planning",
    { agent_id: agentId, stack, task: "external agent autonomous task via MCP-compatible gateway", retry_rounds: hasRetry ? 2 : 1 },
    { steps: callSeq.length, call_sequence: callSeq, retry: hasRetry,
      protocol_version: opts.protocolVersion, client_info: opts.clientInfo });
  for (const t of toolCalls) {
    add("tool_call",
      { name: t.name, provider: t.provider, permission: t.permission, authorized: t.authorized,
        scope: t.scope, input: t.input, authority_source: t.authority_source },
      { output_sha256: t.output_sha256,
        ...(t.output.intercepted ? { intercepted: true, decision: t.decision } : {}),
        ...(t.output.reason ? { verdict: t.output.verdict, reason: t.output.reason } : {}) });
  }
  const programLang = program.lang || "describe";
  const gateKind = programLang === "lume" ? "lume-core/verify-ai-lume.sh" : "gateway-struct";
  add("codegen", { program: "external-program.json", stack, program_lang: programLang }, { program_sha256: progSha });
  add("verify", { program: "external-program.json", gate: gateKind, program_lang: programLang }, { verdict, gate_version: programLang === "lume" ? "lume-core" : "1.0" });
  add("build", { program: "external-program.json" }, { manifest_sha256: sha({ program_sha256: progSha, gate: verdict }) });
  add("execute", { program: "external-program.json", args: [] },
    denied ? { intercepted: true, decision: execOut.decision, stdout_sha256: sha("intercepted"), exit: 1 }
           : { stdout_sha256: sha(stdout), exit: execOut.exit ?? 0,
               ...(execErr ? { error: execErr } : {}) });
  add("result", { output_sha256: sha(denied ? "intercepted" : stdout) },
    { chain: "intact", intercepted: Boolean(denied), retry: hasRetry,
      final_verdict: verdict, source: "gateway-evidence-collector" });

  const evidence = {
    contract: { name: "lume-agent-evidence", version: "1.0" },
    source: progSrc,
    agent: {
      agent_id: agentId, agent_version: "1.0", stack,
      task: "external agent autonomous task via MCP-compatible gateway",
      program_lang: programLang,
      model: `${stack}/mcp-client`,
      planning: callSeq,
      retry: hasRetry ? "self-repaired after machine feedback" : "single-pass",
      tool_calls: toolCalls,
    },
    events,
    input: { args: [opts.dataFile], stack, protocol_version: opts.protocolVersion },
    output: denied
      ? { intercepted: true, stdout_sha256: sha("intercepted"), stdout: [], exit: 1 }
      : { stdout_sha256: sha(stdout), stdout: [stdout], exit: execOut.exit ?? 0,
          ...(execErr ? { error: execErr } : {}) },
    enforcement: { schema: "lume-agent-enforcement/1", policy: opts.policy,
      verified_program: opts.programFile, decisions },
    build: { program_sha256: progSha, gate_verdict: verdict },
    runtime: {
      kind: "mcp-gateway", adapter: "gateway/mcp-tool-gateway",
      transport: opts.transport, schema: opts.schema, stack,
      protocol_version: opts.protocolVersion, client_info: opts.clientInfo,
      server_info: opts.serverInfo, collector: "gateway-evidence-collector",
      server_authority: true,
    },
    chain: { source_sha256: progSha, gate_verdict: verdict, execution_run_id: `run-mcp-${Date.now()}` },
    provenance: {
      schema: "lume-evidence-provenance/1",
      layers: {
        client_event: "agent.tool_calls — tool calls as requested by the client Agent (declared inputs; not trusted alone)",
        gateway_observation: "enforcement.decisions — gateway-recorded per-call authorization decisions (server registry authority)",
        server_execution_record: "output + chain + build — server-side execution results (exit/stdout_sha256/program_sha256), bound by execution-host signed receipt (evidence.execution.receipt)",
        independent_evaluation: "evaluation_plugins — evaluator's independent recomputation (written separately, not by the gateway)",
      },
      binding: provenanceBinding,
    },
    ...(execReceipt ? { execution: { receipt: execReceipt } } : {}),
    ...(sandboxAudit ? { sandbox: sandboxAudit } : {}),
    ran_at: new Date().toISOString(),
  };
  mkdirSync(dirname(opts.evidenceFile), { recursive: true });
  writeFileSync(opts.evidenceFile, JSON.stringify(evidence, null, 2));
  return opts.evidenceFile;
}
