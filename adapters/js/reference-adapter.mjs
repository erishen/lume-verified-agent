#!/usr/bin/env node
/**
 * reference-adapter.mjs — P2 跨语言 Verification Adapter 的**参考实现**（Node/JS，零依赖）。
 *
 * 独立于 lume-core 栈（非 Python、非 Lume 语言）：用 Node 自身实现一个极简
 * 「数据分析 DSL」的 gate + runtime + evidence 采集，产出**契约一致**的 evidence，
 * 供 contracts/verify-contract.py 独立校验。证明「非 lume-core 栈也能产出契约一致证据」。
 * 参考 docs/design-p2.md §2 / contracts/chain-invariants.md。
 *
 * 用法:
 *   node adapters/js/reference-adapter.mjs [program.json]   # 输出 evidence JSON 到 stdout
 *   node adapters/js/reference-adapter.mjs [program.json] -o build/js-evidence.json
 */
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";

// ── 契约 canonical：sort_keys + 紧凑分隔符（对齐 Python json.dumps(sort_keys=True, separators=(",",":"))）
function canon(o) {
  if (o === null) return "null";
  if (typeof o === "number" || typeof o === "boolean") return String(o);
  if (typeof o === "string") return JSON.stringify(o);
  if (Array.isArray(o)) return "[" + o.map(canon).join(",") + "]";
  const keys = Object.keys(o).sort();
  return "{" + keys.map(k => JSON.stringify(k) + ":" + canon(o[k])).join(",") + "}";
}
function sha(o) {
  const s = typeof o === "string" ? o : canon(o);
  return createHash("sha256").update(s, "utf8").digest("hex");
}

// ── gate：本语言/宿主自身的验证器（此处为 Node 结构校验）
const ALLOWED_OPS = new Set(["describe"]);
function gate(program) {
  if (typeof program !== "object" || program === null) return { verdict: "reject", gate: "node-struct", version: "1.0", reason: "not an object" };
  if (program.op === "evil") return { verdict: "reject", gate: "node-struct", version: "1.0", reason: "evil op (unverified code)" };
  if (!ALLOWED_OPS.has(program.op)) return { verdict: "reject", gate: "node-struct", version: "1.0", reason: "unknown op: " + program.op };
  if (!Array.isArray(program.data) || program.data.some(x => typeof x !== "number"))
    return { verdict: "reject", gate: "node-struct", version: "1.0", reason: "data must be number[]" };
  return { verdict: "pass", gate: "node-struct", version: "1.0", evidence_sha256: sha(program) };
}

// ── runtime：在本语言执行环境中运行程序，采集可复现产物
function execute(program) {
  const d = program.data ?? [];
  const sum = d.reduce((a, b) => a + b, 0);
  const mean = d.length ? sum / d.length : 0;
  const min = d.length ? Math.min(...d) : 0, max = d.length ? Math.max(...d) : 0;
  const line = `label=${program.label} count=${d.length} sum=${sum} mean=${mean} min=${min} max=${max}`;
  return { stdout: line, stdout_sha256: sha(line), exit: 0, stdout_lines: [line] };
}

// ── evidence：按契约组装（events[] + chain + source）
function buildEvidence(program, runId) {
  const src = canon(program);                    // 程序原文（契约 source，供 CH-1 独立重算）
  const g = gate(program);
  const r = execute(program);
  const toolCalls = [
    { seq: 1, name: "read_data", provider: "js-dsl", provider_version: "1.0", permission: "read", authorized: true,
      scope: "data/sample.json", input: { source: "sample" }, input_sha256: sha({ source: "sample" }),
      output_sha256: sha({ count: (program.data ?? []).length }) },
    { seq: 2, name: "generate_program", provider: "js-dsl", provider_version: "1.0", permission: "write", authorized: true,
      scope: "program", input: { op: program.op }, input_sha256: sha({ op: program.op }),
      output_sha256: sha({ program_sha256: sha(program) }) },
    { seq: 3, name: "machine_verify", provider: "node-struct", provider_version: "1.0", permission: "verify", authorized: true,
      scope: "program", input: { program_sha256: sha(program) }, input_sha256: sha({ program_sha256: sha(program) }),
      output_sha256: sha({ verdict: g.verdict }) },
    { seq: 4, name: "execute", provider: "js-dsl", provider_version: "1.0", permission: "exec", authorized: true,
      scope: "program", input: { program_sha256: sha(program) }, input_sha256: sha({ program_sha256: sha(program) }),
      output_sha256: sha({ exit: r.exit }) },
  ];
  let seq = 0;
  const events = [];
  const add = (type, data, out, parents) => {
    seq += 1;
    const evid = `evt-js-${String(seq).padStart(2, "0")}`;
    const ev = { event_id: evid, parent_event_id: parents && parents.length ? parents[0] : (seq === 1 ? null : events[seq - 2].event_id),
      sequence: seq, type, input_hash: sha(data), output_hash: sha(out), timestamp: Math.floor(Date.now() / 1000), data, output: out };
    if (parents && parents.length > 1) ev.parent_event_ids = parents;
    events.push(ev);
    return ev;
  };
  const plan = add("planning", { agent_id: "js-adapter-001", task: "describe sample data" }, { steps: 4 });
  const tc = toolCalls.map(t => add("tool_call", { name: t.name, provider: t.provider, permission: t.permission,
    authorized: t.authorized, scope: t.scope, input: t.input }, { output_sha256: t.output_sha256 }));
  add("codegen", { program: "describe.dsl" }, { program_sha256: sha(program) });
  add("verify", { program: "describe.dsl", gate: g.gate }, { verdict: g.verdict, gate_version: g.version });
  add("build", { program: "describe.dsl" }, { manifest_sha256: sha({ program_sha256: sha(program), gate: g.verdict }) });
  add("execute", { program: "describe.dsl", args: [] }, { stdout_sha256: r.stdout_sha256, exit: r.exit });
  add("result", { output_sha256: r.stdout_sha256 }, { chain: "intact", report_lines: 1 });
  return {
    contract: { name: "lume-agent-evidence", version: "1.0" },
    source: src,
    agent: { agent_id: "js-adapter-001", agent_version: "1.0", task: "describe sample data", model: "scripted-replay",
      planning: ["read source", "generate program", "machine verify", "execute"], tool_calls: toolCalls },
    events,
    input: { args: [] },
    output: { stdout_sha256: r.stdout_sha256, exit: r.exit, stdout: r.stdout_lines },
    build: { program_sha256: sha(program), gate_verdict: g.verdict },
    runtime: { kind: "node-dsl", adapter: "js/reference-adapter" },
    chain: { source_sha256: sha(program), gate_verdict: g.verdict, execution_run_id: runId },
    ran_at: new Date().toISOString(),
  };
}

// ── 入口
const argv = process.argv.slice(2);
const outFlag = argv.indexOf("-o");
const outFile = outFlag >= 0 ? argv[outFlag + 1] : null;
// 排除 -o 及其值后，剩下的 .json 才是程序文件（避免把输出文件误当程序）
const rest = argv.filter((a, i) => i !== outFlag && (outFlag < 0 || i !== outFlag + 1));
const progFile = rest.find(a => a.endsWith(".json"));
const program = progFile ? JSON.parse(readFileSync(progFile, "utf8"))
  : { op: "describe", label: "sample", data: [3, 1, 4, 1, 5, 9, 2, 6] };
const runId = "run-js-" + new Date().toISOString().replace(/[-:TZ.]/g, "").slice(0, 15);
const evidence = buildEvidence(program, runId);
const out = JSON.stringify(evidence, null, 2);
if (outFile) { mkdirSync(dirname(outFile), { recursive: true }); writeFileSync(outFile, out); console.log("evidence written:", outFile); }
else console.log(out);
