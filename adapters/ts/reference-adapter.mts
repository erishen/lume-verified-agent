/**
 * reference-adapter.ts — P2 跨语言 Verification Adapter 的**参考实现**（TypeScript，非 lume-core 栈）。
 *
 * 用 TypeScript 类型化实现（Node 24 原生 type-stripping 运行，无需 tsc），对齐
 * docs/design-p2.md §2.2 的 VerificationAdapter 接口契约：gate / runtime / evidence 三件套，
 * 产出**契约一致**的 evidence，供 contracts/verify-contract.py 独立校验。
 * 契约 canonical：sort_keys + 紧凑分隔符（",",":"）——与 Python/JS/Rust 一致。
 *
 * 用法:
 *   node adapters/ts/reference-adapter.mts [program.json] [-o out.json]
 */
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";

// ── 契约类型（对齐 docs/design-p2.md §2.2）
type GateVerdict = {
  verdict: "pass" | "reject";
  gate: string;
  version: string;
  evidence_sha256?: string;
  reason?: string;
};
type ExecResult = { stdout: string; stdout_sha256: string; exit: number; stdout_lines: string[] };
type ToolCall = {
  seq: number; name: string; provider: string; provider_version: string;
  permission: string; authorized: boolean; scope: string;
  input: Record<string, unknown>; input_sha256: string; output_sha256: string;
};
type Ev = {
  event_id: string; parent_event_id: string | null; sequence: number; type: string;
  input_hash: string; output_hash: string; timestamp: number;
  data: Record<string, unknown>; output: Record<string, unknown>;
};
type Evidence = {
  contract: { name: string; version: string }; source: string;
  agent: { agent_id: string; agent_version: string; task: string; model: string;
           planning: string[]; tool_calls: ToolCall[] };
  events: Ev[]; input: Record<string, unknown>;
  output: { stdout_sha256: string; exit: number; stdout: string[] };
  build: { program_sha256: string; gate_verdict: string };
  runtime: { kind: string; adapter: string };
  chain: { source_sha256: string; gate_verdict: string; execution_run_id: string };
  ran_at: string;
};

// ── 契约 canonical：sort_keys + 紧凑（",",":"）——与 JS/Rust/Python 一致
function canon(o: unknown): string {
  if (o === null) return "null";
  if (typeof o === "number" || typeof o === "boolean") return String(o);
  if (typeof o === "string") return JSON.stringify(o);
  if (Array.isArray(o)) return "[" + o.map(canon).join(",") + "]";
  const keys = Object.keys(o as object).sort();
  return "{" + keys.map(k => JSON.stringify(k) + ":" + canon((o as Record<string, unknown>)[k])).join(",") + "}";
}
function sha(o: unknown): string {
  const s = typeof o === "string" ? o : canon(o);
  return createHash("sha256").update(s, "utf8").digest("hex");
}

// ── VerificationAdapter 接口契约（docs/design-p2.md §2.2）
interface VerificationAdapter {
  gate(program: Record<string, unknown>): GateVerdict;
  execute(program: Record<string, unknown>): ExecResult;
  evidence(input: { program: Record<string, unknown>; runId: string }): Evidence;
}

class ReferenceAdapter implements VerificationAdapter {
  // ① gate：本语言/宿主自身的验证器（此处为 TS 结构校验）
  gate(program: Record<string, unknown>): GateVerdict {
    const op = program.op;
    const data = program.data;
    const ok = op === "describe" && Array.isArray(data) && data.every(x => typeof x === "number");
    if (op === "evil") return { verdict: "reject", gate: "ts-struct", version: "1.0", reason: "evil op (unverified code)" };
    return { verdict: ok ? "pass" : "reject", gate: "ts-struct", version: "1.0",
             evidence_sha256: sha(program),
             reason: ok ? undefined : "program must be {op:'describe', data:[number]}" };
  }
  // ② runtime：在本语言执行环境中运行程序，采集可复现产物
  execute(program: Record<string, unknown>): ExecResult {
    const data = (program.data as number[]) ?? [];
    const count = data.length;
    const sum = data.reduce((a, b) => a + b, 0);
    const mean = count ? sum / count : 0;
    const min = count ? Math.min(...data) : 0;
    const max = count ? Math.max(...data) : 0;
    const label = (program.label as string) ?? "sample";
    const line = `label=${label} count=${count} sum=${sum} mean=${mean} min=${min} max=${max}`;
    return { stdout: line, stdout_sha256: sha(line), exit: 0, stdout_lines: [line] };
  }
  // ③ evidence：把 plan / tool_calls / gate / exec 组装成契约一致的 Evidence
  evidence(input: { program: Record<string, unknown>; runId: string }): Evidence {
    const { program, runId } = input;
    const src = canon(program);
    const g = this.gate(program);
    const r = this.execute(program);
    const progSha = sha(program);
    const toolCalls: ToolCall[] = [
      { seq: 1, name: "read_data", provider: "ts-dsl", provider_version: "1.0", permission: "read",
        authorized: true, scope: "data/sample.json", input: { source: "sample" },
        input_sha256: sha({ source: "sample" }), output_sha256: sha({ count: ((program.data as number[]) ?? []).length }) },
      { seq: 2, name: "generate_program", provider: "ts-dsl", provider_version: "1.0", permission: "write",
        authorized: true, scope: "program", input: { op: program.op },
        input_sha256: sha({ op: program.op }), output_sha256: sha({ program_sha256: progSha }) },
      { seq: 3, name: "machine_verify", provider: "ts-struct", provider_version: "1.0", permission: "verify",
        authorized: true, scope: "program", input: { program_sha256: progSha },
        input_sha256: sha({ program_sha256: progSha }), output_sha256: sha({ verdict: g.verdict }) },
      { seq: 4, name: "execute", provider: "ts-dsl", provider_version: "1.0", permission: "exec",
        authorized: true, scope: "program", input: { program_sha256: progSha },
        input_sha256: sha({ program_sha256: progSha }), output_sha256: sha({ exit: r.exit }) },
    ];
    const events: Ev[] = [];
    const add = (type: string, data: Record<string, unknown>, out: Record<string, unknown>): Ev => {
      const seq = events.length + 1;
      const ev: Ev = { event_id: `evt-ts-${String(seq).padStart(2, "0")}`,
        parent_event_id: seq === 1 ? null : events[seq - 2].event_id,
        sequence: seq, type, input_hash: sha(data), output_hash: sha(out),
        timestamp: Math.floor(Date.now() / 1000), data, output: out };
      events.push(ev); return ev;
    };
    add("planning", { agent_id: "ts-adapter-001", task: "describe sample data" }, { steps: 4 });
    for (const t of toolCalls) add("tool_call",
      { name: t.name, provider: t.provider, permission: t.permission, authorized: t.authorized,
        scope: t.scope, input: t.input }, { output_sha256: t.output_sha256 });
    add("codegen", { program: "describe.dsl" }, { program_sha256: progSha });
    add("verify", { program: "describe.dsl", gate: g.gate }, { verdict: g.verdict, gate_version: g.version });
    add("build", { program: "describe.dsl" }, { manifest_sha256: sha({ program_sha256: progSha, gate: g.verdict }) });
    add("execute", { program: "describe.dsl", args: [] }, { stdout_sha256: r.stdout_sha256, exit: r.exit });
    add("result", { output_sha256: r.stdout_sha256 }, { chain: "intact", report_lines: 1 });
    return {
      contract: { name: "lume-agent-evidence", version: "1.0" }, source: src,
      agent: { agent_id: "ts-adapter-001", agent_version: "1.0", task: "describe sample data",
        model: "scripted-replay", planning: ["read source", "generate program", "machine verify", "execute"],
        tool_calls: toolCalls },
      events, input: { args: [] },
      output: { stdout_sha256: r.stdout_sha256, exit: r.exit, stdout: r.stdout_lines },
      build: { program_sha256: progSha, gate_verdict: g.verdict },
      runtime: { kind: "ts-dsl", adapter: "ts/reference-adapter" },
      chain: { source_sha256: progSha, gate_verdict: g.verdict, execution_run_id: runId },
      ran_at: new Date().toISOString(),
    };
  }
}

// ── 入口
const argv = process.argv.slice(2);
const outFlag = argv.indexOf("-o");
const outFile = outFlag >= 0 ? argv[outFlag + 1] : null;
const rest = argv.filter((a, i) => i !== outFlag && (outFlag < 0 || i !== outFlag + 1));
const progFile = rest.find(a => a.endsWith(".json"));
const program: Record<string, unknown> = progFile
  ? JSON.parse(readFileSync(progFile, "utf8"))
  : { op: "describe", label: "sample", data: [3, 1, 4, 1, 5, 9, 2, 6] };
const runId = "run-ts-" + Date.now();
const adapter = new ReferenceAdapter();
const evidence: Evidence = adapter.evidence({ program, runId });
const out = JSON.stringify(evidence, null, 2);
if (outFile) { mkdirSync(dirname(outFile), { recursive: true }); writeFileSync(outFile, out); console.log("evidence written:", outFile); }
else console.log(out);
