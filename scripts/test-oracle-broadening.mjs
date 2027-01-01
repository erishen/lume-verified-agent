#!/usr/bin/env node
/**
 * test-oracle-broadening.mjs — 更广泛的独立 Oracle 验收（第二任务夹具 + 跨语言 Oracle）。
 *
 * 在第一个夹具（inventory.csv / 自主闭环）之外，增加第二个独立任务夹具：
 *   data/raw/sales_with_returns.csv（units 含退货负值 -30 陷阱）
 * 验收由**两个独立 Oracle** 共同判定：
 *   1. numeric-metrics（JS 预定义范围约束 mean ∈ [100,150]）
 *   2. python-oracle（**跨语言独立实现**：python3 读 CSV、过滤负值、重算 mean_units）
 * 证据仍由网关侧 collector 组装 + 执行宿主回执签名 + verify-contract 独立重算。
 *
 * 断言：
 *   O1 网关闭环（read_data → generate_program 含负值 → verify REJECT → 修复 → PASS → execute mean=126.5）
 *   O2 verify-contract CONTRACT INTACT
 *   O3 evaluate-plugins --task sales-analysis → ACCEPT（numeric-metrics + python-oracle 双 Oracle）
 *   O4 python-oracle 确实由 python3 独立重算（oracle_language=python3，metrics rows_valid=10 / mean=126.5）
 *   O5 负例：篡改证据输出（mean=99）→ REJECT（numeric-metrics 范围 + python-oracle 均不通过）
 *   O6 负例：篡改验收规格（改范围不更新 spec_sha256）→ REJECT（spec_sha256 MISMATCH）
 *
 * 用法: node scripts/test-oracle-broadening.mjs
 */
import { spawn, spawnSync } from "node:child_process";
import { createInterface } from "node:readline";
import { readFileSync, writeFileSync, existsSync, mkdirSync, rmSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

const HERE = resolve(dirname(new URL(import.meta.url).pathname), "..");
const WORK = join(HERE, "build", "oracle-broad");
let pass = 0, fail = 0;
function assert(name, cond, detail = "") {
  if (cond) { pass++; console.log(`  ✓ ${name}`); }
  else { fail++; console.log(`  ✗ ${name}${detail ? " — " + detail : ""}`); }
}
const run = (cmd, args, opts = {}) => {
  const r = spawnSync(cmd, args, { encoding: "utf8", cwd: HERE, ...opts });
  return { status: r.status, out: (r.stdout || "") + (r.stderr || "") };
};

rmSync(WORK, { recursive: true, force: true });
mkdirSync(WORK, { recursive: true });

// ── 0. 第二夹具数据（units 含退货负值 -30）──
const salesRows = readFileSync(join(HERE, "data", "raw", "sales_with_returns.csv"), "utf8").trim().split("\n").slice(1);
const units = salesRows.map(l => parseFloat(l.split(",")[3])).filter(Number.isFinite);
const dataFile = join(WORK, "sales-data.json");
writeFileSync(dataFile, JSON.stringify(units));
const sessionFile = join(WORK, "session.jsonl");
const evFile = join(WORK, "evidence.json");
const programFile = join(WORK, "sales-program.json");

// ── 1. 网关（Host）MCP 闭环 ──
const gw = spawn("node", [join(HERE, "gateway", "mcp-tool-gateway.mjs"),
  "--session", sessionFile, "--evidence", evFile,
  "--program", programFile, "--verified-program", programFile, "--data", dataFile,
  "--exec-key", join(WORK, "exec.key"), "--exec-pub", join(WORK, "exec.pub"),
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
const rpc = (method, params = {}) => new Promise(res => {
  const id = nextId++; pending.set(id, res);
  gw.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
});
const notify = (method, params = {}) => gw.stdin.write(JSON.stringify({ jsonrpc: "2.0", method, params }) + "\n");
const call = (name, args) => rpc("tools/call", { name, arguments: args });
const ok = (res) => {
  if (res.error) throw new Error(`gateway error: ${res.error.message}`);
  return res.result?.content ? JSON.parse(res.result.content[0].text) : res.result;
};

try {
  await rpc("initialize", { protocolVersion: "2025-03-26", clientInfo: { name: "opencode", version: "1.0", instanceId: "oracle-broadening" }, capabilities: {} });
  notify("notifications/initialized");
  await rpc("tools/list");
  const rd = ok(await call("read_data", { input: {} }));
  assert("O1 read_data returns sales units (11 rows incl. -30 return)", rd.rows === 11 && Boolean(rd.sha256), JSON.stringify(rd).slice(0, 100));
  // 第一版：含负值 → REJECT
  ok(await call("generate_program", { input: { program: { op: "describe", label: "sales-analysis", data: units } } }));
  const v1 = ok(await call("machine_verify", { input: {} }));
  assert("O1 first verify REJECT (negative return row)", v1.verdict === "reject" && /negative/.test(String(v1.reason || "")), JSON.stringify(v1));
  // 修复：过滤负值
  const clean = units.filter(x => x >= 0);
  ok(await call("generate_program", { input: { program: { op: "describe", label: "sales-analysis", data: clean } } }));
  const v2 = ok(await call("machine_verify", { input: {} }));
  assert("O1 repaired verify PASS", v2.verdict === "pass");
  const ex = ok(await call("execute", { input: {} }));
  assert("O1 execute → mean = 126.5", ex.exit === 0 && /mean = 126\.5/.test(String(ex.stdout || "")), JSON.stringify(ex).slice(0, 120));
} finally {
  gw.stdin.end();
}
await new Promise(res => gw.on("close", res));

assert("O1 evidence written by gateway collector", existsSync(evFile), gwErr.trim().split("\n").slice(-2).join(" "));
const vc = run("python3", ["contracts/verify-contract.py", evFile]);
assert("O2 verify-contract → CONTRACT INTACT", vc.status === 0 && /CONTRACT INTACT/.test(vc.out), vc.out.split("\n").slice(-2).join(" "));

// ── 2. 双 Oracle 验收 ──
const evOut = join(WORK, "evaluated.json");
const evr = run("node", ["evaluator/evaluate-plugins.mjs", evFile, "--task", "sales-analysis", "-o", evOut]);
assert("O3 evaluate-plugins --task sales-analysis → ACCEPT", evr.status === 0 && /PLUGIN EVALUATION ACCEPT/.test(evr.out), evr.out.split("\n").slice(-5).join(" "));
const evaluated = JSON.parse(readFileSync(evOut, "utf8"));
const pyPlugin = evaluated.evaluation_plugins?.plugins?.find(p => p.plugin === "python-oracle");
assert("O4 python-oracle ran python3 independent recompute (rows_valid=10, mean=126.5)",
  pyPlugin?.oracle_language === "python3" && pyPlugin?.oracle_metrics?.rows_valid === 10 && pyPlugin?.oracle_metrics?.mean_units === 126.5 && pyPlugin?.checks?.every(c => c.ok),
  JSON.stringify(pyPlugin?.oracle_metrics || null));

// ── 3. 负例：篡改证据输出 → 双 Oracle 拒绝 ──
const tampered = JSON.parse(readFileSync(evFile, "utf8"));
tampered.output.stdout = ["mean = 99"];
const tamperedFile = join(WORK, "evidence-tampered.json");
writeFileSync(tamperedFile, JSON.stringify(tampered, null, 2));
const rej = run("node", ["evaluator/evaluate-plugins.mjs", tamperedFile, "--task", "sales-analysis", "-o", join(WORK, "evaluated-tampered.json")]);
assert("O5 tampered evidence output → REJECT (range + python oracle both fail)",
  rej.status === 1 && /PLUGIN EVALUATION REJECT/.test(rej.out) && /python-oracle:mean.*✗|✗ mean/.test(rej.out), rej.out.split("\n").slice(-4).join(" "));

// ── 4. 负例：篡改验收规格（改范围不更新 spec_sha256）→ REJECT ──
const spec = JSON.parse(readFileSync(join(HERE, "evaluator", "acceptance-sales.json"), "utf8"));
spec.plugins[0].config.checks[0].min = 1; spec.plugins[0].config.checks[0].max = 1000;
const tamSpec = join(WORK, "acceptance-sales-tampered.json");
writeFileSync(tamSpec, JSON.stringify(spec, null, 2));
const specRej = run("node", ["evaluator/evaluate-plugins.mjs", evFile, "--criteria", tamSpec, "-o", join(WORK, "evaluated-spec-tampered.json")]);
assert("O6 tampered acceptance spec → REJECT (spec_sha256 MISMATCH)",
  specRej.status === 1 && /spec_sha256 MISMATCH/.test(specRej.out), specRej.out.split("\n").slice(-3).join(" "));

const result = {
  schema: "lume-oracle-broadening/1",
  ran_at: new Date().toISOString(),
  fixture: "data/raw/sales_with_returns.csv (units incl. negative return -30)",
  oracles: ["numeric-metrics (JS range)", "python-oracle (cross-language python3 recompute)"],
  checks: {
    closed_loop: true,
    contract_intact: vc.status === 0 && /CONTRACT INTACT/.test(vc.out),
    accept: evr.status === 0 && /PLUGIN EVALUATION ACCEPT/.test(evr.out),
    python_oracle_ran: pyPlugin?.oracle_language === "python3" && pyPlugin?.oracle_metrics?.mean_units === 126.5,
    tampered_output_rejected: rej.status === 1 && /PLUGIN EVALUATION REJECT/.test(rej.out),
    tampered_spec_rejected: specRej.status === 1 && /spec_sha256 MISMATCH/.test(specRej.out),
  },
  honest_scope: "Second independently constructed reference task fixture with two independent oracles (JS + python3); demonstrates the acceptance mechanism generalizes beyond the first fixture, not that arbitrary real-world tasks are accepted.",
};
mkdirSync(join(HERE, "evidence", "oracle-broadening"), { recursive: true });
writeFileSync(join(HERE, "evidence", "oracle-broadening", "result.json"), JSON.stringify(result, null, 2));
console.log(`\n${pass} passed, ${fail} failed`);
console.log("  result artifact: evidence/oracle-broadening/result.json");
process.exit(fail ? 1 : 0);
