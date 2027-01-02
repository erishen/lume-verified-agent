#!/usr/bin/env node
/**
 * evaluate-plugins.mjs — 插件化独立 Evaluator 运行器。
 *
 * 通过依赖注入（ctx = { evidence, criteria, config, parseMetric, readData }）
 * 加载 evaluator/plugins/ 下的独立验收插件（numeric-metrics / domain-rules /
 * oracle-diff），聚合各插件 checks 得出 verdict，写入
 * evidence.evaluation_plugins（附加字段），第三方可独立重跑对比。
 *
 * 用法:
 *   node evaluator/evaluate-plugins.mjs <evidence.json> [--criteria <file>] [-o <out>]
 *   exit 0 = accept；1 = reject；2 = 错误。
 *
 * 诚实口径：插件表达的是可形式化的领域规则与独立预言机；复杂业务决策
 * 仍需更丰富的领域规则、独立数据与测试预言机，不替代人工验收。
 */
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { createHash } from "node:crypto";

const HERE = dirname(dirname(new URL(import.meta.url).pathname).replace(/^\/+/, "/"));
const argv = process.argv.slice(2);
const arg = (name, def) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : def; };
const evFile = argv[0];
// 任务注册表解析：--task <type> 从 evaluator/tasks.json 取验收规格（不同任务注册自己的插件集）
const task = arg("--task");
let criteriaFile;
if (task) {
  const registry = JSON.parse(readFileSync(resolve(HERE, "evaluator/tasks.json"), "utf8"));
  const entry = registry.tasks?.[task];
  if (!entry) { console.error(`EVALUATOR TASK UNKNOWN: ${task} (not in evaluator/tasks.json)`); process.exit(2); }
  criteriaFile = resolve(HERE, entry.criteria);
  console.log(`task=${task} -> criteria=${entry.criteria}`);
} else {
  criteriaFile = resolve(HERE, arg("--criteria", "evaluator/acceptance-plugins.json"));
}
const outFile = resolve(HERE, arg("-o", evFile || ""));
if (!evFile || !existsSync(evFile)) {
  console.error("usage: node evaluator/evaluate-plugins.mjs <evidence.json> [--criteria <file>|--task <type>] [-o <out>]");
  process.exit(2);
}
const evidence = JSON.parse(readFileSync(evFile, "utf8"));
const criteria = JSON.parse(readFileSync(criteriaFile, "utf8"));

// 契约 canonical（sortKeys + JSON.stringify：字面 UTF-8 + ECMAScript 数字）——P0-1 对齐
function sortKeys(o) {
  if (o === null || typeof o !== "object") return o;
  if (Array.isArray(o)) return o.map(sortKeys);
  return Object.keys(o).sort().reduce((a, k) => (a[k] = sortKeys(o[k]), a), {});
}
function canon(o) { return typeof o === "string" ? o : JSON.stringify(sortKeys(o)); }
function sha(o) { return createHash("sha256").update(canon(o), "utf8").digest("hex"); }
// 验收规格自哈希（排除 spec_sha256 字段，避免自引用）：防「标准被篡改但指标通过」
function specHash(spec) {
  const { version, source, criteria_id, task: t, plugins } = spec;
  return sha({ version, source, criteria_id, task: t, plugins });
}
const stdoutLines = (evidence.output?.stdout || []).flatMap(s => String(s).split("\n"));

function parseMetric(name) {
  for (const line of stdoutLines) {
    const m = line.match(new RegExp("^" + name + "\\s*=\\s*([-0-9.]+)"));
    if (m) return parseFloat(m[1]);
  }
  return null;
}
// 独立数据源解析器（与 Agent 程序分离）
function readData(path) {
  const s = readFileSync(resolve(HERE, path), "utf8");
  const cols = {};
  for (const m of s.matchAll(/export let (\w+):\s*(string\[\]|float\[\]|int\[\])\s*=\s*\[([^\]]*)\]/g)) {
    const [, name, typ, body] = m;
    const vals = body.split(",").map(x => x.trim().replace(/^"|"$/g, "")).filter(Boolean);
    cols[name] = typ === "float[]" ? vals.map(Number) : typ === "int[]" ? vals.map(Number) : vals;
  }
  return cols;
}
// 文件原文读取（用于 data_sha 数据版本绑定重算；不信任 Agent 声明）
function readRaw(path) { return readFileSync(resolve(HERE, path), "utf8"); }

// 验收规格完整性：重算 spec_sha256（无版本/来源/自哈希的旧规格视为 tampered）
const specOk = criteria.spec_sha256 ? specHash(criteria) === criteria.spec_sha256 : false;
const specWhy = criteria.spec_sha256
  ? (specOk ? "spec_sha256 verified" : "spec_sha256 MISMATCH — acceptance standard tampered")
  : "no spec_sha256 — acceptance standard not self-hashed";

const results = [];
for (const spec of criteria.plugins || []) {
  let mod;
  try { mod = await import(join(HERE, "evaluator", "plugins", spec.module + ".mjs")); }
  catch (e) { console.error(`EVALUATOR PLUGIN LOAD FAIL: ${spec.module}: ${e.message}`); process.exit(2); }
  const config = { ...(spec.config || {}) };
  // 外部可注入独立预言机/领域数据（用于独立验收与反例）
  if (spec.module === "oracle-diff" && process.env.LUME_EVAL_ORACLE_DATA)
    config.oracle_data = process.env.LUME_EVAL_ORACLE_DATA;
  if (spec.module === "domain-rules" && process.env.LUME_EVAL_DOMAIN_DATA)
    config.rules = (config.rules || []).map(r =>
      r.kind === "category_consistency" ? { ...r, data: process.env.LUME_EVAL_DOMAIN_DATA } : r);
  results.push(mod.evaluate({ evidence, criteria, config, parseMetric, readData, readRaw }));
}

const allChecks = results.flatMap(r => r.checks);
// 规格完整性是前置条件：标准被篡改 → 无论指标是否通过，一律 reject（标准本身不可信）
const verdict = specOk && allChecks.length > 0 && allChecks.every(c => c.ok) ? "accept" : "reject";
evidence.evaluation_plugins = {
  verdict, criteria_id: criteria.criteria_id, criteria_version: criteria.version,
  criteria_source: criteria.source, spec_sha256_ok: specOk,
  evaluator: "independent-evaluator-plugins",
  plugins: results,
  evaluated_at: new Date().toISOString(),
};
writeFileSync(outFile, JSON.stringify(evidence, null, 2));
console.log(`PLUGIN EVALUATION ${verdict.toUpperCase()} — ${criteria.criteria_id} v${criteria.version} (${allChecks.filter(c => c.ok).length}/${allChecks.length} checks, ${results.length} plugins, spec ${specOk ? "INTACT" : "TAMPERED"})`);
for (const r of results) {
  for (const c of r.checks) console.log(`  [${r.plugin}] ${c.ok ? "✓" : "✗"} ${c.name}: actual=${c.actual} expected=${JSON.stringify(c.expected)}`);
}
if (!specOk) console.log(`  spec integrity: ${specWhy}`);
process.exit(verdict === "accept" ? 0 : 1);
