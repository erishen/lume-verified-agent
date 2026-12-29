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

const HERE = dirname(dirname(new URL(import.meta.url).pathname).replace(/^\/+/, "/"));
const argv = process.argv.slice(2);
const arg = (name, def) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : def; };
const evFile = argv[0];
const criteriaFile = resolve(HERE, arg("--criteria", "evaluator/acceptance-plugins.json"));
const outFile = resolve(HERE, arg("-o", evFile || ""));
if (!evFile || !existsSync(evFile)) {
  console.error("usage: node evaluator/evaluate-plugins.mjs <evidence.json> [--criteria <file>] [-o <out>]");
  process.exit(2);
}
const evidence = JSON.parse(readFileSync(evFile, "utf8"));
const criteria = JSON.parse(readFileSync(criteriaFile, "utf8"));
const stdoutLines = (evidence.output?.stdout || []).map(String);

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
  results.push(mod.evaluate({ evidence, criteria, config, parseMetric, readData }));
}

const allChecks = results.flatMap(r => r.checks);
const verdict = allChecks.length > 0 && allChecks.every(c => c.ok) ? "accept" : "reject";
evidence.evaluation_plugins = {
  verdict, criteria_id: criteria.criteria_id,
  evaluator: "independent-evaluator-plugins",
  plugins: results,
  evaluated_at: new Date().toISOString(),
};
writeFileSync(outFile, JSON.stringify(evidence, null, 2));
console.log(`PLUGIN EVALUATION ${verdict.toUpperCase()} — ${criteria.criteria_id} (${allChecks.filter(c => c.ok).length}/${allChecks.length} checks, ${results.length} plugins)`);
for (const r of results) {
  for (const c of r.checks) console.log(`  [${r.plugin}] ${c.ok ? "✓" : "✗"} ${c.name}: actual=${c.actual} expected=${JSON.stringify(c.expected)}`);
}
process.exit(verdict === "accept" ? 0 : 1);
