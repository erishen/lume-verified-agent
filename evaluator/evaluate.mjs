#!/usr/bin/env node
/**
 * evaluate.mjs — 独立 Evaluator（任务交付可验证）。
 *
 * 不信任 Agent 的 planning/tool_calls 判断：独立解析 evidence.output.stdout 的
 * 执行指标（rows / total_units / mean_price），对照**预定义验收标准**
 * （evaluator/acceptance-criteria.json），判定任务结果是否满足验收条件。
 * 产出 evidence.evaluation（附加字段），第三方可独立重跑本 evaluator 对比 verdict。
 *
 * 这是「执行过程可审计 → 任务交付可验证」的升级：即使链条完整（授权 + 工具调用 +
 * 哈希 + gate pass + execute ok），若 Agent 选错数据源/方法导致结果不满足验收标准，
 * 本 Evaluator 独立判定 reject——完整 Evidence ≠ 正确 Agent。
 *
 * 用法: node evaluator/evaluate.mjs <evidence.json> [--criteria <file>] [-o <out>]
 *   exit 0 = accept；1 = reject；2 = 错误。
 */
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { dirname } from "node:path";

const argv = process.argv.slice(2);
const oi = argv.indexOf("-o");
const skip = new Set([oi, oi >= 0 ? oi + 1 : -1]);
const evFile = argv.find(a => a.endsWith(".json") && !skip.has(argv.indexOf(a)));
const ci = argv.indexOf("--criteria");
const criteriaFile = ci >= 0 ? argv[ci + 1] : new URL("./acceptance-criteria.json", import.meta.url);
const outFile = oi >= 0 ? argv[oi + 1] : evFile;
if (!evFile || !existsSync(evFile)) { console.error("usage: node evaluator/evaluate.mjs <evidence.json> [--criteria <file>] [-o <out>]"); process.exit(2); }

const evidence = JSON.parse(readFileSync(evFile, "utf8"));
const criteria = JSON.parse(readFileSync(criteriaFile, "utf8"));
const stdoutLines = (evidence.output?.stdout || []).map(String);

// 独立解析执行指标（不信任 Agent 判断）
function metric(name) {
  for (const line of stdoutLines) {
    const m = line.match(new RegExp("^" + name + "\\s*=\\s*([-0-9.]+)"));
    if (m) return parseFloat(m[1]);
  }
  return null;
}

const checks = [];
for (const c of criteria.checks) {
  const actual = metric(c.name);
  let ok = false;
  if (actual !== null) {
    if (c.op === "eq") ok = actual === c.value;
    else if (c.op === "range") ok = actual >= c.min && actual <= c.max;
  }
  checks.push({ name: c.name, op: c.op, expected: c.op === "eq" ? c.value : { min: c.min, max: c.max },
    actual, ok, why: c.why });
}
const verdict = checks.every(c => c.ok) ? "accept" : "reject";
evidence.evaluation = {
  verdict, criteria_id: criteria.criteria_id, checks,
  evaluator: "independent-evaluator", evaluated_at: new Date().toISOString(),
};
writeFileSync(outFile, JSON.stringify(evidence, null, 2));
console.log(`EVALUATION ${verdict.toUpperCase()} — ${criteria.criteria_id} (${checks.filter(c => c.ok).length}/${checks.length} checks passed)`);
for (const c of checks) console.log(`  ${c.ok ? "✓" : "✗"} ${c.name}: actual=${c.actual} expected=${JSON.stringify(c.expected)} ${c.ok ? "" : "— " + c.why}`);
process.exit(verdict === "accept" ? 0 : 1);
