#!/usr/bin/env node
/**
 * new-acceptance.mjs — 任务专属验收标准脚手架（可复用模板）。
 *
 * 一条命令生成「可被 Evaluator 独立重跑」的验收规格：
 *   - evaluator/acceptance-<task>.json（带 spec_sha256 自哈希）
 *   - 注册到 evaluator/tasks.json（--no-register 可跳过）
 *   - 常用检查全部声明式，无需写插件代码：
 *       --metric    "name=eq:10" | "name=range:100:200" | "name=gt:0" | "name=lt:0"   （numeric-metrics）
 *       --recompute "name=sum:COLUMN[:round]" | "name=count:COLUMN" | "name=mean:COLUMN[:round]"
 *                   | "name=min:COLUMN" | "name=max:COLUMN"                            （independent-recompute）
 *       --group     "CATEGORY_COL:VALUE_COL" [--group-format "{group}: {count} items, {sum} units"]
 *       --filter    "QUANTITY:gt:0"            （独立过滤：排除异常行，作用于 --recompute / --group）
 *       --derive    "REVENUE=mul:PRICE:UNITS"  （独立派生列：mul|add|sub|div，可被 --recompute / --group 引用）
 *       --line      "top_category = Online"    （报告行精确匹配，text-lines 插件，可重复）
 *       --data      "data/generated/sales.lume"                                        （独立数据源）
 *
 * 用法示例：
 *   node scripts/new-acceptance.mjs --task sales-analysis \
 *     --data data/generated/sales.lume \
 *     --metric "rows=eq:10" --metric "total_units=eq:1265" \
 *     --recompute "mean_price=mean:PRICE:2" \
 *     --group "CATEGORY:UNITS" \
 *     --description "Sales analysis acceptance"
 *
 * 然后：node scripts/check-acceptance.mjs
 *       node evaluator/evaluate-plugins.mjs <evidence.json> --task <task>
 *
 * 复杂业务规则（跨语言 oracle、领域约束）仍可写独立插件（evaluator/plugins/<name>.mjs），
 * 见 docs/acceptance-template.md。
 */
import { readFileSync, writeFileSync, existsSync, mkdirSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { specHash } from "./acceptance-hash.mjs";

const HERE = resolve(dirname(new URL(import.meta.url).pathname), "..");
const argv = process.argv.slice(2);
const flags = (name) => { const out = []; for (let i = 0; i < argv.length - 1; i++) if (argv[i] === name) out.push(argv[i + 1]); return out; };
const arg = (name, def) => { const i = argv.indexOf(name); return i >= 0 && i + 1 < argv.length ? argv[i + 1] : def; };
const has = (name) => argv.includes(name);

const task = arg("--task");
if (!task) {
  console.error("usage: node scripts/new-acceptance.mjs --task <name> [--data <module>] [--metric name=op:value ...] [--recompute name=op:COLUMN[:round] ...] [--group COL:VAL] [--out <file>] [--no-register]");
  process.exit(2);
}
const outFile = resolve(HERE, arg("--out", `evaluator/acceptance-${task}.json`));
const criteriaId = arg("--criteria-id", `${task}-acceptance-v1`);
const version = arg("--version", "1.0.0");
const source = arg("--source", `lume-verified-agent/${relative(HERE, outFile)} (${task} acceptance; tamper-evident via spec_sha256)`);
const taskText = arg("--task-desc", arg("--description", `${task} acceptance`));
const dataPath = arg("--data", "");

const plugins = [];

// ── numeric-metrics：预定义数值指标（eq / range / gt / lt）──
const metricArgs = flags("--metric");
if (metricArgs.length) {
  const checks = metricArgs.map(spec => {
    const [name, expr, ...rest] = spec.split("=");
    if (!name || !expr) throw new Error(`invalid --metric '${spec}' (expected name=op:value)`);
    const [op, a, b] = expr.split(":");
    const c = { name: name.trim(), op, why: `predefined numeric criterion for ${name.trim()}` };
    if (op === "range") { c.min = Number(a); c.max = Number(b); }
    else if (["eq", "gt", "lt"].includes(op)) c.value = Number(a);
    else throw new Error(`invalid --metric op '${op}' (use eq|range|gt|lt)`);
    return c;
  });
  plugins.push({ module: "numeric-metrics", config: { checks } });
}

// ── independent-recompute：声明式独立重算 + 分组聚合 ──
const recomputeArgs = flags("--recompute");
const groupArg = arg("--group", "");
const deriveArgs = flags("--derive");
if (recomputeArgs.length || groupArg || arg("--filter", "") || deriveArgs.length) {
  if (!dataPath) throw new Error("--data <module> is required with --recompute / --group");
  const cfg = { data: dataPath, tolerance: Number(arg("--tolerance", "0.01")) };
  if (recomputeArgs.length) {
    cfg.metrics = recomputeArgs.map(spec => {
      const [name, expr] = spec.split("=");
      const [op, column, round] = (expr || "").split(":");
      if (!name || !op || !column) throw new Error(`invalid --recompute '${spec}' (expected name=op:COLUMN[:round])`);
      if (!["count", "sum", "mean", "min", "max"].includes(op)) throw new Error(`invalid --recompute op '${op}'`);
      const m = { name: name.trim(), op, column: column.trim() };
      if (round !== undefined && round !== "") m.round = Number(round);
      return m;
    });
  }
  const filterArg = arg("--filter", "");
  if (filterArg) {
    const [column, op, value] = filterArg.split(":");
    if (!column || !op || value === undefined) throw new Error(`invalid --filter '${filterArg}' (expected COLUMN:op:value)`);
    if (!["gt", "ge", "lt", "le", "eq", "ne"].includes(op)) throw new Error(`invalid --filter op '${op}'`);
    cfg.filter = { column: column.trim(), op, value: Number(value) };
  }
  if (deriveArgs.length) {
    cfg.derive = deriveArgs.map(spec => {
      const [name, expr] = spec.split("=");
      const [op, left, right] = (expr || "").split(":");
      if (!name || !op || !left || !right) throw new Error(`invalid --derive '${spec}' (expected NAME=op:LEFT:RIGHT)`);
      if (!["mul", "add", "sub", "div"].includes(op)) throw new Error(`invalid --derive op '${op}'`);
      return { name: name.trim(), op, left: left.trim(), right: right.trim() };
    });
  }
  if (groupArg) {
    const [by, value] = groupArg.split(":");
    if (!by || !value) throw new Error(`invalid --group '${groupArg}' (expected BY_COL:VALUE_COL)`);
    cfg.group = { by, value, format: arg("--group-format", "{group}: {count} items, {sum} units") };
  }
  plugins.push({ module: "independent-recompute", config: cfg });
}

// ── text-lines：报告行精确匹配（--line "..."，可重复）──
const lineArgs = flags("--line");
if (lineArgs.length) {
  plugins.push({ module: "text-lines", config: { lines: lineArgs.map(l => ({ exact: l.trim(), why: `stdout contains the exact line '${l.trim()}'` })) } });
}

// ── 可选：独立插件（--plugin module[:configJSON]）──
for (const p of flags("--plugin")) {
  const [mod, json] = p.split(/:(.*)/s);
  plugins.push({ module: mod, config: json ? JSON.parse(json) : {} });
}

if (!plugins.length) {
  console.error("no acceptance checks: pass at least one of --metric / --recompute / --group / --derive / --line / --plugin");
  process.exit(2);
}

const spec = { criteria_id: criteriaId, version, source, task: taskText, plugins };
spec.spec_sha256 = specHash(spec);

mkdirSync(dirname(outFile), { recursive: true });
writeFileSync(outFile, JSON.stringify(spec, null, 2) + "\n");
console.log(`wrote ${relative(HERE, outFile)} (spec_sha256=${spec.spec_sha256.slice(0, 16)}…)`);

// 注册到 tasks.json（--no-register 可跳过）
if (!has("--no-register")) {
  const regFile = join(HERE, "evaluator", "tasks.json");
  const reg = JSON.parse(readFileSync(regFile, "utf8"));
  reg.tasks = reg.tasks || {};
  reg.tasks[task] = { criteria: relative(HERE, outFile), description: arg("--description", taskText) };
  writeFileSync(regFile, JSON.stringify(reg, null, 2) + "\n");
  console.log(`registered task '${task}' in evaluator/tasks.json`);
}

console.log(`next: node scripts/check-acceptance.mjs && node evaluator/evaluate-plugins.mjs <evidence.json> --task ${task}`);
