/**
 * lume-sales.mjs — Evaluator 插件：Lume 源码任务的独立验收。
 *
 * 任务：Agent 提交真实 Lume 源码（lang=lume），经 lume-core 机器验证门（类型检查 +
 * 三后端差分 + 语义核对 + fuzz）后执行，输出 rows / total_units / mean_price 与按类别聚合。
 * 本插件**不信任 Agent 程序与 evidence 声明**：独立读取生成数据模块（data/generated/sales.lume），
 * 独立重算指标与类别聚合，再与证据 stdout 比对。
 *
 * 接口: export function evaluate(ctx) -> { plugin, checks }
 *   ctx = { evidence, criteria, config, parseMetric, readData }
 */
export function evaluate(ctx) {
  const d = ctx.readData(ctx.config.data);
  const units = d.UNITS.map(Number);
  const prices = d.PRICE.map(Number);
  if (units.length === 0 || units.length !== prices.length)
    throw new Error("lume-sales: data source has no rows or mismatched columns");

  const rows = units.length;
  const totalUnits = units.reduce((a, b) => a + b, 0);
  const meanPrice = Math.round((prices.reduce((a, b) => a + b, 0) / prices.length) * 100) / 100;
  const tol = ctx.config.tolerance ?? 0.01;

  const checks = [];
  for (const [name, expected] of [["rows", rows], ["total_units", totalUnits], ["mean_price", meanPrice]]) {
    const actual = ctx.parseMetric(name);
    const ok = actual !== null && Math.abs(actual - expected) <= tol;
    checks.push({
      name: "lume-sales:" + name, op: "approx", expected, actual, ok,
      why: `independent recompute from ${ctx.config.data}`,
    });
  }

  // 类别聚合：独立重算每一类的 (items, units)，与 stdout 的 "Category: N items, M units" 行逐字比对
  const cats = {};
  d.CATEGORY.forEach((c, i) => {
    cats[c] = cats[c] || { n: 0, u: 0 };
    cats[c].n += 1;
    cats[c].u += units[i];
  });
  const lines = (ctx.evidence.output?.stdout || []).flatMap(s => String(s).split("\n"));
  for (const [c, { n, u }] of Object.entries(cats)) {
    const want = `${c}: ${n} items, ${u} units`;
    const ok = lines.some(l => l.trim() === want);
    checks.push({
      name: "lume-sales:category:" + c, op: "exact-line", expected: want, actual: ok ? want : null, ok,
      why: "independent category aggregation over the same data module",
    });
  }

  return { plugin: "lume-sales", data: ctx.config.data, checks };
}
