/**
 * oracle-diff.mjs — Evaluator 插件：独立测试预言机（Oracle Differential）。
 *
 * 用**独立数据源 + 独立实现**重算期望指标（rows / total_units / mean_price），
 * 与 Agent 证据中的实际输出逐项比对；不信任 Agent 的 planning / 工具调用 /
 * 数据源声明。预言机数据源与 Agent 预期不符时独立判定 reject。
 *
 * 接口: export function evaluate(ctx) -> { plugin, checks }
 *   ctx = { evidence, criteria, config, parseMetric, readData }
 */
export function evaluate(ctx) {
  const data = ctx.readData(ctx.config.oracle_data);
  const rows = data.PRODUCTS.length;
  const totalUnits = data.UNITS.reduce((a, b) => a + Number(b), 0);
  const meanPrice = data.PRICES.reduce((a, b) => a + Number(b), 0) / data.PRICES.length;
  const expected = { rows, total_units: totalUnits, mean_price: Math.round(meanPrice * 100) / 100 };
  const tolerance = ctx.config.tolerance ?? 0.01;

  const checks = [];
  for (const name of ctx.config.metrics || ["rows", "total_units", "mean_price"]) {
    const actual = ctx.parseMetric(name);
    const ok = actual !== null && Math.abs(actual - expected[name]) <= tolerance;
    checks.push({ name: "oracle:" + name, op: "approx", expected: expected[name], actual, ok,
      why: `independent oracle recomputed from ${ctx.config.oracle_data}` });
  }
  return { plugin: "oracle-diff", oracle_data: ctx.config.oracle_data, checks };
}
