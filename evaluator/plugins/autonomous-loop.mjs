/**
 * autonomous-loop.mjs — Evaluator 插件：自主任务闭环的独立验收。
 *
 * 独立读原始数据源（CSV）、过滤异常值（quantity >= 0）、独立重算 mean，
 * 与 Agent 证据的实际输出比对。**不信任 Agent 的 planning / 工具调用 / 数据源声明**。
 * 数据源含负值陷阱：第一版程序若未过滤异常，网关 machine_verify 语义校验 REJECT，
 * Agent 据反馈修复后第二版 pass；本插件只对**最终 evidence** 验收（最终版 mean）。
 *
 * 接口: export function evaluate(ctx) -> { plugin, checks }
 *   ctx = { evidence, criteria, config, parseMetric, readRaw }
 */
export function evaluate(ctx) {
  const raw = ctx.readRaw(ctx.config.data);
  const rows = raw.trim().split("\n").slice(1).filter(Boolean); // skip header
  const qty = rows
    .map(l => parseFloat(l.split(",")[2]))       // quantity 列（第 3 列）
    .filter(Number.isFinite);
  const good = qty.filter(x => x >= 0);           // 过滤异常（负值）
  if (good.length === 0) throw new Error("autonomous-loop: no non-negative rows in data source");

  const expectedMean = Math.round((good.reduce((a, b) => a + b, 0) / good.length) * 100) / 100;
  const actual = ctx.parseMetric("mean");
  const tol = ctx.config.tolerance ?? 0.01;
  const ok = actual !== null && Math.abs(actual - expectedMean) <= tol;

  const checks = [
    { name: "mean", op: "approx", expected: expectedMean, actual, ok,
      why: `independent recompute of mean (non-negative quantity) from ${ctx.config.data}; negatives filtered as anomalies` },
  ];
  if (actual !== null) {
    checks.push({
      name: "non_negative_mean", op: "range", expected: { min: 0, max: Infinity }, actual,
      ok: actual >= 0, why: "gateway semantic check enforces non-negative data; mean must be non-negative",
    });
  }
  return { plugin: "autonomous-loop", data: ctx.config.data, checks };
}
