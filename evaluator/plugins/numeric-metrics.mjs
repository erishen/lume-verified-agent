/**
 * numeric-metrics.mjs — Evaluator 插件：预定义数值指标（eq / range）。
 * 不信任 Agent 判断，独立解析 evidence.output.stdout 的指标行。
 * 接口: export function evaluate(ctx) -> { plugin, checks }
 *   ctx = { evidence, criteria, config, parseMetric }
 */
export function evaluate(ctx) {
  const checks = [];
  for (const c of ctx.config.checks || []) {
    const actual = ctx.parseMetric(c.name);
    let ok = false;
    if (actual !== null) {
      if (c.op === "eq") ok = actual === c.value;
      else if (c.op === "range") ok = actual >= c.min && actual <= c.max;
      else if (c.op === "gt") ok = actual > c.value;
      else if (c.op === "lt") ok = actual < c.value;
    }
    checks.push({ name: c.name, op: c.op,
      expected: c.op === "range" ? { min: c.min, max: c.max } : c.value,
      actual, ok, why: c.why || "predefined numeric criterion" });
  }
  return { plugin: "numeric-metrics", checks };
}
