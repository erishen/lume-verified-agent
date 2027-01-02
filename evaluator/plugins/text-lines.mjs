/**
 * text-lines.mjs — Evaluator 插件：报告行精确匹配（通用，无业务代码）。
 *
 * 用于验收「非数值」输出行（如 `top_category = Online`、`--- by category ---`）：
 * 配置里列出必须出现的完整行，与证据 stdout 逐行 trim 后精确比对。
 *
 * config:
 *   { "lines": [ { "exact": "top_category = Online", "why": "largest category by revenue" } ] }
 *
 * 接口: export function evaluate(ctx) -> { plugin, checks }
 *   ctx = { evidence, criteria, config }
 */
export function evaluate(ctx) {
  const cfg = ctx.config || {};
  const lines = (ctx.evidence.output?.stdout || []).flatMap(s => String(s).split("\n")).map(l => l.trim());
  const checks = [];
  for (const l of cfg.lines || []) {
    const ok = typeof l.exact === "string" && lines.includes(l.exact.trim());
    checks.push({
      name: "line:" + (l.label || l.exact), op: "exact-line", expected: l.exact,
      actual: ok ? l.exact : null, ok,
      why: l.why || `stdout contains the exact line '${l.exact}'`,
    });
  }
  return { plugin: "text-lines", checks };
}
