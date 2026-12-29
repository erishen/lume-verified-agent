/**
 * domain-rules.mjs — Evaluator 插件：领域规则（业务约束 + 类别聚合一致性）。
 *
 * 与纯数值指标不同，领域规则表达业务语义：总量必须为正、单价落在独立数据源
 * 的合理区间、类别汇总必须与独立聚合一致。支持两类规则：
 *   { kind: "metric", name, op, value|min|max, why }
 *   { kind: "category_consistency", data: "data/sample.lume", why }
 *
 * 接口: export function evaluate(ctx) -> { plugin, checks }
 *   ctx = { evidence, criteria, config, parseMetric, readData }
 */
export function evaluate(ctx) {
  const checks = [];
  for (const r of ctx.config.rules || []) {
    if (r.kind === "metric") {
      const actual = ctx.parseMetric(r.name);
      let ok = false;
      if (actual !== null) {
        if (r.op === "gt") ok = actual > r.value;
        else if (r.op === "gte") ok = actual >= r.value;
        else if (r.op === "lt") ok = actual < r.value;
        else if (r.op === "range") ok = actual >= r.min && actual <= r.max;
        else if (r.op === "eq") ok = actual === r.value;
      }
      checks.push({ name: "domain:" + r.name, op: r.op,
        expected: r.op === "range" ? { min: r.min, max: r.max } : r.value,
        actual, ok, why: r.why || "domain rule" });
    } else if (r.kind === "category_consistency") {
      // 独立数据源 + 独立聚合（不信任 Agent 的工具调用或数据源声明）
      const cols = ctx.readData(r.data);
      const sums = {};
      for (let i = 0; i < cols.CATEGORIES.length; i++) {
        const cat = cols.CATEGORIES[i];
        sums[cat] = (sums[cat] || 0) + Number(cols.UNITS[i]);
      }
      const stdout = (ctx.evidence.output?.stdout || []).map(String);
      const missing = [];
      for (const [cat, expected] of Object.entries(sums)) {
        const line = stdout.find(l => l.toLowerCase().includes(cat.toLowerCase()));
        const m = line && line.match(/(?:=\s*|,\s*)([-0-9.]+)\s*units?/);
        const actual = m ? parseFloat(m[1]) : null;
        const ok = actual === expected;
        if (!ok) missing.push(`${cat}: actual=${actual} expected=${expected}`);
        checks.push({ name: "domain:category:" + cat, op: "eq", expected, actual, ok,
          why: r.why || "independent category aggregate from " + r.data });
      }
      if (Object.keys(sums).length === 0) checks.push({ name: "domain:category:data", ok: false,
        why: "independent data source has no categories" });
    }
  }
  return { plugin: "domain-rules", checks };
}
