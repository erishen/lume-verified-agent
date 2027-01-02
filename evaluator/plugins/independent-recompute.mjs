/**
 * independent-recompute.mjs — Evaluator 插件：声明式独立重算（通用，无业务代码）。
 *
 * 任务验收的「独立 oracle」不必每次手写插件：本插件由验收规格配置驱动，
 * 独立读取数据模块（ctx.readData，不信任 Agent 程序与 evidence 声明），
 * 重算指标 / 分组聚合，再与证据 stdout 比对。
 *
 * config:
 *   {
 *     "data": "data/sample.lume",            // 数据模块（lume 平行数组）
 *     "tolerance": 0.01,                     // 数值指标默认容差
 *     "metrics": [                           // 独立重算指标（name = stdout 里的 name = <数值>）
 *       { "name": "rows",        "op": "count", "column": "PRODUCTS" },
 *       { "name": "total_units", "op": "sum",   "column": "UNITS" },
 *       { "name": "mean_price",  "op": "mean",  "column": "PRICES", "round": 2 }
 *     ],
 *     "group": {                             // 可选：分组聚合逐行比对
 *       "by": "CATEGORIES", "value": "UNITS",
 *       "format": "{group}: {count} items, {sum} units"   // 支持 {group} {count} {sum} {min} {max}
 *     }
 *   }
 * 支持 op: count | sum | mean | min | max。
 *
 * 接口: export function evaluate(ctx) -> { plugin, checks }
 *   ctx = { evidence, criteria, config, parseMetric, readData }
 */
export function evaluate(ctx) {
  const cfg = ctx.config || {};
  const data = ctx.readData(cfg.data);
  const tol = cfg.tolerance ?? 0.01;
  const col = (name) => {
    const v = data[name];
    if (!Array.isArray(v)) throw new Error(`independent-recompute: column '${name}' not found in ${cfg.data}`);
    return v;
  };
  const checks = [];

  for (const m of cfg.metrics || []) {
    const vals = col(m.column).map(Number);
    let expected;
    if (m.op === "count") expected = vals.length;
    else if (m.op === "sum") expected = vals.reduce((a, b) => a + b, 0);
    else if (m.op === "mean") expected = vals.reduce((a, b) => a + b, 0) / vals.length;
    else if (m.op === "min") expected = Math.min(...vals);
    else if (m.op === "max") expected = Math.max(...vals);
    else throw new Error(`independent-recompute: unknown op '${m.op}'`);
    if (m.round != null) {
      const f = 10 ** m.round;
      expected = Math.round(expected * f) / f;
    }
    const actual = ctx.parseMetric(m.name);
    const ok = actual !== null && Math.abs(actual - expected) <= (m.tolerance ?? tol);
    checks.push({
      name: "recompute:" + m.name, op: m.op, expected, actual, ok,
      why: `independent ${m.op}(${m.column}) from ${cfg.data}`,
    });
  }

  const g = cfg.group;
  if (g) {
    const keys = col(g.by);
    const val = col(g.value).map(Number);
    const agg = new Map();
    keys.forEach((k, i) => {
      const e = agg.get(k) || { count: 0, sum: 0, min: Infinity, max: -Infinity };
      e.count += 1;
      e.sum += val[i];
      e.min = Math.min(e.min, val[i]);
      e.max = Math.max(e.max, val[i]);
      agg.set(k, e);
    });
    const fmt = g.format || "{group}: {count} items, {sum} units";
    const lines = (ctx.evidence.output?.stdout || []).flatMap(s => String(s).split("\n"));
    for (const [k, e] of agg) {
      const want = fmt
        .replaceAll("{group}", String(k)).replaceAll("{count}", String(e.count))
        .replaceAll("{sum}", String(e.sum)).replaceAll("{min}", String(e.min))
        .replaceAll("{max}", String(e.max));
      const ok = lines.some(l => l.trim() === want);
      checks.push({
        name: "recompute:group:" + k, op: "exact-line", expected: want, actual: ok ? want : null, ok,
        why: `independent group-by ${g.by} aggregation over ${g.value} from ${cfg.data}`,
      });
    }
  }

  return { plugin: "independent-recompute", data: cfg.data, checks };
}
