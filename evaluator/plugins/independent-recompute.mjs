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
 *     "filter": { "column": "QUANTITY", "op": "gt", "value": 0 },  // 可选：独立过滤（清洗异常行）
 *     "derive": [ { "name": "REVENUE", "op": "mul", "left": "PRICE", "right": "UNITS" } ], // 可选：派生列
 *     "metrics": [                           // 独立重算指标（name = stdout 里的 name = <数值>）
 *       { "name": "rows",        "op": "count", "column": "PRODUCTS" },
 *       { "name": "total_units", "op": "sum",   "column": "UNITS" },
 *       { "name": "mean_price",  "op": "mean",  "column": "PRICES", "round": 2 }
 *     ],
 *     "group": {                             // 可选：分组聚合逐行比对
 *       "by": "CATEGORIES", "value": "UNITS",
 *       "format": "{group}: {count} items, {sum} units"   // 支持 {group} {count} {sum} {min} {max} {mean}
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
  const derived = {};
  for (const d of cfg.derive || []) {
    const l = data[d.left]; const r = data[d.right];
    if (!Array.isArray(l) || !Array.isArray(r)) throw new Error(`independent-recompute: derive '${d.name}' needs columns '${d.left}' and '${d.right}' in ${cfg.data}`);
    const fn = { mul: (a, b) => a * b, add: (a, b) => a + b, sub: (a, b) => a - b, div: (a, b) => (b === 0 ? NaN : a / b) }[d.op];
    if (!fn) throw new Error(`independent-recompute: unknown derive op '${d.op}'`);
    derived[d.name] = l.map((x, i) => fn(Number(x), Number(r[i])));
  }
  const col = (name) => {
    const v = derived[name] ?? data[name];
    if (!Array.isArray(v)) throw new Error(`independent-recompute: column '${name}' not found in ${cfg.data}`);
    return v;
  };
  const checks = [];

  // 可选过滤：独立按数据源列过滤（如排除负值退货/异常库存），不信任程序自述的清洗逻辑
  let idx = col(cfg.filter?.column || cfg.metrics?.[0]?.column || cfg.group?.value || cfg.group?.by || "").map((_, i) => i);
  if (cfg.filter) {
    const f = cfg.filter;
    const fv = col(f.column).map(Number);
    const cmp = { gt: (a, b) => a > b, ge: (a, b) => a >= b, lt: (a, b) => a < b,
      le: (a, b) => a <= b, eq: (a, b) => a === b, ne: (a, b) => a !== b }[f.op];
    if (!cmp) throw new Error(`independent-recompute: unknown filter op '${f.op}'`);
    const keep = (i) => cmp(fv[i], Number(f.value));
    if (cfg.filter.mode === "exclude") idx = idx.filter(i => !keep(i));
    else idx = idx.filter(keep);
  }
  const pick = (name) => idx.map(i => col(name)[i]);

  for (const m of cfg.metrics || []) {
    const vals = pick(m.column).map(Number);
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
      why: `independent ${m.op}(${m.column}) from ${cfg.data}${cfg.filter ? ` (filter ${cfg.filter.column} ${cfg.filter.op} ${cfg.filter.value})` : ""}`,
    });
  }

  const g = cfg.group;
  if (g) {
    const keys = pick(g.by);
    const val = pick(g.value).map(Number);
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
        .replaceAll("{max}", String(e.max))
        .replaceAll("{mean}", String(e.count ? e.sum / e.count : 0));
      const ok = lines.some(l => l.trim() === want);
      checks.push({
        name: "recompute:group:" + k, op: "exact-line", expected: want, actual: ok ? want : null, ok,
        why: `independent group-by ${g.by} aggregation over ${g.value} from ${cfg.data}`,
      });
    }
  }

  return { plugin: "independent-recompute", data: cfg.data, checks };
}
