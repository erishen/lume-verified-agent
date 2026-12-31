/**
 * energy-trading.mjs — 真实业务 Evaluator 插件（新能源预测 + 交易策略验收）。
 *
 * 用**独立数据源 + 独立实现**重算预测误差与交易回测指标，与 Agent 输出逐项比对，
 * 并校验业务约束与数据版本绑定。不信任 Agent 的 planning / 工具调用 / 数据源声明。
 *
 * 接口: export function evaluate(ctx) -> { plugin, checks }
 *   ctx = { evidence, criteria, config, parseMetric, readData }
 *
 * 诚实口径：本插件是业务验收参考实现与可复现数据夹具，不接入真实行情或实盘交易。
 */
import { createHash } from "node:crypto";

export function evaluate(ctx) {
  const path = ctx.config.oracle_data || "data/raw/energy_forecast.lume";
  const d = ctx.readData(path);
  const n = d.DATE.length;
  if (!n || d.FORECAST_MW.length !== n || d.ACTUAL_MW.length !== n || d.PRICE.length !== n)
    return { plugin: "energy-trading", oracle_data: path, checks: [
      { name: "oracle:data_shape", ok: false, why: "independent oracle data columns misaligned" }] };

  let absErr = 0, sqErr = 0, notional = 0, pnlSum = 0, peak = 0, maxDD = 0;
  for (let i = 0; i < n; i++) {
    const f = Number(d.FORECAST_MW[i]), a = Number(d.ACTUAL_MW[i]), p = Number(d.PRICE[i]);
    const diff = a - f;
    absErr += Math.abs(diff);
    sqErr += diff * diff;
    const gross = f * p;
    notional += gross;
    const pnl = diff * p;
    pnlSum += pnl;
    peak = Math.max(peak, pnlSum);
    maxDD = Math.min(maxDD, pnlSum - peak);
  }
  const expected = {
    rows: n,
    mae: Math.round((absErr / n) * 10000) / 10000,
    rmse: Math.round(Math.sqrt(sqErr / n) * 10000) / 10000,
    return_pct: Math.round((pnlSum / notional) * 1000000) / 10000,
    max_drawdown_pct: Math.round((maxDD / notional) * 1000000) / 10000,
  };
  // 内容寻址数据版本（独立于 Agent 声明的 data_source.version）
  const version = "energy-forecast-v1@" + createHash("sha256")
    .update(JSON.stringify([d.DATE, d.FORECAST_MW, d.ACTUAL_MW, d.PRICE]))
    .digest("hex").slice(0, 12);

  const tol = ctx.config.tolerance ?? 0.02;
  const checks = [];
  // 1) 独立预言机交叉重算
  for (const name of ctx.config.metrics || ["rows", "mae", "rmse", "return_pct", "max_drawdown_pct"]) {
    const actual = ctx.parseMetric(name);
    const ok = actual !== null && Math.abs(actual - expected[name]) <= (name === "rows" ? 0 : tol);
    checks.push({ name: "oracle:" + name, op: "approx", expected: expected[name], actual, ok,
      why: `independent oracle recomputed from ${path}` });
  }
  // 2) 领域业务约束（验收标准由任务外部预定义）
  const rules = [
    { name: "mae", op: "lte", value: ctx.config.max_mae_mw ?? 4.0, why: "forecast MAE must stay within threshold (MW)" },
    { name: "return_pct", op: "gte", value: ctx.config.min_return_pct ?? 0.5, why: "strategy return must beat minimum" },
    { name: "max_drawdown_pct", op: "gte", value: ctx.config.max_drawdown_pct ?? -1.0, why: "drawdown must stay within risk limit" },
  ];
  for (const r of rules) {
    const actual = ctx.parseMetric(r.name);
    const ok = actual !== null && (r.op === "lte" ? actual <= r.value : actual >= r.value);
    checks.push({ name: "domain:" + r.name, op: r.op, expected: r.value, actual, ok, why: r.why });
  }
  // 3) 数据版本绑定：Agent 输出与 evidence.data_source 都必须指向预期版本。
  // data_version 是内容寻址字符串（非数字），不能用 parseMetric（数字专用）——
  // 直接从 stdout 独立解析版本行（与预言机重算对比）。
  let reportedVersion = "";
  for (const line of (ctx.evidence.output?.stdout || []).map(String)) {
    const m = line.match(/^\s*data_version\s*=\s*(\S+)/);
    if (m) { reportedVersion = m[1]; break; }
  }
  const sourceVersion = String((ctx.evidence.data_source || {}).version || "");
  const expectVersion = ctx.config.data_version || version;
  checks.push({ name: "binding:stdout.version", op: "eq", expected: expectVersion,
    actual: reportedVersion, ok: reportedVersion === expectVersion,
    why: "reported data_version matches independent oracle data version" });
  checks.push({ name: "binding:evidence.version", op: "eq", expected: expectVersion,
    actual: sourceVersion, ok: sourceVersion === expectVersion,
    why: "evidence.data_source.version matches independent oracle data version" });

  return { plugin: "energy-trading", oracle_data: path, data_version: version, checks };
}
