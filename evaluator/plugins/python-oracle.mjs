/**
 * python-oracle.mjs — Evaluator 插件：跨语言独立 Oracle（Python 实现）。
 *
 * 用**另一种语言**（python3）的独立实现读取原始数据源、重算期望指标，
 * 与证据输出的实际指标比对——不信任 Agent 程序、不信任 JS 解析器、
 * 不信任 evidence 的数据源声明。扩展「更广泛的独立 Oracle 验收」：
 * 第二个任务夹具（sales_with_returns.csv）+ 多约束 + 跨语言独立实现。
 *
 * 接口: export function evaluate(ctx) -> { plugin, checks }
 *   ctx = { evidence, criteria, config, parseMetric }
 */
import { spawnSync } from "node:child_process";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(dirname(dirname(fileURLToPath(import.meta.url))));

export function evaluate(ctx) {
  const dataPath = resolve(HERE, ctx.config.data);
  const oracle = resolve(HERE, ctx.config.oracle || "evaluator/oracles/sales_oracle.py");
  const r = spawnSync("python3", [oracle, dataPath], { encoding: "utf8" });
  if (r.status !== 0) throw new Error(`python-oracle failed: ${r.stderr || r.stdout}`);
  const py = JSON.parse(r.stdout);
  const tol = ctx.config.tolerance ?? 0.01;

  const checks = [];
  for (const [metric, key] of Object.entries(ctx.config.metric_map || { mean: "mean_units" })) {
    const expected = py[key];
    const actual = ctx.parseMetric(metric);
    const ok = actual !== null && typeof expected === "number" && Math.abs(actual - expected) <= tol;
    checks.push({
      name: `python-oracle:${metric}`, op: "approx", expected, actual, ok,
      why: `independent cross-language (python3) oracle recomputed ${key} from ${ctx.config.data}`,
    });
  }
  return { plugin: "python-oracle", oracle_language: "python3", oracle_metrics: py, checks };
}
