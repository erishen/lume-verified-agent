/**
 * data-shape.mjs — Evaluator 插件：独立数据形态/完整性校验（通用，无业务语义）。
 *
 * 与领域规则（domain-rules）和预言机（oracle-diff）正交：即使 Agent 产出的指标
 * 正确，若数据源形态/完整性/版本不符，独立判定 reject。支持规则：
 *   { kind: "required_cols", cols: ["PRODUCTS", ...], why }         // 列存在
 *   { kind: "row_count", eq? | min? | max?, why }                    // 行数
 *   { kind: "no_nan", cols: ["UNITS", ...], why }                    // 数值列无空/NaN
 *   { kind: "data_sha", file: "data/sample.lume", sha: "...", why }  // 数据版本绑定（sha256 重算）
 *
 * 接口: export function evaluate(ctx) -> { plugin, checks }
 *   ctx = { evidence, criteria, config, parseMetric, readData, readRaw }
 *   readRaw(file) -> string（文件原文，用于 sha256 重算；不信任 Agent 声明）
 */
import { createHash } from "node:crypto";

export function evaluate(ctx) {
  const checks = [];
  const cfg = ctx.config || {};
  const data = ctx.readData(cfg.data || "data/sample.lume");

  for (const r of cfg.rules || []) {
    if (r.kind === "required_cols") {
      const missing = (r.cols || []).filter(c => !(c in data));
      checks.push({
        name: "shape:required_cols", actual: missing.length === 0 ? "all-present" : "missing:" + missing.join(","),
        expected: r.cols, ok: missing.length === 0, why: r.why || "required columns present",
      });
    } else if (r.kind === "row_count") {
      const n = Object.values(data).length ? Object.values(data)[0].length : 0;
      const ok = r.eq != null ? n === r.eq
        : r.min != null && r.max != null ? n >= r.min && n <= r.max
        : r.min != null ? n >= r.min : r.max != null ? n <= r.max : false;
      checks.push({
        name: "shape:row_count", actual: n, expected: r.eq != null ? r.eq : { min: r.min, max: r.max },
        ok, why: r.why || "row count within expected range",
      });
    } else if (r.kind === "no_nan") {
      const bad = (r.cols || []).filter(c => (data[c] || []).some(v => v === null || v === "" || (typeof v === "number" && !Number.isFinite(v))));
      checks.push({
        name: "shape:no_nan", actual: bad.length === 0 ? "clean" : "bad:" + bad.join(","),
        expected: "finite non-empty", ok: bad.length === 0, why: r.why || "numeric columns have no NaN/empty",
      });
    } else if (r.kind === "data_sha") {
      // 数据版本绑定：重算文件 sha256，与验收规格声明的数据版本比对
      let actual = null, ok = false, why = r.why || "data source sha256 matches declared version";
      try {
        const raw = ctx.readRaw(r.file);
        actual = createHash("sha256").update(raw, "utf8").digest("hex");
        ok = actual === r.sha;
        if (!ok) why = `${r.file} sha256 mismatch (declared version stale or source tampered)`;
      } catch (e) {
        why = `cannot read ${r.file}: ${e.message}`;
      }
      checks.push({ name: "shape:data_sha", actual: actual ? actual.slice(0, 16) + "…" : null,
        expected: r.sha ? r.sha.slice(0, 16) + "…" : null, ok, why });
    }
  }
  return { plugin: "data-shape", data: cfg.data || "data/sample.lume", checks };
}
