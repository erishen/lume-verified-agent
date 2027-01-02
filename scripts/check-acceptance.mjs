#!/usr/bin/env node
/**
 * check-acceptance.mjs — 验收规格注册表体检。
 *
 * 对 evaluator/tasks.json 注册的每个任务（或命令行传入的任意 acceptance-*.json）检查：
 *   1. 规格文件存在、可解析；必填字段 criteria_id / version / source / task / plugins 齐全；
 *   2. spec_sha256 与重算一致（标准被改过但没重签 → 显式失败）；
 *   3. 每个 plugin 模块存在于 evaluator/plugins/<module>.mjs 且导出 evaluate 函数；
 *   4. 常用配置引用的文件存在（data-shape.data / oracle-diff.oracle_data /
 *      independent-recompute.data / python-oracle.data + oracle）；
 *   5. 至少有一条检查（plugins 非空）。
 *
 * 用法: node scripts/check-acceptance.mjs [acceptance-*.json ...]
 * 退出: 0 = 全部 OK；1 = 有问题（逐条打印）。
 */
import { readFileSync, existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { specHash } from "./acceptance-hash.mjs";

const HERE = resolve(dirname(new URL(import.meta.url).pathname), "..");
const reg = JSON.parse(readFileSync(join(HERE, "evaluator", "tasks.json"), "utf8"));
const cliFiles = process.argv.slice(2).filter(a => !a.startsWith("--"));
const targets = cliFiles.length
  ? cliFiles.map(f => ({ name: `(cli) ${f}`, file: resolve(process.cwd(), f) }))
  : Object.entries(reg.tasks || {}).map(([name, e]) => ({ name, file: resolve(HERE, e.criteria) }));

let bad = 0;
const fail = (task, msg) => { bad++; console.log(`  ✗ [${task}] ${msg}`); };

const pluginCache = new Map();
async function pluginOk(module) {
  if (pluginCache.has(module)) return pluginCache.get(module);
  const file = join(HERE, "evaluator", "plugins", module + ".mjs");
  let ok = false;
  if (existsSync(file)) {
    try { ok = typeof (await import(pathToFileURL(file).href)).evaluate === "function"; } catch { ok = false; }
  }
  pluginCache.set(module, ok);
  return ok;
}

console.log(`acceptance registry: ${targets.length} task(s)`);
for (const { name, file } of targets) {
  if (!existsSync(file)) { fail(name, `criteria file missing: ${file}`); continue; }
  let spec;
  try { spec = JSON.parse(readFileSync(file, "utf8")); }
  catch (e) { fail(name, `invalid JSON: ${e.message}`); continue; }

  for (const k of ["criteria_id", "version", "source", "task", "plugins"]) {
    if (spec[k] === undefined || spec[k] === "") fail(name, `missing field '${k}'`);
  }
  if (!Array.isArray(spec.plugins) || spec.plugins.length === 0) fail(name, "plugins must be a non-empty array");
  if (spec.spec_sha256 && specHash(spec) !== spec.spec_sha256) {
    fail(name, `spec_sha256 MISMATCH (recompute → ${specHash(spec).slice(0, 16)}…; fix with node scripts/acceptance-hash.mjs ${file} --write)`);
  } else if (!spec.spec_sha256) {
    fail(name, "missing spec_sha256 (run node scripts/acceptance-hash.mjs <file> --write)");
  }

  for (const p of spec.plugins || []) {
    if (!p.module) { fail(name, "plugin entry without module"); continue; }
    if (!(await pluginOk(p.module))) fail(name, `plugin module missing or has no evaluate(): evaluator/plugins/${p.module}.mjs`);
    const cfg = p.config || {};
    const needFile = (v, label) => {
      if (!v) { fail(name, `${p.module}: config.${label} missing`); return; }
      if (!existsSync(resolve(HERE, v))) fail(name, `${p.module}: config.${label} file not found: ${v}`);
    };
    if (p.module === "data-shape" || p.module === "independent-recompute" || p.module === "lume-sales") needFile(cfg.data, "data");
    if (p.module === "oracle-diff") needFile(cfg.oracle_data, "oracle_data");
    if (p.module === "python-oracle") { needFile(cfg.data, "data"); needFile(cfg.oracle, "oracle"); }
  }
}

if (bad) {
  console.log(`\nACCEPTANCE REGISTRY FAIL — ${bad} problem(s)`);
  process.exit(1);
}
console.log(`ACCEPTANCE REGISTRY OK — ${targets.length} task(s), all spec_sha256 intact, plugins resolvable`);
