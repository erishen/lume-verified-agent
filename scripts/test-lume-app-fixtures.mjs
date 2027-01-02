#!/usr/bin/env node
/**
 * test-lume-app-fixtures.mjs — 多文件 Lume 应用夹具端到端验证（库存清洗应用）。
 *
 * 夹具：programs/apps/inventory-report/{main.lume, lib/clean.lume}
 *   - 多文件模块（import/export）；数据源 data/generated/inventory.lume（含 1 条负值异常库存）；
 *   - 任务契约：过滤负值后输出 rows / total_quantity / mean_quantity / negative_count
 *     + 按类别聚合 + 两条 //@semantic 语义不变量。
 * 验收：evaluator/acceptance-lume-inventory-clean.json（由 new-acceptance.mjs 模板生成：
 *   --filter QUANTITY:gt:0 + --recompute + --group + --metric）。
 *
 * 覆盖：
 *   F1 机器验证门：多文件应用三后端一致 + 语义声明兑现 + fuzz clean → PASS
 *   F2 独立执行：lume-core 直接运行夹具 → 输出符合契约
 *   F3 验收 ACCEPT：真实输出 → lume-inventory-clean（独立过滤重算 + 分组逐行比对）
 *   F4 验收 REJECT：未清洗负值的错误实现（链完整但任务不正确）
 *   F5 验收标准体检：注册表全量 spec_sha256 / 插件 / 数据文件
 *
 * 用法: node scripts/test-lume-app-fixtures.mjs
 */
import { spawnSync } from "node:child_process";
import { writeFileSync, existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

const HERE = resolve(dirname(new URL(import.meta.url).pathname), "..");
const LUME_CORE = resolve(HERE, "..", "lume-core");
const LUME_BIN = join(LUME_CORE, "bin", "lume-core");
const GATE = join(LUME_CORE, "scripts", "verify-ai-lume.sh");
const APP = join(HERE, "programs", "apps", "inventory-report", "main.lume");
const ORDERS_APP = join(HERE, "programs", "apps", "orders-revenue", "main.lume");

let pass = 0, fail = 0;
function assert(name, cond, detail = "") {
  if (cond) { pass++; console.log(`  ✓ ${name}`); }
  else { fail++; console.log(`  ✗ ${name} ${detail}`); }
}
const run = (cmd, args, opts = {}) => spawnSync(cmd, args, { encoding: "utf8", cwd: HERE, ...opts });

// ── F1：多文件应用过机器验证门 ──
const gate = run("bash", [GATE, APP], { env: { ...process.env, LUME_BIN } });
const gateOut = `${gate.stdout || ""}${gate.stderr || ""}`;
assert("F1 multi-module app passes machine gate (3 backends + semantics + fuzz)",
  gate.status === 0 && /PASS main\.lume/.test(gateOut) && /interp and text agree/.test(gateOut) && /interp and llvm agree/.test(gateOut) && /semantic declarations ok/.test(gateOut),
  gateOut.split("\n").slice(-4).join(" | "));

// ── F2：直接执行夹具，输出符合任务契约 ──
const exec = run(LUME_BIN, [APP]);
const out = String(exec.stdout || "");
assert("F2 fixture executes (exit 0)", exec.status === 0, String(exec.stderr || ""));
assert("F2 output carries contract metrics",
  /^rows = 4$/m.test(out) && /^total_quantity = 110$/m.test(out) && /^mean_quantity = 27\.5$/m.test(out) && /^negative_count = 1$/m.test(out),
  out);
assert("F2 output carries category aggregation (valid rows only)",
  /^Electronics: 1 items, 30 units$/m.test(out) && /^Food: 2 items, 65 units$/m.test(out) && /^Home: 1 items, 15 units$/m.test(out), out);

// ── F3：独立验收 ACCEPT ──
const evFile = join(HERE, "build", "lume-app-inventory-evidence.json");
writeFileSync(evFile, JSON.stringify({ output: { stdout: [out] } }, null, 2));
const acc = run("node", ["evaluator/evaluate-plugins.mjs", evFile, "--task", "lume-inventory-clean", "-o", evFile]);
assert("F3 evaluator ACCEPT (lume-inventory-clean, independent filter + recompute + group)",
  acc.status === 0 && /PLUGIN EVALUATION ACCEPT/.test(acc.stdout || "") && /recompute:rows/.test(acc.stdout || "") &&
  /recompute:total_quantity/.test(acc.stdout || "") && /recompute:mean_quantity/.test(acc.stdout || "") &&
  /recompute:group:Food/.test(acc.stdout || ""),
  (acc.stdout || "").split("\n").slice(-3).join(" | ") + (acc.stderr || ""));

// ── F4：错误实现（未清洗负值）→ REJECT ──
const wrong = out
  .replace("rows = 4", "rows = 5")
  .replace("total_quantity = 110", "total_quantity = 105")
  .replace("mean_quantity = 27.5", "mean_quantity = 21")
  .replace("negative_count = 1", "negative_count = 0")
  .replace("Electronics: 1 items, 30 units", "Electronics: 2 items, 25 units");
const badFile = join(HERE, "build", "lume-app-inventory-wrong.json");
writeFileSync(badFile, JSON.stringify({ output: { stdout: [wrong] } }, null, 2));
const bad = run("node", ["evaluator/evaluate-plugins.mjs", badFile, "--task", "lume-inventory-clean", "-o", badFile]);
assert("F4 uncleaned implementation → REJECT (chain intact is not a correct task)",
  bad.status === 1 && /PLUGIN EVALUATION REJECT/.test(bad.stdout || "") && /✗ recompute:rows/.test(bad.stdout || ""),
  (bad.stdout || "").split("\n").slice(-3).join(" | "));

// ── O1-O4：第二个应用夹具（订单收入：派生列 + 最大类别 + 精确报告行）──
const ogate = run("bash", [GATE, ORDERS_APP], { env: { ...process.env, LUME_BIN } });
const ogateOut = `${ogate.stdout || ""}${ogate.stderr || ""}`;
assert("O1 orders-revenue app passes machine gate (multi-module + derived metric + semantics)",
  ogate.status === 0 && /PASS main\.lume/.test(ogateOut) && /semantic declarations ok/.test(ogateOut),
  ogateOut.split("\n").slice(-4).join(" | "));
const oexec = run(LUME_BIN, [ORDERS_APP]);
const oout = String(oexec.stdout || "");
assert("O2 orders-revenue output matches contract",
  oexec.status === 0 && /^rows = 4$/m.test(oout) && /^total_revenue = 14039\.5$/m.test(oout) &&
  /^mean_units = 19\.75$/m.test(oout) && /^top_category = Online$/m.test(oout) &&
  /^Online: 2 items, 5513\.5 revenue$/m.test(oout) && /^Retail: 1 items, 5418 revenue$/m.test(oout) &&
  /^Wholesale: 1 items, 3108 revenue$/m.test(oout), oout);
const oev = join(HERE, "build", "lume-app-orders-evidence.json");
writeFileSync(oev, JSON.stringify({ output: { stdout: [oout] } }, null, 2));
const oacc = run("node", ["evaluator/evaluate-plugins.mjs", oev, "--task", "lume-orders-revenue", "-o", oev]);
assert("O3 evaluator ACCEPT (lume-orders-revenue: derived revenue + group + exact line)",
  oacc.status === 0 && /PLUGIN EVALUATION ACCEPT/.test(oacc.stdout || "") &&
  /recompute:total_revenue/.test(oacc.stdout || "") && /recompute:group:Online/.test(oacc.stdout || "") &&
  /text-lines/.test(oacc.stdout || ""),
  (oacc.stdout || "").split("\n").slice(-3).join(" | ") + (oacc.stderr || ""));
const owrong = oout.replace("top_category = Online", "top_category = Retail");
const obad = join(HERE, "build", "lume-app-orders-wrong.json");
writeFileSync(obad, JSON.stringify({ output: { stdout: [owrong] } }, null, 2));
const ob = run("node", ["evaluator/evaluate-plugins.mjs", obad, "--task", "lume-orders-revenue", "-o", obad]);
assert("O4 wrong top_category → REJECT (exact report line check)",
  ob.status === 1 && /PLUGIN EVALUATION REJECT/.test(ob.stdout || "") && /✗ line:top_category/.test(ob.stdout || ""),
  (ob.stdout || "").split("\n").slice(-3).join(" | "));

// ── F5：验收注册表全量体检 ──
const reg = run("node", ["scripts/check-acceptance.mjs"]);
assert("F5 acceptance registry intact (spec_sha256 + plugins + data files)",
  reg.status === 0 && /ACCEPTANCE REGISTRY OK/.test(reg.stdout || ""), reg.stdout + reg.stderr);

// 参考实现存在性（文档/README 引用）
assert("F5 reference app fixtures + generated acceptance specs exist",
  existsSync(APP) && existsSync(ORDERS_APP) && existsSync(join(HERE, "evaluator", "acceptance-lume-inventory-clean.json")) &&
  readFileSync(join(HERE, "evaluator", "acceptance-lume-inventory-clean.json"), "utf8").includes("lume-inventory-clean-acceptance-v1") &&
  existsSync(join(HERE, "evaluator", "acceptance-lume-orders-revenue.json")));

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
