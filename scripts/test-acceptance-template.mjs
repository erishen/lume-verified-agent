#!/usr/bin/env node
/**
 * test-acceptance-template.mjs — 验收标准模板端到端测试。
 *
 * 验证「任务专属验收标准可复用模板」：
 *   A1 new-acceptance.mjs 生成声明式验收规格（numeric-metrics + independent-recompute + group）
 *   A2 check-acceptance.mjs 通过（spec_sha256 / 插件可解析 / 数据文件存在）
 *   A3 合成正确 evidence → evaluate-plugins ACCEPT（含独立重算与分组逐行比对）
 *   A4 指标错误的 evidence → REJECT（链完整但任务不正确）
 *   A5 篡改规格（改检查值不重签）→ check-acceptance FAIL + evaluate-plugins REJECT（spec_sha256 MISMATCH）
 *   A6 注册表全量体检通过（tasks.json 里所有任务）
 *   A7 acceptance-hash.mjs --write 重签后可恢复（改规格后的正确流程）
 *
 * 用法: node scripts/test-acceptance-template.mjs
 */
import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

const HERE = resolve(dirname(new URL(import.meta.url).pathname), "..");
let pass = 0, fail = 0;
function assert(name, cond, detail = "") {
  if (cond) { pass++; console.log(`  ✓ ${name}`); }
  else { fail++; console.log(`  ✗ ${name} ${detail}`); }
}
const run = (cmd, args) => spawnSync(cmd, args, { encoding: "utf8", cwd: HERE });
const rel = "build/acceptance-template-test.json";

// ── A1：脚手架生成验收规格（不写注册表）──
const scaffold = run("node", ["scripts/new-acceptance.mjs", "--task", "template-demo",
  "--out", rel, "--no-register", "--data", "data/sample.lume",
  "--metric", "rows=eq:5",
  "--recompute", "total_units=sum:UNITS", "--recompute", "mean_price=mean:PRICES:2",
  "--group", "CATEGORIES:UNITS"]);
assert("A1 new-acceptance generates spec", scaffold.status === 0 && existsSync(join(HERE, rel)), scaffold.stderr || scaffold.stdout);
const spec = JSON.parse(readFileSync(join(HERE, rel), "utf8"));
assert("A1 spec has numeric-metrics + independent-recompute plugins",
  spec.plugins.map(p => p.module).join(",") === "numeric-metrics,independent-recompute");
assert("A1 spec carries spec_sha256", /^[0-9a-f]{64}$/.test(spec.spec_sha256 || ""));

// ── A2：注册表体检（单文件）──
const chk = run("node", ["scripts/check-acceptance.mjs", rel]);
assert("A2 check-acceptance passes for generated spec", chk.status === 0 && /ACCEPTANCE REGISTRY OK/.test(chk.stdout), chk.stdout + chk.stderr);

// ── A3：正确 evidence → ACCEPT ──
const evFile = "build/acceptance-template-evidence.json";
const goodEvidence = { output: { stdout: ["rows = 5\ntotal_units = 710\nmean_price = 151.5\nElectronics: 2 items, 200 units\nTools: 2 items, 450 units\nHome: 1 items, 60 units\n"] } };
writeFileSync(join(HERE, evFile), JSON.stringify(goodEvidence, null, 2));
const ev = run("node", ["evaluator/evaluate-plugins.mjs", evFile, "--criteria", rel, "-o", evFile]);
assert("A3 evaluate-plugins ACCEPT on correct evidence", ev.status === 0 && /PLUGIN EVALUATION ACCEPT/.test(ev.stdout), ev.stdout + ev.stderr);
assert("A3 independent recompute checks ran (total_units/mean_price + 3 groups)",
  /recompute:total_units/.test(ev.stdout) && /recompute:mean_price/.test(ev.stdout) && /recompute:group:Electronics/.test(ev.stdout) && /recompute:group:Home/.test(ev.stdout));

// ── A4：指标错误 → REJECT ──
const badFile = "build/acceptance-template-bad-evidence.json";
writeFileSync(join(HERE, badFile), JSON.stringify({ output: { stdout: ["rows = 5\ntotal_units = 710\nmean_price = 150.0\nElectronics: 2 items, 200 units\nTools: 2 items, 450 units\nHome: 1 items, 60 units\n"] } }, null, 2));
const bad = run("node", ["evaluator/evaluate-plugins.mjs", badFile, "--criteria", rel, "-o", badFile]);
assert("A4 wrong metric → REJECT (chain intact is not a correct task)", bad.status === 1 && /PLUGIN EVALUATION REJECT/.test(bad.stdout) && /✗ recompute:mean_price/.test(bad.stdout), bad.stdout + bad.stderr);

// ── A5：篡改规格不重签 → 显式失败 ──
const tamFile = "build/acceptance-template-tampered.json";
const tampered = JSON.parse(readFileSync(join(HERE, rel), "utf8"));
tampered.plugins[0].config.checks[0].value = 6;
writeFileSync(join(HERE, tamFile), JSON.stringify(tampered, null, 2));
const tchk = run("node", ["scripts/check-acceptance.mjs", tamFile]);
assert("A5 check-acceptance flags tampered spec (spec_sha256 MISMATCH)", tchk.status === 1 && /spec_sha256 MISMATCH/.test(tchk.stdout), tchk.stdout);
const tev = run("node", ["evaluator/evaluate-plugins.mjs", evFile, "--criteria", tamFile, "-o", "build/acceptance-template-tampered-eval.json"]);
assert("A5 evaluate-plugins REJECTs tampered spec", tev.status === 1 && /spec_sha256 MISMATCH/.test(tev.stdout), tev.stdout);

// ── A7：改规格后正确流程：重签 → 通过 ──
const resign = run("node", ["scripts/acceptance-hash.mjs", tamFile, "--write"]);
const rchk = run("node", ["scripts/check-acceptance.mjs", tamFile]);
assert("A7 acceptance-hash --write re-signs; check-acceptance passes again", resign.status === 0 && rchk.status === 0 && /ACCEPTANCE REGISTRY OK/.test(rchk.stdout), resign.stdout + rchk.stdout);

// ── A6：注册表全量体检 ──
const reg = run("node", ["scripts/check-acceptance.mjs"]);
assert("A6 registry-wide check-acceptance OK", reg.status === 0 && /ACCEPTANCE REGISTRY OK/.test(reg.stdout), reg.stdout + reg.stderr);

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
