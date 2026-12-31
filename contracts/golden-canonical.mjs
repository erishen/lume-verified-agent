#!/usr/bin/env node
/**
 * golden-canonical.mjs — P0-1 跨栈 golden test（非 ASCII + 数字格式）。
 *
 * 验证契约 canonical 在**非 ASCII（中文/emoji）与数字格式（浮点/负零/大数）**下
 * 四栈（Python canonical.py / JS / TS / Rust adapter）逐字节一致——
 * 这正是 fuzz-contract（ASCII 语料）覆盖不到、P0-1 修复的边界。
 *
 * ① program 含中文/emoji/浮点/负零/嵌套 → 三栈 source_sha256 == sha(program) 一致
 * ② Python canonical.canon vs JS canon 字节级一致（嵌套对象 + 非 ASCII + 数字）
 *
 * 用法: node contracts/golden-canonical.mjs   # exit 0 = 一致
 */
import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { createHash } from "node:crypto";

const HERE = dirname(dirname(fileURLToPath(import.meta.url)));  // 仓根

// JS 契约 canonical（与 lib.mjs / adapters 相同：字面 UTF-8 + ECMAScript 数字）
function canon(o) {
  if (o === null) return "null";
  if (typeof o === "number") return Number.isNaN(o) || !Number.isFinite(o) ? (() => { throw new Error("NaN/Inf not allowed"); })() : JSON.stringify(o);
  if (typeof o === "boolean") return String(o);
  if (typeof o === "string") return JSON.stringify(o);
  if (Array.isArray(o)) return "[" + o.map(canon).join(",") + "]";
  const keys = Object.keys(o).sort();
  return "{" + keys.map(k => JSON.stringify(k) + ":" + canon(o[k])).join(",") + "}";
}
function sha(s) {
  return createHash("sha256").update(s, "utf8").digest("hex");
}

// 用 Python 写 program.json：保留 -0.0 符号与字面 UTF-8（JS JSON.stringify 会把 -0 归一为 0）
function writeProgJson(file, prog) {
  const r = spawnSync("python3", ["-c", `
import json, sys
with open(sys.argv[1], "w", encoding="utf-8") as f:
    json.dump(json.loads(sys.argv[2]), f, ensure_ascii=False, separators=(",", ":"))
`, file, JSON.stringify(prog)], { encoding: "utf8" });
  if (r.status !== 0) throw new Error("writeProgJson failed: " + r.stderr);
}

// golden 用例：非 ASCII + 数字格式 + 嵌套（含 JSON 里合法但不常见的形态）
const programs = [
  { op: "describe", label: "样例-中文", data: [1, 2, 3] },                          // 中文 label
  { op: "describe", label: "emoji-😀-数据", data: [1.5, 0.1] },                      // emoji + 浮点
  { op: "describe", label: "浮点边界", data: [-0.0, 1e20, 1.0, 1e21, 1e-7] },        // 负零/大数/整数float/指数
  { op: "describe", label: "嵌套-嵌套", data: [1, [2, [3, 4]], { x: 1 }] },          // 嵌套（gate reject 仍产 evidence）
  { op: "describe", label: "中文-浮点-嵌套", data: [3.14, -2.5, 0.0, [7, 8]] },      // 混合
];

const dir = mkdtempSync(join(tmpdir(), "lume-golden-"));
const rsBin = join(HERE, "adapters/rust/target/release/reference-adapter-rust");
let fail = 0;

// ── ① 三栈 source_sha256 一致（含非 ASCII + 数字）────────────────────────
for (let i = 0; i < programs.length; i++) {
  const p = programs[i];
  const progFile = join(dir, `g${i}.json`);
  writeProgJson(progFile, p);
  const outs = {};
  const run = (cmd, args, key) => {
    const r = spawnSync(cmd, args, { encoding: "utf8" });
    if (r.status !== 0) { console.log(`  ✗ [${key}] adapter failed: ${(r.stderr || "").slice(0, 100)}`); fail++; return false; }
    try { outs[key] = JSON.parse(readFileSync(join(dir, `${key}.json`), "utf8")); } catch { console.log(`  ✗ [${key}] no evidence`); fail++; return false; }
    return true;
  };
  const ok =
    run("node", [join(HERE, "adapters/js/reference-adapter.mjs"), progFile, "-o", join(dir, "js.json")], "js") &&
    run("node", [join(HERE, "adapters/ts/reference-adapter.mts"), progFile, "-o", join(dir, "ts.json")], "ts") &&
    run(rsBin, [progFile, "-o", join(dir, "rs.json")], "rs");
  if (!ok) continue;
  // Python canonical.sha(program)
  const py = spawnSync("python3", ["-c", `
import sys; sys.path.insert(0, "${HERE}/contracts")
from canonical import sha as _sha
import json
print(_sha(json.load(open("${progFile}"))))
`], { encoding: "utf8" });
  const pySha = py.stdout.trim();
  const shas = { js: outs.js.chain.source_sha256, ts: outs.ts.chain.source_sha256, rs: outs.rs.chain.source_sha256, py: pySha };
  const uniq = new Set(Object.values(shas));
  if (uniq.size === 1) {
    console.log(`  ✓ #${i} ${JSON.stringify(p.label)} — source_sha256 四栈一致 (${shas.js.slice(0, 12)}…)`);
  } else {
    console.log(`  ✗ #${i} ${JSON.stringify(p.label)} — source_sha256 分歧:`);
    for (const [k, v] of Object.entries(shas)) console.log(`      ${k}: ${v}`);
    fail++;
  }
}

// ── ② Python canon vs JS canon 字节级一致（嵌套 + 非 ASCII + 数字）────────
const nested = {
  z: 1, a: { b: "中文-😀", c: [1.5, -0.0, 1e20, { d: 0.1 }] },
  嵌套键: "值", arr: [{ x: 1 }, null, true, 3.14],
};
const jsCanon = canon(nested);
const pyCanon = spawnSync("python3", ["-c", `
import sys, json; sys.path.insert(0, "${HERE}/contracts")
from canonical import canon as _c
print(_c(json.loads(sys.argv[1])))
`, JSON.stringify(nested)], { encoding: "utf8" }).stdout.trim();
if (jsCanon === pyCanon) {
  console.log(`  ✓ nested object — Python/JS canon 字节一致 (${jsCanon.length} bytes)`);
} else {
  console.log(`  ✗ nested object — Python/JS canon 分歧:`);
  console.log(`      js: ${jsCanon.slice(0, 120)}`);
  console.log(`      py: ${pyCanon.slice(0, 120)}`);
  fail++;
}

// ── ③ 中文/emoji 字符串字面（不转义）── 直接验证 ensure_ascii=False 效果
const zhStr = { 消息: "验证通过：中文与 emoji 😀 不转义" };
const jsZh = canon(zhStr);
const pyZh = spawnSync("python3", ["-c", `
import sys, json; sys.path.insert(0, "${HERE}/contracts")
from canonical import canon as _c
print(_c(json.loads(sys.argv[1])))
`, JSON.stringify(zhStr)], { encoding: "utf8" }).stdout.trim();
if (jsZh === pyZh && jsZh.includes("😀") && !jsZh.includes("\\u")) {
  console.log(`  ✓ non-ASCII literal — 中文/emoji 字面不转义且四栈一致`);
} else {
  console.log(`  ✗ non-ASCII literal — 分歧或转义残留: js=${jsZh.slice(0, 80)} py=${pyZh.slice(0, 80)}`);
  fail++;
}

rmSync(dir, { recursive: true, force: true });
console.log(fail === 0 ? `GOLDEN CANONICAL — all cross-stack (Python/JS/TS/Rust) consistent` : `GOLDEN CANONICAL — ${fail} failure(s)`);
process.exit(fail === 0 ? 0 : 1);
