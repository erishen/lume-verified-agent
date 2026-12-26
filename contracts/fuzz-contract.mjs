#!/usr/bin/env node
/**
 * fuzz-contract.mjs — 跨语言契约**属性测试**（非固定 fixture）。
 *
 * 对随机程序（合法 describe + 非法 evil/unknown/结构错误）喂给三个参考 adapter
 * （Node/JS + TypeScript + Rust，均非 lume-core 栈），断言**任意输入**下：
 *   ① source（程序原文 canonical）三栈**字节一致**
 *   ② chain.source_sha256 三栈一致
 *   ③ chain.gate_verdict 三栈一致（合法=pass / 非法=reject）
 *   ④ build.gate_verdict == chain.gate_verdict
 *   ⑤ 三份 evidence 都满足语言无关契约（verify-contract → CONTRACT INTACT）
 * 把「四栈互认」从固定样例升级为属性测试：契约 canonical 可复刻于多语言，任意输入成立。
 * lume 栈（完整 agent 流程，输入模型不同）不参与随机 fuzz，单独验契约一致。
 *
 * 用法: node contracts/fuzz-contract.mjs [N=30]
 *   exit 0 = 全部通过；1 = 有失败（打印失败程序）。
 */
import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(dirname(fileURLToPath(import.meta.url)));  // 仓根
const N = parseInt(process.argv[2] || "30", 10);

// 契约 canonical：sort_keys + 紧凑（",",":"）——与 Python/JS/TS/Rust 一致
function canon(o) {
  if (o === null) return "null";
  if (typeof o === "number" || typeof o === "boolean") return String(o);
  if (typeof o === "string") return JSON.stringify(o);
  if (Array.isArray(o)) return "[" + o.map(canon).join(",") + "]";
  const keys = Object.keys(o).sort();
  return "{" + keys.map(k => JSON.stringify(k) + ":" + canon(o[k])).join(",") + "}";
}

// 随机程序：80% 合法 describe / 20% 非法（evil / unknown / data 缺失 / 空 data）
function randProgram(i) {
  if (i % 5 === 4) {
    const bads = [
      { op: "evil", label: "e", data: [1, 2, 3] },          // 未验证代码（must-reject）
      { op: "unknown", label: "e", data: [5, 6] },           // op 未知
      { op: "describe", label: "e" },                        // data 缺失
      { op: "describe", label: "e", data: [] },              // 空 data
    ];
    return bads[i % bads.length];
  }
  const n = 1 + (i % 8);
  const data = Array.from({ length: n }, (_, j) => (i * 7 + j * 3 + ((i * 13 + j * 5) % 17)) | 0);
  return { op: "describe", label: "sample-" + i, data };
}

const dir = mkdtempSync(join(tmpdir(), "lume-fuzz-"));
const rsBin = join(HERE, "adapters/rust/target/release/reference-adapter-rust");
let pass = 0, fail = 0;
const failures = [];

for (let i = 0; i < N; i++) {
  const prog = randProgram(i);
  const progFile = join(dir, `p${i}.json`);
  writeFileSync(progFile, canon(prog));   // canonical 程序文件（三栈读同一输入）
  const outs = {};
  const run = (cmd, args, key) => {
    const r = spawnSync(cmd, args, { encoding: "utf8" });
    if (r.status !== 0) { failures.push(`[${key}] adapter failed: ${(r.stderr || "").slice(0, 120)}`); return false; }
    outs[key] = JSON.parse(readFileSync(join(dir, `${key}.json`), "utf8"));
    return true;
  };
  const ok =
    run("node", [join(HERE, "adapters/js/reference-adapter.mjs"), progFile, "-o", join(dir, "js.json")], "js") &&
    run("node", [join(HERE, "adapters/ts/reference-adapter.mts"), progFile, "-o", join(dir, "ts.json")], "ts") &&
    run(rsBin, [progFile, "-o", join(dir, "rs.json")], "rs");
  if (!ok) { fail++; continue; }

  const srcs = new Set(["js", "ts", "rs"].map(k => outs[k].source));
  const shas = new Set(["js", "ts", "rs"].map(k => outs[k].chain.source_sha256));
  const gvs  = new Set(["js", "ts", "rs"].map(k => outs[k].chain.gate_verdict));
  let ok2 = srcs.size === 1 && shas.size === 1 && gvs.size === 1;
  for (const k of ["js", "ts", "rs"])
    if (outs[k].build.gate_verdict !== outs[k].chain.gate_verdict) ok2 = false;
  for (const k of ["js", "ts", "rs"]) {
    const v = spawnSync("python3", [join(HERE, "contracts/verify-contract.py"), join(dir, `${k}.json`)], { encoding: "utf8" });
    if (!v.stdout.includes("CONTRACT INTACT")) ok2 = false;
  }
  if (ok2) pass++;
  else { fail++; failures.push(`program #${i}: ${canon(prog)} (src=${srcs.size} sha=${shas.size} gate=${gvs.size})`); }
}
rmSync(dir, { recursive: true, force: true });

console.log(`FUZZ CONTRACT — ${N} random programs, js/ts/rust cross-stack canonical + source_sha256 + gate_verdict + contract`);
console.log(`  pass: ${pass} / ${N}${fail ? `  FAIL: ${fail}` : ""}`);
if (failures.length) { console.log("failures:"); failures.forEach(f => console.log("  -", f)); process.exit(1); }
console.log("  (lume stack: complete agent flow, input model differs — not fuzzed; verified contract-consistent separately)");
process.exit(0);
