#!/usr/bin/env node
/**
 * acceptance-hash.mjs — 验收规格 spec_sha256 计算/更新（与 evaluate-plugins.mjs 同一算法）。
 *
 * 规格自哈希：sha256(canon({version, source, criteria_id, task, plugins}))（排除 spec_sha256 自身）。
 * 改动验收标准后必须更新 spec_sha256（否则运行器按「标准被篡改」一律 REJECT）——
 * 本脚本让这一步成为一条命令：
 *
 *   node scripts/acceptance-hash.mjs evaluator/acceptance-foo.json           # 打印重算结果
 *   node scripts/acceptance-hash.mjs evaluator/acceptance-foo.json --write   # 写回 spec_sha256
 *
 * 也可作为模块导入：import { specHash } from "./acceptance-hash.mjs"
 */
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

export function sortKeys(o) {
  if (o === null || typeof o !== "object") return o;
  if (Array.isArray(o)) return o.map(sortKeys);
  return Object.keys(o).sort().reduce((a, k) => (a[k] = sortKeys(o[k]), a), {});
}
export function canon(o) { return typeof o === "string" ? o : JSON.stringify(sortKeys(o)); }
export function sha(o) { return createHash("sha256").update(canon(o), "utf8").digest("hex"); }
export function specHash(spec) {
  const { version, source, criteria_id, task, plugins } = spec;
  return sha({ version, source, criteria_id, task, plugins });
}

function main() {
  const argv = process.argv.slice(2);
  const file = argv.find(a => !a.startsWith("--"));
  const write = argv.includes("--write");
  if (!file) {
    console.error("usage: node scripts/acceptance-hash.mjs <acceptance-*.json> [--write]");
    process.exit(2);
  }
  const spec = JSON.parse(readFileSync(file, "utf8"));
  const h = specHash(spec);
  if (write) {
    spec.spec_sha256 = h;
    writeFileSync(file, JSON.stringify(spec, null, 2) + "\n");
    console.log(`spec_sha256 updated: ${h}`);
  } else {
    const ok = spec.spec_sha256 === h;
    console.log(`${ok ? "OK" : "MISMATCH"} ${file}`);
    console.log(`  spec_sha256: ${h}`);
    if (!ok) console.log(`  file has   : ${spec.spec_sha256 ?? "(missing)"}`);
    process.exit(ok ? 0 : 1);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main();
