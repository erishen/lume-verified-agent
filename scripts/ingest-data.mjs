#!/usr/bin/env node
/**
 * ingest-data.mjs — 数据摄取管道（评审 GitHub #2：数据输入边界）。
 *
 * 从**原生 CSV/JSON** 读取真实业务数据 → **自动识别 Schema**（按列推断
 * string/int/float）→ 归一化为 lume 平行数组模块（三后端一致的表示，
 * 复用 data/sample.lume 的 parallel-array 形式）→ 独立计算聚合指标
 * （rows / total_units / mean_price，不依赖 lume 程序）→ 写：
 *   data/generated/<name>.lume     （数据模块，程序 import）
 *   data/manifest.json             （数据源版本指纹：source/sha256/schema/rows/aggregates）
 *   data/versions/<name>-<v>/      （内容寻址版本快照：模块 + manifest）
 *
 * 版本管理：version = sha256(source 内容 + schema) 前 8 位（内容寻址）。
 * 数据源被改 → version 变 → 旧快照保留，第三方可追溯「哪版数据跑出哪份结果」。
 *
 * 用法: node scripts/ingest-data.mjs --src <csv|json> --name <name> [-o <out.lume>]
 *   例: node scripts/ingest-data.mjs --src data/raw/sales.csv --name sales
 *       node scripts/ingest-data.mjs --src data/raw/orders.json --name orders
 */
import { readFileSync, writeFileSync, mkdirSync, existsSync } from "node:fs";
import { dirname, join, basename } from "node:path";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";

const HERE = dirname(dirname(fileURLToPath(import.meta.url)));  // 仓根
const argv = process.argv.slice(2);
const srcI = argv.indexOf("--src");
const nameI = argv.indexOf("--name");
const oi = argv.indexOf("-o");
const src = srcI >= 0 ? argv[srcI + 1] : null;
const name = nameI >= 0 ? argv[nameI + 1] : null;
if (!src || !name) {
  console.error("usage: node scripts/ingest-data.mjs --src <csv|json> --name <name> [-o <out.lume>]");
  process.exit(2);
}
const srcPath = src.startsWith("/") ? src : join(HERE, src);
const genDir = join(HERE, "data", "generated");
const out = oi >= 0 ? argv[oi + 1] : join(genDir, name + ".lume");
const manifestPath = join(HERE, "data", "manifest.json");

// ── ① 读取原生 CSV/JSON ──
function parseCSV(text) {
  const lines = text.split(/\r?\n/).filter(l => l.trim() !== "");
  if (lines.length < 2) throw new Error("CSV needs header + at least 1 row");
  const header = lines[0].split(",").map(h => h.trim());
  return lines.slice(1).map(line => {
    const cells = line.split(",").map(c => c.trim());
    const row = {};
    header.forEach((h, i) => { row[h] = cells[i]; });
    return row;
  });
}
function parseJSON(text) {
  const d = JSON.parse(text);
  if (!Array.isArray(d) || d.length === 0) throw new Error("JSON must be a non-empty array");
  return d;
}
const raw = readFileSync(srcPath, "utf8");
const ext = srcPath.toLowerCase().endsWith(".json") ? "json" : "csv";
const rows = ext === "json" ? parseJSON(raw) : parseCSV(raw);

// ── ② 自动识别 Schema（按列推断 string / int / float）──
const columns = Object.keys(rows[0]);
function inferType(vals) {
  if (vals.every(v => v !== "" && !isNaN(Number(v)) && Number.isInteger(Number(v)))) return "int";
  if (vals.every(v => v !== "" && !isNaN(Number(v)))) return "float";
  return "string";
}
const schema = {};
for (const col of columns) {
  const vals = rows.map(r => r[col]);
  schema[col] = inferType(vals);
}

// ── ③ 归一化为 lume 平行数组模块 ──
function lumeArrayName(col) {
  // product -> PRODUCTS? 保持列名 UPPER_SNAKE（product -> PRODUCT）
  return col.replace(/[^A-Za-z0-9]+/g, "_").toUpperCase();
}
let moduleSrc = "// data/generated/" + name + ".lume — 由 ingest-data.mjs 从原生数据生成\n";
moduleSrc += "// source: " + basename(srcPath) + " · schema: " +
  columns.map(c => c + ":" + schema[c]).join(", ") + "\n\n";
for (const col of columns) {
  const arrName = lumeArrayName(col);
  const vals = rows.map(r => {
    const v = r[col];
    if (schema[col] === "int") return String(parseInt(v, 10));
    if (schema[col] === "float") {
      const f = parseFloat(v);
      // 浮点数组须带小数点（三后端一致约定：float 字面量非 int，见 data/sample.lume）
      return Number.isInteger(f) ? `${f}.0` : String(f);
    }
    return JSON.stringify(String(v));  // string 需引号
  });
  const ts = schema[col] === "int" ? "int" : schema[col] === "float" ? "float" : "string";
  moduleSrc += `export let ${arrName}: ${ts}[] = [${vals.join(", ")}];\n`;
}
mkdirSync(dirname(out), { recursive: true });
writeFileSync(out, moduleSrc);

// ── ④ 独立计算聚合指标（不依赖 lume 程序）──
const priceCol = columns.find(c => schema[c] === "float") || columns.find(c => schema[c] === "int");
const unitCol = columns.find(c => schema[c] === "int");
const n = rows.length;
const total_units = unitCol ? rows.reduce((s, r) => s + parseInt(r[unitCol], 10), 0) : 0;
const mean_price = priceCol ? rows.reduce((s, r) => s + parseFloat(r[priceCol]), 0) / n : 0;
const aggregates = { rows: n, total_units, mean_price: Math.round(mean_price * 1000) / 1000 };

// ── ⑤ 数据源版本指纹（内容寻址）──
const source_sha256 = createHash("sha256").update(raw, "utf8").digest("hex");
const module_sha256 = createHash("sha256").update(moduleSrc, "utf8").digest("hex");
const version = createHash("sha256").update(raw + JSON.stringify(schema)).digest("hex").slice(0, 8);

// 快照 + 指针
const snapDir = join(HERE, "data", "versions", `${name}-${version}`);
mkdirSync(snapDir, { recursive: true });
writeFileSync(join(snapDir, name + ".lume"), moduleSrc);
writeFileSync(join(snapDir, "manifest.json"), JSON.stringify({
  name, source: basename(srcPath), source_sha256, module_sha256, version, schema, rows: n,
  aggregates, generated_at: new Date().toISOString(),
}, null, 2));
const manifest = { current: { name, source: basename(srcPath), source_sha256, module_sha256, version, schema, rows: n, aggregates } };
writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));

console.log(`ingested: ${basename(srcPath)} -> data/generated/${name}.lume (${n} rows)`);
console.log(`  schema : ${columns.map(c => `${c}=${schema[c]}`).join(" ")}`);
console.log(`  version: ${version} (source_sha256=${source_sha256.slice(0, 16)}..., module_sha256=${module_sha256.slice(0, 16)}...)`);
console.log(`  aggregates (independent): rows=${aggregates.rows} total_units=${aggregates.total_units} mean_price=${aggregates.mean_price}`);
