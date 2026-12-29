#!/usr/bin/env node
/**
 * env-snapshot.mjs — P5 执行环境快照采集。
 *
 * 记录影响重放可比性的环境与输入指纹：OS/架构、Node/Python 版本、
 * lume-core 运行时二进制 sha256、数据源 sha256、程序 sha256。
 * 供 evidence.replay.environment_snapshot 与独立重放 CLI 比对。
 *
 * 用法: node replay/env-snapshot.mjs [-o build/env-snapshot.json]
 */
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync, existsSync, mkdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { spawnSync } from "node:child_process";

const HERE = dirname(dirname(new URL(import.meta.url).pathname).replace(/^\/+/, "/"));
const argv = process.argv.slice(2);
const arg = (name, def) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : def; };
const outFile = resolve(HERE, arg("-o", join(HERE, "build", "env-snapshot.json")));
const sha256 = p => createHash("sha256").update(readFileSync(p)).digest("hex");

const lc = process.env.LUME_CORE || join(HERE, "..", "lume-core");
const bin = process.env.LUME_BIN || join(lc, "bin", "lume-core");
const dataFile = resolve(HERE, arg("--data", join(HERE, "data", "sample.lume")));
const progFile = resolve(HERE, arg("--program", join(HERE, "programs", "analyze.lume")));
const py = spawnSync("python3", ["--version"], { encoding: "utf8" });
const snap = {
  schema: "lume-env-snapshot/1",
  platform: process.platform,
  arch: process.arch,
  node_version: process.version,
  python_version: ((py.stdout || "") + (py.stderr || "")).trim(),
  lume_core_bin: bin.replace(HERE, "."),
  lume_core_bin_sha256: existsSync(bin) ? sha256(bin) : null,
  data_source: dataFile.replace(HERE, "."),
  data_source_sha256: existsSync(dataFile) ? sha256(dataFile) : null,
  program_sha256: existsSync(progFile) ? sha256(progFile) : null,
  captured_at: new Date().toISOString(),
};
mkdirSync(dirname(outFile), { recursive: true });
writeFileSync(outFile, JSON.stringify(snap, null, 2));
console.log("environment snapshot:", outFile);
console.log(`  ${snap.platform}/${snap.arch} node=${snap.node_version} python=${snap.python_version}`);
console.log(`  lume-core bin sha256=${snap.lume_core_bin_sha256 ? snap.lume_core_bin_sha256.slice(0, 12) : "(absent)"} · data sha256=${snap.data_source_sha256 ? snap.data_source_sha256.slice(0, 12) : "(absent)"}`);
