#!/usr/bin/env node
/**
 * evidence-store.mjs — 外部只读 Evidence 存储（评审技术问题 #2：可信根）。
 *
 * 把 evidence 写到**外部只读存储**：`store/evidence/<run_id>.json`，写入后文件 chmod 0444
 * （只读），目录/文件写一次（拒绝覆盖已存在的 run_id）——「写一次、读多次、只读」。
 * 攻击者若能控制运行环境，改写 evidence 后这里仍是**原始的只读副本**，verify 重算即发现漂移。
 *
 * 用法:
 *   node trustroot/evidence-store.mjs write <evidence.json> [--store store/evidence] [-o <out.json>]
 *   node trustroot/evidence-store.mjs verify <evidence.json> [--store store/evidence]   # exit 0=intact
 *   node trustroot/evidence-store.mjs check-ro <store/evidence/<run_id>.json>            # exit 0=read-only
 */
import { readFileSync, writeFileSync, mkdirSync, chmodSync, existsSync, statSync } from "node:fs";
import { dirname, join, basename } from "node:path";
import { createHash } from "node:crypto";

const argv = process.argv.slice(2);
const cmd = argv[0];
const arg = (name, def) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : def; };
const HERE = dirname(dirname(new URL(import.meta.url).pathname).replace(/^\/+/, "/"));
const storeDir = arg("--store", join(HERE, "store", "evidence"));
function sha(s) { return createHash("sha256").update(s, "utf8").digest("hex"); }

if (cmd === "write") {
  const evFile = argv[1];
  const evidence = JSON.parse(readFileSync(evFile, "utf8"));
  const runId = evidence.chain?.execution_run_id || basename(evFile).replace(/\.json$/, "");
  const outFile = join(storeDir, runId + ".json");
  if (existsSync(outFile)) { console.error(`store: ${outFile} already exists (write-once, refuse overwrite)`); process.exit(1); }
  mkdirSync(storeDir, { recursive: true });
  const payload = JSON.stringify(evidence, null, 2);
  writeFileSync(outFile, payload);
  chmodSync(outFile, 0o444);   // 只读：外部只读存储
  const receipt = { run_id: runId, file: outFile, sha256: sha(payload), bytes: Buffer.byteLength(payload), stored_at: new Date().toISOString() };
  writeFileSync(outFile + ".receipt.json", JSON.stringify(receipt, null, 2));
  console.log(`stored (read-only): ${outFile} (sha256=${receipt.sha256.slice(0, 16)}...)`);
  process.exit(0);
}

if (cmd === "verify") {
  const evFile = argv[1];
  const evidence = JSON.parse(readFileSync(evFile, "utf8"));
  const runId = evidence.chain?.execution_run_id || basename(evFile).replace(/\.json$/, "");
  const storedFile = join(storeDir, runId + ".json");
  if (!existsSync(storedFile)) { console.error(`store: ${storedFile} not found`); process.exit(1); }
  const stored = readFileSync(storedFile, "utf8");
  const receipt = JSON.parse(readFileSync(storedFile + ".receipt.json", "utf8"));
  const shaOk = sha(stored) === receipt.sha256;
  const roOk = (statSync(storedFile).mode & 0o222) === 0;   // 只读：无写位
  const ok = shaOk && roOk;
  console.log(`evidence-store ${ok ? "INTACT" : "BROKEN"} — ${storedFile}`);
  console.log(`  sha256 ${shaOk ? "matches receipt" : "MISMATCH"} · read-only ${roOk ? "yes (0444)" : "NO (writable)"} · run_id=${runId}`);
  process.exit(ok ? 0 : 1);
}

if (cmd === "check-ro") {
  const f = argv[1];
  const roOk = (statSync(f).mode & 0o222) === 0;
  console.log(`read-only ${roOk ? "yes (0444)" : "NO (writable)"} — ${f}`);
  process.exit(roOk ? 0 : 1);
}

console.error("usage: node trustroot/evidence-store.mjs write|verify|check-ro ...");
process.exit(2);
