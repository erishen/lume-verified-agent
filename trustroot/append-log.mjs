#!/usr/bin/env node
/**
 * append-log.mjs — Append-only 事件存储（评审技术问题 #2：可信根）。
 *
 * 哈希链 JSONL：每条记录 `{seq, prev_hash, payload, hash}`，
 *   hash = sha256(prev_hash + canonical(payload))，prev_hash 指向上一条的 hash。
 * 只追加（O_APPEND，不覆盖）；seq 单调递增。篡改任一条历史记录 → 后续 hash 链断。
 * 这与「证据链完整性」互补：append-log 保证**事件历史不可被事后改写**（写一次、读多次），
 * 即使攻击者能控制运行环境改写 evidence，也无法在不破坏哈希链的前提下篡改历史。
 *
 * 用法:
 *   node trustroot/append-log.mjs append <log.jsonl> <payload.json>       # 追加（拒绝重复 seq）
 *   node trustroot/append-log.mjs verify <log.jsonl>                     # 重算哈希链（exit 0=intact）
 *   node trustroot/append-log.mjs read   <log.jsonl> [--last N]
 */
import { readFileSync, writeFileSync, appendFileSync, mkdirSync, existsSync } from "node:fs";
import { dirname } from "node:path";
import { createHash } from "node:crypto";

function canon(o) {
  if (o === null) return "null";
  if (typeof o === "number" || typeof o === "boolean") return String(o);
  if (typeof o === "string") return JSON.stringify(o);
  if (Array.isArray(o)) return "[" + o.map(canon).join(",") + "]";
  return "{" + Object.keys(o).sort().map(k => JSON.stringify(k) + ":" + canon(o[k])).join(",") + "}";
}
function sha(s) { return createHash("sha256").update(s, "utf8").digest("hex"); }

const argv = process.argv.slice(2);
const cmd = argv[0];

function load(logFile) {
  if (!existsSync(logFile)) return [];
  return readFileSync(logFile, "utf8").trim().split("\n").filter(Boolean).map(l => JSON.parse(l));
}

if (cmd === "append") {
  const logFile = argv[1], payloadFile = argv[2];
  const payload = JSON.parse(readFileSync(payloadFile, "utf8"));
  const entries = load(logFile);
  const seq = entries.length + 1;
  // 拒绝重复 seq（append-only：写一次）
  if (entries.some(e => e.seq === seq)) { console.error(`append-only: seq ${seq} already exists (refuse overwrite)`); process.exit(1); }
  const prev_hash = entries.length ? entries[entries.length - 1].hash : "0".repeat(64);
  const hash = sha(prev_hash + canon(payload));
  const rec = { seq, prev_hash, payload, hash, ts: Math.floor(Date.now() / 1000) };
  mkdirSync(dirname(logFile), { recursive: true });
  appendFileSync(logFile, JSON.stringify(rec) + "\n");   // O_APPEND，不覆盖历史
  console.log(`appended: seq=${seq} hash=${hash.slice(0, 16)}... prev=${prev_hash.slice(0, 8)}...`);
  process.exit(0);
}

if (cmd === "verify") {
  const logFile = argv[1];
  const entries = load(logFile);
  let prev = "0".repeat(64), ok = true;
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    const expect = sha(e.prev_hash + canon(e.payload));
    const chainOk = e.prev_hash === prev && e.hash === expect;
    if (!chainOk) {
      console.error(`BROKEN at seq=${e.seq}: prev_hash ${e.prev_hash.slice(0, 8)}... (expected ${prev.slice(0, 8)}...) or hash ${e.hash.slice(0, 8)}... (expected ${expect.slice(0, 8)}...)`);
      ok = false;
    }
    prev = e.hash;
  }
  console.log(ok ? `APPEND-LOG INTACT — ${entries.length} entries hash-chained (append-only, no rewriting)` : "APPEND-LOG BROKEN — history was rewritten/tampered");
  process.exit(ok ? 0 : 1);
}

if (cmd === "read") {
  const logFile = argv[1];
  const li = argv.indexOf("--last");
  const last = li >= 0 ? parseInt(argv[li + 1], 10) : null;
  const entries = load(logFile);
  const out = last ? entries.slice(-last) : entries;
  for (const e of out) console.log(`seq=${e.seq} hash=${e.hash.slice(0, 12)}... prev=${e.prev_hash.slice(0, 8)}... payload=${JSON.stringify(e.payload).slice(0, 80)}`);
  process.exit(0);
}

console.error("usage: node trustroot/append-log.mjs append|verify|read ...");
process.exit(2);
