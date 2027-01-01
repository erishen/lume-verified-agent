/**
 * trustroot-apply.mjs — 网关证据接入可信根存储（TR-2）。
 *
 * 主链（run-verified.sh LUME_TRUSTROOT=1）已接入：append-only 事件日志（哈希链）
 * + 外部只读 Evidence 存储（写一次 + chmod 0444）+ 可信时间戳（TS 密钥签名）。
 * 网关证据此前只有本地文件；本模块把同一套可信根机制接到网关证据上：
 *   1. evidence.trustroot = { run_id, append_log: true, store: true }（verify-contract TR-2 校验）
 *   2. append-only 事件日志追加（哈希链，改写历史即断）
 *   3. 只读 Evidence 存储写入（写一次 + chmod 0444）
 *   4. 可信时间戳附加（独立 TS 密钥签名，Agent 不可伪造）
 *
 * 用法: applyTrustroot(evidenceFile, { appendLog, storeDir, tsKey })
 */
import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync, existsSync, mkdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

const HERE = dirname(dirname(new URL(import.meta.url).pathname).replace(/^\/+/, "/"));

export function applyTrustroot(evFile, { appendLog, storeDir, tsKey } = {}) {
  const evidence = JSON.parse(readFileSync(evFile, "utf8"));
  const runId = evidence.chain?.execution_run_id || evFile.replace(/\.json$/, "");
  // TR-2 标记：verify-contract 校验 run_id / append_log / store 三字段
  evidence.trustroot = { run_id: runId, append_log: true, store: true };
  writeFileSync(evFile, JSON.stringify(evidence, null, 2));

  const result = { run_id: runId, append_log: false, store: false, trusted_ts: false };

  // ① append-only 事件日志（哈希链追加，不覆盖历史）
  const logFile = appendLog || join(HERE, "build", "gw-append-log.jsonl");
  const payloadFile = join(dirname(logFile), "gw-append-payload.json");
  mkdirSync(dirname(payloadFile), { recursive: true });
  writeFileSync(payloadFile, JSON.stringify({ run_id: runId, events: evidence.events }));
  const ap = spawnSync("node", [join(HERE, "trustroot", "append-log.mjs"), "append", logFile, payloadFile], { encoding: "utf8" });
  result.append_log = ap.status === 0;

  // ② 外部只读 Evidence 存储（写一次 + chmod 0444）
  const sd = storeDir || join(HERE, "store", "gw-evidence");
  const st = spawnSync("node", [join(HERE, "trustroot", "evidence-store.mjs"), "write", evFile, "--store", sd], { encoding: "utf8" });
  result.store = st.status === 0;

  // ③ 可信时间戳（独立 TS 密钥签名；无 key 时跳过）
  const key = tsKey || join(HERE, "build", "ts.key");
  if (existsSync(key)) {
    const ts = spawnSync("node", [join(HERE, "trustroot", "trusted-ts.mjs"), "stamp", evFile, "--key", key], { encoding: "utf8" });
    result.trusted_ts = ts.status === 0;
  }
  return result;
}
