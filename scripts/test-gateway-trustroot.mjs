#!/usr/bin/env node
/**
 * test-gateway-trustroot.mjs — 网关证据接入可信根存储（TR-2）。
 *
 * 主链（run-verified.sh LUME_TRUSTROOT=1）已接入：append-only 事件日志（哈希链）
 * + 外部只读 Evidence 存储（写一次 + chmod 0444）+ 可信时间戳。本轮把同一套可信根
 * 机制接到**网关证据**（`mcp-tool-gateway --trustroot`）：网关证据不再只是本地文件。
 *
 * 断言：
 *   T1 网关 --trustroot 写证据 → evidence.trustroot 标记（run_id/append_log/store）
 *   T2 verify-contract CONTRACT INTACT（TR-2 三字段校验通过）
 *   T3 append-log verify → APPEND-LOG INTACT（哈希链，历史不可改写）
 *   T4 evidence-store verify → INTACT（写一次 + chmod 0444 只读）
 *   T5 trusted-ts verify --pub → VALID（独立 TS 密钥签名，Agent 不可伪造）
 *   T6 篡改 append-log 历史 → APPEND-LOG BROKEN
 *   T7 篡改只读存储副本 → evidence-store BROKEN（sha256 mismatch）
 *
 * 用法: node scripts/test-gateway-trustroot.mjs
 */
import { spawn, spawnSync } from "node:child_process";
import { createInterface } from "node:readline";
import { readFileSync, writeFileSync, existsSync, mkdirSync, rmSync, chmodSync, appendFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

const HERE = resolve(dirname(new URL(import.meta.url).pathname), "..");
const WORK = join(HERE, "build", "gw-trustroot");
let pass = 0, fail = 0;
function assert(name, cond, detail = "") {
  if (cond) { pass++; console.log(`  ✓ ${name}`); }
  else { fail++; console.log(`  ✗ ${name}${detail ? " — " + detail : ""}`); }
}
const run = (cmd, args, opts = {}) => {
  const r = spawnSync(cmd, args, { encoding: "utf8", cwd: HERE, ...opts });
  return { status: r.status, out: (r.stdout || "") + (r.stderr || "") };
};

rmSync(WORK, { recursive: true, force: true });
mkdirSync(WORK, { recursive: true });
// 只读存储可能残留 0444 文件（上一轮）；清掉 store 目录
rmSync(join(HERE, "store", "gw-evidence"), { recursive: true, force: true });
rmSync(join(HERE, "build", "gw-append-log.jsonl"), { force: true });

// TS 密钥（独立时间戳源；gateway 只读 key 用于 stamp）
const keygen = run("node", ["trustroot/trusted-ts.mjs", "keygen", "-k", join(WORK, "ts.key"), "-p", join(WORK, "ts.pub")]);
assert("T0 trusted-timestamp keypair generated", keygen.status === 0, keygen.out.trim());

const sessionFile = join(WORK, "session.jsonl");
const evFile = join(WORK, "evidence.json");
const programFile = join(WORK, "program.json");
const dataFile = join(WORK, "data.json");
const appendLog = join(WORK, "append-log.jsonl");
const storeDir = join(HERE, "store", "gw-evidence");
// 用 build/ts.key 路径约定（trustroot-apply 默认 build/ts.key）→ 复制 TS 密钥到 build/ts.key
import { copyFileSync } from "node:fs";
copyFileSync(join(WORK, "ts.key"), join(HERE, "build", "ts.key"));
copyFileSync(join(WORK, "ts.pub"), join(HERE, "build", "ts.pub"));

const gw = spawn("node", [join(HERE, "gateway", "mcp-tool-gateway.mjs"),
  "--session", sessionFile, "--evidence", evFile,
  "--program", programFile, "--verified-program", programFile, "--data", dataFile,
  "--exec-key", join(WORK, "exec.key"), "--exec-pub", join(WORK, "exec.pub"),
  "--trustroot", "--append-log", appendLog, "--store-dir", storeDir,
], { stdio: ["pipe", "pipe", "pipe"] });
let gwErr = "";
gw.stderr.on("data", d => { gwErr += d.toString(); });
const rl = createInterface({ input: gw.stdout });
const pending = new Map();
rl.on("line", line => {
  if (!line.trim()) return;
  const r = JSON.parse(line);
  const p = pending.get(r.id);
  if (p) { pending.delete(r.id); p(r); }
});
let nextId = 1;
const rpc = (method, params = {}) => new Promise(res => {
  const id = nextId++; pending.set(id, res);
  gw.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
});
const notify = (method, params = {}) => gw.stdin.write(JSON.stringify({ jsonrpc: "2.0", method, params }) + "\n");
const call = (name, args) => rpc("tools/call", { name, arguments: args });
const ok = (res) => {
  if (res.error) throw new Error(`gateway error: ${res.error.message}`);
  return res.result?.content ? JSON.parse(res.result.content[0].text) : res.result;
};

try {
  await rpc("initialize", { protocolVersion: "2025-03-26", clientInfo: { name: "opencode", version: "1.0", instanceId: "gw-trustroot" }, capabilities: {} });
  notify("notifications/initialized");
  await rpc("tools/list");
  ok(await call("read_data", { input: { source: "data/raw/inventory.csv" } }));
  ok(await call("generate_program", { input: { program: { op: "describe", label: "gw-trustroot", data: [30, 40, 25, 15] } } }));
  const v = ok(await call("machine_verify", { input: {} }));
  if (v.verdict !== "pass") throw new Error("verify did not pass");
  const ex = ok(await call("execute", { input: {} }));
  if (!/mean = 27\.5/.test(String(ex.stdout || ""))) throw new Error("execute did not produce mean=27.5");
} finally {
  gw.stdin.end();
}
await new Promise(res => gw.on("close", res));

assert("T1 evidence written by gateway collector", existsSync(evFile), gwErr.trim().split("\n").slice(-2).join(" "));
const ev = JSON.parse(readFileSync(evFile, "utf8"));
assert("T1 evidence.trustroot marker (run_id / append_log / store)",
  ev.trustroot?.run_id === ev.chain?.execution_run_id && ev.trustroot?.append_log === true && ev.trustroot?.store === true,
  JSON.stringify(ev.trustroot || null));
assert("T1 gateway trustroot log line reported append_log=true store=true trusted_ts=true",
  /\[gateway-trustroot\] append_log=true store=true trusted_ts=true/.test(gwErr), gwErr.trim().split("\n").slice(-2).join(" "));

const vc = run("python3", ["contracts/verify-contract.py", evFile]);
assert("T2 verify-contract CONTRACT INTACT (TR-2 fields pass)", vc.status === 0 && /CONTRACT INTACT/.test(vc.out), vc.out.split("\n").slice(-2).join(" "));

const al = run("node", ["trustroot/append-log.mjs", "verify", appendLog]);
assert("T3 append-log verify → APPEND-LOG INTACT", al.status === 0 && /APPEND-LOG INTACT/.test(al.out), al.out.trim());

const es = run("node", ["trustroot/evidence-store.mjs", "verify", evFile, "--store", storeDir]);
assert("T4 evidence-store verify → INTACT (write-once + 0444 read-only)", es.status === 0 && /evidence-store INTACT/.test(es.out), es.out.trim());

const ts = run("node", ["trustroot/trusted-ts.mjs", "verify", evFile, "--pub", join(WORK, "ts.pub")]);
assert("T5 trusted-ts verify --pub → VALID", ts.status === 0 && /trusted-timestamp VALID/.test(ts.out), ts.out.trim());

// ── T6 负例：篡改 append-log 历史 → 哈希链断 ──
const lines = readFileSync(appendLog, "utf8").trim().split("\n").map(l => JSON.parse(l));
lines[0].payload.events = [];
writeFileSync(appendLog, lines.map(l => JSON.stringify(l)).join("\n") + "\n");
const alT = run("node", ["trustroot/append-log.mjs", "verify", appendLog]);
assert("T6 tampered append-log history → APPEND-LOG BROKEN", alT.status !== 0 && /APPEND-LOG BROKEN/.test(alT.out), alT.out.trim());

// ── T7 负例：篡改只读存储副本 → evidence-store BROKEN ──
const runId = ev.chain.execution_run_id;
const storedFile = join(storeDir, runId + ".json");
const stored = JSON.parse(readFileSync(storedFile, "utf8"));
stored.output.stdout = ["tampered"];
chmodSync(storedFile, 0o644);
writeFileSync(storedFile, JSON.stringify(stored, null, 2));
const esT = run("node", ["trustroot/evidence-store.mjs", "verify", evFile, "--store", storeDir]);
assert("T7 tampered stored copy → evidence-store BROKEN (sha256 mismatch)", esT.status !== 0 && /evidence-store BROKEN/.test(esT.out) && /MISMATCH/.test(esT.out), esT.out.trim());
chmodSync(storedFile, 0o444);

const result = {
  schema: "lume-gateway-trustroot/1",
  ran_at: new Date().toISOString(),
  trustroot: {
    append_log: appendLog.replace(HERE + "/", ""),
    store: "store/gw-evidence",
    trusted_timestamp: "build/ts.key (independent TS key)",
  },
  checks: {
    trustroot_marker: ev.trustroot?.append_log === true && ev.trustroot?.store === true,
    contract_intact: vc.status === 0,
    append_log_intact: al.status === 0,
    store_intact: es.status === 0,
    trusted_ts_valid: ts.status === 0,
    tampered_append_log_broken: alT.status !== 0,
    tampered_store_broken: esT.status !== 0,
  },
  honest_scope: "Gateway evidence now goes through the same TR-2 trust-root storage as the main chain: hash-chained append-only event log, write-once read-only evidence store (chmod 0444), and a trusted timestamp signed by an independent TS key. Storage remains local on the same host; cross-machine immutable storage is a later step.",
};
mkdirSync(join(HERE, "evidence", "gateway-trustroot"), { recursive: true });
writeFileSync(join(HERE, "evidence", "gateway-trustroot", "result.json"), JSON.stringify(result, null, 2));
console.log(`\n${pass} passed, ${fail} failed`);
console.log("  result artifact: evidence/gateway-trustroot/result.json");
process.exit(fail ? 1 : 0);
