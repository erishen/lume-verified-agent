#!/usr/bin/env node
/**
 * test-client-log-crosscheck.mjs — 客户端会话日志 ↔ 网关观察 交叉校验。
 *
 * evidence.agent.tool_calls（client-event）与 enforcement.decisions（gateway-observation）
 * 由网关侧 collector 从同一份网关 session JSONL 组装——二者共享数据源。
 * 本实验让 **MCP 客户端**（`external-agent.mjs --client-log`）独立记录自己发出的调用，
 * 验证侧 `attestation/verify-client-log.mjs` 逐条交叉核对 seq / name / input_sha256 / decision。
 *
 * 断言：
 *   L1 客户端日志写出（4 条 tools/call，含 seq/name/input_sha256）
 *   L2 verify-client-log → CLIENT LOG OK（客户端记录 ↔ 网关观察一致）
 *   L3 verify-contract CONTRACT INTACT + provenance.binding_ok
 *   L4 负例：客户端日志伪造调用 → CLIENT LOG BROKEN
 *   L5 负例：客户端日志篡改 input_sha256 → CLIENT LOG BROKEN
 *   L6 负例：网关证据删去一条调用（客户端声称发过、网关未观察）→ CLIENT LOG BROKEN
 *   L7 负例：客户端日志删去一条调用（网关观察到、客户端未记录）→ CLIENT LOG BROKEN
 *   L8 DENY 路径一致（`--deny --client-log`）：被拒调用在两侧都有记录 → CLIENT LOG OK
 *
 * 用法: node scripts/test-client-log-crosscheck.mjs
 */
import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync, mkdirSync, rmSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

const HERE = resolve(dirname(new URL(import.meta.url).pathname), "..");
const WORK = join(HERE, "build", "client-log-crosscheck");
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

const evFile = join(WORK, "evidence.json");
const clientLog = join(WORK, "client.jsonl");
const agent = run("node", ["gateway/external-agent.mjs",
  "-o", evFile, "--session", join(WORK, "session.jsonl"),
  "--data", join(WORK, "data.json"), "--program", join(WORK, "program.json"),
  "--client-log", clientLog,
]);
assert("L0 external-agent --client-log completed", agent.status === 0, agent.out.trim());

const entries = readFileSync(clientLog, "utf8").trim().split("\n").filter(Boolean).map(l => JSON.parse(l));
assert("L1 client log has 4 tool calls with seq/name/input_sha256",
  entries.length === 4 && entries.every((e, i) => e.seq === i + 1 && e.name && /^[0-9a-f]{64}$/.test(e.input_sha256)),
  JSON.stringify(entries).slice(0, 180));

const v = run("node", ["attestation/verify-client-log.mjs", "verify", evFile, "--client-log", clientLog]);
assert("L2 verify-client-log → CLIENT LOG OK", v.status === 0 && /CLIENT LOG OK/.test(v.out), v.out.trim());

const vc = run("python3", ["contracts/verify-contract.py", evFile]);
const ev = JSON.parse(readFileSync(evFile, "utf8"));
assert("L3 verify-contract CONTRACT INTACT + provenance.binding_ok",
  vc.status === 0 && /CONTRACT INTACT/.test(vc.out) && ev.provenance?.binding?.binding_ok === true,
  vc.out.split("\n").slice(-2).join(" "));

// ── L4 负例：客户端日志伪造一条调用 ──
const forged = entries.concat([{ seq: 5, name: "execute", input_sha256: "0".repeat(64), emitted_at: new Date().toISOString() }]);
const forgedFile = join(WORK, "client-forged.jsonl");
writeFileSync(forgedFile, forged.map(e => JSON.stringify(e)).join("\n") + "\n");
const v4 = run("node", ["attestation/verify-client-log.mjs", "verify", evFile, "--client-log", forgedFile]);
assert("L4 forged extra client call → CLIENT LOG BROKEN", v4.status === 2 && /CLIENT LOG BROKEN/.test(v4.out), v4.out.trim());

// ── L5 负例：篡改客户端日志 input_sha256 ──
const tamLog = entries.map(e => ({ ...e }));
tamLog[1].input_sha256 = "f".repeat(64);
const tamLogFile = join(WORK, "client-tampered.jsonl");
writeFileSync(tamLogFile, tamLog.map(e => JSON.stringify(e)).join("\n") + "\n");
const v5 = run("node", ["attestation/verify-client-log.mjs", "verify", evFile, "--client-log", tamLogFile]);
assert("L5 tampered client input_sha256 → CLIENT LOG BROKEN", v5.status === 2 && /CLIENT LOG BROKEN/.test(v5.out) && /input_sha256 mismatch/.test(v5.out), v5.out.trim());

// ── L6 负例：网关证据删去一条调用（客户端声称发过、网关未观察）──
const tamEv = JSON.parse(readFileSync(evFile, "utf8"));
tamEv.agent.tool_calls = tamEv.agent.tool_calls.slice(0, 3);
tamEv.enforcement.decisions = tamEv.enforcement.decisions.slice(0, 3);
const tamEvFile = join(WORK, "evidence-missing.json");
writeFileSync(tamEvFile, JSON.stringify(tamEv, null, 2));
const v6 = run("node", ["attestation/verify-client-log.mjs", "verify", tamEvFile, "--client-log", clientLog]);
assert("L6 gateway dropped a client-claimed call → CLIENT LOG BROKEN", v6.status === 2 && /CLIENT LOG BROKEN/.test(v6.out) && /no evidence client-event/.test(v6.out), v6.out.trim());

// ── L7 负例：客户端日志删去一条（网关观察到、客户端未记录）──
const shortLogFile = join(WORK, "client-short.jsonl");
writeFileSync(shortLogFile, entries.slice(0, 3).map(e => JSON.stringify(e)).join("\n") + "\n");
const v7 = run("node", ["attestation/verify-client-log.mjs", "verify", evFile, "--client-log", shortLogFile]);
assert("L7 client omitted a gateway-observed call → CLIENT LOG BROKEN", v7.status === 2 && /CLIENT LOG BROKEN/.test(v7.out) && /no client-log entry/.test(v7.out), v7.out.trim());

// ── L8 DENY 路径：被拒调用在客户端日志与网关观察两侧都有记录 ──
const denyEv = join(WORK, "evidence-deny.json");
const denyLog = join(WORK, "client-deny.jsonl");
const denyAgent = run("node", ["gateway/external-agent.mjs", "--deny",
  "-o", denyEv, "--session", join(WORK, "session-deny.jsonl"),
  "--data", join(WORK, "data-deny.json"), "--program", join(WORK, "program-deny.json"),
  "--client-log", denyLog,
]);
const v8 = run("node", ["attestation/verify-client-log.mjs", "verify", denyEv, "--client-log", denyLog]);
assert("L8 DENY path: client log ↔ gateway observation consistent → CLIENT LOG OK",
  denyAgent.status === 0 && v8.status === 0 && /CLIENT LOG OK/.test(v8.out), v8.out.trim());

const result = {
  schema: "lume-client-log-crosscheck/1",
  ran_at: new Date().toISOString(),
  layers: {
    client_session_log: "client-side tools/call records (seq, name, input_sha256) written independently by the MCP client",
    client_event: "evidence.agent.tool_calls (gateway-assembled)",
    gateway_observation: "evidence.enforcement.decisions (gateway-assembled)",
  },
  checks: {
    client_log_present: entries.length === 4,
    crosscheck_ok: v.status === 0,
    contract_intact: vc.status === 0,
    forged_client_call_rejected: v4.status === 2,
    tampered_input_rejected: v5.status === 2,
    gateway_dropped_call_rejected: v6.status === 2,
    client_omitted_call_rejected: v7.status === 2,
    deny_path_consistent: v8.status === 0,
  },
  honest_scope: "Client session log is written by the client process and cross-checked against gateway-assembled client-event / gateway-observation layers, removing single-source self-reference. It is still a local reference client (external-agent.mjs); an adversarial client can rewrite its own log, so this detects divergence between the two logs, not client-side tamper-proofness.",
};
mkdirSync(join(HERE, "evidence", "client-log-crosscheck"), { recursive: true });
writeFileSync(join(HERE, "evidence", "client-log-crosscheck", "result.json"), JSON.stringify(result, null, 2));
console.log(`\n${pass} passed, ${fail} failed`);
console.log("  result artifact: evidence/client-log-crosscheck/result.json");
process.exit(fail ? 1 : 0);
