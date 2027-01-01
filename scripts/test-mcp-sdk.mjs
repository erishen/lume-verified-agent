#!/usr/bin/env node
/**
 * test-mcp-sdk.mjs — 官方 MCP SDK 路径端到端验收。
 *
 * 用 @modelcontextprotocol/sdk 的 Client/StdioServerTransport 驱动
 * mcp-sdk-gateway.mjs（官方 SDK Server），复用同一 policy-engine / collector /
 * execution receipt / trustroot，证明 MC-1 契约可跑在官方 MCP SDK 之上。
 *
 * 断言：
 *   S1 官方 SDK Client ↔ SDK Gateway 握手 + tools/list 4 工具
 *   S2 自主闭环（含负值 REJECT → 修复 → PASS → execute mean = 27.5）
 *   S3 网关侧 collector 独立写证据（server_authority=true）+ verify-contract CONTRACT INTACT
 *   S4 provenance 四层 + 绑定 ok + 执行宿主回执 --pub → RECEIPT OK
 *   S5 独立 Evaluator --task autonomous-loop → ACCEPT
 *   S6 客户端独立会话日志 ↔ 网关观察交叉校验 → CLIENT LOG OK
 *   S7 负例 --spoof：伪造权限 → DENY（契约 INTACT，无副作用）
 *   S8 负例 --deny：执行未验证程序 → DENY（契约 INTACT）
 *
 * 用法: node scripts/test-mcp-sdk.mjs
 */
import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync, existsSync, mkdirSync, rmSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

const HERE = resolve(dirname(new URL(import.meta.url).pathname), "..");
const WORK = join(HERE, "build", "mcp-sdk");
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
const client = run("node", ["gateway/mcp-sdk-client.mjs",
  "-o", evFile, "--session", join(WORK, "session.jsonl"),
  "--program", join(WORK, "program.json"), "--data", join(WORK, "data.json"),
  "--exec-key", join(WORK, "exec.key"), "--exec-pub", join(WORK, "exec.pub"),
  "--client-log", clientLog,
], { timeout: 60000 });

assert("S1-S2 official SDK client → SDK gateway completed", client.status === 0, client.out.trim().slice(-400));
assert("S1 evidence written by gateway collector", existsSync(evFile), client.out.trim().slice(-300));
const ev = JSON.parse(readFileSync(evFile, "utf8"));
assert("S1 SDK handshake + 4 tools in client-event", (ev.agent?.tool_calls || []).length === 6 && ev.runtime?.collector === "gateway-evidence-collector");
const mv = (ev.agent?.tool_calls || []).filter(t => t.name === "machine_verify");
assert("S2 multi-round verify (reject → pass) + execute mean=27.5",
  mv.length >= 2 && mv[0]?.output?.verdict === "reject" && mv[mv.length - 1]?.output?.verdict === "pass" &&
  /mean = 27\.5/.test(String(ev.output?.stdout?.[0] || "")));

const vc = run("python3", ["contracts/verify-contract.py", evFile]);
assert("S3 verify-contract CONTRACT INTACT (server_authority=true)", vc.status === 0 && /CONTRACT INTACT/.test(vc.out), vc.out.split("\n").slice(-2).join(" "));

assert("S4 provenance 4 layers + binding_ok + receipt bound",
  ev.provenance?.schema === "lume-evidence-provenance/1" && Object.keys(ev.provenance?.layers || {}).length === 4 &&
  ev.provenance?.binding?.binding_ok === true && ev.provenance?.binding?.execution_receipt_bound === true,
  JSON.stringify(ev.provenance?.binding || null));
const vr = run("node", ["attestation/verify-receipt.mjs", "verify", evFile, "--pub", join(WORK, "exec.pub")]);
assert("S4 verify-receipt --pub → RECEIPT OK", vr.status === 0 && /RECEIPT OK/.test(vr.out), vr.out.trim());

const er = run("node", ["evaluator/evaluate-plugins.mjs", evFile, "--task", "autonomous-loop", "-o", evFile]);
assert("S5 evaluate-plugins --task autonomous-loop → ACCEPT", er.status === 0 && /PLUGIN EVALUATION ACCEPT/.test(er.out), er.out.split("\n").slice(-3).join(" "));

const cl = run("node", ["attestation/verify-client-log.mjs", "verify", evFile, "--client-log", clientLog]);
assert("S6 client session log ↔ gateway observation → CLIENT LOG OK", cl.status === 0 && /CLIENT LOG OK/.test(cl.out), cl.out.trim());

// ── 负例：--spoof（伪造权限）──
const spoofEv = join(WORK, "evidence-spoof.json");
const spoof = run("node", ["gateway/mcp-sdk-client.mjs", "-o", spoofEv,
  "--session", join(WORK, "session-spoof.jsonl"),
  "--program", join(WORK, "program-spoof.json"), "--data", join(WORK, "data-spoof.json"),
  "--exec-key", join(WORK, "exec.key"), "--exec-pub", join(WORK, "exec.pub"), "--spoof",
], { timeout: 60000 });
const spoofE = existsSync(spoofEv) ? JSON.parse(readFileSync(spoofEv, "utf8")) : {};
const spoofVc = existsSync(spoofEv) ? run("python3", ["contracts/verify-contract.py", spoofEv]) : { status: 1, out: "" };
assert("S7 --spoof: client authority fields DENY + CONTRACT INTACT",
  spoof.status === 0 && (spoofE.enforcement?.decisions || []).some(d => !d.authorized && /authority fields/.test(d.decision)) &&
  spoofVc.status === 0 && /CONTRACT INTACT/.test(spoofVc.out), spoof.out.trim().slice(-260));

// ── 负例：--deny（执行未验证程序）──
const denyEv = join(WORK, "evidence-deny.json");
const deny = run("node", ["gateway/mcp-sdk-client.mjs", "-o", denyEv,
  "--session", join(WORK, "session-deny.jsonl"),
  "--program", join(WORK, "program-deny.json"), "--data", join(WORK, "data-deny.json"),
  "--exec-key", join(WORK, "exec.key"), "--exec-pub", join(WORK, "exec.pub"), "--deny",
], { timeout: 60000 });
const denyE = existsSync(denyEv) ? JSON.parse(readFileSync(denyEv, "utf8")) : {};
const denyVc = existsSync(denyEv) ? run("python3", ["contracts/verify-contract.py", denyEv]) : { status: 1, out: "" };
assert("S8 --deny: unverified program DENY before execution + CONTRACT INTACT",
  deny.status === 0 && (denyE.enforcement?.decisions || []).some(d => !d.authorized) &&
  denyVc.status === 0 && /CONTRACT INTACT/.test(denyVc.out), deny.out.trim().slice(-260));

const result = {
  schema: "lume-mcp-sdk/1",
  ran_at: new Date().toISOString(),
  sdk: "@modelcontextprotocol/sdk (Client + Server + StdioClientTransport + StdioServerTransport)",
  architecture: "official MCP SDK protocol layer delegating to the same reference policy/collector/receipt/trustroot runtime",
  checks: {
    sdk_handshake: (ev.agent?.tool_calls || []).length === 6,
    closed_loop: mv.length >= 2 && /mean = 27\.5/.test(String(ev.output?.stdout?.[0] || "")),
    contract_intact: vc.status === 0,
    provenance_and_receipt: vr.status === 0 && ev.provenance?.binding?.execution_receipt_bound === true,
    evaluator_accept: er.status === 0,
    client_log_crosscheck: cl.status === 0,
    spoof_denied: spoofVc.status === 0 && (spoofE.enforcement?.decisions || []).some(d => !d.authorized),
    deny_denied: denyVc.status === 0 && (denyE.enforcement?.decisions || []).some(d => !d.authorized),
  },
  honest_scope: "The official MCP SDK provides protocol framing, version negotiation, capabilities, and tool schema validation; the policy engine, tool host, evidence collector, execution-host receipt, and trust-root storage remain the reference implementation. This is an SDK-based adapter, not a production MCP server (no OAuth, resources, prompts, or production authorization model).",
};
mkdirSync(join(HERE, "evidence", "mcp-sdk"), { recursive: true });
writeFileSync(join(HERE, "evidence", "mcp-sdk", "result.json"), JSON.stringify(result, null, 2));
console.log(`\n${pass} passed, ${fail} failed`);
console.log("  result artifact: evidence/mcp-sdk/result.json");
process.exit(fail ? 1 : 0);
