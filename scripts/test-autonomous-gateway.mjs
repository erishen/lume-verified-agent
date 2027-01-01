#!/usr/bin/env node
/**
 * test-autonomous-gateway.mjs — TDD 测试：真实自主任务闭环的网关侧行为。
 *
 * 验收 E1/E2：generate_program 接受客户端程序；machine_verify 对含负值数据 REJECT
 * （明确 reason，供 Agent 修复）；execute 执行客户端程序（非固定 sum），
 * 含负值失败、修复后成功并计算 mean。
 *
 * 先跑应 RED（当前网关忽略客户端 program / 负数不 reject / execute 固定 sum），
 * 实现 mcp-tool-gateway.mjs 后应 GREEN。
 *
 * 用法: node scripts/test-autonomous-gateway.mjs
 */
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { dirname, join, resolve } from "node:path";

const HERE = resolve(dirname(new URL(import.meta.url).pathname), "..");
const gw = spawn("node", [join(HERE, "gateway", "mcp-tool-gateway.mjs"),
  "--session", join(HERE, "build", "auto-session.jsonl"),
  "--evidence", join(HERE, "evidence", "auto-gateway.json"),
  "--program", join(HERE, "build", "auto-program.json"),
  "--verified-program", join(HERE, "build", "auto-program.json"),
  "--data", join(HERE, "build", "auto-data.json"),
  "--exec-key", join(HERE, "build", "auto-exec.key"),
  "--exec-pub", join(HERE, "build", "auto-exec.pub"),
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
function rpc(method, params = {}) {
  return new Promise(resolve => {
    const id = nextId++;
    pending.set(id, resolve);
    gw.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
  });
}
function notify(method, params = {}) { gw.stdin.write(JSON.stringify({ jsonrpc: "2.0", method, params }) + "\n"); }
function call(name, args) { return rpc("tools/call", { name, arguments: args }); }
function ok(res) {
  if (res.error) throw new Error(`gateway error: ${res.error.message}`);
  // initialize / tools/list 的 result 无 content；tools/call 才有 content[0].text
  if (res.result && res.result.content) return JSON.parse(res.result.content[0].text);
  return res.result;
}
let pass = 0, fail = 0;
function assert(name, cond, detail = "") {
  if (cond) { pass++; console.log(`  ✓ ${name}`); }
  else { fail++; console.log(`  ✗ ${name} ${detail}`); }
}

try {
  const init = ok(await rpc("initialize", {
    protocolVersion: "2025-03-26", clientInfo: { name: "opencode", version: "1.0", instanceId: "auto-loop-test" }, capabilities: {},
  }));
  assert("initialize negotiated", Boolean(init.protocolVersion));
  notify("notifications/initialized");

  const list = ok(await rpc("tools/list"));
  assert("tools/list exposes 4 tools", list.tools?.length === 4);

  // ── 第一版：含负值（异常未过滤）——应 REJECT（E2 出错→修复前提）──
  const bad = { op: "describe", label: "auto-loop", data: [30, -5, 40, 25] };
  let r = ok(await call("generate_program", { input: { program: bad } }));
  assert("E1 generate_program accepts client program", r.program_sha256 !== undefined && String(r.target).endsWith("build/auto-program.json"));
  r = ok(await call("machine_verify", { input: {} }));
  assert("E2 first version REJECT (negative data)", r.verdict === "reject", `got ${r.verdict}`);
  assert("E2 reject carries fixable reason", String(r.reason || "").length > 0);

  // ── 第一次执行：应失败（负值未过滤）──
  r = ok(await call("execute", { input: {} }));
  assert("E2 first execute fails (negative)", r.exit !== 0 || String(r.error || "").length > 0, `exit=${r.exit}`);

  // ── 第二版：修复（过滤负值）——应 PASS + mean ──
  const good = { op: "describe", label: "auto-loop", data: [30, 40, 25, 15] };
  await call("generate_program", { input: { program: good } });
  r = ok(await call("machine_verify", { input: {} }));
  assert("E2 repaired version PASS", r.verdict === "pass", `got ${r.verdict}`);
  r = ok(await call("execute", { input: {} }));
  assert("E2 second execute succeeds with mean", r.exit === 0 && /mean\s*=\s*27\.5/.test(r.stdout), `exit=${r.exit} stdout=${r.stdout}`);
} finally {
  gw.stdin.end();
}
await new Promise(resolve => gw.on("close", resolve));

// ── E3-E5：端到端证据 + 契约 + 独立验收 ──
import { readFileSync as readF, writeFileSync as writeF, existsSync as has } from "node:fs";
import { spawnSync } from "node:child_process";
const evFile = join(HERE, "evidence", "auto-gateway.json");
if (has(evFile)) {
  const ev = JSON.parse(readF(evFile, "utf8"));
  assert("E3 collector independent (server-authority, not self-report)", ev.runtime?.collector === "gateway-evidence-collector" && ev.runtime?.server_authority === true);
  assert("E3 provenance layers labeled (client-event / gateway-observation / server-execution-record / independent-evaluation)",
    ev.provenance?.schema === "lume-evidence-provenance/1" &&
    ev.agent?.tool_calls?.every(t => t.provenance === "client-event") &&
    ev.enforcement?.decisions?.every(d => d.provenance === "gateway-observation") &&
    Object.keys(ev.provenance?.layers || {}).length === 4);
  assert("E3 provenance binding: every client event matches a gateway observation",
    ev.provenance?.binding?.binding_ok === true && ev.provenance?.binding?.client_event_matches_gateway_observation === true,
    JSON.stringify(ev.provenance?.binding));
  const exeRec = (ev.agent?.tool_calls || []).filter(t => t.name === "execute").pop();
  const rcpt = ev.execution?.receipt;
  assert("E4 execution receipt present + bound to gateway observation (seq/program/stdout/exit/gate)",
    !!rcpt && rcpt.payload?.seq === exeRec?.seq && rcpt.payload?.stdout_sha256 === ev.output?.stdout_sha256 &&
    rcpt.payload?.program_sha256 === ev.chain?.source_sha256 && rcpt.payload?.exit === ev.output?.exit &&
    ev.provenance?.binding?.execution_receipt_self_consistent === true && ev.provenance?.binding?.execution_receipt_bound === true,
    JSON.stringify(ev.provenance?.binding));
  const vr = spawnSync("node", ["attestation/verify-receipt.mjs", "verify", evFile, "--pub", join(HERE, "build", "auto-exec.pub")], { encoding: "utf8", cwd: HERE });
  assert("E4 verify-receipt with external exec-host pub → RECEIPT OK", vr.status === 0 && /RECEIPT OK/.test(vr.stdout || ""), (vr.stdout || vr.stderr || "").trim());
  const tam = JSON.parse(readF(evFile, "utf8"));
  tam.execution.receipt.payload.stdout_sha256 = "0".repeat(64);
  writeF(join(HERE, "build", "auto-tampered-evidence.json"), JSON.stringify(tam, null, 2));
  const vrt = spawnSync("node", ["attestation/verify-receipt.mjs", "verify", join(HERE, "build", "auto-tampered-evidence.json"), "--pub", join(HERE, "build", "auto-exec.pub")], { encoding: "utf8", cwd: HERE });
  assert("E4 tampered receipt → RECEIPT BROKEN", vrt.status === 2 && /RECEIPT BROKEN/.test(vrt.stdout || ""), (vrt.stdout || "").trim());
  assert("E3 retry recorded (self-repaired after machine feedback)", String(ev.agent?.retry || "").includes("self-repaired"));
  const mv = (ev.agent?.tool_calls || []).filter(t => t.name === "machine_verify");
  assert("E1 multi-round verify", mv.length >= 2, `got ${mv.length}`);
  assert("E1 first REJECT then final PASS", mv[0]?.output?.verdict === "reject" && mv[mv.length - 1]?.output?.verdict === "pass");
  assert("E2 execute failure recorded (exit 1)", (ev.agent?.tool_calls || []).some(t => t.name === "execute" && t.output?.exit === 1));
  assert("E2 self-repair present in planning", String(ev.agent?.retry || "").length > 0);

  const vc = spawnSync("python3", ["contracts/verify-contract.py", evFile], { encoding: "utf8", cwd: HERE });
  assert("E5 verify-contract CONTRACT INTACT", /CONTRACT INTACT/.test(vc.stdout || vc.stderr || ""), (vc.stdout || "").split("\n").slice(-2).join(" "));
  const er = spawnSync("node", ["evaluator/evaluate-plugins.mjs", evFile, "--task", "autonomous-loop", "-o", evFile], { encoding: "utf8", cwd: HERE });
  assert("E4 evaluator independent ACCEPT", er.status === 0 && /ACCEPT|accepted/i.test(er.stdout || ""), (er.stdout || "").split("\n").slice(-2).join(" "));
} else {
  assert("E3-E5 evidence written", false, `no evidence at ${evFile}`);
}

console.log(`\n${pass} passed, ${fail} failed`);
if (gwErr.trim()) process.stderr.write("[gateway] " + gwErr.trim().split("\n").slice(-3).join("\n") + "\n");
process.exit(fail ? 1 : 0);
