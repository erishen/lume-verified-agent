#!/usr/bin/env node
/**
 * test-execution-host-domain.mjs — 执行宿主容器化分离（独立管理域）。
 *
 * 把 `execute` 从网关进程拆到**独立执行宿主容器**：
 *   网关（Host）──HTTP /execute──▶ 执行宿主容器（私钥只在执行宿主）
 *        ▲                                    │
 *        └──── 回执（执行宿主 Ed25519 签名）◀──┘
 *   验证侧用**外部执行宿主公钥**（/pubkey 带外获取）独立验签。
 *
 * 断言：
 *   X1 执行宿主容器启动 + /pubkey 可达（带外信任根）
 *   X2 网关经 HTTP 调用执行宿主完成闭环（read_data → generate_program → verify REJECT → 修复 → PASS → execute → mean=27.5）
 *   X3 回执由执行宿主签名（host=execution-host-container，seq 与网关观察一致，绑定 execution_receipt_bound）
 *   X4 网关进程从未持有签名私钥（本地 exec-key 未生成）
 *   X5 verify-receipt --pub 外部公钥 → RECEIPT OK
 *   X6 篡改执行记录 → RECEIPT BROKEN
 *   X7 verify-contract INTACT + evaluate-plugins --task autonomous-loop ACCEPT
 *
 * 用法: node scripts/test-execution-host-domain.mjs
 */
import { spawn, spawnSync } from "node:child_process";
import { createInterface } from "node:readline";
import { readFileSync, writeFileSync, existsSync, mkdirSync, rmSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

const HERE = resolve(dirname(new URL(import.meta.url).pathname), "..");
const WORK = join(HERE, "build", "exec-domain");
const EXEC_NAME = "lume-exechost";
const PORT = 8736;

let pass = 0, fail = 0;
function assert(name, cond, detail = "") {
  if (cond) { pass++; console.log(`  ✓ ${name}`); }
  else { fail++; console.log(`  ✗ ${name}${detail ? " — " + detail : ""}`); }
}
const run = (cmd, args, opts = {}) => {
  const r = spawnSync(cmd, args, { encoding: "utf8", cwd: HERE, ...opts });
  return { status: r.status, out: (r.stdout || "") + (r.stderr || "") };
};
const docker = (args) => run("docker", args);

rmSync(WORK, { recursive: true, force: true });
mkdirSync(WORK, { recursive: true });

// ── 1. 执行宿主密钥（只挂载到执行宿主容器）──
const keyDir = join(WORK, "exec-key");
mkdirSync(keyDir, { recursive: true });
const keyRes = run("node", ["attestation/keygen.mjs", "-k", join(keyDir, "exec.key"), "-p", join(keyDir, "exec.pub")]);
assert("X1 execution-host keypair generated", keyRes.status === 0, keyRes.out);

// ── 2. 启动执行宿主容器（gateway+attestation 只读挂载；私钥只挂载此容器）──
docker(["rm", "-f", EXEC_NAME]);
const uid = `${process.getuid()}:${process.getgid()}`;
const start = docker([
  "run", "-d", "--name", EXEC_NAME, "--user", uid,
  "-p", `127.0.0.1:${PORT}:8736`,
  "-v", `${join(HERE, "gateway")}:/gateway:ro`,
  "-v", `${join(HERE, "attestation")}:/attestation:ro`,
  "-v", `${keyDir}:/key:ro`,
  "node:24-slim",
  "node", "/gateway/execution-host-server.mjs",
  "--key", "/key/exec.key", "--pub", "/key/exec.pub", "--port", "8736", "--host", "0.0.0.0",
]);
assert("X1 execution-host container started", start.status === 0, start.out);

let pubPem = null;
for (let i = 0; i < 30 && !pubPem; i++) {
  try {
    const res = await fetch(`http://127.0.0.1:${PORT}/pubkey`);
    if (res.ok) pubPem = await res.text();
  } catch { /* not ready */ }
  if (!pubPem) await new Promise(r => setTimeout(r, 300));
}
assert("X1 execution-host /pubkey reachable (out-of-band trust root)", !!pubPem && pubPem.includes("BEGIN PUBLIC KEY"));
const trustedPub = join(WORK, "exec-host-pub.pem");
writeFileSync(trustedPub, pubPem || "");

try {
  // ── 3. 网关（Host）以 --exec-host-url 指向执行宿主容器；本地不生成签名密钥 ──
  const localKey = join(WORK, "local-should-not-exist.key");
  const sessionFile = join(WORK, "session.jsonl");
  const evFile = join(WORK, "evidence.json");
  const programFile = join(WORK, "program.json");
  const dataFile = join(WORK, "data.json");
  const gw = spawn("node", [join(HERE, "gateway", "mcp-tool-gateway.mjs"),
    "--session", sessionFile, "--evidence", evFile,
    "--program", programFile, "--verified-program", programFile, "--data", dataFile,
    "--exec-host-url", `http://127.0.0.1:${PORT}`,
    "--exec-key", localKey, "--exec-pub", join(WORK, "local-should-not-exist.pub"),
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
    await rpc("initialize", { protocolVersion: "2025-03-26", clientInfo: { name: "opencode", version: "1.0", instanceId: "exec-domain-test" }, capabilities: {} });
    notify("notifications/initialized");
    await rpc("tools/list");
    const rd = ok(await call("read_data", { input: { source: "data/raw/inventory.csv" } }));
    assert("X2 read_data returns data + sha256", rd.sha256 !== undefined);
    // 第一版含负值 → REJECT → 修复 → PASS → execute（经执行宿主容器）
    ok(await call("generate_program", { input: { program: { op: "describe", label: "auto-loop", data: [30, -5, 40, 25, 15] } } }));
    const v1 = ok(await call("machine_verify", { input: {} }));
    assert("X2 first verify REJECT (negative data)", v1.verdict === "reject");
    ok(await call("generate_program", { input: { program: { op: "describe", label: "auto-loop", data: [30, 40, 25, 15] } } }));
    const v2 = ok(await call("machine_verify", { input: {} }));
    assert("X2 repaired verify PASS", v2.verdict === "pass");
    const ex = ok(await call("execute", { input: {} }));
    assert("X2 execute via execution-host container → mean = 27.5", ex.exit === 0 && /mean = 27\.5/.test(String(ex.stdout || "")), JSON.stringify(ex).slice(0, 120));
  } finally {
    gw.stdin.end();
  }
  await new Promise(res => gw.on("close", res));

  assert("X3 evidence written by gateway collector", existsSync(evFile), gwErr.trim().split("\n").slice(-2).join(" "));
  const ev = JSON.parse(readFileSync(evFile, "utf8"));
  const exeCall = ev.agent.tool_calls.filter(t => t.name === "execute").pop();
  const rcpt = ev.execution?.receipt;
  assert("X3 receipt signed by execution host (host=execution-host-container)",
    rcpt?.payload?.host === "execution-host-container" && rcpt?.host === "execution-host-container", JSON.stringify(rcpt?.payload || null));
  assert("X3 receipt bound to gateway observation (seq/program/stdout/exit/gate)",
    rcpt?.payload?.seq === exeCall?.seq && rcpt?.payload?.stdout_sha256 === ev.output.stdout_sha256 &&
    rcpt?.payload?.program_sha256 === ev.chain.source_sha256 && rcpt?.payload?.exit === ev.output.exit &&
    ev.provenance?.binding?.execution_receipt_bound === true,
    JSON.stringify(ev.provenance?.binding));
  assert("X3 evidence receipt public key matches out-of-band /pubkey", rcpt?.public_key === pubPem);
  assert("X4 gateway never held the signing key (no local exec key created)", !existsSync(localKey));

  const vr = run("node", ["attestation/verify-receipt.mjs", "verify", evFile, "--pub", trustedPub]);
  assert("X5 verify-receipt with external exec-host pub → RECEIPT OK", vr.status === 0 && /RECEIPT OK/.test(vr.out), vr.out.trim());

  const tam = JSON.parse(readFileSync(evFile, "utf8"));
  tam.output.stdout_sha256 = "0".repeat(64);
  const tamFile = join(WORK, "evidence-tampered.json");
  writeFileSync(tamFile, JSON.stringify(tam, null, 2));
  const vrt = run("node", ["attestation/verify-receipt.mjs", "verify", tamFile, "--pub", trustedPub]);
  assert("X6 tampered execution record → RECEIPT BROKEN", vrt.status === 2 && /RECEIPT BROKEN/.test(vrt.out), vrt.out.trim());

  const vc = run("python3", ["contracts/verify-contract.py", evFile]);
  assert("X7 verify-contract → CONTRACT INTACT", vc.status === 0 && /CONTRACT INTACT/.test(vc.out), vc.out.split("\n").slice(-2).join(" "));
  const evr = run("node", ["evaluator/evaluate-plugins.mjs", evFile, "--task", "autonomous-loop", "-o", join(WORK, "evaluated.json")]);
  assert("X7 evaluate-plugins --task autonomous-loop → ACCEPT", evr.status === 0 && /PLUGIN EVALUATION ACCEPT/.test(evr.out), evr.out.split("\n").slice(-3).join(" "));

  const result = {
    schema: "lume-execution-host-domain/1",
    ran_at: new Date().toISOString(),
    domains: {
      gateway: { location: "host", role: "policy + gateway observation; never holds execution-host signing key" },
      execution_host: { container: "node:24-slim", name: EXEC_NAME, port: `127.0.0.1:${PORT}`, private_key_mount: "only this container", host_id: "execution-host-container" },
      verifier: { trust_root: "external exec-host --pub fetched from /pubkey (out-of-band)" },
    },
    checks: {
      receipt_by_execution_host: rcpt?.payload?.host === "execution-host-container",
      receipt_bound: ev.provenance?.binding?.execution_receipt_bound === true,
      gateway_keyless: !existsSync(localKey),
      verify_receipt_ok: vr.status === 0 && /RECEIPT OK/.test(vr.out),
      tamper_rejected: vrt.status === 2,
      contract_intact: vc.status === 0 && /CONTRACT INTACT/.test(vc.out),
      acceptance: evr.status === 0 && /PLUGIN EVALUATION ACCEPT/.test(evr.out),
    },
    honest_scope: "Execution host runs in its own container (separate filesystem/network/UID and its own signing key) on the same host kernel — admin-domain separation, not a separate physical machine.",
  };
  mkdirSync(join(HERE, "evidence", "execution-host-domain"), { recursive: true });
  writeFileSync(join(HERE, "evidence", "execution-host-domain", "result.json"), JSON.stringify(result, null, 2));
  console.log(`\n${pass} passed, ${fail} failed`);
  console.log("  result artifact: evidence/execution-host-domain/result.json");
} finally {
  docker(["rm", "-f", EXEC_NAME]);
}
process.exit(fail ? 1 : 0);
