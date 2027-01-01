#!/usr/bin/env node
/**
 * test-exec-key-rotation.mjs — 执行宿主密钥轮换 / 撤销（带外 keyring 信任根）。
 *
 * 把密钥轮换/撤销机制扩展到执行宿主签名密钥：
 *   验证侧不再只持单个 `--pub` 文件，而是查**带外 keyring**（`--keyring store/exec-keys.json`）：
 *   receipt.key_id 必须 status=active（rotated / revoked → RECEIPT BROKEN）。
 *
 * 断言：
 *   K1 keyring init（prefix=exec-host-key，name=exec-host）→ exec-host-key-1 active
 *   K2 网关用 key-1 签回执 → verify-receipt --keyring → RECEIPT OK
 *   K3 keyring rotate → key-1 rotated / key-2 active
 *   K4 旧回执（key-1）→ RECEIPT BROKEN（rotated 密钥不再受信）
 *   K5 网关用新 key-2 签回执 → verify-receipt --keyring → RECEIPT OK
 *   K6 keyring revoke exec-host-key-2 → RECEIPT BROKEN（撤销后拒绝）
 *   K7 未知 key_id（不在 keyring）→ RECEIPT BROKEN
 *   K8 --pub 直接公钥模式仍可用（向后兼容）
 *
 * 用法: node scripts/test-exec-key-rotation.mjs
 */
import { spawn, spawnSync } from "node:child_process";
import { createInterface } from "node:readline";
import { readFileSync, writeFileSync, existsSync, mkdirSync, rmSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

const HERE = resolve(dirname(new URL(import.meta.url).pathname), "..");
const WORK = join(HERE, "build", "exec-key-rotation");
const RING = join(WORK, "exec-keys.json");
const KEYDIR = join(WORK, "keys");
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

// ── K1: keyring init（执行宿主密钥命名空间）──
const k1 = run("node", ["trustroot/keyring.mjs", "init", "--file", RING, "--keydir", KEYDIR, "--prefix", "exec-host-key", "--name", "exec-host"]);
assert("K1 keyring initialized (exec-host-key-1 active)", k1.status === 0 && /exec-host-key-1 \(active\)/.test(k1.out), k1.out.trim());
const ring1 = JSON.parse(readFileSync(RING, "utf8"));
assert("K1 keyring entry active with public_key", ring1.keys["exec-host-key-1"]?.status === "active" && Boolean(ring1.keys["exec-host-key-1"]?.public_key));

// ── 跑一次闭环（read_data → generate_program → machine_verify → execute），回执由网关签名 ──
async function runLoop(label) {
  const sessionFile = join(WORK, `session-${label}.jsonl`);
  const evFile = join(WORK, `evidence-${label}.json`);
  const programFile = join(WORK, "program.json");
  const dataFile = join(WORK, "data.json");
  const keyFile = join(KEYDIR, "exec-host.key");
  const pubFile = join(KEYDIR, "exec-host.pub");
  // 当前 active 的 key_id 由 keyring 决定
  const ring = JSON.parse(readFileSync(RING, "utf8"));
  const activeId = Object.entries(ring.keys).filter(([, v]) => v.status === "active").pop()?.[0] || "exec-host-key-1";
  const gw = spawn("node", [join(HERE, "gateway", "mcp-tool-gateway.mjs"),
    "--session", sessionFile, "--evidence", evFile,
    "--program", programFile, "--verified-program", programFile, "--data", dataFile,
    "--exec-key", keyFile, "--exec-pub", pubFile, "--exec-key-id", activeId,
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
    await rpc("initialize", { protocolVersion: "2025-03-26", clientInfo: { name: "opencode", version: "1.0", instanceId: "exec-key-rotation" }, capabilities: {} });
    notify("notifications/initialized");
    await rpc("tools/list");
    ok(await call("read_data", { input: { source: "data/raw/inventory.csv" } }));
    ok(await call("generate_program", { input: { program: { op: "describe", label: "exec-key-rotation", data: [30, 40, 25, 15] } } }));
    const v = ok(await call("machine_verify", { input: {} }));
    if (v.verdict !== "pass") throw new Error("verify did not pass");
    const ex = ok(await call("execute", { input: {} }));
    if (!/mean = 27\.5/.test(String(ex.stdout || ""))) throw new Error("execute did not produce mean=27.5");
  } finally {
    gw.stdin.end();
  }
  await new Promise(res => gw.on("close", res));
  if (!existsSync(evFile)) throw new Error(`no evidence: ${gwErr}`);
  const ev = JSON.parse(readFileSync(evFile, "utf8"));
  return { evFile, ev, keyId: ev.execution?.receipt?.key_id };
}

const loop1 = await runLoop("k1");
assert("K2 gateway signs receipt with exec-host-key-1", loop1.keyId === "exec-host-key-1", JSON.stringify(loop1.keyId));
const v1 = run("node", ["attestation/verify-receipt.mjs", "verify", loop1.evFile, "--keyring", RING]);
assert("K2 verify-receipt --keyring → RECEIPT OK (active key-1)", v1.status === 0 && /RECEIPT OK/.test(v1.out), v1.out.trim());

// ── K3: rotate → key-1 rotated, key-2 active ──
const rot = run("node", ["trustroot/keyring.mjs", "rotate", "--file", RING, "--keydir", KEYDIR, "--prefix", "exec-host-key", "--name", "exec-host"]);
assert("K3 keyring rotate → key-2 active, key-1 rotated", rot.status === 0 && /exec-host-key-2 \(active\)/.test(rot.out) && /exec-host-key-1 now rotated/.test(rot.out), rot.out.trim());
const ring2 = JSON.parse(readFileSync(RING, "utf8"));
assert("K3 keyring status: key-1 rotated, key-2 active", ring2.keys["exec-host-key-1"]?.status === "rotated" && ring2.keys["exec-host-key-2"]?.status === "active");

// ── K4: 旧回执（key-1）在 keyring 下 → BROKEN（rotated 密钥不再受信）──
const v2 = run("node", ["attestation/verify-receipt.mjs", "verify", loop1.evFile, "--keyring", RING]);
assert("K4 old receipt (key-1, rotated) → RECEIPT BROKEN", v2.status === 2 && /RECEIPT BROKEN/.test(v2.out) && /rotated/.test(v2.out), v2.out.trim());

// ── K5: 新回执（key-2）→ OK ──
const loop2 = await runLoop("k2");
assert("K5 gateway signs receipt with exec-host-key-2", loop2.keyId === "exec-host-key-2", JSON.stringify(loop2.keyId));
const v3 = run("node", ["attestation/verify-receipt.mjs", "verify", loop2.evFile, "--keyring", RING]);
assert("K5 verify-receipt --keyring → RECEIPT OK (active key-2)", v3.status === 0 && /RECEIPT OK/.test(v3.out), v3.out.trim());

// ── K6: revoke key-2 → BROKEN ──
const rv = run("node", ["trustroot/keyring.mjs", "revoke", "exec-host-key-2", "--file", RING]);
assert("K6 keyring revoke key-2", rv.status === 0 && /revoked/.test(rv.out), rv.out.trim());
const v4 = run("node", ["attestation/verify-receipt.mjs", "verify", loop2.evFile, "--keyring", RING]);
assert("K6 revoked key receipt → RECEIPT BROKEN", v4.status === 2 && /RECEIPT BROKEN/.test(v4.out) && /revoked/.test(v4.out), v4.out.trim());

// ── K7: 未知 key_id（不在 keyring）→ BROKEN ──
const tam = JSON.parse(readFileSync(loop2.evFile, "utf8"));
tam.execution.receipt.key_id = "exec-host-key-99";
const tamFile = join(WORK, "evidence-unknown-key.json");
writeFileSync(tamFile, JSON.stringify(tam, null, 2));
const v5 = run("node", ["attestation/verify-receipt.mjs", "verify", tamFile, "--keyring", RING]);
assert("K7 unknown key_id → RECEIPT BROKEN", v5.status === 2 && /RECEIPT BROKEN/.test(v5.out) && /unknown receipt key_id/.test(v5.out), v5.out.trim());

// ── K8: --pub 直接公钥模式仍可用（向后兼容）──
const v6 = run("node", ["attestation/verify-receipt.mjs", "verify", loop2.evFile, "--pub", join(KEYDIR, "exec-host.pub")]);
assert("K8 verify-receipt --pub still works (backward compatible)", v6.status === 0 && /RECEIPT OK/.test(v6.out), v6.out.trim());

const result = {
  schema: "lume-exec-key-rotation/1",
  ran_at: new Date().toISOString(),
  keyring: "store-style exec-keys.json (prefix exec-host-key, active/rotated/revoked)",
  checks: {
    init_active: k1.status === 0,
    verify_ok_key1: v1.status === 0,
    rotate_key1_to_key2: rot.status === 0 && ring2.keys["exec-host-key-1"]?.status === "rotated",
    old_receipt_rejected: v2.status === 2,
    verify_ok_key2: v3.status === 0,
    revoked_rejected: v4.status === 2,
    unknown_key_rejected: v5.status === 2,
    pub_mode_compatible: v6.status === 0,
  },
  honest_scope: "Execution-host key rotation/revocation via an out-of-band keyring file; same keyring mechanism as attestation keys, separate key namespace (exec-host-key-*). Rotation is local to the same host — cross-machine distribution of the keyring remains a later step.",
};
mkdirSync(join(HERE, "evidence", "exec-key-rotation"), { recursive: true });
writeFileSync(join(HERE, "evidence", "exec-key-rotation", "result.json"), JSON.stringify(result, null, 2));
console.log(`\n${pass} passed, ${fail} failed`);
console.log("  result artifact: evidence/exec-key-rotation/result.json");
process.exit(fail ? 1 : 0);
