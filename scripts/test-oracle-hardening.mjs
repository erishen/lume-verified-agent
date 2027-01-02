#!/usr/bin/env node
/**
 * test-oracle-hardening.mjs — 签名预言机低成本加固（不买云 KMS）端到端验证。
 *
 * 目标：私钥文件即使被拷走/备份/快照也不可直接使用；远端调用需要令牌；非回环绑定被强制要求认证。
 * 链路：keygen --encrypt（口令加密 PKCS#8）→ signing-oracle-server --key（口令来自 env / fd / TTY）
 *        → POST /sign（Bearer 令牌）→ evidence.attestation → verify-attestation --pub。
 *
 * 覆盖：
 *   H1 口令加密私钥：文件头 ENCRYPTED PRIVATE KEY、无明文私钥、chmod 600、公钥与私钥匹配
 *   H2 加密私钥 + 口令 env 启动：签名 → verify OK；篡改 → BROKEN
 *   H3 缺口令 / 错口令 → 启动失败（exit 2，明确报错）
 *   H4 口令不进 argv、不写入 evidence、不落盘
 *   H5 令牌：无令牌 / 错令牌 → 401；正确令牌 → 签名 OK
 *   H6 非回环绑定无令牌 → 拒绝启动；带令牌 → 可启动
 *   H7 私钥文件组/其他可读（644）→ 拒绝启动；--allow-insecure-key-perms 可覆盖
 *   H8 明文私钥路径向后兼容
 *   H9 本地进程版 signing-oracle.mjs 支持加密私钥（env 与 --passphrase-fd 0）
 *   H10 --encrypt 未提供口令 → 失败且不写文件
 *
 * 用法: node scripts/test-oracle-hardening.mjs
 */
import { spawn, spawnSync } from "node:child_process";
import { createPrivateKey, createPublicKey } from "node:crypto";
import { readFileSync, writeFileSync, existsSync, mkdirSync, chmodSync, statSync, rmSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

const HERE = resolve(dirname(new URL(import.meta.url).pathname), "..");
const BUILD = join(HERE, "build");
mkdirSync(BUILD, { recursive: true });

let pass = 0, fail = 0;
const assert = (name, cond, detail = "") => {
  if (cond) { pass++; console.log(`  ✓ ${name}`); }
  else { fail++; console.log(`  ✗ ${name} ${detail}`); }
};
const sleep = (ms) => new Promise(r => setTimeout(r, ms));
async function waitUrl(url, tries = 60) {
  for (let i = 0; i < tries; i++) {
    try { const r = await fetch(url); if (r.ok) return true; } catch { /* retry */ }
    await sleep(100);
  }
  return false;
}
const procs = [];
function startNode(args, env = {}) {
  const p = spawn("node", args, { cwd: HERE, env: { ...process.env, ...env }, stdio: ["ignore", "pipe", "pipe"] });
  p._out = "";
  p.stdout.on("data", d => { p._out += d.toString(); });
  p.stderr.on("data", d => { p._out += d.toString(); });
  procs.push(p);
  return p;
}
const run = (args, opts = {}) => spawnSync("node", args, { encoding: "utf8", cwd: HERE, env: { ...process.env, ...(opts.env || {}) }, input: opts.input });
const runAsync = (args, env = {}) => new Promise((resolveRun) => {
  const p = spawn("node", args, { cwd: HERE, env: { ...process.env, ...env }, stdio: ["ignore", "pipe", "pipe"] });
  let out = "", err = "";
  p.stdout.on("data", d => { out += d.toString(); });
  p.stderr.on("data", d => { err += d.toString(); });
  p.on("close", (code) => resolveRun({ status: code, stdout: out, stderr: err }));
});

const PASS = "correct-horse-battery-staple-9f3a";
const KEY_ENC = join(BUILD, "hard-attest.key");
const PUB_ENC = join(BUILD, "hard-attest.pub");
const EVIDENCE = join(BUILD, "hard-evidence.json");
const OUT = join(BUILD, "hard-signed.json");
rmSync(KEY_ENC, { force: true }); rmSync(PUB_ENC, { force: true }); rmSync(OUT, { force: true });
writeFileSync(EVIDENCE, JSON.stringify({ agent: { agent_id: "hardening-test", stack: "hardening/1" }, output: { stdout: ["ok"] }, chain: { gate_verdict: "pass" } }, null, 2));

// ── H1：口令加密私钥 ──
const kg = run(["attestation/keygen.mjs", "-k", KEY_ENC, "-p", PUB_ENC, "--encrypt"], { env: { LUME_KEY_PASSPHRASE: PASS } });
assert("H1 keygen --encrypt succeeds", kg.status === 0, kg.stderr || kg.stdout);
const keyText = readFileSync(KEY_ENC, "utf8");
assert("H1 key file is ENCRYPTED PRIVATE KEY (PKCS#8)", keyText.includes("-----BEGIN ENCRYPTED PRIVATE KEY-----"), keyText.slice(0, 80));
assert("H1 key file contains no plaintext private key block", !/-----BEGIN PRIVATE KEY-----/.test(keyText));
assert("H1 key file mode is 600", (statSync(KEY_ENC).mode & 0o777) === 0o600);
assert("H1 key file does not contain the passphrase", !keyText.includes(PASS));
const derivedPub = createPublicKey(createPrivateKey({ key: keyText, passphrase: PASS })).export({ type: "spki", format: "pem" });
assert("H1 pub file matches the encrypted private key", derivedPub.trim() === readFileSync(PUB_ENC, "utf8").trim());
let wrongPassThrew = false;
try { createPrivateKey({ key: keyText, passphrase: "wrong-pass" }); } catch { wrongPassThrew = true; }
assert("H1 wrong passphrase cannot decrypt the key file", wrongPassThrew);

// ── H2/H4：加密私钥 + 口令 env → 服务端签名 → 外部公钥验签 ──
const P1 = 18770, P2 = 18771;
try {
  const srv = startNode(["attestation/signing-oracle-server.mjs", "--key", KEY_ENC, "--pub", PUB_ENC, "--port", String(P1)], { LUME_ORACLE_PASSPHRASE: PASS });
  assert("H2 oracle starts with encrypted key + passphrase from env", await waitUrl(`http://127.0.0.1:${P1}/pubkey`), srv._out.slice(-300));
  assert("H4 passphrase is not passed on argv", !srv.spawnargs.includes(PASS));
  const oc = await runAsync(["attestation/oracle-client.mjs", "sign", EVIDENCE, "--url", `http://127.0.0.1:${P1}`, "-o", OUT]);
  assert("H2 oracle-client signs evidence", oc.status === 0, oc.stderr || oc.stdout);
  const signed = JSON.parse(readFileSync(OUT, "utf8"));
  assert("H2 attestation present (signer=remote-signing-oracle)", signed.attestation?.signer === "remote-signing-oracle" && Boolean(signed.attestation?.signature));
  assert("H4 signed evidence does not leak the passphrase", !JSON.stringify(signed).includes(PASS));
  let v = run(["attestation/verify-attestation.mjs", "verify", OUT, "--pub", PUB_ENC]);
  assert("H2 verify-attestation ACCEPT (ed25519, external pub)", v.status === 0 && /ATTESTATION OK/.test(v.stdout), v.stdout + v.stderr);
  const tam = JSON.parse(readFileSync(OUT, "utf8")); tam.output.stdout = ["tampered"];
  const tamFile = join(BUILD, "hard-signed-tampered.json");
  writeFileSync(tamFile, JSON.stringify(tam, null, 2));
  v = run(["attestation/verify-attestation.mjs", "verify", tamFile, "--pub", PUB_ENC]);
  assert("H2 tampered evidence → BROKEN", v.status === 2 && /BROKEN/.test(v.stdout), v.stdout);

  // ── H3：缺口令 / 错口令 ──
  const noPass = run(["attestation/signing-oracle-server.mjs", "--key", KEY_ENC, "--pub", PUB_ENC, "--port", String(P2)], { env: { LUME_ORACLE_PASSPHRASE: "" } });
  assert("H3 server without passphrase exits 2 with clear message", noPass.status === 2 && /passphrase-encrypted/.test(noPass.stderr), noPass.stderr);
  const wrongPass = run(["attestation/signing-oracle-server.mjs", "--key", KEY_ENC, "--pub", PUB_ENC, "--port", String(P2)], { env: { LUME_ORACLE_PASSPHRASE: "wrong-pass" } });
  assert("H3 server with wrong passphrase exits 2 with clear message", wrongPass.status === 2 && /wrong passphrase/.test(wrongPass.stderr), wrongPass.stderr);
  srv.kill();
} catch (e) {
  assert("H2-H4 unexpected error", false, String(e.stack || e));
}

// ── H5：令牌 ──
try {
  const TOK = "oracle-bearer-token-7c1e";
  const srv = startNode(["attestation/signing-oracle-server.mjs", "--key", KEY_ENC, "--pub", PUB_ENC, "--port", String(P1), "--token", TOK], { LUME_ORACLE_PASSPHRASE: PASS });
  assert("H5 token-protected oracle ready", await waitUrl(`http://127.0.0.1:${P1}/pubkey`), srv._out.slice(-300));
  const noTok = await runAsync(["attestation/oracle-client.mjs", "sign", EVIDENCE, "--url", `http://127.0.0.1:${P1}`, "-o", OUT]);
  assert("H5 /sign without token → 401 (client fails)", noTok.status === 2 && /401/.test(noTok.stderr), noTok.stderr);
  const badTok = await runAsync(["attestation/oracle-client.mjs", "sign", EVIDENCE, "--url", `http://127.0.0.1:${P1}`, "--token", "nope", "-o", OUT]);
  assert("H5 /sign with wrong token → 401", badTok.status === 2 && /401/.test(badTok.stderr), badTok.stderr);
  const okTok = await runAsync(["attestation/oracle-client.mjs", "sign", EVIDENCE, "--url", `http://127.0.0.1:${P1}`, "--token", TOK, "-o", OUT]);
  assert("H5 /sign with correct bearer token succeeds", okTok.status === 0, okTok.stderr || okTok.stdout);
  const okTokEnv = await runAsync(["attestation/oracle-client.mjs", "sign", EVIDENCE, "--url", `http://127.0.0.1:${P1}`, "-o", OUT], { LUME_ORACLE_TOKEN: TOK });
  assert("H5 token via LUME_ORACLE_TOKEN env also works", okTokEnv.status === 0, okTokEnv.stderr || okTokEnv.stdout);
  const v = run(["attestation/verify-attestation.mjs", "verify", OUT, "--pub", PUB_ENC]);
  assert("H5 token-signed evidence verifies OK", v.status === 0 && /ATTESTATION OK/.test(v.stdout), v.stdout);
  srv.kill();
} catch (e) {
  assert("H5 unexpected error", false, String(e.stack || e));
}

// ── H6：非回环绑定 ──
{
  const noTok = run(["attestation/signing-oracle-server.mjs", "--key", KEY_ENC, "--pub", PUB_ENC, "--port", String(P2), "--host", "0.0.0.0"], { env: { LUME_ORACLE_PASSPHRASE: PASS } });
  assert("H6 non-loopback bind without token is refused", noTok.status === 2 && /refusing to bind non-loopback/.test(noTok.stderr), noTok.stderr);
  const srv = startNode(["attestation/signing-oracle-server.mjs", "--key", KEY_ENC, "--pub", PUB_ENC, "--port", String(P2), "--host", "0.0.0.0", "--token", "t0k"], { LUME_ORACLE_PASSPHRASE: PASS });
  assert("H6 non-loopback bind with token starts", await waitUrl(`http://127.0.0.1:${P2}/pubkey`), srv._out.slice(-300));
  srv.kill();
}

// ── H7：私钥文件权限 ──
{
  const KEY_644 = join(BUILD, "hard-attest-644.key");
  writeFileSync(KEY_644, keyText); chmodSync(KEY_644, 0o644);
  const bad = run(["attestation/signing-oracle-server.mjs", "--key", KEY_644, "--pub", PUB_ENC, "--port", String(P2)], { env: { LUME_ORACLE_PASSPHRASE: PASS } });
  assert("H7 key file readable by group/others (644) is refused", bad.status === 2 && /accessible by group\/others/.test(bad.stderr), bad.stderr);
  const srv = startNode(["attestation/signing-oracle-server.mjs", "--key", KEY_644, "--pub", PUB_ENC, "--port", String(P2), "--allow-insecure-key-perms"], { LUME_ORACLE_PASSPHRASE: PASS });
  assert("H7 --allow-insecure-key-perms overrides the check", await waitUrl(`http://127.0.0.1:${P2}/pubkey`), srv._out.slice(-300));
  srv.kill();
  rmSync(KEY_644, { force: true });
}

// ── H8：明文私钥向后兼容 ──
{
  const KEY_PLAIN = join(BUILD, "hard-attest-plain.key");
  const PUB_PLAIN = join(BUILD, "hard-attest-plain.pub");
  const kg2 = run(["attestation/keygen.mjs", "-k", KEY_PLAIN, "-p", PUB_PLAIN]);
  assert("H8 plaintext keygen still works", kg2.status === 0, kg2.stderr);
  const srv = startNode(["attestation/signing-oracle-server.mjs", "--key", KEY_PLAIN, "--pub", PUB_PLAIN, "--port", String(P2)]);
  assert("H8 plaintext oracle starts without passphrase", await waitUrl(`http://127.0.0.1:${P2}/pubkey`), srv._out.slice(-300));
  const oc = await runAsync(["attestation/oracle-client.mjs", "sign", EVIDENCE, "--url", `http://127.0.0.1:${P2}`, "-o", OUT]);
  const v = run(["attestation/verify-attestation.mjs", "verify", OUT, "--pub", PUB_PLAIN]);
  assert("H8 plaintext path signs and verifies OK", oc.status === 0 && v.status === 0 && /ATTESTATION OK/.test(v.stdout), (oc.stderr || "") + v.stdout);
  srv.kill();
}

// ── H9：本地进程版 signing-oracle.mjs 支持加密私钥 ──
{
  const out9 = join(BUILD, "hard-local-signed.json");
  const r1 = run(["attestation/signing-oracle.mjs", "sign", EVIDENCE, "--key", KEY_ENC, "--pub", PUB_ENC, "-o", out9], { env: { LUME_ORACLE_PASSPHRASE: PASS } });
  let v = run(["attestation/verify-attestation.mjs", "verify", out9, "--pub", PUB_ENC]);
  assert("H9 local oracle signs with encrypted key (passphrase env)", r1.status === 0 && v.status === 0 && /ATTESTATION OK/.test(v.stdout), (r1.stderr || "") + v.stdout);
  const out9b = join(BUILD, "hard-local-signed-fd.json");
  const r2 = run(["attestation/signing-oracle.mjs", "sign", EVIDENCE, "--key", KEY_ENC, "--pub", PUB_ENC, "-o", out9b, "--passphrase-fd", "0"], { input: PASS + "\n", env: { LUME_ORACLE_PASSPHRASE: "" } });
  v = run(["attestation/verify-attestation.mjs", "verify", out9b, "--pub", PUB_ENC]);
  assert("H9 local oracle signs with passphrase from fd 0", r2.status === 0 && v.status === 0 && /ATTESTATION OK/.test(v.stdout), (r2.stderr || "") + v.stdout);
  const r3 = run(["attestation/signing-oracle.mjs", "sign", EVIDENCE, "--key", KEY_ENC, "--pub", PUB_ENC, "-o", out9b], { env: { LUME_ORACLE_PASSPHRASE: "" } });
  assert("H9 local oracle without passphrase exits 2", r3.status === 2 && /passphrase-encrypted/.test(r3.stderr), r3.stderr);
}

// ── H10：--encrypt 缺口令 ──
{
  const KEY_NONE = join(BUILD, "hard-attest-nopass.key");
  const r = run(["attestation/keygen.mjs", "-k", KEY_NONE, "-p", KEY_NONE + ".pub", "--encrypt"], { env: { LUME_KEY_PASSPHRASE: "" } });
  assert("H10 keygen --encrypt without passphrase fails and writes no key", r.status === 2 && !existsSync(KEY_NONE), r.stderr);
}

for (const p of procs) { try { p.kill(); } catch { /* already gone */ } }
await sleep(100);

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
