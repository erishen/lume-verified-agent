#!/usr/bin/env node
/**
 * test-kms-signing.mjs — 云 KMS 托管签名私钥（L2a 加固）端到端验证。
 *
 * 目标：签名私钥不再落在任何主机文件里——由云 KMS（腾讯云 / 阿里云）持有并只输出签名。
 * 链路：evidence → 签名预言机（--kms-url，无密钥文件）→ kms-proxy（云 KMS 适配器）
 *        → KMS 签名 → evidence.attestation → 第三方 verify-attestation --pub（ECDSA P-256）。
 *
 * 覆盖：
 *   K1 mock KMS（EC P-256）：预言机不持私钥，签名 → verify OK；篡改证据 / 错误公钥 → BROKEN
 *   K2 mock KMS（Ed25519）：向后兼容 Ed25519 签名路径 → verify OK
 *   K3 腾讯云 KMS 适配器（TC3-HMAC-SHA256）：mock 端点独立校验请求签名 + DIGEST 签名 → verify OK
 *   K4 阿里云 KMS 适配器（ACS3-HMAC-SHA256）：mock 端点独立校验请求签名 + DIGEST 签名 → verify OK
 *   K5 审计字段：attestation.algo / signer / key_id / key_source；KMS 侧私钥未出现在预言机进程
 *
 * 诚实口径：K3/K4 用**本地 mock 端点**按公开协议独立校验请求签名（TC3/ACS3）与签名流程；
 * 未用真实云凭据调用生产 KMS（无凭据环境），真实云端验证见 docs/kms-signing.md。
 *
 * 用法: node scripts/test-kms-signing.mjs
 */
import { spawn, spawnSync } from "node:child_process";
import { createServer } from "node:http";
import { generateKeyPairSync, createHash, createHmac, sign as cryptoSign } from "node:crypto";
import { readFileSync, writeFileSync, existsSync, mkdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

const HERE = resolve(dirname(new URL(import.meta.url).pathname), "..");
const sha256hex = (s) => createHash("sha256").update(s).digest("hex");
const sha256buf = (s) => createHash("sha256").update(s).digest();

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
  p._err = "";
  p.stderr.on("data", d => { p._err += d.toString(); });
  p.stdout.on("data", d => { p._err += d.toString(); });
  procs.push(p);
  return p;
}
const run = (cmd, args, env = {}) => spawnSync(cmd, args, { encoding: "utf8", cwd: HERE, env: { ...process.env, ...env } });
// 异步执行（不能 spawnSync：mock KMS HTTP 服务器在本进程里，阻塞事件循环会让请求无法被应答）
const runAsync = (cmd, args, env = {}) => new Promise((resolveRun) => {
  const p = spawn(cmd, args, { cwd: HERE, env: { ...process.env, ...env }, stdio: ["ignore", "pipe", "pipe"] });
  let out = "", err = "";
  p.stdout.on("data", d => { out += d.toString(); });
  p.stderr.on("data", d => { err += d.toString(); });
  p.on("close", (code) => resolveRun({ status: code, stdout: out, stderr: err }));
});

// ── 准备：两套密钥（EC P-256 / Ed25519）+ 固定 evidence ──
mkdirSync(join(HERE, "build"), { recursive: true });
const ec = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const ed = generateKeyPairSync("ed25519");
writeFileSync(join(HERE, "build", "kms-mock.key"), ec.privateKey.export({ type: "pkcs8", format: "pem" }));
writeFileSync(join(HERE, "build", "kms-mock.pub"), ec.publicKey.export({ type: "spki", format: "pem" }));
writeFileSync(join(HERE, "build", "kms-ed.key"), ed.privateKey.export({ type: "pkcs8", format: "pem" }));
writeFileSync(join(HERE, "build", "kms-ed.pub"), ed.publicKey.export({ type: "spki", format: "pem" }));
const ecPubPem = ec.publicKey.export({ type: "spki", format: "pem" });
const ecPrivPem = ec.privateKey.export({ type: "pkcs8", format: "pem" });

const evidenceObj = { agent: { agent_id: "kms-test-agent", stack: "kms-test/1" }, output: { stdout: ["ok"] }, chain: { gate_verdict: "pass" } };
const payloadCanon = (() => {
  // 与 attestation/lib.mjs attestationPayload 一致的 canonical（固定 evidence 用于预计算签名）
  const sort = (o) => {
    if (o === null || typeof o !== "object") return o;
    if (Array.isArray(o)) return o.map(sort);
    return Object.keys(o).sort().reduce((a, k) => (a[k] = sort(o[k]), a), {});
  };
  return JSON.stringify(sort(evidenceObj));
})();
const precomputedSig = cryptoSign("sha256", Buffer.from(payloadCanon, "utf8"), ec.privateKey).toString("hex");
const digestB64 = Buffer.from(sha256buf(payloadCanon)).toString("base64");
const evidenceFile = join(HERE, "build", "kms-evidence.json");
writeFileSync(evidenceFile, JSON.stringify(evidenceObj, null, 2));

// ── K1/K2：mock KMS（本地密钥只在 KMS 进程内）──
try {
  const kms1 = startNode(["attestation/kms-proxy.mjs", "--provider", "mock", "--key", "build/kms-mock.key", "--port", "18740"]);
  assert("K1 kms-proxy (mock EC P-256) ready", await waitUrl("http://127.0.0.1:18740/pubkey"));
  const oracle1 = startNode(["attestation/signing-oracle-server.mjs", "--kms-url", "http://127.0.0.1:18740", "--port", "18741"]);
  assert("K1 signing oracle (--kms-url, no key file) ready", await waitUrl("http://127.0.0.1:18741/pubkey"), oracle1._err.slice(-500));
  assert("K1 oracle never receives a key file argument", !oracle1.spawnargs.includes("--key"));
  const info = await (await fetch("http://127.0.0.1:18740/info")).json();
  assert("K1 KMS info reports ecdsa-p256 + key_source", info.algo === "ecdsa-p256" && /mock/.test(info.key_source || ""), JSON.stringify(info));

  const out1 = join(HERE, "build", "kms-signed-1.json");
  const oc = await runAsync("node", ["attestation/oracle-client.mjs", "sign", evidenceFile, "--url", "http://127.0.0.1:18741", "-o", out1]);
  assert("K1 oracle-client signs evidence via oracle → KMS", oc.status === 0, oc.stderr || oc.stdout);
  const signed1 = JSON.parse(readFileSync(out1, "utf8"));
  assert("K1 attestation records KMS signer + algo + key_source",
    signed1.attestation?.algo === "ecdsa-p256-signing-oracle" && signed1.attestation?.signer === "remote-signing-oracle+kms" &&
    signed1.attestation?.key_id === "mock-kms-key-1" && /mock/.test(signed1.attestation?.key_source || ""),
    JSON.stringify(signed1.attestation || {}).slice(0, 200));
  let v = run("node", ["attestation/verify-attestation.mjs", "verify", out1, "--pub", "build/kms-mock.pub"]);
  assert("K1 verify-attestation ACCEPT (ECDSA P-256, external pub)", v.status === 0 && /ATTESTATION OK/.test(v.stdout) && /ecdsa-p256/.test(v.stdout), v.stdout + v.stderr);

  const tampered = JSON.parse(readFileSync(out1, "utf8"));
  tampered.output.stdout = ["tampered"];
  const tamFile = join(HERE, "build", "kms-signed-1-tampered.json");
  writeFileSync(tamFile, JSON.stringify(tampered, null, 2));
  v = run("node", ["attestation/verify-attestation.mjs", "verify", tamFile, "--pub", "build/kms-mock.pub"]);
  assert("K1 tampered evidence → ATTESTATION BROKEN", v.status === 2 && /BROKEN/.test(v.stdout), v.stdout);
  v = run("node", ["attestation/verify-attestation.mjs", "verify", out1, "--pub", "build/kms-ed.pub"]);
  assert("K1 wrong public key → ATTESTATION BROKEN", v.status === 2 && /BROKEN/.test(v.stdout), v.stdout);

  // K2：Ed25519 mock KMS（向后兼容）
  const kms2 = startNode(["attestation/kms-proxy.mjs", "--provider", "mock", "--key", "build/kms-ed.key", "--port", "18742"]);
  assert("K2 kms-proxy (mock Ed25519) ready", await waitUrl("http://127.0.0.1:18742/pubkey"));
  const oracle2 = startNode(["attestation/signing-oracle-server.mjs", "--kms-url", "http://127.0.0.1:18742", "--port", "18743"]);
  assert("K2 oracle ready", await waitUrl("http://127.0.0.1:18743/pubkey"));
  const out2 = join(HERE, "build", "kms-signed-2.json");
  await runAsync("node", ["attestation/oracle-client.mjs", "sign", evidenceFile, "--url", "http://127.0.0.1:18743", "-o", out2]);
  v = run("node", ["attestation/verify-attestation.mjs", "verify", out2, "--pub", "build/kms-ed.pub"]);
  assert("K2 Ed25519 KMS path verifies OK", v.status === 0 && /ATTESTATION OK/.test(v.stdout) && /ed25519/.test(v.stdout), v.stdout);
  kms1.kill(); oracle1.kill(); kms2.kill(); oracle2.kill();
} catch (e) {
  assert("K1/K2 unexpected error", false, String(e.stack || e));
}

// ── K3：腾讯云 KMS 适配器（TC3-HMAC-SHA256），本地 mock 端点独立校验请求签名 ──
const TC_ID = "AKIDtestkms0001", TC_KEY = "testSecretKeyForTc3", TC_REGION = "ap-guangzhou", TC_KMS_KEY = "kms-key-tencent-test";
function verifyTc3(req, body) {
  const auth = req.headers["authorization"] || "";
  const m = auth.match(/^TC3-HMAC-SHA256 Credential=([^/]+)\/([^,]+), SignedHeaders=([^,]+), Signature=([0-9a-f]{64})$/);
  if (!m || m[1] !== TC_ID) return false;
  const [, , scope, signedHeaders, sig] = m;
  const ts = req.headers["x-tc-timestamp"];
  const date = new Date(Number(ts) * 1000).toISOString().slice(0, 10);
  if (scope !== `${date}/kms/tc3_request`) return false;
  if (signedHeaders !== "content-type;host;x-tc-action") return false;
  const canonicalHeaders = `content-type:${req.headers["content-type"]}\nhost:${req.headers["host"]}\nx-tc-action:${String(req.headers["x-tc-action"]).toLowerCase()}\n`;
  const canonicalRequest = ["POST", "/", "", canonicalHeaders, signedHeaders, sha256hex(body)].join("\n");
  const stringToSign = ["TC3-HMAC-SHA256", String(ts), scope, sha256hex(canonicalRequest)].join("\n");
  const hmac = (k, d) => createHmac("sha256", k).update(d).digest();
  const kSigning = hmac(hmac(hmac("TC3" + TC_KEY, date), "kms"), "tc3_request");
  return createHmac("sha256", kSigning).update(stringToSign).digest("hex") === sig;
}
let tcLog = [];
const tcMock = createServer((req, res) => {
  let body = "";
  req.on("data", c => { body += c; });
  req.on("end", () => {
    const okSig = verifyTc3(req, body);
    const action = req.headers["x-tc-action"];
    const parsed = JSON.parse(body || "{}");
    tcLog.push({ action, okSig, body: parsed });
    const reply = (obj) => { res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify({ Response: { RequestId: "req-1", ...obj } })); };
    if (!okSig) { reply({ Error: { Code: "AuthFailure.SignatureFailure", Message: "TC3 signature invalid" } }); return; }
    if (action === "GetPublicKey") { reply({ PublicKey: ecPubPem }); return; }
    if (action === "SignByAsymmetricKey") {
      if (parsed.Algorithm !== "ECC_P256_R1" || parsed.MessageType !== "DIGEST" || parsed.Message !== digestB64)
        { reply({ Error: { Code: "InvalidParameter", Message: "unexpected sign request" } }); return; }
      reply({ Signature: Buffer.from(precomputedSig, "hex").toString("base64") });
      return;
    }
    reply({ Error: { Code: "UnsupportedAction", Message: String(action) } });
  });
});
try {
  await new Promise(r => tcMock.listen(18744, "127.0.0.1", r));
  const kms3 = startNode(["attestation/kms-proxy.mjs", "--provider", "tencent", "--key-id", TC_KMS_KEY, "--region", TC_REGION,
    "--algo", "ECC_P256_R1", "--endpoint", "http://127.0.0.1:18744", "--port", "18745"],
    { TENCENTCLOUD_SECRET_ID: TC_ID, TENCENTCLOUD_SECRET_KEY: TC_KEY });
  assert("K3 tencent kms-proxy ready (mock endpoint)", await waitUrl("http://127.0.0.1:18745/pubkey"));
  const oracle3 = startNode(["attestation/signing-oracle-server.mjs", "--kms-url", "http://127.0.0.1:18745", "--port", "18746"]);
  assert("K3 oracle ready", await waitUrl("http://127.0.0.1:18746/pubkey"));
  const out3 = join(HERE, "build", "kms-signed-3.json");
  const r3 = await runAsync("node", ["attestation/oracle-client.mjs", "sign", evidenceFile, "--url", "http://127.0.0.1:18746", "-o", out3]);
  assert("K3 sign via oracle → tencent adapter → mock KMS", r3.status === 0, r3.stderr || r3.stdout);
  const s3 = JSON.parse(readFileSync(out3, "utf8"));
  assert("K3 mock KMS verified TC3 request signature on every call",
    tcLog.length === 2 && tcLog.every(x => x.okSig) && tcLog.map(x => x.action).join(",") === "GetPublicKey,SignByAsymmetricKey",
    JSON.stringify(tcLog.map(x => ({ action: x.action, okSig: x.okSig }))));
  assert("K3 KMS received 32-byte SHA-256 DIGEST (never the raw evidence)",
    tcLog[1].body.MessageType === "DIGEST" && Buffer.from(tcLog[1].body.Message, "base64").length === 32);
  assert("K3 attestation records tencent key source", /tencent-kms:/.test(s3.attestation?.key_source || "") && s3.attestation?.algo === "ecdsa-p256-signing-oracle",
    JSON.stringify(s3.attestation || {}).slice(0, 200));
  let v = run("node", ["attestation/verify-attestation.mjs", "verify", out3, "--pub", "build/kms-mock.pub"]);
  assert("K3 verify-attestation ACCEPT", v.status === 0 && /ATTESTATION OK/.test(v.stdout), v.stdout + v.stderr);
  const bad3 = JSON.parse(readFileSync(out3, "utf8")); bad3.chain.gate_verdict = "fail";
  const bad3File = join(HERE, "build", "kms-signed-3-tampered.json");
  writeFileSync(bad3File, JSON.stringify(bad3, null, 2));
  v = run("node", ["attestation/verify-attestation.mjs", "verify", bad3File, "--pub", "build/kms-mock.pub"]);
  assert("K3 tampered evidence → BROKEN", v.status === 2 && /BROKEN/.test(v.stdout), v.stdout);
  kms3.kill(); oracle3.kill();
} catch (e) {
  assert("K3 unexpected error", false, String(e.stack || e));
} finally { tcMock.close(); }

// ── K4：阿里云 KMS 适配器（ACS3-HMAC-SHA256），本地 mock 端点独立校验请求签名 ──
const AL_ID = "LTAItestkms0001", AL_KEY = "testSecretForAcs3", AL_REGION = "cn-hangzhou", AL_KMS_KEY = "kms-key-aliyun-test", AL_VER = "v1";
// 阿里云 KMS 是 RPC 风格：参数在 query（RFC3986 编码、按参数名升序），body 为空字符串
const rfc3986 = (s) => encodeURIComponent(String(s)).replace(/[!'()*]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase());
function verifyAcs3(req, body) {
  const auth = req.headers["authorization"] || "";
  const m = auth.match(/^ACS3-HMAC-SHA256 Credential=([^,]+),SignedHeaders=([^,]+),Signature=([0-9a-f]{64})$/);
  if (!m || m[1] !== AL_ID) return false;
  const [, , signedHeaders, sig] = m;
  const names = ["host", "x-acs-action", "x-acs-content-sha256", "x-acs-date", "x-acs-signature-nonce", "x-acs-version"];
  if (signedHeaders !== names.join(";")) return false;
  const canonicalHeaders = names.map(k => `${k}:${String(req.headers[k]).trim()}\n`).join("");
  const u = new URL(req.url, "http://127.0.0.1");
  const qs = [...u.searchParams.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, v]) => `${rfc3986(k)}=${rfc3986(v)}`).join("&");
  if (body !== "" || req.headers["x-acs-content-sha256"] !== sha256hex("")) return false;
  const canonicalRequest = ["POST", "/", qs, canonicalHeaders, signedHeaders, sha256hex("")].join("\n");
  const stringToSign = "ACS3-HMAC-SHA256\n" + sha256hex(canonicalRequest);
  return createHmac("sha256", AL_KEY).update(stringToSign).digest("hex") === sig;
}
let alLog = [];
const alMock = createServer((req, res) => {
  let body = "";
  req.on("data", c => { body += c; });
  req.on("end", () => {
    const okSig = verifyAcs3(req, body);
    const action = req.headers["x-acs-action"];
    const parsed = Object.fromEntries(new URL(req.url, "http://127.0.0.1").searchParams.entries());
    alLog.push({ action, okSig, body: parsed });
    const reply = (obj) => { res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify({ RequestId: "req-1", ...obj })); };
    if (!okSig) { reply({ Code: "SignatureDoesNotMatch", Message: "ACS3 signature invalid" }); return; }
    if (action === "DescribeKey") { reply({ KeyMetadata: { KeyId: AL_KMS_KEY, KeyVersionId: AL_VER } }); return; }
    if (action === "GetPublicKey") { reply({ PublicKey: ecPubPem }); return; }
    if (action === "AsymmetricSign") {
      if (parsed.Algorithm !== "ECDSA_SHA_256" || parsed.KeyVersionId !== AL_VER || parsed.Digest !== digestB64)
        { reply({ Code: "InvalidParameter", Message: "unexpected sign request" }); return; }
      reply({ KeyId: AL_KMS_KEY, KeyVersionId: AL_VER, Value: Buffer.from(precomputedSig, "hex").toString("base64") });
      return;
    }
    reply({ Code: "UnsupportedAction", Message: String(action) });
  });
});
try {
  await new Promise(r => alMock.listen(18747, "127.0.0.1", r));
  const kms4 = startNode(["attestation/kms-proxy.mjs", "--provider", "aliyun", "--key-id", AL_KMS_KEY, "--region", AL_REGION,
    "--algo", "EC_P256", "--endpoint", "http://127.0.0.1:18747", "--port", "18748"],
    { ALIBABA_CLOUD_ACCESS_KEY_ID: AL_ID, ALIBABA_CLOUD_ACCESS_KEY_SECRET: AL_KEY });
  assert("K4 aliyun kms-proxy ready (mock endpoint)", await waitUrl("http://127.0.0.1:18748/pubkey"));
  const oracle4 = startNode(["attestation/signing-oracle-server.mjs", "--kms-url", "http://127.0.0.1:18748", "--port", "18749"]);
  assert("K4 oracle ready", await waitUrl("http://127.0.0.1:18749/pubkey"));
  const out4 = join(HERE, "build", "kms-signed-4.json");
  const r4 = await runAsync("node", ["attestation/oracle-client.mjs", "sign", evidenceFile, "--url", "http://127.0.0.1:18749", "-o", out4]);
  assert("K4 sign via oracle → aliyun adapter → mock KMS", r4.status === 0, r4.stderr || r4.stdout);
  const s4 = JSON.parse(readFileSync(out4, "utf8"));
  assert("K4 mock KMS verified ACS3 request signature (RPC query style) on every call",
    alLog.length === 3 && alLog.every(x => x.okSig) && alLog.map(x => x.action).join(",") === "DescribeKey,GetPublicKey,AsymmetricSign",
    JSON.stringify(alLog.map(x => ({ action: x.action, okSig: x.okSig }))));
  assert("K4 aliyun adapter sends RPC params in query with empty body (matches aliyun CLI style)",
    alLog[0].body.KeyId === AL_KMS_KEY && alLog[2].body.Algorithm === "ECDSA_SHA_256" && alLog[2].body.KeyVersionId === AL_VER);
  assert("K4 KMS received SHA-256 digest + KeyVersionId", alLog[2].body.Digest === digestB64 && alLog[2].body.KeyVersionId === AL_VER);
  assert("K4 attestation records aliyun key source", /aliyun-kms:/.test(s4.attestation?.key_source || ""), JSON.stringify(s4.attestation || {}).slice(0, 200));
  let v = run("node", ["attestation/verify-attestation.mjs", "verify", out4, "--pub", "build/kms-mock.pub"]);
  assert("K4 verify-attestation ACCEPT", v.status === 0 && /ATTESTATION OK/.test(v.stdout), v.stdout + v.stderr);
  const bad4 = JSON.parse(readFileSync(out4, "utf8")); bad4.output.stdout = ["forged"];
  const bad4File = join(HERE, "build", "kms-signed-4-tampered.json");
  writeFileSync(bad4File, JSON.stringify(bad4, null, 2));
  v = run("node", ["attestation/verify-attestation.mjs", "verify", bad4File, "--pub", "build/kms-mock.pub"]);
  assert("K4 tampered evidence → BROKEN", v.status === 2 && /BROKEN/.test(v.stdout), v.stdout);
  kms4.kill(); oracle4.kill();
} catch (e) {
  assert("K4 unexpected error", false, String(e.stack || e));
} finally { alMock.close(); }

for (const p of procs) { try { p.kill(); } catch { /* already gone */ } }
await sleep(100);

// 审计：预言机源码不读取私钥文件（KMS 模式下）
const oracleSrc = readFileSync(join(HERE, "attestation/signing-oracle-server.mjs"), "utf8");
assert("K5 oracle has a --kms-url path that never reads a key file",
  oracleSrc.includes("--kms-url") && /kmsUrl\) \{[\s\S]*?payload_b64/.test(oracleSrc) && /else \{[\s\S]*?readFileSync\(keyFile/.test(oracleSrc));

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
