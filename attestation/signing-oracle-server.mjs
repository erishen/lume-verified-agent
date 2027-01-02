#!/usr/bin/env node
/**
 * signing-oracle-server.mjs — Attestation 签名预言机（远端 HTTP 服务，私钥服务端）。
 *
 * 比本地进程版（signing-oracle.mjs）更进一步：私钥**只在服务端进程/文件**读取，
 * 客户端（agent-run / 执行环境）只 POST evidence、收签名，**从不接触私钥**。
 * 默认绑定 127.0.0.1（本地回环）；非回环绑定必须带访问令牌（否则拒绝启动）。
 *
 * 密钥后端（三选一）：
 *   --key <privkey>        本地密钥文件（Ed25519 或 ECDSA P-256；私钥只在预言机进程读取）。
 *                          可为口令加密 PEM（`ENCRYPTED PRIVATE KEY`）：口令来自
 *                          `LUME_ORACLE_PASSPHRASE` / `--passphrase-fd <n>` / TTY 隐藏输入，
 *                          不接受 argv 里的口令。密钥文件必须 0600（组/其他可读则拒绝启动）。
 *   --kms-url <url>        云 KMS 适配器（attestation/kms-proxy.mjs）：私钥完全托管在云 KMS，
 *                          预言机进程既不读私钥文件也不持私钥，只转发签名请求。
 *   （低成本加固）令牌：`--token <tok>` 或 `LUME_ORACLE_TOKEN`——/sign 需要
 *                          `Authorization: Bearer <tok>`；非回环绑定强制要求令牌。
 *
 * 端点:
 *   GET  /pubkey  → 公钥 PEM（验证端/第三方获取可信公钥）
 *   POST /sign    → body = evidence JSON；返回附加 attestation 的 evidence（服务端签）
 *
 * 用法: node attestation/signing-oracle-server.mjs --key <privkey> [--pub <pubfile>] [--port 8734] [--host 127.0.0.1]
 *       node attestation/signing-oracle-server.mjs --kms-url http://127.0.0.1:8735 [--port 8734] [--host 127.0.0.1]
 */
import { createServer } from "node:http";
import { readFileSync, existsSync, statSync } from "node:fs";
import { timingSafeEqual } from "node:crypto";
import { attestationPayload, sha, ed25519Sign, signWithKey, keyAlgo, isEncryptedPem, readPassphrase } from "./lib.mjs";

const argv = process.argv.slice(2);
const arg = (name) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : undefined; };

const keyFile = arg("--key");
const kmsUrl = arg("--kms-url");
const port = parseInt(arg("--port") || "8734", 10);
const host = arg("--host") || "127.0.0.1";   // 默认本地回环；生产为远端绑定（需网络隔离）
const token = arg("--token") || process.env.LUME_ORACLE_TOKEN || "";
const allowInsecureKeyPerms = argv.includes("--allow-insecure-key-perms");
const passphraseFd = arg("--passphrase-fd");

const LOOPBACK = new Set(["127.0.0.1", "::1", "localhost"]);
if (!LOOPBACK.has(host) && !token) {
  console.error(`signing-oracle-server: refusing to bind non-loopback host '${host}' without a token (use --token or LUME_ORACLE_TOKEN)`);
  process.exit(2);
}

let priv = null, pub = null, kmsInfo = null, passphrase;
if (kmsUrl) {
  // 私钥完全在云 KMS：预言机只拿公钥与签名结果
  const pr = await fetch(kmsUrl.replace(/\/$/, "") + "/pubkey");
  if (!pr.ok) { console.error(`kms proxy /pubkey failed: HTTP ${pr.status}`); process.exit(2); }
  pub = await pr.text();
  const ir = await fetch(kmsUrl.replace(/\/$/, "") + "/info");
  kmsInfo = ir.ok ? await ir.json() : { algo: keyAlgo(pub), key_id: "kms-key" };
} else {
  if (!keyFile || !existsSync(keyFile)) {
    console.error("usage: node attestation/signing-oracle-server.mjs --key <privkey> [--pub <pubfile>] [--port 8734] [--host 127.0.0.1]");
    console.error("       node attestation/signing-oracle-server.mjs --kms-url <url> [--port 8734] [--host 127.0.0.1]");
    process.exit(2);
  }
  const mode = statSync(keyFile).mode & 0o777;
  if ((mode & 0o077) !== 0 && !allowInsecureKeyPerms) {
    console.error(`signing-oracle-server: private key ${keyFile} is accessible by group/others (mode ${mode.toString(8)}); chmod 600 it or pass --allow-insecure-key-perms`);
    process.exit(2);
  }
  priv = readFileSync(keyFile, "utf8");
  const pubFile = arg("--pub") || keyFile.replace(/\.key$/, ".pub");
  if (!existsSync(pubFile)) { console.error("no public key:", pubFile); process.exit(2); }
  pub = readFileSync(pubFile, "utf8");
  if (isEncryptedPem(priv)) {
    passphrase = await readPassphrase("LUME_ORACLE_PASSPHRASE", passphraseFd);
    if (passphrase === undefined) {
      console.error("signing-oracle-server: key is passphrase-encrypted; set LUME_ORACLE_PASSPHRASE, pass --passphrase-fd, or run interactively");
      process.exit(2);
    }
    try {
      signWithKey("probe", priv, passphrase);   // 启动即验证口令能解密，避免首次 /sign 才失败
    } catch {
      console.error("signing-oracle-server: cannot decrypt private key (wrong passphrase?)");
      process.exit(2);
    }
  }
}

const ALGO_LABEL = { "ed25519": "ed25519-signing-oracle", "ecdsa-p256": "ecdsa-p256-signing-oracle" };

async function signPayload(payload) {
  if (kmsUrl) {
    const r = await fetch(kmsUrl.replace(/\/$/, "") + "/sign", {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ payload_b64: Buffer.from(payload, "utf8").toString("base64") }),
    });
    const j = await r.json();
    if (!r.ok) throw new Error(`kms sign failed: ${j.error || r.status}`);
    return j.signature_hex;
  }
  // 本地密钥：Ed25519 路径保持 ed25519Sign；EC 密钥走 signWithKey
  return keyAlgo(pub) === "ed25519" ? ed25519Sign(payload, priv, passphrase) : signWithKey(payload, priv, passphrase);
}

function tokenOk(req) {
  if (!token) return true;
  const h = req.headers["authorization"] || "";
  const m = /^Bearer\s+(.+)$/.exec(h);
  if (!m) return false;
  const a = Buffer.from(m[1], "utf8"), b = Buffer.from(token, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
}

const server = createServer((req, res) => {
  if (req.method === "GET" && req.url === "/pubkey") {
    res.writeHead(200, { "content-type": "text/plain" });
    res.end(pub);
    return;
  }
  if (req.method === "POST" && req.url === "/sign") {
    if (!tokenOk(req)) {
      res.writeHead(401, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "unauthorized: missing or invalid bearer token" }));
      return;
    }
    let body = "";
    req.on("data", (c) => { body += c; });
    req.on("end", async () => {
      try {
        const evidence = JSON.parse(body);
        const payload = attestationPayload(evidence);   // canonical（去 signature/attestation）
        const signature = await signPayload(payload);   // 私钥只在服务端进程 / 云 KMS
        const algo = kmsInfo ? (ALGO_LABEL[kmsInfo.algo] || `${kmsInfo.algo}-signing-oracle`) : (ALGO_LABEL[keyAlgo(pub)] || "ed25519-signing-oracle");
        evidence.attestation = {
          algo,
          signer: kmsUrl ? "remote-signing-oracle+kms" : "remote-signing-oracle",   // 远端签名服务（HTTP）
          key_id: (kmsInfo && kmsInfo.key_id) || "attest-key-1",
          ...(kmsUrl && kmsInfo && kmsInfo.key_source ? { key_source: kmsInfo.key_source } : {}),
          public_key: pub,
          signed_payload_sha: sha(payload),
          signature,
        };
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify(evidence));
      } catch (e) {
        res.writeHead(400, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: String(e.message || e) }));
      }
    });
    return;
  }
  res.writeHead(404, { "content-type": "text/plain" });
  res.end("not found");
});

server.listen(port, host, () => {
  console.log(`signing-oracle-server listening on http://${host}:${port}`);
  if (kmsUrl) console.log(`  key backend: cloud KMS proxy ${kmsUrl} (private key never on this host; algo=${kmsInfo.algo}, key=${kmsInfo.key_id})`);
  else console.log(`  private key stays server-side (clients POST /sign, never see the key; key file ${isEncryptedPem(priv) ? "is passphrase-encrypted" : "is plaintext"})`);
  if (token) console.log("  bearer token required for /sign");
});
