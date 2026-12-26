#!/usr/bin/env node
/**
 * signing-oracle-server.mjs — Attestation 签名预言机（远端 HTTP 服务，私钥服务端）。
 *
 * 比本地进程版（signing-oracle.mjs）更进一步：私钥**只在服务端进程/文件**读取，
 * 客户端（agent-run / 执行环境）只 POST evidence、收签名，**从不接触私钥**。
 * 默认绑定 127.0.0.1（本地回环）；生产可绑远端地址/网络隔离（参考实现口径）。
 *
 * 端点:
 *   GET  /pubkey  → 公钥 PEM（验证端/第三方获取可信公钥）
 *   POST /sign    → body = evidence JSON；返回附加 attestation 的 evidence（服务端签）
 *
 * 用法: node attestation/signing-oracle-server.mjs --key <privkey> [--pub <pubfile>] [--port 8734] [--host 127.0.0.1]
 */
import { createServer } from "node:http";
import { readFileSync, existsSync } from "node:fs";
import { attestationPayload, sha, ed25519Sign } from "./lib.mjs";

const argv = process.argv.slice(2);
const arg = (name) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : undefined; };

const keyFile = arg("--key");
const port = parseInt(arg("--port") || "8734", 10);
const host = arg("--host") || "127.0.0.1";   // 默认本地回环；生产为远端绑定（需网络隔离）
if (!keyFile || !existsSync(keyFile)) {
  console.error("usage: node attestation/signing-oracle-server.mjs --key <privkey> [--pub <pubfile>] [--port 8734] [--host 127.0.0.1]");
  process.exit(2);
}
const priv = readFileSync(keyFile, "utf8");
const pubFile = arg("--pub") || keyFile.replace(/\.key$/, ".pub");
if (!existsSync(pubFile)) { console.error("no public key:", pubFile); process.exit(2); }
const pub = readFileSync(pubFile, "utf8");

const server = createServer((req, res) => {
  if (req.method === "GET" && req.url === "/pubkey") {
    res.writeHead(200, { "content-type": "text/plain" });
    res.end(pub);
    return;
  }
  if (req.method === "POST" && req.url === "/sign") {
    let body = "";
    req.on("data", (c) => { body += c; });
    req.on("end", () => {
      try {
        const evidence = JSON.parse(body);
        const payload = attestationPayload(evidence);   // canonical（去 signature/attestation）
        const signature = ed25519Sign(payload, priv);   // 私钥只在服务端进程
        evidence.attestation = {
          algo: "ed25519-signing-oracle",
          signer: "remote-signing-oracle",              // 远端签名服务（HTTP）
          key_id: "attest-key-1",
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
  console.log("  private key stays server-side (clients POST /sign, never see the key)");
});
