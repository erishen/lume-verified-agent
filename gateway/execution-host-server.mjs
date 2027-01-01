#!/usr/bin/env node
/**
 * execution-host-server.mjs — 执行宿主 HTTP 服务（独立管理域 · 容器化）。
 *
 * 把 `execute` 从网关进程拆到**独立执行宿主**（容器/独立机器）：
 *   POST /execute  body = { call_id, program, data_raw, gate_verdict }
 *     → 执行宿主自行重算 program_sha256 / data_sha256 / stdout / exit，
 *       并用自己的 Ed25519 私钥签名回执（Gateway Observation ↔ Server Execution Record 绑定）。
 *   GET  /pubkey   → 执行宿主公钥（验证侧带外信任根）
 *
 * 私钥只在执行宿主进程/容器读取（--key，chmod 600）；网关与验证侧从不接触私钥。
 * 网关只把回执写入 evidence；验证侧用外部公钥独立验签（attestation/verify-receipt.mjs）。
 *
 * 用法: node gateway/execution-host-server.mjs --key <exec.key> --pub <exec.pub> [--port 8736] [--host 127.0.0.1]
 */
import { createServer } from "node:http";
import { readFileSync, existsSync } from "node:fs";
import { signExecutionReceipt, canon, sha } from "./execution-receipt.mjs";

const argv = process.argv.slice(2);
const arg = (name) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : undefined; };
const keyFile = arg("--key");
const pubFile = arg("--pub");
const keyId = arg("--key-id") || "exec-host-key-1";
const port = parseInt(arg("--port") || "8736", 10);
const host = arg("--host") || "127.0.0.1";
if (!keyFile || !pubFile || !existsSync(keyFile) || !existsSync(pubFile)) {
  console.error("usage: node gateway/execution-host-server.mjs --key <exec.key> --pub <exec.pub> [--port 8736] [--host 127.0.0.1]");
  process.exit(2);
}
const priv = readFileSync(keyFile, "utf8");
const pub = readFileSync(pubFile, "utf8");

function execute(body) {
  const program = body.program;
  const dataRaw = String(body.data_raw || "");
  if (!program || program.op !== "describe" || !Array.isArray(program.data))
    return { error: "no verified program to execute", exit: 1, stdout: "" };
  const neg = program.data.filter(x => x < 0);
  let stdout = "", exit = 0, error;
  if (neg.length) {
    error = `execute aborted: data contains ${neg.length} negative value(s)`;
    exit = 1;
  } else {
    const mean = program.data.reduce((a, b) => a + b, 0) / program.data.length;
    stdout = `mean = ${mean}`;
  }
  const payload = {
    seq: body.call_id,
    program_sha256: sha(canon(program)),
    data_sha256: sha(dataRaw),
    stdout_sha256: sha(stdout),
    exit,
    gate_verdict: body.gate_verdict ?? null,
    executed_at: new Date().toISOString(),
    host: "execution-host-container",
  };
  const receipt = signExecutionReceipt(priv, pub, payload, keyId);   // 私钥只在执行宿主进程
  return { stdout, exit, ...(error ? { error } : {}), receipt };
}

const server = createServer((req, res) => {
  if (req.method === "GET" && req.url === "/pubkey") {
    res.writeHead(200, { "content-type": "text/plain" });
    res.end(pub);
    return;
  }
  if (req.method === "POST" && req.url === "/execute") {
    let body = "";
    req.on("data", (c) => { body += c; });
    req.on("end", () => {
      try {
        const out = execute(JSON.parse(body));
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify(out));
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
  console.log(`execution-host-server listening on http://${host}:${port}`);
  console.log("  private key stays in the execution host process (gateway/verifier never see it)");
});
