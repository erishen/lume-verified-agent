#!/usr/bin/env node
/**
 * ocsp.mjs — 在线吊销查询（OCSP 风格）：B 上的响应器 + 验证侧查询端。
 *
 * M10 的 CRL 是「带外分发的吊销列表」；本脚本让吊销状态**在线查询**：
 *   - B 上 `serve` 监听 127.0.0.1:<port>（不对外暴露；A 经 SSH 隧道访问）：
 *       POST /  body = DER OCSP 请求 → `openssl ocsp -index <ca-db>/index.txt -CA <ca.crt>
 *              -rsigner <ca.crt> -rkey <ca.key> -reqin ... -respout ... -ndays 1`
 *              → 返回 DER OCSP 响应（CA 签名，响应里带 nonce）
 *       GET /health → "ok"
 *   - A 上 `check <cert.pem> --ca <ca.crt> --url <http://127.0.0.1:port>`：
 *       `openssl ocsp -issuer <ca.crt> -cert <cert> -url <url> -CAfile <ca.crt>`
 *       → `OCSP GOOD`（exit 0）/ `OCSP REVOKED`（exit 2）/ 其它失败（exit 2）
 *
 * 诚实口径：响应器只绑 127.0.0.1、经 SSH 隧道查询（不暴露公网、无 TLS 终止、无 OCSP stapling）；
 * 响应由 CA 自身签发（rsigner = ca.crt），验证侧用 pin 的根 CA 校验响应签名。
 *
 * 用法:
 *   node trustroot/ocsp.mjs serve --db <ca-db> --ca-cert <ca.crt> --ca-key <ca.key> [--host 127.0.0.1] [--port 18080]
 *   node trustroot/ocsp.mjs check <cert.pem> --ca <ca.crt> --url <http://127.0.0.1:18080>
 */
import { createServer } from "node:http";
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from "node:fs";
import { execFileSync, spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { X509Certificate } from "node:crypto";

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
const argv = process.argv.slice(2);
const cmd = argv[0];
const arg = (name, def) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : def; };

function ossl(args, input) {
  return execFileSync("openssl", args, { encoding: "utf8", input, stdio: ["pipe", "pipe", "pipe"] });
}

if (isMain && cmd === "serve") {
  const db = arg("--db"), caCert = arg("--ca-cert"), caKey = arg("--ca-key");
  const host = arg("--host", "127.0.0.1");
  const port = Number(arg("--port", "18080"));
  if (!db || !caCert || !caKey) {
    console.error("usage: ocsp.mjs serve --db <ca-db> --ca-cert <ca.crt> --ca-key <ca.key> [--host 127.0.0.1] [--port 18080]");
    process.exit(2);
  }
  const index = join(db, "index.txt");
  const server = createServer((req, res) => {
    if (req.method === "GET" && req.url === "/health") {
      res.writeHead(200, { "content-type": "text/plain" });
      res.end("ok");
      return;
    }
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const der = Buffer.concat(chunks);
      const dir = mkdtempSync(join(tmpdir(), "lume-ocsp-"));
      try {
        const reqFile = join(dir, "req.der");
        const respFile = join(dir, "resp.der");
        writeFileSync(reqFile, der);
        ossl(["ocsp", "-index", index, "-CA", caCert, "-rsigner", caCert, "-rkey", caKey,
          "-reqin", reqFile, "-respout", respFile, "-ndays", "1"]);
        const resp = readFileSync(respFile);
        res.writeHead(200, { "content-type": "application/ocsp-response" });
        res.end(resp);
        console.error(`[ocsp] ${new Date().toISOString()} answered request (${der.length}B → ${resp.length}B)`);
      } catch (e) {
        res.writeHead(500, { "content-type": "text/plain" });
        res.end(`ocsp error: ${String(e.stderr || e.message).split("\n")[0]}`);
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    });
  });
  server.listen(port, host, () => {
    console.log(`MARK_OCSP_SERVE: http://${host}:${port} (CA-signed responses from ${index})`);
  });
  process.on("SIGTERM", () => server.close(() => process.exit(0)));
} else if (isMain && cmd === "check") {
  const cert = argv[1];
  const caFile = arg("--ca"), url = arg("--url");
  if (!cert || !caFile || !url) {
    console.error("usage: ocsp.mjs check <cert.pem> --ca <ca.crt> --url <http://127.0.0.1:port>");
    process.exit(2);
  }
  const r = spawnSync("openssl", ["ocsp", "-issuer", caFile, "-cert", cert, "-url", url, "-CAfile", caFile],
    { encoding: "utf8" });
  const out = ((r.stdout || "") + (r.stderr || "")).trim();
  if (r.status !== 0 && !/:\s*(good|revoked)\b/.test(out)) {
    const line = out.split("\n").find((l) => /: (good|revoked|unknown)|error|failed/i.test(l)) || out.split("\n")[0];
    console.log(`OCSP CHECK FAILED — ${line || "ocsp query failed"}`);
    process.exit(2);
  }
  const status = /:\s*revoked\b/.test(out) ? "REVOKED" : /:\s*good\b/.test(out) ? "GOOD" : "UNKNOWN";
  const serial = new X509Certificate(readFileSync(cert, "utf8")).serialNumber;
  const verified = /Response verify OK/.test(out);
  if (!verified) {
    console.log(`OCSP CHECK FAILED — status=${status} (response signature not verified against pinned CA)`);
    process.exit(2);
  }
  if (status === "GOOD") {
    console.log(`OCSP GOOD — serial=${serial} (response signature verified against pinned CA)`);
    process.exit(0);
  }
  if (status === "REVOKED") {
    console.log(`OCSP REVOKED — serial=${serial} (response signature verified against pinned CA)`);
    process.exit(2);
  }
  console.log(`OCSP CHECK FAILED — status=${status}`);
  process.exit(2);
} else if (isMain) {
  console.error("usage: node trustroot/ocsp.mjs serve|check ...");
  process.exit(2);
}
