#!/usr/bin/env node
/**
 * ocsp.mjs — 在线证书状态查询（OCSP-like）：与本地 CRL 文件不同，第三方通过 HTTP
 * 在线查询证书 serial 的实时状态（GOOD / REVOKED / UNKNOWN），无需拉取全量吊销列表。
 *
 * 状态源 store/ocsp-status.json 由 ca.mjs revoke 同步写入（CRL + OCSP 一致）。
 * fail-closed：服务不可达或非 GOOD 一律拒绝。
 *
 * 用法:
 *   node auth/ocsp.mjs serve [--port <port>] [--store <path>]   # 常驻在线状态服务
 *   node auth/ocsp.mjs query <cert.json> [--url <url>]          # 在线查询（exit 0=GOOD）
 *   node auth/ocsp.mjs status <serial> [--store <path>]         # 查本地状态源
 *   node auth/ocsp.mjs check --cert <cert> --root <root.pub> --int-cert <int-cert>
 *        # 自包含演示/CI：启动临时 HTTP 服务（port 0，无端口冲突），
 *        # 让 ca.mjs verify-chain 通过真实 HTTP 在线查状态，随后关闭服务。
 */
import { createServer } from "node:http";
import { readFileSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { spawn, spawnSync } from "node:child_process";

const HERE = dirname(dirname(new URL(import.meta.url).pathname).replace(/^\/+/, "/"));
const argv = process.argv.slice(2);
const cmd = argv[0];
const arg = (name, def) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : def; };
const statusFile = () => arg("--store", join(HERE, "store", "ocsp-status.json"));

function loadStatus() {
  const f = statusFile();
  return existsSync(f) ? JSON.parse(readFileSync(f, "utf8")) : {};
}
function statusOf(serial) {
  const rec = loadStatus()[serial];
  return rec ? rec : { serial, status: "GOOD", updated_at: null, reason: "not-revoked" };
}
function makeServer() {
  return createServer((req, res) => {
    res.setHeader("Content-Type", "application/json");
    if (req.url === "/health") {
      res.end(JSON.stringify({ service: "lume-ocsp", ok: true }));
      return;
    }
    if (req.url && req.url.startsWith("/status/")) {
      const serial = decodeURIComponent(req.url.slice("/status/".length));
      res.end(JSON.stringify(statusOf(serial)));
      return;
    }
    res.statusCode = 404;
    res.end(JSON.stringify({ error: "not found" }));
  });
}
async function queryUrl(url) {
  // fail-closed：网络/超时/非 200 都返回 UNREACHABLE，调用方一律拒绝
  try {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), 3000);
    const r = await fetch(url, { signal: ctl.signal });
    clearTimeout(timer);
    if (!r.ok) return { status: "UNREACHABLE", error: `HTTP ${r.status}` };
    return await r.json();
  } catch (e) {
    return { status: "UNREACHABLE", error: String(e.message || e) };
  }
}

if (cmd === "serve") {
  const port = parseInt(arg("--port", "18080"), 10);
  const server = makeServer();
  server.listen(port, "127.0.0.1", () => {
    console.log(`OCSP responder listening on http://127.0.0.1:${server.address().port} (source: ${statusFile()})`);
  });
} else if (cmd === "status") {
  const serial = argv[1];
  if (!serial) { console.error("usage: node auth/ocsp.mjs status <serial>"); process.exit(2); }
  console.log(JSON.stringify(statusOf(serial)));
  process.exit(statusOf(serial).status === "GOOD" ? 0 : 1);
} else if (cmd === "query") {
  const certFile = argv[1];
  const url = arg("--url", "http://127.0.0.1:18080");
  if (!certFile) { console.error("usage: node auth/ocsp.mjs query <cert.json> [--url <url>]"); process.exit(2); }
  const cert = JSON.parse(readFileSync(certFile, "utf8"));
  const serial = cert.payload.serial;
  const rec = await queryUrl(`${url.replace(/\/$/, "")}/status/${encodeURIComponent(serial)}`);
  console.log(`OCSP ${rec.status} — serial=${serial}` + (rec.reason ? ` reason=${rec.reason}` : "") + (rec.error ? ` (${rec.error})` : ""));
  process.exit(rec.status === "GOOD" ? 0 : 1);
} else if (cmd === "check") {
  // 临时 HTTP 服务：真实在线查询，自动分配空闲端口，退出时关闭
  const cert = arg("--cert", join(HERE, "build", "agent-cert.json"));
  const root = arg("--root", join(HERE, "build", "ca.pub"));
  const intCert = arg("--int-cert", join(HERE, "build", "ca-int-cert.json"));
  const server = makeServer();
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  const url = `http://127.0.0.1:${server.address().port}`;
  // 异步 spawn：事件循环保持服务 HTTP 响应（spawnSync 会阻塞主线程导致 UNREACHABLE）
  const code = await new Promise(resolve => {
    const child = spawn("node", [join(HERE, "auth", "ca.mjs"), "verify-chain", cert,
      "--root", root, "--int-cert", intCert, "--ocsp", url], { stdio: "inherit" });
    child.on("close", c => resolve(c === null ? 1 : c));
    child.on("error", () => resolve(1));
  });
  console.log(`  OCSP responder: ${url} (online status check over HTTP, source: ${statusFile()})`);
  server.close();
  process.exit(code === 0 ? 0 : 1);
} else {
  console.error("usage: node auth/ocsp.mjs serve|status|query|check ...");
  process.exit(2);
}
