#!/usr/bin/env node
/**
 * oracle-client.mjs — Attestation 签名预言机 HTTP 客户端（远端签名服务调用）。
 *
 * 只把 evidence POST 给远端签名服务（私钥服务器端），收回来**已附 attestation 的 evidence**。
 * 客户端/执行环境从不读取私钥——与本地进程版（signing-oracle.mjs，客户端直读私钥）不同。
 *
 * 用法: node attestation/oracle-client.mjs sign <evidence.json> --url http://127.0.0.1:8734 [-o <out>]
 *   -o 缺省则原地写回（附加 attestation 字段）。
 *   令牌：--token <tok> 或 LUME_ORACLE_TOKEN 环境变量（发送 Authorization: Bearer <tok>）。
 */
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";

const argv = process.argv.slice(2);
if (argv[0] !== "sign" || !argv.includes("--url")) {
  console.error("usage: node attestation/oracle-client.mjs sign <evidence.json> --url http://127.0.0.1:8734 [-o <out>]");
  process.exit(2);
}
const ui = argv.indexOf("--url");
const url = argv[ui + 1];
const oi = argv.indexOf("-o");
const outFile = oi >= 0 ? argv[oi + 1] : undefined;
const evFile = argv.find((a, i) => i > 0 && a.endsWith(".json") && argv[i - 1] !== "--url" && argv[i - 1] !== "-o");

const ti = argv.indexOf("--token");
const token = (ti >= 0 ? argv[ti + 1] : process.env.LUME_ORACLE_TOKEN) || "";

const evidence = JSON.parse(readFileSync(evFile, "utf8"));
const res = await fetch(url + "/sign", {
  method: "POST",
  headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) },
  body: JSON.stringify(evidence),
});
if (!res.ok) {
  console.error("oracle sign failed:", res.status, await res.text());
  process.exit(2);
}
const signed = await res.json();
const out = outFile || evFile;
mkdirSync(dirname(out), { recursive: true });
writeFileSync(out, JSON.stringify(signed, null, 2));
console.log("attestation signed by remote oracle:", out, `(${url})`);
