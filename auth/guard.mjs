#!/usr/bin/env node
/**
 * guard.mjs — 身份密钥守卫（Authentication 层深化：身份私钥隔离）。
 *
 * 独立进程持 Agent 身份私钥（build/agent.key，chmod 600）：`sign` 子命令读私钥并对
 * payload（canonical）签名，返回签名。**私钥只在此进程内读取，不进入 agent-run /
 * 执行环境**——模拟密钥守卫/HSM：Agent 无法在执行环境内直接使用身份私钥，只能通过
 * 守卫请求签名（签名委托，类似 attestation signing-oracle 模式）。
 *
 * 用法:
 *   node auth/guard.mjs sign <payload.json> --key <priv>       # 输出签名（hex）到 stdout
 *   node auth/guard.mjs sign-hex <payload-json-string> --key <priv>   # 单行 payload
 */
import { createPrivateKey, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";

const HERE = dirname(dirname(new URL(import.meta.url).pathname).replace(/^\/+/, "/"));
const argv = process.argv.slice(2);
const cmd = argv[0];
const arg = (name, def) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : def; };

function canon(o) {
  if (o === null) return "null";
  if (typeof o === "number" || typeof o === "boolean") return String(o);
  if (typeof o === "string") return JSON.stringify(o);
  if (Array.isArray(o)) return "[" + o.map(canon).join(",") + "]";
  return "{" + Object.keys(o).sort().map(k => JSON.stringify(k) + ":" + canon(o[k])).join(",") + "}";
}

if (cmd === "sign") {
  const payloadFile = argv[1];
  const keyFile = arg("--key", join(HERE, "build", "agent.key"));
  const payload = JSON.parse(readFileSync(payloadFile, "utf8"));
  const privKey = readFileSync(keyFile, "utf8");
  const sig = sign(null, Buffer.from(canon(payload), "utf8"), createPrivateKey(privKey)).toString("hex");
  console.log(sig);
  process.exit(0);
}

if (cmd === "sign-hex") {
  const payloadStr = argv[1];
  const keyFile = arg("--key", join(HERE, "build", "agent.key"));
  const privKey = readFileSync(keyFile, "utf8");
  const sig = sign(null, Buffer.from(payloadStr, "utf8"), createPrivateKey(privKey)).toString("hex");
  console.log(sig);
  process.exit(0);
}

console.error("usage: node auth/guard.mjs sign <payload.json> --key <priv>");
process.exit(2);
