#!/usr/bin/env node
/**
 * agent-auth.mjs — Agent 身份认证（评审技术问题 #1：Authentication 层）。
 *
 * 把「谁在执行」从**身份声明**升级为**可验证的身份认证**：
 *   - Identity     : Agent 身份密钥对（Ed25519）——私钥仅属主（chmod 600），公钥可发布。
 *   - Authentication: 短期执行凭证（signed credential）——用身份私钥对
 *                    {agent_id, task, capabilities[], issued_at, expires_at, nonce} 签名；
 *                    验证用公钥验签 + 检查未过期 + capability 覆盖请求的工具 scope。
 *   - Authorization: 每个工具调用要求 credential.capabilities 覆盖其 scope
 *                    （tool-level capability token）——scope 未被覆盖 → 认证失败 → 工具不认证。
 *
 * 与「声明式 authorized_by」的区别：即使 evidence 声称是某 Agent，若拿不出**未过期、
 * 签名有效、capability 覆盖 scope** 的凭证，第三方验 auth 即失败——身份是**证明**的，不是声明的。
 *
 * 用法:
 *   node auth/agent-auth.mjs keygen [-k <priv> -p <pub>]
 *   node auth/agent-auth.mjs issue  --key <priv> --agent <id> --task <t> --caps "read:data/sample.lume,exec:programs/analyze.lume" [--ttl <secs>] [-o <cred.json>]
 *   node auth/agent-auth.mjs verify <cred.json> --cap <capability> --pub <pub>   # exit 0=ok, 1=fail
 */
import { generateKeyPairSync, createPrivateKey, createPublicKey, sign, verify, randomBytes } from "node:crypto";
import { readFileSync, writeFileSync, mkdirSync, chmodSync } from "node:fs";
import { dirname } from "node:path";

const argv = process.argv.slice(2);
const cmd = argv[0];
const arg = (name, def) => {
  const i = argv.indexOf(name);
  return i >= 0 ? argv[i + 1] : def;
};

if (cmd === "keygen") {
  const priv = arg("-k", "build/agent.key"), pub = arg("-p", "build/agent.pub");
  mkdirSync(dirname(priv), { recursive: true });
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  writeFileSync(priv, privateKey.export({ type: "pkcs8", format: "pem" }));
  writeFileSync(pub, publicKey.export({ type: "spki", format: "pem" }));
  chmodSync(priv, 0o600);
  console.log("agent identity keypair written:");
  console.log("  private:", priv, "(chmod 600 — only the agent holds it)");
  console.log("  public :", pub, "(verifier / third party)");
  process.exit(0);
}

if (cmd === "issue") {
  const priv = arg("--key", "build/agent.key");
  const agentId = arg("--agent", "lume-agent-001");
  const task = arg("--task", "data-analysis");
  const caps = (arg("--caps", "") || "").split(",").filter(Boolean);
  const ttl = parseInt(arg("--ttl", "300"), 10);
  const out = arg("-o", "build/agent-credential.json");
  const privKey = readFileSync(priv, "utf8");
  const pubKey = readFileSync(priv.replace(/\.key$/, ".pub"), "utf8");
  const payload = {
    agent_id: agentId, task, capabilities: caps,
    issued_at: Math.floor(Date.now() / 1000),
    expires_at: Math.floor(Date.now() / 1000) + ttl,
    nonce: randomBytes(8).toString("hex"),
  };
  const canonical = JSON.stringify(payload);
  const signature = sign(null, Buffer.from(canonical, "utf8"), createPrivateKey(privKey)).toString("hex");
  const credential = { payload, signature, public_key: pubKey };
  mkdirSync(dirname(out), { recursive: true });
  writeFileSync(out, JSON.stringify(credential, null, 2));
  console.log(`credential issued: agent=${agentId} caps=[${caps.join(", ")}] ttl=${ttl}s`);
  console.log("  expires_at:", credential.payload.expires_at, " signature:", signature.slice(0, 16) + "...");
  process.exit(0);
}

if (cmd === "verify") {
  const credFile = argv[1];
  const cap = arg("--cap", "");
  const pub = arg("--pub", "");
  if (!credFile) { console.error("usage: node auth/agent-auth.mjs verify <cred.json> --cap <cap> --pub <pub>"); process.exit(2); }
  const cred = JSON.parse(readFileSync(credFile, "utf8"));
  const pubKey = pub ? readFileSync(pub, "utf8") : cred.public_key;
  const payload = cred.payload;
  // ① 签名验证（用公钥独立验签）
  const sigOk = verify(null, Buffer.from(JSON.stringify(payload), "utf8"),
    createPublicKey(pubKey), Buffer.from(cred.signature, "hex"));
  // ② 过期检查
  const now = Math.floor(Date.now() / 1000);
  const notExpired = now <= payload.expires_at && now >= payload.issued_at;
  // ③ capability 覆盖请求 scope
  const capOk = cap === "" || (payload.capabilities || []).includes(cap);
  const ok = sigOk && notExpired && capOk;
  console.log(`auth ${ok ? "OK" : "FAIL"} — agent=${payload.agent_id} task=${payload.task}`);
  console.log(`  signature ${sigOk ? "valid" : "INVALID"} · expiry ${notExpired ? "valid" : "EXPIRED/not-yet-valid"} · capability ${capOk ? "covers '" + cap + "'" : "MISSING '" + cap + "'"}`);
  console.log(`  caps=[${(payload.capabilities || []).join(", ")}] expires_at=${payload.expires_at}`);
  process.exit(ok ? 0 : 1);
}

console.error("usage: node auth/agent-auth.mjs keygen|issue|verify ...");
process.exit(2);
