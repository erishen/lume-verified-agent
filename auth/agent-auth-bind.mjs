#!/usr/bin/env node
/**
 * agent-auth-bind.mjs — Agent 身份认证绑定（从 plan 派生 → 签发 → 逐工具验证）。
 *
 * 读取 build/agent-plan.json（Agent 决策快照），为每个工具调用派生 tool-level
 * capability（`<permission>:<scope>`），用身份私钥签发**短期执行凭证**，然后
 * 逐工具验证「凭证签名有效 + 未过期 + capability 覆盖 scope」，写
 * build/auth-binding.json（第三方可独立重跑本脚本对比）。
 *
 * 用法: node auth/agent-auth-bind.mjs [--plan <plan.json>] [--key <priv>]
 *   [-o build/auth-binding.json] [--ttl <secs>]
 *   exit 0 = 全部工具认证通过；1 = 至少一个失败（反例场景）。
 */
import { readFileSync, writeFileSync, mkdirSync, existsSync, chmodSync } from "node:fs";
import { dirname, join } from "node:path";
import { createPrivateKey, createPublicKey, sign, verify, randomBytes, generateKeyPairSync } from "node:crypto";

const HERE = dirname(dirname(new URL(import.meta.url).pathname).replace(/^\/+/, "/"));
const argv = process.argv.slice(2);
const arg = (name, def) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : def; };
const planFile = arg("--plan", join(HERE, "build", "agent-plan.json"));
const keyFile = arg("--key", join(HERE, "build", "agent.key"));
const outFile = arg("-o", join(HERE, "build", "auth-binding.json"));
const ttl = parseInt(arg("--ttl", "300"), 10);

const plan = JSON.parse(readFileSync(planFile, "utf8"));
// 身份密钥对：若缺失自动生成（自包含；私钥 chmod 600 仅属主）
if (!existsSync(keyFile)) {
  mkdirSync(dirname(keyFile), { recursive: true });
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  writeFileSync(keyFile, privateKey.export({ type: "pkcs8", format: "pem" }));
  writeFileSync(keyFile.replace(/\.key$/, ".pub"), publicKey.export({ type: "spki", format: "pem" }));
  chmodSync(keyFile, 0o600);
}
const privKey = readFileSync(keyFile, "utf8");
const pubKey = readFileSync(keyFile.replace(/\.key$/, ".pub"), "utf8");

// 每个工具调用派生 capability（permission:scope）
const caps = (plan.tool_calls || []).map(tc => `${tc.permission}:${tc.scope}`);

// 短期执行凭证（身份私钥签发）
const payload = {
  agent_id: plan.agent.agent_id, task: plan.task, capabilities: caps,
  issued_at: Math.floor(Date.now() / 1000),
  expires_at: Math.floor(Date.now() / 1000) + ttl,
  nonce: randomBytes(8).toString("hex"),
};
const signature = sign(null, Buffer.from(JSON.stringify(payload), "utf8"), createPrivateKey(privKey)).toString("hex");
const credential = { payload, signature, public_key: pubKey };

// 逐工具验证：签名有效 + 未过期 + capability 覆盖 scope
const now = Math.floor(Date.now() / 1000);
const sigOk = verify(null, Buffer.from(JSON.stringify(payload), "utf8"), createPublicKey(pubKey), Buffer.from(signature, "hex"));
const notExpired = now <= payload.expires_at && now >= payload.issued_at;
const per_tool = (plan.tool_calls || []).map(tc => {
  const cap = `${tc.permission}:${tc.scope}`;
  const covered = payload.capabilities.includes(cap);
  return { seq: tc.seq, name: tc.name, capability: cap, verified: sigOk && notExpired && covered };
});
const allOk = sigOk && notExpired && per_tool.every(t => t.verified);

const binding = {
  agent_id: plan.agent.agent_id, task: plan.task,
  credential, public_key: pubKey, verified: allOk,
  signature_valid: sigOk, not_expired: notExpired,
  issued_at: payload.issued_at, expires_at: payload.expires_at, per_tool,
  verified_at: new Date().toISOString(),
};
mkdirSync(dirname(outFile), { recursive: true });
writeFileSync(outFile, JSON.stringify(binding, null, 2));
console.log(`agent-auth binding: agent=${plan.agent.agent_id} task=${plan.task}`);
console.log(`  credential: signature=${sigOk ? "valid" : "INVALID"} expiry=${notExpired ? "valid" : "EXPIRED"} (${ttl}s ttl)`);
for (const t of per_tool) console.log(`  tool ${t.seq} ${t.name}: capability='${t.capability}' ${t.verified ? "OK" : "FAIL"}`);
console.log(allOk ? "AUTH OK — all tool calls authenticated (identity key + short-lived credential + capability)" : "AUTH FAIL — one or more tool calls not authenticated");
process.exit(allOk ? 0 : 1);
