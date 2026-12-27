#!/usr/bin/env node
/**
 * ca.mjs — 外部 CA 签发（Authentication 层深化：信任链 CA → Agent）。
 *
 * 把「Agent 身份」从**自签**（Agent 自己签自己的公钥，第三方无信任锚）升级为
 * **外部 CA 签发**：CA（可信第三方）对 Agent 的身份公钥签发**身份证书**，第三方
 * 验证时先信任 CA 根（ca.pub 可发布），再信任 CA 证明的 Agent 身份公钥——信任链
 * CA → Agent。CA 私钥只在 CA 进程/文件（chmod 600），不进入 Agent 执行环境。
 *
 * 用法:
 *   node auth/ca.mjs keygen [-k build/ca.key -p build/ca.pub]     # CA 根密钥对
 *   node auth/ca.mjs issue  --ca <ca.key> --pub <agent.pub> --agent <id> \
 *        [--ttl <secs>] [-o build/agent-cert.json]               # CA 签发 Agent 身份证书
 *   node auth/ca.mjs verify-cert <agent-cert.json> [--ca-pub <ca.pub>]  # exit 0=valid
 */
import { generateKeyPairSync, createPrivateKey, createPublicKey, sign, verify } from "node:crypto";
import { readFileSync, writeFileSync, mkdirSync, chmodSync } from "node:fs";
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

if (cmd === "keygen") {
  const priv = arg("-k", join(HERE, "build", "ca.key")), pub = arg("-p", join(HERE, "build", "ca.pub"));
  mkdirSync(dirname(priv), { recursive: true });
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  writeFileSync(priv, privateKey.export({ type: "pkcs8", format: "pem" }));
  writeFileSync(pub, publicKey.export({ type: "spki", format: "pem" }));
  chmodSync(priv, 0o600);
  console.log("CA keypair written:", priv, "(chmod 600 — only the CA holds it)", "/", pub, "(trust root, publishable)");
  process.exit(0);
}

if (cmd === "issue") {
  const caKey = arg("--ca", join(HERE, "build", "ca.key"));
  const agentPub = arg("--pub", join(HERE, "build", "agent.pub"));
  const agentId = arg("--agent", "lume-agent-001");
  const ttl = parseInt(arg("--ttl", "86400"), 10);
  const out = arg("-o", join(HERE, "build", "agent-cert.json"));
  const caPriv = readFileSync(caKey, "utf8");
  const caPub = readFileSync(caKey.replace(/\.key$/, ".pub"), "utf8");
  const agentPublic = readFileSync(agentPub, "utf8");
  const payload = {
    serial: "cert-" + Math.floor(Date.now() / 1000),
    issuer: "lume-ca-001",
    agent_id: agentId,
    public_key: agentPublic,
    issued_at: Math.floor(Date.now() / 1000),
    expires_at: Math.floor(Date.now() / 1000) + ttl,
  };
  const signature = sign(null, Buffer.from(canon(payload), "utf8"), createPrivateKey(caPriv)).toString("hex");
  const cert = { payload, signature, ca_public_key: caPub };
  mkdirSync(dirname(out), { recursive: true });
  writeFileSync(out, JSON.stringify(cert, null, 2));
  console.log(`certificate issued by CA: agent=${agentId} serial=${payload.serial} ttl=${ttl}s`);
  console.log("  trust chain: CA(lume-ca-001) -> agent " + agentId + " (verify-cert with ca.pub)");
  process.exit(0);
}

if (cmd === "verify-cert") {
  const certFile = argv[1];
  const caPub = arg("--ca-pub", "");
  if (!certFile) { console.error("usage: node auth/ca.mjs verify-cert <agent-cert.json> [--ca-pub <ca.pub>]"); process.exit(2); }
  const cert = JSON.parse(readFileSync(certFile, "utf8"));
  const caPubKey = caPub ? readFileSync(caPub, "utf8") : cert.ca_public_key;
  const sigOk = verify(null, Buffer.from(canon(cert.payload), "utf8"),
    createPublicKey(caPubKey), Buffer.from(cert.signature, "hex"));
  const now = Math.floor(Date.now() / 1000);
  const notExpired = now <= cert.payload.expires_at && now >= cert.payload.issued_at;
  const ok = sigOk && notExpired;
  console.log(`cert ${ok ? "VALID" : "INVALID"} — issuer=${cert.payload.issuer} agent=${cert.payload.agent_id}`);
  console.log(`  CA signature ${sigOk ? "valid" : "INVALID"} · expiry ${notExpired ? "valid" : "EXPIRED"} · public_key ${cert.payload.public_key.slice(0, 40)}...`);
  process.exit(ok ? 0 : 1);
}

console.error("usage: node auth/ca.mjs keygen|issue|verify-cert ...");
process.exit(2);
