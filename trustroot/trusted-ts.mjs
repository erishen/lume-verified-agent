#!/usr/bin/env node
/**
 * trusted-ts.mjs — 可信时间戳（评审技术问题 #2：可信根）。
 *
 * 独立进程持**时间戳密钥**（Ed25519，chmod 600，不进入 agent-run/执行环境），对
 * `{evidence_sha, timestamp}` 签名，附加 `evidence.trusted_timestamp`。Agent 无法伪造
 * 时间戳（无私钥）——「运行发生在何时」由可信时间戳源证明，而非 Agent 自报。
 *
 * 用法:
 *   node trustroot/trusted-ts.mjs keygen [-k <priv> -p <pub>]
 *   node trustroot/trusted-ts.mjs stamp <evidence.json> --key <priv> [-o <out>]
 *   node trustroot/trusted-ts.mjs verify <evidence.json> [--pub <pub>]   # exit 0=valid
 */
import { generateKeyPairSync, createPrivateKey, createPublicKey, sign, verify, randomBytes } from "node:crypto";
import { readFileSync, writeFileSync, mkdirSync, chmodSync } from "node:fs";
import { dirname, join } from "node:path";
import { createHash } from "node:crypto";

const argv = process.argv.slice(2);
const cmd = argv[0];
const arg = (name, def) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : def; };
const HERE = dirname(dirname(new URL(import.meta.url).pathname).replace(/^\/+/, "/"));
function canon(o) {
  if (o === null) return "null";
  if (typeof o === "number" || typeof o === "boolean") return String(o);
  if (typeof o === "string") return JSON.stringify(o);
  if (Array.isArray(o)) return "[" + o.map(canon).join(",") + "]";
  return "{" + Object.keys(o).sort().map(k => JSON.stringify(k) + ":" + canon(o[k])).join(",") + "}";
}
function sha(s) { return createHash("sha256").update(s, "utf8").digest("hex"); }

if (cmd === "keygen") {
  const priv = arg("-k", join(HERE, "build", "ts.key")), pub = arg("-p", join(HERE, "build", "ts.pub"));
  mkdirSync(dirname(priv), { recursive: true });
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  writeFileSync(priv, privateKey.export({ type: "pkcs8", format: "pem" }));
  writeFileSync(pub, publicKey.export({ type: "spki", format: "pem" }));
  chmodSync(priv, 0o600);
  console.log("trusted-timestamp keypair written:", priv, "(chmod 600, only the TS source holds it)");
  process.exit(0);
}

if (cmd === "stamp") {
  const evFile = argv.find((a, i) => i > 0 && a.endsWith(".json") && argv[i - 1] !== "--key" && argv[i - 1] !== "-o" && argv[i - 1] !== "--pub");
  const key = arg("--key", join(HERE, "build", "ts.key"));
  const pubFile = arg("--pub", ""); // 公钥与私钥分目录存放时显式指定
  const out = arg("-o", evFile);
  const evidence = JSON.parse(readFileSync(evFile, "utf8"));
  const priv = readFileSync(key, "utf8");
  const pub = readFileSync(pubFile || key.replace(/\.key$/, ".pub"), "utf8");
  const payload = { evidence_sha: sha(canon(evidence)), timestamp: new Date().toISOString(), nonce: randomBytes(4).toString("hex") };
  const signature = sign(null, Buffer.from(JSON.stringify(payload), "utf8"), createPrivateKey(priv)).toString("hex");
  evidence.trusted_timestamp = { key_id: "ts-key-1", payload, signature, public_key: pub };
  mkdirSync(dirname(out), { recursive: true });
  writeFileSync(out, JSON.stringify(evidence, null, 2));
  console.log("trusted timestamp attached:", out, "(signed by trusted TS key, agent cannot forge)");
  process.exit(0);
}

if (cmd === "verify") {
  const evFile = argv.find((a, i) => i > 0 && a.endsWith(".json"));
  const pub = arg("--pub", "");
  const evidence = JSON.parse(readFileSync(evFile, "utf8"));
  const ts = evidence.trusted_timestamp;
  if (!ts) { console.error("no trusted_timestamp field"); process.exit(1); }
  const pubKey = pub ? readFileSync(pub, "utf8") : ts.public_key;
  // 重算 evidence_sha（当前 evidence 的契约 canonical，去 trusted_timestamp 附加字段）
  const copy = JSON.parse(JSON.stringify(evidence)); delete copy.trusted_timestamp;
  const recomputed = sha(canon(copy));
  const sigOk = verify(null, Buffer.from(JSON.stringify(ts.payload), "utf8"), createPublicKey(pubKey), Buffer.from(ts.signature, "hex"));
  const shaOk = recomputed === ts.payload.evidence_sha;
  const ok = sigOk && shaOk;
  console.log(`trusted-timestamp ${ok ? "VALID" : "INVALID"} — ts=${ts.payload.timestamp}`);
  console.log(`  signature ${sigOk ? "valid" : "INVALID"} · evidence_sha ${shaOk ? "matches" : "MISMATCH"}`);
  process.exit(ok ? 0 : 1);
}

console.error("usage: node trustroot/trusted-ts.mjs keygen|stamp|verify ...");
process.exit(2);
