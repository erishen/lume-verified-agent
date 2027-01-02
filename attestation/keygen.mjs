#!/usr/bin/env node
/**
 * keygen.mjs — 生成 Attestation 密钥对（Ed25519），演示私钥/公钥分离。
 * 私钥 build/attest.key（chmod 600，仅签名预言机进程读取），公钥 build/attest.pub（验证端/第三方）。
 *
 * 口令加密私钥（推荐，低成本加固）：`--encrypt` 把私钥写成 PKCS#8 加密 PEM（AES-256-CBC + PBKDF2），
 * 口令来自 `LUME_KEY_PASSPHRASE`（或 `--passphrase-env <VAR>`）；文件头为 `ENCRYPTED PRIVATE KEY`，
 * 文件本身（备份、快照、误拷）没有口令无法使用。
 *
 * 用法: node attestation/keygen.mjs [-k <privkey> -p <pubkey>] [--encrypt [--passphrase-env <VAR>]]
 */
import { generateKeyPairSync } from "node:crypto";
import { writeFileSync, chmodSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";

const argv = process.argv.slice(2);
const arg = (name) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : undefined; };
const ki = argv.indexOf("-k"), pi = argv.indexOf("-p");
const privFile = ki >= 0 ? argv[ki + 1] : "build/attest.key";
const pubFile = pi >= 0 ? argv[pi + 1] : "build/attest.pub";
const encrypt = argv.includes("--encrypt");
const passEnv = arg("--passphrase-env") || "LUME_KEY_PASSPHRASE";

mkdirSync(dirname(privFile), { recursive: true });
mkdirSync(dirname(pubFile), { recursive: true });
const { privateKey, publicKey } = generateKeyPairSync("ed25519");

let privPem;
if (encrypt) {
  const passphrase = process.env[passEnv];
  if (!passphrase) {
    console.error(`keygen: --encrypt requires passphrase in env ${passEnv} (not on argv; never written to disk by this tool)`);
    process.exit(2);
  }
  privPem = privateKey.export({ type: "pkcs8", format: "pem", cipher: "aes-256-cbc", passphrase });
} else {
  privPem = privateKey.export({ type: "pkcs8", format: "pem" });
}
writeFileSync(privFile, privPem);
writeFileSync(pubFile, publicKey.export({ type: "spki", format: "pem" }));
chmodSync(privFile, 0o600);   // 私钥仅属主可读（隔离）
console.log("attestation keypair written:");
console.log("  private:", privFile, `(chmod 600, ${encrypt ? "ENCRYPTED PKCS#8 (AES-256-CBC)" : "plaintext"} — only the signing oracle reads it)`);
console.log("  public :", pubFile, "(verifier / third party)");
if (encrypt) console.log(`  passphrase: supplied via env ${passEnv} (not stored; pass the same env var to the oracle)`);
