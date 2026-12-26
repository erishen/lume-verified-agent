#!/usr/bin/env node
/**
 * keygen.mjs — 生成 Attestation 密钥对（Ed25519），演示私钥/公钥分离。
 * 私钥 build/attest.key（chmod 600，仅签名预言机进程读取），公钥 build/attest.pub（验证端/第三方）。
 * 用法: node attestation/keygen.mjs [-k <privkey> -p <pubkey>]
 */
import { generateKeyPairSync } from "node:crypto";
import { writeFileSync, chmodSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";

const argv = process.argv.slice(2);
const ki = argv.indexOf("-k"), pi = argv.indexOf("-p");
const privFile = ki >= 0 ? argv[ki + 1] : "build/attest.key";
const pubFile = pi >= 0 ? argv[pi + 1] : "build/attest.pub";
mkdirSync(dirname(privFile), { recursive: true });
mkdirSync(dirname(pubFile), { recursive: true });
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
writeFileSync(privFile, privateKey.export({ type: "pkcs8", format: "pem" }));
writeFileSync(pubFile, publicKey.export({ type: "spki", format: "pem" }));
chmodSync(privFile, 0o600);   // 私钥仅属主可读（隔离）
console.log("attestation keypair written:");
console.log("  private:", privFile, "(chmod 600 — only the signing oracle reads it)");
console.log("  public :", pubFile, "(verifier / third party)");
