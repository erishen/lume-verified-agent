#!/usr/bin/env node
/**
 * signing-oracle.mjs — Attestation 签名预言机（方案 A，私钥隔离，不依赖 TEE 硬件）。
 *
 * 独立进程：私钥只在此进程/文件内读取，**不进入 agent-run / 执行环境**——模拟远端签名服务。
 * 对 evidence（去掉 signature/attestation 的 canonical）做 Ed25519 签名，写入
 * evidence.attestation（附加字段，不改变 events[]/chain 结构）。参考 docs/design-p2.md §3.2。
 *
 * 私钥可为口令加密 PEM（`ENCRYPTED PRIVATE KEY`）：口令来自 `LUME_ORACLE_PASSPHRASE` 或
 * `--passphrase-fd <n>`（从 fd 读一行）或 TTY 隐藏输入——**不接受 argv 里的口令**。
 *
 * 用法: node attestation/signing-oracle.mjs sign <evidence.json> --key <privkey> [--pub <pubkey>] [-o <out>]
 *   -o 缺省则原地写回 evidence（附加 attestation 字段）；--pub 用于公钥与私钥分目录存放的信任根。
 */
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { attestationPayload, sha, ed25519Sign, isEncryptedPem, readPassphrase } from "./lib.mjs";

const argv = process.argv.slice(2);
if (argv[0] !== "sign" || !argv.includes("--key")) {
  console.error("usage: node attestation/signing-oracle.mjs sign <evidence.json> --key <privkey> [--pub <pubkey>] [-o <out>]");
  process.exit(2);
}
const evFile = argv.find((a, i) => i > 0 && a.endsWith(".json") && argv[i - 1] !== "--key" && argv[i - 1] !== "-o" && argv[i - 1] !== "--pub");
const ki = argv.indexOf("--key");
const privFile = argv[ki + 1];
const pi = argv.indexOf("--pub");
const pubFile = pi >= 0 ? argv[pi + 1] : privFile.replace(/\.key$/, ".pub");
const oi = argv.indexOf("-o");
const outFile = oi >= 0 ? argv[oi + 1] : evFile;
const fdi = argv.indexOf("--passphrase-fd");
const passphraseFd = fdi >= 0 ? argv[fdi + 1] : undefined;

const evidence = JSON.parse(readFileSync(evFile, "utf8"));
const payload = attestationPayload(evidence);          // canonical（去 signature/attestation）
const priv = readFileSync(privFile, "utf8");
let signature;
if (isEncryptedPem(priv)) {
  const passphrase = await readPassphrase("LUME_ORACLE_PASSPHRASE", passphraseFd);
  if (passphrase === undefined) {
    console.error("signing-oracle: key is passphrase-encrypted; set LUME_ORACLE_PASSPHRASE, pass --passphrase-fd, or run interactively");
    process.exit(2);
  }
  try {
    signature = ed25519Sign(payload, priv, passphrase);
  } catch {
    console.error("signing-oracle: cannot decrypt private key (wrong passphrase?)");
    process.exit(2);
  }
} else {
  signature = ed25519Sign(payload, priv);
}
evidence.attestation = {
  algo: "ed25519-signing-oracle",
  signer: "local-signing-oracle",                      // 参考实现：本机独立进程；生产为远端服务 URL
  key_id: "attest-key-1",
  public_key: readFileSync(pubFile, "utf8"),  // 参考：嵌入公钥
  signed_payload_sha: sha(payload),
  signature,
};
mkdirSync(dirname(outFile), { recursive: true });
writeFileSync(outFile, JSON.stringify(evidence, null, 2));
console.log("attestation signed:", outFile, "(Ed25519, private key stays in the oracle process)");
