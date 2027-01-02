#!/usr/bin/env node
/**
 * verify-attestation.mjs — Attestation 验证器（第三方独立验证，用外部可信公钥）。
 *
 * 用 `--pub` 提供的外部可信公钥验证 evidence.attestation 的签名（Ed25519 或 ECDSA P-256，按公钥类型分派），
 * 并重算 signed_payload_sha（payload = canonical(evidence 去 signature/attestation)）。
 * 私钥从不出现——验证只依赖公钥。参考 docs/design-p2.md §3。
 *
 * 用法: node attestation/verify-attestation.mjs verify <evidence.json> --pub <pubkey>
 *   exit 0 = ATTESTATION OK；1 = 无 attestation（L0/L1，跳过）；2 = 验签失败/结构错误。
 */
import { readFileSync } from "node:fs";
import { attestationPayload, sha, verifyWithKey, keyAlgo } from "./lib.mjs";

const argv = process.argv.slice(2);
if (argv[0] !== "verify" || !argv.includes("--pub")) {
  console.error("usage: node attestation/verify-attestation.mjs verify <evidence.json> --pub <pubkey>");
  process.exit(2);
}
const evFile = argv.find((a, i) => i > 0 && a.endsWith(".json") && argv[i - 1] !== "--pub");
const pi = argv.indexOf("--pub");
const pubFile = argv[pi + 1];

const evidence = JSON.parse(readFileSync(evFile, "utf8"));
const at = evidence.attestation;
if (!at) { console.log("no attestation (L0/L1 — not attested; skipping)"); process.exit(1); }

const pub = readFileSync(pubFile, "utf8");
const payload = attestationPayload(evidence);
const payloadSha = sha(payload);
const shaOk = at.signed_payload_sha === payloadSha;
const algo = keyAlgo(pub);
const sigOk = verifyWithKey(payload, at.signature, pub);
if (shaOk && sigOk) {
  console.log(`ATTESTATION OK — ${algo} verified against external public key (signed_payload_sha matches)`);
  process.exit(0);
}
console.log("ATTESTATION BROKEN" + (shaOk ? "" : " (signed_payload_sha MISMATCH)") + (sigOk ? "" : " (signature INVALID)"));
process.exit(2);
