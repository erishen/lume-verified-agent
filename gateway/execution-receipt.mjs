/**
 * execution-receipt.mjs — 执行宿主签名回执（Gateway Observation ↔ Server Execution Record 绑定）。
 *
 * 网关在授权 execute 时，由**执行宿主**对本次执行记录签名（Ed25519）：
 *   payload = { schema, seq, tool:"execute", program_sha256, data_sha256,
 *               stdout_sha256, exit, gate_verdict, executed_at, host }
 * 网关把回执写入会话记录 → collector 写入 evidence.execution.receipt。
 * 验证侧用**外部执行宿主公钥**（--pub）独立验签，不信任 evidence 内嵌 public_key。
 *
 * 私钥只由网关进程读取（--exec-key，chmod 600）；验证侧只接触公钥。
 */
import { generateKeyPairSync } from "node:crypto";
import { readFileSync, writeFileSync, chmodSync, mkdirSync, existsSync } from "node:fs";
import { dirname } from "node:path";
import { canon, sha, ed25519Sign, ed25519Verify } from "../attestation/lib.mjs";

export function ensureExecKey(keyFile, pubFile) {
  if (existsSync(keyFile) && existsSync(pubFile))
    return { priv: readFileSync(keyFile, "utf8"), pub: readFileSync(pubFile, "utf8") };
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  mkdirSync(dirname(keyFile), { recursive: true });
  mkdirSync(dirname(pubFile), { recursive: true });
  writeFileSync(keyFile, privateKey.export({ type: "pkcs8", format: "pem" }));
  writeFileSync(pubFile, publicKey.export({ type: "spki", format: "pem" }));
  chmodSync(keyFile, 0o600);
  return { priv: readFileSync(keyFile, "utf8"), pub: readFileSync(pubFile, "utf8") };
}

export function signExecutionReceipt(privPem, pubPem, payload, keyId = "exec-host-key-1") {
  const full = { schema: "lume-execution-receipt/1", tool: "execute", ...payload };
  return {
    algo: "ed25519-execution-receipt",
    key_id: keyId,
    host: full.host,
    public_key: pubPem,
    payload: full,
    signature: ed25519Sign(canon(full), privPem),
  };
}

// 本地自洽检查（用 receipt 内嵌公钥，仅用于 collector 标注 binding）；
// 独立验签必须用 attestation/verify-receipt.mjs --pub（外部可信公钥）。
export function checkReceiptSelfConsistency(receipt) {
  if (!receipt || !receipt.payload || !receipt.public_key || !receipt.signature) return false;
  try { return ed25519Verify(canon(receipt.payload), receipt.signature, receipt.public_key); } catch { return false; }
}

export { canon, sha };
