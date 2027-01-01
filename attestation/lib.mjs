/**
 * lib.mjs — Attestation 共享库（Ed25519 + 契约 canonical）。
 * 契约 canonical：sort_keys + 紧凑分隔符（",",":"）——与 contracts/verify-contract.py 对齐。
 */
import { createHash, createPublicKey, createPrivateKey, sign, verify, constants } from "node:crypto";

export function canon(o) {
  if (o === null) return "null";
  if (typeof o === "number" || typeof o === "boolean") return String(o);
  if (typeof o === "string") return JSON.stringify(o);
  if (Array.isArray(o)) return "[" + o.map(canon).join(",") + "]";
  const keys = Object.keys(o).sort();
  return "{" + keys.map(k => JSON.stringify(k) + ":" + canon(o[k])).join(",") + "}";
}
export function sha(o) {
  const s = typeof o === "string" ? o : canon(o);
  return createHash("sha256").update(s, "utf8").digest("hex");
}

// 待签 payload：evidence 去掉 signature + attestation（二者都是附加，不参与链不变量）
export function attestationPayload(evidence) {
  const copy = JSON.parse(JSON.stringify(evidence));
  delete copy.signature;
  delete copy.attestation;
  delete copy.trusted_timestamp;   // 附加背书字段互不参与彼此签名，避免 sign/stamp 顺序循环依赖
  return canon(copy);
}

export function ed25519Sign(payload, pem) {
  const key = createPrivateKey(pem);
  return sign(null, Buffer.from(payload, "utf8"), key).toString("hex");
}
export function ed25519Verify(payload, sigHex, pubPem) {
  const key = createPublicKey(pubPem);
  return verify(null, Buffer.from(payload, "utf8"), key, Buffer.from(sigHex, "hex"));
}
