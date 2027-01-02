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

// 通用签名/验签：按密钥类型分派（ed25519 → EdDSA；ec prime256v1 → ECDSA-SHA256）。
// 云 KMS（阿里云/腾讯云）普遍支持 EC_P256 + ECDSA_SHA_256（对 32 字节摘要签名），
// 因此 attestation 支持 ECDSA P-256 签名路径；Ed25519 本地/腾讯 KMS 路径保持兼容。
export function keyAlgo(pubPem) {
  const key = createPublicKey(pubPem);
  const t = key.asymmetricKeyType;
  if (t === "ed25519") return "ed25519";
  if (t === "ec") {
    const crv = key.asymmetricKeyDetails && key.asymmetricKeyDetails.namedCurve;
    if (crv === "prime256v1") return "ecdsa-p256";
  }
  return `unsupported:${t}`;
}
export function signWithKey(payload, privPem) {
  const key = createPrivateKey(privPem);
  const t = key.asymmetricKeyType;
  if (t === "ed25519") return sign(null, Buffer.from(payload, "utf8"), key).toString("hex");
  if (t === "ec") return sign("sha256", Buffer.from(payload, "utf8"), key).toString("hex");
  throw new Error(`unsupported signing key type: ${t}`);
}
export function verifyWithKey(payload, sigHex, pubPem) {
  const key = createPublicKey(pubPem);
  const t = key.asymmetricKeyType;
  if (t === "ed25519") return verify(null, Buffer.from(payload, "utf8"), key, Buffer.from(sigHex, "hex"));
  if (t === "ec") return verify("sha256", Buffer.from(payload, "utf8"), key, Buffer.from(sigHex, "hex"));
  return false;
}
