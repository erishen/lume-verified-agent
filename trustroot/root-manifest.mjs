#!/usr/bin/env node
/**
 * root-manifest.mjs — 信任根引导清单（root manifest）+ 根公钥带外 pin。
 *
 * 跨物理机信任根分离里，验证侧 B 的 attest.pub / ts.pub / exec-keys.json 是「信任的起点」。
 * 若直接信任「经 SSH 拿到的文件」，B 上的文件一旦被替换（或传输被替换），验证侧就失去意义。
 * 本脚本让 B 用**根私钥**（root.key，0700 root，只在 B）对清单签名：
 *
 *   root-manifest.json = { schema, root_key_id, epoch, generated_at,
 *                          artifacts: { attest_pub, ts_pub, exec_keyring: {path, sha256, bytes} },
 *                          pki: { signer_cert, ca_cert_sha256 },   // PKI 模式（--signer-cert/--ca-cert）
 *                          artifacts 可含 ca_crl（root-ca.crl，CA 签的吊销列表）
 *                          signature: ed25519(canon(manifest 去 signature)) }
 *
 * 两种校验模式：
 *   --root-pub <root.pub>  裸根公钥 pin（M8，TOFU）
 *   --root-ca  <ca.crt>    **PKI 模式（M9）**：signer_cert 链到 pin 的根 CA（含有效期，
 *                          可 `--at <epoch>` 做过期测试）→ 证书公钥验签清单 → 核对摘要；
 *                          清单的 ca_cert_sha256 必须绑定到该 CA（换 CA 即失效）；
 *                          `--crl <crl.pem>` 或 `--dir` 下存在 root-ca.crl 时同时做 CRL 吊销检查（M10）
 *
 * 执行侧/消费方在**首次带外登记**时 pin 住 B 的 root.pub（`--root-pub`），之后每次校验清单
 * 都必须用 pin 的根公钥验签，并核对清单摘要与拿到的文件一致——B 的信任根密钥轮换或
 * 清单被改写都会失败，直到运维者显式重新 pin。
 *
 * 用法:
 *   node trustroot/root-manifest.mjs keygen -k <root.key> -p <root.pub>
 *   node trustroot/root-manifest.mjs create --dir <public-dir> --key <root.key> [--key-id root-key-1] [--epoch N] [--signer-cert <root-leaf.crt> --ca-cert <ca.crt>] [-o root-manifest.json]
 *   node trustroot/root-manifest.mjs verify <root-manifest.json> --root-pub <root.pub> [--dir <public-dir>]
 *   node trustroot/root-manifest.mjs verify <root-manifest.json> --root-ca <ca.crt> [--next-ca <ca.crt>] [--at <epoch>] [--crl <crl.pem>] [--dir <public-dir>]
 *      --next-ca：根 CA 轮换过渡期登记的 next pin——清单 CA 绑定匹配 next pin 时用它校验（输出 pin=next）
 *   exit 0 = ROOT MANIFEST OK；2 = BROKEN / 参数错误
 */
import { generateKeyPairSync, createPrivateKey, createPublicKey, sign, verify, X509Certificate } from "node:crypto";
import { chainVerify, certDerSha256 } from "./pki.mjs";
import { readFileSync, writeFileSync, mkdirSync, chmodSync, existsSync } from "node:fs";
import { createHash } from "node:crypto";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";

// 只在作为主脚本运行时执行 CLI（被 witness.mjs 等 import 时不能触发）
const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
const argv = process.argv.slice(2);
const cmd = argv[0];
const arg = (name, def) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : def; };
const HERE = dirname(dirname(new URL(import.meta.url).pathname).replace(/^\/+/, "/"));

export const ROOT_MANIFEST_SCHEMA = "lume-root-manifest/1";

export function canon(o) {
  if (o === null) return "null";
  if (typeof o === "number" || typeof o === "boolean") return String(o);
  if (typeof o === "string") return JSON.stringify(o);
  if (Array.isArray(o)) return "[" + o.map(canon).join(",") + "]";
  return "{" + Object.keys(o).sort().map(k => JSON.stringify(k) + ":" + canon(o[k])).join(",") + "}";
}
export function sha256Hex(bytes) { return createHash("sha256").update(bytes).digest("hex"); }

// 待签 payload：manifest 去掉 signature（签名不覆盖自身）
export function manifestPayload(manifest) {
  const copy = JSON.parse(JSON.stringify(manifest));
  delete copy.signature;
  return canon(copy);
}

export function signManifest(manifest, privPem) {
  const key = createPrivateKey(privPem);
  return sign(null, Buffer.from(manifestPayload(manifest), "utf8"), key).toString("hex");
}

export function verifyManifest(manifest, sigHex, pubPem) {
  try {
    const key = createPublicKey(pubPem);
    return verify(null, Buffer.from(manifestPayload(manifest), "utf8"), key, Buffer.from(String(sigHex || ""), "hex"));
  } catch {
    return false;
  }
}

/** 用证书公钥验签清单 */
export function verifyManifestWithCert(manifest, sigHex, certPem) {
  try {
    const key = new X509Certificate(certPem).publicKey;
    return verify(null, Buffer.from(manifestPayload(manifest), "utf8"), key, Buffer.from(String(sigHex || ""), "hex"));
  } catch {
    return false;
  }
}

const ARTIFACTS = [
  ["attest_pub", "attest.pub"],
  ["ts_pub", "ts.pub"],
  ["exec_keyring", "exec-keys.json"],
  ["ca_crl", "root-ca.crl"], // 可选：CA 签的吊销列表（存在才纳入清单）
];

function artifactEntries(dir) {
  const out = {};
  for (const [name, file] of ARTIFACTS) {
    const f = join(dir, file);
    if (!existsSync(f)) continue;
    const bytes = readFileSync(f);
    out[name] = { path: file, sha256: sha256Hex(bytes), bytes: bytes.length };
  }
  return out;
}

if (isMain && cmd === "keygen") {
  const priv = arg("-k", join(HERE, "build", "root.key")), pub = arg("-p", join(HERE, "build", "root.pub"));
  mkdirSync(dirname(priv), { recursive: true });
  mkdirSync(dirname(pub), { recursive: true });
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  writeFileSync(priv, privateKey.export({ type: "pkcs8", format: "pem" }));
  writeFileSync(pub, publicKey.export({ type: "spki", format: "pem" }));
  chmodSync(priv, 0o600);
  console.log("root-manifest keypair written:", priv, "(chmod 600, trust-root host only)");
  process.exit(0);
}

if (isMain && cmd === "create") {
  const dir = arg("--dir", join(HERE, "build"));
  const key = arg("--key", join(HERE, "build", "root.key"));
  const keyId = arg("--key-id", "root-key-1");
  const epochFile = join(dir, ".root-manifest.epoch");
  const epoch = Number(arg("--epoch", existsSync(epochFile) ? readFileSync(epochFile, "utf8").trim() : "0")) + 1;
  const out = arg("-o", join(dir, "root-manifest.json"));
  const manifest = {
    schema: ROOT_MANIFEST_SCHEMA,
    root_key_id: keyId,
    epoch,
    generated_at: new Date().toISOString(),
    artifacts: artifactEntries(dir),
  };
  const signerCert = arg("--signer-cert", "");
  const caCert = arg("--ca-cert", "");
  if (signerCert && caCert) {
    manifest.pki = {
      signer_cert: readFileSync(signerCert, "utf8"),
      ca_cert_sha256: certDerSha256(readFileSync(caCert, "utf8")),
    };
  }
  manifest.signature = signManifest(manifest, readFileSync(key, "utf8"));
  writeFileSync(out, JSON.stringify(manifest, null, 2));
  writeFileSync(epochFile, String(epoch));
  console.log(`root manifest created: epoch=${epoch} root_key_id=${keyId} artifacts=${Object.keys(manifest.artifacts).length} -> ${out}`);
  process.exit(0);
}

if (isMain && cmd === "verify") {
  const mf = argv[1];
  const pubFile = arg("--root-pub", "");
  const caFile = arg("--root-ca", "");
  const crlArg = arg("--crl", "");
  const nextCaFile = arg("--next-ca", "");
  const dir = arg("--dir", "");
  const atArg = arg("--at", "");
  if (!mf || (!pubFile && !caFile)) {
    console.error("usage: node trustroot/root-manifest.mjs verify <root-manifest.json> --root-pub <root.pub> | --root-ca <ca.crt> [--next-ca <ca.crt>] [--at <epoch>] [--dir <public-dir>]");
    process.exit(2);
  }
  let manifest;
  try { manifest = JSON.parse(readFileSync(mf, "utf8")); } catch (e) {
    console.log("ROOT MANIFEST BROKEN (unreadable manifest)"); process.exit(2);
  }
  if (manifest.schema !== ROOT_MANIFEST_SCHEMA) {
    console.log(`ROOT MANIFEST BROKEN (unsupported schema: ${manifest.schema})`); process.exit(2);
  }
  let pinMode = "current";
  if (caFile) {
    // PKI 模式：signer_cert 链到 pin 的根 CA（含有效期）→ 证书公钥验签
    let caPem = readFileSync(caFile, "utf8");
    // 根 CA 轮换过渡期：清单 CA 绑定不匹配 current pin 时，尝试已登记的 next pin
    if (manifest.pki?.ca_cert_sha256 !== certDerSha256(caPem) && nextCaFile) {
      const nextPem = readFileSync(nextCaFile, "utf8");
      if (manifest.pki?.ca_cert_sha256 === certDerSha256(nextPem)) { caPem = nextPem; pinMode = "next"; }
    }
    const signer = manifest.pki?.signer_cert;
    if (!signer) {
      console.log("ROOT MANIFEST BROKEN (no PKI signer_cert in manifest)"); process.exit(2);
    }
    if (manifest.pki.ca_cert_sha256 !== certDerSha256(caPem)) {
      console.log("ROOT MANIFEST BROKEN (manifest CA binding does not match the pinned root CA)"); process.exit(2);
    }
    // CRL 吊销检查：显式 --crl，或 --dir 下的 root-ca.crl（同时要求其摘要在清单里）
    let crlPem = null;
    if (crlArg) {
      crlPem = readFileSync(crlArg, "utf8");
    } else if (dir && existsSync(join(dir, "root-ca.crl")) && manifest.artifacts?.ca_crl) {
      crlPem = readFileSync(join(dir, "root-ca.crl"), "utf8");
    }
    const chain = chainVerify(signer, caPem, atArg ? Number(atArg) : null, crlPem);
    if (!chain.ok) {
      console.log(`ROOT MANIFEST BROKEN (signer cert chain/validity/revocation: ${chain.detail})`); process.exit(2);
    }
    if (!verifyManifestWithCert(manifest, manifest.signature, signer)) {
      console.log("ROOT MANIFEST BROKEN (signature INVALID against signer certificate public key)"); process.exit(2);
    }
  } else {
    const sigOk = verifyManifest(manifest, manifest.signature, readFileSync(pubFile, "utf8"));
    if (!sigOk) {
      console.log("ROOT MANIFEST BROKEN (signature INVALID against pinned root public key)"); process.exit(2);
    }
  }
  if (dir) {
    for (const [name, file] of ARTIFACTS) {
      const e = manifest.artifacts?.[name];
      if (name === "ca_crl" && !e) continue; // CRL 可选：清单未列即不强制
      const f = join(dir, e?.path || file);
      if (!e || !existsSync(f)) {
        console.log(`ROOT MANIFEST BROKEN (artifact ${name} missing or unlisted)`); process.exit(2);
      }
      const bytes = readFileSync(f);
      if (bytes.length !== e.bytes || sha256Hex(bytes) !== e.sha256) {
        console.log(`ROOT MANIFEST BROKEN (artifact ${name} sha256/bytes mismatch)`); process.exit(2);
      }
    }
  }
  const mode = caFile
    ? (pinMode === "next" ? "PKI: signer cert chained to next pinned root CA (rotation)" : "PKI: signer cert chained to pinned root CA")
    : "ed25519 verified against pinned root public key";
  console.log(`ROOT MANIFEST OK — epoch=${manifest.epoch} root_key_id=${manifest.root_key_id} artifacts=${Object.keys(manifest.artifacts || {}).length} (${mode}${pinMode === "next" ? " pin=next" : ""})`);
  process.exit(0);
}

if (isMain) {
  console.error("usage: node trustroot/root-manifest.mjs keygen|create|verify ...");
  process.exit(2);
}
