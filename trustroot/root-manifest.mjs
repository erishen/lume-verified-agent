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
 *                          signature: ed25519(canon(manifest 去 signature)) }
 *
 * 执行侧/消费方在**首次带外登记**时 pin 住 B 的 root.pub（`--root-pub`），之后每次校验清单
 * 都必须用 pin 的根公钥验签，并核对清单摘要与拿到的文件一致——B 的信任根密钥轮换或
 * 清单被改写都会失败，直到运维者显式重新 pin。
 *
 * 用法:
 *   node trustroot/root-manifest.mjs keygen -k <root.key> -p <root.pub>
 *   node trustroot/root-manifest.mjs create --dir <public-dir> --key <root.key> [--key-id root-key-1] [--epoch N] [-o root-manifest.json]
 *   node trustroot/root-manifest.mjs verify <root-manifest.json> --root-pub <root.pub> [--dir <public-dir>]
 *   exit 0 = ROOT MANIFEST OK；2 = BROKEN / 参数错误
 */
import { generateKeyPairSync, createPrivateKey, createPublicKey, sign, verify } from "node:crypto";
import { readFileSync, writeFileSync, mkdirSync, chmodSync, existsSync } from "node:fs";
import { createHash } from "node:crypto";
import { dirname, join } from "node:path";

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

const ARTIFACTS = [
  ["attest_pub", "attest.pub"],
  ["ts_pub", "ts.pub"],
  ["exec_keyring", "exec-keys.json"],
];

function artifactEntries(dir) {
  const out = {};
  for (const [name, file] of ARTIFACTS) {
    const bytes = readFileSync(join(dir, file));
    out[name] = { path: file, sha256: sha256Hex(bytes), bytes: bytes.length };
  }
  return out;
}

if (cmd === "keygen") {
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

if (cmd === "create") {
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
  manifest.signature = signManifest(manifest, readFileSync(key, "utf8"));
  writeFileSync(out, JSON.stringify(manifest, null, 2));
  writeFileSync(epochFile, String(epoch));
  console.log(`root manifest created: epoch=${epoch} root_key_id=${keyId} artifacts=${Object.keys(manifest.artifacts).length} -> ${out}`);
  process.exit(0);
}

if (cmd === "verify") {
  const mf = argv[1];
  const pubFile = arg("--root-pub", "");
  const dir = arg("--dir", "");
  if (!mf || !pubFile) {
    console.error("usage: node trustroot/root-manifest.mjs verify <root-manifest.json> --root-pub <root.pub> [--dir <public-dir>]");
    process.exit(2);
  }
  let manifest;
  try { manifest = JSON.parse(readFileSync(mf, "utf8")); } catch (e) {
    console.log("ROOT MANIFEST BROKEN (unreadable manifest)"); process.exit(2);
  }
  if (manifest.schema !== ROOT_MANIFEST_SCHEMA) {
    console.log(`ROOT MANIFEST BROKEN (unsupported schema: ${manifest.schema})`); process.exit(2);
  }
  const sigOk = verifyManifest(manifest, manifest.signature, readFileSync(pubFile, "utf8"));
  if (!sigOk) {
    console.log("ROOT MANIFEST BROKEN (signature INVALID against pinned root public key)"); process.exit(2);
  }
  if (dir) {
    for (const [name, file] of ARTIFACTS) {
      const e = manifest.artifacts?.[name];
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
  console.log(`ROOT MANIFEST OK — epoch=${manifest.epoch} root_key_id=${manifest.root_key_id} artifacts=${Object.keys(manifest.artifacts || {}).length} (ed25519 verified against pinned root public key)`);
  process.exit(0);
}

console.error("usage: node trustroot/root-manifest.mjs keygen|create|verify ...");
process.exit(2);
