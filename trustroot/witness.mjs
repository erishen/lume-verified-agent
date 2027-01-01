#!/usr/bin/env node
/**
 * witness.mjs — 第三方见证者（C：阿里云 ECS）的独立验证 + 见证回执。
 *
 * M8–M12 的校验都发生在 A（消费方）身上；A 对 B 的信任来自自己的 pin。
 * 本脚本让**第三台物理机 C**（不同云厂商 / 不同内核 / 独立 pin）也做一遍同样的校验，
 * 并用自己的密钥签一份**见证回执**：
 *
 *   receipt = { schema:"lume-witness-receipt/1", witness_id, manifest_sha256, manifest_epoch,
 *               ca_fingerprint, verified_at, verdict:"VALID",
 *               scope, signature: ed25519(canon(receipt 去 signature)) }
 *
 *   `attest`：C 上用 **C 自己的 pin**（$PUB/root-ca.crt + 首次登记记录 enrollment.json）校验
 *             B 的 root-manifest.json + 工件摘要 + CRL（调 root-manifest.mjs verify --root-ca --dir），
 *             通过才签回执；不通过 → `WITNESS REJECTED`（exit 2，不签）。
 *   `verify`：A 用 **C 的 pin 公钥**（build/pinned-witness.pub）验回执签名，并核对回执里的
 *             manifest_sha256 / ca_fingerprint / epoch 与 A 自己拿到的清单/CA 一致
 *             → `WITNESS OK` / `WITNESS BROKEN`。
 *
 * 诚实口径：C 与 A/B 仍是同一运维者（同一 SSH 密钥）；C 拿到的 B 工件由 A 经 SSH 中转；
 * 见证回执只证明「C 在它自己的 pin 下独立校验了这份清单字节」，不替代硬件信任根。
 *
 * 用法:
 *   node trustroot/witness.mjs keygen -k <witness.key> -p <witness.pub>
 *   node trustroot/witness.mjs attest --manifest <root-manifest.json> --ca-cert <root-ca.crt> --dir <public-dir> \
 *        --enrollment <enrollment.json> --key <witness.key> --key-id witness-c-1 [--out <receipt.json>]
 *   node trustroot/witness.mjs verify --receipt <receipt.json> --pub <witness.pub> --manifest <root-manifest.json> --ca-cert <ca.crt>
 *   exit 0 = WITNESS OK / ATTESTED；2 = REJECTED / BROKEN / 参数错误
 */
import { generateKeyPairSync, createPrivateKey, createPublicKey, sign, verify, createHash } from "node:crypto";
import { readFileSync, writeFileSync, writeSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { canon } from "./root-manifest.mjs";
import { certDerSha256 } from "./pki.mjs";

const argv = process.argv.slice(2);
const cmd = argv[0];
const arg = (name, def) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : def; };
const HERE = dirname(new URL(import.meta.url).pathname);
export const WITNESS_SCHEMA = "lume-witness-receipt/1";

// 用同步写入：console.log/console.error 在管道下是异步的，紧跟 process.exit 可能丢输出
const out = (msg) => writeSync(1, msg + "\n");
const err = (msg) => writeSync(2, msg + "\n");
function sha256Hex(b) { return createHash("sha256").update(b).digest("hex"); }
function nodeRun(script, args) {
  const r = spawnSync(process.execPath, [join(HERE, script), ...args], { encoding: "utf8" });
  return { status: r.status, out: ((r.stdout || "") + (r.stderr || "")).trim() };
}
function receiptPayload(r) {
  const copy = JSON.parse(JSON.stringify(r));
  delete copy.signature;
  return canon(copy);
}

if (cmd === "keygen") {
  const k = arg("-k"), p = arg("-p");
  if (!k || !p) { err("usage: witness.mjs keygen -k <witness.key> -p <witness.pub>"); process.exit(2); }
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  writeFileSync(k, privateKey.export({ type: "pkcs8", format: "pem" }));
  writeFileSync(p, publicKey.export({ type: "spki", format: "pem" }));
  out(`MARK_WITNESS_KEYGEN: ${p}`);
  process.exit(0);
}

if (cmd === "attest") {
  const manifestFile = arg("--manifest"), caCert = arg("--ca-cert"), dir = arg("--dir");
  const enrollment = arg("--enrollment"), keyFile = arg("--key"), keyId = arg("--key-id", "witness-1");
  const outFile = arg("--out");
  if (!manifestFile || !caCert || !dir || !enrollment || !keyFile) {
    err("usage: witness.mjs attest --manifest <f> --ca-cert <f> --dir <dir> --enrollment <f> --key <f> --key-id <id> [--out <f>]");
    process.exit(2);
  }
  // C 自己的 pin 校验：清单（链 + 摘要 + CRL）必须通过
  const rm = nodeRun("root-manifest.mjs", ["verify", manifestFile, "--root-ca", caCert, "--dir", dir]);
  if (rm.status !== 0 || !rm.out.includes("ROOT MANIFEST OK")) {
    out(`WITNESS REJECTED — root manifest verify failed: ${rm.out.split("\n")[0]}`);
    process.exit(2);
  }
  // C 自己的首次登记记录必须与 pin 的 CA 一致
  const en = nodeRun("pki.mjs", ["verify-enrollment", "--cert", caCert, "--enrollment", enrollment]);
  if (en.status !== 0 || !en.out.includes("ENROLLMENT OK")) {
    out(`WITNESS REJECTED — pin enrollment verify failed: ${en.out.split("\n")[0]}`);
    process.exit(2);
  }
  const manifestBytes = readFileSync(manifestFile);
  const manifest = JSON.parse(manifestBytes.toString("utf8"));
  const caPem = readFileSync(caCert, "utf8");
  const payload = {
    schema: WITNESS_SCHEMA,
    witness_id: keyId,
    manifest_sha256: sha256Hex(manifestBytes),
    manifest_epoch: manifest.epoch ?? null,
    ca_fingerprint: "sha256:" + certDerSha256(caPem),
    verified_at: new Date().toISOString(),
    verdict: "VALID",
    scope: "independent verification on a third distinct physical machine against the witness's own out-of-band pinned root CA",
  };
  const sig = sign(null, Buffer.from(canon(payload), "utf8"), createPrivateKey(readFileSync(keyFile, "utf8")));
  const receipt = { ...payload, signature: sig.toString("hex") };
  const text = JSON.stringify(receipt, null, 2);
  if (outFile) writeFileSync(outFile, text); else out(text);
  out(`WITNESS ATTESTED — ${keyId} manifest_sha256=${payload.manifest_sha256} ca=${payload.ca_fingerprint}`);
  process.exit(0);
}

if (cmd === "verify") {
  const receiptFile = arg("--receipt"), pubFile = arg("--pub");
  const manifestFile = arg("--manifest"), caCert = arg("--ca-cert");
  if (!receiptFile || !pubFile || !manifestFile || !caCert) {
    err("usage: witness.mjs verify --receipt <f> --pub <witness.pub> --manifest <root-manifest.json> --ca-cert <ca.crt>");
    process.exit(2);
  }
  let receipt, manifestBytes, caPem;
  try {
    receipt = JSON.parse(readFileSync(receiptFile, "utf8"));
    manifestBytes = readFileSync(manifestFile);
    caPem = readFileSync(caCert, "utf8");
  } catch (e) {
    out(`WITNESS BROKEN (unreadable input: ${e.message})`);
    process.exit(2);
  }
  if (receipt.schema !== WITNESS_SCHEMA || !/^[0-9a-f]{128}$/.test(receipt.signature || "")) {
    out("WITNESS BROKEN (malformed receipt)");
    process.exit(2);
  }
  let sigOk = false;
  try {
    sigOk = verify(null, Buffer.from(receiptPayload(receipt), "utf8"),
      createPublicKey(readFileSync(pubFile, "utf8")), Buffer.from(receipt.signature, "hex"));
  } catch { sigOk = false; }
  if (!sigOk) { out("WITNESS BROKEN (receipt signature INVALID against the pinned witness key)"); process.exit(2); }
  const mfSha = sha256Hex(manifestBytes);
  if (receipt.manifest_sha256 !== mfSha) {
    out(`WITNESS BROKEN (receipt manifest_sha256 ${receipt.manifest_sha256} != manifest bytes ${mfSha})`);
    process.exit(2);
  }
  const caFp = "sha256:" + certDerSha256(caPem);
  if (receipt.ca_fingerprint !== caFp) {
    out(`WITNESS BROKEN (receipt ca_fingerprint ${receipt.ca_fingerprint} != pinned CA ${caFp})`);
    process.exit(2);
  }
  const epoch = JSON.parse(manifestBytes.toString("utf8")).epoch ?? null;
  if (receipt.manifest_epoch !== epoch) {
    out(`WITNESS BROKEN (receipt manifest_epoch ${receipt.manifest_epoch} != manifest epoch ${epoch})`);
    process.exit(2);
  }
  out(`WITNESS OK — witness=${receipt.witness_id} manifest_sha256=${mfSha} epoch=${epoch} ca=${caFp} verified_at=${receipt.verified_at}`);
  process.exit(0);
}

err("usage: node trustroot/witness.mjs keygen|attest|verify ...");
process.exit(2);
