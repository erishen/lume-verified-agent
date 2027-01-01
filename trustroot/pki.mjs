#!/usr/bin/env node
/**
 * pki.mjs — 跨物理机信任根的 X.509 PKI：根 CA + 叶子证书（attest / ts / root-manifest 签名密钥）。
 *
 * 此前（M8）根公钥是「带外 pin 的裸公钥」（TOFU）。本脚本把它升级为证书链：
 *   - B 上生成自签**根 CA**（ca.key 0700 root，只在 B；ca.crt 公开，0444）；
 *   - 用 CA 给 attest.key / ts.key / root.key 签**叶子证书**（CA:FALSE, digitalSignature,
 *     codeSigning, 有效期）；
 *   - root-manifest.json 由 root.key 签，并携带 signer_cert（root-leaf.crt）与
 *     ca_cert_sha256（绑定到本 CA）；
 *   - A 在**首次带外登记**时 pin 根 CA 证书（build/pinned-root-ca.crt，0444，跨轮持久化），
 *     之后校验：signer_cert 链到 pin 的 CA（openssl verify，含有效期）→ 证书公钥验签清单 →
 *     核对清单摘要；attest/ts 公钥由各自叶子证书认证（证书公钥 == .pub 文件公钥）。
 *
 * 用法:
 *   node trustroot/pki.mjs init-ca --key <ca.key> --cert <ca.crt> [--cn lume-root-ca] [--days 3650]
 *   node trustroot/pki.mjs issue --ca-key <ca.key> --ca-cert <ca.crt> --key <leaf.key> --pub <leaf.pub> --name <name> --cert <leaf.crt> [--days 730]
 *   node trustroot/pki.mjs verify <cert.pem> --ca <ca.crt> [--pub <pub.pem>] [--at <epoch>]
 *   exit 0 = CERT OK；2 = CERT BROKEN
 */
import { createHash, X509Certificate, createPublicKey } from "node:crypto";
import { readFileSync, writeFileSync, existsSync, mkdirSync, chmodSync, mkdtempSync, rmSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
const argv = process.argv.slice(2);
const cmd = argv[0];
const arg = (name, def) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : def; };

function ossl(args, input) {
  return execFileSync("openssl", args, { encoding: "utf8", input, stdio: ["pipe", "pipe", "pipe"] });
}
function sha256(buf) { return createHash("sha256").update(buf).digest("hex"); }

/** epoch → openssl ca 日期格式（YYYYMMDDHHMMSSZ, UTC） */
function fmtDate(epoch) {
  const d = new Date(epoch * 1000);
  const p = (n) => String(n).padStart(2, "0");
  return `${d.getUTCFullYear()}${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}${p(d.getUTCHours())}${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}Z`;
}

/** 证书公钥（SPKI DER）sha256 */
export function certSpkiSha256(certPem) {
  const c = new X509Certificate(certPem);
  return sha256(c.publicKey.export({ type: "spki", format: "der" }));
}
/** 证书 DER（X.509 raw）sha256 —— 不受 PEM 换行/空白差异影响 */
export function certDerSha256(certPem) {
  return sha256(new X509Certificate(certPem).raw);
}
/** .pub（SPKI PEM）公钥 sha256 */
export function pubSpkiSha256(pubPem) {
  return sha256(createPublicKey(pubPem).export({ type: "spki", format: "der" }));
}

/** 用 openssl verify 校验证书链 + 有效期（可指定 --at 时刻做过期测试）。 */
export function chainVerify(certPem, caCertPem, atEpoch = null) {
  const dir = mkdtempSync(join(tmpdir(), "lume-pki-"));
  try {
    const certFile = join(dir, "leaf.pem");
    const caFile = join(dir, "ca.pem");
    writeFileSync(certFile, certPem);
    writeFileSync(caFile, caCertPem);
    const args = ["verify", "-CAfile", caFile, "-partial_chain"];
    if (atEpoch !== null) args.push("-attime", String(atEpoch));
    args.push(certFile);
    try {
      const out = ossl(args);
      return { ok: true, detail: out.trim().split("\n").pop() };
    } catch (e) {
      return { ok: false, detail: ((e.stderr || e.stdout || "") + "").trim().split("\n")[0] || "openssl verify failed" };
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function caConfig(dir, caCert, caKey, extSection) {
  mkdirSync(join(dir, "newcerts"), { recursive: true });
  writeFileSync(join(dir, "index.txt"), "");
  writeFileSync(join(dir, "serial"), "1000\n");
  const cnf = join(dir, "openssl.cnf");
  writeFileSync(cnf, [
    "[ ca ]",
    "default_ca = CA_default",
    "[ CA_default ]",
    `dir = ${dir}`,
    "database = $dir/index.txt",
    "new_certs_dir = $dir/newcerts",
    "serial = $dir/serial",
    caCert ? `certificate = ${caCert}` : "",
    caKey ? `private_key = ${caKey}` : "",
    "default_md = default",
    "policy = policy_any",
    "unique_subject = no",
    "x509_extensions = leaf_ext",
    "[ policy_any ]",
    "commonName = supplied",
    "organizationName = optional",
    extSection,
  ].filter(Boolean).join("\n") + "\n");
  return cnf;
}

if (isMain && cmd === "init-ca") {
  const key = arg("--key"), cert = arg("--cert");
  const cn = arg("--cn", "lume-root-ca");
  const days = Number(arg("--days", "3650"));
  if (!key || !cert) { console.error("usage: pki.mjs init-ca --key <ca.key> --cert <ca.crt>"); process.exit(2); }
  mkdirSync(dirname(key), { recursive: true });
  mkdirSync(dirname(cert), { recursive: true });
  ossl(["genpkey", "-algorithm", "ED25519", "-out", key]);
  // 自签根 CA：notBefore 回拨 10 分钟（容忍两台机器之间的时钟偏差）
  const dir = mkdtempSync(join(tmpdir(), "lume-ca-"));
  try {
    const csr = join(dir, "ca.csr");
    ossl(["req", "-new", "-key", key, "-out", csr, "-subj", `/CN=${cn}/O=lume`]);
    const cnf = caConfig(dir, null, null, `[ ca_ext ]\nbasicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n`);
    const now = Math.floor(Date.now() / 1000);
    ossl(["ca", "-batch", "-notext", "-selfsign", "-keyfile", key, "-in", csr, "-out", cert,
      "-config", cnf, "-extensions", "ca_ext",
      "-startdate", fmtDate(now - 600), "-enddate", fmtDate(now + days * 86400)]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  chmodSync(key, 0o600);
  console.log(`root CA created: ${cert} (days=${days}) — private key ${key} (chmod 600, trust-root host only)`);
  process.exit(0);
}

if (isMain && cmd === "issue") {
  const caKey = arg("--ca-key"), caCert = arg("--ca-cert");
  const leafKey = arg("--key"), leafPub = arg("--pub"), name = arg("--name", "leaf");
  const leafCert = arg("--cert"), days = Number(arg("--days", "730"));
  if (!caKey || !caCert || !leafKey || !leafPub || !leafCert) {
    console.error("usage: pki.mjs issue --ca-key <ca.key> --ca-cert <ca.crt> --key <leaf.key> --pub <leaf.pub> --name <name> --cert <leaf.crt>");
    process.exit(2);
  }
  const dir = mkdtempSync(join(tmpdir(), "lume-pki-"));
  try {
    const csr = join(dir, "leaf.csr");
    ossl(["req", "-new", "-key", leafKey, "-out", csr, "-subj", `/CN=${name}/O=lume`]);
    const cnf = caConfig(dir, caCert, caKey, [
      "[ leaf_ext ]",
      "basicConstraints=critical,CA:FALSE",
      "keyUsage=critical,digitalSignature",
      "extendedKeyUsage=codeSigning",
      "subjectKeyIdentifier=hash",
      "authorityKeyIdentifier=keyid,issuer",
      `subjectAltName=DNS:${name}.lume.local`,
      "",
    ].join("\n"));
    const now = Math.floor(Date.now() / 1000);
    // notBefore 回拨 10 分钟：两台机器存在时钟偏差时，刚签发的证书不会在对方侧「not yet valid」
    ossl(["ca", "-batch", "-notext", "-in", csr, "-out", leafCert,
      "-config", cnf, "-extensions", "leaf_ext",
      "-startdate", fmtDate(now - 600), "-enddate", fmtDate(now + days * 86400)]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  // 证书公钥必须与 .pub 文件公钥一致（否则签发的是另一把钥匙）
  const certSha = certSpkiSha256(readFileSync(leafCert, "utf8"));
  const pubSha = pubSpkiSha256(readFileSync(leafPub, "utf8"));
  if (certSha !== pubSha) {
    console.log(`CERT BROKEN (issued cert public key does not match ${leafPub})`);
    process.exit(2);
  }
  console.log(`leaf cert issued: ${leafCert} (name=${name}, days=${days}, spki=${certSha.slice(0, 16)}…)`);
  process.exit(0);
}

if (isMain && cmd === "verify") {
  const certFile = argv[1];
  const caFile = arg("--ca");
  const pubFile = arg("--pub", "");
  const at = arg("--at", "");
  if (!certFile || !caFile) {
    console.error("usage: pki.mjs verify <cert.pem> --ca <ca.crt> [--pub <pub.pem>] [--at <epoch>]");
    process.exit(2);
  }
  let cert;
  try { cert = readFileSync(certFile, "utf8"); } catch { console.log("CERT BROKEN (cert unreadable)"); process.exit(2); }
  const chain = chainVerify(cert, readFileSync(caFile, "utf8"), at ? Number(at) : null);
  if (!chain.ok) {
    console.log(`CERT BROKEN (chain/validity: ${chain.detail})`);
    process.exit(2);
  }
  if (pubFile) {
    const a = certSpkiSha256(cert);
    const b = pubSpkiSha256(readFileSync(pubFile, "utf8"));
    if (a !== b) {
      console.log("CERT BROKEN (cert public key does not match the .pub used for verification)");
      process.exit(2);
    }
  }
  const x = new X509Certificate(cert);
  console.log(`CERT OK — subject=${x.subject.replace(/\n/g, ",")} serial=${x.serialNumber} valid_to=${x.validTo} (chains to pinned CA${pubFile ? ", pubkey match" : ""})`);
  process.exit(0);
}

if (isMain) {
  console.error("usage: node trustroot/pki.mjs init-ca|issue|verify ...");
  process.exit(2);
}
