#!/usr/bin/env node
/**
 * pki.mjs — 跨物理机信任根的 X.509 PKI：根 CA + 叶子证书（attest / ts / root-manifest 签名密钥）+ CRL 吊销。
 *
 * 此前（M8）根公钥是「带外 pin 的裸公钥」（TOFU）。本脚本把它升级为证书链：
 *   - B 上生成自签**根 CA**（ca.key 0700 root，只在 B；ca.crt 公开，0444）；
 *   - 用 CA 给 attest.key / ts.key / root.key 签**叶子证书**（CA:FALSE, digitalSignature,
 *     codeSigning, 有效期；notBefore 回拨 10 分钟容忍两机时钟偏差）；
 *   - CA 维护持久化数据库（`--db <ca-db>`：index.txt / serial / crlnumber / openssl.cnf），
 *     支持 `revoke` 吊销叶子证书并 `gen-crl` 签发 CRL（root-ca.crl，CA 签名）；
 *   - root-manifest.json 由 root.key 签，并携带 signer_cert（root-leaf.crt）与
 *     ca_cert_sha256（绑定到本 CA）；
 *   - A 在**首次带外登记**时 pin 根 CA 证书（build/pinned-root-ca.crt，0444，跨轮持久化），
 *     之后校验：signer_cert 链到 pin 的 CA（openssl verify，含有效期 + 可选 CRL）→
 *     证书公钥验签清单 → 核对清单摘要；attest/ts 公钥由各自叶子证书认证。
 *
 * 用法:
 *   node trustroot/pki.mjs init-ca --key <ca.key> --cert <ca.crt> [--db <ca-db>] [--cn lume-root-ca] [--days 3650]
 *   node trustroot/pki.mjs init-db --db <ca-db> --ca-cert <ca.crt> --ca-key <ca.key>
 *   node trustroot/pki.mjs issue --db <ca-db> --ca-key <ca.key> --ca-cert <ca.crt> --key <leaf.key> --pub <leaf.pub> --name <name> --cert <leaf.crt> [--days 730]
 *   node trustroot/pki.mjs revoke <cert.pem> --db <ca-db> --ca-key <ca.key> --ca-cert <ca.crt> [--reason keyCompromise]
 *   node trustroot/pki.mjs gen-crl --db <ca-db> --ca-key <ca.key> --ca-cert <ca.crt> --crl <crl.pem>
 *   node trustroot/pki.mjs verify <cert.pem> --ca <ca.crt> [--crl <crl.pem>] [--pub <pub.pem>] [--at <epoch>]
 *   node trustroot/pki.mjs fingerprint <cert.pem>                       # sha256(DER)，带外比对用
 *   node trustroot/pki.mjs enroll --cert <ca.crt> --enrollment <file> [--as next]  # 记录首次带外登记（或轮换过渡的 next pin）
 *   node trustroot/pki.mjs verify-enrollment --cert <ca.crt> --enrollment <file> [--as next]  # pin 文件是否仍与登记一致
 *   node trustroot/pki.mjs promote-enrollment --enrollment <file>  # 显式退役旧 pin：next → current，旧指纹入 history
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

/**
 * 用 openssl verify 校验证书链 + 有效期（可指定 --at 时刻做过期测试）。
 * 传入 [crlPem] 时同时做 CRL 吊销检查（`-CRLfile -crl_check`）。
 */
export function chainVerify(certPem, caCertPem, atEpoch = null, crlPem = null) {
  const dir = mkdtempSync(join(tmpdir(), "lume-pki-"));
  try {
    const certFile = join(dir, "leaf.pem");
    const caFile = join(dir, "ca.pem");
    writeFileSync(certFile, certPem);
    writeFileSync(caFile, caCertPem);
    const args = ["verify", "-CAfile", caFile, "-partial_chain"];
    if (crlPem) {
      const crlFile = join(dir, "crl.pem");
      writeFileSync(crlFile, crlPem);
      args.push("-CRLfile", crlFile, "-crl_check");
    }
    if (atEpoch !== null) args.push("-attime", String(atEpoch));
    args.push(certFile);
    try {
      const out = ossl(args);
      return { ok: true, detail: out.trim().split("\n").pop() };
    } catch (e) {
      const lines = ((e.stderr || e.stdout || "") + "").trim().split("\n");
      // 错误行形如 "error 23 at 0 depth lookup: certificate revoked"
      const errLine = lines.find((l) => /error \d+/.test(l)) || lines[0] || "openssl verify failed";
      return { ok: false, detail: errLine.trim() };
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** 写/确保持久化 CA 数据库（index.txt / serial / crlnumber / newcerts / openssl.cnf） */
function ensureDb(dbDir, caCert, caKey) {
  mkdirSync(join(dbDir, "newcerts"), { recursive: true });
  for (const [f, v] of [["index.txt", ""], ["serial", "1000\n"], ["crlnumber", "1000\n"]]) {
    const p = join(dbDir, f);
    if (!existsSync(p)) writeFileSync(p, v);
  }
  const cnf = join(dbDir, "openssl.cnf");
  const lines = [
    "[ ca ]",
    "default_ca = CA_default",
    "[ CA_default ]",
    `database = ${join(dbDir, "index.txt")}`,
    `new_certs_dir = ${join(dbDir, "newcerts")}`,
    `serial = ${join(dbDir, "serial")}`,
    `crlnumber = ${join(dbDir, "crlnumber")}`,
    caCert ? `certificate = ${caCert}` : "",
    caKey ? `private_key = ${caKey}` : "",
    "default_md = default",
    "policy = policy_any",
    "unique_subject = no",
    "default_crl_days = 3650",
    "crl_extensions = crl_ext",
    "x509_extensions = leaf_ext",
    "[ policy_any ]",
    "commonName = supplied",
    "organizationName = optional",
    "[ crl_ext ]",
    "authorityKeyIdentifier=keyid:always",
    "[ leaf_ext ]",
    "basicConstraints=critical,CA:FALSE",
    "keyUsage=critical,digitalSignature",
    "extendedKeyUsage=codeSigning",
    "subjectKeyIdentifier=hash",
    "authorityKeyIdentifier=keyid,issuer",
  ];
  writeFileSync(cnf, lines.filter(Boolean).join("\n") + "\n");
  return cnf;
}

/** 自签根 CA 的临时配置（尚无证书文件，openssl ca -selfsign 用） */
function selfsignConfig(dir, caKey) {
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
    `private_key = ${caKey}`,
    "default_md = default",
    "policy = policy_any",
    "unique_subject = no",
    "[ policy_any ]",
    "commonName = supplied",
    "organizationName = optional",
    "[ ca_ext ]",
    "basicConstraints=critical,CA:TRUE,pathlen:0",
    "keyUsage=critical,keyCertSign,cRLSign",
    "subjectKeyIdentifier=hash",
  ].join("\n") + "\n");
  return cnf;
}

if (isMain && cmd === "init-ca") {
  const key = arg("--key"), cert = arg("--cert");
  const cn = arg("--cn", "lume-root-ca");
  const days = Number(arg("--days", "3650"));
  const dbDir = arg("--db", "");
  if (!key || !cert) { console.error("usage: pki.mjs init-ca --key <ca.key> --cert <ca.crt> [--db <ca-db>]"); process.exit(2); }
  mkdirSync(dirname(key), { recursive: true });
  mkdirSync(dirname(cert), { recursive: true });
  ossl(["genpkey", "-algorithm", "ED25519", "-out", key]);
  // 自签根 CA：notBefore 回拨 10 分钟（容忍两台机器之间的时钟偏差）
  const dir = mkdtempSync(join(tmpdir(), "lume-ca-"));
  try {
    const csr = join(dir, "ca.csr");
    ossl(["req", "-new", "-key", key, "-out", csr, "-subj", `/CN=${cn}/O=lume`]);
    const cnf = selfsignConfig(dir, key);
    const now = Math.floor(Date.now() / 1000);
    ossl(["ca", "-batch", "-notext", "-selfsign", "-keyfile", key, "-in", csr, "-out", cert,
      "-config", cnf, "-extensions", "ca_ext",
      "-startdate", fmtDate(now - 600), "-enddate", fmtDate(now + days * 86400)]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  chmodSync(key, 0o600);
  if (dbDir) ensureDb(dbDir, cert, key);
  console.log(`root CA created: ${cert} (days=${days})${dbDir ? ` db=${dbDir}` : ""} — private key ${key} (chmod 600, trust-root host only)`);
  process.exit(0);
}

if (isMain && cmd === "init-db") {
  const dbDir = arg("--db", ""), caCert = arg("--ca-cert", ""), caKey = arg("--ca-key", "");
  if (!dbDir || !caCert || !caKey) { console.error("usage: pki.mjs init-db --db <ca-db> --ca-cert <ca.crt> --ca-key <ca.key>"); process.exit(2); }
  ensureDb(dbDir, caCert, caKey);
  console.log(`CA database ready: ${dbDir}`);
  process.exit(0);
}

if (isMain && cmd === "issue") {
  const caKey = arg("--ca-key"), caCert = arg("--ca-cert");
  const leafKey = arg("--key"), leafPub = arg("--pub"), name = arg("--name", "leaf");
  const leafCert = arg("--cert"), days = Number(arg("--days", "730"));
  const dbDir = arg("--db", "");
  if (!caKey || !caCert || !leafKey || !leafPub || !leafCert || !dbDir) {
    console.error("usage: pki.mjs issue --db <ca-db> --ca-key <ca.key> --ca-cert <ca.crt> --key <leaf.key> --pub <leaf.pub> --name <name> --cert <leaf.crt>");
    process.exit(2);
  }
  const cnf = ensureDb(dbDir, caCert, caKey);
  const dir = mkdtempSync(join(tmpdir(), "lume-pki-"));
  try {
    const csr = join(dir, "leaf.csr");
    ossl(["req", "-new", "-key", leafKey, "-out", csr, "-subj", `/CN=${name}/O=lume`]);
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

if (isMain && cmd === "revoke") {
  const cert = argv[1];
  const caKey = arg("--ca-key"), caCert = arg("--ca-cert");
  const dbDir = arg("--db", "");
  const reason = arg("--reason", "keyCompromise");
  if (!cert || !caKey || !caCert || !dbDir) {
    console.error("usage: pki.mjs revoke <cert.pem> --db <ca-db> --ca-key <ca.key> --ca-cert <ca.crt> [--reason keyCompromise]");
    process.exit(2);
  }
  const cnf = ensureDb(dbDir, caCert, caKey);
  ossl(["ca", "-batch", "-config", cnf, "-revoke", cert, "-crl_reason", reason]);
  const x = new X509Certificate(readFileSync(cert, "utf8"));
  console.log(`cert revoked: ${cert} (serial=${x.serialNumber}, reason=${reason})`);
  process.exit(0);
}

if (isMain && cmd === "gen-crl") {
  const caKey = arg("--ca-key"), caCert = arg("--ca-cert"), crl = arg("--crl");
  const dbDir = arg("--db", "");
  if (!crl || !caKey || !caCert || !dbDir) {
    console.error("usage: pki.mjs gen-crl --db <ca-db> --ca-key <ca.key> --ca-cert <ca.crt> --crl <crl.pem>");
    process.exit(2);
  }
  const cnf = ensureDb(dbDir, caCert, caKey);
  // lastUpdate 回拨 10 分钟（与证书 notBefore 同理：容忍两机时钟偏差，避免对方侧 "CRL is not yet valid"）
  const now = Math.floor(Date.now() / 1000);
  ossl(["ca", "-batch", "-config", cnf, "-gencrl",
    "-crl_lastupdate", fmtDate(now - 600), "-crl_nextupdate", fmtDate(now + 365 * 86400), "-out", crl]);
  console.log(`CRL generated: ${crl} (CA-signed, from ${dbDir}/index.txt)`);
  process.exit(0);
}

if (isMain && cmd === "verify") {
  const certFile = argv[1];
  const caFile = arg("--ca");
  const crlFile = arg("--crl", "");
  const pubFile = arg("--pub", "");
  const at = arg("--at", "");
  if (!certFile || !caFile) {
    console.error("usage: pki.mjs verify <cert.pem> --ca <ca.crt> [--crl <crl.pem>] [--pub <pub.pem>] [--at <epoch>]");
    process.exit(2);
  }
  let cert;
  try { cert = readFileSync(certFile, "utf8"); } catch { console.log("CERT BROKEN (cert unreadable)"); process.exit(2); }
  const crlPem = crlFile ? readFileSync(crlFile, "utf8") : null;
  const chain = chainVerify(cert, readFileSync(caFile, "utf8"), at ? Number(at) : null, crlPem);
  if (!chain.ok) {
    console.log(`CERT BROKEN (chain/validity/revocation: ${chain.detail})`);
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
  console.log(`CERT OK — subject=${x.subject.replace(/\n/g, ",")} serial=${x.serialNumber} valid_to=${x.validTo} (chains to pinned CA${crlPem ? ", CRL checked" : ""}${pubFile ? ", pubkey match" : ""})`);
  process.exit(0);
}

if (isMain && cmd === "fingerprint") {
  const certFile = argv[1];
  if (!certFile) { console.error("usage: pki.mjs fingerprint <cert.pem>"); process.exit(2); }
  const fp = certDerSha256(readFileSync(certFile, "utf8"));
  console.log(`sha256:${fp}`);
  process.exit(0);
}

if (isMain && cmd === "enroll") {
  const certFile = arg("--cert"), enrollFile = arg("--enrollment");
  const asNext = arg("--as", "") === "next";
  if (!certFile || !enrollFile) { console.error("usage: pki.mjs enroll --cert <ca.crt> --enrollment <file> [--as next]"); process.exit(2); }
  const pem = readFileSync(certFile, "utf8");
  const x = new X509Certificate(pem);
  const entry = {
    fingerprint: "sha256:" + certDerSha256(pem),
    subject: x.subject.replace(/\n/g, ","),
    valid_to: x.validTo,
    pinned_at: new Date().toISOString(),
    source: asNext
      ? "out-of-band (next pin registered for root CA rotation; fingerprint compared between the two machines)"
      : "out-of-band (fingerprint compared between the two machines at first enrollment)",
  };
  if (asNext) {
    let rec;
    try { rec = JSON.parse(readFileSync(enrollFile, "utf8")); } catch {
      console.log("ENROLLMENT BROKEN (no current enrollment record to rotate from)"); process.exit(2);
    }
    if (rec.schema !== "lume-pin-enrollment/1" || !rec.fingerprint) {
      console.log("ENROLLMENT BROKEN (malformed enrollment record)"); process.exit(2);
    }
    rec.next = entry;
    writeFileSync(enrollFile, JSON.stringify(rec, null, 2));
    console.log(`ENROLLED NEXT — ${entry.fingerprint} (current stays ${rec.fingerprint})`);
    process.exit(0);
  }
  const rec = { schema: "lume-pin-enrollment/1", ...entry };
  writeFileSync(enrollFile, JSON.stringify(rec, null, 2));
  console.log(`ENROLLED — ${rec.fingerprint} (${enrollFile})`);
  process.exit(0);
}

if (isMain && cmd === "verify-enrollment") {
  const certFile = arg("--cert"), enrollFile = arg("--enrollment");
  const asNext = arg("--as", "") === "next";
  if (!certFile || !enrollFile) { console.error("usage: pki.mjs verify-enrollment --cert <ca.crt> --enrollment <file> [--as next]"); process.exit(2); }
  let rec, fp;
  try {
    rec = JSON.parse(readFileSync(enrollFile, "utf8"));
    fp = "sha256:" + certDerSha256(readFileSync(certFile, "utf8"));
  } catch {
    console.log("ENROLLMENT BROKEN (unreadable cert or enrollment record)"); process.exit(2);
  }
  if (rec.schema !== "lume-pin-enrollment/1" || !/^sha256:[0-9a-f]{64}$/.test(rec.fingerprint || "")) {
    console.log("ENROLLMENT BROKEN (malformed enrollment record)"); process.exit(2);
  }
  if (asNext && !rec.next) {
    console.log("ENROLLMENT BROKEN (no next pin registered in the enrollment record)"); process.exit(2);
  }
  const expected = asNext ? rec.next.fingerprint : rec.fingerprint;
  if (expected !== fp) {
    console.log(`ENROLLMENT BROKEN (pinned cert fingerprint ${fp} does not match the ${asNext ? "next" : "current"} enrollment record ${expected})`);
    process.exit(2);
  }
  console.log(`ENROLLMENT OK — ${fp} (pinned cert matches the ${asNext ? "next" : "current"} out-of-band enrollment record)`);
  process.exit(0);
}

if (isMain && cmd === "promote-enrollment") {
  const enrollFile = arg("--enrollment");
  if (!enrollFile) { console.error("usage: pki.mjs promote-enrollment --enrollment <file>"); process.exit(2); }
  let rec;
  try { rec = JSON.parse(readFileSync(enrollFile, "utf8")); } catch {
    console.log("ENROLLMENT BROKEN (unreadable enrollment record)"); process.exit(2);
  }
  if (rec.schema !== "lume-pin-enrollment/1" || !rec.next || !/^sha256:[0-9a-f]{64}$/.test(rec.next.fingerprint || "")) {
    console.log("ENROLLMENT BROKEN (no next pin to promote)"); process.exit(2);
  }
  const old = rec.fingerprint;
  rec.history = Array.isArray(rec.history) ? rec.history : [];
  rec.history.push({ fingerprint: rec.fingerprint, subject: rec.subject, valid_to: rec.valid_to, pinned_at: rec.pinned_at,
    retired_at: new Date().toISOString(), reason: "root CA rotation finalized" });
  rec.fingerprint = rec.next.fingerprint;
  rec.subject = rec.next.subject;
  rec.valid_to = rec.next.valid_to;
  rec.pinned_at = rec.next.pinned_at;
  delete rec.next;
  writeFileSync(enrollFile, JSON.stringify(rec, null, 2));
  console.log(`ENROLLMENT PROMOTED — ${rec.fingerprint} (previous ${old} retired, history kept)`);
  process.exit(0);
}

if (isMain) {
  console.error("usage: node trustroot/pki.mjs init-ca|init-db|issue|revoke|gen-crl|verify|fingerprint|enroll|verify-enrollment|promote-enrollment ...");
  process.exit(2);
}
