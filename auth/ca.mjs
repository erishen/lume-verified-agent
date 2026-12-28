#!/usr/bin/env node
/**
 * ca.mjs — 外部 CA 签发（Authentication 层深化：多级 CA 信任链 + 证书吊销）。
 *
 * 把「Agent 身份」从**自签**升级为**外部 CA 签发**：第三方先信**根 CA**（trust root，
 * ca-root.pub 可发布），再信**中间 CA**（根 CA 签发），再信 CA 证明的 Agent 身份公钥
 * ——多级信任链 **根 CA → 中间 CA → Agent**。证书可**吊销**（CRL）：第三方验证时检查
 * CRL，吊销的证书一律拒绝。CA 私钥只在 CA 进程/文件（chmod 600），不进入 Agent 环境。
 *
 * 用法:
 *   node auth/ca.mjs keygen [-k build/ca.key -p build/ca.pub]        # 根 CA 密钥对（兼容，单级）
 *   node auth/ca.mjs issue-ca --ca <root.key> --pub <int.pub> --agent <int-id> \
 *        [-o build/ca-int-cert.json]                                 # 根 CA 签发中间 CA 证书
 *   node auth/ca.mjs issue --ca <ca.key> --pub <agent.pub> --agent <id> \
 *        [--ttl <secs>] [-o build/agent-cert.json]                  # CA 签发 Agent 身份证书
 *   node auth/ca.mjs verify-cert <cert.json> [--ca-pub <pub>]       # 单证书验证 + CRL 检查
 *   node auth/ca.mjs verify-chain <agent-cert.json> --root <root.pub> \
 *        --int-cert <ca-int-cert.json>                              # 多级链验证（根→中间→Agent）+ CRL
 *   node auth/ca.mjs revoke <cert.json> [--reason <r>]              # 吊销证书（写 CRL store/crl.json）
 */
import { generateKeyPairSync, createPrivateKey, createPublicKey, sign, verify } from "node:crypto";
import { readFileSync, writeFileSync, mkdirSync, chmodSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";

const HERE = dirname(dirname(new URL(import.meta.url).pathname).replace(/^\/+/, "/"));
const argv = process.argv.slice(2);
const cmd = argv[0];
const arg = (name, def) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : def; };
const crlFile = () => arg("--crl", join(HERE, "store", "crl.json"));

function canon(o) {
  if (o === null) return "null";
  if (typeof o === "number" || typeof o === "boolean") return String(o);
  if (typeof o === "string") return JSON.stringify(o);
  if (Array.isArray(o)) return "[" + o.map(canon).join(",") + "]";
  return "{" + Object.keys(o).sort().map(k => JSON.stringify(k) + ":" + canon(o[k])).join(",") + "}";
}
function loadCrl() {
  const f = crlFile();
  if (!existsSync(f)) return { revoked: [] };
  return JSON.parse(readFileSync(f, "utf8"));
}
function isRevoked(serial) {
  return loadCrl().revoked.some(r => r.serial === serial);
}
// OCSP 在线状态检查（fail-closed：不可达 / 非 GOOD 一律视为无效）
async function ocspCheck(serial, url) {
  if (!url) return { status: "NOT-USED", ok: true };
  try {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), 3000);
    const r = await fetch(`${url.replace(/\/$/, "")}/status/${encodeURIComponent(serial)}`, { signal: ctl.signal });
    clearTimeout(timer);
    if (!r.ok) return { status: "UNREACHABLE", ok: false };
    const rec = await r.json();
    return { status: rec.status || "UNKNOWN", reason: rec.reason, ok: rec.status === "GOOD" };
  } catch (e) {
    return { status: "UNREACHABLE", ok: false };
  }
}
function signCert(payload, privFile) {
  const priv = readFileSync(privFile, "utf8");
  const pub = readFileSync(privFile.replace(/\.key$/, ".pub"), "utf8");
  const signature = sign(null, Buffer.from(canon(payload), "utf8"), createPrivateKey(priv)).toString("hex");
  return { payload, signature, ca_public_key: pub };
}

if (cmd === "keygen") {
  const priv = arg("-k", join(HERE, "build", "ca.key")), pub = arg("-p", join(HERE, "build", "ca.pub"));
  mkdirSync(dirname(priv), { recursive: true });
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  writeFileSync(priv, privateKey.export({ type: "pkcs8", format: "pem" }));
  writeFileSync(pub, publicKey.export({ type: "spki", format: "pem" }));
  chmodSync(priv, 0o600);
  console.log("CA keypair written:", priv, "(chmod 600 — only the CA holds it)", "/", pub, "(trust root, publishable)");
  process.exit(0);
}

// 根 CA 签发中间 CA 证书（多级信任链：根 CA → 中间 CA）
if (cmd === "keygen-int") {
  const priv = arg("-k", join(HERE, "build", "ca-int.key")), pub = arg("-p", join(HERE, "build", "ca-int.pub"));
  mkdirSync(dirname(priv), { recursive: true });
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  writeFileSync(priv, privateKey.export({ type: "pkcs8", format: "pem" }));
  writeFileSync(pub, publicKey.export({ type: "spki", format: "pem" }));
  chmodSync(priv, 0o600);
  console.log("intermediate CA keypair written:", priv, "(chmod 600)", "/", pub);
  process.exit(0);
}

// 根 CA 签发中间 CA 证书（多级信任链：根 CA → 中间 CA）
if (cmd === "issue-ca") {
  const rootKey = arg("--ca", join(HERE, "build", "ca.key"));
  const intPub = arg("--pub", join(HERE, "build", "ca-int.pub"));
  const intId = arg("--agent", "lume-ca-int-001");
  const ttl = parseInt(arg("--ttl", "31536000"), 10);
  const out = arg("-o", join(HERE, "build", "ca-int-cert.json"));
  const intPublic = readFileSync(intPub, "utf8");
  const payload = {
    serial: "cert-int-" + Math.floor(Date.now() / 1000),
    issuer: "lume-ca-root", subject: intId, is_ca: true,
    public_key: intPublic,
    issued_at: Math.floor(Date.now() / 1000),
    expires_at: Math.floor(Date.now() / 1000) + ttl,
  };
  const cert = signCert(payload, rootKey);
  mkdirSync(dirname(out), { recursive: true });
  writeFileSync(out, JSON.stringify(cert, null, 2));
  console.log(`intermediate CA certificate issued by root: subject=${intId} serial=${payload.serial}`);
  console.log("  trust chain: root(lume-ca-root) -> intermediate(" + intId + ") -> agent");
  process.exit(0);
}

if (cmd === "issue") {
  const caKey = arg("--ca", join(HERE, "build", "ca.key"));
  const agentPub = arg("--pub", join(HERE, "build", "agent.pub"));
  const agentId = arg("--agent", "lume-agent-001");
  const ttl = parseInt(arg("--ttl", "86400"), 10);
  const shortLived = argv.includes("--short-lived");
  const out = arg("-o", join(HERE, "build", "agent-cert.json"));
  const caPub = readFileSync(caKey.replace(/\.key$/, ".pub"), "utf8");
  const agentPublic = readFileSync(agentPub, "utf8");
  const now = Math.floor(Date.now() / 1000);
  const payload = {
    serial: "cert-" + now,
    issuer: "lume-ca-001",   // 兼容：单级 CA issuer；多级时由 issue-ca 链（verify-chain 用 payload.issuer）
    agent_id: agentId,
    public_key: agentPublic,
    issued_at: now,
    expires_at: now + ttl,
    short_lived: shortLived,  // 短命证书：缩小吊销窗口，需定期自动续签
  };
  const cert = signCert(payload, caKey);
  mkdirSync(dirname(out), { recursive: true });
  writeFileSync(out, JSON.stringify(cert, null, 2));
  console.log(`certificate issued by CA: agent=${agentId} serial=${payload.serial} ttl=${ttl}s${shortLived ? " (SHORT-LIVED)" : ""}`);
  console.log("  trust chain: CA(lume-ca-001) -> agent " + agentId + " (verify-cert with ca.pub)");
  process.exit(0);
}

if (cmd === "verify-cert") {
  const certFile = argv[1];
  const caPub = arg("--ca-pub", "");
  const ocspUrl = arg("--ocsp", "");
  if (!certFile) { console.error("usage: node auth/ca.mjs verify-cert <cert.json> [--ca-pub <pub>] [--ocsp <url>]"); process.exit(2); }
  const cert = JSON.parse(readFileSync(certFile, "utf8"));
  const caPubKey = caPub ? readFileSync(caPub, "utf8") : cert.ca_public_key;
  const sigOk = verify(null, Buffer.from(canon(cert.payload), "utf8"),
    createPublicKey(caPubKey), Buffer.from(cert.signature, "hex"));
  const now = Math.floor(Date.now() / 1000);
  const notExpired = now <= cert.payload.expires_at && now >= cert.payload.issued_at;
  const revoked = isRevoked(cert.payload.serial);
  const ocsp = await ocspCheck(cert.payload.serial, ocspUrl);
  const ok = sigOk && notExpired && !revoked && ocsp.ok;
  console.log(`cert ${ok ? "VALID" : "INVALID"} — issuer=${cert.payload.issuer} subject=${cert.payload.agent_id || cert.payload.subject}`);
  console.log(`  CA signature ${sigOk ? "valid" : "INVALID"} · expiry ${notExpired ? "valid" : "EXPIRED"} · revoked ${revoked ? "YES (CRL)" : "no"} · OCSP ${ocsp.status}${ocsp.reason ? "(" + ocsp.reason + ")" : ""} · short_lived ${cert.payload.short_lived === true ? "yes" : "no"} · public_key ${cert.payload.public_key.slice(0, 40)}...`);
  process.exit(ok ? 0 : 1);
}

// 多级链验证：根 CA → 中间 CA → Agent（每级验签 + 过期 + CRL + 可选 OCSP 在线状态）
if (cmd === "verify-chain") {
  const agentCertFile = argv[1];
  const rootPub = arg("--root", join(HERE, "build", "ca.pub"));
  const intCertFile = arg("--int-cert", join(HERE, "build", "ca-int-cert.json"));
  const ocspUrl = arg("--ocsp", "");
  if (!agentCertFile) { console.error("usage: node auth/ca.mjs verify-chain <agent-cert.json> --root <root.pub> --int-cert <ca-int-cert.json> [--ocsp <url>]"); process.exit(2); }
  const agentCert = JSON.parse(readFileSync(agentCertFile, "utf8"));
  const intCert = JSON.parse(readFileSync(intCertFile, "utf8"));
  const rootPubKey = readFileSync(rootPub, "utf8");
  const now = Math.floor(Date.now() / 1000);
  // ① 根 CA 验中间 CA 证书
  const intSigOk = verify(null, Buffer.from(canon(intCert.payload), "utf8"),
    createPublicKey(rootPubKey), Buffer.from(intCert.signature, "hex"));
  const intNotExpired = now <= intCert.payload.expires_at && now >= intCert.payload.issued_at;
  const intRevoked = isRevoked(intCert.payload.serial);
  const intOcsp = await ocspCheck(intCert.payload.serial, ocspUrl);
  // ② 中间 CA（其证书里的公钥）验 Agent 证书
  const agentSigOk = verify(null, Buffer.from(canon(agentCert.payload), "utf8"),
    createPublicKey(intCert.payload.public_key), Buffer.from(agentCert.signature, "hex"));
  const agentNotExpired = now <= agentCert.payload.expires_at && now >= agentCert.payload.issued_at;
  const agentRevoked = isRevoked(agentCert.payload.serial);
  const agentOcsp = await ocspCheck(agentCert.payload.serial, ocspUrl);
  const remaining = agentCert.payload.expires_at - now;
  const ok = intSigOk && intNotExpired && !intRevoked && intOcsp.ok &&
             agentSigOk && agentNotExpired && !agentRevoked && agentOcsp.ok;
  console.log(`chain ${ok ? "VALID" : "INVALID"} — root -> ${intCert.payload.subject} -> ${agentCert.payload.agent_id}`);
  console.log(`  intermediate: root sig ${intSigOk ? "valid" : "INVALID"} · expiry ${intNotExpired ? "valid" : "EXPIRED"} · revoked ${intRevoked ? "YES" : "no"} · OCSP ${intOcsp.status}`);
  console.log(`  agent        : int sig ${agentSigOk ? "valid" : "INVALID"} · expiry ${agentNotExpired ? "valid" : "EXPIRED"} (${remaining}s left${agentCert.payload.short_lived ? ", SHORT-LIVED" : ""}) · revoked ${agentRevoked ? "YES" : "no"} · OCSP ${agentOcsp.status}`);
  process.exit(ok ? 0 : 1);
}

// 吊销证书：写 CRL + 同步 OCSP 在线状态源（两种第三方验证方式都立即拒绝）
if (cmd === "revoke") {
  const certFile = argv[1];
  const reason = arg("--reason", "key-compromise");
  if (!certFile) { console.error("usage: node auth/ca.mjs revoke <cert.json> [--reason <r>]"); process.exit(2); }
  const cert = JSON.parse(readFileSync(certFile, "utf8"));
  const crl = loadCrl();
  if (crl.revoked.some(r => r.serial === cert.payload.serial)) {
    console.log(`already revoked: ${cert.payload.serial}`);
    process.exit(0);
  }
  const revokedAt = new Date().toISOString();
  crl.revoked.push({ serial: cert.payload.serial, revoked_at: revokedAt, reason });
  const f = crlFile();
  mkdirSync(dirname(f), { recursive: true });
  writeFileSync(f, JSON.stringify(crl, null, 2));
  // 同步 OCSP 状态源（ocsp.mjs serve 在线读取）
  const ocspFile = arg("--ocsp-store", join(HERE, "store", "ocsp-status.json"));
  const ocspStatus = existsSync(ocspFile) ? JSON.parse(readFileSync(ocspFile, "utf8")) : {};
  ocspStatus[cert.payload.serial] = { serial: cert.payload.serial, status: "REVOKED", revoked_at: revokedAt, reason };
  mkdirSync(dirname(ocspFile), { recursive: true });
  writeFileSync(ocspFile, JSON.stringify(ocspStatus, null, 2));
  console.log(`revoked: ${cert.payload.serial} (reason=${reason}) — CRL + OCSP now reject this certificate`);
  process.exit(0);
}

console.error("usage: node auth/ca.mjs keygen|issue-ca|issue|verify-cert|verify-chain|revoke ...");
process.exit(2);
