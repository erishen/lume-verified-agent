#!/usr/bin/env node
/**
 * keyring.mjs — 签名密钥轮换与撤销（评审技术问题 #2：可信根）。
 *
 * 密钥注册表 `store/keys.json`：`{keys: {key_id: {status, public_key, created_at, rotated_at}}}`。
 * status ∈ active | rotated | revoked。
 *   rotate  — 生成新密钥（active），旧密钥标记 rotated（rotated_at），旧签名不再受信。
 *   revoke  — 标记某密钥 revoked（泄露/过期），该密钥签名一律拒绝。
 *   status  — 查询密钥状态。
 *   verify  — 验证签名 **且仅当密钥 status=active**（rotated/revoked → 拒绝）。
 *
 * 与 attestation 配合：签名预言机用 active 密钥签；verify-attestation 查 keyring，
 * rotated/revoked 密钥的 attestation 不再有效——密钥可轮换、可撤销。
 *
 * 用法:
 *   node trustroot/keyring.mjs init [--file store/keys.json]
 *   node trustroot/keyring.mjs rotate [--file store/keys.json] [--keydir build]
 *   node trustroot/keyring.mjs revoke <key_id> [--file store/keys.json]
 *   node trustroot/keyring.mjs status [<key_id>] [--file store/keys.json]
 *   node trustroot/keyring.mjs verify <sig-file.json> --key-id <id> [--file store/keys.json]  # exit 0=active+valid
 */
import { generateKeyPairSync, createPrivateKey, createPublicKey, verify } from "node:crypto";
import { readFileSync, writeFileSync, mkdirSync, existsSync, chmodSync } from "node:fs";
import { dirname, join } from "node:path";

const HERE = dirname(dirname(new URL(import.meta.url).pathname).replace(/^\/+/, "/"));
const argv = process.argv.slice(2);
const cmd = argv[0];
const arg = (name, def) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : def; };
const keysFile = arg("--file", join(HERE, "store", "keys.json"));

function loadKeys() {
  if (!existsSync(keysFile)) return { keys: {} };
  return JSON.parse(readFileSync(keysFile, "utf8"));
}
function saveKeys(k) { mkdirSync(dirname(keysFile), { recursive: true }); writeFileSync(keysFile, JSON.stringify(k, null, 2)); }
function activeKeyId(k) {
  const act = Object.entries(k.keys).filter(([, v]) => v.status === "active");
  return act.length ? act[act.length - 1][0] : null;
}

if (cmd === "init") {
  const k = loadKeys();
  if (Object.keys(k.keys).length) { console.error("keyring already initialized"); process.exit(1); }
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  // --prefix / --name 让同一套轮换/撤销机制也管理执行宿主密钥（默认 attest-key / attest）
  const prefix = arg("--prefix", "attest-key");
  const name = arg("--name", "attest");
  const keyId = `${prefix}-1`;
  const keydir = arg("--keydir", join(HERE, "build"));
  const priv = join(keydir, `${name}.key`), pub = join(keydir, `${name}.pub`);
  mkdirSync(keydir, { recursive: true });
  writeFileSync(priv, privateKey.export({ type: "pkcs8", format: "pem" }));
  writeFileSync(pub, publicKey.export({ type: "spki", format: "pem" }));
  chmodSync(priv, 0o600);
  k.keys[keyId] = { status: "active", public_key: publicKey.export({ type: "spki", format: "pem" }).toString(), created_at: new Date().toISOString() };
  saveKeys(k);
  console.log(`keyring initialized: ${keyId} (active) — key=${priv} pub=${pub}`);
  process.exit(0);
}

if (cmd === "rotate") {
  const k = loadKeys();
  const oldId = activeKeyId(k);
  if (oldId) { k.keys[oldId].status = "rotated"; k.keys[oldId].rotated_at = new Date().toISOString(); }
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const n = Object.keys(k.keys).length + 1;
  const prefix = arg("--prefix", "attest-key");
  const name = arg("--name", "attest");
  const newId = `${prefix}-${n}`;
  const keydir = arg("--keydir", join(HERE, "build"));
  const priv = join(keydir, `${name}.key`), pub = join(keydir, `${name}.pub`);
  writeFileSync(priv, privateKey.export({ type: "pkcs8", format: "pem" }));
  writeFileSync(pub, publicKey.export({ type: "spki", format: "pem" }));
  chmodSync(priv, 0o600);
  k.keys[newId] = { status: "active", public_key: publicKey.export({ type: "spki", format: "pem" }).toString(), created_at: new Date().toISOString() };
  saveKeys(k);
  console.log(`key rotated: ${oldId || "(none)"} -> ${newId} (active); ${oldId} now rotated (its signatures no longer trusted)`);
  process.exit(0);
}

if (cmd === "revoke") {
  const keyId = argv[1];
  const k = loadKeys();
  if (!k.keys[keyId]) { console.error(`unknown key: ${keyId}`); process.exit(1); }
  k.keys[keyId].status = "revoked";
  saveKeys(k);
  console.log(`key revoked: ${keyId} (its signatures now rejected)`);
  process.exit(0);
}

if (cmd === "status") {
  const k = loadKeys();
  const id = argv[1];
  if (id) {
    const e = k.keys[id];
    if (!e) { console.error(`unknown key: ${id}`); process.exit(1); }
    console.log(`${id}: ${e.status} (created ${e.created_at}${e.rotated_at ? ", rotated " + e.rotated_at : ""})`);
  } else {
    for (const [id, e] of Object.entries(k.keys)) console.log(`${id}: ${e.status}`);
  }
  process.exit(0);
}

if (cmd === "verify") {
  const sigFile = argv[1];
  const keyId = arg("--key-id", "");
  const k = loadKeys();
  const entry = k.keys[keyId];
  if (!entry) { console.error(`unknown key: ${keyId}`); process.exit(1); }
  if (entry.status !== "active") { console.error(`key ${keyId}: ${entry.status} — signature NOT trusted (only active keys)`); process.exit(1); }
  const ev = JSON.parse(readFileSync(sigFile, "utf8"));
  const at = ev.attestation;
  if (!at) { console.error("no attestation field"); process.exit(1); }
  // 重算 signed_payload_sha：attestation 签名的是去 signature/attestation 的 canonical（对齐 attestation/lib.mjs）
  const payload = JSON.parse(JSON.stringify(ev)); delete payload.signature; delete payload.attestation;
  const canon = o => o === null ? "null" : typeof o === "number" || typeof o === "boolean" ? String(o) : typeof o === "string" ? JSON.stringify(o) : Array.isArray(o) ? "[" + o.map(canon).join(",") + "]" : "{" + Object.keys(o).sort().map(kk => JSON.stringify(kk) + ":" + canon(o[kk])).join(",") + "}";
  const payloadSha = canon(payload);
  const sigOk = verify(null, Buffer.from(payloadSha, "utf8"), createPublicKey(entry.public_key), Buffer.from(at.signature, "hex"));
  const shaOk = at.signed_payload_sha === payloadSha;
  const ok = sigOk && shaOk;
  console.log(`key ${keyId} (${entry.status}): signature ${sigOk ? "valid" : "INVALID"} · signed_payload_sha ${shaOk ? "matches" : "MISMATCH"}`);
  process.exit(ok ? 0 : 1);
}

console.error("usage: node trustroot/keyring.mjs init|rotate|revoke|status|verify ...");
process.exit(2);
