#!/usr/bin/env node
/**
 * col-crypto.mjs — 列级加密 + 解密授权（Authorization 层深化：数据保护）。
 *
 * 敏感列（SENSITIVE_COLS = PRICES/UNITS）在数据源中以 AES-256-GCM 密文列保存
 * （PUBLIC_COLS 明文）。每列独立密钥（store/col-keys/<COL>.key，chmod 600，
 * 仅本密钥守卫进程读取，不进入 agent-run / 执行环境）。
 *
 * 解密授权派生自身份认证凭证（agent-auth-bind 的 per_tool capability）：
 *   - analyst 的 read_data capability 覆盖 PRICES/UNITS → 授权解密这两列；
 *   - viewer 只覆盖 PUBLIC_COLS → 无敏感列密钥，即使读到密文列也无法解密。
 *
 * 用法:
 *   node auth/col-crypto.mjs keygen [--keys store/col-keys]
 *   node auth/col-crypto.mjs seal <plain.json> [-o build/sealed/sample.json] [--keys store/col-keys]
 *   node auth/col-crypto.mjs grant <auth-binding.json> [-o build/col-grant.json]
 *   node auth/col-crypto.mjs unwrap <sealed.json> [--grant build/col-grant.json] [--keys store/col-keys]
 */
import { randomBytes, createCipheriv, createDecipheriv, createHash } from "node:crypto";
import { readFileSync, writeFileSync, mkdirSync, chmodSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";

const HERE = dirname(dirname(new URL(import.meta.url).pathname).replace(/^\/+/, "/"));
const argv = process.argv.slice(2);
const cmd = argv[0];
const arg = (name, def) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : def; };
const keyDir = () => arg("--keys", join(HERE, "store", "col-keys"));
const SENSITIVE = ["PRICES", "UNITS"];

function keyFile(col) { return join(keyDir(), `${col}.key`); }
function ensureKey(col) {
  const f = keyFile(col);
  if (!existsSync(f)) {
    mkdirSync(dirname(f), { recursive: true });
    writeFileSync(f, randomBytes(32));   // AES-256
    chmodSync(f, 0o600);
  }
  return readFileSync(f);
}

if (cmd === "keygen") {
  mkdirSync(keyDir(), { recursive: true });
  for (const col of SENSITIVE) {
    ensureKey(col);
    console.log(`column key: ${col} -> ${keyFile(col)} (AES-256, chmod 600, guard-only)`);
  }
  process.exit(0);
}

if (cmd === "seal") {
  const plainFile = argv[1];
  const out = arg("-o", join(HERE, "build", "sealed", "sample.json"));
  if (!plainFile) { console.error("usage: node auth/col-crypto.mjs seal <plain.json> [-o <out>]"); process.exit(2); }
  const plain = JSON.parse(readFileSync(plainFile, "utf8"));
  const sealed = { schema: "lume-col-sealed/1", sealed_cols: [], public_cols: [], columns: {} };
  for (const [col, val] of Object.entries(plain)) {
    if (SENSITIVE.includes(col)) {
      const key = ensureKey(col);
      const iv = randomBytes(12);
      const cipher = createCipheriv("aes-256-gcm", key, iv);
      const ct = Buffer.concat([cipher.update(JSON.stringify(val), "utf8"), cipher.final()]);
      sealed.columns[col] = { alg: "aes-256-gcm", iv: iv.toString("hex"), tag: cipher.getAuthTag().toString("hex"), ct: ct.toString("hex") };
      sealed.sealed_cols.push(col);
    } else {
      sealed.columns[col] = val;
      sealed.public_cols.push(col);
    }
  }
  mkdirSync(dirname(out), { recursive: true });
  writeFileSync(out, JSON.stringify(sealed, null, 2));
  console.log(`sealed: ${out} — encrypted columns=[${sealed.sealed_cols.join(",")}], public=[${sealed.public_cols.join(",")}]`);
  process.exit(0);
}

if (cmd === "grant") {
  const bindingFile = argv[1];
  const out = arg("-o", join(HERE, "build", "col-grant.json"));
  if (!bindingFile) { console.error("usage: node auth/col-crypto.mjs grant <auth-binding.json> [-o <out>]"); process.exit(2); }
  const b = JSON.parse(readFileSync(bindingFile, "utf8"));
  const rd = (b.per_tool || []).find(t => t.name === "read_data");
  // 解密授权 = read_data capability 覆盖的敏感列（capability 明确含该列名）
  const cap = rd ? rd.capability : "";
  const allowed = rd && rd.verified ? SENSITIVE.filter(col => cap.includes(col)) : [];
  const credHash = createHash("sha256").update(JSON.stringify(b.credential || {})).digest("hex").slice(0, 16);
  const grant = {
    schema: "lume-col-decrypt-grant/1",
    agent_id: b.agent_id, credential_binding: credHash,
    allowed_decrypt_cols: allowed, sealed_cols: SENSITIVE,
    note: "decrypt keys are released only for columns covered by a verified read_data capability",
  };
  writeFileSync(out, JSON.stringify(grant, null, 2));
  console.log(`decrypt grant: allowed=[${allowed.join(",") || "none"}] (from verified read_data capability, credential ${credHash})`);
  process.exit(0);
}

if (cmd === "unwrap") {
  const sealedFile = argv[1];
  const grantFile = arg("--grant", join(HERE, "build", "col-grant.json"));
  if (!sealedFile) { console.error("usage: node auth/col-crypto.mjs unwrap <sealed.json> [--grant <grant.json>]"); process.exit(2); }
  const sealed = JSON.parse(readFileSync(sealedFile, "utf8"));
  const grant = existsSync(grantFile) ? JSON.parse(readFileSync(grantFile, "utf8")) : { allowed_decrypt_cols: [] };
  const allowed = grant.allowed_decrypt_cols || [];
  const out = { schema: "lume-col-unwrapped/1", columns: {}, decrypted_cols: [], sealed_cols: [] };
  for (const [col, val] of Object.entries(sealed.columns || {})) {
    if (val && val.alg === "aes-256-gcm") {
      if (allowed.includes(col) && existsSync(keyFile(col))) {
        const decipher = createDecipheriv("aes-256-gcm", readFileSync(keyFile(col)), Buffer.from(val.iv, "hex"));
        decipher.setAuthTag(Buffer.from(val.tag, "hex"));
        out.columns[col] = JSON.parse(Buffer.concat([decipher.update(Buffer.from(val.ct, "hex")), decipher.final()]).toString("utf8"));
        out.decrypted_cols.push(col);
      } else {
        out.columns[col] = val;   // 无授权 → 仍为密文
        out.sealed_cols.push(col);
      }
    } else {
      out.columns[col] = val;
    }
  }
  console.log(JSON.stringify(out, null, 2));
  process.exit(0);
}

console.error("usage: node auth/col-crypto.mjs keygen|seal|grant|unwrap ...");
process.exit(2);
