#!/usr/bin/env node
/**
 * secret-guard.mjs — P4 Secret Isolation 守卫。
 *
 * 明文密钥只在本守卫进程/文件（store/sandbox.secret，chmod 600）读取，
 * 执行 Worker 只收到一次性不透明 capability token（HMAC-SHA256 截断，
 * 不含明文密钥）；需签名/认证时委托守卫，类似 signing-oracle 模式。
 *
 * 用法:
 *   node sandbox/secret-guard.mjs issue          # 输出一次性 opaque token（stdout）
 *   node sandbox/secret-guard.mjs verify <token> # 校验 token 是否由当前守卫密钥签发
 */
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { readFileSync, writeFileSync, existsSync, mkdirSync, chmodSync } from "node:fs";
import { dirname, join } from "node:path";

const HERE = dirname(dirname(new URL(import.meta.url).pathname).replace(/^\/+/, "/"));
const argv = process.argv.slice(2);
const cmd = argv[0];
const keyFile = join(HERE, "store", "sandbox.secret");
function key() {
  if (process.env.LUME_SANDBOX_SECRET) return Buffer.from(process.env.LUME_SANDBOX_SECRET, "utf8");
  if (!existsSync(keyFile)) {
    mkdirSync(dirname(keyFile), { recursive: true });
    writeFileSync(keyFile, randomBytes(32));
    chmodSync(keyFile, 0o600);
  }
  return readFileSync(keyFile);
}
function tokenFor(nonce, k) {
  return createHmac("sha256", k).update("lume-sandbox-capability:" + nonce).digest("hex").slice(0, 24);
}

if (cmd === "issue") {
  const nonce = randomBytes(8).toString("hex");
  console.log(nonce + "." + tokenFor(nonce, key()));
  process.exit(0);
}
if (cmd === "verify" && argv[1]) {
  const [nonce, tok] = String(argv[1]).split(".");
  const expected = tokenFor(nonce || "", key());
  const ok = Boolean(tok) && timingSafeEqual(Buffer.from(tok), Buffer.from(expected));
  console.log(ok ? "TOKEN OK (issued by secret guard)" : "TOKEN INVALID");
  process.exit(ok ? 0 : 1);
}
console.error("usage: node sandbox/secret-guard.mjs issue|verify <token>");
process.exit(2);
