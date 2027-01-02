#!/usr/bin/env node
/**
 * kms-proxy.mjs — 云 KMS 签名后端适配器（签名私钥完全托管在云 KMS，不再落在任何主机文件里）。
 *
 * 对签名预言机（signing-oracle-server.mjs --kms-url）暴露最小 HTTP 接口：
 *   GET  /pubkey  → KMS 公钥 PEM（外部信任根，带外分发）
 *   GET  /info    → { provider, key_id, algo, key_source }
 *   POST /sign    { payload_b64 } → { signature_hex, algo }
 *
 * 私钥只在云 KMS 内；本进程只持有调用凭据（AK/SK 环境变量），把 32 字节 SHA-256 摘要
 * 发给 KMS 签名，从不读取/导出私钥。
 *
 * providers:
 *   mock    — 本地密钥（CI/演示用；私钥文件只在 KMS 进程内读取，预言机进程不接触）
 *   tencent — 腾讯云 KMS SignByAsymmetricKey（TC3-HMAC-SHA256；ECC_P256_R1 默认；ED25519 仅限 ≤4096 字节原文）
 *   aliyun  — 阿里云 KMS AsymmetricSign（ACS3-HMAC-SHA256；EC_P256 / ECDSA_SHA_256）
 *
 * 用法:
 *   node attestation/kms-proxy.mjs --provider mock --key build/kms.key [--port 8735]
 *   TENCENTCLOUD_SECRET_ID=... TENCENTCLOUD_SECRET_KEY=... \
 *     node attestation/kms-proxy.mjs --provider tencent --key-id <KeyId> --region ap-guangzhou [--algo ECC_P256_R1]
 *   ALIBABA_CLOUD_ACCESS_KEY_ID=... ALIBABA_CLOUD_ACCESS_KEY_SECRET=... \
 *     node attestation/kms-proxy.mjs --provider aliyun --key-id <KeyId> --region cn-hangzhou [--algo EC_P256]
 *
 * 诚实口径：腾讯/阿里适配器按公开 API 文档实现（TC3 / ACS3 请求签名 + 摘要签名），
 * 已用本地 mock 端点验证协议与签名流程；**未用真实云凭据调用过生产 KMS**（无凭据环境）。
 */
import { createServer } from "node:http";
import { createHash, createHmac, createPrivateKey, createPublicKey, randomUUID } from "node:crypto";
import { readFileSync, existsSync } from "node:fs";
import { keyAlgo, signWithKey } from "./lib.mjs";

const argv = process.argv.slice(2);
const arg = (name, def) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : def; };

const sha256hex = (s) => createHash("sha256").update(s).digest("hex");
const sha256buf = (s) => createHash("sha256").update(s).digest();
const hmacBuf = (key, data) => createHmac("sha256", key).update(data).digest();
const hmacHex = (key, data) => createHmac("sha256", key).update(data).digest("hex");
const b64 = (buf) => Buffer.from(buf).toString("base64");
const hexOfB64 = (s) => Buffer.from(String(s), "base64").toString("hex");

// ── 腾讯云 TC3-HMAC-SHA256 请求头 ──
export function tc3Headers({ secretId, secretKey, token, host, action, version, region, payload, timestamp }) {
  const ts = timestamp || Math.floor(Date.now() / 1000);
  const date = new Date(ts * 1000).toISOString().slice(0, 10);
  const contentType = "application/json; charset=utf-8";
  const canonicalHeaders = `content-type:${contentType}\nhost:${host}\nx-tc-action:${action.toLowerCase()}\n`;
  const signedHeaders = "content-type;host;x-tc-action";
  const canonicalRequest = ["POST", "/", "", canonicalHeaders, signedHeaders, sha256hex(payload)].join("\n");
  const scope = `${date}/kms/tc3_request`;
  const stringToSign = ["TC3-HMAC-SHA256", String(ts), scope, sha256hex(canonicalRequest)].join("\n");
  const kDate = hmacBuf("TC3" + secretKey, date);
  const kService = hmacBuf(kDate, "kms");
  const kSigning = hmacBuf(kService, "tc3_request");
  const signature = hmacHex(kSigning, stringToSign);
  const headers = {
    Authorization: `TC3-HMAC-SHA256 Credential=${secretId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
    "Content-Type": contentType,
    Host: host,
    "X-TC-Action": action,
    "X-TC-Timestamp": String(ts),
    "X-TC-Version": version,
    "X-TC-Region": region,
  };
  if (token) headers["X-TC-Token"] = token;
  return headers;
}

// ── 阿里云 ACS3-HMAC-SHA256 请求头 ──
// 阿里云 KMS 是 RPC 风格（apiStyle=RPC）：参数走 query（URL 编码、按参数名升序），
// RequestBody 为空字符串（其 SHA-256 即 e3b0c442...）；CanonicalQueryString 参与签名。
const rfc3986 = (s) => encodeURIComponent(String(s)).replace(/[!'()*]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase());
export function acs3Query(query) {
  return Object.keys(query || {}).sort().map((k) => `${rfc3986(k)}=${rfc3986(query[k])}`).join("&");
}
export function acs3Headers({ accessKeyId, accessKeySecret, token, host, action, version, query, date }) {
  const iso = date || new Date().toISOString().replace(/\.\d+Z$/, "Z");
  const nonce = randomUUID();
  const qs = acs3Query(query);
  const hashedPayload = sha256hex("");
  const h = {
    host,
    "x-acs-action": action,
    "x-acs-version": version,
    "x-acs-date": iso,
    "x-acs-signature-nonce": nonce,
    "x-acs-content-sha256": hashedPayload,
  };
  if (token) h["x-acs-security-token"] = token;
  const names = Object.keys(h).sort();
  const signedHeaders = names.join(";");
  const canonicalHeaders = names.map((k) => `${k}:${String(h[k]).trim()}\n`).join("");
  const canonicalRequest = ["POST", "/", qs, canonicalHeaders, signedHeaders, hashedPayload].join("\n");
  const stringToSign = "ACS3-HMAC-SHA256\n" + sha256hex(canonicalRequest);
  const signature = hmacHex(accessKeySecret, stringToSign);
  return {
    headers: {
      ...h,
      authorization: `ACS3-HMAC-SHA256 Credential=${accessKeyId},SignedHeaders=${signedHeaders},Signature=${signature}`,
    },
    qs,
  };
}

// ── provider：mock ──
function mockProvider({ keyFile }) {
  if (!keyFile || !existsSync(keyFile)) throw new Error("kms-proxy: --provider mock requires --key <privkey.pem>");
  const priv = readFileSync(keyFile, "utf8");
  const pub = createPublicKey(createPrivateKey(priv)).export({ type: "spki", format: "pem" });
  const algo = keyAlgo(pub);
  return {
    info: { provider: "mock", key_id: "mock-kms-key-1", algo, key_source: "local-mock-kms (CI only)" },
    pub,
    sign: async (payload) => ({ signature_hex: signWithKey(payload, priv), algo }),
  };
}

// ── provider：腾讯云 KMS ──
function tencentProvider({ keyId, region, algo, endpoint }) {
  const secretId = process.env.TENCENTCLOUD_SECRET_ID;
  const secretKey = process.env.TENCENTCLOUD_SECRET_KEY;
  const token = process.env.TENCENTCLOUD_SESSION_TOKEN;
  if (!secretId || !secretKey) throw new Error("kms-proxy: tencent provider needs TENCENTCLOUD_SECRET_ID / TENCENTCLOUD_SECRET_KEY");
  if (!keyId || !region) throw new Error("kms-proxy: tencent provider needs --key-id and --region");
  const alg = algo || "ECC_P256_R1";
  if (alg.startsWith("ED25519")) throw new Error("kms-proxy: tencent ED25519 requires RAW message <= 4096 bytes; use ECC_P256_R1 (default) for arbitrary evidence payloads");
  const url = endpoint || "https://kms.tencentcloudapi.com";
  const host = new URL(url).host;
  async function call(action, body) {
    const payload = JSON.stringify(body);
    const headers = tc3Headers({ secretId, secretKey, token, host, action, version: "2019-01-18", region, payload });
    const res = await fetch(url, { method: "POST", headers, body: payload });
    const j = await res.json();
    if (j.Response && j.Response.Error) throw new Error(`tencent kms ${action}: ${j.Response.Error.Code} ${j.Response.Error.Message}`);
    if (!res.ok) throw new Error(`tencent kms ${action}: HTTP ${res.status}`);
    return j.Response;
  }
  let pub = null;
  return {
    info: { provider: "tencent", key_id: keyId, algo: alg === "ECC_P256_R1" ? "ecdsa-p256" : alg, key_source: `tencent-kms:${keyId}@${region}` },
    get pub() { return pub; },
    init: async () => { pub = (await call("GetPublicKey", { KeyId: keyId })).PublicKey; return pub; },
    sign: async (payload) => {
      const r = await call("SignByAsymmetricKey", {
        KeyId: keyId, Algorithm: alg,
        Message: b64(sha256buf(payload)), MessageType: "DIGEST",
      });
      return { signature_hex: hexOfB64(r.Signature), algo: "ecdsa-p256" };
    },
  };
}

// ── provider：阿里云 KMS ──
function aliyunProvider({ keyId, region, algo, endpoint }) {
  const akId = process.env.ALIBABA_CLOUD_ACCESS_KEY_ID;
  const akSecret = process.env.ALIBABA_CLOUD_ACCESS_KEY_SECRET;
  const token = process.env.ALIBABA_CLOUD_SECURITY_TOKEN;
  if (!akId || !akSecret) throw new Error("kms-proxy: aliyun provider needs ALIBABA_CLOUD_ACCESS_KEY_ID / ALIBABA_CLOUD_ACCESS_KEY_SECRET");
  if (!keyId || !region) throw new Error("kms-proxy: aliyun provider needs --key-id and --region");
  const alg = algo || "EC_P256";
  if (alg !== "EC_P256") throw new Error("kms-proxy: aliyun provider supports EC_P256 (ECDSA_SHA_256); Ed25519 on Alibaba KMS is Ed25519ph and not verifiable as pure Ed25519");
  const base = endpoint || `https://kms.${region}.aliyuncs.com`;
  const host = new URL(base).host;
  async function call(action, params) {
    const { headers, qs } = acs3Headers({ accessKeyId: akId, accessKeySecret: akSecret, token, host, action, version: "2016-01-20", query: params });
    const res = await fetch(`${base}/?${qs}`, { method: "POST", headers, body: "" });
    const j = await res.json();
    if (j.Code && j.Message) throw new Error(`aliyun kms ${action}: ${j.Code} ${j.Message}`);
    if (!res.ok) throw new Error(`aliyun kms ${action}: HTTP ${res.status}`);
    return j;
  }
  let pub = null;
  let keyVersionId = null;
  return {
    info: { provider: "aliyun", key_id: keyId, algo: "ecdsa-p256", key_source: `aliyun-kms:${keyId}@${region}` },
    get pub() { return pub; },
    init: async () => {
      const dk = await call("DescribeKey", { KeyId: keyId });
      keyVersionId = dk.KeyMetadata && dk.KeyMetadata.KeyVersionId;
      const gk = await call("GetPublicKey", keyVersionId ? { KeyId: keyId, KeyVersionId: keyVersionId } : { KeyId: keyId });
      pub = gk.PublicKey;
      return pub;
    },
    sign: async (payload) => {
      const r = await call("AsymmetricSign", {
        KeyId: keyId, KeyVersionId: keyVersionId, Algorithm: "ECDSA_SHA_256", Digest: b64(sha256buf(payload)),
      });
      // 阿里云 AsymmetricSign 返回字段为 Value（Base64 的 DER 签名），不是 Signature
      if (!r.Value) throw new Error(`aliyun kms AsymmetricSign: response has no Value (${Object.keys(r).join(",")})`);
      return { signature_hex: hexOfB64(r.Value), algo: "ecdsa-p256" };
    },
  };
}

// ── main ──
if (process.argv[1] && import.meta.url.endsWith(process.argv[1].split("/").pop())) {
  const providerName = arg("--provider", "mock");
  const port = parseInt(arg("--port", "8735"), 10);
  const host = arg("--host", "127.0.0.1");
  const common = { keyId: arg("--key-id"), region: arg("--region"), algo: arg("--algo"), endpoint: arg("--endpoint") };
  const provider = providerName === "mock" ? mockProvider({ keyFile: arg("--key") })
    : providerName === "tencent" ? tencentProvider(common)
    : providerName === "aliyun" ? aliyunProvider(common)
    : (() => { throw new Error(`kms-proxy: unknown provider '${providerName}' (mock|tencent|aliyun)`); })();
  if (provider.init) await provider.init();
  if (!provider.pub) throw new Error("kms-proxy: provider returned no public key");

  const server = createServer((req, res) => {
    const json = (code, obj) => { res.writeHead(code, { "content-type": "application/json" }); res.end(JSON.stringify(obj)); };
    if (req.method === "GET" && req.url === "/pubkey") {
      res.writeHead(200, { "content-type": "text/plain" }); res.end(provider.pub); return;
    }
    if (req.method === "GET" && req.url === "/info") { json(200, provider.info); return; }
    if (req.method === "POST" && req.url === "/sign") {
      let body = "";
      req.on("data", (c) => { body += c; });
      req.on("end", async () => {
        try {
          const { payload_b64 } = JSON.parse(body);
          const payload = Buffer.from(String(payload_b64), "base64").toString("utf8");
          const r = await provider.sign(payload);
          json(200, { signature_hex: r.signature_hex, algo: r.algo });
        } catch (e) {
          json(502, { error: String(e.message || e) });
        }
      });
      return;
    }
    res.writeHead(404, { "content-type": "text/plain" }); res.end("not found");
  });
  server.listen(port, host, () => {
    console.log(`kms-proxy listening on http://${host}:${port} (provider=${provider.info.provider}, key=${provider.info.key_id}, algo=${provider.info.algo})`);
    console.log("  private key stays inside the KMS (this process holds only API credentials / local mock key)");
  });
}
