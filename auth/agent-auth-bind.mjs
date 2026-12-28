#!/usr/bin/env node
/**
 * agent-auth-bind.mjs — Agent 身份认证绑定（从 plan 派生 → CA 签发 → 守卫签名 → 逐工具验证）。
 *
 * 读取 build/agent-plan.json（Agent 决策快照），为每个工具调用派生 tool-level
 * capability（`<permission>:<scope>`），用**身份密钥守卫**（guard.mjs，私钥隔离，不进入
 * 执行环境）签名**短期执行凭证**，并用**外部 CA** 签发 Agent 身份证书（信任链
 * CA → Agent，第三方先信 CA 根再信 Agent 公钥）。然后逐工具验证「证书链有效 + 凭证
 * 签名有效 + 未过期 + capability 覆盖 scope」，写 build/auth-binding.json（第三方可
 * 独立重跑本脚本对比）。
 *
 * 用法: node auth/agent-auth-bind.mjs [--plan <plan.json>] [--key <priv>]
 *   [-o build/auth-binding.json] [--ttl <secs>] [--no-ca]
 *   exit 0 = 全部工具认证通过；1 = 至少一个失败（反例场景）。
 */
import { readFileSync, writeFileSync, mkdirSync, existsSync, chmodSync } from "node:fs";
import { dirname, join } from "node:path";
import { createPublicKey, verify, randomBytes, generateKeyPairSync } from "node:crypto";
import { execFileSync } from "node:child_process";

const HERE = dirname(dirname(new URL(import.meta.url).pathname).replace(/^\/+/, "/"));
const argv = process.argv.slice(2);
const arg = (name, def) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : def; };
const planFile = arg("--plan", join(HERE, "build", "agent-plan.json"));
const keyFile = arg("--key", join(HERE, "build", "agent.key"));
const outFile = arg("-o", join(HERE, "build", "auth-binding.json"));
const ttl = parseInt(arg("--ttl", "300"), 10);
const useCa = !argv.includes("--no-ca");   // 默认走外部 CA 信任链；--no-ca 回退自签（反例/兼容）
const ocspUrl = process.env.LUME_OCSP_URL || "";
const certTtl = parseInt(process.env.LUME_CERT_TTL || "300", 10);  // 短命证书默认 300s（缩小吊销窗口）

const plan = JSON.parse(readFileSync(planFile, "utf8"));

// 身份密钥对：若缺失自动生成（自包含；私钥 chmod 600 仅属主，**只被守卫进程读取**）
if (!existsSync(keyFile)) {
  mkdirSync(dirname(keyFile), { recursive: true });
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  writeFileSync(keyFile, privateKey.export({ type: "pkcs8", format: "pem" }));
  writeFileSync(keyFile.replace(/\.key$/, ".pub"), publicKey.export({ type: "spki", format: "pem" }));
  chmodSync(keyFile, 0o600);
}
const pubKey = readFileSync(keyFile.replace(/\.key$/, ".pub"), "utf8");

// 每个工具调用派生 capability（permission:scope，read_data 深化为数据范围级）
//   read:data/sample.lume:rows[0:5]:cols[PRODUCTS,CATEGORIES,PRICES,UNITS]
// ——capability 细粒度到数据行/列：授权决定「能读到哪些行/列」，越界 → 不覆盖。
// 深化 2（列级权限）：capability 用**角色授权列**（role_cols）派生，而非请求列——
// 按列敏感度分权（PRICES/UNITS 仅 analyst 可读；viewer 只有 PRODUCTS/CATEGORIES）。
const data_rows = (plan.data_source || {}).rows || 5;
const role = (plan.agent || {}).role || "analyst";
const ROLE_COLS = { analyst: ["PRODUCTS", "CATEGORIES", "PRICES", "UNITS"],
                    viewer: ["PRODUCTS", "CATEGORIES"] };
const role_cols = (plan.agent || {}).role_cols || ROLE_COLS[role] || ROLE_COLS.analyst;
// 深化 3（范围与数据版本绑定）：capability 绑定授权时的数据快照 version@sha256[:12]
// （data-ver=...）——数据源更新后旧凭证的绑定不再匹配当前数据源 → 失效，须重新授权。
const snap = ds => `${ds.version || "v1"}@${String(ds.sha256 || "").slice(0, 12)}`;
const auth_ds = plan.authorized_data_source || plan.data_source || {};
const current_ds = plan.data_source || {};
const auth_binding = snap(auth_ds), current_binding = snap(current_ds);
const versionDrift = Boolean(plan.authorized_data_source) && auth_binding !== current_binding;
// 深化 6（动态策略 ABAC）：enforcement 已记录 abac_decision；ABAC DENY → 凭证不覆盖该工具
const enfFile = join(dirname(outFile), "enforcement.json");
const abacDecision = existsSync(enfFile)
  ? ((JSON.parse(readFileSync(enfFile, "utf8")).decisions || []).find(d => d.tool === "read_data") || {}).abac_decision
  : null;
const abacDenied = typeof abacDecision === "string" && abacDecision.startsWith("DENY");
const abacRule = typeof abacDecision === "string" && abacDecision.startsWith("ALLOW:")
  ? abacDecision.slice("ALLOW:".length) : null;

const caps = (plan.tool_calls || []).map(tc => {
  const base = `${tc.permission}:${tc.scope}`;
  if (tc.name === "read_data") {
    const _in = tc.input || {};
    const _rows = _in.rows || [];
    const r = (_rows.length === 2) ? `rows[${_rows[0]}:${_rows[1]}]` : "";
    const c = (role_cols.length) ? `cols[${role_cols.join(",")}]` : "";
    const detail = [`data-ver=${auth_binding}`, r, c].filter(Boolean).join(":");
    return detail ? `${base}:${detail}` : base;
  }
  return base;
});

// 短期执行凭证 payload（用守卫签名，私钥隔离——不在此进程读私钥）
const payload = {
  agent_id: plan.agent.agent_id, task: plan.task, capabilities: caps,
  issued_at: Math.floor(Date.now() / 1000),
  expires_at: Math.floor(Date.now() / 1000) + ttl,
  nonce: randomBytes(8).toString("hex"),
};
// 守卫签名：私钥只在 guard.mjs 进程读取，不进入 agent-run / 执行环境
const payloadFile = join(dirname(outFile), "cred-payload.json");
writeFileSync(payloadFile, JSON.stringify(payload));
const signature = execFileSync("node", [join(HERE, "auth", "guard.mjs"), "sign", payloadFile, "--key", keyFile], { encoding: "utf8" }).trim();

// CA 多级信任链（根 CA → 中间 CA → Agent）：若缺失则逐级生成（根 keygen + issue-ca + issue）。
// 第三方用根 CA（ca.pub）+ 中间 CA 证书 verify-chain 验证到叶子。
let certificate = null, intCertificate = null, caRootPub = null;
if (useCa) {
  const certFile = join(HERE, "build", "agent-cert.json");
  const intCertFile = join(HERE, "build", "ca-int-cert.json");
  const caKey = join(HERE, "build", "ca.key");
  const intKey = join(HERE, "build", "ca-int.key");
  const intPub = join(HERE, "build", "ca-int.pub");
  const ca = join(HERE, "auth", "ca.mjs");
  const needIssue = !existsSync(certFile) || (() => {
    try { return JSON.parse(readFileSync(certFile, "utf8")).payload.expires_at <= Math.floor(Date.now() / 1000); }
    catch { return true; }
  })();
  if (needIssue) {
    if (!existsSync(caKey)) execFileSync("node", [ca, "keygen"], { encoding: "utf8" });
    // 中间 CA 密钥对（根 CA 签发其证书）
    if (!existsSync(intKey)) {
      mkdirSync(dirname(intKey), { recursive: true });
      const { privateKey, publicKey } = generateKeyPairSync("ed25519");
      writeFileSync(intKey, privateKey.export({ type: "pkcs8", format: "pem" }));
      writeFileSync(intPub, publicKey.export({ type: "spki", format: "pem" }));
      chmodSync(intKey, 0o600);
    }
    if (!existsSync(intCertFile)) execFileSync("node", [ca, "issue-ca", "--ca", caKey, "--pub", intPub,
      "--agent", "lume-ca-int-001", "-o", intCertFile], { encoding: "utf8" });
    // 短命证书自动续签：过期或缺失时由中间 CA 重签（身份公钥不变，吊销窗口 <= certTtl）
    execFileSync("node", [ca, "issue", "--ca", intKey, "--pub", keyFile.replace(/\.key$/, ".pub"),
      "--agent", plan.agent.agent_id, "--ttl", String(certTtl), "--short-lived", "-o", certFile], { encoding: "utf8" });
  }
  certificate = JSON.parse(readFileSync(certFile, "utf8"));
  intCertificate = JSON.parse(readFileSync(intCertFile, "utf8"));
  caRootPub = readFileSync(caKey.replace(/\.key$/, ".pub"), "utf8");
}

// 信任链验证：① 多级链（根 CA → 中间 CA → Agent，每级验签 + 过期 + CRL + 可选 OCSP 在线状态）
// → ② 从 Agent 证书取公钥验凭证签名
const now = Math.floor(Date.now() / 1000);
let agentPubForVerify = pubKey, certOk = false, certReason = "no-ca";
if (certificate) {
  // 用 ca.mjs verify-chain 独立验证多级链（根 CA 公钥 + 中间 CA 证书）
  try {
    const vcArgs = ["verify-chain", join(HERE, "build", "agent-cert.json"),
      "--root", join(HERE, "build", "ca.pub"), "--int-cert", join(HERE, "build", "ca-int-cert.json")];
    if (ocspUrl) vcArgs.push("--ocsp", ocspUrl);
    execFileSync("node", [join(HERE, "auth", "ca.mjs"), ...vcArgs], { encoding: "utf8", stdio: "pipe" });
    certOk = true; certReason = "valid";
  } catch (e) {
    certOk = false; certReason = "chain-invalid";
  }
  agentPubForVerify = certificate.payload.public_key;
}
const sigOk = verify(null, Buffer.from(canon(payload), "utf8"), createPublicKey(agentPubForVerify), Buffer.from(signature, "hex"));
const notExpired = now <= payload.expires_at && now >= payload.issued_at;
const per_tool = (plan.tool_calls || []).map(tc => {
  const base = `${tc.permission}:${tc.scope}`;
  // 完整 capability（read_data 带数据范围），与 caps 数组一致
  let cap = base, scopeDetail = null, rangeOverscope = false, colOverscope = false;
  if (tc.name === "read_data") {
    const _in = tc.input || {};
    const _rows = _in.rows || [], _cols = _in.cols || [];
    const r = (_rows.length === 2) ? `rows[${_rows[0]}:${_rows[1]}]` : "";
    const c = (role_cols.length) ? `cols[${role_cols.join(",")}]` : "";
    scopeDetail = [`data-ver=${auth_binding}`, r, c].filter(Boolean).join(":") || null;
    if (scopeDetail) cap = `${base}:${scopeDetail}`;
    if (_rows.length === 2 && _rows[1] > data_rows) rangeOverscope = true;
    // 深化 2（列级权限）：请求列必须 ⊆ 角色授权列——请求未授权列（如 viewer 请求
    // 敏感列 PRICES）→ capability 不覆盖（colOverscope），即使行范围合法。
    if (_cols.length && role_cols.length) {
      for (const rc of _cols) if (!role_cols.includes(rc)) { colOverscope = true; break; }
    }
  }
  // 深化 3（范围与数据版本绑定）：授权绑定的数据快照 != 当前数据源 → 旧凭证失效
  // （versionDrift → capability 不覆盖，须对新快照重新授权/重签凭证）。
  const covered = payload.capabilities.includes(cap) && !rangeOverscope && !colOverscope &&
                  !(tc.name === "read_data" && versionDrift) &&
                  !(tc.name === "read_data" && abacDenied);
  return { seq: tc.seq, name: tc.name, capability: cap, scope_detail: scopeDetail,
           verified: certOk && sigOk && notExpired && covered };
});
const allOk = certOk && sigOk && notExpired && per_tool.every(t => t.verified);

const binding = {
  agent_id: plan.agent.agent_id, task: plan.task,
  credential: { payload, signature, public_key: agentPubForVerify },
  public_key: agentPubForVerify, verified: allOk,
  signature_valid: sigOk, not_expired: notExpired,
  issued_at: payload.issued_at, expires_at: payload.expires_at, per_tool,
  // 信任链：多级 CA（根 CA → 中间 CA → Agent；第三方先信根 CA，再信中间 CA，再信 Agent 公钥）
  trust_chain: useCa ? "ca-root->ca-int->agent" : "self-signed",
  certificate, ca_public_key: certificate ? certificate.ca_public_key : null,
  intermediate_certificate: intCertificate,
  ca_root_public_key: caRootPub,
  cert_valid: certOk, cert_reason: certReason,
  // OCSP 在线状态 + 短命证书（自动续签，缩小吊销窗口）
  ocsp_url: ocspUrl || null,
  cert_short_lived: certificate ? certificate.payload.short_lived === true : false,
  cert_remaining_secs: certificate ? certificate.payload.expires_at - now : null,
  // 数据版本绑定：授权快照指纹 vs 当前执行数据源指纹（不一致 → 旧授权失效）
  data_binding: auth_binding, current_data_binding: current_binding,
  version_drift: versionDrift,
  // 动态属性策略（ABAC）：命中的 allow 规则 / 决策（ABAC DENY → 不覆盖）
  abac_rule: abacRule, abac_decision: abacDecision,
  verified_at: new Date().toISOString(),
};
mkdirSync(dirname(outFile), { recursive: true });
writeFileSync(outFile, JSON.stringify(binding, null, 2));
console.log(`agent-auth binding: agent=${plan.agent.agent_id} task=${plan.task}`);
console.log(`  trust chain: ${binding.trust_chain} (cert ${certOk ? "valid" : "INVALID:" + certReason})`);
console.log(`  credential: signature=${sigOk ? "valid" : "INVALID"} expiry=${notExpired ? "valid" : "EXPIRED"} (${ttl}s ttl)`);
for (const t of per_tool) console.log(`  tool ${t.seq} ${t.name}: capability='${t.capability}' ${t.verified ? "OK" : "FAIL"}`);
console.log(allOk ? "AUTH OK — all tool calls authenticated (multi-level CA chain + key guard + short-lived credential + capability)" : "AUTH FAIL — one or more tool calls not authenticated");
process.exit(allOk ? 0 : 1);

// 契约 canonical（sort_keys + 紧凑分隔符）——与 verify-contract.py / ca.mjs / trusted-ts.mjs 一致
function canon(o) {
  if (o === null) return "null";
  if (typeof o === "number" || typeof o === "boolean") return String(o);
  if (typeof o === "string") return JSON.stringify(o);
  if (Array.isArray(o)) return "[" + o.map(canon).join(",") + "]";
  return "{" + Object.keys(o).sort().map(k => JSON.stringify(k) + ":" + canon(o[k])).join(",") + "}";
}
