#!/usr/bin/env node
/**
 * trust-domain-check.mjs — 信任域边界自检（P1 动作 5）。
 *
 * 演进目标（见 docs/design-p2.md / TODO 备注）：
 *   [Agent/Gateway/Sandbox] ──契约──▶ [Policy/Evaluator/Replay] ──签名──▶ [Signing Oracle / 验证侧]
 *
 * 本自检验证「验证侧」与「执行侧」的信任域边界：
 *   1. 验证侧组件（verify-contract / verify-attestation / evaluate-plugins / replay）
 *      不依赖执行侧代码（agent-run / gateway / sandbox / adapters / auth 执行侧）。
 *   2. 验证侧不引用私钥（*.key / *_SECRET / *_KEY）——信任凭据只在签名预言机服务端。
 *   3. verify-attestation 强制外部可信公钥（--pub），不默认信任嵌入公钥。
 *   4. 签名预言机私钥只在服务端进程（signing-oracle-server 读 --key；oracle-client 不读）。
 *
 * 用法: node scripts/trust-domain-check.mjs   # exit 0 = TRUST DOMAIN OK
 */
import { readFileSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(dirname(fileURLToPath(import.meta.url)));
const violations = [];

// 执行侧模块（验证侧不得依赖）：agent 流程、网关、沙箱、各语言执行适配器、auth 执行侧
const EXECUTION_SIDE = [
  "gateway/", "sandbox/", "adapters/", "auth/",
  "scripts/agent-run.sh", "scripts/run-verified.sh", "scripts/gate.sh",
  "scripts/policy-engine.sh", "scripts/llm-generate.sh", "scripts/build-manifest.sh",
];
// 验证侧组件（只消费契约 + evidence + 外部公钥，独立于执行侧信任域）
const VERIFY_SIDE = [
  "contracts/verify-contract.py", "contracts/canonical.py",
  "attestation/verify-attestation.mjs", "attestation/verify-receipt.mjs", "attestation/verify-client-log.mjs", "attestation/lib.mjs",
  "evaluator/evaluate-plugins.mjs",
  "replay/replay-evidence.mjs", "replay/third-party-verify.mjs",
];

// 提取 import 引用（JS: import from / require / import()；Python: import/from）
function importsOf(src) {
  const refs = [];
  for (const m of src.matchAll(/import\s+[^;]+?from\s+["']([^"']+)["']/g)) refs.push(m[1]);
  for (const m of src.matchAll(/require\s*\(\s*["']([^"']+)["']/g)) refs.push(m[1]);
  for (const m of src.matchAll(/import\s*\(\s*["']([^"']+)["']\s*\)/g)) refs.push(m[1]);
  for (const m of src.matchAll(/^import\s+([\w.]+)/gm)) refs.push(m[1]);
  for (const m of src.matchAll(/^from\s+([\w.]+)/gm)) refs.push(m[1]);
  return refs;
}

for (const rel of VERIFY_SIDE) {
  const f = join(HERE, rel);
  if (!existsSync(f)) { violations.push(`verify-side file missing: ${rel}`); continue; }
  const src = readFileSync(f, "utf8");
  // 1) 验证侧不依赖执行侧代码
  for (const ref of importsOf(src)) {
    for (const ex of EXECUTION_SIDE) {
      if (ref.includes(ex)) violations.push(`VERIFY_SIDE ${rel} depends on EXECUTION_SIDE: "${ref}"`);
    }
  }
  // 2) 验证侧不引用私钥 / 密钥环境变量
  if (/\.key\b|_SECRET\b|_KEY\b|attest\.key/.test(src))
    violations.push(`VERIFY_SIDE ${rel} references a private key / secret (must stay in signing oracle)`);
}

// 3) verify-attestation 强制外部可信公钥（不默认信任嵌入公钥）
const va = readFileSync(join(HERE, "attestation/verify-attestation.mjs"), "utf8");
if (!va.includes("--pub") || !va.includes("!argv.includes(\"--pub\")"))
  violations.push("verify-attestation.mjs does not require --pub (external trusted public key)");

// 4) 签名预言机私钥服务端隔离：server 读 --key，client 不读 --key（客户端从不接触私钥）
const server = readFileSync(join(HERE, "attestation/signing-oracle-server.mjs"), "utf8");
const client = readFileSync(join(HERE, "attestation/oracle-client.mjs"), "utf8");
if (!server.includes("--key") || !server.includes("ed25519Sign"))
  violations.push("signing-oracle-server.mjs must read --key and sign (private key server-side)");
if (client.includes("--key") || client.includes("ed25519Sign") || client.includes("readFileSync(.*key"))
  violations.push("oracle-client.mjs must NOT read the private key (client never touches it)");

if (violations.length) {
  console.log("TRUST DOMAIN BROKEN:");
  for (const v of violations) console.log("  ✗ " + v);
  process.exit(1);
}
console.log(`TRUST DOMAIN OK — ${VERIFY_SIDE.length} verify-side components independent of execution side`);
console.log("  verify-side: verify-contract / verify-attestation / evaluate-plugins / replay / third-party-verify");
console.log("  execution-side boundary: agent-run / gateway / sandbox / adapters (not imported by verify side)");
console.log("  private key: signing-oracle-server only (oracle-client never reads it); verify uses external --pub");
