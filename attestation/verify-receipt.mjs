#!/usr/bin/env node
/**
 * verify-receipt.mjs — 执行宿主签名回执验证器（验证侧组件，用外部公钥独立验签）。
 *
 * 验证 evidence.execution.receipt：执行宿主（Gateway Observation ↔ Server Execution Record 绑定）
 * 用外部可信执行宿主公钥验证 Ed25519 签名，并核对回执 payload 与 evidence 字段一致：
 *   seq（execute 调用序号）· program_sha256 · stdout_sha256 · exit · gate_verdict
 * 不信任 evidence 内嵌 public_key；私钥从不出现。
 *
 * 两种信任根模式（二选一，均带外）：
 *   --pub <exec-host.pub>           直接给执行宿主公钥
 *   --keyring <keys.json>           密钥注册表（轮换/撤销感知：receipt.key_id 必须 status=active）
 *
 * 用法: node attestation/verify-receipt.mjs verify <evidence.json> --pub <exec-host.pub>
 *       node attestation/verify-receipt.mjs verify <evidence.json> --keyring <keys.json>
 *   exit 0 = RECEIPT OK；1 = 无回执（跳过）；2 = 验签失败/字段不一致/用法错误。
 */
import { readFileSync } from "node:fs";
import { canon, ed25519Verify } from "./lib.mjs";

const argv = process.argv.slice(2);
const USAGE = "usage: node attestation/verify-receipt.mjs verify <evidence.json> --pub <exec-host.pub> | --keyring <keys.json>";
if (argv[0] !== "verify" || (!argv.includes("--pub") && !argv.includes("--keyring"))) {
  console.error(USAGE);
  process.exit(2);
}
const evFile = argv.find((a, i) => i > 0 && a.endsWith(".json") && argv[i - 1] !== "--pub" && argv[i - 1] !== "--keyring");
const pubFile = argv.includes("--pub") ? argv[argv.indexOf("--pub") + 1] : null;
const keyringFile = argv.includes("--keyring") ? argv[argv.indexOf("--keyring") + 1] : null;
if (!evFile || (!pubFile && !keyringFile)) { console.error(USAGE); process.exit(2); }

const evidence = JSON.parse(readFileSync(evFile, "utf8"));
const receipt = evidence.execution && evidence.execution.receipt;
if (!receipt) { console.log("no execution receipt — not bound (skipping)"); process.exit(1); }
const p = receipt.payload || {};
const mismatches = [];

// 信任根解析：--pub 直接公钥；--keyring 按 receipt.key_id 查注册表并要求 active
let pub = null;
if (pubFile) {
  pub = readFileSync(pubFile, "utf8");
} else {
  const ring = JSON.parse(readFileSync(keyringFile, "utf8"));
  const entry = (ring.keys || {})[receipt.key_id];
  if (!entry) mismatches.push(`unknown receipt key_id "${receipt.key_id}" (not in keyring)`);
  else if (entry.status !== "active") mismatches.push(`receipt key_id "${receipt.key_id}" is ${entry.status} — only active keys are trusted`);
  else pub = entry.public_key;
}
const sigOk = pub ? (() => { try { return ed25519Verify(canon(p), receipt.signature, pub); } catch { return false; } })() : false;

const execCall = (evidence.agent && evidence.agent.tool_calls || []).filter(t => t.name === "execute").pop();
if (!sigOk) mismatches.push("signature invalid against external execution-host public key");
if (p.schema !== "lume-execution-receipt/1") mismatches.push("unknown receipt schema");
if (p.tool !== "execute") mismatches.push("receipt tool != execute");
if (!execCall) mismatches.push("no execute tool call (gateway observation)");
else {
  if (p.seq !== execCall.seq) mismatches.push(`seq mismatch: receipt ${p.seq} vs gateway observation ${execCall.seq}`);
  if (p.program_sha256 !== (evidence.chain && evidence.chain.source_sha256)) mismatches.push("program_sha256 != chain.source_sha256");
  if (p.stdout_sha256 !== (evidence.output && evidence.output.stdout_sha256)) mismatches.push("stdout_sha256 != output.stdout_sha256");
  if (p.exit !== (evidence.output && evidence.output.exit)) mismatches.push("exit != output.exit");
  const gv = p.gate_verdict;
  if (gv !== null && gv !== undefined && gv !== (evidence.chain && evidence.chain.gate_verdict)) mismatches.push("gate_verdict != chain.gate_verdict");
}
if (mismatches.length === 0) {
  console.log(`RECEIPT OK — execution-host signature verified against external public key; bound to gateway observation seq ${p.seq} (program/stdout/exit/gate match)`);
  process.exit(0);
}
console.log("RECEIPT BROKEN — " + mismatches.join("; "));
process.exit(2);
