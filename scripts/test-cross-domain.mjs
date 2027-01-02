#!/usr/bin/env node
/**
 * test-cross-domain.mjs — 跨管理域 / 跨信任根分离（容器化）实验。
 *
 * 演进目标（见 docs/trust-domain.md §3）：
 *   执行侧（Host） ──HTTP──▶ 签名预言机（容器，私钥只在此容器）
 *   验证侧（独立容器，--network none，--read-only，无执行代码、无私钥）
 *   信任根带外：验证容器的公钥来自预言机 /pubkey 端点，而非 evidence 内嵌 public_key。
 *
 * 容器化带来的是「跨管理域」分离：不同文件系统 / 进程 / 网络命名空间、不同 UID、
 * 无共享文件（除显式只读挂载）；同宿主内核仍共享——诚实口径见 docs/trust-domain.md。
 *
 * 断言：
 *   C1 执行侧经 HTTP 调签名预言机容器签名（私钥只在预言机容器挂载）
 *   C2 验证侧容器（python）verify-contract → CONTRACT INTACT（--network none --read-only）
 *   C3 验证侧容器（node）verify-attestation --pub 外部公钥 → ATTESTATION OK
 *   C4 验证侧容器（node）evaluate-plugins --task autonomous-loop → ACCEPT
 *   C5 负例：篡改 evidence → 契约 FAIL + 验签 BROKEN
 *   C6 负例：伪造签名（攻击者密钥）→ 验签 BROKEN（--pub 信任根带外）
 *   C7 负例：verify-attestation 无 --pub → 拒绝（exit 2）
 *   C8 验证侧 bundle 不含执行侧代码 / 私钥
 *
 * 用法: node scripts/test-cross-domain.mjs [evidence.json]
 */
import { readFileSync, writeFileSync, existsSync, mkdirSync, rmSync, cpSync, readdirSync, statSync } from "node:fs";
import { dirname, join, resolve, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";

const HERE = dirname(dirname(fileURLToPath(import.meta.url)));
const WORK = join(HERE, "build", "cross-domain");
const BUNDLE = join(WORK, "bundle");
const ORACLE_NAME = "lume-oracle-crossdomain";
const ORACLE_PORT = 8735;
const ORACLE_TOKEN = "cross-domain-oracle-token-4f2b9c";   // 非回环绑定（容器内 0.0.0.0）必须带令牌

let pass = 0, fail = 0;
function assert(name, cond, detail = "") {
  if (cond) { pass++; console.log(`  ✓ ${name}`); }
  else { fail++; console.log(`  ✗ ${name}${detail ? " — " + detail : ""}`); }
}
function run(cmd, args, opts = {}) {
  const r = spawnSync(cmd, args, { encoding: "utf8", cwd: HERE, ...opts });
  return { status: r.status, out: (r.stdout || "") + (r.stderr || "") };
}
const docker = (args, opts) => run("docker", args, opts);

// ── 0. 准备 evidence（优先带执行宿主回执的 auto-gateway；缺失则先跑脚本化闭环生成）──
let evFile = process.argv[2] ? resolve(process.argv[2]) : join(HERE, "evidence", "auto-gateway.json");
const execPubFile = join(HERE, "build", "auto-exec.pub");
// evidence 存在但对应的构建产物（build/auto-exec.pub）已被 `make clean` 清掉时，也重新生成——
// 否则会拿旧 evidence 去配不存在的公钥文件（C3b/C5b/C6b 会 ENOENT）。
const staleBuildArtifact = existsSync(evFile) && !existsSync(execPubFile);
if (!existsSync(evFile) || staleBuildArtifact) {
  const alt = join(HERE, "evidence", "opencode-loop.json");
  if (!staleBuildArtifact && existsSync(alt)) evFile = alt;
  else {
    console.log(staleBuildArtifact ? "  (build artifact missing — regenerating via test-autonomous-gateway)" : "  (evidence missing — generating via test-autonomous-gateway)");
    run("node", ["scripts/test-autonomous-gateway.mjs"]);
    evFile = join(HERE, "evidence", "auto-gateway.json");
  }
}
if (!existsSync(evFile)) { console.error("no evidence available:", evFile); process.exit(2); }
// 执行宿主公钥（外部信任根：来自执行侧发布，不取自 evidence 内嵌 public_key）
const hasExecReceipt = Boolean(JSON.parse(readFileSync(evFile, "utf8")).execution?.receipt);

rmSync(WORK, { recursive: true, force: true });
mkdirSync(WORK, { recursive: true });

// ── 1. 密钥对：私钥只在预言机容器挂载 ──
const keyDir = join(WORK, "oracle-key");
mkdirSync(keyDir, { recursive: true });
const keyRes = run("node", ["attestation/keygen.mjs", "-k", join(keyDir, "attest.key"), "-p", join(keyDir, "attest.pub")]);
assert("C1 keypair generated (private key isolated to oracle mount)", keyRes.status === 0, keyRes.out);

// ── 2. 启动签名预言机容器（私钥仅挂载到此容器；验证容器无此挂载）──
docker(["rm", "-f", ORACLE_NAME]);
const uid = `${process.getuid()}:${process.getgid()}`;
const startOracle = docker([
  "run", "-d", "--name", ORACLE_NAME, "--user", uid,
  "-p", `127.0.0.1:${ORACLE_PORT}:8734`,
  "-v", `${join(HERE, "attestation")}:/attestation:ro`,
  "-v", `${keyDir}:/key:ro`,
  "node:24-slim",
  "node", "/attestation/signing-oracle-server.mjs",
  "--key", "/key/attest.key", "--pub", "/key/attest.pub", "--port", "8734", "--host", "0.0.0.0",
  "--token", ORACLE_TOKEN,
]);
assert("C1 oracle container started", startOracle.status === 0, startOracle.out);

let pubPem = null;
for (let i = 0; i < 30 && !pubPem; i++) {
  try {
    const res = await fetch(`http://127.0.0.1:${ORACLE_PORT}/pubkey`);
    if (res.ok) pubPem = await res.text();
  } catch { /* not ready yet */ }
  if (!pubPem) await new Promise(r => setTimeout(r, 300));
}
assert("C1 oracle /pubkey reachable (out-of-band trust root)", !!pubPem && pubPem.includes("BEGIN PUBLIC KEY"));
const trustedPub = join(WORK, "trusted-pub.pem");
writeFileSync(trustedPub, pubPem || "");

try {
  // ── 3. 执行侧（Host）经 HTTP 请求签名（客户端从不接触私钥）──
  const signedEv = join(WORK, "evidence-signed.json");
  const signRes = run("node", ["attestation/oracle-client.mjs", "sign", evFile, "--url", `http://127.0.0.1:${ORACLE_PORT}`, "--token", ORACLE_TOKEN, "-o", signedEv]);
  assert("C1 host signs evidence via oracle container (client never touches key)", signRes.status === 0, signRes.out);
  const signed = JSON.parse(readFileSync(signedEv, "utf8"));
  assert("C1 attestation present with remote signer", signed.attestation?.signer === "remote-signing-oracle" && !!signed.attestation?.signature);

  // ── 4. 构建验证侧 bundle：只有验证侧组件 + 数据 + evidence + 外部公钥 ──
  const copy = (rel) => { const dst = join(BUNDLE, rel); mkdirSync(dirname(dst), { recursive: true }); cpSync(join(HERE, rel), dst); };
  copy("contracts/verify-contract.py");
  copy("contracts/canonical.py");
  copy("attestation/verify-attestation.mjs");
  copy("attestation/verify-receipt.mjs");
  copy("attestation/lib.mjs");
  copy("evaluator/evaluate-plugins.mjs");
  copy("evaluator/tasks.json");
  copy("evaluator/acceptance-autonomous.json");
  copy("evaluator/acceptance-plugins.json");
  copy("data/raw/inventory.csv");
  for (const f of readdirSync(join(HERE, "evaluator", "plugins"))) copy(`evaluator/plugins/${f}`);
  copyFileToBundle(signedEv, "evidence.json");
  copyFileToBundle(trustedPub, "trusted-pub.pem");
  if (hasExecReceipt && existsSync(execPubFile)) copyFileToBundle(execPubFile, "exec-host-pub.pem");
  function copyFileToBundle(src, name) { mkdirSync(BUNDLE, { recursive: true }); cpSync(src, join(BUNDLE, name)); }

  // C8：bundle 不含执行侧代码 / 私钥
  const allFiles = [];
  (function walk(d) {
    for (const f of readdirSync(d)) {
      const p = join(d, f);
      statSync(p).isDirectory() ? walk(p) : allFiles.push(relative(BUNDLE, p));
    }
  })(BUNDLE);
  const hasExec = allFiles.some(f => /^(gateway|sandbox|adapters|scripts|auth)\//.test(f));
  const hasKey = allFiles.some(f => /\.key$/.test(f));
  let hasPriv = false;
  // 检测真实 PEM 私钥块（含 base64 主体），而不是源码里出现 "PRIVATE KEY" 字样（lib.mjs 的检测正则）
  for (const f of allFiles) if (/-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[A-Za-z0-9+/=\s]{40,}-----END/.test(readFileSync(join(BUNDLE, f), "utf8"))) hasPriv = true;
  assert("C8 verifier bundle has NO execution-side code", !hasExec, allFiles.join(","));
  assert("C8 verifier bundle has NO private key", !hasKey && !hasPriv);

  // 容器运行参数：无网络、只读根、去 capabilities、不可提权、bundle 只读挂载
  const verifierArgs = (image, cmd) => [
    "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL",
    "--security-opt", "no-new-privileges", "--user", uid, "--tmpfs", "/tmp",
    "-v", `${BUNDLE}:/bundle:ro`, "-w", "/bundle", image, ...cmd,
  ];

  // ── 5. C2：验证容器（python）契约校验 ──
  const vc = docker(verifierArgs("python:3.12-slim", ["python3", "contracts/verify-contract.py", "evidence.json"]));
  assert("C2 verify-contract in isolated container → CONTRACT INTACT",
    vc.status === 0 && /CONTRACT INTACT/.test(vc.out), vc.out.split("\n").slice(-3).join(" "));

  // ── 6. C3：验证容器（node）验签（外部 --pub，网络关闭）──
  const va = docker(verifierArgs("node:24-slim", ["node", "attestation/verify-attestation.mjs", "verify", "evidence.json", "--pub", "trusted-pub.pem"]));
  assert("C3 verify-attestation in isolated container → ATTESTATION OK",
    va.status === 0 && /ATTESTATION OK/.test(va.out), va.out);

  // ── 6b. C3b：验证容器（node）执行宿主回执验签（外部 exec-host --pub，网络关闭）──
  let vrc = null;
  if (hasExecReceipt) {
    vrc = docker(verifierArgs("node:24-slim", ["node", "attestation/verify-receipt.mjs", "verify", "evidence.json", "--pub", "exec-host-pub.pem"]));
    assert("C3b verify-receipt in isolated container → RECEIPT OK (gateway observation ↔ execution record bound)",
      vrc.status === 0 && /RECEIPT OK/.test(vrc.out), vrc.out);
  } else {
    assert("C3b execution receipt present in evidence (evidence must carry execution.receipt)", false, `no execution.receipt in ${relative(HERE, evFile)}`);
  }

  // ── 7. C4：验证容器（node）独立验收 ──
  const ev = docker(verifierArgs("node:24-slim", ["node", "evaluator/evaluate-plugins.mjs", "evidence.json", "--task", "autonomous-loop", "-o", "/tmp/evaluated.json"]));
  assert("C4 evaluate-plugins in isolated container → ACCEPT",
    ev.status === 0 && /PLUGIN EVALUATION ACCEPT/.test(ev.out), ev.out.split("\n").slice(-4).join(" "));

  // ── 8. C5：篡改 evidence（source 改一行 → chain.source 重算 FAIL；同时断验签）──
  const tampered = JSON.parse(readFileSync(signedEv, "utf8"));
  tampered.source = String(tampered.source || "") + "\n// tampered after signing";
  writeFileSync(join(BUNDLE, "evidence-tampered.json"), JSON.stringify(tampered, null, 2));
  const vcT = docker(verifierArgs("python:3.12-slim", ["python3", "contracts/verify-contract.py", "evidence-tampered.json"]));
  assert("C5 tampered evidence → verify-contract FAIL", vcT.status !== 0 && !/CONTRACT INTACT/.test(vcT.out));
  const vaT = docker(verifierArgs("node:24-slim", ["node", "attestation/verify-attestation.mjs", "verify", "evidence-tampered.json", "--pub", "trusted-pub.pem"]));
  assert("C5 tampered evidence → attestation BROKEN", vaT.status === 2 && /ATTESTATION BROKEN/.test(vaT.out), vaT.out);

  // ── 9. C6：伪造签名（攻击者密钥）→ 验签 BROKEN（信任根带外，不信任 evidence 内嵌公钥）──
  const atkDir = join(WORK, "attacker-key");
  mkdirSync(atkDir, { recursive: true });
  run("node", ["attestation/keygen.mjs", "-k", join(atkDir, "attacker.key"), "-p", join(atkDir, "attacker.pub")]);
  const forgeRes = run("node", ["-e", `
    import { readFileSync, writeFileSync } from "node:fs";
    import { attestationPayload, sha, ed25519Sign } from "./attestation/lib.mjs";
    const e = JSON.parse(readFileSync(process.argv[1], "utf8"));
    const priv = readFileSync(process.argv[2], "utf8");
    const pub = readFileSync(process.argv[3], "utf8");
    const payload = attestationPayload(e);
    e.attestation = { algo: "ed25519-signing-oracle", signer: "remote-signing-oracle", key_id: "attacker-key",
      public_key: pub, signed_payload_sha: sha(payload), signature: ed25519Sign(payload, priv) };
    writeFileSync(process.argv[4], JSON.stringify(e, null, 2));
  `, signedEv, join(atkDir, "attacker.key"), join(atkDir, "attacker.pub"), join(BUNDLE, "evidence-forged.json")]);
  assert("C6 forged evidence prepared", forgeRes.status === 0, forgeRes.out);
  const vaF = docker(verifierArgs("node:24-slim", ["node", "attestation/verify-attestation.mjs", "verify", "evidence-forged.json", "--pub", "trusted-pub.pem"]));
  assert("C6 forged signature (attacker key) → ATTESTATION BROKEN against external --pub",
    vaF.status === 2 && /ATTESTATION BROKEN/.test(vaF.out), vaF.out);

  // ── 9b. C5b / C6b：执行宿主回执负例 ──
  let vrcT = null, vrcF = null;
  if (hasExecReceipt) {
    // 篡改执行记录字段（output.stdout_sha256）→ 回执与 evidence 不一致 → RECEIPT BROKEN
    const tamRec = JSON.parse(readFileSync(signedEv, "utf8"));
    tamRec.output.stdout_sha256 = "0".repeat(64);
    writeFileSync(join(BUNDLE, "evidence-tampered-exec.json"), JSON.stringify(tamRec, null, 2));
    vrcT = docker(verifierArgs("node:24-slim", ["node", "attestation/verify-receipt.mjs", "verify", "evidence-tampered-exec.json", "--pub", "exec-host-pub.pem"]));
    assert("C5b tampered execution record → RECEIPT BROKEN", vrcT.status === 2 && /RECEIPT BROKEN/.test(vrcT.out), vrcT.out);
    // 伪造回执（攻击者密钥重签 payload，内嵌攻击者公钥）→ 外部 exec-host --pub 不认 → BROKEN
    const forgeRecRes = run("node", ["-e", `
      import { readFileSync, writeFileSync } from "node:fs";
      import { canon, ed25519Sign } from "./attestation/lib.mjs";
      const e = JSON.parse(readFileSync(process.argv[1], "utf8"));
      const priv = readFileSync(process.argv[2], "utf8");
      const pub = readFileSync(process.argv[3], "utf8");
      const r = e.execution.receipt;
      r.public_key = pub;
      r.signature = ed25519Sign(canon(r.payload), priv);
      writeFileSync(process.argv[4], JSON.stringify(e, null, 2));
    `, signedEv, join(atkDir, "attacker.key"), join(atkDir, "attacker.pub"), join(BUNDLE, "evidence-forged-exec.json")]);
    assert("C6b forged execution receipt prepared", forgeRecRes.status === 0, forgeRecRes.out);
    vrcF = docker(verifierArgs("node:24-slim", ["node", "attestation/verify-receipt.mjs", "verify", "evidence-forged-exec.json", "--pub", "exec-host-pub.pem"]));
    assert("C6b forged execution receipt (attacker key) → RECEIPT BROKEN against external exec-host --pub",
      vrcF.status === 2 && /RECEIPT BROKEN/.test(vrcF.out), vrcF.out);
  }

  // ── 10. C7：无 --pub → 拒绝（强制外部公钥）──
  const vaNo = docker(verifierArgs("node:24-slim", ["node", "attestation/verify-attestation.mjs", "verify", "evidence.json"]));
  assert("C7 verify-attestation without --pub rejected (exit 2)", vaNo.status === 2, vaNo.out);

  // ── 11. 容器内确认：验证容器里没有私钥文件 ──
  const ls = docker(verifierArgs("alpine:3.20", ["sh", "-c", "find /bundle -name '*.key' | wc -l"]));
  assert("C8 verifier container sees no private key file", ls.status === 0 && ls.out.trim().startsWith("0"), ls.out);

  // ── 12. 结果工件 ──
  const result = {
    schema: "lume-cross-domain-verification/1",
    ran_at: new Date().toISOString(),
    evidence: relative(HERE, evFile),
    domains: {
      execution: { location: "host", role: "signs via HTTP oracle; never sees private key" },
      signing_oracle: { container: "node:24-slim", name: ORACLE_NAME, port: `127.0.0.1:${ORACLE_PORT}`, private_key_mount: "only this container" },
      verifier_contract: { container: "python:3.12-slim", network: "none", rootfs: "read-only", caps: "dropped", user: uid },
      verifier_attestation: { container: "node:24-slim", network: "none", rootfs: "read-only", caps: "dropped", user: uid, trust_root: "external --pub fetched from oracle /pubkey" },
      verifier_evaluator: { container: "node:24-slim", network: "none", rootfs: "read-only", caps: "dropped", user: uid },
      verifier_receipt: { container: "node:24-slim", network: "none", rootfs: "read-only", caps: "dropped", user: uid, trust_root: "external exec-host --pub (published by execution side, not embedded in evidence)" },
    },
    checks: {
      contract: /CONTRACT INTACT/.test(vc.out),
      attestation: /ATTESTATION OK/.test(va.out),
      execution_receipt: /RECEIPT OK/.test(vrc?.out || ""),
      acceptance: /PLUGIN EVALUATION ACCEPT/.test(ev.out),
      tamper_rejected: vcT.status !== 0 && vaT.status === 2,
      forgery_rejected: vaF.status === 2,
      receipt_tamper_rejected: vrcT?.status === 2 && /RECEIPT BROKEN/.test(vrcT?.out || ""),
      receipt_forgery_rejected: vrcF?.status === 2 && /RECEIPT BROKEN/.test(vrcF?.out || ""),
      no_pub_rejected: vaNo.status === 2,
      bundle_clean: !hasExec && !hasKey && !hasPriv,
    },
    honest_scope: "Containers on the same host kernel — separate admin domains (filesystem/network/process namespaces, UID, read-only mounts, no-network verifier) but not separate physical machines.",
  };
  mkdirSync(join(HERE, "evidence", "cross-domain"), { recursive: true });
  writeFileSync(join(HERE, "evidence", "cross-domain", "result.json"), JSON.stringify(result, null, 2));
  console.log(`\n${pass} passed, ${fail} failed`);
  console.log(`  result artifact: evidence/cross-domain/result.json`);
} finally {
  docker(["rm", "-f", ORACLE_NAME]);
}
process.exit(fail ? 1 : 0);
