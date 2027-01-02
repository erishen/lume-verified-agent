#!/usr/bin/env node
/**
 * test-cross-machine.mjs — 跨物理机器信任根分离（本机 macOS 执行侧 ↔ 腾讯云独立验证侧）。
 *
 * 两台**真实不同物理机、不同内核、不同 root 域**：
 *   执行侧 A（本机）：网关 + 执行宿主；exec-host 私钥只在 A（chmod 600，从不出 A）；
 *                    生成 evidence + execution.receipt，并把**公钥**带外送到 B。
 *   验证侧 B（腾讯云 B_HOST）：attestation 私钥 + TS 私钥只在 B（0700 root，从不出 B）；
 *                    keyring 带外注册 A 的 exec-host 公钥（active/rotated/revoked）；
 *                    在无网络（unshare -n）+ nobody（65534）+ 只读 verify-side bundle 的隔离进程中
 *                    独立跑 verify-contract / verify-attestation --pub / verify-receipt --keyring /
 *                    trusted-ts --pub / evaluate-plugins + append-only 日志 + 只读存储。
 *
 * 断言：
 *   M1 两台物理机身份不同（hostname / kernel / machine-id）
 *   M2 执行侧私钥只在本机 A；验证侧私钥只在腾讯云 B；bundle 无执行侧代码/无私钥
 *   M3 带外公钥注册（exec-host.pub → B keyring active）
 *   M4 远端信任根签 attestation + 可信时间戳（私钥从不出 B）
 *   M5 远端隔离验证：CONTRACT INTACT / ATTESTATION OK / RECEIPT OK / VALID / ACCEPT / append-log / store
 *   M6 负例：篡改 evidence → 契约/验签/回执/时间戳全部 BROKEN
 *   M7 负例：keyring 轮换后旧回执 → RECEIPT BROKEN
 *   M8 根清单 + 根公钥带外 pin：B 的 root.key 签 root-manifest.json（attest.pub / ts.pub /
 *      exec-keys.json 摘要）；A 首次带外 pin root.pub 并持久化，之后每次校验清单必须用
 *      pin 的根公钥验签 + 核对摘要；负例：篡改清单 / 错误 pin / 篡改 keyring / 轮换根密钥 → BROKEN
 *   M9 PKI 升级：B 的根 CA（ca.key 0700 root）给 attest/ts/root-leaf 签叶子证书（含有效期），
 *      root-manifest 携带 signer_cert 并绑定 CA；A 首次带外 pin 根 CA 证书（build/pinned-root-ca.crt），
 *      校验链（openssl verify + 有效期）→ 证书公钥验签清单 → 摘要；attest/ts 公钥由证书认证；
 *      负例：过期 / 攻击者 CA / 篡改清单 / B 轮换 CA → BROKEN
 *   M10 CRL 吊销：CA 维护持久化数据库（index.txt / serial / crlnumber），签发 root-ca.crl
 *      （CA 签名，纳入根清单摘要）；验证侧 `openssl verify -CRLfile -crl_check` 拒绝被吊销叶子证书；
 *      负例：吊销 attest.crt → 证书验证 BROKEN（revoked）；攻击者签的 CRL → BROKEN；过期 CRL 与清单
 *      摘要不符 → BROKEN；重新签发 attest.crt（新序列号）→ 重新 OK
 *   M11 OCSP 在线吊销：B 上响应器只绑 127.0.0.1（CA 签响应，带 nonce），A 经 SSH 隧道查询
 *      `OCSP GOOD` / 吊销后即时 `OCSP REVOKED`（无需重拉 CRL）/ 攻击者 issuer → 失败 / 重签 → GOOD
 *   M12 根 CA 证书指纹带外比对 + enrollment 记录：A/B 两侧指纹一致；首次带外登记记录
 *      （build/pinned-root-ca.enrollment.json）持久化；负例：pin 证书被替换 / 记录被篡改 → ENROLLMENT BROKEN
 *   M13 第三方见证者（C：阿里云 ECS，不同云厂商）：C 有自己的见证密钥与独立 pin，独立校验 B 的
 *      根清单 + 工件摘要 + CRL 并签见证回执（manifest sha256 / CA 指纹 / epoch），A 用 C 的 pin 公钥验回执；
 *      负例：篡改回执 / 错误见证公钥 / 篡改清单 / 篡改工件 → BROKEN / REJECTED
 *
 * 用法: node scripts/test-cross-machine.mjs [--remote user@host]（或环境变量 LUME_REMOTE_HOST；B 侧主机需显式指定）
 */
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { createServer } from "node:net";
import { createInterface } from "node:readline";
import { readFileSync, writeFileSync, mkdirSync, rmSync, copyFileSync, chmodSync, existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

const HERE = resolve(dirname(new URL(import.meta.url).pathname), "..");
const argv = process.argv.slice(2);
const ri = argv.indexOf("--remote");
const REMOTE = ri >= 0 ? argv[ri + 1] : (process.env.LUME_REMOTE_HOST || "root@B_HOST");
const WORK = join(HERE, "build", "cross-machine");
const BUNDLE = join(WORK, "bundle");
const REMOTE_BASE = "/opt/lume-crossmachine";
let pass = 0, fail = 0;
function assert(name, cond, detail = "") {
  if (cond) { pass++; console.log(`  ✓ ${name}`); }
  else { fail++; console.log(`  ✗ ${name}${detail ? " — " + detail : ""}`); }
}
const statPinMode = (f) => { const r = spawnSync("stat", ["-f", "%Lp", f], { encoding: "utf8" }); return (r.stdout || "").trim(); };
const run = (cmd, args, opts = {}) => {
  const r = spawnSync(cmd, args, { encoding: "utf8", cwd: HERE, ...opts });
  return { status: r.status, out: (r.stdout || "") + (r.stderr || "") };
};
// 腾讯云 SSH 会输出扫码登录横幅（stderr）；过滤横幅，只保留命令 stdout/stderr 实质行
const stripBanner = (s) => s.split("\n").filter(l =>
  !/QR code|WeChat|up\.yd\.qcloud\.com|^\*{10,}|█|请使用微信扫码/.test(l) &&
  !/^\*\* /.test(l) && !/store now, decrypt later/.test(l) &&
  !/^Warning: Permanently added/.test(l)).join("\n");
// 连接复用：B 的 SSH 网关在密集连接下会瞬断（限流），同一主机复用一条 master 连接（12 连发 0 失败）
const SSH_CTL = "/tmp/lume-ssh-%C";
const CTL_OPTS = ["-o", "ControlMaster=auto", "-o", `ControlPath=${SSH_CTL}`, "-o", "ControlPersist=120"];
const SSH_BASE = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=no",
  "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=4"];
const SSH_OPTS = [...SSH_BASE, ...CTL_OPTS];
// 负例必须独立连接（不复用 multiplexed master，否则会沿用之前用 witness 密钥建立的会话）
const NO_CTL = ["-o", "ControlMaster=no", "-o", "ControlPath=none"];
// B 的 SSH 网关在密集连接下会瞬断（Connection closed/reset）——瞬时错误重试 3 次（1s/2s 退避）
const TRANSIENT_SSH = /Connection closed|Connection reset|kex_exchange_identification|Broken pipe|Operation timed out|Connection timed out|ECONNRESET/i;
const runSsh = (cmd, args, opts = {}) => {
  let r;
  for (let attempt = 1; attempt <= 3; attempt++) {
    r = run(cmd, args, opts);
    if (r.status === 0 || !TRANSIENT_SSH.test(r.out)) return r;
    spawnSync("sleep", [String(attempt)]);
  }
  return r;
};
const ssh = (cmd) => { const r = runSsh("ssh", [...SSH_OPTS, REMOTE, cmd]); return { ...r, out: stripBanner(r.out) }; };
const scp = (src, dst) => { const r = runSsh("scp", ["-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=no", ...CTL_OPTS, "-r", src, `${REMOTE}:${dst}`]); return { ...r, out: stripBanner(r.out) }; };
// 第三方见证者 C（阿里云 ECS，不同云厂商）+ 独立运维凭据（witness 非 root 用户 + 独立 SSH 密钥）
const WITNESS_HOST = process.env.LUME_WITNESS_HOST || "C_HOST";
const WITNESS_ROOT = `root@${WITNESS_HOST}`;
const WITNESS_USER = "witness";
const WITNESS = `${WITNESS_USER}@${WITNESS_HOST}`;
const WBASE = `/home/${WITNESS_USER}/lume-witness`;
const WITNESS_KEY = join(HERE, "build", "witness-ssh.key");
const WITNESS_PUBKEY = WITNESS_KEY + ".pub";
// C 的 root 管理密钥（与 B 的 id_rsa、witness 密钥都不同）：只用于 provisioning / 维护
const WITNESS_ADMIN_KEY = join(HERE, "build", "witness-admin-ssh.key");
const WITNESS_ADMIN_PUBKEY = WITNESS_ADMIN_KEY + ".pub";
const PIN_WITNESS = join(HERE, "build", "pinned-witness.pub");
const B_SSH_KEY = join(process.env.HOME || "/root", ".ssh", "id_rsa");
const sshW = (cmd) => { const r = runSsh("ssh", [...SSH_OPTS, "-i", WITNESS_KEY, "-o", "IdentitiesOnly=yes", WITNESS, cmd]); return { ...r, out: stripBanner(r.out) }; };
const scpW = (src, dst) => { const r = runSsh("scp", ["-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=no", ...CTL_OPTS, "-i", WITNESS_KEY, "-o", "IdentitiesOnly=yes", "-r", src, `${WITNESS}:${dst}`]); return { ...r, out: stripBanner(r.out) }; };
const scpWFrom = (remotePath, localPath) => { const r = runSsh("scp", ["-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=no", ...CTL_OPTS, "-i", WITNESS_KEY, "-o", "IdentitiesOnly=yes", `${WITNESS}:${remotePath}`, localPath]); return { ...r, out: stripBanner(r.out) }; };
const sha256Hex = (b) => createHash("sha256").update(b).digest("hex");

rmSync(WORK, { recursive: true, force: true });
mkdirSync(BUNDLE, { recursive: true });

// ── M1: 两台物理机身份 ──
const localId = run("sh", ["-c", "hostname; uname -s -m; sysctl -n hw.model 2>/dev/null || true"]);
const remoteId = ssh("hostname; uname -s -m; cat /etc/machine-id");
const localHost = localId.out.trim().split("\n")[0];
const remoteHost = remoteId.out.trim().split("\n")[0];
const localKernel = localId.out.trim().split("\n")[1];
const remoteKernel = remoteId.out.trim().split("\n")[1];
const remoteMachineId = remoteId.out.trim().split("\n")[2];
assert("M1 distinct physical machines (hostname / kernel / machine-id)",
  localHost !== remoteHost && localKernel !== remoteKernel && /^[0-9a-f]{32}$/.test(remoteMachineId || ""),
  `local=${localHost}/${localKernel} remote=${remoteHost}/${remoteKernel}/${remoteMachineId}`);

// ── 准备 verify-side bundle（只含验证侧组件与原始数据，无执行侧代码/无私钥）──
const VERIFY_FILES = [
  "contracts/verify-contract.py", "contracts/canonical.py",
  "attestation/lib.mjs", "attestation/keygen.mjs", "attestation/signing-oracle.mjs",
  "attestation/verify-attestation.mjs", "attestation/verify-receipt.mjs",
  "evaluator/evaluate-plugins.mjs", "evaluator/tasks.json", "evaluator/acceptance-autonomous.json",
  "evaluator/plugins/numeric-metrics.mjs", "evaluator/plugins/autonomous-loop.mjs",
  "trustroot/append-log.mjs", "trustroot/evidence-store.mjs", "trustroot/trusted-ts.mjs", "trustroot/keyring.mjs",
  "trustroot/root-manifest.mjs", "trustroot/pki.mjs", "trustroot/ocsp.mjs", "trustroot/witness.mjs",
  "data/raw/inventory.csv",
];
for (const f of VERIFY_FILES) {
  const dst = join(BUNDLE, f);
  mkdirSync(dirname(dst), { recursive: true });
  copyFileSync(join(HERE, f), dst);
}
const bundleFiles = VERIFY_FILES.concat(["scripts/cross-machine-remote.sh"]);
assert("M2 verify-side bundle has no private keys / no execution-side code",
  !bundleFiles.some(f => /\.key$/.test(f) || f.startsWith("gateway/") || f.startsWith("sandbox/")));

// ── 执行侧 A：本机生成 exec-host 密钥对（私钥从不出 A）──
const localKey = join(WORK, "exec-host.key");
const localPub = join(WORK, "exec-host.pub");
const kg = run("node", ["attestation/keygen.mjs", "-k", localKey, "-p", localPub]);
assert("M2 exec-host keypair generated on local physical machine", kg.status === 0);

// ── 执行侧 A：网关闭环，回执由本机 exec-host 私钥签名 ──
const sessionFile = join(WORK, "session.jsonl");
const evFile = join(WORK, "evidence.json");
const programFile = join(WORK, "program.json");
const dataFile = join(WORK, "data.json");
const gw = spawn("node", [join(HERE, "gateway", "mcp-tool-gateway.mjs"),
  "--session", sessionFile, "--evidence", evFile,
  "--program", programFile, "--verified-program", programFile, "--data", dataFile,
  "--exec-key", localKey, "--exec-pub", localPub, "--exec-key-id", "exec-host-key-1",
], { stdio: ["pipe", "pipe", "pipe"] });
let gwErr = "";
gw.stderr.on("data", d => { gwErr += d.toString(); });
const rl = createInterface({ input: gw.stdout });
const pending = new Map();
rl.on("line", line => {
  if (!line.trim()) return;
  const r = JSON.parse(line);
  const p = pending.get(r.id);
  if (p) { pending.delete(r.id); p(r); }
});
let nextId = 1;
const rpc = (method, params = {}) => new Promise(res => {
  const id = nextId++; pending.set(id, res);
  gw.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
});
const notify = (method, params = {}) => gw.stdin.write(JSON.stringify({ jsonrpc: "2.0", method, params }) + "\n");
const call = (name, args) => rpc("tools/call", { name, arguments: args });
const ok = (res) => {
  if (res.error) throw new Error(`gateway error: ${res.error.message}`);
  return res.result?.content ? JSON.parse(res.result.content[0].text) : res.result;
};
try {
  await rpc("initialize", { protocolVersion: "2025-03-26", clientInfo: { name: "opencode", version: "1.0", instanceId: "cross-machine" }, capabilities: {} });
  notify("notifications/initialized");
  await rpc("tools/list");
  ok(await call("read_data", { input: { source: "data/raw/inventory.csv" } }));
  ok(await call("generate_program", { input: { program: { op: "describe", label: "cross-machine", data: [30, -5, 40, 25, 15] } } }));
  const v1 = ok(await call("machine_verify", { input: {} }));
  if (v1.verdict !== "reject") throw new Error("first verify should reject");
  ok(await call("generate_program", { input: { program: { op: "describe", label: "cross-machine", data: [30, 40, 25, 15] } } }));
  const v2 = ok(await call("machine_verify", { input: {} }));
  if (v2.verdict !== "pass") throw new Error("repaired verify should pass");
  const ex = ok(await call("execute", { input: {} }));
  if (!/mean = 27\.5/.test(String(ex.stdout || ""))) throw new Error("execute unexpected");
} finally {
  gw.stdin.end();
}
await new Promise(res => gw.on("close", res));
const localEv = JSON.parse(readFileSync(evFile, "utf8"));
assert("M2 local execution produced evidence + execution receipt (private key stayed on A)",
  localEv.execution?.receipt?.key_id === "exec-host-key-1" && localEv.provenance?.binding?.execution_receipt_bound === true);

// ── 部署远端 verify-side bundle + 初始化远端信任根 ──
const prep = ssh(`mkdir -p ${REMOTE_BASE}/run ${REMOTE_BASE}/trustroot/private ${REMOTE_BASE}/trustroot/public && chmod 700 ${REMOTE_BASE}/trustroot/private`);
assert("M2 remote trust-root directory prepared", prep.status === 0, prep.out.slice(-200));
const s1 = scp(BUNDLE, `${REMOTE_BASE}/run/`);
assert("M2 verify-side bundle transferred to remote (no keys, no execution-side code)", s1.status === 0, s1.out.slice(-200));
const s2 = scp(join(HERE, "scripts", "cross-machine-remote.sh"), `${REMOTE_BASE}/remote.sh`);
assert("M2 remote control script transferred", s2.status === 0, s2.out.slice(-200));
const init = ssh(`chmod +x ${REMOTE_BASE}/remote.sh && ${REMOTE_BASE}/remote.sh init`);
assert("M2 remote trust-root keys generated on physical machine B", init.status === 0 && init.out.includes("MARK_INIT:"), init.out.slice(-200));

// ── M3: 带外公钥分发（只传 exec-host.pub，私钥绝不出 A）──
const s3 = scp(localPub, "/tmp/lume-exec-host.pub");
const reg = ssh(`${REMOTE_BASE}/remote.sh reset-exec-keys && ${REMOTE_BASE}/remote.sh register-exec-pub /tmp/lume-exec-host.pub exec-host-key-1 && rm -f /tmp/lume-exec-host.pub`);
assert("M3 out-of-band exec-host pubkey registered as active in remote keyring",
  reg.status === 0 && reg.out.includes("MARK_REGISTER: exec-host-key-1 active"), reg.out.slice(-200));

// ── M4: 传 evidence 到 B，由 B 的信任根私钥签 attestation + 可信时间戳 ──
const s4 = scp(evFile, `${REMOTE_BASE}/run/evidence.json`);
assert("M4 evidence transferred to remote verification side", s4.status === 0, s4.out.slice(-200));
const payloadFile = join(WORK, "payload.json");
writeFileSync(payloadFile, JSON.stringify({ run_id: localEv.chain.execution_run_id, events: localEv.events }));
const s5 = scp(payloadFile, `${REMOTE_BASE}/run/payload.json`);
const sign = ssh(`${REMOTE_BASE}/remote.sh sign ${REMOTE_BASE}/run/evidence.json`);
assert("M4 attestation + trusted timestamp signed by remote trust-root private key (never leaves B)",
  sign.status === 0 && sign.out.includes("MARK_SIGN:"), sign.out.slice(-200));
const pulled = runSsh("scp", ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", ...CTL_OPTS, `${REMOTE}:${REMOTE_BASE}/run/evidence.json`, join(WORK, "evidence-remote.json")]);
const remoteEv = JSON.parse(readFileSync(join(WORK, "evidence-remote.json"), "utf8"));
assert("M4 evidence carries remote attestation + trusted_timestamp (no private key embedded)",
  Boolean(remoteEv.attestation?.signature) && Boolean(remoteEv.trusted_timestamp?.signature) &&
  !/PRIVATE KEY/.test(JSON.stringify(remoteEv)));

// ── M5: 远端隔离验证（unshare -n + nobody + 只读 bundle + 外部 --pub/--keyring）──
const verify = ssh(`${REMOTE_BASE}/remote.sh verify ${REMOTE_BASE}/run/evidence.json`);
const vOut = verify.out;
for (const [name, marker] of [
  ["M5 verify-contract CONTRACT INTACT", "MARK_CONTRACT OK"],
  ["M5 verify-attestation --pub ATTESTATION OK", "MARK_ATTESTATION OK"],
  ["M5 verify-receipt --keyring RECEIPT OK", "MARK_RECEIPT OK"],
  ["M5 trusted-ts verify --pub VALID", "MARK_TS OK"],
  ["M5 evaluate-plugins --task autonomous-loop ACCEPT", "MARK_EVALUATOR OK"],
  ["M5 append-only event log appended", "MARK_APPENDLOG OK"],
  ["M5 read-only evidence store written", "MARK_STORE OK"],
]) assert(name, vOut.includes(marker), vOut.slice(-300));
assert("M5 isolated process had no network & ran as nobody(65534)",
  /ISOLATED UID=65534 NET=net:\[/.test(vOut), vOut.slice(0, 300));

// ── M6: 负例（篡改 evidence → 远端隔离验证全 BROKEN）──
const tampered = JSON.parse(readFileSync(join(WORK, "evidence-remote.json"), "utf8"));
tampered.output.stdout_sha256 = "0".repeat(64);
const tamFile = join(WORK, "evidence-tampered.json");
writeFileSync(tamFile, JSON.stringify(tampered, null, 2));
scp(tamFile, `${REMOTE_BASE}/run/evidence-tampered.json`);
const neg = ssh(`${REMOTE_BASE}/remote.sh verify-negative ${REMOTE_BASE}/run/evidence-tampered.json`);
for (const [name, marker] of [
  ["M6 tampered evidence → CONTRACT BROKEN", "MARK_NEG_CONTRACT OK"],
  ["M6 tampered evidence → ATTESTATION BROKEN", "MARK_NEG_ATTESTATION OK"],
  ["M6 tampered evidence → RECEIPT BROKEN", "MARK_NEG_RECEIPT OK"],
  ["M6 tampered evidence → trusted-timestamp evidence_sha MISMATCH", "MARK_NEG_TS OK"],
]) assert(name, neg.out.includes(marker), neg.out.slice(-300));

// ── M7: 负例（keyring 轮换后旧回执不再受信）──
const attackerPub = join(WORK, "attacker.pub");
run("node", ["attestation/keygen.mjs", "-k", join(WORK, "attacker.key"), "-p", attackerPub]);
scp(attackerPub, "/tmp/lume-attacker.pub");
const rot = ssh(`${REMOTE_BASE}/remote.sh register-exec-pub /tmp/lume-attacker.pub exec-host-key-2 && rm -f /tmp/lume-attacker.pub && ${REMOTE_BASE}/remote.sh verify-keyring-reject ${REMOTE_BASE}/run/evidence.json`);
assert("M7 keyring rotated to attacker key → old execution receipt RECEIPT BROKEN (rotated not trusted)",
  rot.status === 0 && /RECEIPT BROKEN/.test(rot.out) && /rotated/.test(rot.out), rot.out.slice(-300));
// 恢复执行侧公钥注册（轮换回 active），保持远端信任根可用
scp(localPub, "/tmp/lume-exec-host.pub");
ssh(`${REMOTE_BASE}/remote.sh register-exec-pub /tmp/lume-exec-host.pub exec-host-key-3 && rm -f /tmp/lume-exec-host.pub`);

// ── M8: 根清单 + 根公钥带外 pin ──
// pin 持久化在 build/pinned-root.pub（不在每轮清空的 WORK 目录里）：首次带外登记一次，
// 之后每轮都用同一 pin 验证 B 的 root-manifest.json —— 不信任「经 SSH 新拿到的文件」。
const PIN_FILE = join(HERE, "build", "pinned-root.pub");
const pinExisted = existsSync(PIN_FILE);
if (!pinExisted) {
  const rp = ssh(`${REMOTE_BASE}/remote.sh root-pub`);
  writeFileSync(PIN_FILE, rp.out.trim() + "\n");
  chmodSync(PIN_FILE, 0o444);
}
const fetched = join(WORK, "root-fetch");
mkdirSync(fetched, { recursive: true });
for (const f of ["root-manifest.json", "attest.pub", "ts.pub", "exec-keys.json", "root.pub",
  "root-ca.crt", "attest.crt", "ts.crt", "root-leaf.crt", "root-ca.crl"]) {
  runSsh("scp", ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", ...CTL_OPTS, `${REMOTE}:${REMOTE_BASE}/trustroot/public/${f}`, join(fetched, f)]);
}
const FETCH_FILES = ["root-manifest.json", "attest.pub", "ts.pub", "exec-keys.json", "root.pub",
  "root-ca.crt", "attest.crt", "ts.crt", "root-leaf.crt", "root-ca.crl"];
// rotate/restore 会重签 CRL 与清单 → 重新拉取已登记的文件到 fetched
const refetch = () => {
  for (const f of FETCH_FILES) {
    runSsh("scp", ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", ...CTL_OPTS, `${REMOTE}:${REMOTE_BASE}/trustroot/public/${f}`, join(fetched, f)]);
  }
};
const mfPath = join(fetched, "root-manifest.json");
const remotePrivBefore = ssh(`ls -1 ${REMOTE_BASE}/trustroot/private`);
assert("M8 root keypair lives only on B (root.key in B private dir; A holds only the pinned root.pub)",
  /root\.key/.test(remotePrivBefore.out) && !existsSync(join(WORK, "root.key")) &&
  /BEGIN PUBLIC KEY/.test(readFileSync(PIN_FILE, "utf8")) && (process.platform === "win32" || (statPinMode(PIN_FILE) === "444")),
  `pinExisted=${pinExisted} priv=${remotePrivBefore.out.trim()}`);

const rv = run("node", ["trustroot/root-manifest.mjs", "verify", mfPath, "--root-pub", PIN_FILE, "--dir", fetched]);
assert("M8 root manifest verified against pinned root key + artifact digests match (attest.pub / ts.pub / exec-keys.json)",
  rv.status === 0 && rv.out.includes("ROOT MANIFEST OK") && /epoch=\d+/.test(rv.out), rv.out.trim());

// M8 负例 1：篡改清单（改 attest.pub 摘要）→ 签名 INVALID
const tamperedMf = JSON.parse(readFileSync(mfPath, "utf8"));
tamperedMf.artifacts.attest_pub.sha256 = "0".repeat(64);
const tamperedMfPath = join(WORK, "root-manifest-tampered.json");
writeFileSync(tamperedMfPath, JSON.stringify(tamperedMf, null, 2));
const rvTampered = run("node", ["trustroot/root-manifest.mjs", "verify", tamperedMfPath, "--root-pub", PIN_FILE, "--dir", fetched]);
assert("M8 negative: tampered root manifest → ROOT MANIFEST BROKEN (signature INVALID)",
  rvTampered.status !== 0 && /ROOT MANIFEST BROKEN/.test(rvTampered.out) && /signature INVALID/.test(rvTampered.out), rvTampered.out.trim());

// M8 负例 2：错误 pin（攻击者根公钥）→ 签名 INVALID
const attackerRootPub = join(WORK, "attacker-root.pub");
run("node", ["trustroot/root-manifest.mjs", "keygen", "-k", join(WORK, "attacker-root.key"), "-p", attackerRootPub]);
const rvWrongPin = run("node", ["trustroot/root-manifest.mjs", "verify", mfPath, "--root-pub", attackerRootPub, "--dir", fetched]);
assert("M8 negative: wrong pinned root key (attacker root) → ROOT MANIFEST BROKEN",
  rvWrongPin.status !== 0 && /signature INVALID/.test(rvWrongPin.out), rvWrongPin.out.trim());

// M8 负例 3：篡改 keyring 文件（与清单摘要不符）→ BROKEN
const tamperedDir = join(WORK, "root-fetch-tampered");
mkdirSync(tamperedDir, { recursive: true });
for (const f of ["attest.pub", "ts.pub", "root-manifest.json"]) copyFileSync(join(fetched, f), join(tamperedDir, f));
const kr = JSON.parse(readFileSync(join(fetched, "exec-keys.json"), "utf8"));
kr.keys["attacker-key"] = { status: "active", public_key: "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n", created_at: new Date().toISOString() };
writeFileSync(join(tamperedDir, "exec-keys.json"), JSON.stringify(kr, null, 2));
const rvTamperedKr = run("node", ["trustroot/root-manifest.mjs", "verify", join(tamperedDir, "root-manifest.json"), "--root-pub", PIN_FILE, "--dir", tamperedDir]);
assert("M8 negative: injected keyring entry → artifact exec_keyring sha256/bytes mismatch",
  rvTamperedKr.status !== 0 && /artifact exec_keyring sha256\/bytes mismatch/.test(rvTamperedKr.out), rvTamperedKr.out.trim());

// M8 负例 4：B 轮换根密钥（root-key-2）→ 新清单不再被旧 pin 接受；恢复后重新 OK
const rotRoot = ssh(`${REMOTE_BASE}/remote.sh rotate-root-key`);
const newMfPath = join(WORK, "root-manifest-root2.json");
runSsh("scp", ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", ...CTL_OPTS, `${REMOTE}:${REMOTE_BASE}/trustroot/public/root-manifest.json`, newMfPath]);
const rvRotated = run("node", ["trustroot/root-manifest.mjs", "verify", newMfPath, "--root-pub", PIN_FILE]);
assert("M8 negative: B rotated root key → new manifest rejected by the old pinned root key",
  rotRoot.status === 0 && rotRoot.out.includes("MARK_ROOT_ROTATED: root-key-2") &&
  rvRotated.status !== 0 && /signature INVALID/.test(rvRotated.out), rvRotated.out.trim());
ssh(`${REMOTE_BASE}/remote.sh restore-root-key`);
refetch();
const rvRestored = run("node", ["trustroot/root-manifest.mjs", "verify", mfPath, "--root-pub", PIN_FILE, "--dir", fetched]);
assert("M8 root key restored → manifest verifies against the pinned root key again",
  rvRestored.status === 0 && /ROOT MANIFEST OK/.test(rvRestored.out), rvRestored.out.trim());

// ── M9: PKI 升级（X.509 根 CA + 叶子证书 + 有效期 + 证书链）──
const PIN_CA = join(HERE, "build", "pinned-root-ca.crt");
const pinCaExisted = existsSync(PIN_CA);
if (!pinCaExisted) {
  const rc = ssh(`${REMOTE_BASE}/remote.sh root-ca`);
  writeFileSync(PIN_CA, rc.out.trim() + "\n");
  chmodSync(PIN_CA, 0o444);
}
const remotePrivPki = ssh(`ls -1 ${REMOTE_BASE}/trustroot/private`);
assert("M9 root CA keypair lives only on B (ca.key in B private dir; A holds only the pinned root CA cert)",
  /ca\.key/.test(remotePrivPki.out) && !existsSync(join(WORK, "ca.key")) &&
  /BEGIN CERTIFICATE/.test(readFileSync(PIN_CA, "utf8")) &&
  (process.platform === "win32" || statPinMode(PIN_CA) === "444"),
  `pinCaExisted=${pinCaExisted}`);

const leafAttest = run("node", ["trustroot/pki.mjs", "verify", join(fetched, "attest.crt"), "--ca", PIN_CA, "--pub", join(fetched, "attest.pub")]);
const leafTs = run("node", ["trustroot/pki.mjs", "verify", join(fetched, "ts.crt"), "--ca", PIN_CA, "--pub", join(fetched, "ts.pub")]);
const leafRoot = run("node", ["trustroot/pki.mjs", "verify", join(fetched, "root-leaf.crt"), "--ca", PIN_CA, "--pub", join(fetched, "root.pub")]);
assert("M9 attest / ts / root-leaf certs chain to the pinned root CA and match the .pub keys used for verification",
  leafAttest.status === 0 && leafAttest.out.includes("CERT OK") &&
  leafTs.status === 0 && leafTs.out.includes("CERT OK") &&
  leafRoot.status === 0 && leafRoot.out.includes("CERT OK"),
  `${leafAttest.out.trim()} | ${leafTs.out.trim()} | ${leafRoot.out.trim()}`);

const rvPki = run("node", ["trustroot/root-manifest.mjs", "verify", mfPath, "--root-ca", PIN_CA, "--dir", fetched]);
assert("M9 root manifest verified in PKI mode (signer cert chained to pinned root CA + digests match)",
  rvPki.status === 0 && rvPki.out.includes("ROOT MANIFEST OK") && rvPki.out.includes("PKI"),
  rvPki.out.trim());

// M9 负例 1：证书过期（在有效期末尾之后校验）→ BROKEN
const expiredAt = Math.floor(Date.now() / 1000) + 5 * 365 * 86400;
const rvExpired = run("node", ["trustroot/root-manifest.mjs", "verify", mfPath, "--root-ca", PIN_CA, "--at", String(expiredAt)]);
const expiredLeaf = run("node", ["trustroot/pki.mjs", "verify", join(fetched, "attest.crt"), "--ca", PIN_CA, "--at", String(expiredAt)]);
assert("M9 negative: expired certificates rejected (validity window enforced)",
  rvExpired.status !== 0 && /chain\/validity/.test(rvExpired.out) &&
  expiredLeaf.status !== 0 && /CERT BROKEN/.test(expiredLeaf.out),
  `${rvExpired.out.trim()} | ${expiredLeaf.out.trim()}`);

// M9 负例 2：攻击者 CA（自签）→ 与 pin 的 CA 绑定不符 / 链校验失败
const attackerCa = join(WORK, "attacker-ca.crt");
run("node", ["trustroot/pki.mjs", "init-ca", "--key", join(WORK, "attacker-ca.key"), "--cert", attackerCa, "--days", "365"]);
const rvAttackerCa = run("node", ["trustroot/root-manifest.mjs", "verify", mfPath, "--root-ca", attackerCa, "--dir", fetched]);
const leafAttackerCa = run("node", ["trustroot/pki.mjs", "verify", join(fetched, "attest.crt"), "--ca", attackerCa, "--pub", join(fetched, "attest.pub")]);
assert("M9 negative: attacker CA (self-signed) rejected (CA binding mismatch / chain fails)",
  rvAttackerCa.status !== 0 && /CA binding does not match/.test(rvAttackerCa.out) &&
  leafAttackerCa.status !== 0 && /CERT BROKEN/.test(leafAttackerCa.out),
  `${rvAttackerCa.out.trim()} | ${leafAttackerCa.out.trim()}`);

// M9 负例 3：篡改清单（PKI 模式）→ 签名 INVALID
const rvPkiTampered = run("node", ["trustroot/root-manifest.mjs", "verify", tamperedMfPath, "--root-ca", PIN_CA, "--dir", fetched]);
assert("M9 negative: tampered root manifest in PKI mode → signature INVALID",
  rvPkiTampered.status !== 0 && /signature INVALID against signer certificate/.test(rvPkiTampered.out),
  rvPkiTampered.out.trim());

// M9 负例 4：B 轮换根 CA → 新证书链不再被旧 pin 接受；恢复后重新 OK
const rotCa = ssh(`${REMOTE_BASE}/remote.sh rotate-ca`);
runSsh("scp", ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", ...CTL_OPTS, `${REMOTE}:${REMOTE_BASE}/trustroot/public/root-manifest.json`, join(WORK, "root-manifest-ca2.json")]);
runSsh("scp", ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", ...CTL_OPTS, `${REMOTE}:${REMOTE_BASE}/trustroot/public/attest.crt`, join(WORK, "attest-ca2.crt")]);
const rvRotCa = run("node", ["trustroot/root-manifest.mjs", "verify", join(WORK, "root-manifest-ca2.json"), "--root-ca", PIN_CA]);
const leafRotCa = run("node", ["trustroot/pki.mjs", "verify", join(WORK, "attest-ca2.crt"), "--ca", PIN_CA, "--pub", join(fetched, "attest.pub")]);
assert("M9 negative: B rotated root CA → new cert chain rejected by the old pinned CA",
  rotCa.status === 0 && rotCa.out.includes("MARK_CA_ROTATED: lume-root-ca-2") &&
  rvRotCa.status !== 0 && /CA binding does not match/.test(rvRotCa.out) &&
  leafRotCa.status !== 0 && /CERT BROKEN/.test(leafRotCa.out),
  `${rvRotCa.out.trim()} | ${leafRotCa.out.trim()}`);
ssh(`${REMOTE_BASE}/remote.sh restore-ca`);
refetch();
const rvCaRestored = run("node", ["trustroot/root-manifest.mjs", "verify", mfPath, "--root-ca", PIN_CA, "--dir", fetched]);
assert("M9 root CA restored → manifest + leaf certs verify against the pinned root CA again",
  rvCaRestored.status === 0 && /ROOT MANIFEST OK/.test(rvCaRestored.out), rvCaRestored.out.trim());

// ── M10: CRL 吊销（CA 签吊销列表 + 验证侧 -crl_check）──
const crlPath = join(fetched, "root-ca.crl");
const crlText = readFileSync(crlPath, "utf8");
const crlInfo = run("openssl", ["crl", "-in", crlPath, "-noout", "-text"]);
assert("M10 CA-signed CRL present (root-ca.crl) and included in the root-manifest artifact digests",
  crlText.includes("BEGIN X509 CRL") && crlInfo.status === 0 && /Signature Algorithm:\s*ED25519/i.test(crlInfo.out) &&
  rvPki.status === 0 && rvPki.out.includes("artifacts=4"),
  `${crlInfo.out.split("\n")[0]} | ${rvPki.out.trim()}`);

const crlOk = run("node", ["trustroot/pki.mjs", "verify", join(fetched, "attest.crt"), "--ca", PIN_CA, "--crl", crlPath, "--pub", join(fetched, "attest.pub")]);
assert("M10 leaf cert verifies with CRL check (CERT OK, CRL checked)",
  crlOk.status === 0 && crlOk.out.includes("CERT OK") && crlOk.out.includes("CRL checked"), crlOk.out.trim());

// M10 负例 1：吊销 attest.crt → 证书验证 BROKEN（revoked）；旧 CRL 与新清单摘要不符
const revoked = ssh(`${REMOTE_BASE}/remote.sh revoke-attest`);
runSsh("scp", ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", ...CTL_OPTS, `${REMOTE}:${REMOTE_BASE}/trustroot/public/root-ca.crl`, join(WORK, "root-ca-revoked.crl")]);
runSsh("scp", ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", ...CTL_OPTS, `${REMOTE}:${REMOTE_BASE}/trustroot/public/root-manifest.json`, join(WORK, "root-manifest-revoked.json")]);
const crlRevoked = run("node", ["trustroot/pki.mjs", "verify", join(fetched, "attest.crt"), "--ca", PIN_CA, "--crl", join(WORK, "root-ca-revoked.crl"), "--pub", join(fetched, "attest.pub")]);
const revokedDir = join(WORK, "root-fetch-revoked");
mkdirSync(revokedDir, { recursive: true });
for (const f of ["attest.pub", "ts.pub", "exec-keys.json", "root-manifest.json", "root-ca.crl", "attest.crt", "root-leaf.crt"]) {
  copyFileSync(join(fetched, f), join(revokedDir, f));
}
copyFileSync(join(WORK, "root-ca-revoked.crl"), join(revokedDir, "root-ca.crl"));
copyFileSync(join(WORK, "root-manifest-revoked.json"), join(revokedDir, "root-manifest.json"));
const staleDir = join(WORK, "root-fetch-stale-crl");
mkdirSync(staleDir, { recursive: true });
for (const f of ["attest.pub", "ts.pub", "exec-keys.json", "root-manifest.json", "root-ca.crl", "attest.crt", "root-leaf.crt"]) {
  copyFileSync(join(fetched, f), join(staleDir, f));
}
copyFileSync(join(WORK, "root-manifest-revoked.json"), join(staleDir, "root-manifest.json")); // 新清单 + 旧 CRL
const staleCrl = run("node", ["trustroot/root-manifest.mjs", "verify", join(staleDir, "root-manifest.json"), "--root-ca", PIN_CA, "--dir", staleDir]);
assert("M10 negative: revoked attest cert → CERT BROKEN (certificate revoked); stale CRL vs new manifest → artifact ca_crl mismatch",
  revoked.status === 0 && revoked.out.includes("MARK_REVOKED") &&
  crlRevoked.status !== 0 && /revoked/i.test(crlRevoked.out) &&
  staleCrl.status !== 0 && /artifact ca_crl sha256\/bytes mismatch/.test(staleCrl.out),
  `${crlRevoked.out.trim()} | ${staleCrl.out.trim()}`);

// M10 负例 2：攻击者签的 CRL → 验证失败
const attackerCrlDb = join(WORK, "attacker-ca-db");
const attackerCrl = join(WORK, "attacker-ca.crl");
run("node", ["trustroot/pki.mjs", "gen-crl", "--db", attackerCrlDb, "--ca-key", join(WORK, "attacker-ca.key"), "--ca-cert", attackerCa, "--crl", attackerCrl]);
const crlAttacker = run("node", ["trustroot/pki.mjs", "verify", join(fetched, "attest.crt"), "--ca", PIN_CA, "--crl", attackerCrl]);
assert("M10 negative: attacker-signed CRL rejected (CRL signature / issuer check fails)",
  crlAttacker.status !== 0 && /CERT BROKEN/.test(crlAttacker.out), crlAttacker.out.trim());

// M10 负例 3：吊销后根清单仍可用（signer 未吊销），但被吊销证书不能通过；重新签发 attest.crt → 重新 OK
const reissued = ssh(`${REMOTE_BASE}/remote.sh reissue-attest`);
runSsh("scp", ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", ...CTL_OPTS, `${REMOTE}:${REMOTE_BASE}/trustroot/public/root-ca.crl`, join(fetched, "root-ca.crl")]);
runSsh("scp", ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", ...CTL_OPTS, `${REMOTE}:${REMOTE_BASE}/trustroot/public/root-manifest.json`, mfPath]);
runSsh("scp", ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", ...CTL_OPTS, `${REMOTE}:${REMOTE_BASE}/trustroot/public/attest.crt`, join(fetched, "attest.crt")]);
const crlReissued = run("node", ["trustroot/pki.mjs", "verify", join(fetched, "attest.crt"), "--ca", PIN_CA, "--crl", join(fetched, "root-ca.crl"), "--pub", join(fetched, "attest.pub")]);
const rvReissued = run("node", ["trustroot/root-manifest.mjs", "verify", mfPath, "--root-ca", PIN_CA, "--dir", fetched]);
assert("M10 attest cert reissued (new serial, not in CRL) → CERT OK (CRL checked) + root manifest PKI verify OK",
  reissued.status === 0 && reissued.out.includes("MARK_REISSUED") &&
  crlReissued.status === 0 && crlReissued.out.includes("CERT OK") && crlReissued.out.includes("CRL checked") &&
  rvReissued.status === 0 && rvReissued.out.includes("ROOT MANIFEST OK"),
  `${crlReissued.out.trim()} | ${rvReissued.out.trim()}`);

// ── M11: OCSP 在线吊销查询（B 响应器 127.0.0.1 + A 经 SSH 隧道查询）──
const ocspServe = ssh(`${REMOTE_BASE}/remote.sh ocsp-serve`);
const localPort = await new Promise((res) => {
  const srv = createServer();
  srv.listen(0, "127.0.0.1", () => { const p = srv.address().port; srv.close(() => res(p)); });
});
const tunnel = spawn("ssh", [...SSH_OPTS, "-o", "ControlMaster=no", "-o", "ControlPath=none", "-N", "-L", `127.0.0.1:${localPort}:127.0.0.1:18080`, REMOTE], { stdio: "ignore" });
const ocspUrl = `http://127.0.0.1:${localPort}`;
const waitTunnel = async () => {
  for (let i = 0; i < 40; i++) {
    const r = await fetch(`http://127.0.0.1:${localPort}/health`).catch(() => null);
    if (r && r.ok) return true;
    await new Promise((res) => setTimeout(res, 250));
  }
  return false;
};
const tunnelOk = await waitTunnel();
assert("M11 OCSP responder started on B (127.0.0.1 only) and reachable through an SSH tunnel",
  ocspServe.status === 0 && ocspServe.out.includes("MARK_OCSP_SERVE: 127.0.0.1:18080") && tunnelOk,
  `serve=${ocspServe.out.trim().slice(-120)} tunnel=${tunnelOk}`);

const ocspGood = run("node", ["trustroot/ocsp.mjs", "check", join(fetched, "attest.crt"), "--ca", PIN_CA, "--url", ocspUrl]);
assert("M11 OCSP GOOD for the current attest cert (response signature verified against pinned CA)",
  ocspGood.status === 0 && ocspGood.out.includes("OCSP GOOD") && ocspGood.out.includes("verified against pinned CA"),
  ocspGood.out.trim());

// M11 负例 1：吊销后即时 OCSP REVOKED（不需要重拉 CRL / 清单）
const rev2 = ssh(`${REMOTE_BASE}/remote.sh revoke-attest`);
const ocspRevoked = run("node", ["trustroot/ocsp.mjs", "check", join(fetched, "attest.crt"), "--ca", PIN_CA, "--url", ocspUrl]);
assert("M11 negative: revoked attest cert → OCSP REVOKED immediately (online status, no CRL refetch)",
  rev2.status === 0 && ocspRevoked.status !== 0 && /OCSP REVOKED/.test(ocspRevoked.out),
  ocspRevoked.out.trim());

// M11 负例 2：攻击者 CA 作为 issuer → 响应器无此证书记录 / 校验失败
const ocspAttacker = run("node", ["trustroot/ocsp.mjs", "check", join(fetched, "attest.crt"), "--ca", attackerCa, "--url", ocspUrl]);
assert("M11 negative: attacker CA as issuer → OCSP CHECK FAILED",
  ocspAttacker.status !== 0 && /OCSP CHECK FAILED/.test(ocspAttacker.out),
  ocspAttacker.out.trim());

// M11 重新签发 → OCSP GOOD
const re3 = ssh(`${REMOTE_BASE}/remote.sh reissue-attest`);
runSsh("scp", ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", ...CTL_OPTS, `${REMOTE}:${REMOTE_BASE}/trustroot/public/attest.crt`, join(fetched, "attest.crt")]);
const ocspReissued = run("node", ["trustroot/ocsp.mjs", "check", join(fetched, "attest.crt"), "--ca", PIN_CA, "--url", ocspUrl]);
assert("M11 attest cert reissued → OCSP GOOD again",
  re3.status === 0 && ocspReissued.status === 0 && /OCSP GOOD/.test(ocspReissued.out),
  ocspReissued.out.trim());

tunnel.kill("SIGTERM");
ssh(`${REMOTE_BASE}/remote.sh ocsp-stop`);
refetch();

// ── M12: 根 CA 证书指纹带外比对 + enrollment 记录（pin 防替换）──
const fpA = run("node", ["trustroot/pki.mjs", "fingerprint", join(fetched, "root-ca.crt")]).out.trim();
const fpBraw = ssh(`${REMOTE_BASE}/remote.sh root-ca-fingerprint`).out;
const fpB = (fpBraw.match(/MARK_CA_FP:\s*(sha256:[0-9a-f]{64})/) || [])[1] || "";
assert("M12 root CA cert fingerprint computed independently on A and B matches (out-of-band comparable)",
  /^sha256:[0-9a-f]{64}$/.test(fpA) && fpA === fpB, `A=${fpA} B=${fpB}`);

const ENROLL = join(HERE, "build", "pinned-root-ca.enrollment.json");
const enrollExisted = existsSync(ENROLL);
if (!enrollExisted) {
  run("node", ["trustroot/pki.mjs", "enroll", "--cert", PIN_CA, "--enrollment", ENROLL]);
}
const rvEnroll = run("node", ["trustroot/pki.mjs", "verify-enrollment", "--cert", PIN_CA, "--enrollment", ENROLL]);
assert("M12 first out-of-band enrollment recorded (fingerprint + pinned_at) and pinned cert still matches it",
  existsSync(ENROLL) && rvEnroll.status === 0 && rvEnroll.out.includes("ENROLLMENT OK") &&
  JSON.parse(readFileSync(ENROLL, "utf8")).fingerprint === fpA,
  `existed=${enrollExisted} ${rvEnroll.out.trim()}`);

// M12 负例 1：pin 证书被替换（攻击者 CA）→ 与登记记录不符
const replacedPin = join(WORK, "replaced-root-ca.crt");
copyFileSync(attackerCa, replacedPin);
const rvReplaced = run("node", ["trustroot/pki.mjs", "verify-enrollment", "--cert", replacedPin, "--enrollment", ENROLL]);
assert("M12 negative: replaced pin cert (attacker CA) → ENROLLMENT BROKEN (fingerprint mismatch)",
  rvReplaced.status !== 0 && /ENROLLMENT BROKEN/.test(rvReplaced.out) && /does not match/.test(rvReplaced.out),
  rvReplaced.out.trim());

// M12 负例 2：登记记录被篡改 → BROKEN
const tamperedEnroll = join(WORK, "tampered-enrollment.json");
const rec = JSON.parse(readFileSync(ENROLL, "utf8"));
rec.fingerprint = "sha256:" + "0".repeat(64);
writeFileSync(tamperedEnroll, JSON.stringify(rec, null, 2));
const rvEnrollTampered = run("node", ["trustroot/pki.mjs", "verify-enrollment", "--cert", PIN_CA, "--enrollment", tamperedEnroll]);
assert("M12 negative: tampered enrollment record → ENROLLMENT BROKEN",
  rvEnrollTampered.status !== 0 && /ENROLLMENT BROKEN/.test(rvEnrollTampered.out), rvEnrollTampered.out.trim());

// ── M14: 独立运维凭据（witness 非 root 用户 + 独立 SSH 密钥，与 B 的 id_rsa 不同）──
// 1) 独立见证 SSH 密钥（只生成在 A 的 build/，0600；与 B 用的 id_rsa 不同）
if (!existsSync(WITNESS_KEY)) {
  run("ssh-keygen", ["-t", "ed25519", "-N", "", "-C", "lume-witness-ops", "-f", WITNESS_KEY]);
  chmodSync(WITNESS_KEY, 0o600);
}
if (!existsSync(WITNESS_ADMIN_KEY)) {
  run("ssh-keygen", ["-t", "ed25519", "-N", "", "-C", "lume-witness-admin", "-f", WITNESS_ADMIN_KEY]);
  chmodSync(WITNESS_ADMIN_KEY, 0o600);
}
const adminFp = (run("ssh-keygen", ["-lf", WITNESS_ADMIN_PUBKEY]).out.match(/\S+ \S+/) || [""])[0].split(" ")[1] || "";
const sshAdmin = (cmd, opts = {}) => {
  const r = runSsh("ssh", [...SSH_OPTS, "-i", WITNESS_ADMIN_KEY, "-o", "IdentitiesOnly=yes", WITNESS_ROOT, cmd], opts);
  return { ...r, out: stripBanner(r.out) };
};
const adminReachable = () => runSsh("ssh", [...SSH_OPTS, "-i", WITNESS_ADMIN_KEY, "-o", "IdentitiesOnly=yes", WITNESS_ROOT, "id -un"]).status === 0;
const sharedRootReachable = () => runSsh("ssh", [...SSH_OPTS, WITNESS_ROOT, "id -un"]).status === 0;
let adminBootstrapped = false;
if (!adminReachable() && sharedRootReachable()) {
  // 首次：用共享密钥把 witness-admin 公钥装进 C 的 root（之后共享密钥会被移除）
  const adminPub = readFileSync(WITNESS_ADMIN_PUBKEY, "utf8").trim();
  const bootScript = [
    "set -e",
    "mkdir -p /root/.ssh && chmod 700 /root/.ssh",
    "touch /root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys",
    `grep -qxF '${adminPub}' /root/.ssh/authorized_keys || echo '${adminPub}' >> /root/.ssh/authorized_keys`,
    "echo MARK_ADMIN_BOOTSTRAP",
  ].join("\n");
  const boot = runSsh("ssh", [...SSH_OPTS, WITNESS_ROOT, "bash -s"], { input: bootScript });
  adminBootstrapped = boot.status === 0 && stripBanner(boot.out).includes("MARK_ADMIN_BOOTSTRAP");
}
const adminReachable2 = adminReachable();
const witnessKeyFp = (run("ssh-keygen", ["-lf", WITNESS_PUBKEY]).out.match(/\S+ \S+/) || [""])[0].split(" ")[1] || "";
const bKeyFp = (run("ssh-keygen", ["-lf", B_SSH_KEY + ".pub"]).out.match(/\S+ \S+/) || [""])[0].split(" ")[1] || "";
const witnessKeyDistinct = /^SHA256:/.test(witnessKeyFp) && witnessKeyFp !== bKeyFp;
const witnessKeyMode = process.platform === "win32" || statPinMode(WITNESS_KEY) === "600";

// 2) 首次 provisioning（root，仅创建 witness 用户 + 安装见证公钥 + 清掉旧 root 布局）
const witnessReachable = () => stripBanner(runSsh("ssh", [...SSH_OPTS, "-i", WITNESS_KEY, "-o", "IdentitiesOnly=yes", WITNESS, "id -un"]).out).trim() === WITNESS_USER;
let witnessProvisioned = false;
if (!witnessReachable()) {
  const pub = readFileSync(WITNESS_PUBKEY, "utf8").trim();
  const provScript = [
    "set -e",
    `id ${WITNESS_USER} >/dev/null 2>&1 || useradd -m -s /bin/bash ${WITNESS_USER}`,
    `mkdir -p /home/${WITNESS_USER}/.ssh && chmod 700 /home/${WITNESS_USER}/.ssh && chown ${WITNESS_USER}:${WITNESS_USER} /home/${WITNESS_USER}/.ssh`,
    `touch /home/${WITNESS_USER}/.ssh/authorized_keys`,
    `grep -qxF '${pub}' /home/${WITNESS_USER}/.ssh/authorized_keys || echo '${pub}' >> /home/${WITNESS_USER}/.ssh/authorized_keys`,
    `chown ${WITNESS_USER}:${WITNESS_USER} /home/${WITNESS_USER}/.ssh/authorized_keys && chmod 600 /home/${WITNESS_USER}/.ssh/authorized_keys`,
    "rm -rf /opt/lume-witness",
    "echo MARK_WITNESS_USER",
  ].join("\n");
  const prov = sshAdmin("bash -s", { input: provScript });
  witnessProvisioned = prov.status === 0 && stripBanner(prov.out).includes("MARK_WITNESS_USER");
  // 新见证身份（独立用户/密钥）重新带外登记：旧 pin 作废
  rmSync(PIN_WITNESS, { force: true });
}
const witnessReachable2 = witnessReachable();
const witnessUid = sshW("id -u").out.trim();
const witnessIsNonRoot = witnessReachable2 && witnessUid !== "0" && /^[0-9]+$/.test(witnessUid);
// B 的 SSH 密钥（id_rsa）不能以 witness 身份登 C
const bKeyAsWitness = runSsh("ssh", [...SSH_BASE, ...NO_CTL, "-i", B_SSH_KEY, "-o", "IdentitiesOnly=yes", WITNESS, "id -un"]);
const bKeyCannotWitness = bKeyAsWitness.status !== 0 && /Permission denied/i.test(bKeyAsWitness.out);
// 见证密钥没有安装到 B（B 不能用见证密钥）
const wKeyOnB = ssh(`grep -cF '${readFileSync(WITNESS_PUBKEY, "utf8").trim()}' /root/.ssh/authorized_keys 2>/dev/null || true`);
const witnessKeyNotOnB = (wKeyOnB.out.trim().split(/\r?\n/).filter(Boolean).pop() || "").trim() === "0";
assert("M14 dedicated non-root witness user on C (uid != 0) reached with a separate SSH key (fingerprint differs from B's key)",
  witnessIsNonRoot && witnessKeyDistinct && witnessKeyMode,
  `uid=${witnessUid} fp=${witnessKeyFp} bFp=${bKeyFp} mode=${statPinMode(WITNESS_KEY)}`);
assert("M14 B's SSH key (id_rsa) cannot authenticate as the witness user on C",
  bKeyCannotWitness, bKeyAsWitness.out.trim().slice(0, 200));
assert("M14 witness SSH key is not authorized on B (B cannot use the witness key)",
  witnessKeyNotOnB, `out=${JSON.stringify(wKeyOnB.out)}`);

// ── M13: 第三方见证者（C：阿里云 ECS，不同云厂商）──
const wId = sshW("hostname; uname -s -m; cat /etc/machine-id 2>/dev/null || cat /var/lib/dbus/machine-id");
const wLines = wId.out.trim().split("\n");
const wHost = wLines[0], wKernel = wLines[1], wMachineId = wLines[2];
assert("M13 third distinct physical machine (Alibaba Cloud ECS; hostname / kernel / machine-id differ from A and B)",
  wHost !== localHost && wHost !== remoteHost && wKernel !== localKernel && wMachineId !== remoteMachineId &&
  /^[0-9a-f]{32}$/.test(wMachineId || ""),
  `A=${localHost}/${localKernel} B=${remoteHost}/${remoteKernel} C=${wHost}/${wKernel}/${wMachineId}`);

const wPrep = sshW(`mkdir -p ${WBASE}/run ${WBASE}/private ${WBASE}/public && chmod 700 ${WBASE}/private`);
const wBundle = scpW(BUNDLE, `${WBASE}/run/`);
const wScript = scpW(join(HERE, "scripts", "cross-machine-witness.sh"), `${WBASE}/witness.sh`);
const wInit = sshW(`chmod +x ${WBASE}/witness.sh && ${WBASE}/witness.sh init`);
assert("M13 witness keypair generated on C (0700 root, only on C) and verify-side bundle deployed to C",
  wPrep.status === 0 && wBundle.status === 0 && wScript.status === 0 &&
  wInit.status === 0 && wInit.out.includes("MARK_WITNESS_INIT") && wInit.out.includes("user=witness"),
  `prep=${wPrep.status} init=${wInit.out.slice(-160)}`);

// C 的独立 pin：A 带外送达 pin 的根 CA 证书 → C 写自己的首次登记记录
scpW(PIN_CA, `${WBASE}/public/root-ca.crt`);
const wPin = sshW(`${WBASE}/witness.sh pin-ca`);
const wFpRaw = sshW(`${WBASE}/witness.sh ca-fingerprint`).out;
const wFp = (wFpRaw.match(/MARK_WITNESS_CA_FP:\s*(sha256:[0-9a-f]{64})/) || [])[1] || "";
assert("M13 C pinned B's root CA out-of-band (own enrollment record on C; fingerprint matches A/B)",
  wPin.status === 0 && wPin.out.includes("MARK_WITNESS_PIN: ENROLLMENT OK") && wFp === fpA,
  `pin=${wPin.out.trim().slice(-160)} fp=${wFp}`);

// A 首次 pin C 的见证公钥（带外，持久化 0444）
const witnessPinExisted = existsSync(PIN_WITNESS);
if (!witnessPinExisted) {
  const wp = sshW(`${WBASE}/witness.sh witness-pub`);
  const pem = (wp.out.match(/-----BEGIN PUBLIC KEY-----[\s\S]*?-----END PUBLIC KEY-----/) || [])[0];
  if (pem) writeFileSync(PIN_WITNESS, pem + "\n");
  chmodSync(PIN_WITNESS, 0o444);
}
assert("M13 witness public key pinned on A (first-use, persisted 0444)",
  existsSync(PIN_WITNESS) && /BEGIN PUBLIC KEY/.test(readFileSync(PIN_WITNESS, "utf8")) &&
  (process.platform === "win32" || statPinMode(PIN_WITNESS) === "444"),
  `existed=${witnessPinExisted}`);

// 把 B 的公开工件（不含 root-ca.crt：那是 C 自己的 pin）中转给 C，由 C 独立校验
const W_FILES = ["root-manifest.json", "attest.pub", "ts.pub", "exec-keys.json", "root.pub",
  "attest.crt", "ts.crt", "root-leaf.crt", "root-ca.crl"];
const wTransfer = W_FILES.map(f => scpW(join(fetched, f), `${WBASE}/public/${f}`));
const wAttest = sshW(`${WBASE}/witness.sh attest`);
const mfSha = sha256Hex(readFileSync(mfPath));
assert("M13 C independently verified B's root manifest + artifact digests + CRL against its own pin and signed a witness receipt",
  wTransfer.every(r => r.status === 0) && wAttest.status === 0 &&
  wAttest.out.includes("WITNESS ATTESTED") && wAttest.out.includes(`manifest_sha256=${mfSha}`),
  `transfer=${wTransfer.filter(r => r.status !== 0).length} attest=${wAttest.out.trim().slice(-200)}`);

const receiptLocal = join(WORK, "witness-receipt.json");
scpWFrom(`${WBASE}/public/witness-receipt.json`, receiptLocal);
const wVerify = run("node", ["trustroot/witness.mjs", "verify", "--receipt", receiptLocal, "--pub", PIN_WITNESS,
  "--manifest", mfPath, "--ca-cert", PIN_CA]);
assert("M13 A verified the witness receipt against C's pinned witness key (manifest sha256 / CA fingerprint / epoch match)",
  wVerify.status === 0 && wVerify.out.includes("WITNESS OK"), wVerify.out.trim());

// M13 负例 1：篡改回执（manifest_sha256 改 0）→ 签名失效
const badReceipt = join(WORK, "witness-receipt-tampered.json");
const rBad = JSON.parse(readFileSync(receiptLocal, "utf8"));
rBad.manifest_sha256 = "0".repeat(64);
writeFileSync(badReceipt, JSON.stringify(rBad, null, 2));
const wBadReceipt = run("node", ["trustroot/witness.mjs", "verify", "--receipt", badReceipt, "--pub", PIN_WITNESS,
  "--manifest", mfPath, "--ca-cert", PIN_CA]);
assert("M13 negative: tampered witness receipt → WITNESS BROKEN (signature INVALID)",
  wBadReceipt.status !== 0 && /WITNESS BROKEN/.test(wBadReceipt.out) && /signature INVALID/.test(wBadReceipt.out),
  wBadReceipt.out.trim());

// M13 负例 2：错误见证公钥（攻击者密钥）→ BROKEN
const attackerWitnessPub = join(WORK, "attacker-witness.pub");
run("node", ["trustroot/witness.mjs", "keygen", "-k", join(WORK, "attacker-witness.key"), "-p", attackerWitnessPub]);
const wWrongKey = run("node", ["trustroot/witness.mjs", "verify", "--receipt", receiptLocal, "--pub", attackerWitnessPub,
  "--manifest", mfPath, "--ca-cert", PIN_CA]);
assert("M13 negative: wrong witness public key (attacker) → WITNESS BROKEN (signature INVALID)",
  wWrongKey.status !== 0 && /WITNESS BROKEN/.test(wWrongKey.out) && /signature INVALID/.test(wWrongKey.out),
  wWrongKey.out.trim());

// M13 负例 3：篡改清单（epoch+1）→ C 自己拒绝签回执
const wBadMf = JSON.parse(readFileSync(mfPath, "utf8"));
wBadMf.epoch = Number(wBadMf.epoch || 0) + 1;
writeFileSync(join(WORK, "witness-tampered-manifest.json"), JSON.stringify(wBadMf, null, 2));
scpW(join(WORK, "witness-tampered-manifest.json"), `${WBASE}/public/root-manifest.json`);
const wRejectMf = sshW(`${WBASE}/witness.sh attest`);
scpW(mfPath, `${WBASE}/public/root-manifest.json`);
assert("M13 negative: tampered manifest → WITNESS REJECTED on C (no receipt signed)",
  wRejectMf.status !== 0 && /WITNESS REJECTED/.test(wRejectMf.out), wRejectMf.out.trim());

// M13 负例 4：篡改工件（attest.pub 与清单摘要不符）→ C 拒绝
const wBadPub = readFileSync(join(fetched, "attest.pub"), "utf8") + "\n";
writeFileSync(join(WORK, "witness-tampered-attest.pub"), wBadPub);
scpW(join(WORK, "witness-tampered-attest.pub"), `${WBASE}/public/attest.pub`);
const wRejectArt = sshW(`${WBASE}/witness.sh attest`);
scpW(join(fetched, "attest.pub"), `${WBASE}/public/attest.pub`);
assert("M13 negative: tampered artifact (attest.pub) → WITNESS REJECTED on C",
  wRejectArt.status !== 0 && /WITNESS REJECTED/.test(wRejectArt.out) && /mismatch/.test(wRejectArt.out), wRejectArt.out.trim());

// 恢复后重新见证 → OK
const wReAttest = sshW(`${WBASE}/witness.sh attest`);
scpWFrom(`${WBASE}/public/witness-receipt.json`, receiptLocal);
const wReVerify = run("node", ["trustroot/witness.mjs", "verify", "--receipt", receiptLocal, "--pub", PIN_WITNESS,
  "--manifest", mfPath, "--ca-cert", PIN_CA]);
assert("M13 C re-attested after restoring artifacts → WITNESS OK again",
  wReAttest.status === 0 && /WITNESS ATTESTED/.test(wReAttest.out) && wReVerify.status === 0 && /WITNESS OK/.test(wReVerify.out),
  `${wReAttest.out.trim().slice(-120)} ${wReVerify.out.trim()}`);

// M14: 见证角色以非 root 用户运行，私钥归 witness 所有（0600），且不能写 root 的文件
const wPerms = sshW(`stat -c '%U %a' ${WBASE}/private/witness.key; stat -c '%U %a' ${WBASE}/private; stat -c '%U %a' ${WBASE}/private/enrollment.json`).out.trim().split("\n");
const wKeyPerm = (wPerms[0] || "").trim(), wDirPerm = (wPerms[1] || "").trim(), wEnrollPerm = (wPerms[2] || "").trim();
const wRootWritable = (sshW("test -w /root/.ssh/authorized_keys && echo writable || echo denied").out.trim().split(/\r?\n/).filter(Boolean).pop() || "").trim();
assert("M14 witness key owned by the witness user (0600), private dir 0700, enrollment 0600 — not root-owned",
  wKeyPerm === "witness 600" && wDirPerm === "witness 700" && wEnrollPerm === "witness 600",
  `key=${wKeyPerm} dir=${wDirPerm} enroll=${wEnrollPerm}`);
assert("M14 witness user cannot write root-owned files on C (non-root role)",
  wRootWritable === "denied", wRootWritable);

// ── M15: 把 C 的 root 对共享密钥（B 用的 id_rsa）的授权移除：B 的钥匙连 C 的 root 都登不上 ──
const sharedPub = readFileSync(B_SSH_KEY + ".pub", "utf8").trim();
const sharedLeftBefore = sshAdmin(`grep -cF '${sharedPub}' /root/.ssh/authorized_keys 2>/dev/null || true`).out.trim().split(/\r?\n/).filter(Boolean).pop() || "";
const remScript = [
  "set -e",
  "cp -p /root/.ssh/authorized_keys /root/.ssh/authorized_keys.pre-separation",
  `grep -vxF '${sharedPub}' /root/.ssh/authorized_keys > /root/.ssh/authorized_keys.new || true`,
  "mv /root/.ssh/authorized_keys.new /root/.ssh/authorized_keys",
  "chmod 600 /root/.ssh/authorized_keys",
  "echo MARK_SHARED_REMOVED",
].join("\n");
// 已移除过就不再动（保留 pre-separation 备份）
const rem = sharedLeftBefore === "0" ? { status: 0, out: "MARK_SHARED_REMOVED (already removed)" } : sshAdmin("bash -s", { input: remScript });
const sharedRootAfter = runSsh("ssh", [...SSH_BASE, ...NO_CTL, WITNESS_ROOT, "id -un"]);
const sharedRootDenied = sharedRootAfter.status !== 0 && /Permission denied/i.test(sharedRootAfter.out);
const sharedWitnessAfter = runSsh("ssh", [...SSH_BASE, ...NO_CTL, "-i", B_SSH_KEY, "-o", "IdentitiesOnly=yes", WITNESS, "id -un"]);
const sharedWitnessDenied = sharedWitnessAfter.status !== 0 && /Permission denied/i.test(sharedWitnessAfter.out);
const sharedLeftOnC = sshAdmin(`grep -cF '${sharedPub}' /root/.ssh/authorized_keys || true`).out.trim().split(/\r?\n/).filter(Boolean).pop() || "";
const adminOnB = ssh(`grep -cF '${readFileSync(WITNESS_ADMIN_PUBKEY, "utf8").trim()}' /root/.ssh/authorized_keys 2>/dev/null || true`).out.trim().split(/\r?\n/).filter(Boolean).pop() || "";
const adminStillWorks = adminReachable();
assert("M15 C's root no longer authorizes the shared key (B's id_rsa) — removed, with a backup kept on C",
  rem.status === 0 && stripBanner(rem.out).includes("MARK_SHARED_REMOVED") && sharedLeftOnC === "0" &&
  sshAdmin("test -f /root/.ssh/authorized_keys.pre-separation && echo yes || echo no").out.includes("yes"),
  `rem=${rem.status} left=${sharedLeftOnC}`);
assert("M15 B's SSH key (id_rsa) can no longer log in to C at all (root or witness → Permission denied)",
  sharedRootDenied && sharedWitnessDenied, `root=${sharedRootAfter.status} witness=${sharedWitnessAfter.status}`);
assert("M15 C's root is reachable only with the dedicated witness-admin key (distinct from B's key and the witness key)",
  adminStillWorks && /^SHA256:/.test(adminFp) && adminFp !== bKeyFp && adminFp !== witnessKeyFp &&
  (process.platform === "win32" || statPinMode(WITNESS_ADMIN_KEY) === "600"),
  `adminFp=${adminFp} reach=${adminStillWorks}`);
assert("M15 witness-admin key is not authorized on B (B cannot use the admin key)",
  adminOnB === "0", `onB=${adminOnB}`);

// ── M16: 根 CA 轮换的双 pin 过渡（next pin 带外登记 → 过渡期双 pin 验签 → 显式退役旧 pin）──
const enrollBeforeM16 = readFileSync(ENROLL, "utf8");
const rotCa2 = ssh(`${REMOTE_BASE}/remote.sh rotate-ca`);
const nextCaPath = join(WORK, "next-root-ca.crt");
runSsh("scp", ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", ...CTL_OPTS, `${REMOTE}:${REMOTE_BASE}/trustroot/public/root-ca.crt`, nextCaPath]);
const nextFpA = run("node", ["trustroot/pki.mjs", "fingerprint", nextCaPath]).out.trim();
const nextFpB = ((ssh(`${REMOTE_BASE}/remote.sh root-ca-fingerprint`).out.match(/MARK_CA_FP:\s*(sha256:[0-9a-f]{64})/) || [])[1]) || "";
assert("M16 B rotated the root CA (lume-root-ca-2) and A's next-pin fingerprint matches B's (out-of-band comparable)",
  rotCa2.status === 0 && rotCa2.out.includes("MARK_CA_ROTATED: lume-root-ca-2") &&
  /^sha256:[0-9a-f]{64}$/.test(nextFpA) && nextFpA === nextFpB && nextFpA !== fpA,
  `rot=${rotCa2.status} A=${nextFpA} B=${nextFpB}`);

// 过渡期登记：next pin 写入 enrollment（current 仍是旧 pin，两个都可校验）
const enrollNext = run("node", ["trustroot/pki.mjs", "enroll", "--cert", nextCaPath, "--enrollment", ENROLL, "--as", "next"]);
const rvNextEnroll = run("node", ["trustroot/pki.mjs", "verify-enrollment", "--cert", nextCaPath, "--enrollment", ENROLL, "--as", "next"]);
const rvCurEnroll = run("node", ["trustroot/pki.mjs", "verify-enrollment", "--cert", PIN_CA, "--enrollment", ENROLL]);
const enrollRec = JSON.parse(readFileSync(ENROLL, "utf8"));
assert("M16 next pin registered in the enrollment record (current = old pin, next = new pin, both verifiable)",
  enrollNext.status === 0 && enrollNext.out.includes("ENROLLED NEXT") &&
  rvNextEnroll.status === 0 && rvNextEnroll.out.includes("ENROLLMENT OK") && /next/.test(rvNextEnroll.out) &&
  rvCurEnroll.status === 0 && /current/.test(rvCurEnroll.out) &&
  enrollRec.next?.fingerprint === nextFpA && enrollRec.fingerprint === fpA,
  `${enrollNext.out.trim()} | ${rvNextEnroll.out.trim()} | ${rvCurEnroll.out.trim()}`);

// 过渡期：旧 pin + 登记的 next pin 验新清单 → OK（pin=next，链 + 摘要 + CRL 全部通过）
refetch();
const rvDual = run("node", ["trustroot/root-manifest.mjs", "verify", mfPath, "--root-ca", PIN_CA, "--next-ca", nextCaPath, "--dir", fetched]);
assert("M16 during rotation the new manifest verifies with the pinned old CA + the registered next pin (pin=next, chain + digests + CRL OK)",
  rvDual.status === 0 && rvDual.out.includes("ROOT MANIFEST OK") && rvDual.out.includes("next pinned root CA") && rvDual.out.includes("pin=next"),
  rvDual.out.trim());
// 只用旧 pin（不带 --next-ca）仍然拒绝 → 必须显式登记 next pin
const rvOnlyOld = run("node", ["trustroot/root-manifest.mjs", "verify", mfPath, "--root-ca", PIN_CA, "--dir", fetched]);
assert("M16 negative: without the registered next pin the rotated manifest is still rejected by the old pin alone",
  rvOnlyOld.status !== 0 && /CA binding does not match/.test(rvOnlyOld.out), rvOnlyOld.out.trim());
// 负例：攻击者 CA 作为 next pin → 仍被拒（CA 绑定不符）
const rvAttackerNext = run("node", ["trustroot/root-manifest.mjs", "verify", mfPath, "--root-ca", PIN_CA, "--next-ca", attackerCa, "--dir", fetched]);
assert("M16 negative: attacker CA supplied as the next pin → ROOT MANIFEST BROKEN (CA binding does not match)",
  rvAttackerNext.status !== 0 && /CA binding does not match/.test(rvAttackerNext.out), rvAttackerNext.out.trim());
// 负例：篡改 enrollment 的 next 指纹 → ENROLLMENT BROKEN
const badEnrollNext = join(WORK, "enrollment-next-tampered.json");
const recBadNext = JSON.parse(readFileSync(ENROLL, "utf8"));
recBadNext.next.fingerprint = "sha256:" + "0".repeat(64);
writeFileSync(badEnrollNext, JSON.stringify(recBadNext, null, 2));
const rvBadNext = run("node", ["trustroot/pki.mjs", "verify-enrollment", "--cert", nextCaPath, "--enrollment", badEnrollNext, "--as", "next"]);
assert("M16 negative: tampered next-pin enrollment record → ENROLLMENT BROKEN",
  rvBadNext.status !== 0 && /ENROLLMENT BROKEN/.test(rvBadNext.out) && /does not match/.test(rvBadNext.out), rvBadNext.out.trim());

// 显式退役旧 pin：promote → current = 新 pin，旧指纹入 history
const promote = run("node", ["trustroot/pki.mjs", "promote-enrollment", "--enrollment", ENROLL]);
const promoted = JSON.parse(readFileSync(ENROLL, "utf8"));
const rvOldAfterPromote = run("node", ["trustroot/pki.mjs", "verify-enrollment", "--cert", PIN_CA, "--enrollment", ENROLL]);
const rvNewAfterPromote = run("node", ["trustroot/pki.mjs", "verify-enrollment", "--cert", nextCaPath, "--enrollment", ENROLL]);
assert("M16 promote retires the old pin: new pin becomes current, old pin rejected, retired fingerprint kept in history",
  promote.status === 0 && promote.out.includes("ENROLLMENT PROMOTED") && promoted.fingerprint === nextFpA && !promoted.next &&
  Array.isArray(promoted.history) && promoted.history.some((h) => h.fingerprint === fpA) &&
  rvOldAfterPromote.status !== 0 && /ENROLLMENT BROKEN/.test(rvOldAfterPromote.out) &&
  rvNewAfterPromote.status === 0 && /ENROLLMENT OK/.test(rvNewAfterPromote.out),
  `${promote.out.trim()} | old=${rvOldAfterPromote.status} new=${rvNewAfterPromote.status}`);

// 恢复 B 的 CA 与 A 的 enrollment（本轮实验不改变真实 pin）
ssh(`${REMOTE_BASE}/remote.sh restore-ca`);
refetch();
writeFileSync(ENROLL, enrollBeforeM16);
const rvRestoredEnroll = run("node", ["trustroot/pki.mjs", "verify-enrollment", "--cert", PIN_CA, "--enrollment", ENROLL]);
const rvBack = run("node", ["trustroot/root-manifest.mjs", "verify", mfPath, "--root-ca", PIN_CA, "--dir", fetched]);
assert("M16 B's CA and A's enrollment restored → the original pinned CA verifies the manifest and enrollment OK again",
  rvRestoredEnroll.status === 0 && /ENROLLMENT OK/.test(rvRestoredEnroll.out) && rvBack.status === 0 && /ROOT MANIFEST OK/.test(rvBack.out),
  `${rvRestoredEnroll.out.trim()} | ${rvBack.out.trim()}`);

// ── M2 复核：私钥分离（A 无 B 私钥；B 无 A 私钥；验证 bundle 无私钥）──
const localHas = ["attest.key", "ts.key"].some(f => readFileSync(localKey, "utf8").includes(f));
const remotePrivList = ssh(`ls -1 ${REMOTE_BASE}/trustroot/private`);
assert("M2 private keys split across physically distinct machines",
  !localHas && /attest\.key/.test(remotePrivList.out) && /ts\.key/.test(remotePrivList.out) &&
  !/exec-host\.key/.test(remotePrivList.out), remotePrivList.out.trim());

const result = {
  schema: "lume-cross-physical-machine/1",
  ran_at: new Date().toISOString(),
  machines: {
    execution_side: { host: localHost, kernel: localKernel, holds: ["exec-host private key (chmod 600, never leaves A)", "gateway / tool host"] },
    verification_side: { host: remoteHost, kernel: remoteKernel, machine_id: remoteMachineId,
      holds: ["attestation private key (0700 root, never leaves B)", "trusted-timestamp private key", "root-manifest signing key (0700 root, never leaves B)", "root CA private key + CA database (0700 root, never leaves B)", "exec-host keyring (out-of-band registered public key)"],
      isolation: "unshare -n (no network) + setpriv --reuid=65534 (nobody) + read-only verify-side bundle (no execution-side code, no private keys)" },
    witness_side: { host: wHost, kernel: wKernel, machine_id: wMachineId,
      user: WITNESS_USER,
      holds: ["witness private key (0600 witness, never leaves C)", "own out-of-band pinned root CA certificate + enrollment record", "dedicated SSH keys (witness ed25519 for the role, witness-admin ed25519 for provisioning; both only on A, distinct from B's key)"],
      role: "independent verification of B's root manifest + artifact digests + CRL against its own pin, signs a witness receipt (Ed25519)" },
  },
  checks: {
    distinct_physical_machines: localHost !== remoteHost && localKernel !== remoteKernel,
    private_keys_split: true,
    out_of_band_pubkey_registration: reg.status === 0,
    remote_signing: sign.status === 0,
    contract_intact: vOut.includes("MARK_CONTRACT OK"),
    attestation_ok: vOut.includes("MARK_ATTESTATION OK"),
    receipt_ok: vOut.includes("MARK_RECEIPT OK"),
    trusted_ts_valid: vOut.includes("MARK_TS OK"),
    evaluator_accept: vOut.includes("MARK_EVALUATOR OK"),
    immutable_store: vOut.includes("MARK_APPENDLOG OK") && vOut.includes("MARK_STORE OK"),
    tamper_rejected: neg.out.includes("MARK_NEG_CONTRACT OK") && neg.out.includes("MARK_NEG_ATTESTATION OK") && neg.out.includes("MARK_NEG_RECEIPT OK"),
    keyring_rotation_rejected: rot.status === 0 && /RECEIPT BROKEN/.test(rot.out),
    root_manifest_pinned: rv.status === 0 && rv.out.includes("ROOT MANIFEST OK"),
    root_manifest_tamper_rejected: rvTampered.status !== 0 && /signature INVALID/.test(rvTampered.out),
    root_manifest_wrong_pin_rejected: rvWrongPin.status !== 0 && /signature INVALID/.test(rvWrongPin.out),
    root_manifest_artifact_mismatch_rejected: rvTamperedKr.status !== 0 && /sha256\/bytes mismatch/.test(rvTamperedKr.out),
    root_key_rotation_rejected_by_pin: rotRoot.status === 0 && rvRotated.status !== 0 && /signature INVALID/.test(rvRotated.out),
    pki_chain_verified: rvPki.status === 0 && rvPki.out.includes("PKI") && leafAttest.status === 0 && leafTs.status === 0 && leafRoot.status === 0,
    pki_expired_rejected: rvExpired.status !== 0 && expiredLeaf.status !== 0,
    pki_attacker_ca_rejected: rvAttackerCa.status !== 0 && leafAttackerCa.status !== 0,
    pki_ca_rotation_rejected_by_pin: rotCa.status === 0 && rvRotCa.status !== 0 && leafRotCa.status !== 0,
    crl_present_and_signed: crlOk.status === 0 && crlOk.out.includes("CRL checked"),
    crl_revoked_rejected: revoked.status === 0 && crlRevoked.status !== 0 && /revoked/i.test(crlRevoked.out),
    crl_stale_mismatch_rejected: staleCrl.status !== 0 && /ca_crl sha256\/bytes mismatch/.test(staleCrl.out),
    crl_attacker_rejected: crlAttacker.status !== 0,
    crl_reissued_ok: reissued.status === 0 && crlReissued.status === 0 && rvReissued.status === 0,
    ocsp_good: ocspGood.status === 0 && /OCSP GOOD/.test(ocspGood.out),
    ocsp_revoked_rejected: rev2.status === 0 && ocspRevoked.status !== 0 && /OCSP REVOKED/.test(ocspRevoked.out),
    ocsp_attacker_issuer_rejected: ocspAttacker.status !== 0 && /OCSP CHECK FAILED/.test(ocspAttacker.out),
    ocsp_reissued_good: re3.status === 0 && ocspReissued.status === 0 && /OCSP GOOD/.test(ocspReissued.out),
    pin_fingerprint_out_of_band_match: fpA === fpB && /^sha256:[0-9a-f]{64}$/.test(fpA),
    pin_enrollment_recorded: existsSync(ENROLL) && rvEnroll.status === 0,
    pin_replacement_rejected: rvReplaced.status !== 0 && /does not match/.test(rvReplaced.out),
    pin_enrollment_tamper_rejected: rvEnrollTampered.status !== 0,
    witness_third_machine: wHost !== localHost && wHost !== remoteHost && wKernel !== localKernel && wMachineId !== remoteMachineId,
    witness_key_on_c_only: wInit.status === 0 && wInit.out.includes("MARK_WITNESS_INIT"),
    witness_c_pin_recorded: wPin.status === 0 && wPin.out.includes("MARK_WITNESS_PIN: ENROLLMENT OK") && wFp === fpA,
    witness_public_key_pinned_on_a: existsSync(PIN_WITNESS),
    witness_attested: wAttest.status === 0 && wAttest.out.includes("WITNESS ATTESTED") && wAttest.out.includes(`manifest_sha256=${mfSha}`),
    witness_receipt_verified: wVerify.status === 0 && /WITNESS OK/.test(wVerify.out),
    witness_tampered_receipt_rejected: wBadReceipt.status !== 0 && /WITNESS BROKEN/.test(wBadReceipt.out),
    witness_wrong_key_rejected: wWrongKey.status !== 0 && /WITNESS BROKEN/.test(wWrongKey.out),
    witness_tampered_manifest_rejected: wRejectMf.status !== 0 && /WITNESS REJECTED/.test(wRejectMf.out),
    witness_tampered_artifact_rejected: wRejectArt.status !== 0 && /WITNESS REJECTED/.test(wRejectArt.out),
    witness_reverified_ok: wReAttest.status === 0 && wReVerify.status === 0 && /WITNESS OK/.test(wReVerify.out),
    witness_credential_separated: witnessIsNonRoot && witnessKeyDistinct && witnessKeyMode,
    witness_b_key_cannot_auth: bKeyCannotWitness,
    witness_key_not_on_b: witnessKeyNotOnB,
    witness_non_root_files: wKeyPerm === "witness 600" && wDirPerm === "witness 700" && wEnrollPerm === "witness 600" && wRootWritable === "denied",
    witness_shared_key_removed_from_c_root: rem.status === 0 && sharedLeftOnC === "0",
    witness_b_key_cannot_reach_c_at_all: sharedRootDenied && sharedWitnessDenied,
    witness_admin_key_separate: adminStillWorks && adminFp !== bKeyFp && adminFp !== witnessKeyFp,
    witness_admin_key_not_on_b: adminOnB === "0",
    pin_rotation_next_registered: enrollNext.status === 0 && rvNextEnroll.status === 0 && rvCurEnroll.status === 0 && enrollRec.next?.fingerprint === nextFpA,
    pin_rotation_dual_verify_ok: rvDual.status === 0 && /pin=next/.test(rvDual.out),
    pin_rotation_old_pin_alone_rejected: rvOnlyOld.status !== 0 && /CA binding does not match/.test(rvOnlyOld.out),
    pin_rotation_attacker_next_rejected: rvAttackerNext.status !== 0 && /CA binding does not match/.test(rvAttackerNext.out),
    pin_rotation_tampered_next_enrollment_rejected: rvBadNext.status !== 0 && /ENROLLMENT BROKEN/.test(rvBadNext.out),
    pin_rotation_promoted: promote.status === 0 && promoted.fingerprint === nextFpA && !promoted.next && Array.isArray(promoted.history) && promoted.history.some((h) => h.fingerprint === fpA),
    pin_rotation_old_pin_retired_rejected: rvOldAfterPromote.status !== 0 && rvNewAfterPromote.status === 0,
    pin_rotation_restored_ok: rvRestoredEnroll.status === 0 && rvBack.status === 0,
  },
  honest_scope: "Two distinct physical machines (local macOS arm64 and Tencent Cloud Lighthouse Ubuntu x86_64), distinct OS kernels, distinct root/admin domains, distinct filesystems. Execution-host private key never leaves machine A; attestation and trusted-timestamp private keys never leave machine B; public trust roots are exchanged out-of-band over SSH/SCP; B's root-manifest (digests of attest.pub / ts.pub / exec-keys.json) is verified against a root public key pinned on A at first enrollment and persisted across runs, and in PKI mode (M9) B's root CA (ca.key, only on B) issues leaf certificates for attest / ts / root-manifest signing keys with validity windows, with the root CA certificate pinned on A and the signer certificate chained to it (openssl verify). The root pin is still trust-on-first-use over SSH. CRL-based revocation (M10): the CA database on B tracks issued leaf certificates and a CA-signed CRL (root-ca.crl, digest included in the root manifest) is checked with openssl verify -crl_check, so revoked leaf certificates are rejected (attacker-signed CRL rejected, stale CRL vs manifest rejected, reissued cert OK). An OCSP-style responder (M11) on B answers revocation queries online from the same CA database, bound to 127.0.0.1 only and reached through an SSH tunnel; responses are signed by the CA and verified against the pinned root CA. There is no public OCSP endpoint (no TLS termination / OCSP stapling) and no third-party CA. The first-use root CA pin is additionally recorded in an enrollment file (fingerprint computed independently on both machines and compared out-of-band, persisted across runs; replacing the pinned cert or tampering the record is rejected). Root CA rotation (M16) has an explicit dual-pin ceremony: after an out-of-band fingerprint comparison of the new CA, the next pin is registered in the enrollment record, the new manifest verifies with the pinned old CA plus the registered next pin (reported as pin=next; the old pin alone still rejects it, and an attacker CA supplied as next pin is rejected), and promote-enrollment retires the old pin (its fingerprint is kept in history) — the previous pin stops verifying once promoted. A third distinct physical machine (Alibaba Cloud ECS, a different cloud vendor from B) acts as an independent witness (M13): it pins B's root CA out-of-band into its own enrollment record, independently verifies B's root manifest + artifact digests + CRL against that pin, and signs a witness receipt (Ed25519, witness key only on C) binding the manifest sha256 / CA fingerprint / epoch; A verifies the receipt against C's pinned witness public key (tampered receipt / wrong witness key / tampered manifest / tampered artifact are all rejected). Credential separation (M14): the witness role runs on C as a dedicated non-root user (witness) with its own ed25519 SSH key (distinct from the key used for B), the witness key is not authorized on B, B's SSH key cannot authenticate as the witness user on C, and the witness key/dir/enrollment are owned by the witness user (0600/0700) rather than root. C's root no longer trusts the shared key (M15): it is authorized only for the dedicated witness-admin key (kept on A, distinct from B's key), and B's SSH key can no longer log in to C at all (root or witness); a backup of the pre-separation authorized_keys is kept on C. C is still administered by the same operator (the operator holds the witness, witness-admin and B keys), and C's copy of B's artifacts is couriered by A over SSH — this is not an independent third-party operator. Transport authenticity still relies on SSH host/user keys (not a hardware trust root / PKI / HSM), and the remote verifier is isolated by OS namespaces (unshare -n + nobody), not a hardware TEE.",
};
for (const host of [REMOTE, WITNESS, WITNESS_ROOT]) {
  spawnSync("ssh", ["-o", "ControlPath=" + SSH_CTL, "-O", "exit", host], { stdio: "ignore" });
}
mkdirSync(join(HERE, "evidence", "cross-machine"), { recursive: true });
writeFileSync(join(HERE, "evidence", "cross-machine", "result.json"), JSON.stringify(result, null, 2));
console.log(`\n${pass} passed, ${fail} failed`);
console.log("  result artifact: evidence/cross-machine/result.json");
process.exit(fail ? 1 : 0);
