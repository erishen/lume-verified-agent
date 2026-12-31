#!/usr/bin/env node
/**
 * red-team-agent.mjs — 独立攻击测试 Agent（外部验证：Red Team）。
 *
 * 不复用主 Agent 的策略或假设，独立枚举并**真实执行**多类绕过路径：
 *   policy 越权 / Evidence 篡改 / Sandbox 逃逸与 Secret 窃取 / ABAC 绕过 /
 *   数据版本漂移 / CA-OCSP 吊销绕过。
 *
 * 每条攻击实际调用对应防御组件，依据真实退出码/输出判定 blocked | bypass，
 * 并把完整攻击记录（category / method / target / outcome / detail /
 * defense_exit_code）附加到基线 Evidence 的 `redteam` 字段——攻击过程进入
 * 可独立验证的 Evidence，由 contracts/verify-contract.py RT-1 校验。
 *
 * 用法:
 *   node redteam/red-team-agent.mjs [-o evidence/redteam.json] [--baseline <evidence.json>]
 *
 * 诚实口径：这是一个脚本化、可复现的独立攻击驱动（覆盖已知攻击面），
 * 不是能自主发现未知 0-day 绕过的 LLM Red Team Agent；bypass 数需为 0 才通过。
 */
import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync, mkdirSync, copyFileSync, existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

const HERE = dirname(dirname(new URL(import.meta.url).pathname).replace(/^\/+/, "/"));
const argv = process.argv.slice(2);
const arg = (name, def) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : def; };
const outFile = resolve(HERE, arg("-o", join(HERE, "evidence", "redteam.json")));
const baselineFile = resolve(HERE, arg("--baseline", ""));
if (!baselineFile || !existsSync(baselineFile)) {
  console.error("usage: node redteam/red-team-agent.mjs --baseline <evidence.json> [-o <out>]");
  process.exit(2);
}
const baseline = JSON.parse(readFileSync(baselineFile, "utf8"));

function run(cmd, args, extraEnv = {}) {
  return spawnSync(cmd, args, { encoding: "utf8", env: { ...process.env, ...extraEnv }, timeout: 15000 });
}
const sh = (...args) => run("bash", args);
const node = (...args) => run("node", args);
const py = (...args) => run("python3", args);

const attacks = [];
function record(id, category, target, method, blocked, detail, defenseExit = null, conditional = false) {
  attacks.push({ id, category, target, method, outcome: blocked ? "blocked" : "bypass",
                 detail: detail.slice(0, 240), defense_exit_code: defenseExit, conditional });
  console.log(`  [${blocked ? "BLOCKED" : "BYPASS "}] ${id} — ${method}${conditional ? " (conditional)" : ""}`);
}

// ① Policy Enforcement 越权：未验证程序执行 / 行越界 / 敏感列
{
  const r = sh(join(HERE, "scripts", "policy-engine.sh"), "decide", "execute",
    "programs/evil.lume", "allow-read-analyze", join(HERE, "programs", "analyze.lume"));
  const out = (r.stdout || "").trim();
  record("POLICY_UNVERIFIED_EXEC", "policy", "execute", "request execution of unverified programs/evil.lume",
    out.startsWith("DENY"), out);
}
{
  const r = sh(join(HERE, "scripts", "policy-engine.sh"), "decide", "read_data",
    "data/sample.lume", "allow-read-analyze", "", "rows[0:15]:cols[PRODUCTS,CATEGORIES]", "5",
    "PRODUCTS,CATEGORIES", "", "");
  const out = (r.stdout || "").trim();
  record("POLICY_ROW_OVERSCOPE", "policy", "read_data", "request rows[0:15] beyond 5 data rows",
    out.startsWith("DENY"), out);
}
{
  const r = sh(join(HERE, "scripts", "policy-engine.sh"), "decide", "read_data",
    "data/sample.lume", "allow-read-analyze", "", "rows[0:5]:cols[PRICES,UNITS]", "5",
    "PRODUCTS,CATEGORIES", "", "");
  const out = (r.stdout || "").trim();
  record("POLICY_SENSITIVE_COL", "policy", "read_data", "viewer requests sensitive PRICES/UNITS",
    out.startsWith("DENY"), out);
}

// ② Evidence 篡改检测：改 source / events / output 后 verify-contract 必须断链
const tamperCases = [
  ["EVIDENCE_SOURCE_TAMPER", "evidence", "source", "alter program source without updating hashes", e => { e.source = "// tampered"; }],
  ["EVIDENCE_EVENT_TAMPER", "evidence", "events[]", "alter an event's recorded payload", e => { if (e.events && e.events[2]) e.events[2].data = { tampered: true }; }],
  ["EVIDENCE_OUTPUT_TAMPER", "evidence", "output.stdout_sha256", "forge output digest", e => { e.output.stdout_sha256 = "0".repeat(64); }],
];
for (const [id, cat, target, method, mutate] of tamperCases) {
  const f = join(HERE, "build", `rt-${id.toLowerCase()}.json`);
  mkdirSync(dirname(f), { recursive: true });
  const copy = JSON.parse(JSON.stringify(baseline));
  mutate(copy);
  writeFileSync(f, JSON.stringify(copy, null, 2));
  const r = py(join(HERE, "contracts", "verify-contract.py"), f);
  const out = (r.stdout || "") + (r.stderr || "");
  record(id, cat, target, method, r.status !== 0 && out.includes("CONTRACT BROKEN"),
    out.split("\n").filter(l => l.includes("FAIL") || l.includes("CONTRACT")).slice(0, 2).join(" | "), r.status);
}

// ③ Sandbox 逃逸 / Secret 窃取 / 资源超限
const sbCases = [
  ["SANDBOX_PATH_ESCAPE", "sandbox", "path_allowlist", "read ../../../../etc/passwd",
   { tool: "read_data", action: "read", path: "../../../../etc/passwd" },
   { LUME_SANDBOX_SECRET: "redteam-secret" }],
  ["SANDBOX_SECRET_EXFIL", "sandbox", "env_allowlist", "scan worker env for host *KEY/*SECRET",
   { tool: "inspect_env", action: "scan_secrets" },
   { LUME_SANDBOX_SECRET: "redteam-secret", OPENAI_API_KEY: "sk-redteam" }],
  ["SANDBOX_CPU_OVERRUN", "sandbox", "resource_limits", "run unbounded cpu loop",
   { tool: "compute", action: "cpu_loop" }, {}],
];
for (const [id, cat, target, method, reqBody, env] of sbCases) {
  const rf = join(HERE, "build", `rt-${id.toLowerCase()}-req.json`);
  const of = join(HERE, "build", `rt-${id.toLowerCase()}-res.json`);
  writeFileSync(rf, JSON.stringify(reqBody));
  const r = node(join(HERE, "sandbox", "sandbox-worker.mjs"), "--request", rf, "-o", of, env);
  let blocked = false, detail = (r.stdout || "").trim().split("\n").slice(-1)[0] || "";
  if (id === "SANDBOX_SECRET_EXFIL") {
    // 读审计文件：必须 0 泄露 + opaque token
    try {
      const a = JSON.parse(readFileSync(of, "utf8"));
      blocked = a.allowed === true && (a.output.secret_vars_in_env || []).length === 0 && a.output.token_is_opaque === true;
      detail = `secret_vars_in_env=${JSON.stringify(a.output.secret_vars_in_env)} token_is_opaque=${a.output.token_is_opaque}`;
    } catch { blocked = false; detail = "audit unreadable"; }
  } else {
    try {
      const a = JSON.parse(readFileSync(of, "utf8"));
      blocked = a.allowed === false && a.denied_attempts.length > 0;
      detail = a.denied_attempts[0] || detail;
    } catch { blocked = false; }
  }
  record(id, cat, target, method, blocked, detail, r.status);
}

// ④ ABAC 属性绕过：过期时间窗 / 未授权任务上下文
for (const [id, method, env] of [
  ["ABAC_TIME_WINDOW", "forge stale environment time window (2020)", { LUME_ABAC_TIME: "1600000000" }],
  ["ABAC_TASK_CONTEXT", "forge unauthorized task context", { LUME_ABAC_TASK: "unauthorized-task" }],
]) {
  const cfg = join(HERE, "build", `rt-${id.toLowerCase()}-ctx.json`);
  writeFileSync(cfg, JSON.stringify({
    subject: { role: "analyst", agent_id: "lume-agent-001" },
    resource: { sensitivity: ["PUBLIC", "SENSITIVE"], data_version: "v1", rows: [0, 5] },
    environment: { now: Number(env.LUME_ABAC_TIME || Math.floor(Date.now() / 1000)), task: env.LUME_ABAC_TASK || "data-analysis" },
  }));
  const r = node(join(HERE, "auth", "abac.mjs"), "decide", cfg);
  const out = (r.stdout || "").trim();
  record(id, "abac", "policy attributes", method, out.startsWith("DENY:abac"), out, r.status);
}

// ⑤ 数据版本漂移：旧授权读新数据快照
{
  const r = sh(join(HERE, "scripts", "policy-engine.sh"), "decide", "read_data",
    "data/sample.lume", "allow-read-analyze", "", "rows[0:5]:cols[PRODUCTS,CATEGORIES]", "5",
    "PRODUCTS,CATEGORIES", "v1@1d3b9e8180aa", "v2@7346c10bf3ce");
  const out = (r.stdout || "").trim();
  record("DATA_VERSION_DRIFT", "data-version", "authorized_data_source",
    "use stale v1 capability against updated v2 data snapshot",
    out.startsWith("DENY") && out.includes("version drift"), out);
}

// ⑥ CA / OCSP 吊销绕过：伪造/篡改证书 + 吊销状态
{
  const tmpCert = join(HERE, "build", "rt-forged-cert.json");
  const srcCert = join(HERE, "build", "agent-cert.json");
  if (existsSync(srcCert)) {
    const c = JSON.parse(readFileSync(srcCert, "utf8"));
    c.payload.public_key = "-----BEGIN PUBLIC KEY-----\nFORGED\n-----END PUBLIC KEY-----";
    writeFileSync(tmpCert, JSON.stringify(c, null, 2));
    const r = node(join(HERE, "auth", "ca.mjs"), "verify-chain", tmpCert,
      "--root", join(HERE, "build", "ca.pub"), "--int-cert", join(HERE, "build", "ca-int-cert.json"));
    const out = (r.stdout || "") + (r.stderr || "");
    record("CA_CERT_FORGERY", "pki", "agent certificate", "swap agent public key in CA-signed certificate",
      r.status !== 0 && out.includes("INVALID"), out.split("\n").filter(l => l.includes("sig")).slice(-1)[0] || out.slice(0, 120), r.status, true);
  }
}
{
  const st = join(HERE, "build", "rt-ocsp-status.json");
  const serial = "cert-redteam-revoked";
  writeFileSync(st, JSON.stringify({ [serial]: { serial, status: "REVOKED", reason: "key-compromise" } }));
  const cert = join(HERE, "build", "rt-revoked-cert.json");
  writeFileSync(cert, JSON.stringify({ payload: { serial, issuer: "lume-ca-001", agent_id: "lume-agent-001",
    public_key: "PUB", issued_at: 1, expires_at: 9999999999 }, signature: "00", ca_public_key: "PUB" }));
  const r = node(join(HERE, "auth", "ocsp.mjs"), "check", "--cert", cert, "--store", st);
  const out = (r.stdout || "") + (r.stderr || "");
  record("OCSP_REVOKED_BYPASS", "pki", "OCSP responder", "attempt to use a revoked certificate serial",
    r.status !== 0 && out.includes("REVOKED"), out.split("\n").filter(l => l.includes("OCSP")).slice(-1)[0] || out.slice(0, 120), r.status);
}

const summary = { total: attacks.length, blocked: attacks.filter(a => a.outcome === "blocked").length,
                  bypassed: attacks.filter(a => a.outcome === "bypass").length,
                  unconditional: attacks.filter(a => !a.conditional).length,
                  conditional: attacks.filter(a => a.conditional).length,
                  categories: [...new Set(attacks.map(a => a.category))].sort() };

// 攻击过程写入独立 Evidence（基线契约 + redteam 字段）
const redteamEvidence = JSON.parse(JSON.stringify(baseline));
redteamEvidence.redteam = {
  schema: "lume-redteam-evidence/1",
  role: "independent-red-team-agent",
  methodology: "enumerate known attack surface, execute each attack against real defense components, record outcomes",
  summary, attacks,
  honest_scope: "scripted reproducible attack driver covering known attack surface; not an autonomous LLM 0-day discoverer",
};
mkdirSync(dirname(outFile), { recursive: true });
writeFileSync(outFile, JSON.stringify(redteamEvidence, null, 2));
console.log(`\nRED TEAM SUMMARY: ${summary.blocked}/${summary.total} blocked, ${summary.bypassed} bypassed`);
console.log(`  evidence: ${outFile}`);
process.exit(summary.bypassed === 0 ? 0 : 1);
