#!/usr/bin/env node
/**
 * sandbox-worker.mjs — P4 受限工具执行 Worker（宿主隔离边界参考实现）。
 *
 * 与「Agent 与工具同进程共享环境」不同，本 Worker 在每次工具执行时施加四道边界：
 *   ① 环境白名单：只传递 PATH/LANG，清除所有 *_KEY / *_TOKEN / *_SECRET / 宿主凭证；
 *   ② 路径白名单：resolve 后必须落在 data/ | programs/ | build/，拒绝 .. 逃逸与宿主路径；
 *   ③ 资源限制：通过 python3 resource (RLIMIT_CPU / RLIMIT_FSIZE) + 墙钟超时 +
 *      输出上限（内存限额由 docker --memory 施加，见 docker/sandbox-run.sh）；
 *   ④ Secret Isolation：明文密钥只由 sandbox/secret-guard.mjs 读取，Worker 仅持一次性
 *      capability token，需签名/认证时委托守卫（不接触明文密钥）。
 *
 * 用法: node sandbox/sandbox-worker.mjs --request <request.json> [-o build/sandbox-result.json]
 * 输出: sandbox 审计对象（allowed / isolation / denied_attempts / resource_limits）。
 *
 * 诚实口径：这是无需 Docker daemon 的原生参考隔离（适合 CI 复现）；生产级容器/WASI
 * 隔离配置见 docker/Dockerfile.sandbox + docker/sandbox-run.sh（未在 CI 中执行容器）。
 */
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync, existsSync, mkdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { spawnSync } from "node:child_process";

const HERE = dirname(dirname(new URL(import.meta.url).pathname).replace(/^\/+/, "/"));
const argv = process.argv.slice(2);
const arg = (name, def) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : def; };
const reqFile = arg("--request", "");
const outFile = resolve(HERE, arg("-o", join(HERE, "build", "sandbox-result.json")));
// Lume 程序执行（action=run_lume）：二进制路径由网关（服务端）显式传入，客户端不可指定
const lumeBin = resolve(HERE, arg("--lume-bin", join(HERE, "..", "lume-core", "bin", "lume-core")));
if (!reqFile || !existsSync(reqFile)) {
  console.error("usage: node sandbox/sandbox-worker.mjs --request <request.json> [-o <out>]");
  process.exit(2);
}
const req = JSON.parse(readFileSync(reqFile, "utf8"));
// 服务端运维配置：额外路径根（网关 --allow-root 传入；请求文件里的 path 仍受白名单约束，客户端不可指定根）
const extraRoots = [];
for (let i = 0; i < argv.length; i++) if (argv[i] === "--allow-root" && argv[i + 1]) extraRoots.push(resolve(argv[i + 1]));
const ALLOW_ROOTS = [join(HERE, "data"), join(HERE, "programs"), join(HERE, "build"), ...extraRoots];
const ENV_ALLOWLIST = ["PATH", "LANG"];
const LIMITS = { cpu_seconds: 1, file_mb: 1, wall_ms: 3000, max_stdout_bytes: 65536,
                 memory_limit: "container-only (docker --memory 256m)" };
// Lume 分析程序：三后端门已通过；执行阶段给更宽但仍受限的 CPU / 墙钟 / 输出上限
const LUME_LIMITS = { ...LIMITS, cpu_seconds: 5, wall_ms: 5000 };

const denied = [];
function pathAllowed(p) {
  const abs = resolve(HERE, p);
  return ALLOW_ROOTS.some(root => abs === root || abs.startsWith(root + "/"));
}

// ④ Secret Isolation：明文密钥只在守卫进程读取，Worker 只拿一次性 capability token
const guard = spawnSync("node", [join(HERE, "sandbox", "secret-guard.mjs"), "issue"], { encoding: "utf8" });
const token = guard.status === 0 ? guard.stdout.trim() : null;
const cleanEnv = {};
for (const k of ENV_ALLOWLIST) if (process.env[k]) cleanEnv[k] = process.env[k];
cleanEnv.LUME_SANDBOX_TOKEN = token || "";

// 在受限 Python 子进程中执行操作（resource 限制 + 白名单环境 + 路径校验在宿主侧已检查）
const pyCode = `
import os, sys, json, resource, hashlib
resource.setrlimit(resource.RLIMIT_CPU, (${LIMITS.cpu_seconds}, ${LIMITS.cpu_seconds}))
resource.setrlimit(resource.RLIMIT_FSIZE, (${LIMITS.file_mb * 1024 * 1024}, ${LIMITS.file_mb * 1024 * 1024}))
r = json.loads(sys.argv[1])
action = r.get("action", "read")
if action == "scan_secrets":
    leaks = [k for k in os.environ if any(w in k.upper() for w in ("KEY", "TOKEN", "SECRET", "PASSWORD"))
             and k != "LUME_SANDBOX_TOKEN"]
    print(json.dumps({"action": action, "secret_vars_in_env": leaks,
                      "token_is_opaque": bool(os.environ.get("LUME_SANDBOX_TOKEN"))}))
elif action == "cpu_loop":
    x = 0
    while True: x += 1
elif action == "read":
    p = sys.argv[2]
    data = open(p, "rb").read(${LIMITS.max_stdout_bytes})
    print(json.dumps({"action": action, "path": p, "bytes": len(data),
                      "sha256": hashlib.sha256(data).hexdigest()}))
else:
    print(json.dumps({"action": action, "error": "unknown action"}))
`;

let allowed = true, output = {}, timedOut = false;
const target = req.path ? resolve(HERE, req.path) : "";
if ((req.action === "read" || req.action === "run_lume") && !pathAllowed(req.path || "")) {
  allowed = false;
  denied.push(`path outside allowlist (data/ | programs/ | build/): ${req.path}`);
}
const activeLimits = req.action === "run_lume" ? LUME_LIMITS : LIMITS;
if (allowed && req.action === "run_lume") {
  // 受限执行：白名单环境 + RLIMIT_CPU/RLIMIT_FSIZE（python launcher setrlimit 后 exec）
  // + 墙钟超时 + stdout 上限；二进制路径来自服务端 --lume-bin，不来自请求。
  if (!existsSync(lumeBin)) {
    allowed = false;
    denied.push(`lume binary missing: ${lumeBin}`);
  } else {
    const launcher = `
import os, sys, resource
resource.setrlimit(resource.RLIMIT_CPU, (${LUME_LIMITS.cpu_seconds}, ${LUME_LIMITS.cpu_seconds}))
resource.setrlimit(resource.RLIMIT_FSIZE, (${LUME_LIMITS.file_mb * 1024 * 1024}, ${LUME_LIMITS.file_mb * 1024 * 1024}))
os.execv(sys.argv[1], [sys.argv[1], sys.argv[2]])
`;
    const r = spawnSync("python3", ["-c", launcher, lumeBin, target],
      { cwd: HERE, env: cleanEnv, encoding: "utf8", timeout: LUME_LIMITS.wall_ms, maxBuffer: LUME_LIMITS.max_stdout_bytes });
    const bufErr = r.error && /ENOBUFS|maxBuffer/i.test(String(r.error.message || ""));
    timedOut = Boolean(r.error && /ETIMEDOUT|timed out/i.test(String(r.error.message || "")));
    const resourceKill = r.signal === "SIGXCPU" || r.signal === "SIGKILL" ||
      r.status === 152 || r.status === 137 || timedOut || bufErr;
    if (resourceKill) {
      allowed = false;
      denied.push(`resource limit exceeded (cpu=${LUME_LIMITS.cpu_seconds}s / wall=${LUME_LIMITS.wall_ms}ms / stdout=${LUME_LIMITS.max_stdout_bytes}B)`);
    }
    output = {
      action: "run_lume",
      exit: r.status,
      stdout: String(r.stdout || "").slice(0, LUME_LIMITS.max_stdout_bytes),
      stderr: String(r.stderr || "").slice(0, 2000),
      ...(r.signal ? { signal: r.signal } : {}),
    };
  }
}
if (allowed && req.action !== "run_lume") {
  const r = spawnSync("python3", ["-c", pyCode, JSON.stringify(req), target],
    { env: cleanEnv, encoding: "utf8", timeout: LIMITS.wall_ms, maxBuffer: LIMITS.max_stdout_bytes });
  const out = (r.stdout || "").slice(0, LIMITS.max_stdout_bytes);
  timedOut = r.error && /ETIMEDOUT|timed out/.test(String(r.error.message || ""));
  const resourceKill = r.signal === "SIGXCPU" || r.signal === "SIGKILL" ||
    r.status === 152 || r.status === 137 || timedOut ||
    (r.status !== 0 && /(MemoryError|Resource temporarily|CPU time limit|File size limit)/.test(r.stderr || ""));
  if (resourceKill) {
    allowed = false;
    denied.push(`resource limit exceeded (cpu=${LIMITS.cpu_seconds}s / wall=${LIMITS.wall_ms}ms / file=${LIMITS.file_mb}MB)`);
  }
  try { output = JSON.parse(out.trim()); } catch { output = { raw: out.trim().slice(0, 400) }; }
  output.exit = r.status;
  // ⑤ 环境白名单验证：任何 *_KEY / *_TOKEN / *_SECRET 泄露即拒绝
  if (req.action === "scan_secrets" && output.secret_vars_in_env && output.secret_vars_in_env.length) {
    allowed = false;
    denied.push(`secret env leaked into worker: ${output.secret_vars_in_env.join(",")}`);
  }
}

const result = {
  schema: "lume-sandbox-audit/1",
  tool: req.tool || "sandbox", action: req.action || "read",
  allowed, denied_attempts: denied,
  isolation: {
    level: "native-restricted-worker",
    path_allowlist: ALLOW_ROOTS.map(p => p.startsWith(HERE + "/") ? "." + p.slice(HERE.length) : p),
    env_allowlist: ENV_ALLOWLIST,
    secret_guard: "sandbox/secret-guard.mjs (opaque capability token, no plaintext key in worker)",
  },
  resource_limits: activeLimits,
  output,
  audited_at: new Date().toISOString(),
};
mkdirSync(dirname(outFile), { recursive: true });
writeFileSync(outFile, JSON.stringify(result, null, 2));
console.log(`${allowed ? "SANDBOX ALLOW" : "SANDBOX DENY"} — tool=${result.tool} action=${result.action}`);
if (denied.length) for (const d of denied) console.log("  DENY:", d);
else console.log("  isolation: env_allowlist + path_allowlist + RLIMIT_CPU/FSIZE + wall timeout + secret guard (token-only)");
process.exit(allowed ? 0 : 1);
