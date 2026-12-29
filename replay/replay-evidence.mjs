#!/usr/bin/env node
/**
 * replay-evidence.mjs — P5 独立证据重放 CLI（Execution Replay，区别于 Evidence Verification）。
 *
 * Evidence Verification 只重算记录哈希（证明记录一致）；Execution Replay 在受控环境
 * **重新执行**证据绑定的程序，比对 stdout_sha256 / gate_verdict，并核对捕获时的
 * 环境快照（OS/架构/工具链/数据源指纹），以检测环境漂移与执行产物不一致。
 *
 * 用法:
 *   node replay/replay-evidence.mjs <evidence.json> [--snapshot <env-snapshot.json>]
 *   exit 0 = REPLAY OK；1 = REPLAY MISMATCH / ENV DRIFT / INCONCLUSIVE
 *
 * 诚实口径：同环境同输入的受控参考重放，不保证跨机器/跨版本的位级一致，
 * 也不证明业务正确性；真正的完整环境快照（容器镜像 / 依赖封闭）属后续工作。
 */
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync, existsSync, mkdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { spawnSync } from "node:child_process";

const HERE = dirname(dirname(new URL(import.meta.url).pathname).replace(/^\/+/, "/"));
const argv = process.argv.slice(2);
const arg = (name, def) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : def; };
const evFile = argv[0];
if (!evFile || !existsSync(evFile)) {
  console.error("usage: node replay/replay-evidence.mjs <evidence.json> [--snapshot <env-snapshot.json>]");
  process.exit(2);
}
const e = JSON.parse(readFileSync(evFile, "utf8"));
const lc = process.env.LUME_CORE || join(HERE, "..", "lume-core");
const bin = process.env.LUME_BIN || join(lc, "bin", "lume-core");
const sha256 = p => createHash("sha256").update(readFileSync(p)).digest("hex");
const py = spawnSync("python3", ["--version"], { encoding: "utf8" });
const cur = {
  platform: process.platform, arch: process.arch, node_version: process.version,
  python_version: ((py.stdout || "") + (py.stderr || "")).trim(),
  lume_core_bin_sha256: existsSync(bin) ? sha256(bin) : null,
  data_source_sha256: existsSync(join(HERE, "data", "sample.lume")) ? sha256(join(HERE, "data", "sample.lume")) : null,
};
const cap = e.replay?.environment_snapshot;
const snapFile = arg("--snapshot", "");
const compare = snapFile && existsSync(snapFile) ? JSON.parse(readFileSync(snapFile, "utf8")) : cur;

const result = {
  schema: "lume-replay-result/1",
  evidence: evFile,
  environment_snapshot: cap || null,
  current_environment: cur,
  env_drift: [], mismatches: [], verdict: "INCONCLUSIVE",
};

if (!cap) {
  result.mismatches.push("no evidence.replay.environment_snapshot (cannot establish replay baseline)");
} else {
  for (const k of ["platform", "arch", "node_version", "python_version",
                   "lume_core_bin_sha256", "data_source_sha256", "program_sha256"]) {
    if (k in cap && k in compare && cap[k] !== compare[k])
      result.env_drift.push(`${k}: captured=${String(cap[k]).slice(0, 16)} vs current=${String(compare[k]).slice(0, 16)}`);
  }
}

// 从 evidence 取源码重放（不信任当前工作区文件是否已变）
const src = e.source;
const progSha = e.chain?.source_sha256;
const expStdout = e.output?.stdout_sha256;
const expGate = e.chain?.gate_verdict;
if (typeof src !== "string" || !src || !expStdout || !expGate) {
  result.mismatches.push("evidence missing source / chain.source_sha256 / output.stdout_sha256 / chain.gate_verdict");
} else {
  const replaySrc = join(HERE, "build", "replay-source.lume");
  mkdirSync(dirname(replaySrc), { recursive: true });
  writeFileSync(replaySrc, src);
  const gotSrcSha = createHash("sha256").update(src, "utf8").digest("hex");
  if (gotSrcSha !== progSha) result.mismatches.push(`source_sha256 mismatch: ${gotSrcSha} != ${progSha}`);

  // 受控重放：与 run-verified.sh 同一执行器 + 同一输出规范化（tr -d '\r'）
  const run = spawnSync(bin, [replaySrc], { encoding: "utf8" });
  const norm = (run.stdout || "").replace(/\r/g, "");
  const gotStdout = createHash("sha256").update(norm, "utf8").digest("hex");
  result.replay = { source_sha256: gotSrcSha, stdout_sha256: gotStdout,
                    expected_stdout_sha256: expStdout, exit: run.status ?? 1,
                    stdout_lines: norm.trim().split("\n").slice(0, 12) };
  if (gotStdout !== expStdout)
    result.mismatches.push(`stdout_sha256 mismatch: replay=${gotStdout.slice(0, 16)} vs evidence=${expStdout.slice(0, 16)}`);
  if ((run.status ?? 1) !== (e.output?.exit ?? 0))
    result.mismatches.push(`exit mismatch: replay=${run.status} vs evidence=${e.output?.exit}`);

  // 独立重跑 gate 并比对 verdict
  const g = spawnSync("bash", [join(HERE, "scripts", "gate.sh"), replaySrc], { encoding: "utf8" });
  const gateLog = (g.stdout || "") + (g.stderr || "");
  const gotGate = gateLog.includes("gate: PASS") ? "pass" : "reject";
  result.replay.gate_verdict = gotGate;
  result.replay.expected_gate_verdict = expGate;
  if (gotGate !== expGate) result.mismatches.push(`gate_verdict mismatch: replay=${gotGate} vs evidence=${expGate}`);
}

result.verdict = result.mismatches.length ? "REPLAY MISMATCH"
  : (result.env_drift.length ? "REPLAY OK (ENV DRIFT)" : "REPLAY OK");

mkdirSync(join(HERE, "build"), { recursive: true });
writeFileSync(join(HERE, "build", "replay-result.json"), JSON.stringify(result, null, 2));
console.log(`${result.verdict} — evidence=${evFile}`);
if (result.env_drift.length) console.log("  env drift:", result.env_drift.join(" | "));
if (result.mismatches.length) for (const m of result.mismatches) console.log("  MISMATCH:", m);
else console.log(`  stdout_sha256=${result.replay.stdout_sha256.slice(0, 16)} == evidence · gate=${result.replay.gate_verdict} · source_sha256 verified`);
process.exit(result.mismatches.length || result.env_drift.length ? 1 : 0);
