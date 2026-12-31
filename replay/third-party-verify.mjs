#!/usr/bin/env node
/**
 * third-party-verify.mjs — 第三方独立环境复核（评审 P2）。
 *
 * 与 replay-evidence.mjs（受控同环境重放 + 环境快照比对）**不同**：本 CLI 用
 * **第三方自己提供的 lume-core 二进制**（--bin，默认 lume-core-asan 独立构建）
 * 重放 evidence.source，验证**执行产物位级一致**（stdout_sha256 / gate_verdict /
 * exit 复现）——跨构建/跨环境位级一致是第三方复核的核心。同环境重放不证明可复现性。
 *
 * 第三方用自己的环境（不强求与捕获时环境快照一致，也不假设同一二进制）；
 * 只关心执行产物是否可复现，判定独立于原 Agent 的信任假设。
 *
 * 用法:
 *   node replay/third-party-verify.mjs <evidence.json> [--bin <third-party-lume-core>]
 *   exit 0 = THIRD-PARTY REPLAY OK；1 = MISMATCH / INCONCLUSIVE
 *
 * 诚实口径：位级一致复现是「验证机制本身可信」的必要条件，不替代业务正确性；
 * 完整容器镜像/依赖封闭的独立环境复核仍属后续工作（见 contracts/chain-invariants.md RP-1）。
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
  console.error("usage: node replay/third-party-verify.mjs <evidence.json> [--bin <third-party-lume-core>]");
  process.exit(2);
}
const e = JSON.parse(readFileSync(evFile, "utf8"));
const thirdBin = resolve(HERE, arg("--bin", join(HERE, "..", "lume-core", "bin", "lume-core-asan")));
const sha256 = p => createHash("sha256").update(readFileSync(p)).digest("hex");
const version = spawnSync(thirdBin, ["--version"], { encoding: "utf8" });

const result = {
  schema: "lume-third-party-replay/1",
  evidence: evFile,
  third_party_environment: {
    bin: thirdBin.replace(HERE, "."),
    bin_sha256: existsSync(thirdBin) ? sha256(thirdBin) : null,
    version: ((version.stdout || "") + (version.stderr || "")).trim() || null,
    platform: process.platform, arch: process.arch, node_version: process.version,
  },
  mismatches: [], verdict: "INCONCLUSIVE",
};

const src = e.source;
const progSha = e.chain?.source_sha256;
const expStdout = e.output?.stdout_sha256;
const expGate = e.chain?.gate_verdict;
if (!existsSync(thirdBin)) {
  result.mismatches.push(`third-party lume-core not found: ${thirdBin}`);
} else if (typeof src !== "string" || !src || !progSha || !expStdout || !expGate) {
  result.mismatches.push("evidence missing source / chain.source_sha256 / output.stdout_sha256 / chain.gate_verdict");
} else {
  // 第三方环境重放：写入独立临时源文件，用第三方二进制执行（不依赖当前工作区/原二进制）
  const replaySrc = join(HERE, "build", "replay-third-party-source.lume");
  mkdirSync(dirname(replaySrc), { recursive: true });
  writeFileSync(replaySrc, src);
  const gotSrcSha = createHash("sha256").update(src, "utf8").digest("hex");
  if (gotSrcSha !== progSha) result.mismatches.push(`source_sha256 mismatch: ${gotSrcSha.slice(0, 12)} != ${progSha.slice(0, 12)}`);

  const run = spawnSync(thirdBin, [replaySrc], { encoding: "utf8" });
  const norm = (run.stdout || "").replace(/\r/g, "");
  const gotStdout = createHash("sha256").update(norm, "utf8").digest("hex");
  result.replay = {
    bin_version: result.third_party_environment.version, bin_sha256: result.third_party_environment.bin_sha256,
    source_sha256: gotSrcSha, stdout_sha256: gotStdout, expected_stdout_sha256: expStdout,
    exit: run.status ?? 1, stdout_lines: norm.trim().split("\n").slice(0, 12),
  };
  if (gotStdout !== expStdout)
    result.mismatches.push(`stdout_sha256 mismatch (third-party bin): replay=${gotStdout.slice(0, 12)} vs evidence=${expStdout.slice(0, 12)}`);
  if ((run.status ?? 1) !== (e.output?.exit ?? 0))
    result.mismatches.push(`exit mismatch: replay=${run.status} vs evidence=${e.output?.exit}`);

  // 独立 gate：用第三方二进制跑机器验证门，比对 verdict
  const g = spawnSync("bash", [join(HERE, "scripts", "gate.sh"), replaySrc],
    { encoding: "utf8", env: { ...process.env, LUME_BIN: thirdBin } });
  const gateLog = (g.stdout || "") + (g.stderr || "");
  const gotGate = gateLog.includes("gate: PASS") ? "pass" : "reject";
  result.replay.gate_verdict = gotGate;
  result.replay.expected_gate_verdict = expGate;
  if (gotGate !== expGate) result.mismatches.push(`gate_verdict mismatch: replay=${gotGate} vs evidence=${expGate}`);
}

result.verdict = result.mismatches.length ? "THIRD-PARTY REPLAY MISMATCH" : "THIRD-PARTY REPLAY OK";
mkdirSync(join(HERE, "build"), { recursive: true });
writeFileSync(join(HERE, "build", "replay-third-party-result.json"), JSON.stringify(result, null, 2));
console.log(`${result.verdict} — evidence=${evFile} (third-party bin=${result.third_party_environment.version || result.third_party_environment.bin_sha256?.slice(0, 12) || "?"})`);
if (result.mismatches.length) for (const m of result.mismatches) console.log("  MISMATCH:", m);
else if (result.replay) console.log(`  third-party stdout_sha256=${result.replay.stdout_sha256.slice(0, 12)} == evidence · gate=${result.replay.gate_verdict} · exit=${result.replay.exit}`);
process.exit(result.mismatches.length ? 1 : 0);
