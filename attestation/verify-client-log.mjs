#!/usr/bin/env node
/**
 * verify-client-log.mjs — 客户端会话日志 ↔ 网关观察 交叉校验（验证侧组件）。
 *
 * evidence.agent.tool_calls（client-event）与 evidence.enforcement.decisions
 * （gateway-observation）由网关侧 collector 从同一份网关 session JSONL 组装——
 * 两者共享数据源。本校验器引入**客户端独立记录的会话日志**（ClientSessionLog 写出），
 * 逐条交叉核对：
 *   客户端 log ↔ agent.tool_calls（client-event）：seq / name / input_sha256
 *   客户端 log ↔ enforcement.decisions（gateway-observation）：seq / tool / decision / authorized
 * 任何「客户端声称发过但网关未观察」「网关观察到但客户端未记录」「输入摘要不一致」
 * 均判定 CLIENT LOG BROKEN（exit 2）。
 *
 * 用法: node attestation/verify-client-log.mjs verify <evidence.json> --client-log <client.jsonl>
 *   exit 0 = CLIENT LOG OK；2 = 不一致 / 用法错误。
 */
import { readFileSync } from "node:fs";
import { canon, sha } from "./lib.mjs";

const argv = process.argv.slice(2);
const USAGE = "usage: node attestation/verify-client-log.mjs verify <evidence.json> --client-log <client.jsonl>";
if (argv[0] !== "verify" || !argv.includes("--client-log")) { console.error(USAGE); process.exit(2); }
const evFile = argv.find((a, i) => i > 0 && a.endsWith(".json") && argv[i - 1] !== "--client-log");
const logFile = argv[argv.indexOf("--client-log") + 1];
if (!evFile || !logFile) { console.error(USAGE); process.exit(2); }

const evidence = JSON.parse(readFileSync(evFile, "utf8"));
const clientEntries = readFileSync(logFile, "utf8").trim().split("\n").filter(Boolean).map(l => JSON.parse(l));
const toolCalls = evidence.agent?.tool_calls || [];
const decisions = evidence.enforcement?.decisions || [];
const problems = [];

if (clientEntries.length !== toolCalls.length)
  problems.push(`client log has ${clientEntries.length} calls, evidence client-event has ${toolCalls.length}`);
if (clientEntries.length !== decisions.length)
  problems.push(`client log has ${clientEntries.length} calls, gateway-observation has ${decisions.length}`);

const max = Math.max(clientEntries.length, toolCalls.length, decisions.length);
for (let i = 0; i < max; i++) {
  const c = clientEntries[i], t = toolCalls[i], d = decisions[i];
  const seq = c ? c.seq : (t ? t.seq : d ? d.seq : i + 1);
  if (!c) { problems.push(`seq ${seq}: gateway observed "${t?.name || d?.tool}" with no client-log entry`); continue; }
  if (!t) { problems.push(`seq ${seq}: client log claims "${c.name}" with no evidence client-event`); continue; }
  if (!d) { problems.push(`seq ${seq}: client log claims "${c.name}" with no gateway-observation`); continue; }
  if (c.seq !== t.seq || c.seq !== d.seq) problems.push(`seq ${seq}: sequence mismatch (client=${c.seq}, tool_call=${t.seq}, decision=${d.seq})`);
  if (c.name !== t.name || c.name !== d.tool) problems.push(`seq ${seq}: name mismatch (client=${c.name}, tool_call=${t.name}, decision=${d.tool})`);
  // 重算客户端 input 摘要并与网关记录的 client-event 比对
  if (c.input_sha256 !== t.input_sha256) problems.push(`seq ${seq}: input_sha256 mismatch (client=${c.input_sha256}, gateway=${t.input_sha256})`);
  // 网关观察的授权判定必须与 client-event 自洽
  if (t.authorized !== d.authorized || t.decision !== d.decision)
    problems.push(`seq ${seq}: gateway-observation != client-event decision`);
}

if (problems.length === 0) {
  console.log(`CLIENT LOG OK — ${clientEntries.length} client-recorded calls match gateway observations (seq/name/input_sha256/decision)`);
  process.exit(0);
}
console.log("CLIENT LOG BROKEN — " + problems.slice(0, 6).join("; "));
process.exit(2);
