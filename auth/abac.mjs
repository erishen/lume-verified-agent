#!/usr/bin/env node
/**
 * abac.mjs — 动态属性策略决策引擎（Attribute-Based Access Control）。
 *
 * 与静态 <permission>:<scope> / 角色矩阵不同，ABAC 按三类**实时属性**组合判定：
 *   subject     : role, agent_id
 *   resource    : sensitivity[]（列敏感度，来自策略的 columns 映射）, data_version, rows
 *   environment : now（时间窗）, task（任务上下文）
 *
 * 规则从 policies/abac.json 加载（运行时可变，无需改代码）；deny-overrides +
 * default-deny：任一匹配规则的 effect=deny 即拒；否则有 allow 即允；无匹配默认拒。
 * 输出 ALLOW:<rule_id> 或 DENY:abac <reason>；exit 0（判定，非执行结果）。
 *
 * 用法: node auth/abac.mjs decide <context.json> [--policy policies/abac.json]
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";

const HERE = dirname(dirname(new URL(import.meta.url).pathname).replace(/^\/+/, "/"));
const argv = process.argv.slice(2);
const arg = (name, def) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : def; };
const cmd = argv[0];

if (cmd !== "decide" || !argv[1]) {
  console.error("usage: node auth/abac.mjs decide <context.json> [--policy policies/abac.json]");
  process.exit(2);
}
const ctx = JSON.parse(readFileSync(argv[1], "utf8"));
const policyFile = arg("--policy", join(HERE, "policies", "abac.json"));
const policy = JSON.parse(readFileSync(policyFile, "utf8"));

const subject = ctx.subject || {}, resource = ctx.resource || {}, environment = ctx.environment || {};
const ctxVals = {
  subject: { role: subject.role, agent_id: subject.agent_id },
  resource: { data_version: resource.data_version, rows: resource.rows },
  environment: { task: environment.task, now: environment.now },
};

// 规则匹配：每个声明的维度都必须满足；window 检查 now ∈ [start,end]；
// sensitivity 要求 context 请求的所有敏感度都 ⊆ 规则允许集合（列级最小权限）。
function matches(rule) {
  for (const dim of ["subject", "resource", "environment"]) {
    const spec = rule[dim];
    if (!spec) continue;
    for (const [k, v] of Object.entries(spec)) {
      if (k === "window") {
        if (!Array.isArray(v) || v.length !== 2) return false;
        const now = Number(environment.now);
        if (!(now >= v[0] && now <= v[1])) return false;
      } else if (k === "sensitivity") {
        const req = Array.isArray(resource.sensitivity) ? resource.sensitivity : [];
        if (!req.length || !req.every(s => v.includes(s))) return false;
      } else {
        const actual = (ctxVals[dim] || {})[k];
        if (!Array.isArray(v) || !v.includes(actual)) return false;
      }
    }
  }
  return true;
}

const hits = (policy.rules || []).filter(matches);
const denied = hits.find(r => r.effect === "deny");
const allowed = hits.find(r => r.effect === "allow");
let decision;
if (denied) decision = `DENY:abac rule '${denied.id}' (explicit deny)`;
else if (allowed) decision = `ALLOW:${allowed.id}`;
else decision = `DENY:abac no matching rule (default=${policy.default_effect || "deny"}: subject=${subject.role} resource.sensitivity=${JSON.stringify(resource.sensitivity)} data_version=${resource.data_version} task=${environment.task} now=${environment.now})`;

console.log(decision);
process.exit(0);
