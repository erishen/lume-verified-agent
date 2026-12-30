#!/usr/bin/env node
/**
 * check-contract-freeze.mjs — pin the contract surface to contracts/BASELINE.json.
 *
 * Only contract files are frozen (schema + invariant definitions + verifiers);
 * demo implementations can evolve without breaking external Agents that depend
 * on the 1.x contract. A hash drift means the baseline must be reviewed and
 * explicitly bumped, never silently updated.
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

const HERE = dirname(dirname(new URL(import.meta.url).pathname).replace(/^\/+/, "/"));
const baselinePath = join(HERE, "contracts", "BASELINE.json");
const baseline = JSON.parse(readFileSync(baselinePath, "utf8"));

let drift = 0;
for (const [rel, expected] of Object.entries(baseline.files)) {
  const actual = createHash("sha256").update(readFileSync(resolve(HERE, rel))).digest("hex");
  if (actual !== expected) {
    console.error(`[FREEZE DRIFT] ${rel}\n  expected: ${expected}\n  actual:   ${actual}`);
    drift += 1;
  }
}
if (drift) {
  console.error(`FREEZE BROKEN — ${drift} contract file(s) drifted from ${baseline.baseline}`);
  process.exit(1);
}
console.log(`FREEZE OK — ${baseline.baseline} (${Object.keys(baseline.files).length} files, ${baseline.compatibility})`);
