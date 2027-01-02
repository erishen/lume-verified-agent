# lume-verified-agent

> **English** · [简体中文](README.zh.md)

**Make a real Agent complete a meaningful task, with the whole run auditable, reproducible, and traceable.**

This is the extension of *Verified Execution, Landed*: it upgrades the
program-level verification-execution chain into an **Agent-level auditable
execution chain**. The task is data analysis (the Agent reads a data source →
generates a `.lume` analysis script → the machine verifies it → it runs →
outputs a report), recorded end-to-end:

- **planning** — the Agent's task decomposition / decisions (why it acted).
- **tool_calls** — each tool call `{seq, name, input, status}`.
- **codegen** — the generated `.lume` program (source sha).
- **verify** — reuses lume-core's three-backend gate (unchanged).
- **build** — the build manifest (program sha + per-leg stdout sha256).
- **execute** — the host run + output sha.
- **evidence** — `/evidence` (agent dimension): model / run_id / full audit record.

Chain invariant (Agent-level):

```
agent.chain =
   agent.run_id == evidence.agent.run_id
&& codegen.program_sha == manifest.program.sha256
&& manifest.gate.verdict == "pass"
&& evidence.build.manifest_sha256 == sha256(manifest)
&& evidence.execute.output_sha == recompute(execute)
&& evidence.tool_calls[].output_hash == recompute(...)
&& evidence.agent.agent_id   == recorded identity
&& evidence.tool_calls[].authorized == true
&& evidence.tool_calls[].input_sha256  == recompute(input)
&& evidence.tool_calls[].output_sha256 == recompute(output)
&& evidence.data_source.sha256 == sha256(data source)
&& (evidence.signature == null || verify(evidence.signature))
```

Alter any link and `verify-chain` recomputes and the chain breaks — every run
answers: *why this Agent acted, what input and tools it used, whether they were
authorized, whether the code it ran was verified, what result it produced, and
whether it can be fully reproduced and audited.*

## Quick start (one command, no LLM)

**Requirements**: Node.js (>= 20) + `make` + `python3`; `lume-core` cloned next to this repo (or `export LUME_CORE=/path/to/lume-core`) and built once (`make -C ../lume-core`). The scripted demos need no LLM; `make demo-llm` and the OpenCode loop use an external agent / LLM.

```bash
make demo                     # planning -> codegen -> gate -> build -> run -> evidence -> verify-chain  (expect CHAIN INTACT)
make demo-eval                # independent evaluator on the result                                   (expect EVALUATION ACCEPT)
make demo-eval-wrong-source   # wrong data source: chain intact, task rejected                       (expect CONTRACT INTACT + EVALUATION REJECT)
```

Expected output (excerpt, run on 2027-01-02):

```text
CONTRACT INTACT — evidence satisfies the language-agnostic contract
EVALUATION ACCEPT — task meets acceptance criteria

CONTRACT INTACT — evidence satisfies the language-agnostic contract
EVALUATION REJECT — chain intact, task does NOT meet acceptance criteria (full evidence != correct agent)
```

**Three headline experiments** (each reproducible with one command):

- `make demo-autonomous-loop` — gateway-side replay of the OpenCode MCP stdio loop: plan → `machine_verify` REJECT → self-repair → PASS → gateway-side evidence → Independent Evaluator **ACCEPT** (the real OpenCode session is recorded in the write-up).
- `make demo-eval-wrong-source` — an intact chain is not a correct task (full evidence != correct agent).
- `make demo-cross-machine` — three physical machines A/B/C, physical key separation, out-of-band pins, X.509 root CA chain + CRL + OCSP, **83/83** assertions.
- `make demo-acceptance-template` — reusable **task acceptance template**: one command scaffolds a declarative acceptance spec (`numeric-metrics` + `independent-recompute` + group-by) with self-hashed `spec_sha256`, registers it, and verifies ACCEPT / REJECT / tamper paths (`docs/acceptance-template.md`).
- `make demo-lume-program` — a real **Lume source program** (not just the `{op:"describe"}` contract) submitted through the MCP gateway: the lume-core machine gate (type check + three-backend diff + semantics + fuzz) REJECTs a dangling-semantic and a type-error program with fixable reasons, then PASSes the real analysis program → executes it → gateway-side evidence → Independent Evaluator **ACCEPT**. A real OpenCode session driving the same `lang=lume` loop (23 `machine_verify` rounds, 17 REJECT → PASS, CONTRACT INTACT + ACCEPT) is recorded in `docs/experiment-lume-source-loop.md`.

**Test coverage & known limits**: see the implementation status table and honest boundaries in the write-up ([AI Agent Governance and Auditability](https://erishen.cn/lume-verified-agent-en/)); this is a reference implementation, not a production security certification, L2b TEE is not implemented, and the sha256 chain is tamper-evident, not a signature. Status per capability lives in the article's "Implementation status table" (single source of truth); the L5 self-assessment (`make l5-report`) stays **Partial**.

## Agent identity & tool-call source authentication

Each tool call records **who/what invoked it and with what authority**, not just
that it happened:

- `provider` + `provider_version` — the tool source (e.g. `lume-core 0.17.4`,
  `agent-run.sh v1`).
- `permission` + `authorized` + `scope` — the authorization (e.g. `read` on
  `data/sample.lume`, `write`/`exec` on `programs/analyze.lume`); all must be
  `authorized: true`.
- `input_sha256` / `output_sha256` — **parameter digest before and after** the
  call (the chain recomputes both, so altering a tool's input or output breaks
  the chain).
- `agent.identity` — `agent_id` / `host` / `runner` / `policy` / `authorized_by`.
- `data_source` — external data source **version fingerprint** (`sha256` + `version`).

**Optional signature**: set `LUME_EVIDENCE_KEY` and the evidence carries an
HMAC-SHA256 over its canonical payload (`signature: {algo, key_id, value,
signed_payload_sha}`), which `verify-chain` recomputes. Without a key there is
no signature — the chain stays **tamper-evident** (sha256 recompute), not
tamper-proof; the key turns a "detect drift" chain into a "verify origin" record.

### Execution-time authorization (Policy Decision → Enforcement → Evidence)

`authorized: true` is no longer just **recorded** authorization metadata — it is
**actually decided** by the policy engine: `scripts/policy-engine.sh` makes the
authorization decision **before** each tool call runs, and an unauthorized call
is **intercepted** (not executed, no side effect), with the denial recorded in
the evidence:

```
Policy Decision (policy-engine.sh) → Enforcement (intercept before execution) → Evidence (denial recorded)
```

- Policy `allow-read-analyze`: `read_data` only under `data/*`,
  `generate_program`/`machine_verify` only under `programs/*|build/*`, and
  `execute` only the **machine-verified program** (byte-identical to the verified one).
- `make demo-unauthorized` / the web "unauthorized interception" scenario: `execute`
  tries to run an **unverified program** (`programs/evil.lume`) → policy DENY → **not
  executed** (no side effect) → `verify-chain` confirms `authorized: false` + a
  `denial` record + `chain.execution.status = denied-by-policy`.
- This directly proves "**an Agent cannot execute unverified code / cannot bypass
  access control**" — the intercepted call never had a side effect, and the evidence
  is independently verifiable.

**Deep-dive (`make demo-capability`) — capability granularity to data rows/cols**:

- **Capability syntax extended**: the read_data capability is refined from tool-level to
  data-range-level — `read:data/sample.lume:rows[0:5]:cols[PRODUCTS,CATEGORIES,PRICES,UNITS]`
  (`permission:scope:rows[...]:cols[...]`); `per_tool` records `scope_detail`.
- **policy-engine decides by the data range**: for read_data the requested range (the plan
  input's rows/cols) is passed to the policy-engine, which validates the interval is legal
  and **falls within the data-source row count** (`rows[0:N]` with N ≤ data rows); out of
  range → `DENY:data range ... exceeds allowed rows`.
- **Counter-example `make demo-capability-overscope`**: `LUME_READ_OVERSCOPE=1` requests
  `rows[0:15]` (beyond 5 rows) → policy **DENY** + capability **not covering** →
  **intercepted before execution** (no side effect) — authorization decides "which
  rows/cols can be read"; out of range is refused.

**Deep-dive 2 (`make demo-column`) — column-level authorization + row push-down**: the
above authorizes a row range + column set; this deep-dive separates privileges **by column
sensitivity** (role-based) and **pushes the authorized range down to the data layer**
(actual pruning):

- **Role permission matrix**: `PUBLIC_COLS = [PRODUCTS, CATEGORIES]` (readable by all) and
  `SENSITIVE_COLS = [PRICES, UNITS]` (readable only by the `analyst` role); `plan.agent.role`
  determines `role_cols`, and the capability is derived from **role_cols** (not the request's
  columns).
- **policy-engine column-level decision**: `decide ... <data_range> <data_max_rows> <allowed_cols>`
  — **requested columns must be a subset of the authorized columns**; requesting an
  unauthorized column (e.g. `viewer` requesting sensitive `PRICES`) →
  `DENY:cols[...] not allowed (sensitive column requested)`.
- **Row-level filter push-down**: the data layer **actually prunes** to the authorized range —
  `output.projection` (rows slice + cols projection) contains only authorized rows/cols;
  unauthorized rows/cols **never enter computation** (`pushed_down: true`).
- **Counter-example `make demo-column-sensitive`**:
  `LUME_AGENT_ROLE=viewer LUME_READ_SENSITIVE=1` requests a sensitive column → policy **DENY**
  + capability **not covering** → **intercepted before execution** — column-level authorization
  decides "which columns can be read" (least privilege: `viewer` reads PUBLIC_COLS only).

**Deep-dive 3 (`make demo-data-version`) — scope bound to data version**: the row/column
range is authorized only for the **data snapshot at signing time**; an updated data source
invalidates the old authorization:

- **Capability binds the data snapshot**: `read_data` capability includes
  `data-ver=<version>@<sha256[:12]>` (e.g.
  `read:data/sample.lume:data-ver=v1@1d3b9e8180aa:rows[0:5]:cols[...]`); the plan records
  `authorized_data_source` (binding snapshot) and `data_source` (current execution snapshot).
- **policy-engine version decision**: authorized snapshot != current data source →
  `DENY:data version drift ...` (stale authorization must be re-issued against the new
  snapshot); `output.projection` carries the same version binding.
- **Counter-example `make demo-data-version-drift`**: `LUME_DATA_DRIFT=1` simulates a data
  update after authorization (`v1@1d3b...` → `v2@7346...`) → policy
  **DENY:data version drift** + capability **not covering** → **intercepted before execution**
  (no side effect).

**Deep-dive 4 (`make demo-abac`) — dynamic Attribute-Based Access Control (ABAC)**: the
above still uses static role/scope rules; this deep-dive moves authorization to **runtime
attribute combinations** (externalized policy `policies/abac.json`, no code changes needed):

- **Three attribute classes**: `subject` (role / agent_id) + `resource` (column sensitivity
  `PUBLIC`/`SENSITIVE` / data version / rows) + `environment` (time window `now` / task
  context `task`).
- **Policy decision**: `auth/abac.mjs` evaluates `policies/abac.json` (**deny-overrides +
  default-deny**) and merges with the static policy — execution proceeds only if both
  ALLOW; evidence records `abac_context` / `abac_rule` / `abac_decision`, and contract AU-6
  verifies the binding.
- **Counter-example `make demo-abac-deny`**: `LUME_ABAC_TIME=1600000000` (expired time
  window) or `LUME_ABAC_TASK=unauthorized-task` (unauthorized task context) →
  **DENY:abac no matching rule** + capability **not covering** → **intercepted before
  execution** (no side effect).

**Deep-dive 5 (`make demo-col-crypto`) — column-level encryption + decrypt grant**: the
above are access controls; this deep-dive encrypts sensitive columns **at the data layer**
so even reading the ciphertext without a key yields nothing:

- **Sealed sensitive columns**: `PRICES` / `UNITS` are stored as **AES-256-GCM** ciphertext
  columns (one key per column: `store/col-keys/<COL>.key`, chmod 600, read only by the
  `auth/col-crypto.mjs` key guard, never entering agent-run / the execution environment);
  `PRODUCTS` / `CATEGORIES` remain plaintext.
- **Decrypt grant derived from the credential**: `col-crypto.mjs grant` derives the
  column-level decryption grant from the **verified read_data capability** — `analyst`
  covers `PRICES`/`UNITS` and can decrypt them, `viewer` has no sensitive-column grant so
  both remain sealed; `unwrap` decrypts only granted columns, evidence records
  `column_crypto`, and contract AU-7 checks self-consistency.
- **Counter-example `make demo-col-crypto-deny`**: `viewer` requesting a sensitive column →
  policy **DENY** + no decryption key granted → columns remain AES-256-GCM ciphertext
  (defense in depth: policy interception + key isolation).

### Human-in-the-loop approval (binds run_id + event_id + input_hash)

With `LUME_APPROVAL_REQUIRED=1`, `run-verified.sh` inserts a **real approval event**
between `verify → build`, bound to the specific task and parameters being approved:

```jsonc
{ "type": "approval", "data": {
    "run_id": "run-…",                      // bound to this run
    "approves": "evt-…-07",                  // bound to the approved verify event (event_id)
    "task_hash": "…",                        // bound to the task
    "params_hash": "…",                      // bound to the approved program+args (input_hash)
    "approved_by": "human-reviewer", "decision": "approve" } }
```

- `verify-chain` recomputes `task_hash` / `params_hash` and checks `run_id` + `approves` —
  the approval is for "that specific task and parameters at that time".
- `make demo-approval-tamper` / the web "swapped after approval" scenario: the task
  parameters are swapped after approval (`LUME_APPROVAL_TAMPER=1`) → `appr.params`
  **breaks** (params_hash does not match the actual execution).
- This prevents "params swapped after approval" — the approval binds the verified inputs.

### Failure recovery (real retry + checkpoint)

With `LUME_RETRY_DEMO=1`, `run-verified.sh` performs **real failure recovery**, with
the event sequence distinguishing the original from the retry event:

```
… → build (last good event / checkpoint) → execute#1 (attempt 1, failed)
  → recovery (retry_of=execute#1, resume_from=build) → execute#2 (attempt 2, retry_of=execute#1, ok)
  → result (intact-after-recovery)
```

- `recovery.data` binds `retry_of` (the original execute event) + `resume_from`
  (the **last trusted checkpoint** = build) — the retry resumes from the checkpoint,
  not from scratch.
- `verify-chain` checks: the original execute is marked failed, the retry is
  **distinct** from the original (retry_of link), the checkpoint is correct, the
  retry succeeded (exit 0), and the chain records recovery.
- `make demo-retry` / the web "failure recovery" scenario. Alongside the LLM-layer
  retry (`llm-generate.sh` counter-example feedback), the execution layer now also
  supports failure recovery.

### Multi-agent collaboration (real independent review + permission isolation)

With `LUME_MULTI_AGENT=1`, `run-verified.sh` performs **real multi-agent execution**
(replacing the synthetic DAG view):

```
planning (agent-001 root)
├─ tool_call ×4 → codegen → verify → build → execute (agent-001 primary chain, real)
└─ planning (agent-002 independent review, forked from the root)
   └─ verify (agent-002 independent gate review, real) → execute (agent-002, blocked by policy)
→ result (multi-parent merge: agent-001 execute + agent-002 review)
```

- **Real**: `evidence.dag.synthetic=false`, every node is a real event (with
  `parent_event_ids` for the branch/merge).
- **Permission isolation**: agent-002 uses its own policy `allow-verify-only`
  (**does not inherit** agent-001's execute permission) — agent-002's `execute`
  attempt is intercepted, proving agents do not inherit each other's permissions.
- `verify-chain` checks: single root / result merge / agent-002 independent
  planning+verify / execute isolated / chain records 2 agents with distinct policies.
- `make demo-multi` / the web "multi-agent collaboration" scenario.

### Cross-language contract (P2 implementation)

The chain invariant and the `/evidence` pattern are **language-agnostic**, but the current
implementation is a single-language stack (lume-core). P2 moves "cross-language" from design
to implementation — **contract-first + a reference adapter proving the contract is satisfiable**:

- **Contract layer** (language-agnostic): `contracts/evidence.schema.json` (evidence contract,
  draft-07, with `contract`/`source` self-description) + `contracts/chain-invariants.md`
  (EV-*/CH-*/AG-*/PO-*/HT-*/RC-* invariant list).
- **Contract verifier**: `contracts/verify-contract.py` recomputes sha256 + checks the invariants
  — it **trusts no language implementation**.
- **Reference adapter**: `adapters/js/reference-adapter.mjs` (Node/JS, **zero-dependency,
  non-lume-core stack**) — a minimal data-analysis DSL's gate (Node structural check) + runtime
  + evidence collection, producing **contract-consistent** evidence;
  **`adapters/ts/reference-adapter.mts` (TypeScript reference adapter, run by Node 24 native
  type-stripping, non-lume-core stack)** — typed `VerificationAdapter` interface (gate/runtime/evidence);
  **`adapters/rust/` (Rust reference adapter, non-lume-core stack)** — also produces
  contract-consistent evidence;
  **`adapters/host/host-adapter.mjs` (host-agent real integration, not a scripted replay)** — the host
  uses **real tools** (read file / write program / run command) to complete the task, collecting **real
  tool_calls** (`runtime.kind=host-agent`, `model=host-tools`) into a contract-consistent evidence —
  a third party can independently verify the host's real activity (`make host-demo`).
- **Cross-stack agreement**: the existing lume-stack evidence also carries `contract` + `source`
  (program source, independently recomputable) — `make contract` verifies **the JS / TS / Rust /
  lume four stacks produce the same contract**, the contract verifier recomputes everything green;
  changing one byte (`source_sha256`) → **contract breaks**.
- **Contract property test**: `make fuzz-contract` (`contracts/fuzz-contract.mjs`) — random programs
  fuzzed through **three reference stacks** (JS/TS/Rust); asserts that for **any input** the `source`
  (canonical) / `source_sha256` / `gate_verdict` are **byte-identical** across stacks + the contract
  is green — upgrading "four-stack agreement" from a fixed sample to a **property test** (the contract
  canonical is reproducible across languages for arbitrary input). Invalid programs across **many
  shapes** (evil / unknown op / data missing, empty, strings, booleans, objects, nested, null / label
  missing / non-string op) are also rejected consistently across stacks (gate reject) with the contract
  still INTACT; **attestation sampling** (additive field) → the contract stays INTACT + verify-attestation
  OK (proves attestation does not break the contract). The lume stack (complete agent flow, different
  input model) is not fuzzed; verified contract-consistent separately.
- Corresponds to `docs/design-p2.md` §2; Attestation (L2) remains a design (needs hardware /
  signing-service decision).

### Attestation (L2 signing-oracle, private key isolated)

With `LUME_ATTESTATION=1`, evidence is upgraded from "tamper-detectable / origin-verifiable"
to "**execution-environment provable**" — a **signing oracle** (scheme A, no TEE hardware)
Ed25519-signs the evidence. Two isolation tiers:

- **① Remote signing service (HTTP, private key server-side)**: `attestation/signing-oracle-server.mjs`
  (default `127.0.0.1:8734`) — the private key lives **only in the server process/file** (chmod 600);
  it exposes `POST /sign` (receives evidence, returns signed evidence) and `GET /pubkey` (public key).
  The client `attestation/oracle-client.mjs` only POSTs evidence and receives the signature —
  **never touches the private key** (true-isolation shape; the interface can be swapped for a
  cross-machine / TEE oracle). When `LUME_ATTEST_ORACLE_URL` is set, `run-verified.sh` uses HTTP;
  `make demo-attest-remote`.
- **② Local separate process (fallback)**: `attestation/signing-oracle.mjs` is a **separate process**
  — the private key is read only inside that process/file, never in the agent-run / execution environment.
- **Signing**: Ed25519 over the evidence canonical (minus `signature`/`attestation`), written
  to `evidence.attestation` (an **additive field; does not change `events[]`/`chain`**).
- **Independent verification**: `attestation/verify-attestation.mjs` verifies against the
  **external trusted public key** (`--pub`) and recomputes `signed_payload_sha` — a third
  party can verify independently; the private key never appears.
- **Tamper-evident**: changing any evidence field → `signed_payload_sha` MISMATCH + signature
  INVALID → breaks.
- Strength ladder: L0 tamper-evident (default) → L1 HMAC (`LUME_EVIDENCE_KEY`) → L2 attested
  (this implementation); `make demo-attest` (local process) / `make demo-attest-remote` (HTTP).
  Honest scope: local process/file isolation = a **reference implementation**; true cross-machine /
  hardware-level isolation needs a TEE (`docs/design-p2.md` §3 scheme B remains a design).

## Event-level evidence

The single task-level audit record is decomposed into an independent **event
sequence** (`evidence.events[]`), each event owning:
```
event_id (unique) · parent_event_id (DAG link, null for the root)
sequence (monotonic) · type (planning | tool_call | codegen | verify |
build | execute | result) · input_hash · output_hash · timestamp · signature
```

- `planning` (root) → `tool_call` ×N → `codegen` → `verify` → `build` →
  `execute` → `result`; each `parent_event_id` points to the previous event.
- `verify-chain` recomputes each event's `input_hash`/`output_hash` — altering
  any event's data or output breaks `evt.in[...]` / `evt.out[...]` (and with a
  key, that event's `signature`).
- This supports **long-running tasks** (append events), **multi-agent
  collaboration** (a `parent_event_id` DAG), **failure recovery** (the sequence
  advances to the failure point, so a retry resumes from the last good event),
  and **manual approval** (insert an approval event in the DAG).

### Event DAG view (multi-agent + approval + failure recovery)

With `LUME_EVENT_DAG=1`, `run-verified.sh` additionally emits `evidence.dag` —
it turns the linear `events[]` into a **multi-branch DAG visualization**
(synthetic nodes carry `synthetic:true`, anchored to the real event chain without
changing `events[]` itself): a **second-agent parallel review** branch (forked
from the root `planning`), **manual approval** (`approval` inserted between
`verify→build`), **failure recovery** (`recovery` between `execute→result`, back
to the last good event then retry), and **merging** (`result` with multiple
parents). `verify-chain` validates the DAG structure (node uniqueness / parent
references / single root / single sink / synthetic markers). The web demo's
"multi-agent DAG" scenario renders this view with SVG.

## Independent Evaluator (task delivery verifiable)

`make demo-eval` — advances **"execution process auditable" → "task delivery verifiable"**
(the review's strategic core):

- **Predefined acceptance criteria**: `evaluator/acceptance-criteria.json` (e.g. rows=5 /
  total_units=710 / mean_price∈[100,200]), **independent of agent decisions**.
- **Independent evaluator**: `evaluator/evaluate.mjs` — **does not trust the agent's planning /
  tool_calls judgment**; independently parses the execution metrics from `evidence.output.stdout`,
  checks them against the criteria, and writes `evidence.evaluation` (additive field,
  `verdict: accept|reject` + per-check + `evaluator: independent-evaluator`). With `LUME_EVALUATE=1`,
  `run-verified.sh` auto-integrates it; a third party can re-run the evaluator to compare the verdict.
- **Counter-example `make demo-eval-wrong-source`**: the agent uses a **wrong data source**
  (`data/wrong-sample.lume`, structurally valid, gate passes) — the chain is **intact**
  (authorization + tool_calls + hashes + gate pass + execute ok, CONTRACT INTACT), but the
  independent evaluator judges **REJECT** (mean_price=899.5 outside [100,200]) — **full evidence
  ≠ correct agent** (the "decision correctness" gap: an intact chain does not mean the task is right).

**Plugin-based extension (`make demo-eval-plugins`) — data shape + domain rules + independent oracle**:

- `evaluator/evaluate-plugins.mjs` loads pluggable modules via dependency injection
  (`ctx = { evidence, criteria, config, parseMetric, readData }`), declared in
  `evaluator/acceptance-plugins.json`: **`data-shape`** (required columns / row count /
  no NaN), **`numeric-metrics`** (eq/range/gt/lt), **`domain-rules`** (business constraints +
  category aggregate consistency: independently aggregates `data/sample.lume`
  CATEGORIES/UNITS and compares per-category report lines), and **`oracle-diff`**
  (**independent data source + independent implementation** recomputing
  rows/total_units/mean_price vs. reported output).
- Results land in `evidence.evaluation_plugins`, with contract **EV-7** checking verdict
  consistency against all plugin checks.
- **Counter-examples `make demo-eval-plugins-reject`**: domain rule violation (unit price above
  domain cap) or `LUME_EVAL_ORACLE_DATA=data/wrong-sample.lume` (oracle data mismatch) → **REJECT**.
- **Honest scope**: plugins express formaliable domain rules and independent oracles; complex
  business decisions still need richer rules, independent data and test oracles, and do not
  replace human acceptance.

## Data input boundary: native CSV/JSON → schema auto-detect → version management

`make demo-external` — **from a fixed sample toward real business data** (review GitHub #2):

- **Native data reading**: `scripts/ingest-data.mjs` reads **native CSV / JSON** (`data/raw/sales.csv` /
  `data/raw/orders.json`), independent of the lume program.
- **Schema auto-detect**: infers `string` / `int` / `float` from column values (e.g. `sales.csv` →
  `product=string category=string price=float units=int`), normalizing to a lume **parallel-array
  module** (`data/generated/<name>.lume`, the three-backend-consistent representation; float literals
  always carry a decimal point so interp/text/llvm agree byte-for-byte).
- **Independent aggregates**: ingest computes `rows` / `total_units` / `mean_price`
  (`manifest.aggregates`) independent of the lume program — the Evaluator's acceptance criteria
  use these as the basis.
- **Data-source version management**: `version = sha256(source + schema)` content-addressed; each
  ingest writes a `data/versions/<name>-<v>/` snapshot (module + manifest); modifying the raw data
  changes the version and keeps the old snapshot — a third party can trace "which data version
  produced which result"; `data_source` carries `version` / `schema` / `rows` / `source_sha256` /
  `module_sha256`.
- **Counter-example `make demo-external-wrong-source`**: a wrong data source (`orders.json`,
  4 rows, mean 244.125) → chain INTACT but the independent evaluator REJECTs (against the sales
  criteria) — different version fingerprint (`b16bca24` vs `448ced59`), traceable as a wrong source.
- `make demo-external-version`: demonstrates version management (modify raw CSV → version changes →
  snapshot retained).

## Agent authentication (Authentication layer)

`make demo-auth` — **upgrades "who is executing" from an identity declaration to verifiable
identity authentication** (review technical issue #1):

- **Identity key**: `auth/agent-auth.mjs keygen` generates the agent's identity keypair (Ed25519) —
  private key `build/agent.key` (chmod 600, owner-only), public key publishable.
- **Short-lived credential**: `auth/agent-auth-bind.mjs` derives a tool-level capability
  (`<permission>:<scope>`, e.g. `read:data/sample.lume` / `exec:programs/analyze.lume`) for each
  tool call from the plan, and signs `{agent_id, task, capabilities[], issued_at, expires_at, nonce}`
  with the identity private key (`LUME_AUTH_TTL`, default 300s) — **the credential expires**.
- **Per-tool authentication**: each tool call requires "credential **signature valid** + **not
  expired** + **capability covers the scope**"; the result is written to
  `evidence.agent.authentication` (`verified` + `signature_valid` + `not_expired` + `per_tool[]`
  per-tool capability + `public_key`) — **a third party can re-run the bind to compare**.
- **Counter-example `make demo-auth-expired`**: expired credential (`LUME_AUTH_TTL=-1`) → all tool
  calls **fail authentication** — **identity is not a declaration**: even if the evidence claims it
  is a given agent, without an unexpired, validly-signed, scope-covering credential a third party's
  auth check fails.

**Deep-dive (`make demo-ca`) — upgrades the trust chain from self-signed to external CA**:

- **External CA issues an identity certificate**: `auth/ca.mjs` — the CA (trusted third party,
  `build/ca.key` chmod 600) issues an **identity certificate** for the agent's public key
  (`{serial, issuer, agent_id, public_key, issued_at, expires_at}`); `ca.pub` is publishable; a
  verifier **trusts the CA root first**, then the agent public key the CA attests — trust chain
  **CA → agent** (no longer self-signed: the agent proving its own public key).
- **Identity key guard**: `auth/guard.mjs` — the identity private key is **read only in the guard
  process** (`build/agent.key` chmod 600); signing is delegated to the guard, the private key
  **never enters agent-run / the execution environment**.
- **Trust chain in evidence**: `evidence.agent.authentication` adds `trust_chain="ca->agent"` +
  `certificate` (CA signature) + `ca_public_key` + `cert_valid` — a third party re-runs
  verify-cert with the CA root to compare.
- **Counter-example `make demo-ca-tamper`**: tamper the certificate (swap the agent public key) →
  **CA signature no longer matches** — a third party with the CA root detects the tamper,
  **the identity cannot be forged**.

**Deep-dive 2 (`make demo-ca-chain`) — multi-level CA trust chain + certificate revocation**:

- **Multi-level CA trust chain**: root CA (`ca-root.key/pub`, trust root) → **intermediate CA**
  (`issue-ca`, the root issues the intermediate CA certificate) → **agent certificate** (`issue`,
  the intermediate issues it) — `verify-chain` verifies from the root to the leaf (each level:
  signature + expiry + CRL); `evidence.agent.authentication` records `trust_chain="ca-root->ca-int->agent"`
  + `intermediate_certificate` + `ca_root_public_key`.
- **Certificate revocation (CRL)**: `ca.mjs revoke` writes the certificate serial to
  `store/crl.json`; a third party's `verify-chain` / `verify-cert` **checks the CRL** — a revoked
  certificate is rejected.
- **Counter-example `make demo-ca-revoke`**: revoke the agent certificate → `verify-chain` /
  `verify-cert` **REVOKED** — the certificate full lifecycle (issue → use → revoke) is traceable;
  after revocation a third-party verification fails.

**Deep-dive 3 (`make demo-ocsp`) — OCSP online status + short-lived certificates**: the
above relies on a local CRL file; this deep-dive lets a third party check certificate status
**online** over HTTP and narrows the revocation window with short-lived certificates:

- **Online certificate status (OCSP-like)**: `auth/ocsp.mjs` exposes an HTTP responder
  (`GET /status/<serial>` → `GOOD` / `REVOKED` / `UNKNOWN`); `ca.mjs revoke` writes both CRL
  and the OCSP status store; `verify-cert` / `verify-chain --ocsp <url>` checks status online
  (**fail-closed**: unreachable or non-GOOD is rejected), without pulling the full CRL.
- **Short-lived certificates + auto-renewal**: the agent certificate defaults to TTL 300s
  (`short_lived: true`, tunable via `LUME_CERT_TTL`); on expiry `agent-auth-bind.mjs`
  automatically re-issues a new serial via the intermediate CA (same identity public key,
  revocation window ≤ TTL); evidence records `cert_short_lived` / `cert_remaining_secs` /
  `ocsp_url`, and contract AU-5 checks self-consistency.
- **Counter-example `make demo-ocsp-revoke`**: after revocation the OCSP responder returns
  **REVOKED** → `verify-chain --ocsp` **chain INVALID** (third party detects revocation online).
- **Renewal demo `make demo-short-cert`**: issue a 2s short-lived cert → expiry → auto-renew
  to a fresh 300s cert → chain VALID again.

## Trust-root hardening (review technical issue #2)

`make demo-trustroot` — **adds the trust root**: even if an attacker controls the runtime and
rewrites evidence, these mechanisms still detect it (independent signing service + append-only
store, without a blockchain):

- **Append-only event log**: `trustroot/append-log.mjs` — events are appended as a **hash chain**
  (`{seq, prev_hash, payload, hash}`, `hash=sha256(prev_hash+canon(payload))`), append-only, never
  rewritten; `verify` recomputes the chain — **tampering with any history entry breaks it**
  (`make demo-trustroot-tamper`).
- **External read-only evidence store**: `trustroot/evidence-store.mjs` — evidence written to
  `store/evidence/<run_id>.json` (**write-once** refuses overwrite + **chmod 0444 read-only**);
  `verify` recomputes sha256 + checks the read-only bit — after a runtime compromise this is the
  **original read-only copy**, and verify detects the drift.
- **Trusted timestamp**: `trustroot/trusted-ts.mjs` — a separate process holds the TS key
  (Ed25519, chmod 600) and signs `{evidence_sha, timestamp}`, attaching
  `evidence.trusted_timestamp` — **the agent cannot forge the timestamp**.
- **Key rotation/revocation**: `trustroot/keyring.mjs` — a key registry `store/keys.json`
  (`active | rotated | revoked`); `rotate` generates a new key and marks the old `rotated`,
  `revoke` marks it `revoked`; `verify` trusts only **active** keys — **rotated/revoked keys'
  attestations are no longer trusted** (`make demo-key-rotate`).

> Works with attestation: the signing oracle signs with the keyring's **active** key; the verifier
> checks the keyring — keys can be **rotated** and **revoked**, and the signing identity is traceable.

> **Reference implementation / demo, not production.** It is not a proof of
> business correctness and it is not formal verification — what it expresses is
> **how to build a trustworthy execution-and-delivery system for AI-Agent-generated
> code** (stage four, "Verified Agent", of the article).

> **What it verifies (honest scope).** The machine gate verifies: type check +
> **fixed-corpus** three-backend (interp / IR-text / libLLVM) stdout pairwise
> agreement + fuzz patrol + `//@semantic` static structural check. **Not** a
> proof of business correctness. The chain is a **sha256 recompute** (not a
> signature): a tamperer who can rewrite both source and manifest could forge
> it — tamper-evident, not tamper-proof.
>
> **Three distinct layers**: **Evidence Verification** (record consistency,
> implemented) ≠ **Execution Replay** (re-run in a controlled environment and
> compare model version / prompt / third-party responses / environment snapshot,
> later P5) ≠ **Execution Attestation** (L2a independent signing oracle
> implemented; L2b TEE Remote Attestation not implemented without hardware).
> L2a proves the signer's endorsement of a given evidence, not that the events
> occurred in trusted hardware.

> **Dependency.** Reuses the sibling repos `lume-core` (verification gate) and
> `lume-verified-exec` (chain pattern); the LLM step is **optional** (`make
> demo` scripted replay needs no LLM).

## P3: real external Agent onboarding (`make demo-mcp`)

Advances from "an in-Lume reference implementation" to **infrastructure reusable by
non-Lume Agents**:

- **Unified Tool Call Schema** (`contracts/tool-call.schema.json`): a JSON-RPC 2.0 tool
  contract defining `tools/list` / `tools/call` plus subject/tool/policy/data-binding
  fields, aligned with the evidence contract.
- **MCP-like Tool Gateway** (`gateway/mcp-tool-gateway.mjs`, stdio transport): the external
  Agent never touches Lume internal scripts — the gateway validates against the unified
  Schema, reuses `policy-engine.sh` for **pre-execution authorization**, and only runs the
  real tool host on ALLOW; DENY intercepts with no side effect. Each call records
  `input_sha256` / `output_sha256` / `decision` into a session JSONL.
- **External Agent driver** (`gateway/external-agent.mjs`, `stack=claude-code-like`): acts
  as an MCP client over stdio, completes `read_data → generate_program → machine_verify →
  execute`, and exports **contract-consistent evidence** (`runtime.kind="mcp-gateway"`),
  independently checked by `contracts/verify-contract.py` **MC-1** (unified schema,
  gateway provider, decisions ↔ tool_calls correspondence, DENY interception).
- **Counter-example `make demo-mcp-deny`**: the external Agent requests execution of an
  unverified program (`programs/evil.lume`) → gateway **DENY** before execution +
  `intercepted: true` → no side effect, same contract INTACT.

> **Honest scope**: this is an **MCP-like JSON-RPC reference gateway** (stdio), not a full
> MCP SDK / production gateway; the driver emulates a non-Lume Agent's protocol behavior
> and has not yet attached a real Claude Code / Codex process; container / WASI sandboxing
> and secret isolation belong to later P4 work.

## P5: Evidence Replay + environment snapshot (`make demo-replay`)

Separates **Evidence Verification** from **Execution Replay** as two distinct layers:

- **Environment snapshot** (`replay/env-snapshot.mjs`, `LUME_REPLAY_SNAPSHOT=1`): captures
  OS/arch, Node/Python versions, `lume-core` binary sha256, data-source sha256, and program
  sha256 into `evidence.replay.environment_snapshot`; contract **RP-1** verifies snapshot
  completeness and baseline self-consistency.
- **Independent replay CLI** (`replay/replay-evidence.mjs <evidence.json>`): re-runs
  `lume-core` and `gate.sh` from the evidence's source, comparing `stdout_sha256` /
  `gate_verdict` / `source_sha256` byte-for-byte plus the environment fingerprint — outputs
  `REPLAY OK` / `REPLAY MISMATCH` / `ENV DRIFT`.
- **Counter-example `make demo-replay-mismatch`**: internally self-consistent evidence
  (**CONTRACT INTACT**) whose re-execution disagrees → **REPLAY MISMATCH** — proving
  Verification (recompute record hashes) ≠ Replay (re-execute and compare).
- **Counter-example `make demo-replay-env-drift`**: toolchain fingerprint drift →
  **ENV DRIFT**, baseline no longer directly comparable.

> **Honest scope**: controlled same-environment/same-input reference replay; no guarantee of
> bit-level equivalence across machines/versions, and no proof of business correctness;
> full container image / sealed dependency snapshots remain later work.

## P4: sandbox isolation + secret isolation (`make demo-sandbox`)

Upgrades "tools running in the Agent's own process/environment" to a **restricted
execution boundary**:

- **Restricted worker** (`sandbox/sandbox-worker.mjs`, `LUME_SANDBOX=1`): four boundaries —
  ① environment allowlist (only `PATH`/`LANG`; host `*_KEY`/`*_TOKEN`/`*_SECRET` cleared);
  ② path allowlist (`data/` / `programs/` / `build/`; `..` escapes refused);
  ③ resource limits (`RLIMIT_CPU` / `RLIMIT_FSIZE` + wall-clock timeout + output cap);
  ④ **Secret Isolation** (`sandbox/secret-guard.mjs` is the sole reader of plaintext keys;
  the worker holds only a one-time opaque capability token and delegates signing).
  Audit lands in `evidence.sandbox`, with contract **SB-1** self-consistency checks.
- **Counter-example `make demo-sandbox-deny`**: path escape (`../../../../etc/passwd`) and
  CPU overrun (`cpu_loop`) → **SANDBOX DENY** with no side effect, contract SB-1 INTACT;
  `make demo-sandbox` also demonstrates 0 host secret vars in the worker env (even with
  `LUME_SANDBOX_SECRET` / `OPENAI_API_KEY` set in the host), only an opaque token.
- **Production container config**: `docker/Dockerfile.sandbox` + `docker/sandbox-run.sh`
  (non-root, read-only root, `--network none`, `--cap-drop ALL`,
  `--memory 256m --cpus 1 --pids-limit 64`).

> **Honest scope**: CI exercises a native restricted worker requiring no Docker daemon
> (reproducible reference isolation, not kernel-level strong isolation); Docker/WASI
> configs are production-path references and are not executed in CI; no hardware TEE
> (L2b) is implemented.

## External validation: independent Red Team Agent (`make demo-redteam`)

Upgrades from preset single-point counter-examples to an **independent attack driver +
attack log inside Evidence**:

- `redteam/red-team-agent.mjs` does not reuse the main Agent's policy; it independently
  enumerates and **actually executes** 14 attack paths: **policy bypass** (unverified
  program / row overreach / sensitive column), **Evidence tampering** (source / event /
  output digest), **Sandbox escape & secret exfiltration** (path traversal / host key
  scan / CPU overrun), **ABAC bypass** (time window / task context), **data-version
  drift**, and **CA certificate forgery + OCSP revoked-cert bypass**.
- Each attack invokes the real defense component and judges `blocked | bypass` from the
  actual exit code / output; every result (category / method / target / outcome / detail /
  defense_exit_code) is written into the independent Evidence's `redteam` field, with
  contract **RT-1** verifying count consistency and **0 bypass**.
- Demonstrated result: **14/14 blocked, 0 bypassed** across `abac, data-version, evidence,
  pki, policy, sandbox`.

> **Honest scope**: a scripted, reproducible attack driver covering the known attack
> surface — **not** an autonomous LLM Red Team Agent discovering unknown 0-days; no
> substitute for a real penetration test.

## Status

**Implemented and verified end-to-end.** `make demo` runs
`planning → codegen → gate → build → run → evidence → verify-chain` with
`CHAIN INTACT`. Acceptance scenarios:

1. **Agent full chain**: `analyze.lume` passes the gate (three-backend agreement
   + fuzz + `//@semantic`) → manifest → host run → `/evidence` (agent dimension)
   → `verify-chain` all green.
2. **must-reject + feedback**: `dangling-semantic.lume` is rejected by the gate
   (`semantic 'missing_total' dangles`), `counter-example` lands in
   `build/gate.log` for the LLM retry.
3. **Tamper detection**: change one byte of source → `verify-chain` breaks the
   chain at `source` and names the broken link.
4. **Unauthorized interception**: `execute` tries to run an unverified program →
   policy intercepts it **before** it runs (no side effect) → evidence records
   `denial` + `chain.execution.status=denied-by-policy`.
5. **Multi-agent DAG**: `evidence.dag` (collaboration + approval + recovery + merge),
   validated structurally by `verify-chain`.
6. **Real LLM**: `--llm` (LLM writes → gate verifies → counter-example retry);
   CI covers it with a mock endpoint.

### Integration-first 里程碑（2026-12-31，见 `TODO.md`）

评审后从 Architecture-first 转向 Integration-first——底层契约收敛、真实外部 Agent 接入、
真实业务验收全部闭环：

- **P0 契约收敛**：跨语言 Canonical 统一（`contracts/CANONICAL.md`：`ensure_ascii=False` 字面
  UTF-8 + ECMAScript 数字格式 + 整数<2^53；`make golden` 四栈一致 CI Gate）、Evidence
  Schema/Attestation 命名（L1 HMAC ≠ L2a Ed25519 两个信任级）、gateway `tool_calls.digest`
  契约校验（改输入/输出即断链）。
- **P1 真实接入**：**OpenCode 桌面客户端作为真实外部 Agent 宿主**，通过 MCP stdio 接入
  `gateway/mcp-tool-gateway.mjs`（`opencode.json` 项目级 MCP 配置）——read_data→generate_program→
  machine_verify→execute 真实调用成功，网关侧 collector 独立组装 evidence（`stack=opencode`），
  CONTRACT INTACT。修复 gateway 信号处理（SIGTERM/SIGINT 注册在 `for await` 后永不生效 →
  移到循环前，MCP 长连接被外部终止时 evidence 仍落地）。
- **P2 业务验收**：Evaluator 通用化（`evaluator/PLUGIN-API.md` + `tasks.json` 任务注册表 +
  `data-shape` 通用插件 + 验收规格工件 version/source/spec_sha256 防篡改）+ **真实领域闭环**
  （新能源预测 MAE/RMSE + 交易 return/drawdown + 数据版本内容寻址绑定；`programs/energy-trading.lume`
  + `evaluator/acceptance-energy.json`，拒绝「链完整但数据源错/指标不符/版本漂移」）。
- **评审演进项**：第三方独立环境复核（`replay/third-party-verify.mjs`，不同 lume-core 构建
  位级一致复现 stdout_sha256）、信任域独立边界（`docs/trust-domain.md`：验证侧 7 组件不依赖
  执行侧、私钥只在签名预言机服务端、验证用外部 `--pub`）。
- **真实自主任务闭环（2027-01-01）**：`make demo-autonomous-loop`——外部 Agent 自主生成程序
  （第一版含异常负值）→ `machine_verify` REJECT（可修复 reason）→ 据反馈**自行修复** → 重验
  PASS → `execute` → 网关侧独立 collector 组装**多轮** evidence → `verify-contract` CONTRACT
  INTACT → Evaluator 独立验收 ACCEPT（`evaluator/acceptance-autonomous.json` + 独立 CSV 重算）。
  **子 OpenCode 会话真实驱动**（`stack=opencode`，2 轮 verify reject→pass，`agent.retry` 记录），
  `opencode.json` 项目级 MCP 配置；非 Lume 专属任务（`inventory.csv` 原生数据 + 通用 describe 程序）。
  见 `docs/experiment-autonomous-loop.md`。
- **跨管理域信任分离（2027-01-01）**：`make demo-cross-domain`——签名预言机容器（私钥只挂载此容器）
  → 执行侧经 HTTP 签名 → 验证侧独立容器（`--network none --read-only`，bundle 无执行侧代码、无私钥）
  跑 `verify-contract` / `verify-attestation --pub`（信任根带外来自 `/pubkey`）/ `evaluate-plugins`；
  负例（篡改 `source`→契约 FAIL + 验签 BROKEN、攻击者密钥伪造→验签 BROKEN、无 `--pub`→拒绝）。
  诚实口径：容器同宿主内核，分离管理域非物理机。见 `docs/trust-domain.md` §4。
- **证据来源分层 + 执行宿主回执（2027-01-01）**：collector 标注 `provenance`
  （`client-event` / `gateway-observation` / `server-execution-record` / `independent-evaluation`）
  并校验 client-event ↔ gateway-observation 绑定；网关授权 `execute` 时由执行宿主签名回执
  （`evidence.execution.receipt`），验证侧 `attestation/verify-receipt.mjs --pub` 用外部执行宿主公钥
  独立验签，绑定 Gateway Observation ↔ Server Execution Record（`test-autonomous-gateway.mjs` 21 断言）。
- **执行宿主管理域分离（容器化，2027-01-01）**：`make demo-exec-host-domain`——`execute` 拆到独立执行宿主容器
  （`lume-exechost`，私钥只挂载此容器），网关经 `--exec-host-url` HTTP 调用，执行宿主签名回执，网关从不持有私钥；
  验证侧外部 `--pub`（`/pubkey` 带外）`verify-receipt` → RECEIPT OK。见 `docs/trust-domain.md` §5。
- **更广泛的独立 Oracle 验收（2027-01-01）**：`make demo-oracle-broadening`——第二任务夹具
  （`data/raw/sales_with_returns.csv`，units 含退货负值 -30）+ 双 Oracle（`numeric-metrics` 范围约束 +
  **跨语言 `python-oracle`** 用 python3 独立重算 `mean_units`）；`evaluator/acceptance-sales.json`
  （spec_sha256 自哈希）+ `tasks.json` 注册 `sales-analysis`；篡改输出 / 篡改规格均 REJECT。
- **执行宿主密钥轮换/撤销（2027-01-01）**：`make demo-exec-key-rotation`——`trustroot/keyring.mjs` 扩展到
  `exec-host-key-*` 命名空间（active/rotated/revoked）；`verify-receipt --keyring` 只信任 active 密钥
  （rotated/revoked/unknown → RECEIPT BROKEN）；`--pub` 直接公钥模式保留。见 `docs/trust-domain.md` §6。
- **网关证据接入可信根存储（TR-2，2027-01-01）**：`make demo-gateway-trustroot`——`mcp-tool-gateway --trustroot`
  把网关证据接入 append-only 事件日志（哈希链）+ 只读 Evidence 存储（写一次 + 0444）+ 可信时间戳；
  `verify-contract` CONTRACT INTACT（TR-2 字段），篡改日志/存储副本 → BROKEN。见 `docs/trust-domain.md` §7。
- **客户端会话日志 ↔ 网关观察交叉校验（2027-01-01）**：`make demo-client-log-crosscheck`——MCP 客户端
  （`external-agent.mjs --client-log`）独立记录 `tools/call`，验证侧 `attestation/verify-client-log.mjs`
  交叉核对 client-event / gateway-observation 的 seq/name/input_sha256/decision（4 个负例 + DENY 路径一致）；
  打破同源自指。见 `docs/trust-domain.md` §8。
- **官方 MCP SDK 路径（2027-01-01）**：`make demo-mcp-sdk`——`@modelcontextprotocol/sdk` 的
  Client/Server + StdioClientTransport/StdioServerTransport 承担协议层，复用同一参考策略/证据运行时；
  11/11 断言（含 CONTRACT INTACT、provenance + 回执、Evaluator ACCEPT、客户端日志交叉校验、spoof/deny 负例）。
  见 `docs/mcp-sdk.md`。诚实口径：非生产级 MCP server（无 OAuth/resources/prompts）。
- **跨物理机器信任根分离（2027-01-01）**：`make demo-cross-machine`——本机 macOS（执行侧，exec-host 私钥
  只在 A）↔ 腾讯云 `B_HOST`（独立验证侧 + 信任根，attestation/TS 私钥只在 B）；带外公钥注册与轮换、
  无网络 + nobody + 只读 bundle 隔离验证；B 的信任根文件由 `root.key` 签的 `root-manifest.json`
  （attest.pub/ts.pub/exec-keys.json 摘要）背书，A 以首次带外 pin 的 `root.pub` 验签 + 核对摘要；
  **PKI 升级**：B 的根 CA 给 attest/ts/root 密钥签叶子证书（含有效期），A 以带外 pin 的根 CA 证书做
  证书链 + 有效期 + 摘要校验；CA 数据库 + `root-ca.crl` 吊销（`-crl_check` 拒绝被吊销叶子证书）；
  83/83 断言（篡改/密钥轮换/错误 pin/根密钥轮换/过期/攻击者 CA/CA 轮换/吊销/攻击者 CRL 负例全 BROKEN）。
  见 `docs/cross-machine.md` 与 `docs/trust-domain.md` §9。
- **L5 证据驱动自评（2027-01-01）**：`make l5-report`（`scripts/l5-report.mjs`）读取 `evidence/<demo>/result.json`，
  汇总 L5 九个子项的证据状态 → `evidence/l5-report.json`；9/9 全绿但**评级保持 Partial**，
  边界（独立运维者 / 硬件信任根 / 硬件 TEE / TOFU pin / 无公网 OCSP / 无第三方 CA）见 `docs/l5-assessment.md`。
- **L2b / TEE 不优先**：真实接入 + 契约收敛 + 独立验收闭环前不投入硬件信任机制；L2a 签名
  预言机是当前合理上限。

## Quick start

```bash
# Scripted replay (no LLM): planning -> codegen -> gate -> build -> run -> evidence -> verify-chain
make demo

# Tamper detection (should break the chain)
make demo-tamper

# must-reject (gate rejects + counter-example)
make demo-reject

# Multi-agent DAG view (collaboration + approval + recovery + merge)
make demo-dag

# Unauthorized interception (execute exceeds scope → policy intercepts before execution)
make demo-unauthorized

# Human-in-the-loop (approval binds run_id + event_id + input_hash)
make demo-approval

# Params swapped after approval (appr.params breaks)
make demo-approval-tamper

# Failure recovery (execute fails -> recovery -> retry succeeds)
make demo-retry

# Multi-agent collaboration (real independent review + permission isolation + merge)
make demo-multi

# P2 contract: reference adapters (Node + TS + Rust) -> contract-consistent evidence -> verify-contract recomputes
make contract

# P2 contract property test: random programs fuzz three stacks (canonical/source_sha256/gate_verdict match + contract green)
make fuzz-contract

# P2 host-agent real integration: host real tools -> contract-consistent evidence -> verify-contract
make host-demo

# Evaluator: predefined acceptance criteria -> independent evaluator (task delivery verifiable)
make demo-eval

# Evaluator counter-example: wrong data source -> chain intact but evaluator REJECT (full evidence != correct agent)
make demo-eval-wrong-source

# Data boundary: native CSV/JSON -> schema auto-detect -> version management -> evaluator ACCEPT
make demo-external

# Data boundary counter-example: wrong data source (orders) -> chain intact but evaluator REJECT (traceable version)
make demo-external-wrong-source

# Data-source versioning: modify raw CSV -> version changes -> snapshot retained
make demo-external-version

# Agent authentication: identity key + short-lived credential + tool-level capability -> evidence.authentication
make demo-auth

# Authentication counter-example: expired credential -> tool calls NOT authenticated (identity is not a declaration)
make demo-auth-expired

# Authentication deep-dive: external CA issues identity certificate (trust chain CA->agent) + key guard (private key isolated)
make demo-ca

# Authentication deep-dive counter-example: tamper CA cert (swap public key) -> trust chain breaks (identity cannot be forged)
make demo-ca-tamper

# Authorization deep-dive: capability granularity to data rows/cols (request range -> policy decides by range)
make demo-capability

# Authorization deep-dive counter-example: request rows beyond data range -> DENY + not covering (intercepted)
make demo-capability-overscope

# Authorization deep-dive 2: column-level authorization + row push-down (role-based sensitivity, data-layer pruning)
make demo-column

# Authorization deep-dive 2 counter-example: request sensitive column (PRICES) -> DENY + not covering (intercepted)
make demo-column-sensitive

# Authorization deep-dive 3: scope bound to data version (capability binds data-ver=version@sha256[:12])
make demo-data-version

# Authorization deep-dive 3 counter-example: data source updated -> stale capability DENY + not covering
make demo-data-version-drift

# Authorization deep-dive 4: dynamic ABAC policy (subject + resource + environment attributes)
make demo-abac

# Authorization deep-dive 4 counter-example: stale time window / unauthorized task -> ABAC default-deny
make demo-abac-deny

# Authorization deep-dive 5: column-level AES-256-GCM encryption + capability-derived decrypt grant
make demo-col-crypto

# Authorization deep-dive 5 counter-example: unauthorized sensitive column stays sealed
make demo-col-crypto-deny

# P3: external non-Lume Agent via MCP-like Tool Gateway -> contract-consistent evidence
make demo-mcp

# P3 counter-example: external Agent requests unverified program -> gateway DENY
make demo-mcp-deny

# P5: environment snapshot + independent Execution Replay CLI
make demo-replay

# P5 counter-examples: self-consistent evidence but replay mismatch / environment drift
make demo-replay-mismatch
make demo-replay-env-drift

# P4: sandbox isolation + secret isolation (restricted worker + secret guard)
make demo-sandbox

# P4 counter-examples: path escape / CPU overrun -> SANDBOX DENY
make demo-sandbox-deny

# External validation: independent Red Team Agent executes 14 attacks -> Evidence (RT-1)
make demo-redteam

# Plugin-based independent Evaluator: data shape + numeric metrics + domain rules + independent oracle
make demo-eval-plugins
make demo-eval-plugins-reject

# Authentication deep-dive 2: multi-level CA trust chain (root -> intermediate -> agent)
make demo-ca-chain

# Authentication deep-dive 2 counter-example: revoke certificate -> third party rejects (CRL, full lifecycle)
make demo-ca-revoke

# Authentication deep-dive 3: OCSP online status (HTTP) + short-lived certificate (GOOD)
make demo-ocsp

# Authentication deep-dive 3 counter-example: revoke -> OCSP online REVOKED -> chain INVALID
make demo-ocsp-revoke

# Authentication deep-dive 3: short-lived cert auto-renewal on expiry (window <= TTL)
make demo-short-cert

# Trust root: append-only event log + read-only evidence store + trusted timestamp
make demo-trustroot

# Trust-root counter-example: tamper append-log history -> hash chain breaks
make demo-trustroot-tamper

# Key rotation/revocation: rotated/revoked key signatures no longer trusted
make demo-key-rotate

# P2 Attestation: signing-oracle (Ed25519, private key isolated) -> verify with external pub key
make demo-attest

# P2 Attestation (remote signing service): private key stays server-side (HTTP) -> verify with external pub key
make demo-attest-remote

# Real LLM generation (needs LLM_API_KEY + OpenAI-compatible endpoint)
make demo-llm

# Interactive web demo: http://127.0.0.1:8787/
make web
```

## Interactive web demo (end-to-end)

`make web` starts a zero-dependency web server (Python stdlib) that lets **a user type a
data-analysis task**, **watch the Agent's full chain progress in real time**, and finally
**view the Evidence (agent dimension)**:

- **Input**: preset-task dropdown + free text, scenario select (must-pass / must-reject /
  multi-agent DAG), optional LLM toggle.
- **Live**: the 7-stage pipeline (planning → tool_calls → codegen → verify → build → execute →
  evidence) lights up stage by stage; the log scrolls in real time; a chain banner shows
  `CHAIN INTACT` / `CHAIN BROKEN`.
- **Evidence**: the full evidence JSON (task / model / planning / tool_calls / chain) is shown
  when done, plus an **event timeline** (planning → tool_call → codegen → verify → build →
  execute → result, each event with event_id / parent link / input_hash / output_hash /
  signature badge).
- **Multi-agent DAG**: choose the "multi-agent DAG" scenario — `evidence.dag` is rendered as an
  **SVG layered DAG** (second-agent parallel review branch + manual approval verify→build +
  failure recovery execute→retry + result merge; synthetic nodes dashed, badges ✓ approval /
  🔄 recovery / ⇥ merge; legend colored per agent).
- **must-reject**: choose the "verification rejected" scenario — `verify` turns red and the log
  carries the counter-example (dangling-semantic diagnostic) — a direct look at "machine rejects,
  counter-example feeds back."

The server reuses `scripts/agent-run.sh` (`TASK`/`PROG` inject the user task and seed program);
progress and evidence persist to `build/progress/` (survive a page refresh). Files:
`server/demo_server.py` (API: `/api/run`, `/api/run/<id>`, `/api/evidence/<id>`, `/api/tasks`)
+ `server/index.html` (frontend).

> Note: by default this is **scripted replay** (canned decisions + seed program, no LLM);
> `make web-llm` / the LLM toggle drives a **real LLM generation**
> (`scripts/llm-generate.sh`). The LLM writes the program, the machine gate verifies it,
> and on rejection the counter-example is appended to the prompt and it **retries**
> (default 3 attempts) — the "AI writes, machine verifies, machine teaches" loop now also
> applies to the Agent. Needs `LLM_API_KEY` + `LLM_BASE_URL` (OpenAI-compatible
> `/chat/completions`) + `LLM_MODEL` (default `gpt-4o-mini`). The artifact lands in
> `build/llm-generated.lume` (the seed program is not overwritten) and becomes the chain's
> `program.path`. "Reproducible" is scoped to the deterministic part the chain records —
> not a full replay of external data sources, model responses, or non-deterministic tool
> calls (see `PLAN.md` §8).

## `/evidence` endpoint (agent dimension)

Reuses the host `agent-httpd` `/evidence` (`LUME_EVIDENCE_DIR` → `evidence/`):
`GET /evidence` index, `GET /evidence/<run_id>` full execution-evidence record
(including the `agent` dimension: task / model / planning / tool_calls).
Read-only GET/HEAD; writer methods 405; `run_id` is validated as a safe
filename component, so no path traversal.

## Reuse list

| Need | Source |
|---|---|
| Type check + three-backend agreement + fuzz + semantic check | `lume-core/scripts/verify-ai-lume.sh` + `verify-ai-semantics.sh` |
| Build manifest + per-leg stdout sha256 | `scripts/build-manifest.sh` (this repo, reuses lume-verified-exec logic) |
| Execute + evidence chain + `/evidence` endpoint | `scripts/run-verified.sh` + agent-httpd `/evidence` |
| Agent planning / tool-call records | `scripts/agent-run.sh` (new) |
| Host runtime / language | `work/lume/lume` (agent-httpd) / `work/lume/lume-core` |

## Layout

```
lume-verified-agent/
├── PLAN.md                 # design: Agent-level chain, invariant, data flow, scenarios
├── README.md / README.zh.md
├── Makefile                # demo / demo-llm / demo-reject / demo-tamper / clean
├── data/sample.lume        # data source (parallel-array exports)
├── programs/
│   ├── analyze.lume        # must-pass: Agent-generated data analysis script (three-backend consistent)
│   └── dangling-semantic.lume  # must-reject: dangling semantic
├── scripts/
│   ├── agent-run.sh        # ① orchestration: planning→tool_calls→codegen→gate→build→run→evidence→verify-chain
│   ├── gate.sh             # ② run the verification gate
│   ├── build-manifest.sh   # ③ build manifest (sha256 anchor)
│   ├── run-verified.sh     # ④ host run + Agent-level evidence
│   └── verify-chain.sh     # ⑤ recompute hashes / tamper detection
├── docs/ARCHITECTURE.md    # data-flow diagram + chain invariant + honest scope
├── docs/design-p2.md       # P2 design: cross-language Verification Adapter + Execution Attestation (design, not impl)
├── contracts/              # P2 contract layer (language-agnostic): evidence.schema.json + chain-invariants.md + verify-contract.py
├── adapters/js/            # P2 reference adapter (Node/JS, non-lume-core stack): reference-adapter.mjs
├── adapters/ts/            # P2 reference adapter (TypeScript, Node native type-stripping): reference-adapter.mts
├── adapters/rust/          # P2 reference adapter (Rust, non-lume-core stack): cargo project (gate+runtime+evidence)
├── adapters/host/          # P2 host-agent real integration: host-adapter.mjs (real tools -> contract-consistent evidence)
├── attestation/            # P2 Attestation (L2): keygen + signing-oracle (private key isolated) + signing-oracle-server (HTTP key server-side) + oracle-client + verify-attestation
├── server/
│   ├── demo_server.py      # interactive web backend (/api/run, /api/evidence, /api/tasks)
│   └── index.html          # frontend: task input + 7-stage live pipeline + evidence viewer
├── build/                  # artifacts (manifest.json / agent-plan.json / gate.log)
└── evidence/               # append-only run evidence (agent dimension)
```

# P0 cross-stack canonical golden test (non-ASCII + number format, Python/JS/TS/Rust bit-identical)
make golden

# P2 attestation: local signing-oracle (Ed25519, private key isolated)
make demo-attest

# P2 attestation: remote signing-oracle (HTTP, private key server-side, client never touches it)
make demo-attest-remote

# P1 trust-domain boundary: verify side independent of execution side + private key server-side
make demo-trust-domain

# P2 generic Evaluator: task registry -> criteria artifact -> plugin pipeline ACCEPT
make demo-eval-task

# P2 generic Evaluator counter-example: tampered acceptance standard -> REJECT (spec_sha256 mismatch)
make demo-eval-task-tamper

# P2 real-domain acceptance: new-energy forecast + trading -> independent energy-trading evaluator ACCEPT
make demo-eval-energy

# P2 real-domain counter-example: data-version drift -> independent evaluator REJECT
make demo-eval-energy-reject

# P2 third-party independent re-execution: different lume-core build re-produces stdout bit-identically
make demo-replay-third-party

# P2 third-party counter-example: tampered output -> third-party MISMATCH
make demo-replay-third-party-reject

## Data representation note

Lume's native backends have a known limit on **struct-array element field
access** (`rows[i].field` generates bad LLVM in the text backend), so the demo
uses **parallel arrays** (`string[]`/`float[]`/`int[]`) — the most stable
three-backend-consistent representation. Reading an external CSV/JSON
(`read_file`+`json`) is an open decision (`PLAN.md` §8 D): it needs native data
builtins or explicit typing to keep three-backend consistency.

## Related Articles

- [AI Agent Governance and Auditability: Proving an Agent's Authorization, Execution and Delivery](https://erishen.cn/lume-verified-agent-en/)
- [Verifiable AI Agent Architecture: Core, Governance and Trust](https://erishen.cn/verified-agent-architecture-en/)
- [Verified AI Engineering series](https://erishen.cn/series/verified-en/)
- Online project page: [erishen.cn/projects/verified-agent](https://erishen.cn/projects/verified-agent-en/)
