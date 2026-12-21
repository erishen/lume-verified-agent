# lume-verified-agent — Architecture

## Data flow (Agent-level)

```mermaid
flowchart TD
    A["① Agent<br/>(planning + tool_calls)"] -->|"analyze.lume + agent-plan.json"| B
    B["② Verify Gate (reused)<br/>three backends agree + fuzz + //@semantic"] -->|"verdict pass + per-leg stdout"| C
    C["③ Build Manifest<br/>build/manifest.json (sha256 anchor)"] -->|"manifest.sha256"| D
    D["④ Agent Runtime<br/>execute analyze.lume → report"] -->|"evidence/&lt;run_id&gt;.json"| E
    E["⑤ Agent Evidence<br/>/evidence (agent dimension)"]
```

## Chain invariant (Agent-level)

```
agent.chain =
   agent.run_id == evidence.agent.run_id
&& codegen.program_sha == manifest.program.sha256
&& manifest.gate.verdict == "pass"
&& evidence.build.manifest_sha256 == sha256(manifest)
&& evidence.execute.output_sha == recompute(execute)
&& evidence.tool_calls[].output_hash == recompute(...)
&& evidence.agent.agent_id   == recorded identity           // Agent 身份
&& evidence.tool_calls[].authorized == true                 // 工具调用授权
&& evidence.tool_calls[].input_sha256  == recompute(input)  // 调用前摘要
&& evidence.tool_calls[].output_sha256 == recompute(output) // 调用后摘要
&& evidence.data_source.sha256 == sha256(data source)       // 数据源版本指纹
&& evidence.events[i].input_hash  == recompute(data)        // 事件级：输入摘要
&& evidence.events[i].output_hash == recompute(output)      // 事件级：输出摘要
&& events[i].event_id unique && sequence monotonic && parent links
&& (evidence.signature == null || verify(evidence.signature)) // 可选签名
```

Any altered link (agent decision, program, manifest, gate verdict, tool call
input/output, data source, execution output) breaks the chain on recompute —
every run answers *which agent (id + policy), why it acted, what input/tools it
used and with what authorization, whether the code was verified, what result it
produced, and whether it can be reproduced and audited.*

## Agent identity & tool-call source authentication

Each tool call records **who/what invoked it and with what authority**, not just
that it happened:

- `provider` + `provider_version` — the tool (e.g. `lume-core 0.17.4`, `agent-run.sh v1`).
- `permission` + `authorized` + `scope` — e.g. `read` on `data/sample.lume`,
  `write`/`exec` on `programs/analyze.lume`; all must be `authorized: true`.
- `input_sha256` / `output_sha256` — parameter digest **before and after** the call
  (the chain recomputes both, so altering a tool's input or output breaks the chain).
- `agent.identity` — `agent_id`, `host`, `runner`, `policy`, `authorized_by`.
- `data_source` — external data source version fingerprint (`sha256` + `version`).

**Optional signature**: set `LUME_EVIDENCE_KEY` and the evidence carries an
HMAC-SHA256 over its canonical payload (`signature: {algo, key_id, value,
signed_payload_sha}`), which `verify-chain` recomputes. Without a key there is
no signature — the chain stays **tamper-evident** (sha256 recompute), not
tamper-proof; the key turns a "detect drift" chain into a "verify origin" record.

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
- `input_hash`/`output_hash` are recomputed by `verify-chain` — altering any
  event's data or output breaks `evt.in[...]` / `evt.out[...]`, and (with a key)
  the per-event `signature`.
- This supports **long-running tasks** (append events), **multi-agent
  collaboration** (a `parent_event_id` DAG), **failure recovery** (the event
  sequence advances to the failure point, so a retry resumes from the last
  good event), and **manual approval** (an approval event can be inserted in
  the DAG).

The whole-evidence `signature` (point 1) and each event's `signature`
(point 2) are both verified when `LUME_EVIDENCE_KEY` is set.

## Honest scope

- **Verified**: type check + fixed-corpus three-backend (interp / IR-text /
  libLLVM) stdout pairwise agreement + fuzz patrol + `//@semantic` static
  structural check (claims/definitions/outputs line up).
- **Not verified**: business correctness (three paths agreeing only says "no
  difference found"), formal verification (no proof down to machine bytes).
- **Chain**: sha256 recompute, **not** a cryptographic signature — a tamperer
  who can rewrite source and manifest could forge it. Tamper-evident, not
  tamper-proof. With `LUME_EVIDENCE_KEY` set, the evidence additionally carries
  an HMAC signature (origin-verifiable), but the *key itself* must be kept
  secret and the signature is only as strong as key management.
- **Reproducible is scoped**: hashes prove record consistency, not a full
  replay of external data sources / model responses / non-deterministic tool
  calls (see `PLAN.md` §8).

## Data representation note

Lume's native backends have a known limit on *struct-array element field
access* (`.field` on `rows[i]` generates bad LLVM in the text backend), so the
demo uses **parallel arrays** (`string[]` / `float[]` / `int[]`) — the most
stable three-backend-consistent representation. Reading an external CSV/JSON
via `read_file` + `json` is an open decision (see `PLAN.md` §8 D) — it needs
native data builtins or explicit typing to keep three-backend consistency.

## Interactive web demo (end-to-end)

`server/demo_server.py` + `server/index.html` expose the chain interactively:

```
user task ──POST /api/run──▶ spawn scripts/agent-run.sh (TASK/PROG injected)
                                │  stdout parsed → phases advance
                                ▼
GET /api/run/<id> ──poll──▶ 7-stage progress snapshot {status, phases, log, chain}
GET /api/evidence/<id> ──▶ evidence JSON (agent dimension: task/model/planning/tool_calls)
```

- **must-pass** (seed `analyze`): all 7 stages done, `chain=intact`, evidence served.
- **must-reject** (seed `dangling`): `verify`/`codegen` error, counter-example in the log,
  no evidence (correctly never reaches build/execute).
- Progress + evidence persist to `build/progress/` so a page refresh (or server restart)
  can still resolve a past `run_id`.

The server reuses the same `agent-run.sh` orchestration — the web layer only *observes* and
*serves*, it does not reimplement the chain. Zero dependencies (Python stdlib + vanilla JS).
