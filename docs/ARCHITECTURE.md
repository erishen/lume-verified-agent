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
```

Any altered link (agent decision, program, manifest, gate verdict, tool call,
execution output) breaks the chain on recompute — every run answers *which
agent, why it acted, what input/tools it used, whether the code was verified,
what result it produced, and whether it can be reproduced and audited.*

## Honest scope

- **Verified**: type check + fixed-corpus three-backend (interp / IR-text /
  libLLVM) stdout pairwise agreement + fuzz patrol + `//@semantic` static
  structural check (claims/definitions/outputs line up).
- **Not verified**: business correctness (three paths agreeing only says "no
  difference found"), formal verification (no proof down to machine bytes).
- **Chain**: sha256 recompute, **not** a cryptographic signature — a tamperer
  who can rewrite source and manifest could forge it. Tamper-evident, not
  tamper-proof.

## Data representation note

Lume's native backends have a known limit on *struct-array element field
access* (`.field` on `rows[i]` generates bad LLVM in the text backend), so the
demo uses **parallel arrays** (`string[]` / `float[]` / `int[]`) — the most
stable three-backend-consistent representation. Reading an external CSV/JSON
via `read_file` + `json` is an open decision (see `PLAN.md` §8 D) — it needs
native data builtins or explicit typing to keep three-backend consistency.
