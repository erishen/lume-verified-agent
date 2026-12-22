#!/usr/bin/env bash
# llm-generate.sh — 真实 LLM 生成 .lume 分析程序，机器 gate 验证，反例回喂重试。
#   usage: llm-generate.sh <program.lume> [--max-attempts N]
#   需要 LLM_API_KEY + LLM_BASE_URL（OpenAI 兼容 /chat/completions）。
#   流程：LLM 写候选程序 → gate 验证 → 通过则程序就绪（写入 <program.lume>）；
#         拒绝则把 counter-example 拼进提示词重试（默认 3 次）。
#   这是「自主规划 / 动态代码生成」的真实入口——LLM 根据任务描述写代码，
#   机器验证（三后端一致 + fuzz + //@semantic），失败则机器教 LLM 改。
set -uo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
S="$HERE/scripts"
PROG=""
MAX=3
while [ $# -gt 0 ]; do
  case "$1" in
    --max-attempts) MAX="$2"; shift 2;;
    *) PROG="$1"; shift;;
  esac
done
[ -n "$PROG" ] || { echo "usage: $0 <program.lume> [--max-attempts N]" >&2; exit 2; }
PROG="$(cd "$(dirname "$PROG")" && pwd)/$(basename "$PROG")"
KEY="${LLM_API_KEY:-}"
BASE="${LLM_BASE_URL:-https://api.openai.com/v1}"
MODEL="${LLM_MODEL:-gpt-4o-mini}"
[ -n "$KEY" ] || { echo "ABORT: LLM_API_KEY not set (set LLM_API_KEY + LLM_BASE_URL for real generation)" >&2; exit 2; }
command -v curl >/dev/null || { echo "ABORT: curl not on PATH" >&2; exit 2; }
mkdir -p "$HERE/build"
TASK="${TASK:-compute count, total units, mean price, and aggregate units by category}"

# Lume 语言约束（保证 LLM 产出三后端一致的合法程序）
read -r -d '' LUME_SPEC <<'SPEC' || true
Write a single Lume script (no modules) that does the requested data analysis.
HARD CONSTRAINTS (native backends are strict):
- Data must be INLINE parallel arrays (string[]/float[]/int[]), NOT structs/objects.
  Do NOT use `type X = {...}` or struct array element field access (rows[i].field) —
  the text/LLVM backends reject those.
- Arrays are value-typed: build with `push(arr, v)`, read with arr[i], len(arr).
- NO in-place index assignment. NO `put()` on array elements.
- Use `let` (not const). Types: string, float, int, string[], float[], int[].
- Print with `print(...)`; convert with str(int)/str(float).
- Do NOT use read_file/json/import. Declare the invariant you compute with
  `//@semantic name: expr` and ALSO print it (the semantic checker requires
  the declared quantity to be both defined and printed).
Return ONLY the program in a ```lume fenced block.
SPEC

# 读取数据源 schema（告诉 LLM 有哪些列）
DATA_DESC="columns: PRODUCTS string[], CATEGORIES string[], PRICES float[], UNITS int[]; 5 rows"

attempt=1
while [ "$attempt" -le "$MAX" ]; do
  echo "== llm attempt $attempt/$MAX (model=$MODEL) =="
  FEEDBACK=""
  if [ -f "$HERE/build/llm-counterexamples.txt" ] && [ -s "$HERE/build/llm-counterexamples.txt" ]; then
    FEEDBACK="PREVIOUS REJECTIONS (fix these, then retry):\n$(cat "$HERE/build/llm-counterexamples.txt")"
  fi
  PROMPT="$(printf 'Task: %s\n\nData: %s\n\n%s' "$TASK" "$DATA_DESC" "$FEEDBACK")"
  # 调 OpenAI 兼容端点
  RESP="$(curl -s -X POST "$BASE/chat/completions" \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer $KEY" \
    -d "$(python3 -c 'import json,sys; print(json.dumps({"model":sys.argv[1],"messages":[{"role":"system","content":sys.argv[2]},{"role":"user","content":sys.argv[3]}],"temperature":0}))' "$MODEL" "$LUME_SPEC" "$PROMPT")")"
  if ! echo "$RESP" | grep -q '"content"'; then
    echo "ABORT: LLM call failed: $(echo "$RESP" | head -c 300)" >&2
    exit 1
  fi
  CODE="$(echo "$RESP" | python3 -c '
import json,sys
try:
    d=json.load(sys.stdin)
    c=d["choices"][0]["message"]["content"]
except Exception as e:
    print(""); sys.exit(0)
import re
m=re.search(r"```lume\s*\n(.*?)```", c, re.S) or re.search(r"```\s*\n(.*?)```", c, re.S)
print(m.group(1) if m else c)
')"
  [ -n "$CODE" ] || { echo "ABORT: empty LLM output (attempt $attempt)" >&2; echo "  model=$MODEL" >&2; exit 1; }
  CAND="$HERE/build/llm-candidate.lume"
  printf '%s\n' "$CODE" > "$CAND"
  echo "  candidate written ($(wc -l < "$CAND") lines), running gate…"
  # 机器验证：三后端一致 + fuzz + //@semantic
  if bash "$S/gate.sh" "$CAND" >/dev/null 2>&1; then
    cp "$CAND" "$PROG"
    echo "  gate PASS — program ready: $PROG"
    : > "$HERE/build/llm-counterexamples.txt"
    exit 0
  else
    # 反例回喂：抓 gate 诊断
    GLOG="$HERE/build/gate.log"
    CE="$(grep -E 'FAIL:|error:|refused|never claimed|rejected' "$GLOG" 2>/dev/null | head -4 | tr '\n' '\n')"
    [ -n "$CE" ] || CE="gate rejected (see $GLOG)"
    echo "  gate REJECT (attempt $attempt): $(echo "$CE" | head -1)"
    printf 'ATTEMPT %d FAILURE:\n%s\n---\n' "$attempt" "$CE" >> "$HERE/build/llm-counterexamples.txt"
    attempt=$((attempt+1))
  fi
done
echo "ABORT: gate rejected after $MAX attempts (counter-examples in build/llm-counterexamples.txt)" >&2
exit 1
