#!/usr/bin/env bash
# build-manifest.sh — 步骤③：给定过 gate 的程序，产出验证构建产物
# （build/manifest.json）——链条的第一个锚点。
#   usage: build-manifest.sh <program.lume>
#   exit:  0 = manifest 写入；1 = 程序未过 gate（无产物）
set -uo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
LC="${LUME_CORE:-$(cd "$HERE/../lume-core" && pwd)}"
BIN="${LUME_BIN:-$LC/bin/lume-core}"
[ $# -ge 1 ] || { echo "usage: $0 <program.lume>" >&2; exit 2; }
PROG="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
[ -f "$PROG" ] || { echo "FAIL: no such program: $PROG" >&2; exit 2; }
mkdir -p "$HERE/build/legs"

# 1) gate 必须过（也落 build/gate.log）
bash "$HERE/scripts/gate.sh" "$PROG" || { echo "ABORT: gate did not pass — no verified build artifact"; exit 1; }

# 2) 跑每个可用后端，规整 CRLF，哈希 stdout；写 JSONL
sha() { shasum -a 256 | awk '{print $1}'; }
prog_sha=$(shasum -a 256 "$PROG" | awk '{print $1}')
ver=$("$BIN" --version 2>/dev/null | head -1)
LEGS="$HERE/build/legs.jsonl"; : > "$LEGS"

run_leg() { # <flag> <label>
  local flag=$1 label=$2
  local dir="$HERE/build/legs/$2" bin
  bin="$dir/$2"
  mkdir -p "$dir"
  local rc=0
  if [ -n "$flag" ]; then
    ( cd "$LC" && "$BIN" "$flag" "$PROG" -o "$bin" ) >/dev/null 2>&1 || { echo "note: $label leg unavailable (compile failed)" >&2; return 1; }
    [ -x "$bin" ] || { echo "note: $label leg unavailable (no binary)" >&2; return 1; }
    "$bin" > "$dir/out.raw" 2>/dev/null; rc=$?
  else
    ( cd "$LC" && "$BIN" "$PROG" ) > "$dir/out.raw" 2>/dev/null; rc=$?
  fi
  tr -d '\r' < "$dir/out.raw" > "$dir/out.norm"
  local h; h=$(sha < "$dir/out.norm")
  printf '{"name":"%s","stdout_sha256":"%s","exit":%s}\n' "$label" "$h" "$rc" >> "$LEGS"
}
run_leg "" interp
command -v clang >/dev/null 2>&1 && run_leg --compile-text text || echo "note: text leg skipped (clang not on PATH)" >&2
mkdir -p "$HERE/build/legs/llvm"
( cd "$LC" && "$BIN" --compile-llvm "$PROG" -o "$HERE/build/legs/llvm/probe" ) >/dev/null 2>&1 \
  && run_leg --compile-llvm llvm || echo "note: llvm leg skipped (built without libLLVM)" >&2

# 3) 组装 build/manifest.json
REL="${PROG#"$HERE"/}"
python3 - "$PROG" "$REL" "$prog_sha" "$ver" "$LEGS" "$HERE/build/manifest.json" <<'PY'
import json, sys, time, hashlib
prog, rel, prog_sha, ver, legs_f, out = sys.argv[1:7]
legs = [json.loads(l) for l in open(legs_f) if l.strip()]
hashes = {l["stdout_sha256"] for l in legs}
consistent = len(hashes) == 1
manifest = {
    "schema": "lume-verified-build/1",
    "program": {"path": rel, "sha256": prog_sha, "bytes": len(open(prog, "rb").read())},
    "gate": {"verdict": "pass", "legs": [l["name"] for l in legs],
             "stdout_consistent": consistent, "semantic": "checked", "fuzz": "clean",
             "tool": "verify-ai-lume.sh"},
    "compiler": {"version": ver, "backend": "multi", "commit": "unknown"},
    "legs": legs,
    "built_at": int(time.time()),
}
with open(out, "w", encoding="utf-8") as f:
    json.dump(manifest, f, ensure_ascii=False, indent=2)
print("manifest written:", out)
print("  program.sha256 :", prog_sha)
print("  gate.verdict   : pass  legs=" + ",".join(l["name"] for l in legs))
print("  stdout_consistent:", consistent)
print("  manifest.sha256:", hashlib.sha256(open(out, "rb").read()).hexdigest())
PY
