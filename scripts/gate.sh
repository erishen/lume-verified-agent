#!/usr/bin/env bash
# gate.sh — 步骤②：跑现有 ai-verify gate，落日志。
#   usage: gate.sh <program.lume>
#   exit:  0 = pass；1 = reject（counter-example 在 build/gate.log）；2 = 无法运行
set -uo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
LC="${LUME_CORE:-$(cd "$HERE/../lume-core" && pwd)}"
BIN="${LUME_BIN:-$LC/bin/lume-core}"
GATE="$LC/scripts/verify-ai-lume.sh"
[ $# -ge 1 ] || { echo "usage: $0 <program.lume>" >&2; exit 2; }
PROG="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
[ -f "$PROG" ] || { echo "FAIL: no such program: $PROG" >&2; exit 2; }
[ -x "$BIN" ] || { echo "FAIL: lume-core binary missing: $BIN (run make in lume-core)" >&2; exit 2; }
[ -f "$GATE" ] || { echo "FAIL: gate script missing: $GATE" >&2; exit 2; }
mkdir -p "$HERE/build"
LOG="$HERE/build/gate.log"
if LUME_BIN="$BIN" bash "$GATE" "$PROG" > "$LOG" 2>&1; then
  echo "gate: PASS  ($(basename "$PROG"))"
  tail -1 "$LOG"
  exit 0
else
  rc=$?
  echo "gate: REJECT  ($(basename "$PROG"))"
  echo "counter-example (first lines, fed back to the LLM):"
  grep -E "FAIL:" "$LOG" | head -5
  exit $rc
fi
