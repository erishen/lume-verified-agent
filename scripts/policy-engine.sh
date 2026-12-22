#!/usr/bin/env bash
# policy-engine.sh — Policy Decision → Enforcement → Evidence（执行前授权）。
#   判定一个工具调用是否被策略允许；未授权 → DENY:<reason>，调用方必须拦截（不执行）。
#   usage:
#     policy-engine.sh decide <tool> <scope> <policy> [verified_prog]
#       # 输出 ALLOW 或 DENY:<reason>；exit 0（判定，非执行结果）
#     policy-engine.sh enforce <tool> <scope> <policy> [verified_prog]
#       # 判定 + 若 DENY 则 exit 1（供 shell 在工具执行前拦截）
#
#   策略 <policy> 当前支持 allow-read-analyze：
#     read_data          scope 必须落在 data/*          → allow
#     generate_program   scope 必须落在 programs/*|build/* → allow
#     machine_verify     scope 必须落在 programs/*|build/* → allow
#     execute            scope 必须 == <verified_prog>（通过 gate 的程序）→ allow
#     （其他工具 / 越权 scope / 未验证程序 → deny）
#
#   这就是「审计 ≠ 授权」的修正：authorized 不再只是记录元数据，而是执行前
#   由 policy engine 实际判定；DENY 的调用在工具执行前被拦截，不产生副作用。
set -uo pipefail

usage() { echo "usage: $0 decide|enforce <tool> <scope> <policy> [verified_prog]" >&2; exit 2; }

decide() {
  local tool="$1" scope="$2" policy="$3" verified="${4:-}"
  case "$policy" in
    allow-read-analyze)
      case "$tool" in
        read_data)
          case "$scope" in
            data/*|*/data/*) echo "ALLOW"; return 0 ;;
            *) echo "DENY:scope '$scope' not in policy (read allowed only under data/)"; return 0 ;;
          esac ;;
        generate_program|machine_verify)
          case "$scope" in
            programs/*|*/programs/*|build/*|*/build/*) echo "ALLOW"; return 0 ;;
            *) echo "DENY:scope '$scope' not in policy (write/verify allowed only under programs/|build/)"; return 0 ;;
          esac ;;
        execute)
          # execute 只允许运行「通过机器验证的程序」（与已验证程序逐字节一致）
          if [ -n "$verified" ] && [ "$scope" = "$verified" ]; then
            echo "ALLOW"; return 0
          fi
          echo "DENY:program '$scope' is not the verified program (unverified code cannot execute)"; return 0 ;;
        *)
          echo "DENY:unknown tool '$tool' (not covered by policy)"; return 0 ;;
      esac ;;
    *)
      echo "DENY:unknown policy '$policy'"; return 0 ;;
  esac
}

[ $# -ge 4 ] || usage
mode="$1"; shift
case "$mode" in
  decide) decide "$@"; exit 0 ;;
  enforce)
    r="$(decide "$@")"
    case "$r" in
      ALLOW) exit 0 ;;
      *) echo "$r" >&2; exit 1 ;;
    esac ;;
  *) usage ;;
esac
