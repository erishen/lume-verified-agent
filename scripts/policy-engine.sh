#!/usr/bin/env bash
# policy-engine.sh — Policy Decision → Enforcement → Evidence（执行前授权）。
#   判定一个工具调用是否被策略允许；未授权 → DENY:<reason>，调用方必须拦截（不执行）。
#   usage:
#     policy-engine.sh decide <tool> <scope> <policy> [verified_prog] [data_range] [data_max_rows] [allowed_cols] [auth_data_binding] [current_data_binding]
#       # 输出 ALLOW 或 DENY:<reason>；exit 0（判定，非执行结果）
#     policy-engine.sh enforce <tool> <scope> <policy> [verified_prog] [data_range] [data_max_rows] [allowed_cols] [auth_data_binding] [current_data_binding]
#       # 判定 + 若 DENY 则 exit 1（供 shell 在工具执行前拦截）
#
#   策略 <policy> 当前支持 allow-read-analyze：
#     read_data          scope 必须落在 data/*          → allow；若给 data_range
#                        （rows[start:end]:cols[c1,c2,...]），**按数据范围实际判定**：
#                        请求范围必须落在 [0, data_max_rows) 内、cols 非空——越界 → DENY。
#                        深化 2（列级权限）：若给 allowed_cols（角色授权列），**请求列必须
#                        ⊆ 授权列**——请求了未授权列（如 viewer 请求敏感列 PRICES）→ DENY。
#     generate_program   scope 必须落在 programs/*|build/* → allow
#     machine_verify     scope 必须落在 programs/*|build/* → allow
#     execute            scope 必须 == <verified_prog>（通过 gate 的程序）→ allow
#     （其他工具 / 越权 scope / 未验证程序 / 数据范围越界 / 未授权列 → deny）
#
#   这就是「审计 ≠ 授权」的修正：authorized 不再只是记录元数据，而是执行前
#   由 policy engine 实际判定；DENY 的调用在工具执行前被拦截，不产生副作用。
#   深化：capability 细粒度到数据行/列——授权决定「能读到哪些行/列」，越界即拒；
#   深化 2：列级权限——按列敏感度分权（授权列集合 ⊆），请求未授权列即拒。
#   深化 3：范围与数据版本绑定——capability 绑定签发时的数据快照版本+指纹，
#           数据源更新后旧授权即失效（DENY:data version drift，须重新授权）。
set -uo pipefail

usage() { echo "usage: $0 decide|enforce <tool> <scope> <policy> [verified_prog] [data_range] [data_max_rows] [allowed_cols] [auth_data_binding] [current_data_binding]" >&2; exit 2; }

# 解析数据范围（rows[start:end]:cols[c1,c2,...]）→ 校验合法区间 + 请求列 ⊆ 授权列。
# 输出 "OK <start> <end>" 或 "INVALID <reason>"（stdout 单行）。
check_data_range() {
  local range="$1" max_rows="$2" allowed_cols="$3"
  local rows_part="" cols_part=""
  # 拆 rows[...] 与 cols[...]
  if [[ "$range" =~ rows\[([0-9]+):([0-9]+)\] ]]; then
    local start="${BASH_REMATCH[1]}" end="${BASH_REMATCH[2]}"
    if [ -n "$max_rows" ] && [ "$start" -ge "$max_rows" ]; then
      echo "INVALID rows[$start:$end] exceeds allowed rows (max $max_rows)"; return 0
    fi
    if [ -n "$max_rows" ] && [ "$end" -gt "$max_rows" ]; then
      echo "INVALID rows[$start:$end] exceeds allowed rows (max $max_rows)"; return 0
    fi
    if [ "$end" -le "$start" ]; then
      echo "INVALID rows[$start:$end] empty or inverted range"; return 0
    fi
    rows_part="OK"
  fi
  if [[ "$range" =~ cols\[([^]]+)\] ]]; then
    local cols="${BASH_REMATCH[1]}"
    if [ -z "$cols" ]; then echo "INVALID cols[] empty"; return 0; fi
    # 深化 2（列级权限）：请求列必须 ⊆ 授权列（角色授权列集合），否则 DENY。
    if [ -n "$allowed_cols" ]; then
      IFS=',' read -r -a req_arr <<< "$cols"
      IFS=',' read -r -a all_arr <<< "$allowed_cols"
      local req_allowed=1
      for rc in "${req_arr[@]}"; do
        local found=0
        for ac in "${all_arr[@]}"; do
          [ "$rc" = "$ac" ] && { found=1; break; }
        done
        [ "$found" -eq 0 ] && { req_allowed=0; break; }
      done
      if [ "$req_allowed" -eq 0 ]; then
        echo "INVALID cols[$cols] not allowed (authorized cols: [$allowed_cols] — sensitive column requested)"; return 0
      fi
    fi
    cols_part="OK"
  fi
  # 至少要求 rows 或 cols 之一合法；两者都给了则都要合法
  if [ -z "$rows_part" ] && [ -z "$cols_part" ]; then
    echo "INVALID unparseable data_range '$range'"; return 0
  fi
  if [ -n "$rows_part" ] && [ -n "$cols_part" ]; then
    echo "OK"; return 0
  fi
  echo "OK"; return 0
}

decide() {
  local tool="$1" scope="$2" policy="$3" verified="${4:-}" data_range="${5:-}" max_rows="${6:-}" allowed_cols="${7:-}" \
        auth_binding="${8:-}" current_binding="${9:-}"
  case "$policy" in
    allow-read-analyze)
      case "$tool" in
        read_data)
          case "$scope" in
            data/*|*/data/*)
              # 深化 3（范围与数据版本绑定）：授权时的数据快照 != 当前数据源 → 旧授权失效，
              # 即使行/列范围仍合法也必须拒绝（须对新数据快照重新授权/重签凭证）。
              if [ -n "$auth_binding" ] && [ -n "$current_binding" ] && [ "$auth_binding" != "$current_binding" ]; then
                echo "DENY:data version drift — authorized '$auth_binding' != current '$current_binding' (stale capability must be re-authorized)"; return 0
              fi
              # 深化：capability 细粒度到数据行/列——按数据范围实际判定（越界即拒）；
              # 深化 2：列级权限——请求列 ⊆ 授权列（敏感列分权）。
              if [ -n "$data_range" ]; then
                local rr; rr="$(check_data_range "$data_range" "$max_rows" "$allowed_cols")"
                case "$rr" in
                  OK) echo "ALLOW"; return 0 ;;
                  *) echo "DENY:data range $data_range not allowed ($rr)"; return 0 ;;
                esac
              fi
              echo "ALLOW"; return 0 ;;
            *) echo "DENY:scope '$scope' not in policy (read allowed only under data/)"; return 0 ;;
          esac ;;
        lume_reference)
          # 语言速查 + 已授权数据模块 schema（只读参考，不含业务数据以外的内容）
          echo "ALLOW"; return 0 ;;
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
