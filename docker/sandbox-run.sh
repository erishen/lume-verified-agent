#!/usr/bin/env bash
# docker/sandbox-run.sh — P4 容器隔离运行封装（生产路径参考，CI 不依赖 Docker daemon）。
#   用法: bash docker/sandbox-run.sh <program.py> [args...]
# 施加的隔离边界：
#   --network none                 无网络
#   --read-only + tmpfs /tmp       只读根文件系统
#   --cap-drop ALL                 删除全部 Linux capabilities
#   --security-opt no-new-privileges
#   --memory 256m --cpus 1 --pids-limit 64
#   -e 不传递宿主环境变量（--env-clear 通过 env -i 等效实现）
set -uo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
[ $# -ge 1 ] || { echo "usage: $0 <program.py> [args...]" >&2; exit 2; }
IMAGE="${LUME_SANDBOX_IMAGE:-lume-sandbox:local}"
docker run --rm \
  --network none \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=16m \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  --memory 256m --cpus 1 --pids-limit 64 \
  -v "$HERE/data:/work/data:ro" \
  -v "$HERE/programs:/work/programs:ro" \
  -v "$HERE/build:/work/build:rw" \
  "$IMAGE" "$@"
