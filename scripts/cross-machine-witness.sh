#!/usr/bin/env bash
# cross-machine-witness.sh — 第三方见证者（C：阿里云 ECS）的独立验证与见证回执。
#
# 由 scripts/test-cross-machine.mjs 通过 SSH 部署并调用。
# C 有自己的见证密钥（witness.key，0700 root，只在 C）与**自己的根 CA pin**（public/root-ca.crt，
# 首次带外登记到 private/enrollment.json）。C 独立校验 B 的 root-manifest.json + 工件摘要 + CRL，
# 通过后用自己的密钥签 witness-receipt.json（绑定清单 sha256 / CA 指纹 / epoch），A 再用 C 的 pin 公钥验回执。
# 诚实口径：C 与 A/B 仍是同一运维者（同一 SSH 密钥）；C 拿到的 B 工件由 A 经 SSH 中转。
set -euo pipefail

BASE=/opt/lume-witness
PRIV=$BASE/private
PUB=$BASE/public
BUNDLE=$BASE/run/bundle
CMD=${1:-}

case "$CMD" in
  init)
    mkdir -p "$PRIV" "$PUB" "$BUNDLE"
    chmod 700 "$PRIV"; chmod 755 "$PUB" "$BUNDLE"
    [ -f "$PRIV/witness.key" ] || node "$BUNDLE/trustroot/witness.mjs" keygen -k "$PRIV/witness.key" -p "$PUB/witness.pub"
    chmod 600 "$PRIV/witness.key"; chmod 444 "$PUB/witness.pub"
    echo "MARK_WITNESS_INIT: $(hostname) $(uname -s -m)"
    ;;
  pin-ca)
    # 首次带外登记：A 送达的 root-ca.crt 成为 C 自己的 pin；记录指纹到 C 的 enrollment
    chmod 444 "$PUB/root-ca.crt"
    if [ ! -f "$PRIV/enrollment.json" ]; then
      node "$BUNDLE/trustroot/pki.mjs" enroll --cert "$PUB/root-ca.crt" --enrollment "$PRIV/enrollment.json" >/dev/null
      chmod 600 "$PRIV/enrollment.json"
    fi
    node "$BUNDLE/trustroot/pki.mjs" verify-enrollment --cert "$PUB/root-ca.crt" --enrollment "$PRIV/enrollment.json" | sed 's/^/MARK_WITNESS_PIN: /'
    ;;
  attest)
    node "$BUNDLE/trustroot/witness.mjs" attest \
      --manifest "$PUB/root-manifest.json" --ca-cert "$PUB/root-ca.crt" --dir "$PUB" \
      --enrollment "$PRIV/enrollment.json" --key "$PRIV/witness.key" --key-id witness-c-1 \
      --out "$PUB/witness-receipt.json"
    chmod 444 "$PUB/witness-receipt.json"
    ;;
  witness-pub)
    cat "$PUB/witness.pub"
    ;;
  ca-fingerprint)
    node "$BUNDLE/trustroot/pki.mjs" fingerprint "$PUB/root-ca.crt" | sed 's/^/MARK_WITNESS_CA_FP: /'
    ;;
  status)
    echo "witness_key=$(ls -l "$PRIV/witness.key" | awk '{print $1}') enrollment=$(ls "$PRIV/enrollment.json" 2>/dev/null || echo none)"
    ;;
  *)
    echo "usage: cross-machine-witness.sh init|pin-ca|attest|witness-pub|ca-fingerprint|status" >&2
    exit 2
    ;;
esac
