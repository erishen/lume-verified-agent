#!/usr/bin/env bash
# kms-live-check.sh — 用真实云账号跑通「云 KMS 托管签名私钥」闭环（L2a 加固的真实云端验证）。
#
# 前置：
#   1) 该云账号已开通 KMS（阿里云：密钥管理服务 KMS；腾讯云：密钥管理系统 KMS）
#   2) 本机 CLI 已配置凭据（aliyun profile / tccli configure），且 AK 有 KMS 权限
#      （Aliyun RAM: kms:CreateKey / kms:DescribeKey / kms:GetPublicKey / kms:AsymmetricSign；
#        Tencent CAM: kms:CreateKey / kms:GetPublicKey / kms:SignByAsymmetricKey）
#
# 用法：
#   bash scripts/kms-live-check.sh aliyun  [--key-id <KeyId>] [--region cn-shanghai]
#   bash scripts/kms-live-check.sh tencent [--key-id <KeyId>] [--region ap-shanghai]
#
# 无 --key-id 时会创建一把 EC_P256 / ECC_P256_R1 的 SIGN/VERIFY 密钥（KMS 按密钥数计费）。
# 输出：ATTESTATION OK（真实 KMS 签名 → 外部公钥验签）并打印 attestation 元数据。
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
cd "$HERE"

PROVIDER="${1:-}"; shift || true
KEY_ID=""; REGION=""
while [ $# -gt 0 ]; do
  case "$1" in
    --key-id) KEY_ID="$2"; shift 2 ;;
    --region) REGION="$2"; shift 2 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done
[ "$PROVIDER" = "aliyun" ] || [ "$PROVIDER" = "tencent" ] || { echo "usage: $0 aliyun|tencent [--key-id X] [--region R]" >&2; exit 2; }

mkdir -p build
PROXY_PORT=18760; ORACLE_PORT=18761

hint_not_enabled() {
  local txt="$1"
  if printf '%s' "$txt" | grep -qiE "not Enabled|not activated"; then
    echo "HINT: 该账号尚未开通 KMS。请先在控制台开通：阿里云「密钥管理服务 KMS」/ 腾讯云「密钥管理系统 KMS」，并确认 AK 具备 KMS 权限。" >&2
    return 0
  fi
  return 1
}

# 从 CLI 配置读取 AK（不打印）
if [ "$PROVIDER" = "aliyun" ]; then
  REGION="${REGION:-cn-shanghai}"
  read -r AK_ID AK_SECRET <<<"$(python3 - <<'PY'
import json, os
cfg = json.load(open(os.path.expanduser("~/.aliyun/config.json")))
cur = cfg.get("current")
p = next(x for x in cfg.get("profiles", []) if x.get("name") == cur)
print(p["access_key_id"], p["access_key_secret"])
PY
)"
  export ALIBABA_CLOUD_ACCESS_KEY_ID="$AK_ID" ALIBABA_CLOUD_ACCESS_KEY_SECRET="$AK_SECRET"
  # 开通状态预检：未开通时 CreateKey 会返回令人困惑的 "KeySpec is not valid"
  PRE="$(aliyun kms ListKeys --PageSize 1 --region "$REGION" 2>&1 || true)"
  if printf '%s' "$PRE" | grep -qiE "not Enabled"; then
    echo "[0/5] Aliyun KMS is not enabled for this account (region=$REGION):" >&2
    echo "$PRE" >&2
    hint_not_enabled "$PRE" || true
    exit 1
  fi
  if [ -z "$KEY_ID" ]; then
    echo "[1/5] creating Aliyun KMS key (EC_P256, SIGN/VERIFY, region=$REGION) ..."
    RAW="$(aliyun kms CreateKey --KeySpec EC_P256 --KeyUsage SIGN/VERIFY --ProtectionLevel SOFTWARE --region "$REGION" 2>&1 || true)"
    KEY_ID="$(printf '%s' "$RAW" | python3 -c 'import json,sys
try:
  d=json.load(sys.stdin); print(d.get("KeyId") or (d.get("KeyMetadata") or {}).get("KeyId") or "")
except Exception:
  print("")')"
    if [ -z "$KEY_ID" ]; then
      echo "$RAW" >&2
      hint_not_enabled "$RAW" || true
      if printf '%s' "$RAW" | grep -qi "KeySpec is not valid"; then
        echo "HINT: 阿里云 KMS 2.0 需先购买并启用「KMS 实例」（软件密钥管理实例 2,499 元/月；按量 30 元/天；企业实名新用户可试用 1 个月），否则无法创建非对称密钥。" >&2
      fi
      echo "CreateKey failed (see above). 已有密钥时可用 --key-id <KeyId> 跳过创建。" >&2
      exit 1
    fi
  fi
  PROXY_ARGS=(--provider aliyun --key-id "$KEY_ID" --region "$REGION" --algo EC_P256 --port "$PROXY_PORT")
else
  REGION="${REGION:-ap-shanghai}"
  read -r AK_ID AK_SECRET <<<"$(python3 - <<'PY'
import json, os, re
txt = open(os.path.expanduser("~/.tccli/default.credential")).read()
try:
    d = json.loads(txt); sid, skey = d["secretId"], d["secretKey"]
except Exception:
    sid = re.search(r"secretId\s*[=:]\s*\"?([^\s\",]+)", txt).group(1)
    skey = re.search(r"secretKey\s*[=:]\s*\"?([^\s\",]+)", txt).group(1)
print(sid, skey)
PY
)"
  export TENCENTCLOUD_SECRET_ID="$AK_ID" TENCENTCLOUD_SECRET_KEY="$AK_SECRET"
  PRE="$(tccli kms ListKeys --region "$REGION" 2>&1 || true)"
  if printf '%s' "$PRE" | grep -qiE "not activated"; then
    echo "[0/5] Tencent KMS is not activated for this account (region=$REGION):" >&2
    echo "$PRE" >&2
    hint_not_enabled "$PRE" || true
    exit 1
  fi
  if [ -z "$KEY_ID" ]; then
    echo "[1/5] creating Tencent KMS key (ASYMMETRIC_SIGN_VERIFY_ECC = ECC P-256, region=$REGION) ..."
    RAW="$(tccli kms CreateKey --KeyUsage ASYMMETRIC_SIGN_VERIFY_ECC --Alias "lume-attest-$(date +%Y%m%d%H%M%S)" --region "$REGION" 2>&1 || true)"
    KEY_ID="$(printf '%s' "$RAW" | python3 -c 'import json,sys
try:
  d=json.load(sys.stdin); print(d.get("KeyId") or "")
except Exception:
  print("")')"
    if [ -z "$KEY_ID" ]; then
      echo "$RAW" >&2
      hint_not_enabled "$RAW" || true
      echo "CreateKey failed (see above). 已有密钥时可用 --key-id <KeyId> 跳过创建。" >&2
      exit 1
    fi
  fi
  PROXY_ARGS=(--provider tencent --key-id "$KEY_ID" --region "$REGION" --algo ECC_P256_R1 --port "$PROXY_PORT")
fi
echo "    key id: $KEY_ID"

echo "[2/5] starting kms-proxy (holds only AK/SK; key stays in KMS) ..."
node attestation/kms-proxy.mjs "${PROXY_ARGS[@]}" >/tmp/lume-kms-proxy.log 2>&1 &
PROXY_PID=$!
cleanup() { kill "$PROXY_PID" "${ORACLE_PID:-}" 2>/dev/null || true; }
trap cleanup EXIT
for i in $(seq 1 80); do curl -sf "http://127.0.0.1:$PROXY_PORT/pubkey" >/dev/null 2>&1 && break; kill -0 "$PROXY_PID" 2>/dev/null || break; sleep 0.1; done
if ! curl -sf "http://127.0.0.1:$PROXY_PORT/pubkey" > build/kms-live.pub; then
  echo "kms-proxy failed to start (real cloud call not completed):" >&2
  cat /tmp/lume-kms-proxy.log >&2
  hint_not_enabled "$(cat /tmp/lume-kms-proxy.log)" || true
  exit 1
fi
cat /tmp/lume-kms-proxy.log

echo "[3/5] starting signing oracle with --kms-url (no key file on this host) ..."
node attestation/signing-oracle-server.mjs --kms-url "http://127.0.0.1:$PROXY_PORT" --port "$ORACLE_PORT" >/tmp/lume-kms-oracle.log 2>&1 &
ORACLE_PID=$!
for i in $(seq 1 80); do curl -sf "http://127.0.0.1:$ORACLE_PORT/pubkey" >/dev/null 2>&1 && break; kill -0 "$ORACLE_PID" 2>/dev/null || break; sleep 0.1; done
cat /tmp/lume-kms-oracle.log

echo "[4/5] signing evidence through oracle → KMS ..."
EV="${EVIDENCE_FILE:-$(ls -t evidence/*.json | head -1)}"
OUT="build/kms-live-signed.json"
node attestation/oracle-client.mjs sign "$EV" --url "http://127.0.0.1:$ORACLE_PORT" -o "$OUT"
python3 - "$OUT" <<'PY'
import json, sys
at = json.load(open(sys.argv[1])).get("attestation", {})
print("    attestation:", {k: at.get(k) for k in ("algo", "signer", "key_id", "key_source", "signed_payload_sha")})
PY

echo "[5/5] verifying with external KMS public key (out-of-band) ..."
node attestation/verify-attestation.mjs verify "$OUT" --pub build/kms-live.pub
echo
echo "LIVE KMS CHECK OK — provider=$PROVIDER key=$KEY_ID region=$REGION"
echo "public key (out-of-band, distribute to verifiers): build/kms-live.pub"
echo "evidence: $OUT"
