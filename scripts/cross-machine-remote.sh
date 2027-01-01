#!/usr/bin/env bash
# cross-machine-remote.sh — 跨物理机器信任根分离：远端（腾讯云）信任根与隔离验证侧。
#
# 由 scripts/test-cross-machine.mjs 通过 SSH 部署并调用。
# 信任根私钥（attest.key / ts.key）只在此物理机 /opt/lume-crossmachine/trustroot/private（0700 root）；
# 执行宿主私钥只在执行侧物理机（本机），此机只通过带外注册其公钥（exec-keys.json）。
# 验证在无网络（unshare -n）+ nobody（uid 65534）+ 只读 bundle 的隔离进程中执行。
set -euo pipefail

BASE=/opt/lume-crossmachine
PRIV=$BASE/trustroot/private
PUB=$BASE/trustroot/public
RUN=$BASE/run
BUNDLE=$RUN/bundle
LOG=$RUN/append-log.jsonl
STORE=$RUN/store
CMD=${1:-}

# 用根私钥重签 root-manifest（PKI 模式：携带 root-leaf.crt + ca_cert_sha256）
make_manifest() {
  node "$BUNDLE/trustroot/root-manifest.mjs" create --dir "$PUB" --key "$PRIV/root.key" --key-id root-key-1 \
    --signer-cert "$PUB/root-leaf.crt" --ca-cert "$PUB/root-ca.crt" >/dev/null
  chmod 444 "$PUB/root-manifest.json"
}
# CA 数据库（index.txt / serial / crlnumber）与 CRL（root-ca.crl，CA 签）
CA_DB=$PRIV/ca-db
gen_crl() {
  node "$BUNDLE/trustroot/pki.mjs" gen-crl --db "$CA_DB" --ca-key "$PRIV/ca.key" --ca-cert "$PUB/root-ca.crt" --crl "$PUB/root-ca.crl" >/dev/null
  chmod 444 "$PUB/root-ca.crl"
}
# 用根 CA 给 attest.key / ts.key / root.key 签叶子证书（证书公钥 == 对应 .pub）
issue_certs() {
  node "$BUNDLE/trustroot/pki.mjs" issue --db "$CA_DB" --ca-key "$PRIV/ca.key" --ca-cert "$PUB/root-ca.crt" --key "$PRIV/attest.key" --pub "$PUB/attest.pub" --name attest --cert "$PUB/attest.crt" >/dev/null
  node "$BUNDLE/trustroot/pki.mjs" issue --db "$CA_DB" --ca-key "$PRIV/ca.key" --ca-cert "$PUB/root-ca.crt" --key "$PRIV/ts.key" --pub "$PUB/ts.pub" --name ts --cert "$PUB/ts.crt" >/dev/null
  node "$BUNDLE/trustroot/pki.mjs" issue --db "$CA_DB" --ca-key "$PRIV/ca.key" --ca-cert "$PUB/root-ca.crt" --key "$PRIV/root.key" --pub "$PUB/root.pub" --name root-leaf --cert "$PUB/root-leaf.crt" >/dev/null
  chmod 444 "$PUB/attest.crt" "$PUB/ts.crt" "$PUB/root-leaf.crt"
  gen_crl
}

case "$CMD" in
  init)
    mkdir -p "$PRIV" "$PUB" "$BUNDLE" "$(dirname "$LOG")" "$STORE"
    chmod 700 "$PRIV"; chmod 755 "$PUB" "$BUNDLE" "$STORE"
    [ -d "$LOG" ] && rmdir "$LOG" 2>/dev/null || true
    [ -f "$PRIV/attest.key" ] || node "$BUNDLE/attestation/keygen.mjs" -k "$PRIV/attest.key" -p "$PUB/attest.pub"
    [ -f "$PRIV/ts.key" ] || node "$BUNDLE/trustroot/trusted-ts.mjs" keygen -k "$PRIV/ts.key" -p "$PUB/ts.pub"
    chmod 600 "$PRIV/attest.key" "$PRIV/ts.key"
    chmod 444 "$PUB/attest.pub" "$PUB/ts.pub"
    [ -f "$PUB/exec-keys.json" ] || echo '{"keys":{}}' > "$PUB/exec-keys.json"
    chmod 444 "$PUB/exec-keys.json"
    # 根密钥（root.key，0700 root，只在 B）：签 root-manifest.json，执行侧 pin 其公钥 root.pub
    [ -f "$PRIV/root.key" ] || node "$BUNDLE/trustroot/root-manifest.mjs" keygen -k "$PRIV/root.key" -p "$PUB/root.pub"
    chmod 600 "$PRIV/root.key"
    chmod 444 "$PUB/root.pub"
    # 每轮实验清理上一轮的 evidence / append-log / read-only store（信任根密钥保留）
    rm -f "$RUN/evidence.json" "$RUN/evidence-tampered.json" "$RUN/evaluated.json" "$LOG"
    rm -rf "$STORE"/*
    # 根 CA（ca.key 0700 root，只在 B）：签叶子证书；root-manifest 的 signer_cert 链到它
    [ -f "$PRIV/ca.key" ] || node "$BUNDLE/trustroot/pki.mjs" init-ca --key "$PRIV/ca.key" --cert "$PUB/root-ca.crt" --db "$CA_DB" --days 3650 >/dev/null
    chmod 600 "$PRIV/ca.key"; chmod 444 "$PUB/root-ca.crt"
    [ -f "$CA_DB/openssl.cnf" ] || node "$BUNDLE/trustroot/pki.mjs" init-db --db "$CA_DB" --ca-cert "$PUB/root-ca.crt" --ca-key "$PRIV/ca.key" >/dev/null
    [ -f "$PUB/root-leaf.crt" ] || issue_certs
    [ -f "$PUB/root-ca.crl" ] || gen_crl
    # 根清单：对 attest.pub / ts.pub / exec-keys.json / root-ca.crl 的 sha256 清单做根签名（携带 signer_cert）
    make_manifest
    echo "MARK_INIT: $(hostname) $(cat /etc/machine-id)"
    ;;
  refresh-manifest)
    # 根清单刷新（keyring 变更后）：由根私钥重新签名，epoch 递增
    make_manifest
    echo "MARK_MANIFEST: refreshed"
    ;;
  root-ca)
    cat "$PUB/root-ca.crt"
    ;;
  root-ca-fingerprint)
    # 带外比对用：B 上根 CA 证书的指纹（与 A 侧 pin 的证书指纹应一致）
    node "$BUNDLE/trustroot/pki.mjs" fingerprint "$PUB/root-ca.crt" | sed 's/^/MARK_CA_FP: /'
    ;;
  root-crl)
    cat "$PUB/root-ca.crl"
    ;;
  ocsp-serve)
    # 在线吊销查询响应器：只绑 127.0.0.1（A 经 SSH 隧道访问），响应由 CA 自身签发
    pkill -f "trustroot/ocsp.mjs serve" 2>/dev/null || true
    nohup node "$BUNDLE/trustroot/ocsp.mjs" serve --db "$CA_DB" --ca-cert "$PUB/root-ca.crt" --ca-key "$PRIV/ca.key" --host 127.0.0.1 --port 18080 > "$RUN/ocsp.log" 2>&1 &
    for i in 1 2 3 4 5 6 7 8 9 10; do
      node -e 'fetch("http://127.0.0.1:18080/health").then(r=>r.text()).then(t=>process.exit(t==="ok"?0:1)).catch(()=>process.exit(1))' && break
      sleep 0.5
    done
    echo "MARK_OCSP_SERVE: 127.0.0.1:18080"
    ;;
  ocsp-stop)
    pkill -f "trustroot/ocsp.mjs serve" 2>/dev/null || true
    echo "MARK_OCSP_STOP"
    ;;
  revoke-attest)
    # 吊销 attest 叶子证书（CA 数据库记录 + 重签 CRL + 刷新根清单）
    node "$BUNDLE/trustroot/pki.mjs" revoke "$PUB/attest.crt" --db "$CA_DB" --ca-key "$PRIV/ca.key" --ca-cert "$PUB/root-ca.crt" >/dev/null
    gen_crl
    make_manifest
    echo "MARK_REVOKED: attest.crt"
    ;;
  reissue-attest)
    # 重新签发 attest 叶子证书（新序列号，不在 CRL 中）+ 重签 CRL + 刷新根清单
    node "$BUNDLE/trustroot/pki.mjs" issue --db "$CA_DB" --ca-key "$PRIV/ca.key" --ca-cert "$PUB/root-ca.crt" --key "$PRIV/attest.key" --pub "$PUB/attest.pub" --name attest --cert "$PUB/attest.crt" >/dev/null
    chmod 444 "$PUB/attest.crt"
    gen_crl
    make_manifest
    echo "MARK_REISSUED: attest.crt"
    ;;
  rotate-ca)
    # 负例：轮换根 CA（旧 CA 备份为 ca.key.bak / ca.crt.bak，重新签发全部叶子证书）
    cp -p "$PRIV/ca.key" "$PRIV/ca.key.bak"; cp -p "$PUB/root-ca.crt" "$PUB/ca.crt.bak"
    rm -rf "$CA_DB.bak"; mv "$CA_DB" "$CA_DB.bak" 2>/dev/null || true
    node "$BUNDLE/trustroot/pki.mjs" init-ca --key "$PRIV/ca.key" --cert "$PUB/root-ca.crt" --db "$CA_DB" --cn lume-root-ca-2 --days 3650 >/dev/null
    chmod 600 "$PRIV/ca.key"; chmod 444 "$PUB/root-ca.crt"
    issue_certs
    make_manifest
    echo "MARK_CA_ROTATED: lume-root-ca-2"
    ;;
  restore-ca)
    mv -f "$PRIV/ca.key.bak" "$PRIV/ca.key"; mv -f "$PUB/ca.crt.bak" "$PUB/root-ca.crt"
    rm -rf "$CA_DB"; mv "$CA_DB.bak" "$CA_DB"
    chmod 600 "$PRIV/ca.key"; chmod 444 "$PUB/root-ca.crt"
    issue_certs   # 用恢复后的 CA 数据库重签叶子证书（新序列号）+ 重签 CRL
    make_manifest
    echo "MARK_CA_RESTORED: lume-root-ca"
    ;;
  root-pub)
    cat "$PUB/root.pub"
    ;;
  root-manifest)
    cat "$PUB/root-manifest.json"
    ;;
  rotate-root-key)
    # 负例：轮换 B 的根密钥（旧根密钥备份为 root.key.bak，重新生成 root.pub + root-manifest）
    cp -p "$PRIV/root.key" "$PRIV/root.key.bak"; cp -p "$PUB/root.pub" "$PUB/root.pub.bak"
    node "$BUNDLE/trustroot/root-manifest.mjs" keygen -k "$PRIV/root.key" -p "$PUB/root.pub" >/dev/null
    chmod 600 "$PRIV/root.key"; chmod 444 "$PUB/root.pub"
    issue_certs
    node "$BUNDLE/trustroot/root-manifest.mjs" create --dir "$PUB" --key "$PRIV/root.key" --key-id root-key-2 \
      --signer-cert "$PUB/root-leaf.crt" --ca-cert "$PUB/root-ca.crt" >/dev/null
    chmod 444 "$PUB/root-manifest.json"
    echo "MARK_ROOT_ROTATED: root-key-2"
    ;;
  restore-root-key)
    # 恢复轮换前的根密钥与根清单
    mv -f "$PRIV/root.key.bak" "$PRIV/root.key"; mv -f "$PUB/root.pub.bak" "$PUB/root.pub"
    chmod 600 "$PRIV/root.key"; chmod 444 "$PUB/root.pub"
    issue_certs   # 用恢复后的 root.key 重新签发 root-leaf.crt（证书公钥 == root.pub）
    make_manifest
    echo "MARK_ROOT_RESTORED: root-key-1"
    ;;
  register-exec-pub)
    # 带外注册执行侧公钥：公钥由执行侧物理机经 SSH/SCP 单独传输（私钥从不离开执行侧）
    PUBFILE=$2; KEYID=$3
    node -e '
      const fs=require("fs");
      const p=process.argv[1], id=process.argv[2], pub=fs.readFileSync(process.argv[3],"utf8");
      const f="/opt/lume-crossmachine/trustroot/public/exec-keys.json";
      fs.chmodSync(f,0o644);
      const k=JSON.parse(fs.readFileSync(f,"utf8"));
      // 轮换：旧 active 标 rotated
      for (const [kid,v] of Object.entries(k.keys)) if (v.status==="active") { v.status="rotated"; v.rotated_at=new Date().toISOString(); }
      k.keys[id]={status:"active",public_key:pub.trim(),created_at:new Date().toISOString()};
      fs.writeFileSync(f,JSON.stringify(k,null,2)); fs.chmodSync(f,0o444);
      console.log("MARK_REGISTER:",id,"active");
    ' "$PUB" "$KEYID" "$PUBFILE"
    # keyring 变更 → 根清单重新签名（epoch 递增）
    make_manifest
    ;;
  sign)
    # 验证侧信任根私钥签 attestation + 可信时间戳；执行侧从不接触这些私钥
    EV=$2
    # attestationPayload 与 trusted_timestamp 各自排除对方附加字段，两者顺序无关
    node "$BUNDLE/attestation/signing-oracle.mjs" sign "$EV" --key "$PRIV/attest.key" --pub "$PUB/attest.pub" -o "$EV"
    node "$BUNDLE/trustroot/trusted-ts.mjs" stamp "$EV" --key "$PRIV/ts.key" --pub "$PUB/ts.pub"
    chmod 444 "$EV"
    echo "MARK_SIGN: attestation + trusted_timestamp signed by remote trust root"
    ;;
  verify)
    # 隔离验证：无网络 + nobody + 只读 bundle + 无执行侧代码/无私钥
    EV=$2
    chmod 644 "$EV"
    chmod -R a+rX "$BUNDLE"; find "$BUNDLE" -type f -exec chmod 444 {} +
    chmod 755 "$PUB"; chmod 444 "$PUB"/*
    # 隔离进程（nobody 65534）需要写 evaluated.json / append-log.jsonl / store，但不接触任何私钥
    chmod 777 "$RUN"; touch "$LOG" "$RUN/evaluated.json"
    chown -R 65534:65534 "$LOG" "$RUN/evaluated.json" "$STORE"
    OUT=$(unshare -n setpriv --reuid=65534 --regid=65534 --clear-groups bash -c '
      cd /opt/lume-crossmachine/run
      echo "==ISOLATED UID=$(id -u) NET=$(readlink /proc/self/ns/net)=="
      python3 bundle/contracts/verify-contract.py evidence.json | tail -1
      node bundle/attestation/verify-attestation.mjs verify evidence.json --pub /opt/lume-crossmachine/trustroot/public/attest.pub | tail -1
      node bundle/attestation/verify-receipt.mjs verify evidence.json --keyring /opt/lume-crossmachine/trustroot/public/exec-keys.json | tail -1
      node bundle/trustroot/trusted-ts.mjs verify evidence.json --pub /opt/lume-crossmachine/trustroot/public/ts.pub | head -1
      node bundle/evaluator/evaluate-plugins.mjs /opt/lume-crossmachine/run/evidence.json --task autonomous-loop -o /opt/lume-crossmachine/run/evaluated.json | tail -8
      node bundle/trustroot/append-log.mjs append append-log.jsonl payload.json | tail -1
      node bundle/trustroot/evidence-store.mjs write evidence.json --store store | tail -1
    ')
    echo "$OUT"
    echo "$OUT" | grep -q "CONTRACT INTACT" && echo "MARK_CONTRACT OK"
    echo "$OUT" | grep -q "ATTESTATION OK" && echo "MARK_ATTESTATION OK"
    echo "$OUT" | grep -q "RECEIPT OK" && echo "MARK_RECEIPT OK"
    echo "$OUT" | grep -q "ACCEPT" && echo "MARK_EVALUATOR OK"
    echo "$OUT" | grep -q "trusted-timestamp VALID" && echo "MARK_TS OK"
    echo "$OUT" | grep -q "appended:" && echo "MARK_APPENDLOG OK"
    echo "$OUT" | grep -q "stored (read-only)" && echo "MARK_STORE OK"
    ;;
  verify-negative)
    # 负例：在远端隔离验证器上重验被篡改的证据 → 全部 BROKEN
    EV=$2
    chmod 644 "$EV"
    OUT=$(unshare -n setpriv --reuid=65534 --regid=65534 --clear-groups bash -c '
      cd /opt/lume-crossmachine/run
      python3 bundle/contracts/verify-contract.py "'"$EV"'" | tail -1
      node bundle/attestation/verify-attestation.mjs verify "'"$EV"'" --pub /opt/lume-crossmachine/trustroot/public/attest.pub | tail -1
      node bundle/attestation/verify-receipt.mjs verify "'"$EV"'" --keyring /opt/lume-crossmachine/trustroot/public/exec-keys.json | tail -1
      node bundle/trustroot/trusted-ts.mjs verify "'"$EV"'" --pub /opt/lume-crossmachine/trustroot/public/ts.pub | tail -1
    ')
    echo "$OUT"
    echo "$OUT" | grep -q "CONTRACT BROKEN" && echo "MARK_NEG_CONTRACT OK"
    echo "$OUT" | grep -q "ATTESTATION BROKEN" && echo "MARK_NEG_ATTESTATION OK"
    echo "$OUT" | grep -q "RECEIPT BROKEN" && echo "MARK_NEG_RECEIPT OK"
    echo "$OUT" | grep -q "evidence_sha MISMATCH" && echo "MARK_NEG_TS OK"
    ;;
  verify-keyring-reject)
    # 负例：轮换 keyring 后，旧 key_id 的回执不再受信（active-only）
    EV=$2
    unshare -n setpriv --reuid=65534 --regid=65534 --clear-groups node \
      "$BUNDLE/attestation/verify-receipt.mjs" verify "$EV" --keyring "$PUB/exec-keys.json" | tail -1 || true
    ;;
  keyring-status)
    cat "$PUB/exec-keys.json"
    ;;
  reset-exec-keys)
    chmod 644 "$PUB/exec-keys.json"; echo '{"keys":{}}' > "$PUB/exec-keys.json"; chmod 444 "$PUB/exec-keys.json"
    make_manifest
    ;;
  *)
    echo "usage: cross-machine-remote.sh init|register-exec-pub|sign|verify|verify-negative|verify-keyring-reject|keyring-status|reset-exec-keys|refresh-manifest|root-pub|root-ca|root-crl|root-manifest|ocsp-serve|ocsp-stop|revoke-attest|reissue-attest|rotate-root-key|restore-root-key|rotate-ca|restore-ca" >&2
    exit 2
    ;;
esac
