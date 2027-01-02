# 签名预言机低成本加固（不买云 KMS）

> 校验：`make demo-oracle-hardening`（`scripts/test-oracle-hardening.mjs`，33 断言）。
> 位置：`attestation/keygen.mjs --encrypt`、`attestation/signing-oracle-server.mjs`、`attestation/signing-oracle.mjs`、`attestation/oracle-client.mjs`。

## 1. 为什么选这条路

云 KMS 实测结论（`docs/kms-signing.md` §4）：阿里云 KMS 2.0 要建非对称签名密钥必须先买 **软件密钥管理实例
2,499 元/月**（按量 30 元/天）；腾讯云 KMS 仅售专业版 **7,699 元/月**。对个人项目不划算。

低成本加固的目标不是「私钥不在机器上」（那是 KMS/HSM 的事），而是把私钥的风险面缩小：

| 风险 | 加固前 | 加固后 |
|---|---|---|
| 私钥文件被拷走 / 进备份 / 云盘快照 | 直接可用 | 只有 `ENCRYPTED PRIVATE KEY`（AES-256-CBC + PBKDF2），没有口令不可用 |
| 同机低权限用户读私钥 | 取决于 chmod | 文件权限不是 600 → **拒绝启动** |
| 谁都能让预言机签名 | 绑定回环即隐式信任 | `--token` / `LUME_ORACLE_TOKEN`，`/sign` 必须带 `Authorization: Bearer` |
| 误绑 0.0.0.0 暴露签名服务 | 无保护 | 非回环绑定**没有令牌就拒绝启动** |
| 口令泄露到日志/argv/evidence | — | 口令只从 env / fd / TTY 读，**不接受 argv**，不写盘、不进 evidence |

## 2. 改动

| 文件 | 改动 |
|---|---|
| `attestation/keygen.mjs` | `--encrypt`：私钥导出为 PKCS#8 加密 PEM（`aes-256-cbc`），口令来自 `LUME_KEY_PASSPHRASE`（或 `--passphrase-env <VAR>`）；未提供口令 → exit 2 且不写文件 |
| `attestation/lib.mjs` | `ed25519Sign` / `signWithKey` 接受可选 `passphrase`；新增 `isEncryptedPem`、`readPassphrase`（env → `--passphrase-fd <n>` → TTY 隐藏输入） |
| `attestation/signing-oracle-server.mjs` | 支持加密私钥（启动即校验口令可解密，错口令/缺口令 exit 2）；密钥文件权限非 600 拒绝启动（`--allow-insecure-key-perms` 可覆盖）；`--token` / `LUME_ORACLE_TOKEN` 保护 `/sign`（常量时间比较）；非回环绑定无令牌拒绝启动 |
| `attestation/signing-oracle.mjs` | 本地进程版同样支持加密私钥（env / `--passphrase-fd` / TTY） |
| `attestation/oracle-client.mjs` | 发送 `Authorization: Bearer <token>`（`--token` 或 `LUME_ORACLE_TOKEN`） |

## 3. 用法

```bash
# 1) 生成口令加密私钥（口令不落盘、不进 argv）
export LUME_KEY_PASSPHRASE='...强口令...'
node attestation/keygen.mjs -k build/attest.key -p build/attest.pub --encrypt
#   → build/attest.key 为 -----BEGIN ENCRYPTED PRIVATE KEY-----，chmod 600

# 2) 启动预言机（口令来自 env；也可 --passphrase-fd 3 或交互输入）
LUME_ORACLE_PASSPHRASE="$LUME_KEY_PASSPHRASE" \
LUME_ORACLE_TOKEN="$(openssl rand -hex 24)" \
  node attestation/signing-oracle-server.mjs --key build/attest.key --port 8734 --host 127.0.0.1

# 3) 客户端带令牌签名
LUME_ORACLE_TOKEN=... node attestation/oracle-client.mjs sign evidence/x.json \
  --url http://127.0.0.1:8734 -o evidence/x.signed.json

# 4) 第三方用外部公钥验签（不变）
node attestation/verify-attestation.mjs verify evidence/x.signed.json --pub build/attest.pub
```

在 B 机（腾讯云，验证侧/信任根）上：私钥文件 `chmod 600`，口令只在启动预言机时通过 env 注入
（systemd `EnvironmentFile` 权限 600、或交互输入），令牌只给客户端/执行侧。

## 4. 已验证（33/33）

- H1 加密私钥：`ENCRYPTED PRIVATE KEY` 文件头、无明文私钥块、mode 600、不含口令、公钥与私钥匹配、错口令无法解密；
- H2 加密私钥 + env 口令启动 → 签名 → `verify-attestation --pub` ACCEPT；篡改 evidence → BROKEN；
- H3 缺口令 / 错口令 → 启动 exit 2，报错明确；
- H4 口令不进 argv、不进 evidence；
- H5 无令牌 / 错令牌 → 401；正确令牌（argv 或 env）→ 签名 OK 且验签 OK；
- H6 非回环绑定无令牌拒绝启动；带令牌可启动；
- H7 私钥 644 → 拒绝启动；`--allow-insecure-key-perms` 可覆盖；
- H8 明文私钥路径向后兼容（旧 demo 不受影响）；
- H9 本地进程版 `signing-oracle.mjs` 支持加密私钥（env / `--passphrase-fd 0`），缺口令 exit 2；
- H10 `keygen --encrypt` 缺口令 → exit 2 且不写文件。

## 5. 诚实边界

- **运行时**：口令在预言机进程环境变量/内存中；能读 `/proc/<pid>/environ` 或内存的 root 仍可拿到口令。这层防的是
  「私钥文件被拷走 / 备份 / 快照 / 误传」与「误绑公网」，不是防已拿到主机 root 的攻击者。
- 令牌是共享密钥（Bearer），不是 mTLS / OIDC；传输层隔离仍靠网络（回环 / 安全组 / SSH 隧道）。
- 这仍是 **L2a**（谁签的），不证明「签名时跑的是哪段代码」（L2b TEE，未实现）。
- 硬件密钥（YubiKey / TPM / Secure Enclave）可作为后续：私钥不出硬件、签名需物理触摸；本实现未包含。
- 仍不是生产安全认证；参考实现口径不变。
