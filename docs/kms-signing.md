# 云 KMS 托管签名私钥（L2a 加固）

> 校验：`make demo-kms-signing`（`scripts/test-kms-signing.mjs`，30 断言）。真实云端：`bash scripts/kms-live-check.sh aliyun|tencent`。
> 位置：`attestation/kms-proxy.mjs`（云 KMS 适配器）+ `attestation/signing-oracle-server.mjs --kms-url`。

## 1. 为什么

L2a 签名预言机已做到「私钥只在预言机服务端进程/文件（chmod 600），客户端从不接触」。
但私钥仍然是**主机上的一个文件**：root 能读、能拷走、能离线伪造历史 evidence。

KMS 托管把这一层再抬一级：**私钥只存在于云 KMS 内，从不导出**；主机上只有调用凭据（AK/SK，
可轮转、可限权、可审计），签名动作发生在云上，主机只能拿到签名结果。这是 L2a 的**加固**，
不是 L2b：KMS 不证明「签名时跑的是什么代码」，只保证「私钥不在主机上」。

```
evidence ──▶ signing-oracle-server.mjs --kms-url  （不持私钥，只转发 32B SHA-256 摘要）
                 │
                 ▼
            kms-proxy.mjs ──TC3 / ACS3──▶ 云 KMS（私钥在此，只返回签名）
                 │
                 ▼
      evidence.attestation {algo, signer:"remote-signing-oracle+kms", key_id, key_source, signature}
                 │
                 ▼
      verify-attestation.mjs --pub <KMS 导出的公钥 PEM>  → ATTESTATION OK
```

## 2. 适配器

`attestation/kms-proxy.mjs` 对预言机暴露最小接口：`GET /pubkey`、`GET /info`、`POST /sign {payload_b64}`。

| provider | 签名 API | 算法 | 备注 |
|---|---|---|---|
| `mock` | 本地密钥（仅 CI/演示） | Ed25519 或 ECDSA P-256 | 私钥只在 kms-proxy 进程内，预言机进程不接触 |
| `tencent` | `SignByAsymmetricKey`（TC3-HMAC-SHA256） | `ECC_P256_R1` + `MessageType=DIGEST` | 腾讯 KMS 的 `ED25519` 要求原文 ≤4096 字节，evidence 会超，故用 ECC |
| `aliyun` | `DescribeKey` → `GetPublicKey` → `AsymmetricSign`（ACS3-HMAC-SHA256，**RPC 风格：参数走 query、body 为空**） | `EC_P256` + `ECDSA_SHA_256` + `Digest`（响应字段 `Value`） | 阿里 KMS 的 Ed25519 是 Ed25519ph，不能当纯 Ed25519 验签，故用 ECDSA |

因此 `attestation/lib.mjs` 增加按公钥类型分派的 `signWithKey` / `verifyWithKey` / `keyAlgo`
（Ed25519 → EdDSA；EC prime256v1 → ECDSA-SHA256）。`verify-attestation.mjs` 的 `--pub`
接受两类公钥；Ed25519 路径与既有证据完全兼容。

## 3. 用法

```bash
# 1) 云上创建非对称签名密钥（KeyUsage=SIGN/VERIFY，EC_P256），导出公钥 PEM → 带外分发给验证侧
#    阿里云: aliyun kms CreateKey --KeySpec EC_P256 --KeyUsage SIGN/VERIFY
#    腾讯云: tccli kms CreateKey --KeyUsage ASYMMETRIC_SIGN_VERIFY_ECC --KeySpec ECC_P256_R1

# 2) 启动适配器（AK/SK 只给 kms-proxy；预言机进程没有任何密钥文件）
ALIBABA_CLOUD_ACCESS_KEY_ID=... ALIBABA_CLOUD_ACCESS_KEY_SECRET=... \
  node attestation/kms-proxy.mjs --provider aliyun --key-id <KeyId> --region cn-hangzhou --port 8735

# 3) 预言机走 KMS
node attestation/signing-oracle-server.mjs --kms-url http://127.0.0.1:8735 --port 8734

# 4) 客户端签名 + 第三方验签
node attestation/oracle-client.mjs sign evidence/x.json --url http://127.0.0.1:8734 -o evidence/x.signed.json
node attestation/verify-attestation.mjs verify evidence/x.signed.json --pub build/kms.pub
```

本地闭环（无云凭据）：`make demo-kms-signing`。

## 4. 已验证 / 未验证（诚实口径）

- **真实云端探测结果（2026-01，用本机已配置的 CLI 凭据）**：
  - 阿里云（`aliyun` profile，cn-shanghai，root AK）：KMS 已开通，`ListKeys` 返回 0 条；`CreateKey --KeySpec EC_P256` 返回
    `InvalidParameter: KeySpec is not valid`——**阿里云 KMS 2.0 需先购买并启用 KMS 实例**（软件密钥管理实例 2,499 元/月，
    按量 30 元/天；企业实名新用户可试用 1 个月），默认密钥只支持云产品服务端加密，不能签名；
  - 腾讯云（`tccli`，ap-shanghai）：`KMS is not activated for the accessed account`——当前 KMS 仅售专业版 7,699 元/月；
  - 结论：**真实云端调用因账号未购买 KMS 实例而未完成**（成本原因，不是代码原因）。`scripts/kms-live-check.sh` 已就绪：
    开通/试用实例后执行 `bash scripts/kms-live-check.sh aliyun [--key-id <KeyId>]` 即可跑通并产出 `ATTESTATION OK`。
  - 探测过程中用真实 API 发现并修正了两处协议错误：阿里云 KMS 是 RPC 风格（参数走 query、body 空字符串），
    且 `AsymmetricSign` 的响应字段是 `Value` 而非 `Signature`。
- **已验证**（`make demo-kms-signing`，30/30）：
  - K1 mock KMS（EC P-256）：预言机不持私钥 → 签名 → `verify-attestation` ACCEPT；篡改 evidence / 换公钥 → BROKEN；
  - K2 mock KMS（Ed25519）：向后兼容；
  - K3 腾讯云适配器：本地 mock 端点**独立重算 TC3-HMAC-SHA256** 校验每个请求的 `Authorization`，并核对 KMS 只收到 32 字节摘要（`MessageType=DIGEST`）、`Algorithm=ECC_P256_R1` → 验签 ACCEPT / 篡改 BROKEN；
  - K4 阿里云适配器：本地 mock 端点**独立重算 ACS3-HMAC-SHA256**，核对 `KeyVersionId` + `ECDSA_SHA_256` + 摘要 → 验签 ACCEPT / 篡改 BROKEN；
  - K5 审计：`--kms-url` 路径不读任何密钥文件。
- **未验证**：**未用真实云凭据调用过生产 KMS**（本环境无 AK/SK）。协议按官方文档实现并用独立校验器验证了请求签名与摘要流程；
  首次接真实账号时，预期要确认的只有两处：腾讯云 `SignByAsymmetricKey` 的 `Message`/`MessageType` 字段是否按 Base64 摘要传递、
  阿里云 `AsymmetricSign` 返回签名的编码（本实现按 Base64 → hex 解码，DER 格式，Node `verify` 可直接验）。
- **不变**：attestation 仍是附加字段，不改 `events[]`/`chain`；契约仍 INTACT；`verify-attestation` 仍强制外部 `--pub`。
- **边界**：KMS 托管不改变 L2a 的证明内容——它证明「谁签的」，不证明「签名时跑的是哪段代码」（那是 L2b TEE 的事，仍未实现）。

## 5. 与 L2b 的关系

| | 私钥在哪 | 证明什么 | 状态 |
|---|---|---|---|
| L2a 本机文件 | 预言机主机 `chmod 600` | 谁签的 | 已实现 |
| **L2a + KMS（本文）** | 云 KMS，不导出 | 谁签的 + 私钥不在主机上 | 适配器已实现（mock 端点验证），生产调用未验证 |
| L2b TEE | 主机内（但环境被硬件度量） | 谁签的 + 签名时跑的是哪段代码 | 未实现（需 TDX/SGX 实例） |

TDX/SGX 实例上的推荐形态：TEE 里只放**验证侧 + 签名**（TCB 越小越好），私钥仍可放 KMS，
两者可叠加。
