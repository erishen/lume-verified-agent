# 跨物理机器信任根分离（2027-01-01，`make demo-cross-machine`）

> 两台**真实不同物理机、不同内核、不同 root/运维域**：本机 macOS（执行侧 A）↔ 腾讯云 Lighthouse
> `B_HOST`（Ubuntu 24.04，独立验证侧 + 信任根 B）。产物 `evidence/cross-machine/result.json`。

## 1. 信任根分离模型

```
[物理机 A：本机 macOS / 执行侧]                    [物理机 B：腾讯云 Ubuntu / 独立验证侧 + 信任根]
  exec-host.key（chmod 600，只在 A）                 attest.key + ts.key（0700 root，只在 B）
  网关 + 工具宿主 → evidence + execution.receipt      exec-keys.json（带外注册 A 的公钥，active/rotated/revoked）
                    │                                        ▲
                    └─ evidence / exec-host.pub ──SSH/SCP───┘（带外公钥与证据分开发送）
                                                           │
                                        unshare -n + setpriv --reuid=65534（nobody）
                                        + 只读 verify-side bundle（无执行侧代码、无私钥）
                                        → verify-contract / verify-attestation --pub
                                          / verify-receipt --keyring / trusted-ts --pub
                                          / evaluate-plugins / append-log / evidence-store
```

**私钥切分**：执行宿主私钥从不出 A；attestation 与可信时间戳私钥从不出 B。
**带外信任根**：A 的 `exec-host.pub` 单独传输并在 B 的 keyring 注册为 active；B 的 `attest.pub`/`ts.pub` 留在 B 验证侧目录。
**验证侧隔离**：B 上以 `unshare -n`（无网络命名空间）+ `setpriv --reuid=65534 --regid=65534`（nobody）+ 0444 只读 bundle 运行，bundle 只含验证侧组件与原始数据，不含任何 `.key` 或 `gateway/`、`sandbox/` 代码。

## 2. 文件

| 文件 | 角色 |
|---|---|
| `scripts/test-cross-machine.mjs` | 本地驱动：身份校验、bundle 准备、SSH/SCP 编排、26 断言 |
| `scripts/cross-machine-remote.sh` | 远端信任根初始化、带外公钥注册、远端签名、隔离验证与负例 |
| `attestation/lib.mjs` | `attestationPayload` 排除 `trusted_timestamp`（与 sign/stamp 顺序解耦） |
| `attestation/signing-oracle.mjs`、`trustroot/trusted-ts.mjs` | 支持 `--pub` 分目录信任根（私钥与公钥分目录存放） |

## 3. 结果（26/26 断言）

| 断言 | 结果 |
|---|---|
| M1 两台物理机身份不同（hostname / kernel / machine-id） | ✓ `Darwin arm64` vs `Linux x86_64` |
| M2 私钥分机持有；verify-side bundle 无执行侧代码/无私钥 | ✓ |
| M3 带外 `exec-host.pub` 注册为 B keyring active | ✓ |
| M4 B 的信任根签 attestation + 可信时间戳（私钥从不出 B） | ✓ |
| M5 B 隔离验证：CONTRACT INTACT / ATTESTATION OK / RECEIPT OK / VALID / ACCEPT / append-log / store | ✓ `UID=65534 NET=net:[...]` |
| M6 篡改证据 → 契约 / 验签 / 回执 / 时间戳全部 BROKEN | ✓ |
| M7 keyring 轮换为攻击者密钥 → 旧回执 RECEIPT BROKEN（rotated 不受信） | ✓ |

## 4. 诚实口径

- **已达成**：两台不同物理机、不同 OS 内核、不同 root/运维域；执行侧与验证侧私钥物理分离；带外公钥注册与轮换；远端无网络 + 非 root 隔离验证；远端 append-only 日志 + 只读 Evidence 存储。
- **仍未达成**：跨机传输的真实性仍依赖 **SSH 主机/用户密钥**（非硬件信任根 / 独立 PKI / HSM）；远端隔离基于 **OS 命名空间**（`unshare -n` + nobody），不是硬件 TEE；B 的信任根私钥由同一运维者通过 SSH 管理，不引入独立第三方运维者。
- **可复现**：在业务低峰运行 `make demo-cross-machine`（默认 `root@B_HOST`，可 `--remote user@host` 覆盖）；脚本只在 `/opt/lume-crossmachine` 下操作，不触碰已有容器与服务。
