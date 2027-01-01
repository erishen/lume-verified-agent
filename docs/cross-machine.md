# 跨物理机器信任根分离（2027-01-01，`make demo-cross-machine`）

> 三台**真实不同物理机、不同内核、不同 root/运维域**：本机 macOS（执行侧 A）↔ 腾讯云 Lighthouse
> `B_HOST`（Ubuntu 24.04，独立验证侧 + 信任根 B）↔ 阿里云 ECS `C_HOST`（Alibaba Cloud Linux 3，
> 第三方见证者 C，不同云厂商）。产物 `evidence/cross-machine/result.json`。

## 1. 信任根分离模型

```
[物理机 A：本机 macOS / 执行侧]                    [物理机 B：腾讯云 Ubuntu / 独立验证侧 + 信任根]
  exec-host.key（chmod 600，只在 A）                 attest.key + ts.key + root.key + ca.key + ca-db（0700 root，只在 B）
  pinned-root.pub / pinned-root-ca.crt + .enrollment.json（带外登记 + 指纹记录）   exec-keys.json（带外注册 A 的公钥，active/rotated/revoked）
  网关 + 工具宿主 → evidence + execution.receipt      root-manifest.json（root.key 签，携带 signer_cert）
                                                    root-ca.crt + 叶子证书 attest.crt / ts.crt / root-leaf.crt
                                                    root-ca.crl（CA 签的吊销列表，摘要入清单）
                                                    ocsp 响应器（127.0.0.1:18080，仅 SSH 隧道可达）

[物理机 C：阿里云 ECS / 第三方见证者（不同云厂商）]
  独立非 root 用户 witness（uid 1001）+ 独立 SSH 密钥（build/witness-ssh.key，0600，只在 A；与 B 的 id_rsa 不同）
  root 只信任独立的 witness-admin 密钥（build/witness-admin-ssh.key，0600，只在 A）——共享 id_rsa 已从 C 的 root 移除
  /home/witness/lume-witness/private/witness.key（0600 witness，只在 C）   root-ca.crt + enrollment.json（C 自己的独立 pin）
  → 独立校验 B 的 root-manifest.json + 工件摘要 + CRL → 签 witness-receipt.json（manifest sha256 / CA 指纹 / epoch）
  A 用 build/pinned-witness.pub 验回执 → WITNESS OK / WITNESS BROKEN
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
**根清单 pin（M8）**：B 用 `root.key` 签 `root-manifest.json`（`attest.pub` / `ts.pub` / `exec-keys.json` 的 sha256+字节数，`epoch` 递增）；A 在**首次带外登记**时把 `root.pub` pin 到本地（`build/pinned-root.pub`，0444，跨轮持久化），之后每轮都只用这个 pin 验签清单并核对拿到的文件摘要——不信任「经 SSH 新拿到的文件」。B 轮换根密钥或清单被改写 → 验签失败，直到运维者显式重新 pin。
**PKI 升级（M9）**：B 上生成自签**根 CA**（`ca.key` 0700 root，只在 B；`ca.crt` 公开），用 CA 给 `attest.key` / `ts.key` / `root.key` 签**叶子证书**（`CA:FALSE`、`digitalSignature`、`codeSigning`、有效期；`notBefore` 回拨 10 分钟以容忍两机时钟偏差），证书公钥必须等于对应 `.pub`；`root-manifest.json` 携带 `signer_cert` 与 `ca_cert_sha256` 并绑定到该 CA。A 在**首次带外登记**时 pin `root-ca.crt`（`build/pinned-root-ca.crt`，0444，跨轮持久化），之后校验：`openssl verify` 链校验（含有效期，可 `--at <epoch>` 测试过期）→ 证书公钥验签清单 → 摘要核对；attest/ts 公钥由叶子证书认证（`pki.mjs verify <cert> --ca <pin> --pub <pub>`）。
**CRL 吊销（M10）**：CA 维护持久化数据库（`$PRIV/ca-db`：`index.txt` / `serial` / `crlnumber` / `openssl.cnf`），`pki.mjs revoke` 记录吊销并 `gen-crl` 签发 `root-ca.crl`（CA 签名；`lastUpdate` 回拨 10 分钟容忍两机时钟偏差），其摘要纳入根清单 `artifacts.ca_crl`。验证侧 `openssl verify -CRLfile -crl_check` 拒绝被吊销叶子证书：吊销 `attest.crt` → `CERT BROKEN (certificate revoked)`；攻击者签的 CRL → BROKEN；旧 CRL 与新清单 → `artifact ca_crl sha256/bytes mismatch`；重新签发 `attest.crt`（新序列号）→ 重新 OK。
**OCSP 在线吊销（M11）**：B 上 `trustroot/ocsp.mjs serve` 监听 `127.0.0.1:18080`（不对外暴露），对 `POST /` 的 DER OCSP 请求用 `openssl ocsp -index <ca-db>/index.txt -CA <ca.crt> -rsigner <ca.crt> -rkey <ca.key>` 生成 **CA 签名**响应（带 nonce，`-ndays 1`）；A 通过 SSH 隧道（`ssh -N -L`）访问，`ocsp.mjs check <cert> --ca <pin CA> --url http://127.0.0.1:<port>` 用 pin 的根 CA 校验响应签名 → `OCSP GOOD` / `OCSP REVOKED`（吊销后**即时**生效，无需重拉 CRL）。
**指纹带外比对 + enrollment 记录（M12）**：`pki.mjs fingerprint <ca.crt>` 在 A、B 两侧各自计算根 CA 证书指纹（`sha256:<hex>`，DER），运维者带外比对一致后才 `pki.mjs enroll` 登记（`build/pinned-root-ca.enrollment.json`：指纹 + `pinned_at` + subject + valid_to，持久化）；每轮 `pki.mjs verify-enrollment --cert <pin> --enrollment <file>` 校验 pin 证书仍与首次登记一致——pin 证书被替换（攻击者 CA）或记录被篡改 → `ENROLLMENT BROKEN`。
**第三方见证者（M13）**：第三台物理机 C（阿里云 ECS，与 B 不同云厂商/不同内核/不同 machine-id）有自己的**见证密钥**（`witness.key`，0700 root，只在 C）与**自己的独立 pin**（`root-ca.crt` 由 A 带外送达，首次登记到 C 的 `private/enrollment.json`）。C 独立跑一遍 `root-manifest.mjs verify --root-ca <C 的 pin> --dir <public>`（证书链 + 有效期 + 摘要 + CRL 吊销）与 `pki.mjs verify-enrollment`，全部通过才用见证密钥签 `witness-receipt.json`（`lume-witness-receipt/1`：`manifest_sha256` / `manifest_epoch` / `ca_fingerprint` / `verified_at` / Ed25519 签名），不通过 → `WITNESS REJECTED`（不签）。A 首次 pin C 的见证公钥（`build/pinned-witness.pub`，0444，持久化），每轮 `witness.mjs verify --receipt --pub <pin> --manifest --ca-cert` 验回执签名并核对清单字节 / CA 指纹 / epoch → `WITNESS OK`；篡改回执、错误见证公钥、篡改清单、篡改工件 → 全 BROKEN / REJECTED。
**独立运维凭据（M14）**：见证角色在 C 上以**专用非 root 用户 `witness`**（uid 1001）运行，A 用**独立的 ed25519 SSH 密钥**（`build/witness-ssh.key`，0600，只在 A）连接，与 B 用的 `id_rsa` 不同；见证公钥**未**安装到 B（B 不能用见证密钥）；B 的 SSH 密钥（`id_rsa`）**不能**以 witness 身份登 C（`Permission denied`）；`witness.key` / `private/` / `enrollment.json` 归 witness 所有（0600/0700/0600），witness 用户不能写 root 的文件。**诚实口径**：C 的 root 仍信任共享密钥（provisioning 路径），C 与 A/B 仍是同一运维者——这是凭据/OS 用户分离，不是独立第三方运维者。
**移除共享密钥对 C 的授权（M15）**：用独立的 **witness-admin** ed25519 密钥（`build/witness-admin-ssh.key`，0600，只在 A，指纹与 B 的 `id_rsa`、见证密钥都不同）作为 C 的 root 管理密钥（provisioning / 维护），随后从 C 的 `/root/.ssh/authorized_keys` 移除共享 `id_rsa` 那一行（备份 `authorized_keys.pre-separation` 保留在 C）；结果：**B 的 SSH 密钥不能登录 C（root 与 witness 都是 `Permission denied`）**，witness-admin 公钥也未安装到 B。C 的 root 另有 `backup-pull` 密钥（与本项目无关，未动）。
**根 CA 轮换的双 pin 过渡（M16）**：B 轮换根 CA（`rotate-ca` → `lume-root-ca-2`）后，A 拉取新 `root-ca.crt` 并与 B 侧独立计算的指纹带外比对（`pki.mjs fingerprint` / `remote.sh root-ca-fingerprint`）；运维者用 `pki.mjs enroll --cert <new> --enrollment <file> --as next` 把新 CA 登记为 **next pin**（enrollment 记录同时保留 current 旧 pin 与 next 新 pin）；过渡期 `root-manifest.mjs verify <manifest> --root-ca <pinned old> --next-ca <new> --dir` 在清单 CA 绑定匹配 next pin 时用它校验（输出 `pin=next`），**只用旧 pin 仍拒绝**；攻击者 CA 作 next pin → `CA binding does not match`；篡改 next 登记记录 → `ENROLLMENT BROKEN`；`pki.mjs promote-enrollment` 显式退役旧 pin（新指纹成为 current，旧指纹入 `history`，旧 pin 从此不再通过校验）。
**测试驱动稳健性**：B 的 SSH 网关在密集连接下会瞬断（`Connection closed/reset`）——测试脚本用 **SSH 连接复用**（`ControlMaster=auto` + `ControlPath=/tmp/lume-ssh-%C` + `ControlPersist=120`）把每台主机的连接收敛为一条 master（12 连发 0 失败），并对瞬时错误重试 3 次（1s/2s 退避）；**负例强制独立连接**（`ControlMaster=no` + `ControlPath=none`，且放在 `ControlMaster=auto` 之前——`ssh` 的 `-o` 首次取值生效）。
**验证侧隔离**：B 上以 `unshare -n`（无网络命名空间）+ `setpriv --reuid=65534 --regid=65534`（nobody）+ 0444 只读 bundle 运行，bundle 只含验证侧组件与原始数据，不含任何 `.key` 或 `gateway/`、`sandbox/` 代码。

## 2. 文件

| 文件 | 角色 |
|---|---|
| `scripts/test-cross-machine.mjs` | 本地驱动：身份校验、bundle 准备、SSH/SCP 编排（连接复用 + 瞬断重试）、83 断言 |
| `trustroot/root-manifest.mjs` | 根清单：`keygen` / `create`（root.key 签 attest.pub/ts.pub/exec-keys.json 摘要，可携带 `signer_cert`）/ `verify --root-pub`（裸公钥 pin）/ `verify --root-ca [--next-ca] [--at]`（PKI：证书链 + 有效期 + 摘要；`--next-ca` 为轮换过渡期的 next pin） |
| `trustroot/ocsp.mjs` | OCSP 响应器（`serve`：127.0.0.1，CA 签响应）与查询端（`check --ca --url`：验响应签名 → GOOD / REVOKED） |
| `trustroot/witness.mjs` | 第三方见证者：`keygen`（见证密钥）/ `attest`（用 C 自己的 pin 独立校验清单 + 摘要 + CRL → 签 `lume-witness-receipt/1`；失败 `WITNESS REJECTED`）/ `verify`（A 用 pin 的见证公钥验回执 + 核对 manifest sha256 / CA 指纹 / epoch → `WITNESS OK` / `WITNESS BROKEN`） |
| `trustroot/pki.mjs` | X.509 PKI：`fingerprint`（sha256(DER)）/ `enroll [--as next]` / `verify-enrollment [--as next]` / `promote-enrollment`（pin 指纹记录、next pin 登记与退役）；`init-ca`（自签根 CA，notBefore 回拨 10 分钟）/ `init-db`（持久化 CA 数据库）/ `issue`（给 attest/ts/root 密钥签叶子证书，校验证书公钥 == `.pub`）/ `revoke` / `gen-crl`（CRL，lastUpdate 回拨 10 分钟）/ `verify --crl`（链 + 有效期 + CRL 吊销 + 公钥匹配） |
| `scripts/cross-machine-remote.sh` | 远端信任根初始化、带外公钥注册、根清单刷新/轮换、CA 签发/轮换/吊销、CRL 签发、OCSP 响应器启停、远端签名、隔离验证与负例 |
| `scripts/cross-machine-witness.sh` | 见证者 C 的远端脚本（以 `witness` 用户运行）：`init`（见证密钥）/ `pin-ca`（C 的首次带外登记）/ `attest`（签见证回执）/ `witness-pub` / `ca-fingerprint` |
| `attestation/lib.mjs` | `attestationPayload` 排除 `trusted_timestamp`（与 sign/stamp 顺序解耦） |
| `attestation/signing-oracle.mjs`、`trustroot/trusted-ts.mjs` | 支持 `--pub` 分目录信任根（私钥与公钥分目录存放） |

## 3. 结果（83/83 断言）

| 断言 | 结果 |
|---|---|
| M1 两台物理机身份不同（hostname / kernel / machine-id） | ✓ `Darwin arm64` vs `Linux x86_64` |
| M2 私钥分机持有；verify-side bundle 无执行侧代码/无私钥 | ✓ |
| M3 带外 `exec-host.pub` 注册为 B keyring active | ✓ |
| M4 B 的信任根签 attestation + 可信时间戳（私钥从不出 B） | ✓ |
| M5 B 隔离验证：CONTRACT INTACT / ATTESTATION OK / RECEIPT OK / VALID / ACCEPT / append-log / store | ✓ `UID=65534 NET=net:[...]` |
| M6 篡改证据 → 契约 / 验签 / 回执 / 时间戳全部 BROKEN | ✓ |
| M7 keyring 轮换为攻击者密钥 → 旧回执 RECEIPT BROKEN（rotated 不受信） | ✓ |
| M8 根清单 + 根公钥带外 pin：`ROOT MANIFEST OK`（epoch + 3 摘要一致） | ✓ |
| M8 负例：篡改清单 / 错误 pin（攻击者根）/ 注入 keyring 条目 / B 轮换根密钥 → 全部 BROKEN | ✓ 4/4 |
| M8 恢复根密钥后 → 重新 `ROOT MANIFEST OK` | ✓ |
| M9 根 CA 私钥只在 B（`ca.key` 在 B 私有目录；A 只有 0444 的 `pinned-root-ca.crt`） | ✓ |
| M9 `attest.crt` / `ts.crt` / `root-leaf.crt` 链到 pin 的根 CA 且公钥 == 验签用 `.pub` | ✓ `CERT OK` ×3 |
| M9 根清单 PKI 模式校验（证书链 + 有效期 + 摘要）→ `ROOT MANIFEST OK` | ✓ |
| M9 负例：证书过期（`--at` 5 年后）→ 链/有效期 BROKEN | ✓ |
| M9 负例：攻击者 CA（自签）→ CA 绑定不符 / 链失败 | ✓ |
| M9 负例：篡改清单（PKI 模式）→ 证书公钥验签 INVALID | ✓ |
| M9 负例：B 轮换根 CA（lume-root-ca-2）→ 新证书链被旧 pin 拒绝；恢复后重新 OK | ✓ |
| M10 CA 签的 CRL（`root-ca.crl`，ED25519 签名）存在且摘要入根清单（`artifacts=4`） | ✓ |
| M10 叶子证书在 CRL 检查下 `CERT OK`（`CRL checked`） | ✓ |
| M10 负例：吊销 `attest.crt` → `CERT BROKEN (certificate revoked)`；旧 CRL 对新清单 → `artifact ca_crl mismatch` | ✓ |
| M10 负例：攻击者签的 CRL → 验证失败 | ✓ |
| M10 重新签发 `attest.crt`（新序列号，不在 CRL）→ `CERT OK` + 根清单 PKI 校验 OK | ✓ |
| M11 B 上 OCSP 响应器（仅 127.0.0.1）启动，A 经 SSH 隧道可达 | ✓ |
| M11 当前 `attest.crt` → `OCSP GOOD`（响应签名经 pin 根 CA 校验） | ✓ |
| M11 负例：吊销后即时 `OCSP REVOKED`（在线状态，无需重拉 CRL） | ✓ |
| M11 负例：攻击者 CA 作 issuer → `OCSP CHECK FAILED` | ✓ |
| M11 重新签发 → `OCSP GOOD` | ✓ |
| M12 A/B 两侧根 CA 证书指纹独立计算一致（可带外比对） | ✓ |
| M12 首次带外登记记录（指纹 + pinned_at）持久化，pin 证书与记录一致 → `ENROLLMENT OK` | ✓ |
| M12 负例：pin 证书被替换（攻击者 CA）→ `ENROLLMENT BROKEN (fingerprint mismatch)` | ✓ |
| M12 负例：登记记录被篡改 → `ENROLLMENT BROKEN` | ✓ |
| M13 第三台不同物理机（阿里云 ECS；hostname / kernel / machine-id 与 A、B 都不同） | ✓ |
| M13 见证密钥只在 C（`witness.key` 0700 root），verify-side bundle 部署到 C | ✓ |
| M13 C 有自己的独立 pin（带外登记 `ENROLLMENT OK`，指纹与 A/B 一致） | ✓ |
| M13 A 首次 pin C 的见证公钥（`build/pinned-witness.pub`，0444，持久化） | ✓ |
| M13 C 用自己 pin 独立校验 B 的根清单 + 工件摘要 + CRL → `WITNESS ATTESTED`（回执绑定 manifest sha256 / CA 指纹 / epoch） | ✓ |
| M13 A 用 C 的 pin 公钥验回执 → `WITNESS OK` | ✓ |
| M13 负例：篡改回执 → `WITNESS BROKEN (signature INVALID)`；错误见证公钥 → BROKEN | ✓ |
| M13 负例：篡改清单（epoch+1）→ C 侧 `WITNESS REJECTED`（不签回执）；篡改工件（attest.pub）→ REJECTED | ✓ |
| M13 恢复工件后重新见证 → `WITNESS OK` | ✓ |
| M14 C 上专用非 root 见证用户（uid ≠ 0）+ 独立 SSH 密钥（指纹与 B 的 `id_rsa` 不同），见证目录/密钥归 witness 所有 | ✓ |
| M14 B 的 SSH 密钥（`id_rsa`）不能以 witness 身份登 C（`Permission denied`） | ✓ |
| M14 见证 SSH 密钥未安装到 B（B 不能用见证密钥） | ✓ |
| M14 witness 用户不能写 root 的文件（非 root 角色） | ✓ |
| M15 C 的 root 不再授权共享密钥（已移除，C 上保留 `authorized_keys.pre-separation` 备份） | ✓ |
| M15 B 的 SSH 密钥（`id_rsa`）彻底无法登录 C（root 与 witness 均 `Permission denied`） | ✓ |
| M15 C 的 root 只能用独立的 witness-admin 密钥访问（与 B 的密钥、见证密钥都不同） | ✓ |
| M15 witness-admin 公钥未安装到 B | ✓ |
| M16 B 轮换根 CA（`lume-root-ca-2`），A 的 next pin 指纹与 B 一致（可带外比对） | ✓ |
| M16 next pin 写入 enrollment（current = 旧 pin、next = 新 pin，两者均可校验） | ✓ |
| M16 过渡期：旧 pin + 登记的 next pin 验新清单 → `ROOT MANIFEST OK (pin=next)`（链 + 摘要 + CRL） | ✓ |
| M16 负例：不带 `--next-ca` 时旧 pin 单独仍拒绝轮换后的清单 | ✓ |
| M16 负例：攻击者 CA 作 next pin → `CA binding does not match` | ✓ |
| M16 负例：篡改 next 登记记录 → `ENROLLMENT BROKEN` | ✓ |
| M16 `promote-enrollment` 退役旧 pin：新 pin 成为 current、旧 pin 被拒、旧指纹入 `history` | ✓ |
| M16 恢复 B 的 CA 与 A 的 enrollment → 原 pin 重新验证 OK | ✓ |

## 4. 诚实口径

- **已达成**：两台不同物理机、不同 OS 内核、不同 root/运维域；执行侧与验证侧私钥物理分离；带外公钥注册与轮换；远端无网络 + 非 root 隔离验证；远端 append-only 日志 + 只读 Evidence 存储。
- **本轮强化（M9）**：根 pin 从裸公钥（TOFU）升级为 **X.509 根 CA 证书链**——有效期窗口、证书公钥与 `.pub` 绑定、CA 轮换即失效；两机时钟偏差由 `notBefore` 回拨 10 分钟容忍（签发/校验仍按真实时间）。
- **本轮强化（M10）**：CA 数据库 + CRL 吊销——`revoke` 记录吊销、`gen-crl` 签发 CA 签名 CRL（摘要入根清单），验证侧 `-crl_check` 拒绝被吊销叶子证书；攻击者 CRL / 旧 CRL 均被拒。
- **本轮强化（M11）**：OCSP 式在线吊销——B 上响应器（仅 127.0.0.1，经 SSH 隧道）用同一 CA 数据库生成 CA 签名响应，A 以 pin 的根 CA 校验响应签名，吊销即时生效。
- **本轮强化（M12）**：pin 的 TOFU 增加了可操作环节——A/B 两侧指纹独立计算 + 带外比对 + 持久化 enrollment 记录；pin 文件被静默替换可被发现。
- **本轮强化（M13）**：引入**第三台物理机 C（阿里云 ECS，不同云厂商）作为独立见证者**——C 有自己的见证密钥与独立 pin，独立校验 B 的根清单 + 工件摘要 + CRL 并签见证回执（manifest sha256 / CA 指纹 / epoch），A 用 pin 的见证公钥验回执；篡改回执 / 错误见证公钥 / 篡改清单 / 篡改工件 → 全 BROKEN / REJECTED。
- **仍未达成（PKI）**：无公网 OCSP 端点（无 TLS 终止 / OCSP stapling）；无第三方 CA / 交叉签名；根 CA 证书 pin 仍是首次带外登记（指纹比对仍是人工步骤）。
- **本轮强化（M14）**：见证角色凭据分离——C 上专用非 root 用户 `witness` + 独立 SSH 密钥（与 B 的 `id_rsa` 不同）；B 的密钥不能以 witness 身份登 C，见证密钥未安装到 B；见证私钥/目录/登记记录归 witness 所有（0600/0700）。
- **本轮强化（M15）**：C 的 root 不再信任共享密钥——改用独立的 witness-admin 密钥（provisioning 路径），共享 `id_rsa` 已移除（备份留在 C）；B 的 SSH 密钥彻底不能登录 C。
- **本轮强化（M16）**：根 CA 轮换的**双 pin 过渡**——新 CA 经带外指纹比对后登记为 next pin，过渡期旧 pin + next pin 验签（`pin=next`），`promote-enrollment` 显式退役旧 pin（旧指纹入 history）；不带 next pin 的旧 pin 仍拒绝、攻击者 next pin 仍被拒。
- **仍未达成（见证者）**：C 与 A/B 仍是**同一运维者**（同一人持有 witness / witness-admin / B 三把密钥），C 拿到的 B 工件由 A 经 SSH 中转——不是独立第三方运维者；C 的见证密钥与 pin 也是首次带外登记（TOFU）。
- **上一轮强化**：B 的信任根文件不再「经 SSH 拿到即信任」——`root-manifest.json` 由 B 的根私钥签名，A 用**首次带外登记并持久化**的 `root.pub` 验签 + 核对摘要；清单被改写、注入 keyring 条目、错误 pin、根密钥轮换均被拒。
- **仍未达成**：根公钥 pin 是**首次登记（TOFU）**——首次 pin 本身仍经 SSH 带外完成，无独立 PKI 证书链 / 硬件信任根 / HSM；跨机传输的真实性仍依赖 **SSH 主机/用户密钥**（非硬件信任根 / 独立 PKI / HSM）；远端隔离基于 **OS 命名空间**（`unshare -n` + nobody），不是硬件 TEE；B 的信任根私钥由同一运维者通过 SSH 管理，不引入独立第三方运维者。
- **可复现**：在业务低峰运行 `make demo-cross-machine`（默认 `root@B_HOST`，可 `--remote user@host` 覆盖；见证者默认 `witness@C_HOST`，可 `LUME_WITNESS_HOST` 覆盖）；脚本只在 `/opt/lume-crossmachine` 下操作，不触碰已有容器与服务。
