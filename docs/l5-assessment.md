# L5 自评报告（证据驱动，`make l5-report`）

> 生成：`node scripts/l5-report.mjs`（读 `evidence/<demo>/result.json` → 写 `evidence/l5-report.json`）。
> L5 = **跨信任域可信执行**：验证侧独立于执行侧，且验证侧的信任不来自执行侧。

## 1. 子项 → 证据映射

| 子项 | 描述 | 证据（可复跑） | 断言 / 检查项 |
|---|---|---|---|
| L5.1 | 验证侧独立于执行侧（验证侧不依赖执行侧、私钥只在服务端、外部公钥） | `scripts/trust-domain-check.mjs` | 边界自检 |
| L5.2 | 跨管理域分离（容器化：预言机私钥隔离 + 验证容器无网络/只读/无执行代码） | `make demo-cross-domain` | 20/20 |
| L5.3 | 执行宿主容器化分离（私钥只在执行宿主、回执签名，网关不持私钥） | `make demo-exec-host-domain` | 16/16 |
| L5.4 | 执行宿主密钥轮换/撤销（带外 keyring 只信任 active） | `make demo-exec-key-rotation` | 13/13 |
| L5.5 | 网关证据接入 TR-2 可信根存储（append-only 日志 + 只读存储 + 可信时间戳） | `make demo-gateway-trustroot` | 10/10 |
| L5.6 | 客户端会话日志 ↔ 网关观察交叉校验（打破同源自指） | `make demo-client-log-crosscheck` | 9/9 |
| L5.7 | 官方 MCP SDK 路径（协议层由 SDK 承担，复用参考运行时） | `make demo-mcp-sdk` | 11/11 |
| L5.8 | 跨物理机器信任根分离（两台真实物理机；根清单 pin + X.509 根 CA 证书链 + CRL + OCSP + 根 CA 轮换双 pin 过渡） | `make demo-cross-machine` | 83/83 |
| L5.9 | 第三方见证者（第三台物理机 C：阿里云 ECS，不同云厂商；独立 pin + 独立校验根清单/摘要/CRL + 见证回执） | `make demo-cross-machine`（`witness_*` 检查项） | 11/11 |

> 注：`evidence/<demo>/result.json` 的 `checks` 是汇总布尔项（cross-machine 的检查项按前缀归 L5.8 / L5.9），断言数见各 demo 输出与对应文档（上表右侧列为文档记录的断言数）。

## 2. 评级

**评级：Partial（主项达成，生产级信任根缺口仍在）**

- 全部 9 个子项的证据全绿（`l5-report.mjs` exit 0）。
- 评级**保持 Partial**：下面 5 条边界没有达成之前，不应对外标 Implemented；若标，边界声明必须随评级一起出现。

## 3. 仍未达成的边界

1. **独立第三方运维者**：执行侧 A（本机 macOS）、验证侧 B（腾讯云）与见证者 C（阿里云 ECS）由同一运维者管理（同一人持有 witness / witness-admin / B 三把密钥）；见证角色已分离为 C 上的非 root 用户 `witness` + 独立 SSH 密钥，C 的 root 改用独立 witness-admin 密钥（共享 `id_rsa` 已移除，B 的密钥无法登录 C），但 C 拿到的 B 工件由 A 经 SSH 中转（见证回执只证明 C 在自己的 pin 下独立校验了清单字节）。
2. **硬件信任根**：跨机传输真实性依赖 SSH 主机/用户密钥（非硬件信任根 / HSM）。
3. **硬件 TEE**：远端隔离是 OS 命名空间（`unshare -n` + nobody），非硬件隔离执行。
4. **TOFU pin**：根公钥 / 根 CA 证书 pin 为首次带外登记，首次 pin 经 SSH 完成。
5. **无公网 OCSP 端点 / 第三方 CA**：OCSP 响应器仅绑 `127.0.0.1`、经 SSH 隧道查询；无 TLS 终止 / OCSP stapling / 交叉签名。

## 4. 何时可升级为 Implemented

- 引入**独立运维者**（验证侧 / 见证者由不同凭据/账户的人管理——C 已用不同云厂商的主机，但仍是同一运维者）；
- 或把**根 pin 换成硬件信任根 / HSM**（根密钥不出 HSM、pin 走硬件证明）；
- 或把**远端验证侧放进硬件 TEE**（远程证明替代 OS 命名空间隔离）；
- 或对外提供**公网 OCSP / 第三方 CA 交叉签名**。

以上任一达成后重跑 `make l5-report` 并更新本文件与文章 L5 行。
