# 兼容性与测试范围

**[English](compatibility.md)** · **简体中文** · [中文 README](../README.zh-CN.md) · [English README](../README.md)

仅面向 **macOS 14+ / Apple Silicon**。

## 协议支持范围

| 协议 | 支持 | 不支持 |
| --- | --- | --- |
| H3C SSL | 账号密码、H3C v7 登录、认证域、`NET_EXTEND`、断网/休眠重连 | 短信、验证码、SSO、客户端证书、终端准入 |
| OpenVPN | 内置 OpenVPN 3 Core、TCP/UDP、IPv4 TUN 分流、加密私钥/PKCS#12、静态 OTP、`tls-auth`/`tls-crypt`/`tls-crypt-v2`、HTTP 代理 | TAP、全隧道、运行时动态二次认证、SOCKS 代理 |

## H3C SSL

- **TLS 后端**：`TLS 1.2` 走 macOS Secure Transport，`TLS 1.2 或更高版本` 走 rustls；连接与重连全程固定所选后端，不自动降级。
- **证书验证（设置 → H3C SSL）**：
  - **关闭验证（默认）**：对齐 `VERIFYSERVER=0`，仍加密并验握手签名，但跳过证书链、主机名、有效期及 macOS `-67901` 有效期跨度检查，仅用于可信网络。
  - **系统验证**：走系统信任链并核对首次确认的 SHA-256 指纹；网关换证需重新确认并重输密码。若遇 `-67901`（证书有效期过长），需管理员更换网关证书。
  - **指定证书或指纹**：锁定管理员提供的单张叶证书（PEM/DER）或 64 位 SHA-256 指纹。
  - **检查证书** 仅做 TLS 握手，不发送账号密码；切换验证模式会隔离已存钥匙串凭据。
- **重连与休眠恢复**：开启自动重连后，短时断网按 `1 → 2 → 4 → 8 → 16 → 30s` 退避重试；盒盖休眠唤醒后会主动触发重连，若会话已过期且钥匙串存有密码，会自动重新登录（证书或验证模式有变化时停止并提示）。
- **本地文件**：`~/Library/Application Support/iNodeClientRust/` 下存放 `config.cfg`（配置）、`gateway-fingerprints.json`（指纹）和 `last-session-log.json`（上次连接日志），均不含密码。

## OpenVPN

- **手动配置**：主界面仅保留网关（含可点击 TCP/UDP 胶囊）与凭据输入（隐藏 CA 证书行，与 H3C SSL 及 Tunnelblick 风格一致）；协议、认证方式、**服务器证书验证**（默认**关闭验证**，无需导入 CA，也支持切换为 **CA 证书验证** 或 **SHA-256 指纹** `peer-fingerprint`）以及折叠的「高级协议选项」（TLS 最低版本默认不限制/自动协商、可选 `verify-x509-name`、`tls-auth`/`tls-crypt`/`tls-crypt-v2`、数据加密与摘要算法、证书兼容等级、旧算法兼容、连接超时、MTU/`mssfix`、Keepalive、HTTP 代理）均统一在「设置 → OpenVPN」配置。私钥、私钥口令与代理密码仅留内存不落盘。
- **导入 `.ovpn`**：需独立 UTF-8 配置（≤ 256 KiB，单行 ≤ 512 字节含换行），导入时由 OpenVPN 3 Core 本地预检通过才生效。纯客户端证书免密配置在主界面隐藏账号与密码行。
  - 必需：`client`、`dev tun`、`remote`（或 `<connection>` 块）、内联 `<ca>`（或 `peer-fingerprint`）；认证支持内联 `<cert>` + `<key>`（含加密私钥）、无路径的 `auth-user-pass`、静态 OTP（`static-challenge`）或组合。
  - 兼容常见企业与 Pritunl/跨平台指令：`tls-client`、`ns-cert-type server`、`mute-replay-warnings`、`persist-remote-ip`、`block-outside-dns`、`comp-lzo no`、`compress stub/stub-v2`、`allow-compression no`、`tls-cert-profile`、`dhcp-option`（仅兼容导入，不修改系统 DNS）、`setenv CLIENT_CERT 0` / `setenv opt block-outside-dns` / `setenv UV_*`、`push-peer-info`、`max-routes` 及 `<connection>` 多入口块。
  - 支持在「设置 → OpenVPN」中按配置独立设置**服务器证书验证**（默认按 `.ovpn` 内嵌 CA / `peer-fingerprint` 校验，可信内网也可按需切换为「关闭验证」）、断网自动重连、覆盖传输协议（跟随配置 / 强制 TCP / 强制 UDP）、超时、旧证书/旧算法兼容与 HTTP 代理。
  - 拒绝：`rport`、`fragment`、外部文件引用、脚本、插件、管理接口、符号链接及多硬链接文件。
  - 导入成功后会自动在 `~/Library/Application Support/iNodeClientRust/openvpn/` 生成权限为 `0600` 的独立 `.ovpn` 副本（原文件移动或删除不影响连接）；可通过「打开目录」直接编辑副本，保存后点击「重新加载」重新校验并生效；移除连接时仅清理该托管副本，不影响外部原文件。偏好中只保存文件路径、SHA-256 摘要、可选账号与非敏感连接参数；勾选「保存密码」时密码按配置摘要与验证模式隔离存入本机钥匙串，私钥口令与 OTP 永不落盘。

## 网卡、路由、生命周期与权限

- **分流路由**：macOS `utun` 网卡 MTU 为 `1400`（手动 OpenVPN 配置 `1200–1400` MTU 时同时下发 `tun-mtu` 与 `mssfix` 以在隧道内约束封包与 TCP MSS）。若下发网段覆盖网关、特殊地址、与现有非默认路由冲突或拼成默认路由，会中止连接。断开时关闭 `utun` 由系统自动回收路由；不改默认路由、DNS，不转发 IPv6。
- **最小权限钥匙串与高级生命周期**：首次启动默认不访问系统钥匙串，需在主界面或「设置 → 通用」手动开启授权（撤销授权后连接及自动重连均不再读取钥匙串）。「设置 → 通用 / 高级」提供开机启动（`SMAppService`，默认关闭）、启动自动连接、网络切换自动恢复隧道、休眠唤醒与快速切换用户断开/重连、非特权 `dscacheutil -flushcache` DNS 缓存刷新以及系统提示音（H3C SSL 与 OpenVPN 通用）。
- **授权方式（设置 → 通用）**：
  - **首次连接选择**：默认不预设授权方式，首次连接时弹窗对比两种模式的区别并记住你的选择。
  - **手动授权**：每次建隧道临时提权，断开即清理。
  - **后台服务（一次授权）**：将经过签名核验的引擎装到 `/Library/PrivilegedHelperTools/io.github.mozkoe.inode.helper`，通过按需 Socket 唤醒的 LaunchDaemon 运行（空闲 15 秒自动退出），并维护独立于主程序的服务版本号。每次请求都通过内核 `LOCAL_PEERTOKEN` 校验引擎的证书指定要求（使用稳定代码签名证书时，主程序升级只要后台服务版本号未变即可免重新授权；ad-hoc 签名则自动回落至精确 `CDHash` 校验）。当内置服务版本更新时，主界面与设置页会明确提示更新，也可一键卸载。
- **连接期间**：仍可打开设置切换语言、调整下次连接授权方式、安装后台服务、查看日志或检查更新；修改活跃协议/证书参数或更新/卸载已有服务需先断开。

## 本地测试

普通用户身份在仓库根目录运行（首次需联网）：

```sh
./scripts/cargo fmt --check
./scripts/cargo clippy --locked --all-targets -- -D warnings
./scripts/cargo clippy --locked --features openvpn3 --all-targets -- -D warnings
./scripts/cargo test --locked
./scripts/check-locales
./scripts/build-macos
./scripts/test-macos
```

单独运行 OpenVPN 回环测试（需先完成 `build-macos`）：

```sh
./scripts/build-openvpn-test-server
./scripts/cargo build --locked --features openvpn3 --target aarch64-apple-darwin --example ovpn-loopback
./scripts/test-openvpn-loopback \
  target/iNodeClientRust.app/Contents/MacOS/iNodeClientRust \
  target/aarch64-apple-darwin/debug/examples/ovpn-loopback
```

- 仅测试会用到 OpenVPN 2.7 服务端（不会打包进应用）；已有支持 `--dev-node unix:` 的二进制可通过 `OPENVPN_TEST_SERVER` 指定并跳过第一步。
- 两组测试均无需 root，不创建真实网卡或修改系统路由。真实企业网关差异、内网路由与长时间在线仍需实机验证；提 Issue 时请注意去掉真实网关、账号、证书与内网地址。
