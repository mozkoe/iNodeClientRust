# 兼容性与测试范围

**[English](compatibility.md)** · **简体中文** · [中文 README](../README.zh-CN.md) · [English README](../README.md)

仅面向 **macOS 14+ / Apple Silicon**。

## 协议支持范围

| 协议 | 支持 | 不支持 |
| --- | --- | --- |
| H3C SSL | 账号密码、H3C v7 登录、认证域、`NET_EXTEND`、断网/休眠重连 | 短信、验证码、SSO、客户端证书、终端准入 |
| OpenVPN | 内置 OpenVPN 3 Core、UDP/TCP、IPv4 TUN 分流 | TAP、全隧道、交互式二次认证、加密私钥 |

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

- **手动配置**：填 `主机:端口`、选 UDP/TCP、选单张 CA 公钥证书（PEM/DER，≤ 64 KiB，不含私钥）和账号密码。服务端证书 CN 须与主机一致；手填信息仅留内存。
- **导入 `.ovpn`**：需独立 UTF-8 配置（≤ 256 KiB，单行 ≤ 512 字节含换行），导入时由 OpenVPN 3 Core 本地预检通过才生效。
  - 必需：`client`、`dev tun`、`remote`、`remote-cert-tls server`、内联 `<ca>`。
  - 认证：支持内联 `<cert>` + `<key>`、无路径的 `auth-user-pass` 或两者组合。
  - 拒绝：`rport`、`fragment`、`persist-remote-ip`、外部文件引用、脚本、插件、管理接口、符号链接及多硬链接文件。
  - 偏好中只保存文件路径、SHA-256 摘要及可选账号；勾选「保存密码」时密码按配置摘要隔离存入本机钥匙串，私钥不落盘。

## 网卡、路由与权限

- **分流路由**：隧道 MTU 为 `1400`。若下发网段覆盖网关、特殊地址、与现有非默认路由冲突或拼成默认路由，会中止连接。断开时关闭 `utun` 由系统自动回收路由；不改默认路由、DNS，不转发 IPv6。
- **授权方式（设置 → 通用）**：
  - **手动授权（默认）**：每次建隧道临时提权，断开即清理。
  - **后台服务（一次授权）**：将经过 `CDHash` 核验的引擎装到 `/Library/PrivilegedHelperTools/io.github.mozkoe.inode.helper`，通过按需 Socket 唤醒的 LaunchDaemon 运行（空闲 15 秒自动退出）。每次请求都校验 `LOCAL_PEERTOKEN` 与引擎精确 `CDHash`；引擎更新时在设置中更新服务即可，也可一键卸载。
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
