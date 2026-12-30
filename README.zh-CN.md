# iNodeClientRust

**[English](README.md)** · **简体中文**

Apple Silicon Mac（macOS 14+）原生 **H3C SSL** / **OpenVPN** 客户端。界面用 SwiftUI，核心隧道引擎用 Rust 并内置 OpenVPN 3 Core。仅做 IPv4 分流，不接管默认路由，不改系统 DNS。

<img src="docs/client.zh-CN.png" width="350" alt="iNodeClientRust 主界面">

## 主要功能

- **H3C SSL**：支持 RADIUS 账号密码、H3C v7 登录、`NET_EXTEND`、断网及休眠唤醒自动重连。
- **OpenVPN**：支持 UDP/TCP、手动指定 CA 证书或导入内联 `<ca>` 的独立 `.ovpn` 配置。
- **可选免密授权**：默认每次连接临时申请管理员权限；可在 **设置 → 通用** 装一次 LaunchDaemon 后台服务，之后连接和重连不再弹窗（可随时一键卸载）。
- **权限隔离**：账号、密码、私钥都在普通用户进程内处理，特权助手只负责建 `utun` 网卡和配分流路由。
- **应用内更新**：在 **设置 → 关于** 检查 GitHub Releases，支持增量更新包与完整包自动校验替换。

详细支持边界、证书校验细节与实测说明见 [兼容性说明](docs/compatibility.zh-CN.md)。

## 使用要点

- **H3C 证书验证**：默认「关闭验证」（与老版 iNode 的 `VERIFYSERVER=0` 一致），可信内网开箱即连；需要校验网关时，在 **设置 → H3C SSL** 切到「系统验证」或「指定证书或指纹」（切换模式会隔离钥匙串密码）。
- **凭据保存**：H3C 与 OpenVPN 均支持勾选「保存账号」和「保存密码」，密码写入本机钥匙串，配置文件与偏好均不含密码或私钥。
- **默认协议与界面**：默认记住上次使用的 VPN 模式；在 **设置 → 通用** 指定默认协议后会排在主界面标签第一位，也可随时切换中/英文。
- **后台保持**：关闭主窗口不会断开连接，在顶部菜单栏断开或退出应用即可。

## 从源码构建

需要 Apple Silicon Mac（macOS 14+）、Xcode Command Line Tools、Python 3 和稳定版 Rust（首次构建需联网拉取依赖）。

```sh
./scripts/build-macos
./scripts/test-macos
open target/iNodeClientRust.app
```

构建产物在 `target/` 下，包含 `.app`、`.zip` 和拖拽安装的 `.dmg`。

- **避免重编后反复弹钥匙串授权**：运行一次 `./scripts/setup-local-signing` 生成本机固定签名证书，`build-macos` 会自动识别使用。对外分发给其他 Mac 时请用 `INODE_CODESIGN_IDENTITY=-` 或有效的 Developer ID（应用未经公证）。
- **OpenVPN 回环测试与更多命令**：见 [兼容性说明](docs/compatibility.zh-CN.md#本地测试)。

## 许可证

原创代码和图标采用 [BSD 2-Clause](LICENSE) 许可。内置构建包含 OpenVPN 3 Core（MPL 2.0）、OpenSSL（Apache 2.0）、Asio（Boost 1.0）和 LZ4（BSD 2-Clause），Rust 依赖沿用各自协议，详见应用内 **设置 → 关于**。本项目与 H3C、OpenVPN 官方无关。
