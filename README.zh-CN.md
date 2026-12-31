# iNodeClientRust

**[English](README.md)** · **简体中文**

Apple Silicon Mac（macOS 14+）原生 **H3C SSL** / **OpenVPN** 客户端。界面用 SwiftUI，核心隧道引擎用 Rust 并内置 OpenVPN 3 Core。仅做 IPv4 分流，不接管默认路由，不改系统 DNS。

<img src="docs/client.zh-CN.png" width="350" alt="iNodeClientRust 主界面">

## 主要功能

- **H3C SSL**：支持 RADIUS 账号密码、H3C v7 登录、`NET_EXTEND`、断网及休眠唤醒自动重连。
- **OpenVPN**：内置 OpenVPN 3 Core，默认 TCP（支持 UDP/TCP 切换），支持账号密码、PEM / PKCS#12 客户端证书与静态 OTP，支持 `tls-auth`/`tls-crypt`/`tls-crypt-v2` 与 HTTP 代理；手动配置默认免 CA 校验，导入 `.ovpn` 自动生成托管副本并支持打开目录编辑与一键重载。
- **可选免密授权**：首次连接时引导选择「每次临时授权」或「后台服务（一次授权）」并记住偏好；后台服务拥有独立版本号，应用升级后若服务需更新会明确提示，且可随时一键卸载。
- **权限隔离与最小权限**：首次打开不主动请求系统钥匙串权限，可在主界面按需开启授权；账号、密码、私钥都在普通用户进程内处理，特权助手只负责建 `utun` 网卡和配分流路由。
- **应用内更新**：在 **设置 → 关于** 检查 GitHub Releases，支持增量更新包与完整包自动校验替换。

详细支持边界、证书校验细节与实测说明见 [兼容性说明](docs/compatibility.zh-CN.md)。

## 使用要点

- **服务器证书验证**：H3C SSL 与手动 OpenVPN 默认「关闭验证」（与老版 iNode 的 `VERIFYSERVER=0` 一致），主界面无需选择 CA 证书即可直接连接；导入的 `.ovpn` 默认按文件内嵌的 `<ca>` 或 `peer-fingerprint` 校验，也可随时在 **设置 → OpenVPN** 切换为「关闭验证」（切换验证模式会隔离钥匙串密码）。
- **凭据保存**：首次打开保持最小权限状态，不自动访问钥匙串，可在主界面或 **设置 → 通用** 随时开关钥匙串授权；H3C 与 OpenVPN 均支持勾选「保存账号」和「保存密码」，密码写入本机钥匙串，配置文件与偏好均不含密码或私钥。
- **协议与界面**：在 **设置 → 通用** 可多选并上下拖拽排序 VPN 协议（至少保留 1 个，默认 H3C SSL 优先、其次 OpenVPN），再次启动恢复上次使用的已启用模式；可随时切换中/英文。
- **菜单栏与 Dock**：未连接时状态栏图标呈灰色、连接中恢复高亮；菜单栏精简保留连接状态（连接中绿色/未连接灰色）、连接/断开切换、跨协议配置切换、设置与退出。
- **高级连接行为**：在 **设置 → 通用 / 高级** 可统一配置开机启动、启动时自动连接、网络切换自动恢复隧道、电脑休眠唤醒与快速切换用户处理、连接/断开刷新 DNS 缓存及系统提示音（H3C SSL 与 OpenVPN 通用）。

## 从源码构建

需要 Apple Silicon Mac（macOS 14+）、Xcode Command Line Tools、Python 3 和稳定版 Rust（首次构建需联网拉取依赖）。

```sh
./scripts/build-macos
./scripts/test-macos
open target/iNodeClientRust.app
```

构建产物在 `target/` 下，包含 `.app`、`.zip` 和拖拽安装的 `.dmg`。

- **更新后保留钥匙串与后台服务授权**：运行一次 `./scripts/setup-local-signing` 生成本机固定代码签名证书（或发布时使用固定 Developer ID 证书），`build-macos` 会自动签名。此后每次升级主程序，macOS 钥匙串「始终允许」与已安装的后台隧道服务均自动保留授权，无需重新确认（仅当后台服务独立版本号变更时才提示更新）。对外分发给其他 Mac 且无 Developer ID 时请用 `INODE_CODESIGN_IDENTITY=-`（ad-hoc 签名每次重编都会改变 CDHash）。
- **OpenVPN 回环测试与更多命令**：见 [兼容性说明](docs/compatibility.zh-CN.md#本地测试)。

## 许可证

原创代码和图标采用 [BSD 2-Clause](LICENSE) 许可。内置构建包含 OpenVPN 3 Core（MPL 2.0）、OpenSSL（Apache 2.0）、Asio（Boost 1.0）和 LZ4（BSD 2-Clause），Rust 依赖沿用各自协议，详见应用内 **设置 → 关于**。本项目与 H3C、OpenVPN 官方无关。
