# iNodeClientRust

**English** · **[简体中文](README.zh-CN.md)**

An unofficial native **H3C SSL** and **OpenVPN** client for Apple Silicon Macs (macOS 14+). Built with SwiftUI and a signed Rust engine embedding OpenVPN 3 Core. IPv4 split tunneling only—default route and system DNS are left untouched.

<img src="docs/client.png" width="350" alt="iNodeClientRust main window">

## Highlights

- **H3C SSL**: RADIUS password login, H3C v7 gateways, `NET_EXTEND`, and auto-reconnect across network drops and Mac sleep/wake.
- **OpenVPN**: TCP (default) / UDP via embedded OpenVPN 3 Core with multi-auth (credentials, PEM/PKCS#12 client certificates, static OTP), optional TLS control keys (`tls-auth`/`tls-crypt`/`tls-crypt-v2`), HTTP proxy, manual setup without mandatory CA, and managed `.ovpn` copies with Open Folder & Reload.
- **Optional one-time authorization**: Guided choice on first connection between per-connection temporary prompts or a socket-activated LaunchDaemon (with an independent service version and explicit update prompts, plus one-click uninstall).
- **Least privilege**: No Keychain permission is requested on first launch; credentials, private keys, and TLS stay in an unprivileged user process, while only `utun` creation and split routes run in the helper.
- **In-app updates**: Check GitHub Releases in **Settings → About**, with verified incremental delta and full package updates.

See [compatibility & test scope](docs/compatibility.md) for protocol limits, security details, and real-world notes.

## Usage Notes

- **Server certificate verification**: H3C SSL and manual OpenVPN default to **Do Not Verify** (matching Intel iNode's `VERIFYSERVER=0`) for trusted intranets—no CA file is required on the main window. Imported `.ovpn` profiles verify their embedded `<ca>` / `peer-fingerprint` by default, and can be switched to **Do Not Verify** in **Settings → OpenVPN** (Keychain entries are isolated per verification mode).
- **Credentials**: Keychain access is never requested automatically on first launch—enable or manage it anytime from the main window or **Settings → General**. Both H3C SSL and OpenVPN store passwords in macOS Keychain only when **Save account** and **Save password** are checked; private keys and config files are never written to preferences or Keychain.
- **Protocols & language**: Choose enabled VPN protocols and drag them vertically to reorder priority in **Settings → General** (at least one protocol remains enabled; H3C SSL and OpenVPN are enabled in order by default). Switch between English and Simplified Chinese anytime.
- **Menu bar & Dock**: The menu bar icon dims to gray when disconnected and highlights when active; quickly connect/disconnect, switch profiles across enabled protocols, open Settings, or quit right from the menu bar or Dock menu.
- **Advanced lifecycle**: Configure launch-at-login, auto-connect on app launch, network-change tunnel recovery, sleep/wake & Fast User Switching behavior, unprivileged DNS cache flush, and macOS alert sounds in **Settings → General / Advanced**.

## Build from Source

Requires an Apple Silicon Mac (macOS 14+), Xcode Command Line Tools, Python 3, and stable Rust (internet access needed on the first build).

```sh
./scripts/build-macos
./scripts/test-macos
open target/iNodeClientRust.app
```

Outputs `target/iNodeClientRust.app`, `target/iNodeClientRust-<version>-arm64.zip`, and `target/iNodeClientRust-<version>-arm64.dmg`.

- **Preserve Keychain & background service authorization across updates**: Run `./scripts/setup-local-signing` once so `build-macos` signs with a stable certificate instead of ad-hoc signing. Both macOS Keychain "Always Allow" and the installed LaunchDaemon then remain authorized across future app updates (the daemon only asks to update when its independent service version changes). For sharing with other Macs, sign with a Developer ID or build with `INODE_CODESIGN_IDENTITY=-` (ad-hoc builds are not notarized and must re-verify on each rebuild).
- **OpenVPN loopback tests & extra build flags**: See [compatibility & test scope](docs/compatibility.md#local-tests).

## License

Original code and icons are under the [BSD 2-Clause License](LICENSE). Bundled builds include OpenVPN 3 Core (MPL 2.0), OpenSSL (Apache 2.0), Asio (Boost 1.0), and LZ4 (BSD 2-Clause); Rust crates keep their respective licenses (see **Settings → About**). Independent of and unaffiliated with H3C or OpenVPN.
