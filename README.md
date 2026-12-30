# iNodeClientRust

**English** · **[简体中文](README.zh-CN.md)**

An unofficial native **H3C SSL** and **OpenVPN** client for Apple Silicon Macs (macOS 14+). Built with SwiftUI and a signed Rust engine embedding OpenVPN 3 Core. IPv4 split tunneling only—default route and system DNS are left untouched.

<img src="docs/client.png" width="350" alt="iNodeClientRust main window">

## Highlights

- **H3C SSL**: RADIUS password login, H3C v7 gateways, `NET_EXTEND`, and auto-reconnect across network drops and Mac sleep/wake.
- **OpenVPN**: UDP/TCP via embedded OpenVPN 3 Core, either manual CA setup or standalone `.ovpn` import.
- **Optional one-time authorization**: Per-connection temporary prompts by default, or install a socket-activated LaunchDaemon once in **Settings → General** for passwordless connections (one-click uninstall).
- **Least privilege**: Credentials, private keys, and TLS stay in an unprivileged user process; only `utun` creation and split routes run in the helper.
- **In-app updates**: Check GitHub Releases in **Settings → About**, with verified incremental delta and full package updates.

See [compatibility & test scope](docs/compatibility.md) for protocol limits, security details, and real-world notes.

## Usage Notes

- **H3C certificate verification**: Defaults to **Do Not Verify** (matching Intel iNode's `VERIFYSERVER=0`) for trusted intranets. Switch to **System Trust** or **Certificate or Fingerprint** in **Settings → H3C SSL** when needed (Keychain entries are isolated per mode).
- **Credentials**: Both H3C SSL and OpenVPN store passwords in macOS Keychain only when **Save account** and **Save password** are checked; private keys and config files are never written to preferences or Keychain.
- **Tabs & language**: Launch restores the last used VPN mode; setting a default protocol in **Settings → General** places that tab first. Switch between English and Simplified Chinese anytime in **Settings → General**.
- **Menu bar**: Closing the window keeps the tunnel active; disconnect from the menu bar or quit the app to tear down the interface.

## Build from Source

Requires an Apple Silicon Mac (macOS 14+), Xcode Command Line Tools, Python 3, and stable Rust (internet access needed on the first build).

```sh
./scripts/build-macos
./scripts/test-macos
open target/iNodeClientRust.app
```

Outputs `target/iNodeClientRust.app`, `target/iNodeClientRust-<version>-arm64.zip`, and `target/iNodeClientRust-<version>-arm64.dmg`.

- **Keep Keychain "Always Allow" across local rebuilds**: Run `./scripts/setup-local-signing` once so `build-macos` uses a stable local certificate instead of ad-hoc signing. For sharing with other Macs, build with `INODE_CODESIGN_IDENTITY=-` or a Developer ID (the app is not notarized).
- **OpenVPN loopback tests & extra build flags**: See [compatibility & test scope](docs/compatibility.md#local-tests).

## License

Original code and icons are under the [BSD 2-Clause License](LICENSE). Bundled builds include OpenVPN 3 Core (MPL 2.0), OpenSSL (Apache 2.0), Asio (Boost 1.0), and LZ4 (BSD 2-Clause); Rust crates keep their respective licenses (see **Settings → About**). Independent of and unaffiliated with H3C or OpenVPN.
