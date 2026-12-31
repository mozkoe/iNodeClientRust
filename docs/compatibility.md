# Compatibility & Test Scope

**English** · **[简体中文](compatibility.zh-CN.md)** · [English README](../README.md) · [中文 README](../README.zh-CN.md)

Targets **Apple Silicon Macs on macOS 14+**.

## Protocol Matrix

| Protocol | Supported | Not Supported |
| --- | --- | --- |
| H3C SSL | Username/password, H3C v7 login, auth domain, `NET_EXTEND`, disconnect & sleep/wake reconnect | SMS, CAPTCHA, SSO, client certificates, endpoint compliance checks |
| OpenVPN | Embedded OpenVPN 3 Core, TCP/UDP, IPv4 TUN split tunneling, encrypted keys/PKCS#12, static OTP, `tls-auth`/`tls-crypt`/`tls-crypt-v2`, HTTP proxy | TAP, full-tunnel / default route takeover, runtime dynamic MFA, SOCKS proxy |

## H3C SSL

- **TLS backends**: `TLS 1.2` uses macOS Secure Transport; `TLS 1.2 or later` uses rustls. Initial connects and reconnects stay on the selected backend without downgrading.
- **Certificate verification (Settings → H3C SSL)**:
  - **Do Not Verify (default)**: Matches `VERIFYSERVER=0`—traffic stays TLS-encrypted with handshake signature checks, while skipping chain, hostname, expiry, and macOS `-67901` lifetime checks. Use only on trusted networks.
  - **System Trust**: Validates against macOS trust and pins the confirmed SHA-256 leaf fingerprint; certificate rotation requires re-confirmation and re-entering the password. Error `-67901` means the server certificate's validity period exceeds macOS limits.
  - **Certificate or Fingerprint**: Pins a single admin-verified server leaf cert (PEM/DER) or 64-hex SHA-256 fingerprint.
  - **Check Certificate** performs TLS only with no credentials sent; switching verification modes isolates saved Keychain credentials.
- **Reconnect & sleep/wake**: Transient drops retry with `1 → 2 → 4 → 8 → 16 → 30s` backoff. On wake from sleep, the client probes/reconnects and automatically re-authenticates if the session expired and Keychain credentials are saved (stops on cert or mode changes).
- **Local files**: Stored in `~/Library/Application Support/iNodeClientRust/` (`config.cfg`, `gateway-fingerprints.json`, `last-session-log.json`). None contain passwords.

## OpenVPN

- **Manual setup**: Main window keeps only gateway (with clickable TCP/UDP badge) and credentials (hiding the CA row, matching H3C SSL and Tunnelblick's clean flow). Transport (TCP default/UDP), auth method, **Server Certificate Verification** (**Do Not Verify** by default without requiring a CA, or **CA Certificate** / **SHA-256 Fingerprint** via `peer-fingerprint`), and collapsible **Advanced Protocol Options** (unrestricted Auto TLS minimum by default, optional `verify-x509-name`, `tls-auth`/`tls-crypt`/`tls-crypt-v2`, data cipher & HMAC digest, certificate profile, legacy algorithms, connect timeout, MTU/`mssfix`, Keepalive, HTTP proxy) live in Settings → OpenVPN. Private keys, passphrases, and proxy passwords stay strictly in memory.
- **Imported `.ovpn`**: Standalone UTF-8 config (≤ 256 KiB, ≤ 512 bytes per line including line endings), validated locally by OpenVPN 3 Core on import. Pure client-certificate profiles hide the Account/Password rows on the main window.
  - Required: `client`, `dev tun`, `remote` (or `<connection>` block), inline `<ca>` (or `peer-fingerprint`), plus inline `<cert>` + `<key>` (including encrypted keys), `auth-user-pass` (no file argument), static OTP (`static-challenge`), or combinations.
  - Compatible with common enterprise & Pritunl/cross-platform directives: `tls-client`, `ns-cert-type server`, `mute-replay-warnings`, `persist-remote-ip`, `block-outside-dns`, `comp-lzo no`, `compress stub/stub-v2`, `allow-compression no`, `tls-cert-profile`, `dhcp-option` (accepted for compatibility while macOS DNS remains untouched), `setenv CLIENT_CERT 0` / `setenv opt block-outside-dns` / `setenv UV_*`, `push-peer-info`, `max-routes`, and `<connection>` blocks.
  - Per-profile settings in Settings → OpenVPN: **Server Certificate Verification** (defaults to verifying the embedded `<ca>`/`peer-fingerprint`, with an optional **Do Not Verify** override for trusted networks), independent auto-reconnect toggle, transport override (Follow profile / Force TCP / Force UDP), timeout, certificate profile, legacy algorithm compatibility, and HTTP proxy.
  - Rejected: `rport`, `fragment`, external file paths, scripts, plugins, management interfaces, symlinks, and multi-hardlink files.
  - On import, a `0600` managed copy is written to `~/Library/Application Support/iNodeClientRust/openvpn/` (moving or deleting the original file no longer breaks the connection). Click **Open Folder** to edit the managed copy directly and **Reload** to re-validate it; removing a profile deletes only its managed copy. Preferences store only the path, SHA-256 digest, optional username, and non-sensitive options; when **Save password** is enabled, passwords are stored in macOS Keychain isolated by profile digest and verification mode. Key passphrases and OTPs are never saved.

## Interfaces, Routing, Lifecycle & Authorization

- **Split routing**: macOS `utun` interface MTU is `1400` (Manual OpenVPN's optional `1200–1400` MTU setting emits both `tun-mtu` and `mssfix` to clamp OpenVPN framing/MSS within the tunnel). Aborts if pushed routes cover the gateway or reserved ranges, collide with existing non-default IPv4 routes, or combine into a default route. Closing `utun` automatically removes its routes; default route, DNS, and IPv6 are untouched.
- **Least-privilege Keychain & Advanced lifecycle**: Keychain access is off on first launch until explicitly authorized from the main window or **Settings → General** (revoking it prevents automatic Keychain reads on connect or auto-reconnect). **Settings → General / Advanced** adds Launch at Login (`SMAppService`, off by default), auto-connect on launch, network-change tunnel recovery, sleep/wake and Fast User Switching disconnect/reconnect, unprivileged `dscacheutil -flushcache` DNS cache flush, and macOS alert sounds shared across H3C SSL and OpenVPN.
- **Authorization (Settings → General)**:
  - **First-connect choice**: Unset by default; on your first VPN connection, a dialog compares both modes and saves your selection.
  - **Manual**: Temporary admin prompt per connection, cleaned up on disconnect.
  - **Background Service (One-Time)**: Installs a signed helper at `/Library/PrivilegedHelperTools/io.github.mozkoe.inode.helper` as a socket-activated LaunchDaemon (exits after 15s idle) with its own independent service version. Every request is verified via kernel `LOCAL_PEERTOKEN` against the engine's certificate-backed designated requirement (preserving authorization across app updates whenever the independent service version is unchanged; ad-hoc builds fail closed to exact `CDHash`). When a newer service version is bundled, the main window and Settings prompt you to update; uninstall anytime in one click.
- **While connected**: Settings stays accessible for language switching, changing future authorization mode, installing the service, viewing logs, or checking updates; editing active protocol/cert settings or updating/uninstalling the service requires disconnecting first.

## Local Tests

Run unprivileged from the repo root (internet required on first build):

```sh
./scripts/cargo fmt --check
./scripts/cargo clippy --locked --all-targets -- -D warnings
./scripts/cargo clippy --locked --features openvpn3 --all-targets -- -D warnings
./scripts/cargo test --locked
./scripts/check-locales
./scripts/build-macos
./scripts/test-macos
```

Separate OpenVPN loopback test (after `build-macos`):

```sh
./scripts/build-openvpn-test-server
./scripts/cargo build --locked --features openvpn3 --target aarch64-apple-darwin --example ovpn-loopback
./scripts/test-openvpn-loopback \
  target/iNodeClientRust.app/Contents/MacOS/iNodeClientRust \
  target/aarch64-apple-darwin/debug/examples/ovpn-loopback
```

- OpenVPN 2.7 server is for local testing only and is not bundled. Set `OPENVPN_TEST_SERVER` to reuse an existing 2.7 binary supporting `--dev-node unix:` and skip the first step.
- Neither suite requires root or creates real interfaces/routes. Enterprise gateway quirks, intranet routing, and long-running stability still need real-world testing; redact real gateways, accounts, certs, and intranet IPs when filing issues.
