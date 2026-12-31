//! macOS authorization for utun creation: either a session-local helper or an
//! optional user-installed LaunchDaemon. The engine stays unprivileged and
//! receives a descriptor, never an administrator credential.
use crate::{handshake::TunnelConfig, utun};
use core_foundation::{
    base::{CFType, CFTypeRef, TCFType},
    data::CFData,
    dictionary::{CFDictionary, CFDictionaryRef},
    string::{CFString, CFStringRef},
    url::CFURL,
};
use nix::{
    fcntl::{FcntlArg, FdFlag, fcntl},
    sys::socket::{
        ControlMessage, ControlMessageOwned, MsgFlags, getsockopt, recvmsg, sendmsg, sockopt,
    },
    unistd::{Uid, mkdtemp},
};
use security_framework::os::macos::code_signing::{
    Flags, GuestAttributes, SecCode, SecRequirement, SecStaticCode,
};
use std::ffi::CStr;
use std::fs;
use std::io::{self, ErrorKind, IoSlice, IoSliceMut, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::time::{Duration, Instant};

const IO_LIMIT: Duration = Duration::from_secs(15);
const CHECK: Duration = Duration::from_millis(100);
const AUTHORIZE_LIMIT: Duration = Duration::from_secs(120);
const DAEMON_IDLE_LIMIT: Duration = Duration::from_secs(15);
const MAX_DAEMON_CLIENTS: usize = 8;
const DAEMON_READY: u8 = 0;

pub const DAEMON_LABEL: &str = "io.github.mozkoe.inode.helper";
pub const DAEMON_BINARY: &str = "/Library/PrivilegedHelperTools/io.github.mozkoe.inode.helper";
pub const DAEMON_PLIST: &str = "/Library/LaunchDaemons/io.github.mozkoe.inode.helper.plist";
pub const DAEMON_SOCKET: &str = "/private/var/run/io.github.mozkoe.inode.helper.sock";
/// Independent version for the privileged background tunnel service.
/// Decoupled from `CARGO_PKG_VERSION` so service updates are tracked explicitly.
pub const DAEMON_SERVICE_VERSION: &str = "1.0.0";
const LAUNCHD_SOCKET_KEY: &CStr = c"Listeners";

// Serialize concurrent utun creation and route conflict checks across daemon workers.
static UTUN_OPEN_LOCK: Mutex<()> = Mutex::new(());

const DAEMON_PLIST_CONTENT: &str = concat!(
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
    "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
    "<plist version=\"1.0\">\n",
    "<dict>\n",
    "  <key>Label</key>\n",
    "  <string>io.github.mozkoe.inode.helper</string>\n",
    "  <key>ProgramArguments</key>\n",
    "  <array>\n",
    "    <string>/Library/PrivilegedHelperTools/io.github.mozkoe.inode.helper</string>\n",
    "    <string>__utun-daemon</string>\n",
    "  </array>\n",
    "  <key>Sockets</key>\n",
    "  <dict>\n",
    "    <key>Listeners</key>\n",
    "    <dict>\n",
    "      <key>SockFamily</key>\n",
    "      <string>Unix</string>\n",
    "      <key>SockPathName</key>\n",
    "      <string>/private/var/run/io.github.mozkoe.inode.helper.sock</string>\n",
    "      <key>SockPathMode</key>\n",
    "      <integer>438</integer>\n",
    "    </dict>\n",
    "  </dict>\n",
    "  <key>ThrottleInterval</key>\n",
    "  <integer>1</integer>\n",
    "  <key>StandardInPath</key>\n",
    "  <string>/dev/null</string>\n",
    "  <key>StandardOutPath</key>\n",
    "  <string>/dev/null</string>\n",
    "  <key>StandardErrorPath</key>\n",
    "  <string>/dev/null</string>\n",
    "</dict>\n",
    "</plist>\n",
);

// The app may live in a writable directory. Pin the running engine's exact
// CDHash and verify an isolated root-owned copy before executing it. Only
// after verification allow traversal for the client's SecCode checks.
// The script is fixed. Its five quoted arguments are data, never commands.
const AUTHORIZE: &str = r#"on run argv
    if (count of argv) is not 5 then error number -50
    set bodyText to "set -eu" & linefeed & "umask 077" & linefeed
    set bodyText to bodyText & "d=$(/usr/bin/mktemp -d /private/var/tmp/inode-device.XXXXXXXX)" & linefeed
    set bodyText to bodyText & "trap '/bin/rm -f \"$d/inode-rs\"; /bin/rmdir \"$d\"' EXIT" & linefeed
    set bodyText to bodyText & "/usr/bin/install -m 755 -o root -g wheel \"$1\" \"$d/inode-rs\"" & linefeed
    set bodyText to bodyText & "/bin/chmod -N \"$d/inode-rs\"" & linefeed
    set bodyText to bodyText & "/usr/bin/codesign --verify --strict -R \"$2\" \"$d/inode-rs\"" & linefeed
    set bodyText to bodyText & "/bin/chmod 711 \"$d\"" & linefeed
    set bodyText to bodyText & "\"$d/inode-rs\" __utun-helper \"$3\" \"$4\" \"$5\""
    set cmd to "/usr/bin/env -i PATH=/usr/bin:/bin /bin/sh -c " & quoted form of bodyText & " inode-device"
    repeat with i from 1 to 5
        set cmd to cmd & " " & quoted form of (item i of argv)
    end repeat
    do shell script cmd with prompt "iNode VPN 需要创建临时网络接口和分流路由。" with administrator privileges
end run"#;

// One-time opt-in installation of the socket-activated LaunchDaemon.
// The binary is staged in a root-only directory and verified against the
// exact CDHash before replacing the installed helper; any failure after
// committing rolls back the plist, binary, and socket cleanly.
const INSTALL_DAEMON: &str = r#"on run argv
    if (count of argv) is not 2 then error number -50
    set bodyText to "set -eu" & linefeed & "umask 077" & linefeed
    set bodyText to bodyText & "committed=0; ok=0" & linefeed
    set bodyText to bodyText & "d=$(/usr/bin/mktemp -d /private/var/tmp/inode-install.XXXXXXXX)" & linefeed
    set bodyText to bodyText & "cleanup() { if [ \"$committed\" -eq 1 ] && [ \"$ok\" -eq 0 ]; then /bin/launchctl bootout system/io.github.mozkoe.inode.helper 2>/dev/null || true; /bin/rm -f /Library/LaunchDaemons/io.github.mozkoe.inode.helper.plist /Library/PrivilegedHelperTools/io.github.mozkoe.inode.helper /private/var/run/io.github.mozkoe.inode.helper.sock; fi; /bin/rm -rf \"$d\"; }" & linefeed
    set bodyText to bodyText & "trap cleanup EXIT INT TERM HUP" & linefeed
    set bodyText to bodyText & "/usr/bin/install -d -m 1755 -o root -g wheel /Library/PrivilegedHelperTools" & linefeed
    set bodyText to bodyText & "/usr/bin/install -m 755 -o root -g wheel \"$1\" \"$d/helper\"" & linefeed
    set bodyText to bodyText & "/bin/chmod -N \"$d/helper\"" & linefeed
    set bodyText to bodyText & "/usr/bin/codesign --verify --strict -R \"$2\" \"$d/helper\"" & linefeed
    set bodyText to bodyText & "/bin/cat > \"$d/plist\" <<'EOF'" & linefeed
    set bodyText to bodyText & "<?xml version=\"1.0\" encoding=\"UTF-8\"?>" & linefeed
    set bodyText to bodyText & "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">" & linefeed
    set bodyText to bodyText & "<plist version=\"1.0\">" & linefeed
    set bodyText to bodyText & "<dict>" & linefeed
    set bodyText to bodyText & "  <key>Label</key>" & linefeed
    set bodyText to bodyText & "  <string>io.github.mozkoe.inode.helper</string>" & linefeed
    set bodyText to bodyText & "  <key>ProgramArguments</key>" & linefeed
    set bodyText to bodyText & "  <array>" & linefeed
    set bodyText to bodyText & "    <string>/Library/PrivilegedHelperTools/io.github.mozkoe.inode.helper</string>" & linefeed
    set bodyText to bodyText & "    <string>__utun-daemon</string>" & linefeed
    set bodyText to bodyText & "  </array>" & linefeed
    set bodyText to bodyText & "  <key>Sockets</key>" & linefeed
    set bodyText to bodyText & "  <dict>" & linefeed
    set bodyText to bodyText & "    <key>Listeners</key>" & linefeed
    set bodyText to bodyText & "    <dict>" & linefeed
    set bodyText to bodyText & "      <key>SockFamily</key>" & linefeed
    set bodyText to bodyText & "      <string>Unix</string>" & linefeed
    set bodyText to bodyText & "      <key>SockPathName</key>" & linefeed
    set bodyText to bodyText & "      <string>/private/var/run/io.github.mozkoe.inode.helper.sock</string>" & linefeed
    set bodyText to bodyText & "      <key>SockPathMode</key>" & linefeed
    set bodyText to bodyText & "      <integer>438</integer>" & linefeed
    set bodyText to bodyText & "    </dict>" & linefeed
    set bodyText to bodyText & "  </dict>" & linefeed
    set bodyText to bodyText & "  <key>ThrottleInterval</key>" & linefeed
    set bodyText to bodyText & "  <integer>1</integer>" & linefeed
    set bodyText to bodyText & "  <key>StandardInPath</key>" & linefeed
    set bodyText to bodyText & "  <string>/dev/null</string>" & linefeed
    set bodyText to bodyText & "  <key>StandardOutPath</key>" & linefeed
    set bodyText to bodyText & "  <string>/dev/null</string>" & linefeed
    set bodyText to bodyText & "  <key>StandardErrorPath</key>" & linefeed
    set bodyText to bodyText & "  <string>/dev/null</string>" & linefeed
    set bodyText to bodyText & "</dict>" & linefeed
    set bodyText to bodyText & "</plist>" & linefeed
    set bodyText to bodyText & "EOF" & linefeed
    set bodyText to bodyText & "/usr/bin/install -m 644 -o root -g wheel \"$d/plist\" \"$d/plist.ready\"" & linefeed
    set bodyText to bodyText & "/bin/chmod -N \"$d/plist.ready\"" & linefeed
    set bodyText to bodyText & "committed=1" & linefeed
    set bodyText to bodyText & "/bin/launchctl bootout system/io.github.mozkoe.inode.helper 2>/dev/null || true" & linefeed
    set bodyText to bodyText & "i=0; while /bin/launchctl print system/io.github.mozkoe.inode.helper >/dev/null 2>&1 && [ \"$i\" -lt 20 ]; do /bin/sleep 0.1; i=$((i + 1)); done" & linefeed
    set bodyText to bodyText & "/bin/rm -f /private/var/run/io.github.mozkoe.inode.helper.sock" & linefeed
    set bodyText to bodyText & "/bin/mv -f \"$d/helper\" /Library/PrivilegedHelperTools/io.github.mozkoe.inode.helper" & linefeed
    set bodyText to bodyText & "/bin/mv -f \"$d/plist.ready\" /Library/LaunchDaemons/io.github.mozkoe.inode.helper.plist" & linefeed
    set bodyText to bodyText & "/bin/launchctl enable system/io.github.mozkoe.inode.helper 2>/dev/null || true" & linefeed
    set bodyText to bodyText & "/bin/launchctl bootstrap system /Library/LaunchDaemons/io.github.mozkoe.inode.helper.plist || { /bin/sleep 0.3; /bin/launchctl bootstrap system /Library/LaunchDaemons/io.github.mozkoe.inode.helper.plist; }" & linefeed
    set bodyText to bodyText & "i=0; while [ ! -S /private/var/run/io.github.mozkoe.inode.helper.sock ] && [ \"$i\" -lt 20 ]; do /bin/sleep 0.1; i=$((i + 1)); done" & linefeed
    set bodyText to bodyText & "[ -S /private/var/run/io.github.mozkoe.inode.helper.sock ]" & linefeed
    set bodyText to bodyText & "ok=1"
    set cmd to "/usr/bin/env -i PATH=/usr/bin:/bin /bin/sh -c " & quoted form of bodyText & " inode-daemon-install"
    repeat with i from 1 to 2
        set cmd to cmd & " " & quoted form of (item i of argv)
    end repeat
    do shell script cmd with prompt "iNode VPN 需要安装或更新后台隧道授权服务。授权后，后续连接 VPN 将不再重复提示输入管理员密码。" with administrator privileges
end run"#;

const UNINSTALL_DAEMON: &str = r#"on run argv
    if (count of argv) is not 0 then error number -50
    set bodyText to "set -eu" & linefeed
    set bodyText to bodyText & "/bin/launchctl bootout system/io.github.mozkoe.inode.helper 2>/dev/null || true" & linefeed
    set bodyText to bodyText & "i=0; while /bin/launchctl print system/io.github.mozkoe.inode.helper >/dev/null 2>&1 && [ \"$i\" -lt 20 ]; do /bin/sleep 0.1; i=$((i + 1)); done" & linefeed
    set bodyText to bodyText & "/bin/rm -f /Library/LaunchDaemons/io.github.mozkoe.inode.helper.plist /Library/PrivilegedHelperTools/io.github.mozkoe.inode.helper /private/var/run/io.github.mozkoe.inode.helper.sock"
    set cmd to "/usr/bin/env -i PATH=/usr/bin:/bin /bin/sh -c " & quoted form of bodyText & " inode-daemon-uninstall"
    do shell script cmd with prompt "iNode VPN 需要卸载后台隧道授权服务。" with administrator privileges
end run"#;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DaemonStatus {
    NotInstalled,
    Installed,
    NeedsUpdate,
}

impl DaemonStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotInstalled => "NOT_INSTALLED",
            Self::Installed => "INSTALLED",
            Self::NeedsUpdate => "NEEDS_UPDATE",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DaemonStatusInfo {
    pub status: DaemonStatus,
    pub installed_version: Option<String>,
    pub target_version: String,
    pub installed_hash: Option<String>,
    pub target_hash: String,
}

impl DaemonStatusInfo {
    pub fn format_report(&self) -> String {
        let mut out = format!(
            "{}\nTARGET_VERSION {}\nTARGET_HASH {}",
            self.status.as_str(),
            self.target_version,
            self.target_hash
        );
        if let Some(version) = &self.installed_version {
            out.push_str(&format!("\nINSTALLED_VERSION {version}"));
        }
        if let Some(hash) = &self.installed_hash {
            out.push_str(&format!("\nINSTALLED_HASH {hash}"));
        }
        out
    }
}

const ENGINE_SIGNING_IDENTIFIER: &str = "io.github.mozkoe.inode.engine";

fn denied() -> io::Error {
    io::Error::new(
        ErrorKind::PermissionDenied,
        "未获系统授权或无法确认隧道助手身份",
    )
}

fn invalid() -> io::Error {
    io::Error::new(ErrorKind::InvalidData, "隧道助手通信异常")
}

fn check_stop(stop: &AtomicBool) -> io::Result<()> {
    if stop.load(Ordering::Relaxed) {
        return Err(ErrorKind::Interrupted.into());
    }
    Ok(())
}

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    static kSecCodeInfoUnique: CFStringRef;
    fn SecCodeCopySigningInformation(
        code: CFTypeRef,
        flags: u32,
        info: *mut CFDictionaryRef,
    ) -> i32;
    fn SecCodeCopyDesignatedRequirement(
        code: CFTypeRef,
        flags: u32,
        requirement: *mut CFTypeRef,
    ) -> i32;
    fn SecRequirementCopyString(requirement: CFTypeRef, flags: u32, text: *mut CFStringRef) -> i32;
}

unsafe extern "C" {
    fn launch_activate_socket(
        name: *const libc::c_char,
        fds: *mut *mut libc::c_int,
        cnt: *mut libc::size_t,
    ) -> libc::c_int;
}

fn signing_cdhash(code_ref: CFTypeRef) -> io::Result<String> {
    let mut raw = std::ptr::null();
    // SAFETY: the caller holds a live SecCode/SecStaticCode reference and raw is a writable out-pointer.
    if unsafe { SecCodeCopySigningInformation(code_ref, 0, &mut raw) } != 0 || raw.is_null() {
        return Err(denied());
    }
    // SAFETY: the Copy API transfers a dictionary of CFString to CFType.
    let info = unsafe { CFDictionary::<CFString, CFType>::wrap_under_create_rule(raw) };
    // SAFETY: Security exports a process-lifetime constant CFString.
    let key = unsafe { CFString::wrap_under_get_rule(kSecCodeInfoUnique) };
    let digest = info
        .find(&key)
        .and_then(|value| value.downcast::<CFData>())
        .ok_or_else(denied)?;
    Ok(digest.bytes().iter().map(|b| format!("{b:02x}")).collect())
}

fn designated_requirement_string(code_ref: CFTypeRef) -> Option<String> {
    let mut req_raw: CFTypeRef = std::ptr::null();
    // SAFETY: `code_ref` is a live SecCode/SecStaticCode reference and `req_raw` is a writable out-pointer.
    if unsafe { SecCodeCopyDesignatedRequirement(code_ref, 0, &mut req_raw) } != 0
        || req_raw.is_null()
    {
        return None;
    }
    // SAFETY: Copy API returns a retained CFType that we release on drop.
    let req = unsafe { CFType::wrap_under_create_rule(req_raw) };
    let mut text_raw: CFStringRef = std::ptr::null();
    // SAFETY: `req` is a valid SecRequirementRef and `text_raw` is a writable out-pointer.
    if unsafe { SecRequirementCopyString(req.as_CFTypeRef(), 0, &mut text_raw) } != 0
        || text_raw.is_null()
    {
        return None;
    }
    // SAFETY: Copy API returns a retained CFStringRef.
    let text = unsafe { CFString::wrap_under_create_rule(text_raw) };
    Some(text.to_string())
}

/// Returns true only when a designated requirement pins our exact signing
/// identifier together with a cryptographic certificate (Developer ID or local
/// trusted code-signing certificate), never ad-hoc CDHash or permissive `or`.
fn is_certificate_backed_requirement(req: &str) -> bool {
    let expected_id = format!("identifier \"{ENGINE_SIGNING_IDENTIFIER}\"");
    req.contains(&expected_id)
        && req.contains("certificate ")
        && !req.contains("cdhash")
        && !req.contains(" or ")
        && !req.contains('\n')
        && !req.contains('\r')
}

struct PeerIdentity {
    cdhash: String,
    cdhash_requirement_text: String,
    cdhash_requirement: SecRequirement,
    daemon_requirement_text: String,
    daemon_requirement: SecRequirement,
    certificate_signed: bool,
}

fn peer_identity() -> io::Result<PeerIdentity> {
    let code = SecCode::for_self(Flags::NONE).map_err(|_| denied())?;
    let cdhash = signing_cdhash(code.as_CFTypeRef())?;
    let cdhash_requirement_text = format!("cdhash H\"{cdhash}\"");
    let cdhash_requirement: SecRequirement =
        cdhash_requirement_text.parse().map_err(|_| denied())?;
    code.check_validity(Flags::NONE, &cdhash_requirement)
        .map_err(|_| denied())?;

    if let Some(designated) = designated_requirement_string(code.as_CFTypeRef())
        && is_certificate_backed_requirement(&designated)
        && let Ok(parsed) = designated.parse::<SecRequirement>()
        && code.check_validity(Flags::STRICT_VALIDATE, &parsed).is_ok()
    {
        return Ok(PeerIdentity {
            cdhash,
            cdhash_requirement_text,
            cdhash_requirement,
            daemon_requirement_text: designated,
            daemon_requirement: parsed,
            certificate_signed: true,
        });
    }

    let daemon_requirement: SecRequirement =
        cdhash_requirement_text.parse().map_err(|_| denied())?;
    Ok(PeerIdentity {
        cdhash,
        cdhash_requirement_text: cdhash_requirement_text.clone(),
        cdhash_requirement,
        daemon_requirement_text: cdhash_requirement_text,
        daemon_requirement,
        certificate_signed: false,
    })
}

fn identity() -> io::Result<(String, SecRequirement)> {
    let id = peer_identity()?;
    Ok((id.cdhash_requirement_text, id.cdhash_requirement))
}

fn verify_peer(
    stream: &UnixStream,
    uid: u32,
    pid: Option<i32>,
    requirement: &SecRequirement,
) -> io::Result<()> {
    if getsockopt(stream, sockopt::LocalPeerCred)?.uid() != uid
        || (pid.is_some() && pid != Some(getsockopt(stream, sockopt::LocalPeerPid)?))
    {
        return Err(denied());
    }
    // Use the kernel's audit token, not a PID-only lookup subject to PID reuse.
    let token = getsockopt(stream, sockopt::LocalPeerToken)?;
    let bytes: Vec<_> = token.val.into_iter().flat_map(u32::to_ne_bytes).collect();
    let data = CFData::from_buffer(&bytes);
    let mut attrs = GuestAttributes::new();
    attrs.set_audit_token(data.as_concrete_TypeRef());
    SecCode::copy_guest_with_attribues(None, &attrs, Flags::NONE)
        .and_then(|code| code.check_validity(Flags::NONE, requirement))
        .map_err(|_| denied())
}

fn is_owned_regular_file(meta: &fs::Metadata, owner_uid: u32) -> bool {
    meta.file_type().is_file()
        && meta.uid() == owner_uid
        && meta.nlink() == 1
        && meta.mode() & 0o022 == 0
}

fn verify_static_binary(path: &Path, owner_uid: u32, requirement: &SecRequirement) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if !is_owned_regular_file(&meta, owner_uid) {
        return false;
    }
    let Some(url) = CFURL::from_path(path, false) else {
        return false;
    };
    SecStaticCode::from_path(&url, Flags::NONE)
        .and_then(|code| code.check_validity(Flags::STRICT_VALIDATE, requirement))
        .is_ok()
}

#[derive(Clone, Copy)]
struct DaemonPaths<'a> {
    plist: &'a Path,
    binary: &'a Path,
    socket: &'a Path,
}

impl DaemonPaths<'static> {
    fn system() -> Self {
        Self {
            plist: Path::new(DAEMON_PLIST),
            binary: Path::new(DAEMON_BINARY),
            socket: Path::new(DAEMON_SOCKET),
        }
    }
}

fn daemon_status_at_with_version_check<F>(
    paths: DaemonPaths<'_>,
    owner_uid: u32,
    requirement: &SecRequirement,
    require_version_match: bool,
    query_version: F,
) -> DaemonStatus
where
    F: FnOnce(&Path) -> Option<String>,
{
    let plist_meta = fs::symlink_metadata(paths.plist);
    let bin_meta = fs::symlink_metadata(paths.binary);
    let sock_meta = fs::symlink_metadata(paths.socket);
    let missing =
        |res: &io::Result<fs::Metadata>| matches!(res, Err(e) if e.kind() == ErrorKind::NotFound);
    if missing(&plist_meta) && missing(&bin_meta) && missing(&sock_meta) {
        return DaemonStatus::NotInstalled;
    }
    let Ok(plist_meta) = plist_meta else {
        return DaemonStatus::NeedsUpdate;
    };
    if !is_owned_regular_file(&plist_meta, owner_uid)
        || fs::read(paths.plist).ok().as_deref() != Some(DAEMON_PLIST_CONTENT.as_bytes())
    {
        return DaemonStatus::NeedsUpdate;
    }
    let Ok(sock_meta) = sock_meta else {
        return DaemonStatus::NeedsUpdate;
    };
    if !sock_meta.file_type().is_socket() || sock_meta.uid() != owner_uid || sock_meta.nlink() != 1
    {
        return DaemonStatus::NeedsUpdate;
    }
    if !verify_static_binary(paths.binary, owner_uid, requirement) {
        return DaemonStatus::NeedsUpdate;
    }
    if require_version_match
        && query_version(paths.binary).as_deref() != Some(DAEMON_SERVICE_VERSION)
    {
        return DaemonStatus::NeedsUpdate;
    }
    DaemonStatus::Installed
}

fn daemon_status_at(
    paths: DaemonPaths<'_>,
    owner_uid: u32,
    requirement: &SecRequirement,
    require_version_match: bool,
) -> DaemonStatus {
    daemon_status_at_with_version_check(
        paths,
        owner_uid,
        requirement,
        require_version_match,
        query_installed_service_version,
    )
}

fn parse_version_with_prefix(output: &str, prefix: &str) -> Option<String> {
    let version = output.trim().strip_prefix(prefix)?.trim();
    if version.is_empty()
        || version.len() > 32
        || !version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-+".contains(&b))
    {
        return None;
    }
    Some(version.to_owned())
}

fn parse_service_version(output: &str) -> Option<String> {
    parse_version_with_prefix(output, "inode-helper ")
}

fn parse_engine_version(output: &str) -> Option<String> {
    parse_version_with_prefix(output, "inode-rs ")
}

fn short_hash(hash: &str) -> String {
    hash.chars().take(8).collect()
}

fn query_binary_output(path: &Path, arg: &str) -> Option<String> {
    let mut child = Command::new(path)
        .env_clear()
        .current_dir("/")
        .arg(arg)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return None;
                }
                let mut buf = Vec::new();
                if let Some(stdout) = child.stdout.take() {
                    let _ = stdout.take(64).read_to_end(&mut buf);
                }
                return Some(String::from_utf8_lossy(&buf).into_owned());
            }
            Ok(None) if start.elapsed() < Duration::from_secs(2) => {
                std::thread::sleep(Duration::from_millis(20));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

fn query_installed_service_version(path: &Path) -> Option<String> {
    // Prefer the independent daemon service version; fall back to `--version` for
    // helpers installed by earlier app versions (<= 0.2.11).
    query_binary_output(path, "--service-version")
        .and_then(|out| parse_service_version(&out))
        .or_else(|| {
            query_binary_output(path, "--version").and_then(|out| parse_engine_version(&out))
        })
}

fn inspect_static_binary(
    path: &Path,
    owner_uid: u32,
    expected_identifier: Option<&str>,
) -> Option<(Option<String>, String)> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !is_owned_regular_file(&meta, owner_uid) {
        return None;
    }
    let url = CFURL::from_path(path, false)?;
    let code = SecStaticCode::from_path(&url, Flags::NONE).ok()?;
    let id = expected_identifier?;
    let requirement: SecRequirement = format!("identifier \"{id}\"").parse().ok()?;
    code.check_validity(Flags::STRICT_VALIDATE, &requirement)
        .ok()?;
    let hash = short_hash(&signing_cdhash(code.as_CFTypeRef()).ok()?);
    let version = query_installed_service_version(path);
    Some((version, hash))
}

fn daemon_status_info_at(
    paths: DaemonPaths<'_>,
    owner_uid: u32,
    self_hash: &str,
    requirement: &SecRequirement,
    require_version_match: bool,
    expected_identifier: Option<&str>,
) -> DaemonStatusInfo {
    let status = daemon_status_at(paths, owner_uid, requirement, require_version_match);
    let target_version = DAEMON_SERVICE_VERSION.to_owned();
    let target_hash = short_hash(self_hash);
    match status {
        DaemonStatus::Installed => {
            let installed_hash = if require_version_match {
                inspect_static_binary(paths.binary, owner_uid, expected_identifier)
                    .map(|(_, hash)| hash)
                    .unwrap_or_else(|| target_hash.clone())
            } else {
                target_hash.clone()
            };
            DaemonStatusInfo {
                status,
                installed_version: Some(target_version.clone()),
                target_version,
                installed_hash: Some(installed_hash),
                target_hash,
            }
        }
        DaemonStatus::NotInstalled => DaemonStatusInfo {
            status,
            installed_version: None,
            target_version,
            installed_hash: None,
            target_hash,
        },
        DaemonStatus::NeedsUpdate => {
            let (installed_version, installed_hash) =
                match inspect_static_binary(paths.binary, owner_uid, expected_identifier) {
                    Some((version, hash)) => (version, Some(hash)),
                    None => (None, None),
                };
            DaemonStatusInfo {
                status,
                installed_version,
                target_version,
                installed_hash,
                target_hash,
            }
        }
    }
}

/// Inspect the installed LaunchDaemon status without requesting privileges.
pub fn daemon_status() -> io::Result<DaemonStatus> {
    let id = peer_identity()?;
    Ok(daemon_status_at(
        DaemonPaths::system(),
        0,
        &id.daemon_requirement,
        id.certificate_signed,
    ))
}

/// Inspect LaunchDaemon status together with installed and target service versions.
pub fn daemon_status_info() -> io::Result<DaemonStatusInfo> {
    let id = peer_identity()?;
    Ok(daemon_status_info_at(
        DaemonPaths::system(),
        0,
        &id.cdhash,
        &id.daemon_requirement,
        id.certificate_signed,
        Some(ENGINE_SIGNING_IDENTIFIER),
    ))
}

fn ensure_unprivileged() -> io::Result<()> {
    if Uid::effective().is_root() || Uid::effective() != Uid::current() {
        return Err(denied());
    }
    Ok(())
}

fn bundled_engine_path() -> io::Result<PathBuf> {
    let exe = std::env::current_exe()?.canonicalize()?;
    if !exe.ends_with("Contents/Helpers/inode-rs") {
        return Err(denied());
    }
    Ok(exe)
}

fn wait_authorization(mut child: Authorization, stop: &AtomicBool) -> io::Result<()> {
    let start = Instant::now();
    loop {
        check_stop(stop)?;
        if let Some(status) = child.0.try_wait()? {
            if status.success() {
                return Ok(());
            }
            let mut err_buf = Vec::new();
            if let Some(stderr) = child.0.stderr.take() {
                let _ = stderr.take(512).read_to_end(&mut err_buf);
            }
            let err_text = String::from_utf8_lossy(&err_buf);
            if err_text.contains("(-128)") {
                return Err(ErrorKind::Interrupted.into());
            }
            return Err(denied());
        }
        if start.elapsed() > AUTHORIZE_LIMIT {
            return Err(denied());
        }
        std::thread::sleep(Duration::from_millis(40));
    }
}

fn read_first_byte(stream: &mut UnixStream) -> io::Result<Option<u8>> {
    loop {
        let mut first = [0u8; 1];
        match stream.read(&mut first) {
            Ok(0) => return Ok(None),
            Ok(1) => return Ok(Some(first[0])),
            Ok(_) => return Err(invalid()),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

fn read_ready(stream: &mut UnixStream, stop: &AtomicBool) -> io::Result<()> {
    let start = Instant::now();
    loop {
        check_stop(stop)?;
        if start.elapsed() >= IO_LIMIT {
            return Err(ErrorKind::TimedOut.into());
        }
        let mut byte = [0u8; 1];
        match stream.read(&mut byte) {
            Ok(0) => return Err(denied()),
            Ok(1) if byte[0] == DAEMON_READY => return Ok(()),
            Ok(_) => return Err(invalid()),
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::Interrupted | ErrorKind::WouldBlock | ErrorKind::TimedOut
                ) => {}
            Err(e) => return Err(e),
        }
    }
}

fn write_all_cancellable(
    stream: &mut UnixStream,
    mut data: &[u8],
    stop: &AtomicBool,
) -> io::Result<()> {
    let start = Instant::now();
    while !data.is_empty() {
        check_stop(stop)?;
        if start.elapsed() >= IO_LIMIT {
            return Err(ErrorKind::TimedOut.into());
        }
        match stream.write(data) {
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(n) => data = &data[n..],
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::Interrupted | ErrorKind::WouldBlock | ErrorKind::TimedOut
                ) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn write_gateway(stream: &mut UnixStream, gateway: IpAddr, stop: &AtomicBool) -> io::Result<()> {
    let addr = match gateway {
        IpAddr::V4(ip) => ip.to_ipv6_mapped(),
        IpAddr::V6(ip) => ip,
    };
    write_all_cancellable(stream, &addr.octets(), stop)
}

enum PeerCheck {
    Verified,
    LaunchdHandoff,
    Rejected(io::Error),
}

fn check_daemon_peer(
    stream: &UnixStream,
    expected_uid: u32,
    server_requirement: Option<&SecRequirement>,
) -> PeerCheck {
    let result = if let Some(requirement) = server_requirement {
        verify_peer(stream, expected_uid, None, requirement)
    } else {
        match getsockopt(stream, sockopt::LocalPeerCred) {
            Ok(cred) if cred.uid() == expected_uid => Ok(()),
            Ok(_) => Err(denied()),
            Err(e) => Err(e.into()),
        }
    };
    match result {
        Ok(()) => PeerCheck::Verified,
        Err(err) => {
            // On macOS, a cold socket-activated LaunchDaemon's listening socket is held
            // by PID 1 (launchd) until the daemon spawns and calls accept(). XNU stamps
            // that first client socket's LOCAL_PEERPID / LOCAL_PEERTOKEN with PID 1 at
            // connect() time, whereas reconnecting after DAEMON_READY connects directly
            // to the live daemon process.
            if expected_uid == 0 && getsockopt(stream, sockopt::LocalPeerPid).ok() == Some(1) {
                PeerCheck::LaunchdHandoff
            } else {
                PeerCheck::Rejected(err)
            }
        }
    }
}

fn connect_daemon_socket_with_check<F>(
    socket_path: &Path,
    gateway: Option<IpAddr>,
    stop: &AtomicBool,
    mut check_peer: F,
) -> io::Result<UnixStream>
where
    F: FnMut(&UnixStream) -> PeerCheck,
{
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut handoff_retries = 0u8;
    let mut stream = loop {
        check_stop(stop)?;
        let mut candidate = loop {
            check_stop(stop)?;
            match UnixStream::connect(socket_path) {
                Ok(stream) => break stream,
                Err(e) if e.kind() == ErrorKind::NotFound => return Err(e),
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::Interrupted
                            | ErrorKind::WouldBlock
                            | ErrorKind::ConnectionRefused
                    ) && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(40));
                }
                Err(e) => return Err(e),
            }
        };
        candidate.set_nonblocking(false)?;
        candidate.set_read_timeout(Some(CHECK))?;
        candidate.set_write_timeout(Some(CHECK))?;
        // Wait for DAEMON_READY before checking peer identity (zero bytes sent so far).
        // This guarantees launchd has spawned the helper and the helper has verified us
        // before we inspect or retry a PID-1 launchd handoff connection.
        read_ready(&mut candidate, stop)?;
        match check_peer(&candidate) {
            PeerCheck::Verified => break candidate,
            PeerCheck::LaunchdHandoff if handoff_retries < 5 && Instant::now() < deadline => {
                handoff_retries += 1;
                drop(candidate);
                std::thread::sleep(Duration::from_millis(25));
            }
            PeerCheck::LaunchdHandoff => return Err(denied()),
            PeerCheck::Rejected(err) => return Err(err),
        }
    };
    if let Some(gateway) = gateway {
        write_gateway(&mut stream, gateway, stop)?;
    }
    Ok(stream)
}

fn connect_daemon_socket(
    socket_path: &Path,
    expected_uid: u32,
    server_requirement: Option<&SecRequirement>,
    gateway: Option<IpAddr>,
    stop: &AtomicBool,
) -> io::Result<UnixStream> {
    connect_daemon_socket_with_check(socket_path, gateway, stop, |stream| {
        check_daemon_peer(stream, expected_uid, server_requirement)
    })
}

/// Install or update the persistent LaunchDaemon with a single admin prompt.
pub fn install_daemon() -> io::Result<()> {
    install_daemon_cancellable(&AtomicBool::new(false))
}

fn install_daemon_cancellable(stop: &AtomicBool) -> io::Result<()> {
    ensure_unprivileged()?;
    let exe = bundled_engine_path()?;
    let id = peer_identity()?;
    check_stop(stop)?;
    let child = Authorization(
        Command::new("/usr/bin/osascript")
            .env_clear()
            .current_dir("/")
            .args(["-e", INSTALL_DAEMON])
            .arg(exe)
            .arg(format!("={}", id.cdhash_requirement_text))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?,
    );
    wait_authorization(child, stop)?;
    if daemon_status_at(DaemonPaths::system(), 0, &id.cdhash_requirement, false)
        != DaemonStatus::Installed
    {
        return Err(denied());
    }
    // Confirm the newly bootstrapped LaunchDaemon accepts our exact binary identity.
    let _ = connect_daemon_socket(
        Path::new(DAEMON_SOCKET),
        0,
        Some(&id.cdhash_requirement),
        None,
        stop,
    )?;
    Ok(())
}

/// Uninstall the persistent LaunchDaemon and remove its helper binary and socket.
pub fn uninstall_daemon() -> io::Result<()> {
    ensure_unprivileged()?;
    let stop = AtomicBool::new(false);
    let child = Authorization(
        Command::new("/usr/bin/osascript")
            .env_clear()
            .current_dir("/")
            .args(["-e", UNINSTALL_DAEMON])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?,
    );
    wait_authorization(child, &stop)?;
    if daemon_status()? != DaemonStatus::NotInstalled {
        return Err(denied());
    }
    Ok(())
}

struct Rendezvous(PathBuf);

impl Drop for Rendezvous {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0.join("device"));
        let _ = fs::remove_dir(&self.0);
    }
}

struct Authorization(Child);

impl Drop for Authorization {
    fn drop(&mut self) {
        // Cancel a pending prompt immediately and always reap our own child.
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

struct Channel {
    stream: UnixStream,
    gateway: IpAddr,
    authorization: Option<Authorization>,
}

impl Drop for Channel {
    fn drop(&mut self) {
        let _ = self.stream.shutdown(Shutdown::Both);
        // For ephemeral mode, give the parent shell time to remove the verified
        // temporary copy before reaping osascript.
        if let Some(authorization) = &mut self.authorization {
            for _ in 0..40 {
                if !matches!(authorization.0.try_wait(), Ok(None)) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
        }
    }
}

impl Channel {
    fn start_ephemeral(gateway: IpAddr, stop: &AtomicBool) -> io::Result<Self> {
        let exe = bundled_engine_path()?;
        let (text, requirement) = identity()?;
        let dir = Rendezvous(mkdtemp("/private/tmp/inode-peer.XXXXXXXX")?);
        let listener = UnixListener::bind(dir.0.join("device"))?;
        listener.set_nonblocking(true)?;
        check_stop(stop)?;
        let mut child = Authorization(
            Command::new("/usr/bin/osascript")
                .env_clear()
                .current_dir("/")
                .args(["-e", AUTHORIZE])
                .arg(exe)
                .arg(format!("={text}"))
                .arg(&dir.0)
                .arg(std::process::id().to_string())
                .arg(Uid::current().to_string())
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        );
        let start = Instant::now();
        let mut stream = loop {
            check_stop(stop)?;
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
            if child.0.try_wait()?.is_some() || start.elapsed() > AUTHORIZE_LIMIT {
                return Err(denied());
            }
            std::thread::sleep(Duration::from_millis(40));
        };
        drop(listener);
        drop(dir);
        verify_peer(&stream, 0, None, &requirement)?;
        check_stop(stop)?;
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(CHECK))?;
        stream.set_write_timeout(Some(CHECK))?;
        write_gateway(&mut stream, gateway, stop)?;
        Ok(Self {
            stream,
            gateway,
            authorization: Some(child),
        })
    }

    fn connect_existing_daemon(gateway: IpAddr, stop: &AtomicBool) -> io::Result<Self> {
        let id = peer_identity()?;
        if daemon_status_at(
            DaemonPaths::system(),
            0,
            &id.daemon_requirement,
            id.certificate_signed,
        ) != DaemonStatus::Installed
        {
            return Err(denied());
        }
        let stream = connect_daemon_socket(
            Path::new(DAEMON_SOCKET),
            0,
            Some(&id.daemon_requirement),
            Some(gateway),
            stop,
        )?;
        Ok(Self {
            stream,
            gateway,
            authorization: None,
        })
    }

    fn start_daemon(gateway: IpAddr, stop: &AtomicBool) -> io::Result<Self> {
        match Self::connect_existing_daemon(gateway, stop) {
            Ok(channel) => Ok(channel),
            Err(e) if e.kind() == ErrorKind::Interrupted => Err(e),
            Err(_) => {
                install_daemon_cancellable(stop)?;
                Self::connect_existing_daemon(gateway, stop)
            }
        }
    }
}

/// One bridge per VPN login. Construction never requests authorization.
pub struct Bridge {
    channel: Option<Channel>,
    use_daemon: bool,
    allow_daemon_install: bool,
}

impl Bridge {
    pub fn new() -> io::Result<Self> {
        Self::with_mode(false)
    }

    pub fn with_mode(use_daemon: bool) -> io::Result<Self> {
        ensure_unprivileged()?;
        Ok(Self {
            channel: None,
            use_daemon,
            allow_daemon_install: true,
        })
    }

    /// Reconnect bridge for failover to another gateway without prompting to install mid-session.
    pub fn for_reconnect(use_daemon: bool) -> io::Result<Self> {
        ensure_unprivileged()?;
        Ok(Self {
            channel: None,
            use_daemon,
            allow_daemon_install: false,
        })
    }

    pub fn open(&mut self, config: &TunnelConfig, gateway: IpAddr) -> io::Result<utun::Tunnel> {
        self.open_cancellable(config, gateway, &AtomicBool::new(false))
    }

    pub fn open_cancellable(
        &mut self,
        config: &TunnelConfig,
        gateway: IpAddr,
        stop: &AtomicBool,
    ) -> io::Result<utun::Tunnel> {
        let existing = self.channel.take();
        check_stop(stop)?;
        let gateway = gateway.to_canonical();
        utun::check_request(config, gateway)?;
        let request = encode(config)?;
        let (mut channel, reused) = match existing {
            Some(channel) if channel.gateway == gateway => (channel, true),
            Some(_) => return Err(denied()),
            None if self.use_daemon && self.allow_daemon_install => {
                (Channel::start_daemon(gateway, stop)?, false)
            }
            None if self.use_daemon => (Channel::connect_existing_daemon(gateway, stop)?, false),
            None => (Channel::start_ephemeral(gateway, stop)?, false),
        };
        let fd = match exchange(&mut channel.stream, &request, stop) {
            Ok(fd) => fd,
            Err(err)
                if reused
                    && self.use_daemon
                    && matches!(
                        err.kind(),
                        ErrorKind::BrokenPipe
                            | ErrorKind::ConnectionReset
                            | ErrorKind::ConnectionAborted
                            | ErrorKind::NotConnected
                            | ErrorKind::UnexpectedEof
                            | ErrorKind::WriteZero
                            | ErrorKind::TimedOut
                    )
                    && daemon_status().ok() == Some(DaemonStatus::Installed) =>
            {
                // Reconnect to an already-installed daemon across sleep/wake
                // without prompting the user mid-reconnect.
                channel = Channel::connect_existing_daemon(gateway, stop)?;
                exchange(&mut channel.stream, &request, stop)?
            }
            Err(err) => return Err(err),
        };
        check_stop(stop)?;
        let device = utun::Tunnel::adopt(fd)?;
        self.channel = Some(channel);
        Ok(device)
    }
}

fn exchange(stream: &mut UnixStream, mut request: &[u8], stop: &AtomicBool) -> io::Result<OwnedFd> {
    let start = Instant::now();
    loop {
        check_stop(stop)?;
        if start.elapsed() >= IO_LIMIT {
            return Err(ErrorKind::TimedOut.into());
        }
        let error = if request.is_empty() {
            match receive(stream) {
                Ok(fd) => return Ok(fd),
                Err(error) => error,
            }
        } else {
            match stream.write(request) {
                Ok(0) => return Err(ErrorKind::WriteZero.into()),
                Ok(n) => {
                    request = &request[n..];
                    continue;
                }
                Err(error) => error,
            }
        };
        if !matches!(
            error.kind(),
            ErrorKind::Interrupted | ErrorKind::WouldBlock | ErrorKind::TimedOut
        ) {
            return Err(error);
        }
    }
}

// Fixed request format: local IPv4, route count (big endian), IPv4/CIDR pairs.
// No command, paths, prefix-derived routes, DNS, credentials or TLS material.
fn encode(config: &TunnelConfig) -> io::Result<Vec<u8>> {
    let count = u16::try_from(config.routes.len()).map_err(|_| invalid())?;
    let mut data = config.address.octets().to_vec();
    data.extend(count.to_be_bytes());
    for (address, prefix) in &config.routes {
        data.extend(address.octets());
        data.push(*prefix);
    }
    Ok(data)
}

fn decode(input: &mut impl Read) -> io::Result<TunnelConfig> {
    let mut fields = [0; 6];
    input.read_exact(&mut fields)?;
    let count = usize::from(u16::from_be_bytes([fields[4], fields[5]]));
    let mut routes = Vec::with_capacity(count);
    for _ in 0..count {
        let mut row = [0; 5];
        input.read_exact(&mut row)?;
        let [a, b, c, d, bits] = row;
        routes.push((Ipv4Addr::new(a, b, c, d), bits));
    }
    Ok(TunnelConfig {
        address: Ipv4Addr::new(fields[0], fields[1], fields[2], fields[3]),
        prefix_len: None,
        routes,
    })
}

fn send(stream: &UnixStream, fd: RawFd) -> io::Result<()> {
    let msg = ControlMessage::ScmRights(&[fd]);
    if sendmsg::<()>(
        stream.as_raw_fd(),
        &[IoSlice::new(&[0])],
        &[msg],
        MsgFlags::empty(),
        None,
    )? != 1
    {
        return Err(ErrorKind::WriteZero.into());
    }
    Ok(())
}

fn receive(stream: &UnixStream) -> io::Result<OwnedFd> {
    let mut data = [0; 1];
    let mut control = nix::cmsg_space!([RawFd; 4]);
    let mut fds = Vec::new();
    let mut iov = [IoSliceMut::new(&mut data)];
    let msg = recvmsg::<()>(
        stream.as_raw_fd(),
        &mut iov,
        Some(&mut control),
        MsgFlags::empty(),
    )?;
    for cmsg in msg.cmsgs()? {
        if let ControlMessageOwned::ScmRights(raw) = cmsg {
            for fd in raw {
                // SAFETY: each received SCM_RIGHTS entry is a newly owned FD.
                fds.push(unsafe { OwnedFd::from_raw_fd(fd) });
            }
        }
    }
    if msg.bytes == 0 && fds.is_empty() {
        return Err(ErrorKind::UnexpectedEof.into());
    }
    if msg.bytes != 1 {
        return Err(invalid());
    }
    match (data[0], fds.len()) {
        (0, 1) => {
            let fd = fds.pop().ok_or_else(invalid)?;
            fcntl(&fd, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))?;
            Ok(fd)
        }
        (1, 0) => Err(io::Error::new(
            ErrorKind::AddrInUse,
            "隧道地址或路由与已有连接冲突",
        )),
        (2, 0) => Err(io::Error::other("无法创建或配置临时网络接口")),
        _ => Err(invalid()),
    }
}

fn serve_requests(
    stream: &mut UnixStream,
    uid: u32,
    pid: Option<i32>,
    requirement: &SecRequirement,
    gateway: IpAddr,
) -> io::Result<()> {
    loop {
        // An idle authenticated session may wait indefinitely for a reconnect.
        stream.set_read_timeout(None)?;
        let Some(first) = read_first_byte(stream)? else {
            return Ok(());
        };
        stream.set_read_timeout(Some(IO_LIMIT))?;
        let config = decode(&mut [first].as_slice().chain(&mut *stream))?;
        verify_peer(stream, uid, pid, requirement)?;
        let outcome = {
            let _guard = UTUN_OPEN_LOCK
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            utun::open(&config, gateway)
        };
        match outcome {
            Ok(device) => send(stream, device.as_raw_fd())?,
            Err(e) => stream.write_all(&[if e.kind() == ErrorKind::AddrInUse {
                1
            } else {
                2
            }])?,
        }
    }
}

/// Entry point for the private __utun-helper subcommand. The privileged end
/// only connects back to the exact unprivileged process that requested it.
pub fn serve(args: &[String]) -> io::Result<()> {
    let [directory, pid, uid] = args else {
        return Err(denied());
    };
    let pid: i32 = pid.parse().map_err(|_| denied())?;
    let uid: u32 = uid.parse().map_err(|_| denied())?;
    if !Uid::effective().is_root()
        || uid == 0
        || pid <= 1
        || !directory
            .strip_prefix("/private/tmp/inode-peer.")
            .is_some_and(|s| s.len() == 8 && s.bytes().all(|b| b.is_ascii_alphanumeric()))
    {
        return Err(denied());
    }
    let meta = fs::symlink_metadata(directory)?;
    if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o777 != 0o700 {
        return Err(denied());
    }
    let (_, requirement) = identity()?;
    let mut stream = UnixStream::connect(Path::new(directory).join("device"))?;
    verify_peer(&stream, uid, Some(pid), &requirement)?;
    stream.set_read_timeout(Some(IO_LIMIT))?;
    stream.set_write_timeout(Some(IO_LIMIT))?;
    let mut addr = [0; 16];
    stream.read_exact(&mut addr)?;
    let gateway = IpAddr::V6(Ipv6Addr::from(addr)).to_canonical();
    serve_requests(&mut stream, uid, Some(pid), &requirement, gateway)
}

struct ActiveGuard(Arc<AtomicUsize>);

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn handle_daemon_client(
    mut stream: UnixStream,
    requirement_text: &str,
    require_non_root: bool,
) -> io::Result<()> {
    let requirement: SecRequirement = requirement_text.parse().map_err(|_| denied())?;
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(IO_LIMIT))?;
    stream.set_write_timeout(Some(IO_LIMIT))?;
    let peer_uid = getsockopt(&stream, sockopt::LocalPeerCred)?.uid();
    if require_non_root && peer_uid == 0 {
        return Err(denied());
    }
    verify_peer(&stream, peer_uid, None, &requirement)?;
    stream.write_all(&[DAEMON_READY])?;
    let Some(first) = read_first_byte(&mut stream)? else {
        // Status/install probes disconnect right after verifying DAEMON_READY.
        return Ok(());
    };
    let mut addr = [0u8; 16];
    addr[0] = first;
    stream.read_exact(&mut addr[1..])?;
    let gateway = IpAddr::V6(Ipv6Addr::from(addr)).to_canonical();
    serve_requests(&mut stream, peer_uid, None, &requirement, gateway)
}

fn serve_listener(
    listener: UnixListener,
    requirement_text: String,
    require_non_root: bool,
    idle_timeout: Duration,
) -> io::Result<()> {
    listener.set_nonblocking(true)?;
    let requirement: Arc<str> = Arc::from(requirement_text);
    let active = Arc::new(AtomicUsize::new(0));
    let mut last_activity = Instant::now();
    let spawn_client = |stream: UnixStream, active: &Arc<AtomicUsize>, req: &Arc<str>| {
        if active.fetch_add(1, Ordering::AcqRel) >= MAX_DAEMON_CLIENTS {
            active.fetch_sub(1, Ordering::AcqRel);
            return;
        }
        let guard = ActiveGuard(Arc::clone(active));
        let req = Arc::clone(req);
        if std::thread::Builder::new()
            .name("utun-client".to_owned())
            .spawn(move || {
                let _guard = guard;
                let _ = handle_daemon_client(stream, &req, require_non_root);
            })
            .is_err()
        {
            // Dropping `guard` when spawn fails releases the active slot automatically.
        }
    };
    loop {
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    last_activity = Instant::now();
                    spawn_client(stream, &active, &requirement);
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        let busy = active.load(Ordering::Acquire) > 0;
        if busy {
            last_activity = Instant::now();
        } else if last_activity.elapsed() >= idle_timeout {
            match listener.accept() {
                Ok((stream, _)) => {
                    last_activity = Instant::now();
                    spawn_client(stream, &active, &requirement);
                    continue;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(()),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        let mut pfd = libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let wait_ms = if busy {
            idle_timeout.min(Duration::from_secs(2)).as_millis().max(1) as i32
        } else {
            idle_timeout
                .saturating_sub(last_activity.elapsed())
                .as_millis()
                .clamp(1, i32::MAX as u128) as i32
        };
        // SAFETY: pfd points to a single valid pollfd for our live listener fd.
        let rc = unsafe { libc::poll(&mut pfd, 1, wait_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() != ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }
}

/// Entry point for the socket-activated LaunchDaemon (`__utun-daemon`).
/// Only runs as root under launchd and only serves clients matching our
/// verified certificate designated requirement (or exact CDHash when ad-hoc).
pub fn serve_daemon() -> io::Result<()> {
    if !Uid::effective().is_root() {
        return Err(denied());
    }
    let id = peer_identity()?;
    let requirement_text = id.daemon_requirement_text;
    let mut raw_fds: *mut libc::c_int = std::ptr::null_mut();
    let mut count: libc::size_t = 0;
    // SAFETY: LAUNCHD_SOCKET_KEY is NUL-terminated; raw_fds and count are valid out-pointers.
    let rc =
        unsafe { launch_activate_socket(LAUNCHD_SOCKET_KEY.as_ptr(), &mut raw_fds, &mut count) };
    if rc != 0 || raw_fds.is_null() || count == 0 {
        if rc == 0 && !raw_fds.is_null() {
            // SAFETY: raw_fds was allocated by launch_activate_socket on success.
            unsafe { libc::free(raw_fds.cast()) };
        }
        return Err(denied());
    }
    // SAFETY: launch_activate_socket succeeded and returned count valid descriptors.
    let fds: Vec<RawFd> = unsafe { std::slice::from_raw_parts(raw_fds, count) }.to_vec();
    // SAFETY: raw_fds was allocated by launch_activate_socket and is no longer accessed.
    unsafe { libc::free(raw_fds.cast()) };
    for &extra in &fds[1..] {
        if extra >= 0 {
            // SAFETY: extra descriptors are valid, owned by this process, and unused.
            unsafe { libc::close(extra) };
        }
    }
    let listen_fd = fds[0];
    if listen_fd < 0 {
        return Err(denied());
    }
    // SAFETY: listen_fd >= 0 is exclusively owned by this process via launch_activate_socket.
    let listener = unsafe { UnixListener::from_raw_fd(listen_fd) };
    fcntl(&listener, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))?;
    serve_listener(listener, requirement_text, true, DAEMON_IDLE_LIMIT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixDatagram;

    #[test]
    fn request_frames_separate_reconnects_and_exclude_the_subnet_mask() {
        let config = TunnelConfig {
            address: Ipv4Addr::new(192, 0, 2, 7),
            prefix_len: Some(24),
            routes: vec![(Ipv4Addr::new(198, 51, 100, 0), 24)],
        };
        let data = encode(&config).unwrap();
        assert_eq!(data, [192, 0, 2, 7, 0, 1, 198, 51, 100, 0, 24]);
        for end in 0..data.len() {
            assert!(decode(&mut &data[..end]).is_err());
        }
        let two = data.repeat(2);
        let mut stream = two.as_slice();
        for _ in 0..2 {
            let parsed = decode(&mut stream).unwrap();
            assert_eq!(parsed.address, config.address);
            assert_eq!(parsed.prefix_len, None);
            assert_eq!(parsed.routes, config.routes);
        }
        assert!(stream.is_empty());
    }

    #[test]
    fn transfers_new_local_descriptors_without_retaining_the_source() {
        let (tx, rx) = UnixStream::pair().unwrap();
        for byte in [1, 2] {
            let (client, server) = UnixDatagram::pair().unwrap();
            send(&tx, server.as_raw_fd()).unwrap();
            drop(server);
            let received = receive(&rx).unwrap();
            let flags = fcntl(&received, FcntlArg::F_GETFD).unwrap();
            assert_ne!(flags & libc::FD_CLOEXEC, 0);
            let server = UnixDatagram::from(received);
            server.send(&[byte]).unwrap();
            let mut buf = [0];
            client.recv(&mut buf).unwrap();
            assert_eq!(buf, [byte]);
        }
    }

    #[test]
    fn cancellation_interrupts_a_pending_reply_without_authorizing() {
        let (mut client, mut peer) = UnixStream::pair().unwrap();
        client.set_read_timeout(Some(CHECK)).unwrap();
        let stop = AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                peer.read_exact(&mut [0; 3]).unwrap();
                stop.store(true, Ordering::Relaxed);
            });
            let err = exchange(&mut client, b"ipc", &stop).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::Interrupted);
        });
    }

    #[test]
    fn rejects_missing_and_extra_descriptors_reports_conflicts_and_eof() {
        let (mut tx, rx) = UnixStream::pair().unwrap();
        tx.write_all(&[0]).unwrap();
        assert_eq!(receive(&rx).unwrap_err().kind(), ErrorKind::InvalidData);
        tx.write_all(&[1]).unwrap();
        assert_eq!(receive(&rx).unwrap_err().kind(), ErrorKind::AddrInUse);
        let (a, b) = UnixDatagram::pair().unwrap();
        sendmsg::<()>(
            tx.as_raw_fd(),
            &[IoSlice::new(&[0])],
            &[ControlMessage::ScmRights(&[a.as_raw_fd(), b.as_raw_fd()])],
            MsgFlags::empty(),
            None,
        )
        .unwrap();
        assert_eq!(receive(&rx).unwrap_err().kind(), ErrorKind::InvalidData);
        drop(tx);
        assert_eq!(receive(&rx).unwrap_err().kind(), ErrorKind::UnexpectedEof);
    }

    #[test]
    fn authenticates_local_peer_and_rejects_mismatched_uid_pid_and_code() {
        let dir = Rendezvous(mkdtemp("/private/tmp/inode-peer.XXXXXXXX").unwrap());
        let path = dir.0.join("device");
        let listener = UnixListener::bind(&path).unwrap();
        let client = UnixStream::connect(&path).unwrap();
        let (server, _) = listener.accept().unwrap();
        drop(listener);
        drop(dir);
        assert!(!path.exists());
        let (_, requirement) = identity().unwrap();
        let uid = Uid::effective().as_raw();
        let pid = std::process::id() as i32;
        for stream in [&server, &client] {
            verify_peer(stream, uid, Some(pid), &requirement).unwrap();
            assert!(verify_peer(stream, uid ^ 1, Some(pid), &requirement).is_err());
            assert!(verify_peer(stream, uid, Some(pid ^ 1), &requirement).is_err());
            let other = r#"identifier "not.the.engine""#.parse().unwrap();
            assert!(verify_peer(stream, uid, Some(pid), &other).is_err());
        }
    }

    #[test]
    fn daemon_status_checks_presence_contents_permissions_socket_and_signature() {
        assert!(is_certificate_backed_requirement(
            "identifier \"io.github.mozkoe.inode.engine\" and certificate root = H\"0123456789abcdef0123456789abcdef01234567\""
        ));
        assert!(is_certificate_backed_requirement(
            "identifier \"io.github.mozkoe.inode.engine\" and anchor apple generic and certificate leaf[subject.OU] = \"TEAM123\""
        ));
        assert!(!is_certificate_backed_requirement(
            "cdhash H\"0123456789abcdef\""
        ));
        assert!(!is_certificate_backed_requirement(
            "identifier \"io.github.mozkoe.inode.engine\" and cdhash H\"0123456789abcdef\""
        ));
        assert!(!is_certificate_backed_requirement(
            "identifier \"io.github.mozkoe.inode.engine\""
        ));
        assert!(!is_certificate_backed_requirement(
            "identifier \"other.app\" and certificate root = H\"0123456789abcdef\""
        ));
        assert!(!is_certificate_backed_requirement(
            "identifier \"io.github.mozkoe.inode.engine\" and certificate root = H\"0123\" or always"
        ));

        let dir = mkdtemp("/private/tmp/inode-status.XXXXXXXX").unwrap();
        let plist = dir.join("helper.plist");
        let binary = dir.join("helper");
        let socket = dir.join("helper.sock");
        let paths = DaemonPaths {
            plist: &plist,
            binary: &binary,
            socket: &socket,
        };
        let (_, requirement) = identity().unwrap();
        let uid = Uid::effective().as_raw();

        assert_eq!(
            daemon_status_at(paths, uid, &requirement, false),
            DaemonStatus::NotInstalled
        );

        fs::write(&plist, DAEMON_PLIST_CONTENT).unwrap();
        fs::set_permissions(&plist, fs::Permissions::from_mode(0o644)).unwrap();
        fs::copy(std::env::current_exe().unwrap(), &binary).unwrap();
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            daemon_status_at(paths, uid, &requirement, false),
            DaemonStatus::NeedsUpdate
        );

        let listener = UnixListener::bind(&socket).unwrap();
        assert_eq!(
            daemon_status_at(paths, uid, &requirement, false),
            DaemonStatus::Installed
        );

        // Certificate-signed update path: matching service version stays Installed;
        // mismatched service version triggers NeedsUpdate.
        assert_eq!(
            daemon_status_at_with_version_check(paths, uid, &requirement, true, |_| Some(
                DAEMON_SERVICE_VERSION.to_owned()
            ),),
            DaemonStatus::Installed
        );
        assert_eq!(
            daemon_status_at_with_version_check(paths, uid, &requirement, true, |_| Some(
                "0.2.11".to_owned()
            ),),
            DaemonStatus::NeedsUpdate
        );

        // Modified plist contents must trigger NeedsUpdate.
        fs::write(&plist, b"<plist/>").unwrap();
        assert_eq!(
            daemon_status_at(paths, uid, &requirement, false),
            DaemonStatus::NeedsUpdate
        );
        fs::write(&plist, DAEMON_PLIST_CONTENT).unwrap();

        // Wrong owner, group-writable permissions, or mismatched signature must fail closed.
        assert_eq!(
            daemon_status_at(paths, uid ^ 1, &requirement, false),
            DaemonStatus::NeedsUpdate
        );
        fs::set_permissions(&plist, fs::Permissions::from_mode(0o664)).unwrap();
        assert_eq!(
            daemon_status_at(paths, uid, &requirement, false),
            DaemonStatus::NeedsUpdate
        );
        fs::set_permissions(&plist, fs::Permissions::from_mode(0o644)).unwrap();
        let other: SecRequirement = r#"identifier "not.the.engine""#.parse().unwrap();
        assert_eq!(
            daemon_status_at(paths, uid, &other, false),
            DaemonStatus::NeedsUpdate
        );

        drop(listener);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn daemon_status_info_parses_versions_and_formats_report() {
        assert_ne!(DAEMON_SERVICE_VERSION, env!("CARGO_PKG_VERSION"));
        assert_eq!(
            parse_service_version("inode-helper 1.0.0\n").as_deref(),
            Some("1.0.0")
        );
        assert_eq!(parse_service_version("inode-rs 0.3.0\n"), None);
        assert_eq!(parse_service_version("inode-helper \n"), None);
        assert_eq!(parse_service_version("inode-helper 1.0.0 bad\n"), None);
        assert_eq!(
            parse_engine_version("inode-rs 0.2.10\n").as_deref(),
            Some("0.2.10")
        );
        assert_eq!(parse_engine_version("other 0.2.10\n"), None);
        assert_eq!(parse_engine_version("inode-rs \n"), None);
        assert_eq!(parse_engine_version("inode-rs 0.2.10 bad\n"), None);

        let dir = mkdtemp("/private/tmp/inode-ver.XXXXXXXX").unwrap();
        let plist = dir.join("helper.plist");
        let binary = dir.join("helper");
        let socket = dir.join("helper.sock");
        let paths = DaemonPaths {
            plist: &plist,
            binary: &binary,
            socket: &socket,
        };
        let id = peer_identity().unwrap();
        let uid = Uid::effective().as_raw();

        let missing =
            daemon_status_info_at(paths, uid, &id.cdhash, &id.cdhash_requirement, false, None);
        assert_eq!(missing.status, DaemonStatus::NotInstalled);
        assert_eq!(missing.installed_version, None);
        assert_eq!(missing.target_version, DAEMON_SERVICE_VERSION);
        assert!(missing.format_report().starts_with("NOT_INSTALLED\n"));

        fs::write(&plist, DAEMON_PLIST_CONTENT).unwrap();
        fs::set_permissions(&plist, fs::Permissions::from_mode(0o644)).unwrap();
        fs::copy(std::env::current_exe().unwrap(), &binary).unwrap();
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();
        let listener = UnixListener::bind(&socket).unwrap();

        let installed =
            daemon_status_info_at(paths, uid, &id.cdhash, &id.cdhash_requirement, false, None);
        assert_eq!(installed.status, DaemonStatus::Installed);
        assert_eq!(
            installed.installed_version.as_deref(),
            Some(DAEMON_SERVICE_VERSION)
        );
        let report = installed.format_report();
        assert!(report.contains(&format!("INSTALLED_VERSION {DAEMON_SERVICE_VERSION}")));
        assert!(report.contains(&format!("TARGET_VERSION {DAEMON_SERVICE_VERSION}")));

        drop(listener);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn install_script_embeds_exact_plist_content() {
        let mut embedded = String::new();
        let mut inside = false;
        for line in INSTALL_DAEMON.lines() {
            if line.contains("<<'EOF'") {
                inside = true;
                continue;
            }
            if inside {
                if line.contains("\"EOF\"") {
                    break;
                }
                let start = line.find('"').unwrap() + 1;
                let end = line.rfind('"').unwrap();
                embedded.push_str(&line[start..end].replace("\\\"", "\""));
                embedded.push('\n');
            }
        }
        assert_eq!(embedded, DAEMON_PLIST_CONTENT);
    }

    #[test]
    fn daemon_listener_verifies_peers_handshakes_and_exits_when_idle() {
        let dir = mkdtemp("/private/tmp/inode-daemon.XXXXXXXX").unwrap();
        let sock = dir.join("helper.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let (req_text, _) = identity().unwrap();
        let uid = Uid::effective().as_raw();
        let stop = AtomicBool::new(false);

        let server = std::thread::spawn({
            let req = req_text.clone();
            move || serve_listener(listener, req, false, Duration::from_millis(200))
        });

        // Two sequential probes succeed and the socket remains intact while idle exits.
        for _ in 0..2 {
            let stream = connect_daemon_socket(&sock, uid, None, None, &stop).unwrap();
            drop(stream);
        }
        server.join().unwrap().unwrap();
        assert!(sock.exists());

        // A daemon expecting a different CDHash rejects the client before sending DAEMON_READY.
        let _ = fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap();
        let reject_server = std::thread::spawn(move || {
            serve_listener(
                listener,
                r#"identifier "not.the.engine""#.to_owned(),
                false,
                Duration::from_millis(200),
            )
        });
        let err = connect_daemon_socket(&sock, uid, None, None, &stop).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        reject_server.join().unwrap().unwrap();

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn daemon_socket_retries_launchd_cold_handoff_and_rejects_untrusted_peers() {
        let dir = mkdtemp("/private/tmp/inode-handoff.XXXXXXXX").unwrap();
        let sock = dir.join("helper.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let stop = AtomicBool::new(false);
        let gateway = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));

        // 1. Cold-start launchd handoff: first connection receives DAEMON_READY, sees PID-1
        // handoff, disconnects with zero bytes sent, then reconnects and sends gateway on #2.
        let server = std::thread::spawn(move || {
            let (mut s1, _) = listener.accept().unwrap();
            s1.write_all(&[DAEMON_READY]).unwrap();
            assert_eq!(read_first_byte(&mut s1).unwrap(), None);

            let (mut s2, _) = listener.accept().unwrap();
            s2.write_all(&[DAEMON_READY]).unwrap();
            let mut addr = [0u8; 16];
            s2.read_exact(&mut addr).unwrap();
            assert_eq!(IpAddr::V6(Ipv6Addr::from(addr)).to_canonical(), gateway);
            listener
        });

        let mut attempts = 0usize;
        let stream = connect_daemon_socket_with_check(&sock, Some(gateway), &stop, |_| {
            attempts += 1;
            if attempts == 1 {
                PeerCheck::LaunchdHandoff
            } else {
                PeerCheck::Verified
            }
        })
        .unwrap();
        drop(stream);
        assert_eq!(attempts, 2);
        let listener = server.join().unwrap();

        // 2. Non-launchd peer rejection fails closed immediately without retrying or sending bytes.
        let reject_server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.write_all(&[DAEMON_READY]).unwrap();
            assert_eq!(read_first_byte(&mut s).unwrap(), None);
        });
        let mut reject_attempts = 0usize;
        let err = connect_daemon_socket_with_check(&sock, Some(gateway), &stop, |_| {
            reject_attempts += 1;
            PeerCheck::Rejected(denied())
        })
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        assert_eq!(reject_attempts, 1);
        reject_server.join().unwrap();

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn applescript_templates_compile_cleanly() {
        for script in [AUTHORIZE, INSTALL_DAEMON, UNINSTALL_DAEMON] {
            let dir = mkdtemp("/private/tmp/inode-osa.XXXXXXXX").unwrap();
            let out = dir.join("out.scpt");
            let mut child = Command::new("/usr/bin/osacompile")
                .args(["-o", out.to_str().unwrap()])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(script.as_bytes())
                .unwrap();
            let output = child.wait_with_output().unwrap();
            let _ = fs::remove_dir_all(&dir);
            assert!(
                output.status.success(),
                "osacompile failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}
