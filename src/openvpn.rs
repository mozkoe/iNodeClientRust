//! The signed, unprivileged engine owns OpenVPN 3 Core. Only validated network
//! parameters cross the system authorization boundary, never the profile.
use crate::{device_helper::Bridge, handshake::TunnelConfig, utun};
use serde::Deserialize;
use std::ffi::{CStr, c_char, c_int, c_void};
use std::io::{self, BufRead, Read, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::{AsRawFd, BorrowedFd, IntoRawFd, OwnedFd};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use zeroize::{Zeroize, Zeroizing};

// OpenVPN 3 ProfileParseLimits::MAX_PROFILE_SIZE applies to the decoded file,
// independently of the larger framing limit for escaped JSON and credentials.
const MAX_PROFILE_SIZE: usize = 256 * 1024;
const MAX_PKCS12_B64_SIZE: usize = 180 * 1024;

#[repr(C)]
struct InodeOpenVPNOptions {
    config: *const c_char,
    username: *const c_char,
    password: *const c_char,
    private_key_password: *const c_char,
    otp: *const c_char,
    proto_override: *const c_char,
    tls_cert_profile: *const c_char,
    proxy_host: *const c_char,
    proxy_port: *const c_char,
    proxy_username: *const c_char,
    proxy_password: *const c_char,
    pkcs12_base64: *const c_char,
    reconnect: c_int,
    connect_timeout: c_int,
    enable_legacy_algorithms: c_int,
    disable_server_cert_verify: c_int,
}

unsafe extern "C" {
    fn inode_openvpn(
        opts: *const InodeOpenVPNOptions,
        ctx: *mut c_void,
        event: extern "C" fn(*mut c_void, *const c_char),
        device: extern "C" fn(
            *mut c_void,
            *const c_char,
            *const c_char,
            c_int,
            *const c_char,
        ) -> c_int,
        stopped: extern "C" fn(*mut c_void) -> c_int,
        woken: extern "C" fn(*mut c_void) -> c_int,
    ) -> c_int;
    fn inode_openvpn_eval(opts: *const InodeOpenVPNOptions) -> c_int;
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub config: String,
    pub username: String,
    pub password: String,
    #[serde(default, rename = "privateKeyPassword")]
    pub private_key_password: String,
    #[serde(default)]
    pub otp: String,
    #[serde(default, rename = "protoOverride")]
    pub proto_override: String,
    #[serde(default, rename = "tlsCertProfile")]
    pub tls_cert_profile: String,
    #[serde(default, rename = "proxyHost")]
    pub proxy_host: String,
    #[serde(default, rename = "proxyPort")]
    pub proxy_port: String,
    #[serde(default, rename = "proxyUsername")]
    pub proxy_username: String,
    #[serde(default, rename = "proxyPassword")]
    pub proxy_password: String,
    #[serde(default, rename = "pkcs12Base64")]
    pub pkcs12_base64: String,
    pub reconnect: bool,
    #[serde(default, rename = "connectTimeout")]
    pub connect_timeout: u16,
    #[serde(default, rename = "enableLegacyAlgorithms")]
    pub enable_legacy_algorithms: bool,
    #[serde(default, rename = "disableServerCertVerify")]
    pub disable_server_cert_verify: bool,
    #[serde(default, rename = "useDaemon")]
    pub use_daemon: bool,
}

impl Request {
    pub fn with_config(config: String) -> Self {
        Self {
            config,
            username: String::new(),
            password: String::new(),
            private_key_password: String::new(),
            otp: String::new(),
            proto_override: String::new(),
            tls_cert_profile: String::new(),
            proxy_host: String::new(),
            proxy_port: String::new(),
            proxy_username: String::new(),
            proxy_password: String::new(),
            pkcs12_base64: String::new(),
            reconnect: false,
            connect_timeout: 0,
            enable_legacy_algorithms: false,
            disable_server_cert_verify: false,
            use_daemon: false,
        }
    }
}

impl Drop for Request {
    fn drop(&mut self) {
        self.config.zeroize();
        self.username.zeroize();
        self.password.zeroize();
        self.private_key_password.zeroize();
        self.otp.zeroize();
        self.proxy_username.zeroize();
        self.proxy_password.zeroize();
        self.pkcs12_base64.zeroize();
    }
}

struct PreparedOptions {
    config: Zeroizing<Vec<u8>>,
    username: Zeroizing<Vec<u8>>,
    password: Zeroizing<Vec<u8>>,
    private_key_password: Zeroizing<Vec<u8>>,
    otp: Zeroizing<Vec<u8>>,
    proto_override: Zeroizing<Vec<u8>>,
    tls_cert_profile: Zeroizing<Vec<u8>>,
    proxy_host: Zeroizing<Vec<u8>>,
    proxy_port: Zeroizing<Vec<u8>>,
    proxy_username: Zeroizing<Vec<u8>>,
    proxy_password: Zeroizing<Vec<u8>>,
    pkcs12_base64: Zeroizing<Vec<u8>>,
    reconnect: c_int,
    connect_timeout: c_int,
    enable_legacy_algorithms: c_int,
    disable_server_cert_verify: c_int,
}

impl PreparedOptions {
    fn from_request(request: &Request) -> io::Result<Self> {
        if request.connect_timeout != 0 && !(5..=300).contains(&request.connect_timeout) {
            return Err(invalid());
        }
        Ok(Self {
            config: string(&request.config, MAX_PROFILE_SIZE)?,
            username: string(&request.username, 4096)?,
            password: string(&request.password, 4096)?,
            private_key_password: string(&request.private_key_password, 4096)?,
            otp: string(&request.otp, 256)?,
            proto_override: string(&request.proto_override, 16)?,
            tls_cert_profile: string(&request.tls_cert_profile, 32)?,
            proxy_host: string(&request.proxy_host, 256)?,
            proxy_port: string(&request.proxy_port, 8)?,
            proxy_username: string(&request.proxy_username, 1024)?,
            proxy_password: string(&request.proxy_password, 4096)?,
            pkcs12_base64: string(&request.pkcs12_base64, MAX_PKCS12_B64_SIZE)?,
            reconnect: request.reconnect.into(),
            connect_timeout: c_int::from(request.connect_timeout),
            enable_legacy_algorithms: request.enable_legacy_algorithms.into(),
            disable_server_cert_verify: request.disable_server_cert_verify.into(),
        })
    }

    fn as_ffi(&self) -> InodeOpenVPNOptions {
        InodeOpenVPNOptions {
            config: self.config.as_ptr().cast(),
            username: self.username.as_ptr().cast(),
            password: self.password.as_ptr().cast(),
            private_key_password: self.private_key_password.as_ptr().cast(),
            otp: self.otp.as_ptr().cast(),
            proto_override: self.proto_override.as_ptr().cast(),
            tls_cert_profile: self.tls_cert_profile.as_ptr().cast(),
            proxy_host: self.proxy_host.as_ptr().cast(),
            proxy_port: self.proxy_port.as_ptr().cast(),
            proxy_username: self.proxy_username.as_ptr().cast(),
            proxy_password: self.proxy_password.as_ptr().cast(),
            pkcs12_base64: self.pkcs12_base64.as_ptr().cast(),
            reconnect: self.reconnect,
            connect_timeout: self.connect_timeout,
            enable_legacy_algorithms: self.enable_legacy_algorithms,
            disable_server_cert_verify: self.disable_server_cert_verify,
        }
    }
}

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
fn string(value: &str, max: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    if value.len() > max || value.as_bytes().contains(&0) {
        return Err(invalid());
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(value.len() + 1));
    bytes.extend_from_slice(value.as_bytes());
    bytes.push(0);
    Ok(bytes)
}

fn network(
    remote: &str,
    address: &str,
    prefix: c_int,
    routes: &str,
) -> io::Result<(IpAddr, TunnelConfig)> {
    let gateway: IpAddr = remote.parse().map_err(|_| invalid())?;
    let address: Ipv4Addr = address.parse().map_err(|_| invalid())?;
    let prefix_len = u8::try_from(prefix)
        .ok()
        .filter(|p| (1..=32).contains(p))
        .ok_or_else(invalid)?;
    if routes.len() > 65536 || routes.split(',').count() > 1024 {
        return Err(invalid());
    }
    let mut split = Vec::new();
    for route in routes.split_terminator(',') {
        let (ip, len) = route.split_once('/').ok_or_else(invalid)?;
        let bits: u8 = len.parse().map_err(|_| invalid())?;
        let base: Ipv4Addr = ip.parse().map_err(|_| invalid())?;
        if !(1..=32).contains(&bits) {
            return Err(invalid());
        }
        split.push((base, bits));
    }
    let config = TunnelConfig {
        address,
        prefix_len: Some(prefix_len),
        routes: split,
    };
    utun::check_request(&config, gateway)?;
    Ok((gateway, config))
}

type Device<'a> = dyn FnMut(&TunnelConfig, IpAddr, &AtomicBool) -> io::Result<OwnedFd> + Send + 'a;
struct Session<'a> {
    open: Box<Device<'a>>,
    callback: Box<dyn FnMut(&str) + Send + 'a>,
    configured: bool,
    failed: bool,
}
struct Context<'a> {
    stop: Arc<AtomicBool>,
    wake: Arc<AtomicBool>,
    session: Mutex<Session<'a>>,
}
impl Session<'_> {
    fn emit(&mut self, event: &str) {
        if self.failed {
            return;
        }
        match event {
            "ONLINE" if !self.configured => return self.emit("DEVICE"),
            "RECONNECTING" => self.configured = false,
            "CONNECTING" | "AUTHENTICATING" | "CONFIGURING" | "ONLINE" | "CLOSING" => {}
            "AUTH" | "KEY_PASS" | "CHALLENGE" | "TRUST" | "NETWORK" | "UNSUPPORTED" | "DEVICE"
            | "ROUTE_CONFLICT" | "LOST" => self.failed = true,
            _ => return,
        }
        (self.callback)(event)
    }
}

// These callbacks can only be invoked synchronously within inode_openvpn's
// lifetime. Core checks cancellation on the same connection thread.
extern "C" fn stopped(ptr: *mut c_void) -> c_int {
    // SAFETY: ptr is the live Context passed to the native client below.
    let ctx = unsafe { &*ptr.cast::<Context<'_>>() };
    ctx.stop.load(Ordering::Relaxed).into()
}

extern "C" fn woken(ptr: *mut c_void) -> c_int {
    // SAFETY: ptr is the live Context passed to the native client below.
    let ctx = unsafe { &*ptr.cast::<Context<'_>>() };
    ctx.wake.swap(false, Ordering::Relaxed).into()
}

extern "C" fn event(ptr: *mut c_void, raw: *const c_char) {
    // SAFETY: the wrapper supplies a live Context and a NUL-terminated event.
    let (ctx, name) = unsafe { (&*ptr.cast::<Context<'_>>(), CStr::from_ptr(raw)) };
    if let Ok(mut state) = ctx.session.lock() {
        state.emit(name.to_str().unwrap_or("UNSUPPORTED"));
    }
}

extern "C" fn device(
    ptr: *mut c_void,
    remote: *const c_char,
    address: *const c_char,
    prefix: c_int,
    routes: *const c_char,
) -> c_int {
    // SAFETY: these string views borrow parameters owned by the C++ call.
    let (ctx, remote, address, routes) = unsafe {
        (
            &*ptr.cast::<Context<'_>>(),
            CStr::from_ptr(remote),
            CStr::from_ptr(address),
            CStr::from_ptr(routes),
        )
    };
    let Ok(mut state) = ctx.session.lock() else {
        return -1;
    };
    if state.failed || ctx.stop.load(Ordering::Relaxed) {
        return -1;
    }
    let Ok((peer, config)) = network(
        remote.to_str().unwrap_or(""),
        address.to_str().unwrap_or(""),
        prefix,
        routes.to_str().unwrap_or("invalid"),
    ) else {
        state.emit("UNSUPPORTED");
        return -1;
    };
    match (state.open)(&config, peer, &ctx.stop) {
        Ok(fd) if !ctx.stop.load(Ordering::Relaxed) => {
            state.configured = true;
            (state.callback)(&format!("VPN_IPV4 {}", config.address));
            fd.into_raw_fd()
        }
        _ if ctx.stop.load(Ordering::Relaxed) => -1,
        Err(e) if e.kind() == io::ErrorKind::AddrInUse => {
            state.emit("ROUTE_CONFLICT");
            -1
        }
        _ => {
            state.emit("DEVICE");
            -1
        }
    }
}

fn eval_options(prepared: &PreparedOptions) -> io::Result<()> {
    let ffi = prepared.as_ffi();
    // SAFETY: every pointer in ffi borrows live, NUL-terminated bytes in prepared.
    if unsafe { inode_openvpn_eval(&ffi) } != 0 {
        return Err(invalid());
    }
    Ok(())
}

pub fn connect(
    request: Request,
    stop: Arc<AtomicBool>,
    open: impl FnMut(&TunnelConfig, IpAddr, &AtomicBool) -> io::Result<OwnedFd> + Send,
    callback: impl FnMut(&str) + Send,
) -> io::Result<()> {
    connect_with_wake(
        request,
        stop,
        Arc::new(AtomicBool::new(false)),
        open,
        callback,
    )
}

fn connect_with_wake(
    request: Request,
    stop: Arc<AtomicBool>,
    wake: Arc<AtomicBool>,
    open: impl FnMut(&TunnelConfig, IpAddr, &AtomicBool) -> io::Result<OwnedFd> + Send,
    callback: impl FnMut(&str) + Send,
) -> io::Result<()> {
    let prepared = PreparedOptions::from_request(&request)?;
    drop(request);
    let context = Context {
        stop,
        wake,
        session: Mutex::new(Session {
            open: Box::new(open),
            callback: Box::new(callback),
            configured: false,
            failed: false,
        }),
    };
    let ffi = prepared.as_ffi();
    let ctx = std::ptr::from_ref(&context).cast_mut().cast();
    // SAFETY: all strings are NUL-terminated in prepared, context outlives the blocking
    // call, and each descriptor is handed over to exactly one native owner.
    let result = unsafe { inode_openvpn(&ffi, ctx, event, device, stopped, woken) };
    drop(prepared);
    let mut state = context.session.lock().map_err(|_| invalid())?;
    if !context.stop.load(Ordering::Relaxed) && !state.failed {
        state.emit("LOST");
    }
    if state.failed || result != 0 {
        return Err(io::Error::other("OpenVPN session ended"));
    }
    Ok(())
}

fn emit(value: &str) {
    let _ = writeln!(io::stdout().lock(), "{value}");
}

pub fn run(check_only: bool) -> io::Result<()> {
    let mut data = Zeroizing::new(Vec::with_capacity(2 * 1024 * 1024));
    let len = io::stdin()
        .lock()
        .take(2 * 1024 * 1024)
        .read_until(b'\n', &mut data)?;
    if data.last() != Some(&b'\n') || len >= 2 * 1024 * 1024 {
        return Err(invalid());
    }
    let request: Request = serde_json::from_slice(&data).map_err(|_| invalid())?;
    drop(data);
    if check_only {
        if !request.username.is_empty()
            || !request.password.is_empty()
            || !request.private_key_password.is_empty()
            || !request.otp.is_empty()
            || !request.proxy_password.is_empty()
        {
            return Err(invalid());
        }
        let prepared = match PreparedOptions::from_request(&request) {
            Ok(p) => p,
            Err(error) => {
                emit("UNSUPPORTED");
                return Err(error);
            }
        };
        if let Err(error) = eval_options(&prepared) {
            emit("UNSUPPORTED");
            return Err(error);
        }
        emit("OVPN_VALID");
        emit("STOPPED");
        return Ok(());
    }
    let use_daemon = request.use_daemon;
    let mut bridge = Bridge::with_mode(use_daemon)?;
    let stop = Arc::new(AtomicBool::new(false));
    let cancel = Arc::clone(&stop);
    ctrlc::set_handler(move || cancel.store(true, Ordering::Relaxed)).map_err(|_| invalid())?;
    let cancel = Arc::clone(&stop);
    let wake = Arc::new(AtomicBool::new(false));
    let wake_signal = Arc::clone(&wake);
    std::thread::spawn(move || {
        let mut stdin = io::stdin().lock();
        let mut line = Vec::with_capacity(16);
        loop {
            line.clear();
            match stdin.by_ref().take(16).read_until(b'\n', &mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) if line == b"WAKE\n" => {
                    wake_signal.store(true, Ordering::Relaxed);
                }
                Ok(_) => break,
            }
        }
        cancel.store(true, Ordering::Relaxed);
    });
    let mut last = None;
    let result = connect_with_wake(
        request,
        stop,
        wake,
        move |cfg, peer, stop| {
            if last.is_some() && last != Some(peer) {
                bridge = Bridge::for_reconnect(use_daemon)?;
            }
            last = Some(peer);
            let device = bridge.open_cancellable(cfg, peer, stop)?;
            // SAFETY: the tunnel owns the original fd until this duplicate is made.
            unsafe { BorrowedFd::borrow_raw(device.as_raw_fd()) }.try_clone_to_owned()
        },
        emit,
    );
    if let Err(e) = result {
        if e.kind() == io::ErrorKind::InvalidData {
            emit("UNSUPPORTED");
        }
        return Err(e);
    }
    emit("STOPPED");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoded_profile_size_is_bounded_in_bytes() {
        let mut value = "é".repeat(128 * 1024);
        assert!(string(&value, MAX_PROFILE_SIZE).is_ok());
        value.push('\n');
        let req = Request::with_config(value);
        assert!(PreparedOptions::from_request(&req).is_err());
    }

    #[test]
    fn options_validate_timeout_and_directives() {
        let mut req = Request::with_config(
            "client\ndev tun\nremote 127.0.0.1 1194\n<ca>\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n</ca>\nauth-user-pass\n"
                .to_owned(),
        );
        req.connect_timeout = 3;
        assert!(PreparedOptions::from_request(&req).is_err());
        req.connect_timeout = 301;
        assert!(PreparedOptions::from_request(&req).is_err());
        req.connect_timeout = 30;
        assert!(PreparedOptions::from_request(&req).is_ok());
    }

    #[test]
    fn validate_routes_and_untrusted_parameters() {
        let test = |routes| network("192.0.2.1", "10.77.8.2", 24, routes);
        assert!(test("198.51.100.0/24").is_ok());
        for bad in [
            "0.0.0.0/0",
            "0.0.0.0/1,128.0.0.0/1",
            "192.0.2.1/32",
            "127.0.0.1/32",
            "x/24",
            "1.2.3.4/33",
        ] {
            assert!(test(bad).is_err());
        }
        assert!(string("x\0y", 8).is_err());
        assert!(string("abc", 2).is_err());
    }
}
