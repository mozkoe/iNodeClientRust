//! One authenticated TLS policy shared by discovery, login, tunnel and logout.
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{self, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, Error, RootCertStore,
    SignatureScheme,
};
use sha2::{Digest, Sha256};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(10);

/// macOS rejected the certificate's total validity period (errSecCertificateValidityPeriodTooLong).
#[cfg(target_os = "macos")]
#[derive(Debug)]
pub struct CertificateLifetime;

#[cfg(target_os = "macos")]
impl std::fmt::Display for CertificateLifetime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("macOS 拒绝证书，有效期跨度超过系统允许的上限")
    }
}

#[cfg(target_os = "macos")]
impl std::error::Error for CertificateLifetime {}

/// The original system trust decision can outlive the I/O error, for example
/// when a failed reconnect is wrapped in a terminal session error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SystemRejection {
    Trust,
    Lifetime,
}

impl SystemRejection {
    pub fn from_error(error: &io::Error) -> Option<Self> {
        if error.kind() != io::ErrorKind::PermissionDenied {
            return None;
        }
        #[cfg(target_os = "macos")]
        if error
            .get_ref()
            .is_some_and(|e| e.is::<CertificateLifetime>())
        {
            return Some(Self::Lifetime);
        }
        Some(Self::Trust)
    }
}

pub enum Trust {
    System,
    /// The exact leaf certificate, verified independently by the operator.
    Pinned([u8; 32]),
    /// Explicitly disabled server certificate verification (equivalent to iNode VERIFYSERVER=0).
    /// Still requires a valid TLS handshake signature from the presented certificate key.
    Disabled,
}

fn bad_pin() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "需要已核实的 SHA-256 指纹或单张服务端证书",
    )
}

/// Parse a plain SHA-256 digest without assigning it any trust.
pub fn parse_sha256(hex: &str) -> io::Result<[u8; 32]> {
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad_pin());
    }
    let mut digest = [0; 32];
    for (i, n) in digest.iter_mut().enumerate() {
        *n = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(|_| bad_pin())?;
    }
    Ok(digest)
}

impl Trust {
    pub fn fingerprint(value: &str) -> io::Result<Self> {
        parse_sha256(&value.replace(':', "")).map(Self::Pinned)
    }

    pub fn certificate(path: &Path) -> io::Result<Self> {
        if !path.is_file() {
            return Err(bad_pin());
        }
        let mut bytes = Vec::new();
        std::fs::File::open(path)?
            .take(65537)
            .read_to_end(&mut bytes)?;
        if bytes.len() > 65536 {
            return Err(bad_pin());
        }
        if bytes.starts_with(b"-----BEGIN") {
            let items =
                rustls_pemfile::read_all(&mut bytes.as_slice()).collect::<Result<Vec<_>, _>>()?;
            let [rustls_pemfile::Item::X509Certificate(leaf)] = items.as_slice() else {
                return Err(bad_pin());
            };
            bytes = leaf.to_vec();
        }
        let (rest, _) = x509_parser::parse_x509_certificate(&bytes).map_err(|_| bad_pin())?;
        if !rest.is_empty() {
            return Err(bad_pin());
        }
        Ok(Self::Pinned(Sha256::digest(bytes).into()))
    }
}

// The operator's exact certificate is the identity for private gateways without
// DNS names. Enforce certificate validity and TLS proof of key possession too.
#[derive(Debug)]
struct Pinned {
    digest: [u8; 32],
    algorithms: WebPkiSupportedAlgorithms,
}

fn check_leaf(digest: &[u8; 32], der: &[u8], now: UnixTime) -> Result<(), Error> {
    if Sha256::digest(der)[..] != *digest {
        return Err(Error::InvalidCertificate(
            CertificateError::ApplicationVerificationFailure,
        ));
    }
    let (rest, parsed) = x509_parser::parse_x509_certificate(der)
        .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
    if !rest.is_empty() {
        return Err(Error::InvalidCertificate(CertificateError::BadEncoding));
    }
    let t = now.as_secs() as i64;
    if t < parsed.validity().not_before.timestamp() {
        return Err(Error::InvalidCertificate(CertificateError::NotValidYet));
    }
    if t > parsed.validity().not_after.timestamp() {
        return Err(Error::InvalidCertificate(CertificateError::Expired));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub(crate) fn verify_leaf(digest: &[u8; 32], der: &[u8]) -> io::Result<()> {
    check_leaf(digest, der, UnixTime::now()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "服务端证书指纹不匹配或证书不在有效期内",
        )
    })
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        check_leaf(&self.digest, leaf.as_ref(), now)?;
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        crypto::verify_tls12_signature(msg, cert, sig, &self.algorithms)
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        crypto::verify_tls13_signature(msg, cert, sig, &self.algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

#[derive(Debug)]
struct Unverified {
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for Unverified {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        crypto::verify_tls12_signature(msg, cert, sig, &self.algorithms)
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        crypto::verify_tls13_signature(msg, cert, sig, &self.algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// Test the selected TLS policy without sending HTTP data or credentials.
pub fn check_server(address: SocketAddr, trust: Trust, tls12_only: bool) -> io::Result<()> {
    check_server_with_host(address, &address.ip().to_string(), trust, tls12_only)
}

/// Keep the original host for the same SNI and identity checks as login.
pub fn check_server_with_host(
    address: SocketAddr,
    host: &str,
    trust: Trust,
    tls12_only: bool,
) -> io::Result<()> {
    Client::with_host(address, host, trust, tls12_only)?
        .open()?
        .close()
}

/// Untrusted diagnostics from the presented leaf. Never used to select trust.
#[derive(Clone)]
pub struct PresentedCertificate {
    pub not_before: i64,
    pub not_after: i64,
    pub sha256: String,
}

pub fn inspect_server(
    address: SocketAddr,
    host: &str,
    trust: Trust,
    tls12_only: bool,
    mut validity: impl FnMut(i64, i64),
) -> io::Result<()> {
    inspect_certificate(address, host, trust, tls12_only, |leaf| {
        validity(leaf.not_before, leaf.not_after)
    })
}

/// Report the leaf from this single handshake even if authentication fails.
pub fn inspect_certificate(
    address: SocketAddr,
    host: &str,
    trust: Trust,
    tls12_only: bool,
    observe: impl FnMut(PresentedCertificate),
) -> io::Result<()> {
    Client::with_host(address, host, trust, tls12_only)?
        .open_observing(observe)?
        .close()
}

// A connection selects its implementation before opening any socket. It
// never retries a failed handshake with another transport or trust policy.
enum Backend {
    Rust {
        config: Arc<ClientConfig>,
        name: ServerName<'static>,
    },
    #[cfg(target_os = "macos")]
    Apple { host: String, trust: Trust },
}

pub(crate) struct Client {
    address: SocketAddr,
    backend: Backend,
    pub(crate) authority: String,
    // The first successful system handshake fixes this session's identity.
    // A GUI confirmation may constrain it further before discovery.
    system_leaf: Option<OnceLock<[u8; 32]>>,
    // Keep the failed handshake's diagnostics even when reconnect wraps its error.
    system_rejection: OnceLock<(SystemRejection, Option<PresentedCertificate>)>,
}

impl Client {
    pub(crate) fn new(address: SocketAddr, trust: Trust) -> io::Result<Self> {
        Self::with_host(address, &address.ip().to_string(), trust, false)
    }

    pub(crate) fn with_host(
        address: SocketAddr,
        host: &str,
        trust: Trust,
        tls12_only: bool,
    ) -> io::Result<Self> {
        let name =
            ServerName::try_from(host.to_owned()).map_err(|_| io::Error::other("网关名称无效"))?;
        let authority = format!("{host}:{}", address.port());
        let system_leaf = matches!(trust, Trust::System).then(OnceLock::new);
        #[cfg(target_os = "macos")]
        if tls12_only {
            return Ok(Self {
                address,
                authority,
                system_leaf,
                system_rejection: OnceLock::new(),
                backend: Backend::Apple {
                    host: host.to_owned(),
                    trust,
                },
            });
        }
        let versions: &[&rustls::SupportedProtocolVersion] = if tls12_only {
            &[&rustls::version::TLS12]
        } else {
            rustls::DEFAULT_VERSIONS
        };
        let builder =
            ClientConfig::builder_with_provider(Arc::new(crypto::aws_lc_rs::default_provider()))
                .with_protocol_versions(versions)
                .map_err(io::Error::other)?;
        let algorithms = builder.crypto_provider().signature_verification_algorithms;
        let mut config = match trust {
            Trust::System => {
                let mut roots = RootCertStore::empty();
                roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
                if roots.is_empty() {
                    return Err(io::Error::other("系统没有可用的根证书"));
                }
                builder.with_root_certificates(roots).with_no_client_auth()
            }
            Trust::Pinned(digest) => builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(Pinned { digest, algorithms }))
                .with_no_client_auth(),
            Trust::Disabled => builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(Unverified { algorithms }))
                .with_no_client_auth(),
        };
        config.resumption = rustls::client::Resumption::disabled();
        Ok(Self {
            address,
            authority,
            system_leaf,
            system_rejection: OnceLock::new(),
            backend: Backend::Rust {
                config: Arc::new(config),
                name,
            },
        })
    }

    pub(crate) fn require_system_leaf(&self, digest: [u8; 32]) -> io::Result<()> {
        self.system_leaf
            .as_ref()
            .ok_or_else(bad_pin)?
            .set(digest)
            .map_err(|_| bad_pin())
    }

    pub(crate) fn system_rejection(
        &self,
    ) -> Option<&(SystemRejection, Option<PresentedCertificate>)> {
        self.system_rejection.get()
    }

    fn remember_system_rejection(
        &self,
        error: &io::Error,
        presented: Option<&PresentedCertificate>,
    ) {
        if self.system_leaf.is_some()
            && let Some(reason) = SystemRejection::from_error(error)
        {
            let _ = self.system_rejection.set((reason, presented.cloned()));
        }
    }

    fn check_system_leaf(&self, digest: Option<[u8; 32]>) -> io::Result<()> {
        if let Some(required) = &self.system_leaf {
            let actual = digest.ok_or(io::ErrorKind::PermissionDenied)?;
            if required.get_or_init(|| actual) != &actual {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
        }
        Ok(())
    }

    fn socket(&self) -> io::Result<TcpStream> {
        // In particular, never start a logout request after an identity failure.
        if self.system_rejection.get().is_some() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let tcp = TcpStream::connect_timeout(&self.address, TIMEOUT)?;
        tcp.set_read_timeout(Some(TIMEOUT))?;
        tcp.set_write_timeout(Some(TIMEOUT))?;
        tcp.set_nodelay(true)?;
        Ok(tcp)
    }

    pub(crate) fn open(&self) -> io::Result<Stream> {
        self.handshake(self.socket()?)
    }

    pub(crate) fn open_observing(
        &self,
        observe: impl FnMut(PresentedCertificate),
    ) -> io::Result<Stream> {
        self.handshake_observing(self.socket()?, observe)
    }

    pub(crate) fn handshake<S: Read + Write>(&self, sock: S) -> io::Result<Stream<S>> {
        self.handshake_observing(sock, |_| {})
    }

    fn handshake_observing<S: Read + Write>(
        &self,
        mut sock: S,
        mut observe: impl FnMut(PresentedCertificate),
    ) -> io::Result<Stream<S>> {
        let mut digest = None;
        let mut presented = None;
        let result = self.authenticate(&mut sock, |der| {
            let hash = Sha256::digest(der);
            digest = Some(<[u8; 32]>::from(hash));
            if let Ok(([], leaf)) = x509_parser::parse_x509_certificate(der) {
                let span = leaf.validity();
                presented = Some(PresentedCertificate {
                    not_before: span.not_before.timestamp(),
                    not_after: span.not_after.timestamp(),
                    sha256: format!("{hash:x}"),
                });
            }
        });
        // SecureTransport can present the leaf before authenticating it. Only
        // latch or compare after the original TLS backend has fully succeeded.
        let result = result.and_then(|conn| {
            self.check_system_leaf(digest)?;
            Ok(Stream::new(conn, sock))
        });
        if let Err(error) = &result {
            self.remember_system_rejection(error, presented.as_ref());
        }
        if let Some(leaf) = presented {
            observe(leaf);
        }
        result
    }

    fn authenticate(
        &self,
        sock: &mut (impl Read + Write),
        mut observe: impl FnMut(&[u8]),
    ) -> io::Result<Engine> {
        let conn =
            match &self.backend {
                Backend::Rust { config, name } => {
                    let mut conn = ClientConnection::new(config.clone(), name.clone())
                        .map_err(|_| io::Error::other("无法初始化 TLS"))?;
                    let result = conn.complete_io(sock);
                    if let Some(leaf) = conn.peer_certificates().and_then(|chain| chain.first()) {
                        observe(leaf.as_ref());
                    }
                    result.map_err(handshake_error)?;
                    if conn.is_handshaking() {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                    Engine::Rust(Box::new(conn))
                }
                #[cfg(target_os = "macos")]
                Backend::Apple { host, trust } => Engine::Apple(Box::new(
                    crate::apple_tls::handshake(host, trust, sock, &mut observe)?,
                )),
            };
        Ok(conn)
    }
}

pub struct Stream<S = TcpStream> {
    pub(crate) conn: Engine,
    pub(crate) sock: S,
}

impl<S: Read + Write> Stream<S> {
    pub(crate) fn new(conn: Engine, sock: S) -> Self {
        Self { conn, sock }
    }
    pub fn close(&mut self) -> io::Result<()> {
        self.conn.send_close_notify();
        self.flush()
    }
}

impl<S: Read + Write> Read for Stream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            match self.conn.read(buf) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                r => return r,
            }
            self.flush()?;
            if self.conn.read_tls(&mut self.sock)? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
    }
}

impl<S: Read + Write> Write for Stream<S> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.conn.wants_write() {
            self.flush()?
        }
        self.conn.write(&data[..data.len().min(16384)])
    }
    fn flush(&mut self) -> io::Result<()> {
        while self.conn.wants_write() {
            if self.conn.write_tls(&mut self.sock)? == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
        }
        self.sock.flush()
    }
}

pub(crate) enum Engine {
    Rust(Box<ClientConnection>),
    #[cfg(target_os = "macos")]
    Apple(Box<crate::apple_tls::Channel>),
}

impl Engine {
    #[cfg(target_os = "macos")]
    pub(crate) fn wants_read(&self) -> bool {
        match self {
            Self::Rust(c) => c.wants_read(),
            Self::Apple(c) => c.wants_read(),
        }
    }
    pub(crate) fn wants_write(&self) -> bool {
        match self {
            Self::Rust(c) => c.wants_write(),
            #[cfg(target_os = "macos")]
            Self::Apple(c) => c.wants_write(),
        }
    }
    pub(crate) fn write_tls(&mut self, out: &mut impl Write) -> io::Result<usize> {
        match self {
            Self::Rust(c) => c.write_tls(out),
            #[cfg(target_os = "macos")]
            Self::Apple(c) => c.write_tls(out),
        }
    }
    pub(crate) fn read_tls(&mut self, input: &mut impl Read) -> io::Result<usize> {
        match self {
            Self::Rust(c) => {
                let n = c.read_tls(input)?;
                c.process_new_packets().map_err(|error| match error {
                    Error::AlertReceived(_) => io::ErrorKind::ConnectionAborted,
                    _ => io::ErrorKind::InvalidData,
                })?;
                Ok(n)
            }
            #[cfg(target_os = "macos")]
            Self::Apple(c) => c.read_tls(input),
        }
    }
    pub(crate) fn send_close_notify(&mut self) {
        match self {
            Self::Rust(c) => c.send_close_notify(),
            #[cfg(target_os = "macos")]
            Self::Apple(c) => c.send_close_notify(),
        }
    }
}

impl Read for Engine {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Rust(c) => c.reader().read(buf),
            #[cfg(target_os = "macos")]
            Self::Apple(c) => c.read(buf),
        }
    }
}

impl Write for Engine {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Rust(c) => c.writer().write(buf),
            #[cfg(target_os = "macos")]
            Self::Apple(c) => c.write(buf),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// Report only fixed diagnostics and TLS alert names. Never print the peer's
// certificate, host name or arbitrary server-controlled text.
fn handshake_error(error: io::Error) -> io::Error {
    use io::ErrorKind;
    match error.get_ref().and_then(|e| e.downcast_ref::<Error>()) {
        Some(Error::InvalidCertificate(_)) => io::Error::new(
            ErrorKind::PermissionDenied,
            "TLS 证书验证失败，请核对网关身份和证书有效期",
        ),
        Some(Error::AlertReceived(alert)) => io::Error::new(
            ErrorKind::Unsupported,
            format!("网关拒绝 TLS 握手（{alert:?}），请核对网关支持的 TLS 配置"),
        ),
        Some(Error::PeerIncompatible(_)) => {
            io::Error::new(ErrorKind::Unsupported, "网关与客户端的 TLS 参数不兼容")
        }
        Some(Error::PeerMisbehaved(_)) => {
            io::Error::new(ErrorKind::InvalidData, "网关 TLS 握手响应不符合协议")
        }
        Some(Error::InvalidMessage(_)) => {
            io::Error::new(ErrorKind::InvalidData, "无法解析网关的 TLS 响应")
        }
        _ if error.get_ref().is_none() => error
            .raw_os_error()
            .map(io::Error::from_raw_os_error)
            .unwrap_or_else(|| {
                io::Error::new(
                    error.kind(),
                    format!("TLS 握手未完成（{:?}）", error.kind()),
                )
            }),
        _ => io::Error::new(
            error.kind(),
            format!("TLS 握手未完成（{:?}）", error.kind()),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    #[test]
    fn terminal_lifetime_rejection_survives_error_wrapping_and_logout() {
        let address = "127.0.0.1:443".parse().unwrap();
        let client = Client::with_host(address, "localhost", Trust::System, true).unwrap();
        client.require_system_leaf([1; 32]).unwrap();
        let leaf = PresentedCertificate {
            not_before: 0,
            not_after: 1,
            sha256: "ab".repeat(32),
        };
        let error = io::Error::new(io::ErrorKind::PermissionDenied, CertificateLifetime);
        client.remember_system_rejection(&error, Some(&leaf));
        // A generic error from the terminal reconnect path or a suppressed
        // logout cannot replace the original -67901 and its matching leaf.
        client.remember_system_rejection(&io::ErrorKind::PermissionDenied.into(), None);
        let (reason, observed) = client.system_rejection().unwrap();
        assert_eq!(*reason, SystemRejection::Lifetime);
        assert_eq!(observed.as_ref().unwrap().sha256, "ab".repeat(32));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_session_without_a_gui_confirmation_still_locks_the_first_verified_leaf() {
        let address = "127.0.0.1:443".parse().unwrap();
        let client = Client::with_host(address, "localhost", Trust::System, true).unwrap();
        assert_eq!(
            client.check_system_leaf(None).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        client.check_system_leaf(Some([1; 32])).unwrap();
        client.check_system_leaf(Some([1; 32])).unwrap();
        assert!(client.require_system_leaf([2; 32]).is_err());
        assert!(client.check_system_leaf(Some([2; 32])).is_err());
        assert!(client.check_system_leaf(None).is_err());
    }

    #[test]
    fn require_a_full_digest() {
        assert!(Trust::fingerprint(&"ae".repeat(32)).is_ok());
        assert!(Trust::fingerprint(&"0".repeat(63)).is_err());
        assert!(Trust::fingerprint(&"gg".repeat(32)).is_err());
    }
}
