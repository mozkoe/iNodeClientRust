//! One login attempt per session. All requests use one address and trust policy.
use crate::{
    auth::{self, Discovery, Endpoints},
    handshake::{self, TunnelConfig},
    http::{self, Cookies},
    tls::{self, Trust},
};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::SocketAddr;
use zeroize::Zeroizing;

pub struct Session {
    gateway: SocketAddr,
    client: tls::Client,
    cookies: Cookies,
    phase: Phase,
}

enum Phase {
    Initial,
    Ready(Endpoints),
    LoggedIn(String),
    Tunneling(String),
    Closed,
}

pub struct Tunnel {
    pub stream: tls::Stream,
    pub config: TunnelConfig,
    pub buffered: Vec<u8>,
}

/// The gateway completed TLS verification but rejected the resumed tunnel session.
#[derive(Debug)]
pub struct SessionExpired;

impl std::fmt::Display for SessionExpired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VPN 会话已过期，请重新登录")
    }
}

impl std::error::Error for SessionExpired {}

/// Check whether an I/O error came from the gateway rejecting a resumed session.
pub fn is_session_expired(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|cause| cause.is::<SessionExpired>())
}

#[cfg(target_os = "macos")]
#[derive(Debug)]
pub(crate) struct EmptyResumeResponse;

#[cfg(target_os = "macos")]
impl std::fmt::Display for EmptyResumeResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("网关关闭了会话恢复请求")
    }
}

#[cfg(target_os = "macos")]
impl std::error::Error for EmptyResumeResponse {}

fn state_error() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "当前会话状态不允许此操作")
}

impl Session {
    pub fn new(gateway: SocketAddr, trust: Trust) -> io::Result<Self> {
        Ok(Self::from_client(
            gateway,
            tls::Client::new(gateway, trust)?,
        ))
    }

    pub fn with_host(
        gateway: SocketAddr,
        host: &str,
        trust: Trust,
        tls12_only: bool,
    ) -> io::Result<Self> {
        let client = tls::Client::with_host(gateway, host, trust, tls12_only)?;
        Ok(Self::from_client(gateway, client))
    }

    /// Require the leaf from an earlier system-verified check as an additional
    /// condition. Never replace the system verifier or change a live session.
    pub fn require_system_leaf(&mut self, digest: [u8; 32]) -> io::Result<()> {
        if !matches!(self.phase, Phase::Initial) {
            return Err(state_error());
        }
        self.client.require_system_leaf(digest)
    }

    /// Reconnect may wrap the terminal error, so the TLS client retains the
    /// exact observation from the failed connection, if the backend supplied one.
    pub fn report_system_rejection(
        &self,
        observe: impl FnOnce(tls::PresentedCertificate),
    ) -> Option<tls::SystemRejection> {
        let (reason, rejected) = self.client.system_rejection()?;
        if let Some(leaf) = rejected {
            observe(leaf.clone());
        }
        Some(*reason)
    }

    fn from_client(gateway: SocketAddr, client: tls::Client) -> Self {
        Self {
            gateway,
            client,
            cookies: Cookies::default(),
            phase: Phase::Initial,
        }
    }

    fn request(&mut self, path: &str, body: Option<&str>) -> io::Result<Zeroizing<Vec<u8>>> {
        let authority = self.client.authority.as_str();
        http::path(path, authority)?;
        let mut stream = self.client.open()?;
        let method = if body.is_some() { "POST" } else { "GET" };
        http::send(&mut stream, authority, &self.cookies, method, path, body)?;
        let mut reader = BufReader::new(stream);
        let result = http::receive(&mut reader, &mut self.cookies);
        let _ = reader.get_mut().close();
        result
    }

    fn discover_request(
        &mut self,
        initial: &str,
        rejected: &mut dyn FnMut(tls::PresentedCertificate),
    ) -> io::Result<Zeroizing<Vec<u8>>> {
        let mut current = initial.to_owned();
        for _ in 0..4 {
            let authority = self.client.authority.as_str();
            http::path(&current, authority)?;
            // Each hop opens its own TLS stream. Never carry over a prior
            // certificate if a later handshake fails.
            let mut leaf = None;
            let mut stream = self
                .client
                .open_observing(|cert| leaf = Some(cert))
                .inspect_err(|e| {
                    if e.kind() == io::ErrorKind::PermissionDenied
                        && let Some(cert) = leaf
                    {
                        rejected(cert);
                    }
                })?;
            http::send(&mut stream, authority, &self.cookies, "GET", &current, None)?;
            let mut reader = BufReader::new(stream);
            let result = http::receive_or_redirect(&mut reader, &mut self.cookies, authority);
            let _ = reader.get_mut().close();
            match result? {
                http::Response::Ok(body) => return Ok(body),
                http::Response::Redirect(next) => current = next,
            }
        }
        Err(http::invalid())
    }

    pub fn discover(&mut self, domain: Option<&str>) -> io::Result<()> {
        self.discover_reporting(domain, |_| {})
    }

    /// Report only the certificate of a failed TLS identity check during discovery.
    pub fn discover_reporting(
        &mut self,
        domain: Option<&str>,
        mut rejected: impl FnMut(tls::PresentedCertificate),
    ) -> io::Result<()> {
        if !matches!(self.phase, Phase::Initial) {
            return Err(state_error());
        }
        self.phase = Phase::Closed;
        let first = self.discover_request("/svpn/index.cgi", &mut rejected)?;
        let info = match auth::discover(&first, domain)? {
            Discovery::Gateway(info) => info,
            Discovery::Domain(path) => {
                let reply = self.discover_request(&path, &mut rejected)?;
                let Discovery::Gateway(info) = auth::discover(&reply, domain)? else {
                    return Err(http::invalid());
                };
                info
            }
        };
        http::path(&info.login, self.client.authority.as_str())?;
        let logout = info
            .logout
            .as_deref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "网关没有提供注销接口"))?;
        http::path(logout, self.client.authority.as_str())?;
        if self.cookies.authenticated() {
            return Err(http::invalid());
        }
        self.phase = Phase::Ready(info);
        Ok(())
    }

    pub fn login(&mut self, username: &str, password: &str) -> io::Result<()> {
        if !matches!(self.phase, Phase::Ready(_)) {
            return Err(state_error());
        }
        let Phase::Ready(info) = std::mem::replace(&mut self.phase, Phase::Closed) else {
            unreachable!()
        };
        #[cfg(target_os = "macos")]
        let mac = crate::network::local_mac(self.gateway);
        #[cfg(not(target_os = "macos"))]
        let mac: Option<String> = None;
        let form = auth::login_form_v7(username, password, mac.as_deref())?;
        let reply = self.request(&info.login, Some(form.as_str()));
        drop(form);
        if self.cookies.authenticated() {
            self.phase = Phase::LoggedIn(info.logout.ok_or_else(http::invalid)?);
        }
        let result = reply.and_then(|xml| auth::accepted(&xml));
        if let Err(e) = result {
            let _ = self.logout();
            return Err(e);
        }
        if !self.cookies.authenticated() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "缺少隧道会话凭据",
            ));
        }
        Ok(())
    }

    pub fn open_tunnel(&mut self) -> io::Result<Tunnel> {
        let Phase::LoggedIn(logout) = &self.phase else {
            return Err(state_error());
        };
        self.phase = Phase::Tunneling(logout.clone());
        let mut stream = self.client.open()?;
        let (config, buffered) = self.extend(&mut stream)?;
        Ok(Tunnel {
            stream,
            config,
            buffered,
        })
    }

    // Both the initial tunnel and retries use this exact exchange. A retry
    // neither discovers endpoints nor receives a username or password.
    fn extend(&self, stream: &mut (impl Read + Write)) -> io::Result<(TunnelConfig, Vec<u8>)> {
        if !matches!(self.phase, Phase::Tunneling(_)) || !self.cookies.authenticated() {
            return Err(state_error());
        }
        http::send(
            &mut *stream,
            self.client.authority.as_str(),
            &self.cookies,
            "NET_EXTEND",
            "/",
            None,
        )?;
        let mut reader = BufReader::new(stream);
        // A transport that closed before sending even a status line can be
        // retried. Once a response arrives, malformed or denied is terminal.
        if reader.fill_buf()?.is_empty() {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let config = handshake::read_response(&mut reader)?;
        Ok((config, reader.buffer().to_vec()))
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn resume(&self, stop: &std::sync::atomic::AtomicBool) -> io::Result<Tunnel> {
        let mut stream = crate::reconnect::connect(self.gateway, &self.client, stop)?;
        let (config, buffered) = self.extend(&mut stream).map_err(|error| {
            if error.kind() == io::ErrorKind::InvalidData {
                io::Error::new(io::ErrorKind::InvalidData, SessionExpired)
            } else if error.kind() == io::ErrorKind::UnexpectedEof {
                io::Error::new(io::ErrorKind::UnexpectedEof, EmptyResumeResponse)
            } else {
                error
            }
        })?;
        Ok(Tunnel {
            stream: tls::Stream::new(stream.conn, stream.sock.into_inner()),
            config,
            buffered,
        })
    }

    pub fn logout(&mut self) -> io::Result<()> {
        let state = std::mem::replace(&mut self.phase, Phase::Closed);
        let result = match state {
            Phase::LoggedIn(path) | Phase::Tunneling(path) => {
                self.request(&path, None).and_then(|body| {
                    if body.is_empty() {
                        Ok(())
                    } else {
                        auth::accepted(&body)
                    }
                })
            }
            _ => Ok(()),
        };
        self.cookies = Cookies::default();
        result
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.logout();
    }
}
