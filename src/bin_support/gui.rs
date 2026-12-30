//! Private stdin/stdout protocol. Only status labels, leaf dates, digest and assigned IPv4.
use inode_client_rust::{
    device_helper, reconnect,
    session::{self, Session},
    tls::{self, Trust},
};
use serde::Deserialize;
use std::io::{self, BufRead, Read, Write};
use std::net::{Ipv4Addr, ToSocketAddrs};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use zeroize::{Zeroize, Zeroizing};

fn default_verify_server() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Request {
    gateway: String,
    username: String,
    password: String,
    domain: String,
    pin: String,
    #[serde(default)]
    confirmed_system_leaf: String,
    #[serde(default = "default_verify_server")]
    verify_server: bool,
    tls12_only: bool,
    reconnect: bool,
    verify: bool,
    #[serde(default)]
    check_only: bool,
    #[serde(default)]
    use_daemon: bool,
}

impl Drop for Request {
    fn drop(&mut self) {
        self.username.zeroize();
        self.password.zeroize();
    }
}

fn emit(label: &str) {
    let _ = writeln!(io::stdout().lock(), "{label}");
}

fn vpn_ipv4_event<T>(
    device: &io::Result<T>,
    address: Ipv4Addr,
    stop: &AtomicBool,
) -> Option<String> {
    (device.is_ok() && !stop.load(Ordering::Relaxed)).then(|| format!("VPN_IPV4 {address}"))
}

fn failure_label(rejection: Option<tls::SystemRejection>, fallback: &'static str) -> &'static str {
    match rejection {
        Some(tls::SystemRejection::Lifetime) => "CERT_LIFETIME",
        Some(tls::SystemRejection::Trust) => "TRUST",
        None => fallback,
    }
}

fn discovery_error(error: io::Error) -> &'static str {
    let fallback = match error.kind() {
        io::ErrorKind::Unsupported | io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData => {
            "PROTOCOL"
        }
        _ => "NETWORK",
    };
    failure_label(tls::SystemRejection::from_error(&error), fallback)
}

fn execute(mut input: Request, stop: &AtomicBool, wake: &AtomicBool) -> Result<(), &'static str> {
    let (host, port) = input.gateway.rsplit_once(':').ok_or("INVALID")?;
    let invalid_credentials = if input.check_only {
        !input.username.is_empty() || !input.password.is_empty() || !input.domain.is_empty()
    } else {
        input.username.trim().is_empty() || input.password.is_empty()
    };
    if host.is_empty()
        || !host
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".-".contains(&c))
        || invalid_credentials
    {
        return Err("INVALID");
    }
    let port = port
        .parse::<u16>()
        .ok()
        .filter(|v| *v != 0)
        .ok_or("INVALID")?;
    let (trust, confirmed_leaf) = if !input.verify_server {
        if !input.pin.is_empty() || !input.confirmed_system_leaf.is_empty() {
            return Err("INVALID");
        }
        (Trust::Disabled, None)
    } else if input.pin.is_empty() {
        // System-mode login always follows the separate credential-free check.
        // The GUI must identify that leaf before we even resolve the destination.
        let leaf = if !input.check_only {
            Some(tls::parse_sha256(&input.confirmed_system_leaf).map_err(|_| "INVALID")?)
        } else if input.confirmed_system_leaf.is_empty() {
            None
        } else {
            return Err("INVALID");
        };
        (Trust::System, leaf)
    } else {
        if !input.confirmed_system_leaf.is_empty() {
            return Err("INVALID");
        }
        (Trust::fingerprint(&input.pin).map_err(|_| "INVALID")?, None)
    };
    emit("DISCOVERING");
    let addr = (host, port)
        .to_socket_addrs()
        .map_err(|_| "NETWORK")?
        .find(|addr| addr.is_ipv4())
        .ok_or("NETWORK")?;
    if stop.load(Ordering::Relaxed) {
        return Ok(());
    }
    let report = |leaf: tls::PresentedCertificate| {
        if !stop.load(Ordering::Relaxed) {
            emit(&format!(
                "CERT_DATES {} {}",
                leaf.not_before, leaf.not_after
            ));
            emit(&format!("CERT_SHA256 {}", leaf.sha256));
        }
    };
    if input.check_only {
        tls::inspect_certificate(addr, host, trust, input.tls12_only, report)
            .map_err(discovery_error)?;
        if !stop.load(Ordering::Relaxed) {
            emit(if input.verify_server {
                "CERT_VALID"
            } else {
                "CERT_UNVERIFIED"
            });
        }
        return Ok(());
    }
    let mut session =
        Session::with_host(addr, host, trust, input.tls12_only).map_err(|_| "INVALID")?;
    if let Some(digest) = confirmed_leaf {
        session.require_system_leaf(digest).map_err(|_| "INVALID")?;
    }
    let domain = (!input.domain.is_empty()).then_some(input.domain.as_str());
    session
        .discover_reporting(domain, report)
        .map_err(discovery_error)?;
    if stop.load(Ordering::Relaxed) {
        return Ok(());
    }
    emit("AUTHENTICATING");
    let login = session.login(&input.username, &input.password);
    input.password.zeroize();
    let failure = |session: &Session, fallback| {
        failure_label(session.report_system_rejection(report), fallback)
    };
    login.map_err(|_| failure(&session, "AUTH"))?;
    let result = (|| {
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        emit("HANDSHAKE");
        let mut first = session.open_tunnel().map_err(|_| "HANDSHAKE_FAILED")?;
        if input.verify || stop.load(Ordering::Relaxed) {
            let _ = first.stream.close();
            return Ok(());
        }
        let mut bridge =
            device_helper::Bridge::with_mode(input.use_daemon).map_err(|_| "DEVICE")?;
        let mut setup_failure = None;
        reconnect::maintain_with_wake(
            &mut session,
            first,
            stop,
            wake,
            input.reconnect,
            |config| {
                emit("CONFIGURING");
                let device = bridge
                    .open_cancellable(config, addr.ip(), stop)
                    .inspect_err(|e| {
                        setup_failure = Some(if e.kind() == io::ErrorKind::AddrInUse {
                            "ROUTE_CONFLICT"
                        } else {
                            "DEVICE"
                        });
                    });
                if let Some(event) = vpn_ipv4_event(&device, config.address, stop) {
                    emit(&event);
                }
                device
            },
            emit,
        )
        .map_err(|error| {
            if let Some(label) = setup_failure {
                label
            } else if session::is_session_expired(&error) {
                "SESSION_EXPIRED"
            } else {
                "LOST"
            }
        })?;
        if !stop.load(Ordering::Relaxed) {
            return Err("LOST");
        }
        Ok(())
    })();
    emit("CLOSING");
    let logout = session.logout();
    result
        .and(logout.map_err(|_| "LOGOUT"))
        .map_err(|label| failure(&session, label))?;
    if input.verify && !stop.load(Ordering::Relaxed) {
        emit("VERIFIED")
    }
    Ok(())
}

fn input() -> io::Result<Request> {
    let mut raw = Zeroizing::new(Vec::with_capacity(32768));
    let size = io::stdin().lock().take(32768).read_until(b'\n', &mut raw)?;
    if size == 0 || size >= 32768 || raw.last() != Some(&b'\n') {
        return Err(io::ErrorKind::InvalidData.into());
    }
    serde_json::from_slice(&raw).map_err(|_| io::ErrorKind::InvalidData.into())
}

pub fn run() -> io::Result<()> {
    if nix::unistd::Uid::effective().is_root() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let request = input()?;
    let stop = Arc::new(AtomicBool::new(false));
    let interrupt = stop.clone();
    ctrlc::set_handler(move || interrupt.store(true, Ordering::Relaxed))
        .map_err(|_| io::ErrorKind::Interrupted)?;
    let cancel = stop.clone();
    let wake = Arc::new(AtomicBool::new(false));
    let wake_signal = wake.clone();
    std::thread::spawn(move || {
        // Closing the parent app or pressing Disconnect closes the pipe.
        // A "WAKE\n" control line nudges an auto-reconnect session after sleep/wake.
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
    if let Err(label) = execute(request, &stop, &wake) {
        emit(label);
        return Err(io::Error::other("连接未完成"));
    }
    emit("STOPPED");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_only_the_current_address_after_successful_device_setup() {
        let stop = AtomicBool::new(false);
        let first = Ipv4Addr::new(192, 0, 2, 7);
        let next = Ipv4Addr::new(192, 0, 2, 19);
        let failed: io::Result<()> = Err(io::ErrorKind::AddrInUse.into());
        assert_eq!(vpn_ipv4_event(&failed, first, &stop), None);
        assert_eq!(
            vpn_ipv4_event(&Ok(()), first, &stop).as_deref(),
            Some("VPN_IPV4 192.0.2.7")
        );
        assert_eq!(
            vpn_ipv4_event(&Ok(()), next, &stop).as_deref(),
            Some("VPN_IPV4 192.0.2.19")
        );
        stop.store(true, Ordering::Relaxed);
        assert_eq!(vpn_ipv4_event(&Ok(()), next, &stop), None);
    }

    #[test]
    fn rejected_gateway_response_does_not_prompt_for_a_certificate() {
        assert_eq!(
            discovery_error(io::ErrorKind::InvalidData.into()),
            "PROTOCOL"
        );
    }

    #[test]
    fn lifetime_label_requires_the_typed_trust_error() {
        let error = io::Error::new(io::ErrorKind::PermissionDenied, tls::CertificateLifetime);
        let generic = io::Error::new(io::ErrorKind::PermissionDenied, error.to_string());
        // Login, initial NET_EXTEND, reconnect and logout may map or discard
        // their I/O error before the GUI reads the stored trust decision.
        for fallback in ["AUTH", "HANDSHAKE_FAILED", "LOST", "LOGOUT"] {
            assert_eq!(
                failure_label(tls::SystemRejection::from_error(&error), fallback),
                "CERT_LIFETIME"
            );
            assert_eq!(
                failure_label(tls::SystemRejection::from_error(&generic), fallback),
                "TRUST"
            );
            assert_eq!(failure_label(None, fallback), fallback);
        }
        assert_eq!(discovery_error(error), "CERT_LIFETIME");
        assert_eq!(discovery_error(generic), "TRUST");
    }
}
