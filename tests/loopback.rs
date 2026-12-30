#![cfg(target_os = "macos")]

use inode_client_rust::{forward, frame, reconnect, session::Session, tls::Trust};
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use sha2::{Digest, Sha256};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixDatagram;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(4);
const COOKIE: &str = "svpnginfo=loopback-test";
const SUCCESS: &str = "<data><result>Success</result></data>";
type Tls = StreamOwned<ServerConnection, TcpStream>;

struct Device(UnixDatagram);

impl AsRawFd for Device {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

impl Read for Device {
    fn read(&mut self, packet: &mut [u8]) -> io::Result<usize> {
        self.0.recv(packet)
    }
}

impl Write for Device {
    fn write(&mut self, packet: &[u8]) -> io::Result<usize> {
        self.0.send(packet)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn packet(id: u8) -> [u8; 20] {
    [
        0x45, 0, 0, 20, 0, id, 0, 0, 64, 253, 0, 0, 192, 0, 2, 1, 198, 51, 100, 1,
    ]
}

fn accept(listener: &TcpListener, config: &Arc<ServerConfig>) -> io::Result<Tls> {
    let start = Instant::now();
    let socket = loop {
        match listener.accept() {
            Ok((socket, address)) => {
                assert!(address.ip().is_loopback());
                break socket;
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if start.elapsed() >= TIMEOUT {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => return Err(e),
        }
    };
    socket.set_nonblocking(false)?;
    socket.set_read_timeout(Some(TIMEOUT))?;
    socket.set_write_timeout(Some(TIMEOUT))?;
    let conn = ServerConnection::new(Arc::clone(config)).map_err(io::Error::other)?;
    Ok(StreamOwned::new(conn, socket))
}

fn request(stream: &mut Tls, method: &str, path: &str, cookie: bool) -> io::Result<()> {
    let mut reader = BufReader::new(&mut *stream);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let mut fields = line.split_ascii_whitespace();
    assert!(fields.next() == Some(method) && fields.next() == Some(path));
    let (mut authenticated, mut length) = (false, 0);
    let mut host = None;
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if line == "\r\n" {
            break;
        }
        let (name, value) = line.split_once(':').expect("invalid request header");
        if name.eq_ignore_ascii_case("host") {
            host = Some(value.trim().to_owned());
        } else if name.eq_ignore_ascii_case("cookie") {
            authenticated |= value.split(';').any(|pair| pair.trim() == COOKIE);
        } else if name.eq_ignore_ascii_case("content-length") {
            length = value.trim().parse::<u64>().expect("invalid body size");
        }
    }
    assert_eq!(authenticated, cookie);
    assert_eq!(length > 0, method == "POST");
    // Drain the form without retaining or displaying credentials.
    assert_eq!(io::copy(&mut reader.take(length), &mut io::sink())?, length);
    if let Some(name) = stream.conn.server_name() {
        let expected = format!("{name}:{}", stream.sock.local_addr()?.port());
        assert_eq!(host.as_deref(), Some(expected.as_str()));
    }
    Ok(())
}

fn finish(stream: &mut Tls, bytes: &[u8]) -> io::Result<()> {
    stream.conn.writer().write_all(bytes)?;
    stream.conn.send_close_notify();
    stream.flush()
}

fn response(stream: &mut Tls, xml: &str, login: bool) -> io::Result<()> {
    let mut headers = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n", xml.len());
    if login {
        headers.push_str(&format!("Set-Cookie: {COOKIE}; Path=/; Secure\r\n"));
    }
    finish(stream, format!("{headers}\r\n{xml}").as_bytes())
}

fn login_gateway(listener: &TcpListener, config: &Arc<ServerConfig>) -> io::Result<()> {
    let mut index = accept(listener, config)?;
    request(&mut index, "GET", "/svpn/index.cgi", false)?;
    response(
        &mut index,
        "<data><gatewayinfo><url><login>/login</login><logout>/logout</logout></url></gatewayinfo></data>",
        false,
    )?;
    drop(index);

    let mut login = accept(listener, config)?;
    request(&mut login, "POST", "/login", false)?;
    response(&mut login, SUCCESS, true)
}

fn gateway(listener: TcpListener, config: Arc<ServerConfig>) -> io::Result<()> {
    login_gateway(&listener, &config)?;
    let connect = || accept(&listener, &config);
    let mut tunnel = connect()?;
    request(&mut tunnel, "NET_EXTEND", "/", true)?;
    // One TLS record includes the response, one packet and half the next frame header.
    let mut first = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nIPADDRESS: 192.0.2.1\r\n\
        SUBNETMASK: 24\r\nROUTES: 198.51.100.0/24;\r\n\r\n"
        .to_vec();
    frame::write_ipv4(&mut first, &packet(1))?;
    let mut next = Vec::new();
    frame::write_ipv4(&mut next, &packet(2))?;
    first.extend_from_slice(&next[..2]);
    tunnel.write_all(&first)?;
    tunnel.flush()?;
    let mut received = [0; 20];
    assert_eq!(frame::read_ipv4(&mut tunnel, &mut received)?, Some(20));
    assert_eq!(received, packet(3));
    finish(&mut tunnel, &next[2..])?;
    assert_eq!(tunnel.read(&mut [0; 1])?, 0);
    drop(tunnel);

    let mut logout = connect()?;
    request(&mut logout, "GET", "/logout", true)?;
    response(&mut logout, SUCCESS, false)
}

fn fixture() -> io::Result<(TcpListener, Arc<ServerConfig>, [u8; 32])> {
    fixture_with_params(
        rcgen::CertificateParams::new(vec!["127.0.0.1".into()]).map_err(io::Error::other)?,
    )
}

fn fixture_with_params(
    params: rcgen::CertificateParams,
) -> io::Result<(TcpListener, Arc<ServerConfig>, [u8; 32])> {
    fixture_with_issuer(params, None)
}

fn fixture_with_issuer(
    params: rcgen::CertificateParams,
    issuer: Option<&rcgen::Issuer<'_, rcgen::KeyPair>>,
) -> io::Result<(TcpListener, Arc<ServerConfig>, [u8; 32])> {
    let signing_key = rcgen::KeyPair::generate().map_err(io::Error::other)?;
    let cert = match issuer {
        Some(issuer) => params.signed_by(&signing_key, issuer),
        None => params.self_signed(&signing_key),
    }
    .map_err(io::Error::other)?
    .der()
    .clone();
    let pin = Sha256::digest(cert.as_ref()).into();
    let key = PrivatePkcs8KeyDer::from(signing_key.serialize_der());
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())
        .map_err(io::Error::other)?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    Ok((listener, Arc::new(config), pin))
}

#[test]
fn pinned_login_bidirectional_tunnel_and_logout() -> io::Result<()> {
    exercise_bidirectional_tunnel(false)
}

#[test]
fn native_tls12_bidirectional_tunnel_and_logout() -> io::Result<()> {
    exercise_bidirectional_tunnel(true)
}

fn exercise_bidirectional_tunnel(tls12_only: bool) -> io::Result<()> {
    let (listener, config, pin) = fixture()?;
    let addr = listener.local_addr()?;
    let server = thread::spawn(move || gateway(listener, config));

    let mut session = Session::with_host(addr, "127.0.0.1", Trust::Pinned(pin), tls12_only)?;
    session.discover(None)?;
    session.login("demo", "test only")?;
    let mut tunnel = session.open_tunnel()?;
    assert_eq!(tunnel.config.address, Ipv4Addr::new(192, 0, 2, 1));
    assert_eq!(tunnel.config.prefix_len, Some(24));
    assert_eq!(tunnel.config.routes, [(Ipv4Addr::new(198, 51, 100, 0), 24)]);
    assert!(!tunnel.buffered.is_empty());

    let (local, peer) = UnixDatagram::pair()?;
    peer.set_read_timeout(Some(TIMEOUT))?;
    peer.set_write_timeout(Some(TIMEOUT))?;
    peer.send(&packet(3))?;
    let mut device = Device(local);
    let stop = AtomicBool::new(false);
    thread::scope(|scope| {
        let (done, timer) = mpsc::channel::<()>();
        let cancel = &stop;
        scope.spawn(move || {
            if timer.recv_timeout(TIMEOUT) == Err(mpsc::RecvTimeoutError::Timeout) {
                cancel.store(true, Ordering::Relaxed);
            }
        });
        let result = forward::pump(&mut tunnel.stream, &tunnel.buffered, &mut device, &stop);
        drop(done);
        result
    })?;
    assert!(!stop.load(Ordering::Relaxed), "forwarding timed out");
    drop(tunnel);
    for id in [1, 2] {
        let mut received = [0; 64];
        let n = peer.recv(&mut received)?;
        assert_eq!(&received[..n], packet(id));
    }
    session.logout()?;
    server.join().expect("mock gateway failed")
}

#[test]
fn reconnect_only_reuses_cookie_and_replaces_interface() -> io::Result<()> {
    let (listener, config, pin) = fixture()?;
    let addr = listener.local_addr()?;
    let stop = Arc::new(AtomicBool::new(false));
    let cancel = stop.clone();
    let server = thread::spawn(move || -> io::Result<()> {
        login_gateway(&listener, &config)?;
        for id in [1, 2] {
            let mut tunnel = accept(&listener, &config)?;
            request(&mut tunnel, "NET_EXTEND", "/", true)?;
            assert_eq!(tunnel.conn.server_name(), Some("vpn.invalid"));
            assert_eq!(
                tunnel.conn.protocol_version(),
                Some(rustls::ProtocolVersion::TLSv1_2)
            );
            let mut reply =
                format!("HTTP/1.1 200 OK\r\nIPADDRESS: 192.0.2.{id}\r\nSUBNETMASK: 24\r\n\r\n")
                    .into_bytes();
            frame::write_ipv4(&mut reply, &packet(id))?;
            tunnel.write_all(&reply)?;
            tunnel.flush()?;
            let mut received = [0; 20];
            assert_eq!(frame::read_ipv4(&mut tunnel, &mut received)?, Some(20));
            assert_eq!(received, packet(10 + id));
            if id == 1 {
                // Simulate transport loss without a TLS close_notify.
                drop(tunnel);
            } else {
                cancel.store(true, Ordering::Relaxed);
                assert_eq!(tunnel.read(&mut [0; 1])?, 0);
            }
        }
        let mut logout = accept(&listener, &config)?;
        request(&mut logout, "GET", "/logout", true)?;
        response(&mut logout, SUCCESS, false)
    });

    let mut session = Session::with_host(addr, "vpn.invalid", Trust::Pinned(pin), true)?;
    session.discover(None)?;
    session.login("demo", "test only")?;
    let tunnel = session.open_tunnel()?;
    let mut events = Vec::new();
    let mut peers = Vec::new();
    thread::scope(|scope| {
        let (done, timer) = mpsc::channel::<()>();
        let watchdog = stop.clone();
        let guard = scope.spawn(move || {
            if timer.recv_timeout(TIMEOUT) == Err(mpsc::RecvTimeoutError::Timeout) {
                watchdog.store(true, Ordering::Relaxed);
                panic!("reconnect timed out");
            }
        });
        let result = reconnect::maintain(
            &mut session,
            tunnel,
            &stop,
            true,
            |config| {
                let id = peers.len() as u8 + 1;
                assert_eq!(config.address, Ipv4Addr::new(192, 0, 2, id));
                let (local, peer) = UnixDatagram::pair()?;
                peer.set_read_timeout(Some(TIMEOUT))?;
                peer.send(&packet(10 + id))?;
                peers.push(peer);
                Ok(Device(local))
            },
            |event| events.push(event),
        );
        drop(done);
        guard.join().expect("watchdog failed");
        result
    })?;
    assert_eq!(events, ["ONLINE", "RECONNECTING", "ONLINE"]);
    assert_eq!(peers.len(), 2);
    for (id, peer) in [1, 2].into_iter().zip(peers) {
        let mut received = [0; 64];
        let n = peer.recv(&mut received)?;
        assert_eq!(&received[..n], packet(id));
    }
    session.logout()?;
    server.join().expect("mock reconnect gateway failed")
}

#[test]
fn mismatch_sends_no_application_data() -> io::Result<()> {
    rejects_server(false, false)
}

#[test]
fn native_tls12_rejects_unknown_server_without_sending_credentials() -> io::Result<()> {
    rejects_server(true, true)
}

#[test]
fn native_tls12_rejects_other_pin_without_sending_credentials() -> io::Result<()> {
    rejects_server(true, false)
}

fn rejects_server(tls12_only: bool, system: bool) -> io::Result<()> {
    let (listener, config, mut pin) = fixture()?;
    let addr = listener.local_addr()?;
    pin[0] ^= 1;
    let server = thread::spawn(move || -> io::Result<()> {
        let mut socket = accept(&listener, &config)?;
        assert!(!matches!(socket.read(&mut [0u8; 1]), Ok(1)));
        Ok(())
    });
    let trust = if system {
        Trust::System
    } else {
        Trust::Pinned(pin)
    };
    let mut session = Session::with_host(addr, "127.0.0.1", trust, tls12_only)?;
    assert_eq!(
        session.discover(None).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert!(session.login("demo", "test only").is_err());
    server.join().unwrap()
}

#[test]
fn login_rejection_and_missing_cookie_are_terminal() -> io::Result<()> {
    for body in ["<data><result>Failure</result></data>", SUCCESS] {
        let (listener, config, pin) = fixture()?;
        let addr = listener.local_addr()?;
        let server = thread::spawn(move || -> io::Result<()> {
            let mut index = accept(&listener, &config)?;
            request(&mut index, "GET", "/svpn/index.cgi", false)?;
            response(
                &mut index,
                "<gatewayinfo><url><login>/login</login><logout>/logout</logout></url></gatewayinfo>",
                false,
            )?;
            let mut login = accept(&listener, &config)?;
            request(&mut login, "POST", "/login", false)?;
            response(&mut login, body, false)
        });
        let mut session = Session::new(addr, Trust::Pinned(pin))?;
        session.discover(None)?;
        assert_eq!(
            session.login("demo", "test only").unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            session.login("demo", "test only").unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(session.open_tunnel().is_err());
        server.join().unwrap()?;
    }
    Ok(())
}

#[test]
fn dropped_session_logs_out_after_rejected_tunnel() -> io::Result<()> {
    let (listener, config, pin) = fixture()?;
    let addr = listener.local_addr()?;
    let server = thread::spawn(move || -> io::Result<()> {
        login_gateway(&listener, &config)?;
        let mut tunnel = accept(&listener, &config)?;
        request(&mut tunnel, "NET_EXTEND", "/", true)?;
        finish(&mut tunnel, b"HTTP/1.1 403 Forbidden\r\n\r\n")?;
        let mut out = accept(&listener, &config)?;
        request(&mut out, "GET", "/logout", true)?;
        response(&mut out, SUCCESS, false)
    });
    let mut session = Session::new(addr, Trust::Pinned(pin))?;
    session.discover(None)?;
    session.login("demo", "test only")?;
    assert!(session.open_tunnel().is_err());
    drop(session);
    server.join().unwrap()
}

#[test]
fn gui_verify_uses_private_pipe_and_never_requests_a_device() -> io::Result<()> {
    let (listener, config, pin) = fixture()?;
    let addr = listener.local_addr()?;
    let server = verification_gateway(listener, config);
    let request = serde_json::json!({
        "gateway":addr.to_string(),"pin":pin.iter().map(|b|format!("{b:02x}")).collect::<String>(),
        "domain":"","username":"demo","password":"synthetic-pass","tls12Only":true,
        "verify":true,"reconnect":true
    });
    let output = run_gui(&request)?;
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "DISCOVERING\nAUTHENTICATING\nHANDSHAKE\nCLOSING\nVERIFIED\nSTOPPED\n"
    );
    server.join().unwrap()
}

fn direct_request(listener: &TcpListener, pin: &[u8; 32]) -> serde_json::Value {
    let mut request = check_request(listener, pin, true);
    request["gateway"] = listener.local_addr().unwrap().to_string().into();
    request["username"] = "demo".into();
    request["password"] = "loopback only".into();
    request["checkOnly"] = false.into();
    request["verify"] = false.into();
    request
}

#[test]
fn gui_connect_enters_device_setup_and_logs_out_on_unsafe_route() -> io::Result<()> {
    let (listener, config, pin) = fixture()?;
    let input = direct_request(&listener, &pin);
    let server = thread::spawn(move || -> io::Result<()> {
        login_gateway(&listener, &config)?;
        let mut tunnel = accept(&listener, &config)?;
        request(&mut tunnel, "NET_EXTEND", "/", true)?;
        // The bridge rejects a route covering loopback before asking macOS
        // for authorization. No interface or route is created by this test.
        finish(
            &mut tunnel,
            b"HTTP/1.1 200 OK\r\nIPADDRESS: 192.0.2.1\r\nROUTES: 127.0.0.0/8;\r\n\r\n",
        )?;
        let mut out = accept(&listener, &config)?;
        request(&mut out, "GET", "/logout", true)?;
        response(&mut out, SUCCESS, false)
    });
    let output = run_gui(&input)?;
    assert!(!output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "DISCOVERING\nAUTHENTICATING\nHANDSHAKE\nCONFIGURING\nCLOSING\nDEVICE\n"
    );
    server.join().unwrap()
}

#[test]
fn gui_connect_stops_before_http_when_the_gateway_is_untrusted() -> io::Result<()> {
    let (listener, config, pin) = fixture()?;
    let mut input = direct_request(&listener, &pin);
    input["confirmedSystemLeaf"] = input["pin"].take();
    input["pin"] = "".into();
    let socket = listener.try_clone()?;
    let server = thread::spawn(move || -> io::Result<()> {
        let mut stream = accept(&socket, &config)?;
        assert!(!matches!(stream.read(&mut [0; 1]), Ok(1)));
        Ok(())
    });
    let output = run_gui(&input)?;
    assert!(!output.status.success());
    assert!(matches!(
        certificate_output(&output.stdout, &pin, true),
        "CERT_LIFETIME\n" | "TRUST\n"
    ));
    server.join().unwrap()?;
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    Ok(())
}

#[test]
fn gui_verify_reports_only_the_rejected_domain_handshake_leaf() -> io::Result<()> {
    for tls12_only in [true, false] {
        let (listener, first, pin) = fixture()?;
        let (_, second, other) = fixture()?;
        assert_ne!(pin, other);
        let mut input = direct_request(&listener, &pin);
        input["verify"] = true.into();
        input["tls12Only"] = tls12_only.into();
        let socket = listener.try_clone()?;
        let server = thread::spawn(move || -> io::Result<()> {
            let mut index = accept(&socket, &first)?;
            request(&mut index, "GET", "/svpn/index.cgi", false)?;
            response(
                &mut index,
                "<domainlist><domain><name>demo</name><url>/domain</url></domain></domainlist>",
                false,
            )?;
            drop(index);
            let mut domain = accept(&socket, &second)?;
            assert!(!matches!(domain.read(&mut [0; 1]), Ok(1)));
            Ok(())
        });
        let output = run_gui(&input)?;
        assert!(!output.status.success());
        assert_eq!(
            certificate_output(&output.stdout, &other, tls12_only),
            "TRUST\n"
        );
        server.join().unwrap()?;
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
    Ok(())
}

#[test]
fn gui_system_leaf_requires_system_mode_and_a_plain_digest() -> io::Result<()> {
    let (listener, _, pin) = fixture()?;
    for verify in [false, true] {
        let mut input = direct_request(&listener, &pin);
        input["pin"] = "".into();
        input["verify"] = verify.into();
        assert!(input.get("confirmedSystemLeaf").is_none());
        let output = run_gui(&input)?;
        assert!(!output.status.success());
        assert_eq!(output.stdout, b"INVALID\n");
    }
    for (check, pinned, digest) in [
        (true, false, "ae".repeat(32)),
        (false, true, "ae".repeat(32)),
        (false, false, String::new()),
        (false, false, "ae:".repeat(31) + "ae"),
        (false, false, "f".repeat(63)),
        (false, false, "0".repeat(65)),
        (false, false, "g".repeat(64)),
        (false, false, " ".repeat(64)),
    ] {
        let mut input = if check {
            check_request(&listener, &pin, false)
        } else {
            direct_request(&listener, &pin)
        };
        if !pinned {
            input["pin"] = "".into();
        }
        input["confirmedSystemLeaf"] = digest.into();
        let output = run_gui(&input)?;
        assert!(!output.status.success());
        assert_eq!(output.stdout, b"INVALID\n");
    }
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    Ok(())
}

#[test]
fn gui_system_leaf_cannot_authorize_an_untrusted_peer() -> io::Result<()> {
    for tls12_only in [true, false] {
        let (listener, config, pin) = fixture()?;
        let mut input = direct_request(&listener, &pin);
        input["confirmedSystemLeaf"] = input["pin"].take();
        input["pin"] = "".into();
        input["tls12Only"] = tls12_only.into();
        input["verify"] = true.into();
        let socket = listener.try_clone()?;
        let server = thread::spawn(move || -> io::Result<()> {
            let mut rejected = accept(&socket, &config)?;
            assert!(!matches!(rejected.read(&mut [0; 1]), Ok(1)));
            Ok(())
        });
        let output = run_gui(&input)?;
        server.join().unwrap()?;
        assert!(!output.status.success());
        assert!(matches!(
            certificate_output(&output.stdout, &pin, tls12_only),
            "CERT_LIFETIME\n" | "TRUST\n"
        ));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
    Ok(())
}

#[test]
fn gui_system_leaf_blocks_even_trusted_rotation_before_each_http_request() -> io::Result<()> {
    struct TestRoots(std::path::PathBuf);
    impl Drop for TestRoots {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let mut params = rcgen::CertificateParams::default();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let issuer = rcgen::CertifiedIssuer::self_signed(
        params,
        rcgen::KeyPair::generate().map_err(io::Error::other)?,
    )
    .map_err(io::Error::other)?;
    let path = std::path::PathBuf::from(format!(
        "target/gui-root-{:x}.pem",
        Sha256::digest(issuer.der())
    ));
    let mut file = std::fs::File::create_new(&path)?;
    let roots = TestRoots(path);
    file.write_all(issuer.pem().as_bytes())?;
    drop(file);
    let leaf = || {
        let params =
            rcgen::CertificateParams::new(vec!["127.0.0.1".into()]).map_err(io::Error::other)?;
        fixture_with_issuer(params, Some(&issuer))
    };
    // A new trusted leaf before the index, login, tunnel, or logout must block
    // even a cookie-only request. Also exercise a failed rustls trust check
    // after a successful index: a missing leaf must never reuse the old one.
    for (rotate, trusted) in (0..=4).map(|n| (n, true)).chain([(1, false)]) {
        let (listener, original, pin) = leaf()?;
        let (_, changed, next) = if trusted { leaf()? } else { fixture()? };
        assert_ne!(pin, next);
        let mut input = direct_request(&listener, &pin);
        input["confirmedSystemLeaf"] = input["pin"].as_str().unwrap().to_uppercase().into();
        input["pin"] = "".into();
        input["tls12Only"] = false.into();
        input["verify"] = true.into();
        let socket = listener.try_clone()?;
        let server = thread::spawn(move || -> io::Result<()> {
            for (step, (verb, path, cookie)) in [
                ("GET", "/svpn/index.cgi", false),
                ("POST", "/login", false),
                ("NET_EXTEND", "/", true),
                ("GET", "/logout", true),
            ]
            .into_iter()
            .enumerate()
            {
                if step == rotate {
                    let mut rejected = accept(&socket, &changed)?;
                    assert!(!matches!(rejected.read(&mut [0; 1]), Ok(1)));
                    if trusted {
                        assert!(!rejected.conn.is_handshaking());
                    }
                    return Ok(());
                }
                let mut stream = accept(&socket, &original)?;
                request(&mut stream, verb, path, cookie)?;
                match step {
                    0 => response(
                        &mut stream,
                        "<data><gatewayinfo><url><login>/login</login><logout>/logout</logout></url></gatewayinfo></data>",
                        false,
                    )?,
                    2 => finish(
                        &mut stream,
                        b"HTTP/1.1 200 OK\r\nIPADDRESS: 192.0.2.1\r\n\r\n",
                    )?,
                    _ => response(&mut stream, SUCCESS, step == 1)?,
                }
            }
            Ok(())
        });
        let output = run_gui_with_roots(&input, Some(&roots.0))?;
        server.join().unwrap()?;
        assert_eq!(output.status.success(), rotate == 4);
        let text = std::str::from_utf8(&output.stdout).unwrap();
        if rotate == 4 {
            assert_eq!(
                text,
                "DISCOVERING\nAUTHENTICATING\nHANDSHAKE\nCLOSING\nVERIFIED\nSTOPPED\n"
            );
        } else {
            let prefix = match rotate {
                0 => "DISCOVERING\n",
                1 => "DISCOVERING\nAUTHENTICATING\n",
                _ => "DISCOVERING\nAUTHENTICATING\nHANDSHAKE\nCLOSING\n",
            };
            let diagnostics = format!("DISCOVERING\n{}", text.strip_prefix(prefix).unwrap());
            assert_eq!(
                certificate_output(diagnostics.as_bytes(), &next, trusted),
                "TRUST\n"
            );
        }
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
    Ok(())
}

#[test]
fn gui_connect_distinguishes_http_refusal_from_certificate_failure() -> io::Result<()> {
    let (listener, config, pin) = fixture()?;
    let input = direct_request(&listener, &pin);
    let socket = listener.try_clone()?;
    let server = thread::spawn(move || -> io::Result<()> {
        let mut index = accept(&socket, &config)?;
        request(&mut index, "GET", "/svpn/index.cgi", false)?;
        finish(
            &mut index,
            b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n",
        )
    });
    let output = run_gui(&input)?;
    assert!(!output.status.success());
    assert_eq!(output.stdout, b"DISCOVERING\nPROTOCOL\n");
    server.join().unwrap()?;
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    Ok(())
}

fn run_gui(request: &serde_json::Value) -> io::Result<std::process::Output> {
    run_gui_with_roots(request, None)
}

fn run_gui_with_roots(
    request: &serde_json::Value,
    roots: Option<&std::path::Path>,
) -> io::Result<std::process::Output> {
    use std::process::{Command, Stdio};
    let engine = std::env::var_os("INODE_TEST_ENGINE")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_inode-rs").into());
    let mut command = Command::new(engine);
    if let Some(roots) = roots {
        // Confine the test CA to this one rustls child. Never modify the
        // process-wide environment or an actual system trust store.
        command
            .env("SSL_CERT_FILE", roots)
            .env_remove("SSL_CERT_DIR");
    }
    let mut child = command
        .arg("__gui")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut control = child.stdin.take().unwrap();
    writeln!(control, "{request}")?;
    let start = Instant::now();
    while child.try_wait()?.is_none() {
        if start.elapsed() > TIMEOUT {
            child.kill()?;
            child.wait()?;
            return Err(io::ErrorKind::TimedOut.into());
        }
        thread::sleep(Duration::from_millis(10));
    }
    child.wait_with_output()
}

fn check_request(listener: &TcpListener, pin: &[u8; 32], tls12_only: bool) -> serde_json::Value {
    serde_json::json!({
        "gateway": format!("localhost:{}", listener.local_addr().unwrap().port()),
        "pin": pin.iter().map(|b|format!("{b:02x}")).collect::<String>(),
        "domain": "", "username": "", "password": "", "tls12Only": tls12_only,
        "verify": true, "reconnect": true, "checkOnly": true
    })
}

// rustls may not expose a rejected leaf via peer_certificates().
fn certificate_output<'a>(bytes: &'a [u8], pin: &[u8; 32], required: bool) -> &'a str {
    let text = std::str::from_utf8(bytes).unwrap();
    let rest = text.strip_prefix("DISCOVERING\n").unwrap();
    if let Some(dates) = rest.strip_prefix("CERT_DATES ") {
        let (dates, events) = dates.split_once('\n').unwrap();
        let (start, end) = dates.split_once(' ').unwrap();
        assert!(start.parse::<i64>().unwrap() < end.parse::<i64>().unwrap());
        let (hash, events) = events.split_once('\n').unwrap();
        let digest = pin.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(hash, format!("CERT_SHA256 {digest}"));
        events
    } else {
        assert!(!required);
        rest
    }
}

#[test]
fn gui_check_only_preserves_sni_and_sends_no_application_data() -> io::Result<()> {
    for tls12_only in [false, true] {
        let (listener, mut config, pin) = fixture()?;
        // The client closes immediately after verification, without reading tickets.
        Arc::get_mut(&mut config).unwrap().send_tls13_tickets = 0;
        let request = check_request(&listener, &pin, tls12_only);
        let socket = listener.try_clone()?;
        let server = thread::spawn(move || -> io::Result<()> {
            let mut stream = accept(&socket, &config)?;
            assert_eq!(stream.read(&mut [0; 1])?, 0);
            assert_eq!(stream.conn.server_name(), Some("localhost"));
            let version = if tls12_only {
                rustls::ProtocolVersion::TLSv1_2
            } else {
                rustls::ProtocolVersion::TLSv1_3
            };
            assert_eq!(stream.conn.protocol_version(), Some(version));
            Ok(())
        });
        let output = run_gui(&request)?;
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        assert_eq!(
            certificate_output(&output.stdout, &pin, true),
            "CERT_VALID\nSTOPPED\n"
        );
        server.join().unwrap()?;
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
    Ok(())
}

#[test]
fn gui_check_only_rejects_credentials_before_connecting() -> io::Result<()> {
    let (listener, _, pin) = fixture()?;
    for field in ["username", "password", "domain"] {
        let mut request = check_request(&listener, &pin, true);
        request[field] = " ".into();
        let output = run_gui(&request)?;
        assert!(!output.status.success());
        assert_eq!(output.stdout, b"INVALID\n");
    }
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    Ok(())
}

#[test]
fn gui_check_only_rejects_untrusted_peers_without_retry() -> io::Result<()> {
    for (tls12_only, system) in [(false, true), (true, false)] {
        let (listener, config, pin) = fixture()?;
        let mut wrong = pin;
        wrong[0] ^= 1;
        let mut request = check_request(&listener, &wrong, tls12_only);
        if system {
            request["pin"] = "".into();
        }
        let socket = listener.try_clone()?;
        let server = thread::spawn(move || -> io::Result<()> {
            let mut stream = accept(&socket, &config)?;
            assert!(!matches!(stream.read(&mut [0; 1]), Ok(1)));
            Ok(())
        });
        let output = run_gui(&request)?;
        assert!(!output.status.success());
        assert_eq!(
            certificate_output(&output.stdout, &pin, tls12_only),
            "TRUST\n"
        );
        server.join().unwrap()?;
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
    Ok(())
}

fn verification_gateway(
    listener: TcpListener,
    config: Arc<ServerConfig>,
) -> thread::JoinHandle<io::Result<()>> {
    thread::spawn(move || -> io::Result<()> {
        login_gateway(&listener, &config)?;
        let mut tunnel = accept(&listener, &config)?;
        request(&mut tunnel, "NET_EXTEND", "/", true)?;
        assert_eq!(
            tunnel.conn.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_2)
        );
        finish(
            &mut tunnel,
            b"HTTP/1.1 200 OK\r\nIPADDRESS: 192.0.2.1\r\n\r\n",
        )?;
        let mut out = accept(&listener, &config)?;
        request(&mut out, "GET", "/logout", true)?;
        response(&mut out, SUCCESS, false)
    })
}

fn signed_app_review(
    port: u16,
    pin: &[u8; 32],
    language: Option<&str>,
) -> io::Result<std::process::Output> {
    let app = std::env::var_os("INODE_TEST_APP").expect("set INODE_TEST_APP");
    let digest = pin.iter().map(|b| format!("{b:02x}")).collect::<String>();
    std::process::Command::new(app)
        .args(["--test-loopback", &port.to_string(), &digest])
        .args(language)
        .output()
}

#[test]
#[ignore = "requires the signed app built by scripts/build-macos, run scripts/test-macos"]
fn signed_swift_app_rejects_wrong_confirmation_and_changed_leaf() -> io::Result<()> {
    for rotate in [false, true] {
        let (listener, first, mut expected) = fixture()?;
        let (_, second, replacement) = fixture()?;
        assert_ne!(expected, replacement);
        if !rotate {
            expected[0] ^= 1;
        }
        let socket = listener.try_clone()?;
        let server = thread::spawn(move || -> io::Result<()> {
            let mut rejected = accept(&socket, &first)?;
            assert!(!matches!(rejected.read(&mut [0; 1]), Ok(1)));
            drop(rejected);
            if rotate {
                let mut changed = accept(&socket, &second)?;
                assert!(!matches!(changed.read(&mut [0; 1]), Ok(1)));
            }
            Ok(())
        });
        let output = signed_app_review(listener.local_addr()?.port(), &expected, None)?;
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        server.join().unwrap()?;
        // No recheck for mismatched input, no login after another leaf appears.
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
    Ok(())
}

#[test]
#[ignore = "requires the signed app built by scripts/build-macos, run scripts/test-macos"]
fn signed_swift_app_validates_engine_and_round_trips() -> io::Result<()> {
    for (language, expected) in [
        (None, "VERIFIED en\n"),
        (Some("zh-Hans"), "VERIFIED zh-Hans\n"),
    ] {
        let (listener, config, pin) = fixture()?;
        let socket = listener.try_clone()?;
        let server = thread::spawn(move || -> io::Result<()> {
            // The rejected handshake cannot authorize a login. This test then
            // supplies an independent fixture identity for the pinned profile.
            let mut rejected = accept(&socket, &config)?;
            assert!(!matches!(rejected.read(&mut [0; 1]), Ok(1)));
            drop(rejected);
            let mut checked = accept(&socket, &config)?;
            assert_eq!(checked.read(&mut [0; 1])?, 0);
            assert_eq!(checked.conn.server_name(), Some("localhost"));
            drop(checked);
            verification_gateway(socket, config).join().unwrap()
        });
        let output = signed_app_review(listener.local_addr()?.port(), &pin, language)?;
        server.join().unwrap()?;
        assert!(output.status.success(), "Swift verification failed");
        assert_eq!(output.stdout, expected.as_bytes());
        // The first action is consumed once, even if the initial sheet closes.
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
    Ok(())
}

#[test]
fn tls_check_only_sends_no_application_data() -> io::Result<()> {
    let (listener, config, pin) = fixture()?;
    let addr = listener.local_addr()?;
    let server = thread::spawn(move || -> io::Result<()> {
        let mut stream = accept(&listener, &config)?;
        assert_eq!(stream.read(&mut [0; 1])?, 0);
        assert_eq!(
            stream.conn.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_2)
        );
        Ok(())
    });
    inode_client_rust::tls::check_server(addr, Trust::Pinned(pin), true)?;
    server.join().unwrap()
}

#[test]
fn native_long_lifetime_rejection_stops_before_http_even_with_a_matching_digest() -> io::Result<()>
{
    // A verified digest alone cannot guarantee that macOS accepts the server's
    // certificate. Exercise the failure with an isolated, locally issued leaf.
    let mut params = rcgen::CertificateParams::default();
    params.not_before = rcgen::date_time_ymd(2025, 1, 1);
    params.not_after = rcgen::date_time_ymd(2045, 1, 1);
    params
        .extended_key_usages
        .push(rcgen::ExtendedKeyUsagePurpose::ServerAuth);
    let (listener, config, pin) = fixture_with_params(params)?;
    let request = direct_request(&listener, &pin);
    let socket = listener.try_clone()?;
    let server = thread::spawn(move || -> io::Result<()> {
        let mut rejected = accept(&socket, &config)?;
        assert!(!matches!(rejected.read(&mut [0; 1]), Ok(1)));
        Ok(())
    });
    let output = run_gui(&request)?;
    server.join().unwrap()?;
    assert!(!output.status.success());
    assert_eq!(
        certificate_output(&output.stdout, &pin, true),
        "CERT_LIFETIME\n"
    );
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    Ok(())
}

#[test]
fn disabled_verification_accepts_untrusted_long_lived_and_expired_certs() -> io::Result<()> {
    let cases = [
        // Self-signed cert whose SAN (127.0.0.1) does not match host vpn.invalid.
        rcgen::CertificateParams::new(vec!["127.0.0.1".into()]).map_err(io::Error::other)?,
        // Long-lived cert rejected by macOS with -67901 under system/pinned validation.
        {
            let mut params = rcgen::CertificateParams::default();
            params.not_before = rcgen::date_time_ymd(2025, 1, 1);
            params.not_after = rcgen::date_time_ymd(2045, 1, 1);
            params
                .extended_key_usages
                .push(rcgen::ExtendedKeyUsagePurpose::ServerAuth);
            params
        },
        // Expired self-signed cert.
        {
            let mut params = rcgen::CertificateParams::default();
            params.not_before = rcgen::date_time_ymd(2020, 1, 1);
            params.not_after = rcgen::date_time_ymd(2021, 1, 1);
            params
        },
    ];
    for params in cases {
        for tls12_only in [true, false] {
            let (listener, config, _) = fixture_with_params(params.clone())?;
            let addr = listener.local_addr()?;
            let server = thread::spawn(move || -> io::Result<()> {
                login_gateway(&listener, &config)?;
                let mut tunnel = accept(&listener, &config)?;
                request(&mut tunnel, "NET_EXTEND", "/", true)?;
                assert_eq!(tunnel.conn.server_name(), Some("vpn.invalid"));
                finish(
                    &mut tunnel,
                    b"HTTP/1.1 200 OK\r\nIPADDRESS: 192.0.2.1\r\n\r\n",
                )?;
                let mut out = accept(&listener, &config)?;
                request(&mut out, "GET", "/logout", true)?;
                response(&mut out, SUCCESS, false)
            });
            let mut session = Session::with_host(addr, "vpn.invalid", Trust::Disabled, tls12_only)?;
            session.discover(None)?;
            session.login("demo", "test only")?;
            let mut tunnel = session.open_tunnel()?;
            let _ = tunnel.stream.close();
            drop(tunnel);
            session.logout()?;
            server.join().unwrap()?;
        }
    }
    Ok(())
}

#[test]
fn gui_disabled_verification_checks_and_verifies_long_lived_self_signed_gateway() -> io::Result<()>
{
    let mut params = rcgen::CertificateParams::default();
    params.not_before = rcgen::date_time_ymd(2025, 1, 1);
    params.not_after = rcgen::date_time_ymd(2045, 1, 1);
    params
        .extended_key_usages
        .push(rcgen::ExtendedKeyUsagePurpose::ServerAuth);
    for tls12_only in [true, false] {
        let (listener, mut config, pin) = fixture_with_params(params.clone())?;
        Arc::get_mut(&mut config).unwrap().send_tls13_tickets = 0;
        let socket = listener.try_clone()?;
        let server_config = Arc::clone(&config);
        let check_server = thread::spawn(move || -> io::Result<()> {
            let mut stream = accept(&socket, &server_config)?;
            assert_eq!(stream.read(&mut [0; 1])?, 0);
            assert_eq!(stream.conn.server_name(), Some("localhost"));
            Ok(())
        });
        let mut check = check_request(&listener, &pin, tls12_only);
        check["pin"] = "".into();
        check["verifyServer"] = false.into();
        let output = run_gui(&check)?;
        check_server.join().unwrap()?;
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        assert_eq!(
            certificate_output(&output.stdout, &pin, true),
            "CERT_UNVERIFIED\nSTOPPED\n"
        );

        let mut verify = direct_request(&listener, &pin);
        verify["pin"] = "".into();
        verify["verifyServer"] = false.into();
        verify["tls12Only"] = tls12_only.into();
        verify["verify"] = true.into();
        let verify_server = thread::spawn(move || -> io::Result<()> {
            login_gateway(&listener, &config)?;
            let mut tunnel = accept(&listener, &config)?;
            request(&mut tunnel, "NET_EXTEND", "/", true)?;
            finish(
                &mut tunnel,
                b"HTTP/1.1 200 OK\r\nIPADDRESS: 192.0.2.1\r\n\r\n",
            )?;
            let mut out = accept(&listener, &config)?;
            request(&mut out, "GET", "/logout", true)?;
            response(&mut out, SUCCESS, false)
        });
        let output = run_gui(&verify)?;
        verify_server.join().unwrap()?;
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            "DISCOVERING\nAUTHENTICATING\nHANDSHAKE\nCLOSING\nVERIFIED\nSTOPPED\n"
        );
    }
    Ok(())
}

#[test]
fn gui_disabled_verification_rejects_pin_or_confirmed_leaf_before_connecting() -> io::Result<()> {
    let (listener, _, pin) = fixture()?;
    let hex: String = pin.iter().map(|b| format!("{b:02x}")).collect();
    for check_only in [false, true] {
        for (pin_val, leaf_val) in [
            (hex.as_str(), ""),
            ("", hex.as_str()),
            (hex.as_str(), hex.as_str()),
        ] {
            let mut input = if check_only {
                check_request(&listener, &pin, true)
            } else {
                direct_request(&listener, &pin)
            };
            input["verifyServer"] = false.into();
            input["pin"] = pin_val.into();
            input["confirmedSystemLeaf"] = leaf_val.into();
            let output = run_gui(&input)?;
            assert!(!output.status.success());
            assert_eq!(output.stdout, b"INVALID\n");
        }
    }
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    Ok(())
}

#[test]
#[ignore = "requires the signed app built by scripts/build-macos, run scripts/test-macos"]
fn signed_swift_app_disabled_verification_round_trips() -> io::Result<()> {
    let mut params = rcgen::CertificateParams::default();
    params.not_before = rcgen::date_time_ymd(2025, 1, 1);
    params.not_after = rcgen::date_time_ymd(2045, 1, 1);
    params
        .extended_key_usages
        .push(rcgen::ExtendedKeyUsagePurpose::ServerAuth);
    let (listener, config, pin) = fixture_with_params(params)?;
    let socket = listener.try_clone()?;
    let server = thread::spawn(move || -> io::Result<()> {
        let mut checked = accept(&socket, &config)?;
        assert_eq!(checked.read(&mut [0; 1])?, 0);
        assert_eq!(checked.conn.server_name(), Some("localhost"));
        drop(checked);
        verification_gateway(socket, config).join().unwrap()
    });
    let app = std::env::var_os("INODE_TEST_APP").expect("set INODE_TEST_APP");
    let digest = pin.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let output = std::process::Command::new(app)
        .args([
            "--test-loopback-unverified",
            &listener.local_addr()?.port().to_string(),
            &digest,
        ])
        .output()?;
    server.join().unwrap()?;
    assert!(
        output.status.success(),
        "Swift disabled-verification test failed"
    );
    assert_eq!(output.stdout, b"VERIFIED_UNVERIFIED\n");
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    Ok(())
}

#[test]
fn v7_redirected_chunked_discovery_and_login_succeeds() -> io::Result<()> {
    let (listener, config, pin) = fixture()?;
    let addr = listener.local_addr()?;
    let server = thread::spawn(move || -> io::Result<()> {
        let mut index = accept(&listener, &config)?;
        request(&mut index, "GET", "/svpn/index.cgi", false)?;
        finish(
            &mut index,
            b"HTTP/1.1 302 Found\r\nLocation: /client_getinfo.cgi\r\nContent-Length: 0\r\n\r\n",
        )?;
        drop(index);

        let mut info = accept(&listener, &config)?;
        request(&mut info, "GET", "/client_getinfo.cgi", false)?;
        let discovery = "<data><gatewayinfo><auth><supportPassword>true</supportPassword>\
            <supportCert>false</supportCert><supportDKey>false</supportDKey>\
            <supportvldimg>false</supportvldimg></auth><url><login>/_xml/login.cgi</login>\
            <logout>/_xml/logout.cgi</logout><challenge>/_xml/login_challenge.cgi</challenge>\
            </url></gatewayinfo></data>";
        let chunked_info = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/html\r\n\r\n\
             {:x}\r\n{discovery}\r\n0\r\n\r\n",
            discovery.len()
        );
        finish(&mut info, chunked_info.as_bytes())?;
        drop(info);

        let mut login = accept(&listener, &config)?;
        request(&mut login, "POST", "/_xml/login.cgi", false)?;
        let login_xml = "<data>\r\n  <result>\r\n    Success\r\n  </result>\r\n  \
            <EMOServer>\r\n  </EMOServer>\r\n  <MSGServer>\r\n  </MSGServer>\r\n  \
            <private>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==</private>\r\n  <URL></URL>\r\n  \
            <OpenWebResource>0</OpenWebResource>\r\n</data>";
        let chunked_login = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nSet-Cookie: {COOKIE}; path=/\r\n\r\n\
             {:x}\r\n{login_xml}\r\n0\r\n\r\n",
            login_xml.len()
        );
        finish(&mut login, chunked_login.as_bytes())?;
        drop(login);

        let mut tunnel = accept(&listener, &config)?;
        request(&mut tunnel, "NET_EXTEND", "/", true)?;
        finish(
            &mut tunnel,
            b"HTTP/1.1 200 OK\r\nIPADDRESS: 192.0.2.1\r\nSUBNETMASK: 24\r\nContent-Length: 0\r\n\r\n",
        )?;
        drop(tunnel);

        let mut logout = accept(&listener, &config)?;
        request(&mut logout, "GET", "/_xml/logout.cgi", true)?;
        finish(&mut logout, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
    });

    let mut session = Session::with_host(addr, "127.0.0.1", Trust::Pinned(pin), true)?;
    session.discover(None)?;
    session.login("demo", "test only")?;
    let mut tunnel = session.open_tunnel()?;
    let _ = tunnel.stream.close();
    drop(tunnel);
    session.logout()?;
    server.join().unwrap()
}

#[test]
fn wake_signal_reattaches_idle_tunnel_without_relogin() -> io::Result<()> {
    let (listener, config, pin) = fixture()?;
    let addr = listener.local_addr()?;
    let stop = Arc::new(AtomicBool::new(false));
    let wake = Arc::new(AtomicBool::new(false));
    let cancel = stop.clone();
    let server = thread::spawn(move || -> io::Result<()> {
        login_gateway(&listener, &config)?;
        // First tunnel remains silent to simulate a half-open socket after sleep.
        let mut first = accept(&listener, &config)?;
        request(&mut first, "NET_EXTEND", "/", true)?;
        first.write_all(b"HTTP/1.1 200 OK\r\nIPADDRESS: 192.0.2.1\r\nSUBNETMASK: 24\r\n\r\n")?;
        first.flush()?;

        // Second tunnel arrives after wake without another login.
        let mut second = accept(&listener, &config)?;
        request(&mut second, "NET_EXTEND", "/", true)?;
        let mut reply =
            b"HTTP/1.1 200 OK\r\nIPADDRESS: 192.0.2.2\r\nSUBNETMASK: 24\r\n\r\n".to_vec();
        frame::write_ipv4(&mut reply, &packet(2))?;
        second.write_all(&reply)?;
        second.flush()?;
        let mut received = [0; 20];
        assert_eq!(frame::read_ipv4(&mut second, &mut received)?, Some(20));
        assert_eq!(received, packet(12));
        cancel.store(true, Ordering::Relaxed);
        assert_eq!(second.read(&mut [0; 1])?, 0);
        drop(first);
        drop(second);

        let mut logout = accept(&listener, &config)?;
        request(&mut logout, "GET", "/logout", true)?;
        response(&mut logout, SUCCESS, false)
    });

    let mut session = Session::with_host(addr, "vpn.invalid", Trust::Pinned(pin), true)?;
    session.discover(None)?;
    session.login("demo", "test only")?;
    let tunnel = session.open_tunnel()?;
    let mut events = Vec::new();
    let mut peers = Vec::new();
    let wake_trigger = wake.clone();
    thread::scope(|scope| {
        let (done, timer) = mpsc::channel::<()>();
        let watchdog = stop.clone();
        let guard = scope.spawn(move || {
            if timer.recv_timeout(TIMEOUT) == Err(mpsc::RecvTimeoutError::Timeout) {
                watchdog.store(true, Ordering::Relaxed);
                panic!("wake reconnect timed out");
            }
        });
        let result = reconnect::maintain_with_wake(
            &mut session,
            tunnel,
            &stop,
            &wake,
            true,
            |config| {
                let id = peers.len() as u8 + 1;
                assert_eq!(config.address, Ipv4Addr::new(192, 0, 2, id));
                let (local, peer) = UnixDatagram::pair()?;
                peer.set_read_timeout(Some(TIMEOUT))?;
                if id == 2 {
                    peer.send(&packet(12))?;
                }
                peers.push(peer);
                Ok(Device(local))
            },
            |event| {
                events.push(event);
                if events.len() == 1 && event == "ONLINE" {
                    wake_trigger.store(true, Ordering::Relaxed);
                }
            },
        );
        drop(done);
        guard.join().expect("watchdog failed");
        result
    })?;
    assert_eq!(events, ["ONLINE", "RECONNECTING", "ONLINE"]);
    assert_eq!(peers.len(), 2);
    let mut received = [0; 64];
    let n = peers[1].recv(&mut received)?;
    assert_eq!(&received[..n], packet(2));
    session.logout()?;
    server.join().expect("mock wake gateway failed")
}

#[test]
fn expired_session_on_resume_reports_session_expired() -> io::Result<()> {
    let (listener, config, pin) = fixture()?;
    let addr = listener.local_addr()?;
    let server = thread::spawn(move || -> io::Result<()> {
        login_gateway(&listener, &config)?;
        let mut first = accept(&listener, &config)?;
        request(&mut first, "NET_EXTEND", "/", true)?;
        first.write_all(b"HTTP/1.1 200 OK\r\nIPADDRESS: 192.0.2.1\r\nSUBNETMASK: 24\r\n\r\n")?;
        first.flush()?;
        drop(first);

        let mut resumed = accept(&listener, &config)?;
        request(&mut resumed, "NET_EXTEND", "/", true)?;
        finish(&mut resumed, b"HTTP/1.1 401 Unauthorized\r\n\r\n")?;
        drop(resumed);

        let mut logout = accept(&listener, &config)?;
        request(&mut logout, "GET", "/logout", true)?;
        response(&mut logout, SUCCESS, false)
    });

    let mut session = Session::with_host(addr, "vpn.invalid", Trust::Pinned(pin), true)?;
    session.discover(None)?;
    session.login("demo", "test only")?;
    let tunnel = session.open_tunnel()?;
    let stop = AtomicBool::new(false);
    let error = reconnect::maintain(
        &mut session,
        tunnel,
        &stop,
        true,
        |_| Ok(Device(UnixDatagram::pair()?.0)),
        |_| {},
    )
    .unwrap_err();
    assert!(inode_client_rust::session::is_session_expired(&error));
    session.logout()?;
    server.join().expect("mock expired-session gateway failed")
}

#[test]
fn certificate_mismatch_on_resume_is_not_session_expired() -> io::Result<()> {
    let (listener, original, pin) = fixture()?;
    let (_, changed, other) = fixture()?;
    assert_ne!(pin, other);
    let addr = listener.local_addr()?;
    let server = thread::spawn(move || -> io::Result<()> {
        login_gateway(&listener, &original)?;
        let mut first = accept(&listener, &original)?;
        request(&mut first, "NET_EXTEND", "/", true)?;
        first.write_all(b"HTTP/1.1 200 OK\r\nIPADDRESS: 192.0.2.1\r\nSUBNETMASK: 24\r\n\r\n")?;
        first.flush()?;
        drop(first);

        let mut rejected = accept(&listener, &changed)?;
        assert!(!matches!(rejected.read(&mut [0; 1]), Ok(1)));
        Ok(())
    });

    let mut session = Session::with_host(addr, "vpn.invalid", Trust::Pinned(pin), true)?;
    session.discover(None)?;
    session.login("demo", "test only")?;
    let tunnel = session.open_tunnel()?;
    let stop = AtomicBool::new(false);
    let error = reconnect::maintain(
        &mut session,
        tunnel,
        &stop,
        true,
        |_| Ok(Device(UnixDatagram::pair()?.0)),
        |_| {},
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert!(!inode_client_rust::session::is_session_expired(&error));
    server.join().expect("mock rotated-cert gateway failed")
}
