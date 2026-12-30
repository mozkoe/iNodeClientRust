//! Secure Transport TLS 1.2, with bounded ciphertext queues for the poll loop.
use crate::tls::{CertificateLifetime, Trust, verify_leaf};
use core_foundation::base::{CFTypeRef, TCFType};
use security_framework::{
    base::Error,
    certificate::SecCertificate,
    policy::SecPolicy,
    secure_transport::{
        HandshakeError, SessionState, SslConnectionType, SslContext, SslProtocol, SslProtocolSide,
        SslStream,
    },
};
use std::collections::VecDeque;
use std::io::{self, ErrorKind, Read, Write};
use std::net::IpAddr;

const RECORD: usize = 16 * 1024;
const LIMIT: usize = 4 * RECORD;

fn retry<T>(mut operation: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    loop {
        match operation() {
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

#[derive(Default)]
struct Bio {
    incoming: VecDeque<u8>,
    outgoing: VecDeque<u8>,
}

impl Read for Bio {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.incoming.is_empty() && !buf.is_empty() {
            return Err(ErrorKind::WouldBlock.into());
        }
        self.incoming.read(buf)
    }
}

impl Write for Bio {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() > LIMIT - self.outgoing.len() {
            return Err(ErrorKind::InvalidData.into());
        }
        self.outgoing.extend(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn io_error(error: io::Error) -> io::Error {
    error
        .raw_os_error()
        .map(io::Error::from_raw_os_error)
        .unwrap_or_else(|| io::Error::from(error.kind()))
}

impl Bio {
    fn fill(&mut self, input: &mut impl Read) -> io::Result<usize> {
        let space = RECORD.min(LIMIT - self.incoming.len());
        if space == 0 {
            return Err(ErrorKind::WouldBlock.into());
        }
        let mut bytes = [0; RECORD];
        let count = input.read(&mut bytes[..space]).map_err(io_error)?;
        // Never translate an unauthenticated transport EOF into close_notify.
        if count == 0 {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        self.incoming.extend(&bytes[..count]);
        Ok(count)
    }

    fn drain(&mut self, out: &mut impl Write) -> io::Result<usize> {
        if self.outgoing.is_empty() {
            return Ok(0);
        }
        let n = out
            .write(self.outgoing.make_contiguous())
            .map_err(io_error)?;
        if n == 0 {
            return Err(ErrorKind::WriteZero.into());
        }
        self.outgoing.drain(..n);
        Ok(n)
    }

    fn flush_handshake(&mut self, out: &mut impl Write) -> io::Result<()> {
        while !self.outgoing.is_empty() {
            retry(|| self.drain(out))?;
        }
        retry(|| out.flush()).map_err(io_error)
    }
}

fn untrusted() -> io::Error {
    io::Error::new(ErrorKind::PermissionDenied, "TLS 服务端身份或证书验证失败")
}

fn trust_error(code: isize) -> io::Error {
    if code == -67901 {
        return io::Error::new(ErrorKind::PermissionDenied, CertificateLifetime);
    }
    untrusted()
}

fn status(code: i32) -> io::Error {
    // Secure Transport OSStatus values from Security/SecBase.h. Never expose
    // the underlying CFError, which may contain host or certificate details.
    let kind = match code {
        -9808..=-9807
        | -9815..=-9812
        | -9829..=-9825
        | -9831
        | -9843..=-9841
        | -9863..=-9862
        | -9885..=-9883 => return untrusted(),
        -9803 => ErrorKind::WouldBlock,
        -9805 | -9806 | -9816 | -9852 => ErrorKind::UnexpectedEof,
        -9853 => ErrorKind::TimedOut,
        -9801 | -9818 | -9824 | -9836 | -9837 | -9858 => ErrorKind::Unsupported,
        _ => ErrorKind::InvalidData,
    };
    io::Error::new(kind, format!("系统 TLS 处理失败（OSStatus {code}）"))
}

fn tls_error(error: Error) -> io::Error {
    status(error.code())
}

fn data_error(error: io::Error) -> io::Error {
    match error.get_ref().and_then(|e| e.downcast_ref::<Error>()) {
        Some(e) => status(e.code()),
        None => error.kind().into(),
    }
}

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    fn SSLSetSessionOption(ctx: CFTypeRef, option: i32, value: u8) -> i32;
    fn SecTrustGetCertificateAtIndex(trust: CFTypeRef, index: isize) -> CFTypeRef;
}

fn authenticate(
    ctx: &SslContext,
    host: &str,
    trust: &Trust,
    observe: &mut dyn FnMut(&[u8]),
) -> io::Result<()> {
    let mut peer = ctx
        .peer_trust2()
        .map_err(|_| untrusted())?
        .ok_or_else(untrusted)?;
    // Read only the leaf originally presented by the server. It is still
    // untrusted here, including when its dates are shown in diagnostics.
    // SAFETY: this thread exclusively owns the live peer trust object.
    let raw = unsafe { SecTrustGetCertificateAtIndex(peer.as_CFTypeRef(), 0) };
    if raw.is_null() {
        return Err(untrusted());
    }
    // SAFETY: retain the borrowed SecCertificateRef before changing the policy.
    let leaf = unsafe { SecCertificate::wrap_under_get_rule(raw as _) };
    let der = leaf.to_der();
    observe(&der);
    let name = match trust {
        Trust::System => Some(host),
        Trust::Pinned(digest) => {
            verify_leaf(digest, &der)?;
            peer.set_anchor_certificates(&[leaf])
                .map_err(|_| untrusted())?;
            peer.set_trust_anchor_certificates_only(true)
                .map_err(|_| untrusted())?;
            // As in the rustls backend the exact pin identifies private gateways.
            None
        }
        // Equivalent to Intel iNode VERIFYSERVER=0: skip certificate chain,
        // hostname, expiry and -67901 lifetime checks while Secure Transport
        // still completes TLS 1.2 handshake signature verification.
        Trust::Disabled => return Ok(()),
    };
    let policy = SecPolicy::create_ssl(SslProtocolSide::SERVER, name);
    peer.set_policy(&policy).map_err(|_| untrusted())?;
    peer.evaluate_with_error()
        .map_err(|e| trust_error(e.code()))
}

pub(crate) fn handshake(
    host: &str,
    trust: &Trust,
    io: &mut (impl Read + Write),
    observe: &mut dyn FnMut(&[u8]),
) -> io::Result<Channel> {
    let mut ctx =
        SslContext::new(SslProtocolSide::CLIENT, SslConnectionType::STREAM).map_err(tls_error)?;
    ctx.set_protocol_version_min(SslProtocol::TLS12)
        .map_err(tls_error)?;
    ctx.set_protocol_version_max(SslProtocol::TLS12)
        .map_err(tls_error)?;
    if host.parse::<IpAddr>().is_err() {
        ctx.set_peer_domain_name(host).map_err(tls_error)?;
    }
    // Resumption requires a peer ID. Never set one or enable session tickets.
    ctx.set_session_tickets_enabled(false).map_err(tls_error)?;
    ctx.set_false_start(false).map_err(tls_error)?;
    ctx.set_break_on_server_auth(true).map_err(tls_error)?;
    ctx.set_break_on_cert_requested(true).map_err(tls_error)?;
    // SecureTransport.h kSSLSessionOptionAllowRenegotiation, missing in the crate.
    // SAFETY: ctx is an exclusively owned SSLContextRef prior to SSLHandshake.
    let ret = unsafe { SSLSetSessionOption(ctx.as_CFTypeRef(), 8, 0) };
    if ret != 0 {
        return Err(status(ret));
    }

    let mut authenticated = false;
    let mut result = ctx.handshake(Bio::default());
    loop {
        let mut mid = match result {
            Ok(mut stream) => {
                if !authenticated
                    || stream
                        .context()
                        .negotiated_protocol_version()
                        .map_err(tls_error)?
                        != SslProtocol::TLS12
                {
                    return Err(untrusted());
                }
                stream.get_mut().flush_handshake(io)?;
                return Ok(Channel {
                    stream,
                    closed: false,
                    closing: false,
                    close_error: None,
                });
            }
            Err(HandshakeError::Failure(e)) => return Err(tls_error(e)),
            Err(HandshakeError::Interrupted(mid)) => mid,
        };
        if mid.server_auth_completed() && !authenticated {
            authenticate(mid.context(), host, trust, observe)?;
            authenticated = true;
        } else if mid.would_block() {
            let bio = mid.get_mut();
            bio.flush_handshake(io)?;
            retry(|| bio.fill(io))?;
        } else if mid.client_cert_requested() {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "不支持网关要求的客户端证书认证",
            ));
        } else {
            return Err(untrusted());
        }
        result = mid.handshake();
    }
}

pub(crate) struct Channel {
    stream: SslStream<Bio>,
    closed: bool,
    closing: bool,
    close_error: Option<io::Error>,
}

impl Channel {
    pub(crate) fn wants_write(&self) -> bool {
        self.close_error.is_some() || !self.stream.get_ref().outgoing.is_empty()
    }

    pub(crate) fn wants_read(&self) -> bool {
        !self.closed && !self.closing && self.stream.get_ref().incoming.len() < LIMIT
    }

    pub(crate) fn read_tls(&mut self, input: &mut impl Read) -> io::Result<usize> {
        self.stream.get_mut().fill(input)
    }

    pub(crate) fn write_tls(&mut self, output: &mut impl Write) -> io::Result<usize> {
        if let Some(e) = self.close_error.take() {
            return Err(e);
        }
        self.stream.get_mut().drain(output)
    }

    pub(crate) fn send_close_notify(&mut self) {
        if !self.closing {
            self.closing = true;
            self.close_error = self.stream.close().err().map(data_error);
        }
    }
}

impl Read for Channel {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.closed || buf.is_empty() {
            return Ok(0);
        }
        let result = self.stream.read(buf).map_err(data_error);
        if matches!(result, Ok(0))
            && self.stream.context().state().map_err(tls_error)? == SessionState::ABORTED
        {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        if matches!(result, Ok(0)) {
            self.closed = true;
        }
        result
    }
}

impl Write for Channel {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        if self.closed || self.closing {
            return Err(ErrorKind::BrokenPipe.into());
        }
        // Reserve space for a full ciphertext record, its overhead and an alert.
        if self.stream.get_ref().outgoing.len() > LIMIT - 2 * RECORD {
            return Err(ErrorKind::WouldBlock.into());
        }
        self.stream
            .write(&data[..data.len().min(RECORD)])
            .map_err(data_error)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush().map_err(data_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trust_errors_expose_only_fixed_messages() {
        let err = trust_error(-67901);
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        assert!(err.get_ref().unwrap().is::<CertificateLifetime>());
        assert_eq!(
            err.to_string(),
            "macOS 拒绝证书，有效期跨度超过系统允许的上限"
        );
        assert_eq!(trust_error(-67854).to_string(), untrusted().to_string());
    }

    #[test]
    fn network_timeout_and_raw_os_errors_remain_retryable() {
        assert_eq!(status(-9853).kind(), ErrorKind::TimedOut);
        assert_eq!(status(-9806).kind(), ErrorKind::UnexpectedEof);
        assert_eq!(status(-9816).kind(), ErrorKind::UnexpectedEof);
        assert_eq!(status(-9852).kind(), ErrorKind::UnexpectedEof);
        let preserved = io_error(io::Error::from_raw_os_error(libc::EHOSTDOWN));
        assert_eq!(preserved.raw_os_error(), Some(libc::EHOSTDOWN));
        let wrapped = io_error(io::Error::new(ErrorKind::TimedOut, "secret"));
        assert_eq!(wrapped.kind(), ErrorKind::TimedOut);
        assert!(!wrapped.to_string().contains("secret"));
    }

    #[test]
    fn fragmented_input_blocks_until_refilled_and_rejects_transport_eof() {
        let mut bio = Bio::default();
        let mut buf = [0; 4];
        assert_eq!(
            bio.read(&mut buf).unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
        bio.fill(&mut &b"ab"[..]).unwrap();
        assert_eq!(bio.read(&mut buf[..1]).unwrap(), 1);
        bio.fill(&mut &b"cd"[..]).unwrap();
        bio.read_exact(&mut buf[1..]).unwrap();
        assert_eq!(&buf, b"abcd");
        assert_eq!(
            bio.fill(&mut io::empty()).unwrap_err().kind(),
            ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn bounded_queues_and_short_ciphertext_writes() {
        let mut bio = Bio::default();
        let mut source = io::repeat(9);
        for _ in 0..LIMIT / RECORD {
            assert_eq!(bio.fill(&mut source).unwrap(), RECORD);
        }
        assert_eq!(
            bio.fill(&mut source).unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
        bio.write_all(&vec![7; LIMIT]).unwrap();
        assert!(bio.write(&[8]).is_err());
        assert_eq!(bio.drain(&mut &mut [0; 3][..]).unwrap(), 3);
        assert_eq!(
            bio.drain(&mut &mut [][..]).unwrap_err().kind(),
            ErrorKind::WriteZero
        );
        bio.write_all(&[1, 2, 3]).unwrap();
        let mut wire = Vec::new();
        bio.flush_handshake(&mut wire).unwrap();
        assert_eq!(wire.len(), LIMIT);
        assert!(wire[..LIMIT - 3].iter().all(|&b| b == 7));
        assert!(wire.ends_with(&[1, 2, 3]));
    }

    #[test]
    fn handshake_flushes_client_hello_before_rejecting_early_eof() {
        #[derive(Default)]
        struct Fragments(Vec<u8>);
        impl Read for Fragments {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                assert!(!self.0.is_empty());
                Ok(0)
            }
        }
        impl Write for Fragments {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0.push(bytes[0]);
                Ok(1)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut io = Fragments::default();
        let result = handshake("vpn.invalid", &Trust::System, &mut io, &mut |_| {
            panic!("early EOF cannot provide a certificate")
        });
        assert!(matches!(result, Err(e) if e.kind() == ErrorKind::UnexpectedEof));
        assert_eq!(io.0[0], 22); // Handshake record
        assert_eq!(
            usize::from(u16::from_be_bytes([io.0[3], io.0[4]])) + 5,
            io.0.len()
        );
    }
}
