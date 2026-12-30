//! Bidirectional forwarding for an established NET_EXTEND tunnel.
use crate::frame;
use crate::tls;
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};

const HEADER: usize = 4;
const MAX_IP: usize = u16::MAX as usize;
const STOP_POLL_MS: i32 = 200;

// Keep one incomplete frame across TLS records. Never consume the next header
// before the current packet has been accepted by the interface.
struct Decoder {
    wire: Vec<u8>,
    used: usize,
}

impl Decoder {
    fn new() -> Self {
        Self {
            wire: vec![0; HEADER + MAX_IP],
            used: 0,
        }
    }

    fn next(&mut self, input: &mut impl Read, packet: &mut [u8]) -> io::Result<Option<usize>> {
        loop {
            let need = if self.used < HEADER {
                HEADER
            } else {
                let size = usize::from(u16::from_be_bytes([self.wire[2], self.wire[3]]));
                if self.wire[..2] != [1, 0] || !(20..=packet.len()).contains(&size) {
                    return Err(ErrorKind::InvalidData.into());
                }
                HEADER + size
            };
            if self.used == need {
                self.used = 0;
                return frame::read_ipv4(&mut &self.wire[..need], packet);
            }
            match input.read(&mut self.wire[self.used..need])? {
                0 if self.used == 0 => return Ok(None),
                0 => return Err(ErrorKind::UnexpectedEof.into()),
                n => self.used += n,
            }
        }
    }
}

struct Nonblocking {
    fd: RawFd,
    flags: i32,
}

impl Nonblocking {
    fn enable(fd: RawFd) -> io::Result<Self> {
        // SAFETY: the borrowed descriptor stays open for this guard's lifetime.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags == -1 {
            return Err(io::Error::last_os_error());
        }
        if flags & libc::O_NONBLOCK == 0
            // SAFETY: F_SETFL takes one integer argument and does not transfer ownership.
            && unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == -1
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { fd, flags })
    }

    fn interest(&self, read: bool, write: bool) -> libc::pollfd {
        let events = if read { libc::POLLIN } else { 0 } | if write { libc::POLLOUT } else { 0 };
        libc::pollfd {
            fd: if events == 0 { -1 } else { self.fd },
            events,
            revents: 0,
        }
    }
}

impl Drop for Nonblocking {
    fn drop(&mut self) {
        if self.flags & libc::O_NONBLOCK == 0 {
            // SAFETY: the pump still borrows the descriptor that supplied these flags.
            unsafe { libc::fcntl(self.fd, libc::F_SETFL, self.flags) };
        }
    }
}

fn ready<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => Ok(None),
        Err(e) => Err(e),
    }
}

/// The device reads and writes one bare IP datagram per call. Both descriptors
/// must be exclusively used by the pump. A clean TLS close or cancellation ends it.
pub fn pump<T: AsRawFd + Read + Write>(
    stream: &mut tls::Stream,
    buffered: &[u8],
    device: &mut T,
    stop: &AtomicBool,
) -> io::Result<()> {
    pump_inner(stream, buffered, device, stop, None)
}

/// Like [`pump`], but exits with [`ErrorKind::ConnectionReset`] when `wake` is
/// raised after system sleep so the reconnect loop can probe the gateway right away.
pub fn pump_with_wake<T: AsRawFd + Read + Write>(
    stream: &mut tls::Stream,
    buffered: &[u8],
    device: &mut T,
    stop: &AtomicBool,
    wake: &AtomicBool,
) -> io::Result<()> {
    pump_inner(stream, buffered, device, stop, Some(wake))
}

fn pump_inner<T: AsRawFd + Read + Write>(
    stream: &mut tls::Stream,
    mut buffered: &[u8],
    device: &mut T,
    stop: &AtomicBool,
    wake: Option<&AtomicBool>,
) -> io::Result<()> {
    let conn = &mut stream.conn;
    let socket = Nonblocking::enable(stream.sock.as_raw_fd())?;
    let interface = Nonblocking::enable(device.as_raw_fd())?;
    let mut decoder = Decoder::new();
    let mut inbound = vec![0; MAX_IP];
    let mut pending = 0;
    let mut outbound = Vec::with_capacity(HEADER + MAX_IP);
    let mut sent = 0;
    let mut local = vec![0; MAX_IP];

    while !stop.load(Ordering::Relaxed) {
        if wake.is_some_and(|flag| flag.swap(false, Ordering::Relaxed)) {
            return Err(ErrorKind::ConnectionReset.into());
        }
        // Drain the handshake reader and rustls plaintext before polling TCP.
        if pending == 0 {
            let mut plain = (&mut buffered).chain(&mut *conn);
            match ready(decoder.next(&mut plain, &mut inbound))? {
                Some(Some(len)) => pending = len,
                Some(None) => break,
                None => {}
            }
        }
        // rustls can accept a prefix only. Finish the frame before reading another.
        if !outbound.is_empty() && !conn.wants_write() {
            let n = conn.write(&outbound[sent..])?;
            if n == 0 {
                return Err(ErrorKind::WriteZero.into());
            }
            sent += n;
            if sent == outbound.len() {
                sent = 0;
                outbound.clear();
            }
        }

        let mut fds = [
            socket.interest(pending == 0 && conn.wants_read(), conn.wants_write()),
            interface.interest(outbound.is_empty() && !conn.wants_write(), pending != 0),
        ];
        // SAFETY: fds contains two initialized entries, exclusively borrowed during poll.
        let count = unsafe { libc::poll(fds.as_mut_ptr(), 2, STOP_POLL_MS) };
        if count < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if count == 0 || stop.load(Ordering::Relaxed) {
            continue;
        }
        let [net, tun] = fds.map(|fd| fd.revents);
        if (net | tun) & (libc::POLLERR | libc::POLLNVAL) != 0
            || tun & libc::POLLHUP != 0
            || (net & libc::POLLHUP != 0 && net & libc::POLLIN == 0)
        {
            return Err(ErrorKind::ConnectionAborted.into());
        }
        if net & libc::POLLOUT != 0 && ready(conn.write_tls(&mut stream.sock))? == Some(0) {
            return Err(ErrorKind::BrokenPipe.into());
        }
        if net & libc::POLLIN != 0 && ready(conn.read_tls(&mut stream.sock))? == Some(0) {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        if tun & libc::POLLOUT != 0
            && let Some(n) = ready(device.write(&inbound[..pending]))?
        {
            // Retrying a suffix would inject a second, malformed IP datagram.
            if n != pending {
                return Err(ErrorKind::WriteZero.into());
            }
            pending = 0;
        }
        if tun & libc::POLLIN != 0
            && let Some(n) = ready(device.read(&mut local))?
        {
            if n == 0 {
                return Err(ErrorKind::UnexpectedEof.into());
            }
            // macOS may deliver IPv6 link-local traffic to an IPv4-only tunnel.
            if local[0] >> 4 != 6 {
                frame::write_ipv4(&mut outbound, &local[..n])?;
            }
        }
    }
    // Best effort only. A stalled peer must not delay cancellation.
    conn.send_close_notify();
    let _ = conn.write_tls(&mut stream.sock);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixDatagram;

    const PACKET: [u8; 20] = [
        0x45, 0, 0, 20, 0, 0, 0, 0, 64, 253, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2,
    ];

    struct Wait;
    impl Read for Wait {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(ErrorKind::WouldBlock.into())
        }
    }

    #[test]
    fn resumes_after_every_possible_handshake_split() {
        let mut wire = Vec::new();
        frame::write_ipv4(&mut wire, &PACKET).unwrap();
        let mut packet = [0; 20];
        for cut in 0..wire.len() {
            let mut decoder = Decoder::new();
            let mut first = wire[..cut].chain(Wait);
            assert_eq!(
                decoder.next(&mut first, &mut packet).unwrap_err().kind(),
                ErrorKind::WouldBlock
            );
            let mut rest = wire[cut..].chain(wire.as_slice());
            for _ in 0..2 {
                assert_eq!(decoder.next(&mut rest, &mut packet).unwrap(), Some(20));
                assert_eq!(packet, PACKET);
            }
            assert_eq!(decoder.next(&mut rest, &mut packet).unwrap(), None);
        }
    }

    #[test]
    fn rejects_truncation_and_malformed_frames() {
        let mut wire = Vec::new();
        frame::write_ipv4(&mut wire, &PACKET).unwrap();
        let mut packet = [0; 20];
        for cut in 1..wire.len() {
            assert_eq!(
                Decoder::new()
                    .next(&mut &wire[..cut], &mut packet)
                    .unwrap_err()
                    .kind(),
                ErrorKind::UnexpectedEof
            );
        }
        for offset in [0, 1, 3, 4, 7] {
            let mut bad = wire.clone();
            bad[offset] ^= 1;
            assert_eq!(
                Decoder::new()
                    .next(&mut bad.as_slice(), &mut packet)
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn restores_original_nonblocking_state() -> io::Result<()> {
        let (io, _) = UnixDatagram::pair()?;
        for enabled in [false, true] {
            io.set_nonblocking(enabled)?;
            let guard = Nonblocking::enable(io.as_raw_fd())?;
            assert_eq!(guard.flags & libc::O_NONBLOCK != 0, enabled);
            let nested = Nonblocking::enable(io.as_raw_fd())?;
            assert_ne!(nested.flags & libc::O_NONBLOCK, 0);
            drop(nested);
            drop(guard);
            let current = Nonblocking::enable(io.as_raw_fd())?;
            assert_eq!(current.flags & libc::O_NONBLOCK != 0, enabled);
        }
        Ok(())
    }
}
