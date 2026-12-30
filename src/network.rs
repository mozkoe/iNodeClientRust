//! Darwin interface summaries and passive route notifications. No child processes.
use std::collections::HashMap;
use std::ffi::CStr;
use std::fs::File;
use std::io::{self, Read};
use std::mem::{offset_of, size_of};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd};
use std::time::{Duration, Instant};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Summary {
    pub up: usize,
    pub ipv4: usize,
    pub ipv6: usize,
    pub utun: usize,
}

struct List(*mut libc::ifaddrs);

impl Drop for List {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: List owns the successful getifaddrs allocation exactly once.
            unsafe { libc::freeifaddrs(self.0) }
        }
    }
}

/// Count non-loopback interfaces marked UP, counting each interface once per family.
/// Interface names and IP addresses are never included in the returned summary.
pub fn snapshot() -> io::Result<Summary> {
    let mut head = std::ptr::null_mut();
    // SAFETY: head is a writable out-parameter. Nothing owns it on failure.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let list = List(head);
    let mut by_name = HashMap::<&[u8], (bool, bool)>::new();
    let mut next = list.0;
    while !next.is_null() {
        // SAFETY: getifaddrs returns a linked list valid until list is dropped.
        let item = unsafe { &*next };
        next = item.ifa_next;
        let flags = item.ifa_flags as i32;
        if flags & libc::IFF_UP == 0 || flags & libc::IFF_LOOPBACK != 0 || item.ifa_name.is_null() {
            continue;
        }
        // SAFETY: the name is a NUL-terminated string owned by list.
        let name = unsafe { CStr::from_ptr(item.ifa_name) }.to_bytes();
        let families = by_name.entry(name).or_default();
        if !item.ifa_addr.is_null() {
            // SAFETY: all returned sockaddr forms include the family field.
            let family = unsafe { (*item.ifa_addr).sa_family };
            families.0 |= i32::from(family) == libc::AF_INET;
            families.1 |= i32::from(family) == libc::AF_INET6;
        }
    }
    Ok(Summary {
        up: by_name.len(),
        ipv4: by_name.values().filter(|v| v.0).count(),
        ipv6: by_name.values().filter(|v| v.1).count(),
        utun: by_name
            .keys()
            .filter(|name| name.starts_with(b"utun"))
            .count(),
    })
}

fn format_link_mac(bytes: &[u8]) -> Option<String> {
    let header = offset_of!(libc::sockaddr_dl, sdl_data);
    if bytes.len() < header || i32::from(bytes[1]) != libc::AF_LINK {
        return None;
    }
    let nlen = usize::from(bytes[offset_of!(libc::sockaddr_dl, sdl_nlen)]);
    let alen = usize::from(bytes[offset_of!(libc::sockaddr_dl, sdl_alen)]);
    let start = header.checked_add(nlen)?;
    let mac = bytes.get(start..start.checked_add(alen)?)?;
    let [a, b, c, d, e, f] = mac.try_into().ok()?;
    Some(format!("{a:02x}{b:02x}-{c:02x}{d:02x}-{e:02x}{f:02x}"))
}

/// Look up the local interface MAC address (formatted `xxxx-xxxx-xxxx`) that routes to `gateway`.
/// Uses an unconnected-datagram route lookup (`UdpSocket::connect`); transmits no packets.
pub(crate) fn local_mac(gateway: SocketAddr) -> Option<String> {
    let IpAddr::V4(dest_ip) = gateway.ip() else {
        return None;
    };
    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    sock.connect((dest_ip, gateway.port())).ok()?;
    let IpAddr::V4(local_ip) = sock.local_addr().ok()?.ip() else {
        return None;
    };
    let mut head = std::ptr::null_mut();
    // SAFETY: head is a writable out-parameter. Nothing owns it on failure.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return None;
    }
    let list = List(head);
    let mut matched_name: Option<&[u8]> = None;
    let mut macs = HashMap::<&[u8], String>::new();
    let mut next = list.0;
    while !next.is_null() {
        // SAFETY: getifaddrs returns a linked list valid until list is dropped.
        let item = unsafe { &*next };
        next = item.ifa_next;
        if item.ifa_name.is_null() || item.ifa_addr.is_null() {
            continue;
        }
        // SAFETY: ifa_name is a NUL-terminated C string owned by list.
        let name = unsafe { CStr::from_ptr(item.ifa_name) }.to_bytes();
        // SAFETY: Darwin sockaddr always begins with sa_len (u8) and sa_family (u8).
        let (sa_len, sa_family) = unsafe {
            (
                usize::from((*item.ifa_addr).sa_len),
                i32::from((*item.ifa_addr).sa_family),
            )
        };
        if sa_family == libc::AF_INET && sa_len >= size_of::<libc::sockaddr_in>() {
            // SAFETY: sa_len >= size_of::<sockaddr_in>() guarantees readable bytes;
            // read_unaligned avoids assuming stricter alignment than sockaddr.
            let sin = unsafe { item.ifa_addr.cast::<libc::sockaddr_in>().read_unaligned() };
            if Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)) == local_ip {
                matched_name = Some(name);
            }
        } else if sa_family == libc::AF_LINK && sa_len >= 2 {
            // SAFETY: the kernel supplies sa_len readable bytes starting at ifa_addr.
            let raw = unsafe { std::slice::from_raw_parts(item.ifa_addr.cast::<u8>(), sa_len) };
            if let Some(mac) = format_link_mac(raw) {
                macs.insert(name, mac);
            }
        }
    }
    matched_name.and_then(|name| macs.remove(name))
}

fn is_interface_event(message: &[u8]) -> bool {
    let [a, b, version, kind, ..] = *message else {
        return false;
    };
    usize::from(u16::from_ne_bytes([a, b])) == message.len()
        && i32::from(version) == libc::RTM_VERSION
        && matches!(
            i32::from(kind),
            libc::RTM_NEWADDR | libc::RTM_DELADDR | libc::RTM_IFINFO | libc::RTM_IFINFO2
        )
}

/// Subscribe before the initial snapshot to avoid missing a change during setup.
/// The callback receives the initial state and a fresh count on each interface event.
pub fn watch(duration: Duration, mut notify: impl FnMut(Summary)) -> io::Result<()> {
    // SAFETY: socket takes scalar arguments and returns a new descriptor or -1.
    let fd = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, 0) };
    if fd == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: this is the sole owner of the new descriptor. Only reads are used.
    let mut socket = unsafe { File::from_raw_fd(fd) };
    let mut poll = libc::pollfd {
        fd: socket.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let mut message = [0_u8; 8192];
    let start = Instant::now();
    notify(snapshot()?);
    while let Some(left) = duration.checked_sub(start.elapsed()) {
        let ms = left.as_millis().clamp(1, i32::MAX as u128) as i32;
        // SAFETY: one live descriptor, one initialized pollfd and no concurrent access.
        let count = unsafe { libc::poll(&mut poll, 1, ms) };
        if count < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if count == 0 {
            continue;
        }
        if poll.revents & libc::POLLIN == 0 {
            return Err(io::Error::other("route notification socket unavailable"));
        }
        let n = socket.read(&mut message)?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if is_interface_event(&message[..n]) {
            notify(snapshot()?);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_relevant_darwin_notifications() {
        let mut event = [0u8; 32];
        event[..2].copy_from_slice(&32u16.to_ne_bytes());
        event[2] = libc::RTM_VERSION as u8;
        for kind in [
            libc::RTM_NEWADDR,
            libc::RTM_DELADDR,
            libc::RTM_IFINFO,
            libc::RTM_IFINFO2,
        ] {
            event[3] = kind as u8;
            assert!(is_interface_event(&event));
            assert!(!is_interface_event(&event[..4]));
        }
        event[3] = libc::RTM_GET as u8;
        assert!(!is_interface_event(&event));
        assert!(!is_interface_event(&[]));
    }

    #[test]
    fn counts_are_per_interface() {
        let s = snapshot().unwrap();
        assert!(s.ipv4 <= s.up && s.ipv6 <= s.up && s.utun <= s.up);
    }

    #[test]
    fn link_mac_handles_short_and_long_darwin_records() {
        // Short lo0 AF_LINK record (sa_len == 12 < size_of::<sockaddr_dl>())
        let mut short = vec![0u8; 12];
        short[0] = 12;
        short[1] = libc::AF_LINK as u8;
        assert_eq!(format_link_mac(&short), None);

        // Long interface name (e.g. "bridge100", 9 bytes + 6 byte MAC > 12 byte stub)
        let header = offset_of!(libc::sockaddr_dl, sdl_data);
        let name = b"bridge100";
        let mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let mut long = vec![0u8; header + name.len() + mac.len()];
        long[0] = long.len() as u8;
        long[1] = libc::AF_LINK as u8;
        long[offset_of!(libc::sockaddr_dl, sdl_nlen)] = name.len() as u8;
        long[offset_of!(libc::sockaddr_dl, sdl_alen)] = mac.len() as u8;
        long[header..header + name.len()].copy_from_slice(name);
        long[header + name.len()..].copy_from_slice(&mac);
        assert_eq!(format_link_mac(&long).as_deref(), Some("0211-2233-4455"));
        // Loopback interface has no 6-byte Ethernet MAC and must return None safely.
        assert_eq!(local_mac("127.0.0.1:443".parse().unwrap()), None);
    }
}
