//! An ephemeral macOS point-to-point interface with explicit IPv4 split routes.
use crate::{frame, handshake::TunnelConfig};
use std::fs::File;
use std::io::{self, ErrorKind, Read, Write};
use std::mem::{offset_of, size_of};
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use tun::AbstractDevice;

pub const MTU: usize = 1400;

/// Owns the only handle to a newly allocated utun. Closing that handle detaches
/// the interface. Darwin removes its routes by interface identity (if_rtdel),
/// including on partial setup failure. Never delete a prefix by name on exit.
pub struct Tunnel(tun::Device);

impl Tunnel {
    /// Adopt only descriptors received from the authenticated device helper.
    pub(crate) fn adopt(fd: OwnedFd) -> io::Result<Self> {
        let mut options = tun::Configuration::default();
        options.mtu(MTU as u16).platform_config(|p| {
            p.packet_information(true).enable_routing(false);
        });
        // With a raw FD, tun takes ownership without configuring the interface.
        options.raw_fd(fd.into_raw_fd());
        Ok(Self(tun::create(&options)?))
    }
}

impl AsRawFd for Tunnel {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

fn validate_packet(packet: &[u8]) -> io::Result<()> {
    if packet.len() > MTU {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "IPv4 packet exceeds tunnel MTU",
        ));
    }
    frame::validate(packet).map(|_| ())
}

impl Read for Tunnel {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let n = self.0.read(buf)?;
        if n == 0 {
            return Ok(0);
        }
        // An IPv6 link-local packet should neither reach TLS nor stall poll.
        if buf[0] >> 4 == 6 {
            return Err(ErrorKind::WouldBlock.into());
        }
        validate_packet(&buf[..n])?;
        Ok(n)
    }
}

impl Write for Tunnel {
    fn write(&mut self, packet: &[u8]) -> io::Result<usize> {
        validate_packet(packet)?;
        if self.0.write(packet)? != packet.len() {
            return Err(ErrorKind::WriteZero.into());
        }
        Ok(packet.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Network {
    base: u32,
    mask: u32,
}

impl Network {
    fn prefix(ip: Ipv4Addr, bits: u8) -> Self {
        let mask = u32::MAX << (32 - bits);
        Self {
            base: u32::from(ip) & mask,
            mask,
        }
    }

    fn host(ip: Ipv4Addr) -> Self {
        Self::prefix(ip, 32)
    }

    fn overlaps(self, other: Self) -> bool {
        (self.base ^ other.base) & self.mask & other.mask == 0
    }
}

pub(crate) fn check_request(config: &TunnelConfig, gateway: IpAddr) -> io::Result<()> {
    plan(config, gateway).map(|_| ())
}

fn plan(config: &TunnelConfig, gateway: IpAddr) -> io::Result<Vec<Network>> {
    let local = Network::host(config.address);
    let mut routes = Vec::with_capacity(config.routes.len());
    for &(ip, prefix) in &config.routes {
        if !(1..=32).contains(&prefix) {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "default or invalid tunnel route",
            ));
        }
        let net = Network::prefix(ip, prefix);
        if net != local {
            routes.push(net);
        }
    }
    // Sorted CIDRs that overlap are necessarily nested, with the larger first.
    routes.sort_unstable();
    routes.dedup_by(|a, b| a.overlaps(*b));
    let covered: u64 = routes.iter().map(|r| u64::from(!r.mask) + 1).sum();
    if covered == 1_u64 << 32 {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "combined default tunnel route",
        ));
    }
    let special = [
        Network::prefix(Ipv4Addr::UNSPECIFIED, 8),
        Network::prefix(Ipv4Addr::LOCALHOST, 8),
        Network::prefix(Ipv4Addr::new(169, 254, 0, 0), 16),
        Network::prefix(Ipv4Addr::new(224, 0, 0, 0), 3), // multicast and reserved
    ];
    for net in routes.iter().chain([&local]) {
        if special.iter().any(|r| net.overlaps(*r))
            || matches!(gateway.to_canonical(), IpAddr::V4(ip) if net.overlaps(Network::host(ip)))
        {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "tunnel would cover gateway or special address",
            ));
        }
    }
    Ok(routes)
}

const HEADER: usize = size_of::<libc::rt_msghdr>();
// Darwin <net/route.h> flags for ephemeral cloned cache entries or defunct routes.
const RTF_WASCLONED: i32 = 0x20000;
const RTF_CONDEMNED: i32 = 0x2000000;
const RTF_DEAD: i32 = 0x20000000;

fn bad_route() -> io::Error {
    io::Error::new(ErrorKind::InvalidData, "invalid macOS IPv4 route snapshot")
}

// Darwin rounds each sockaddr up to a 32-bit word, even a zero-length mask.
fn next_addr<'a>(data: &mut &'a [u8]) -> io::Result<&'a [u8]> {
    let len = usize::from(*data.first().ok_or_else(bad_route)?);
    let (addr, rest) = data
        .split_at_checked(len.max(1).next_multiple_of(4))
        .ok_or_else(bad_route)?;
    *data = rest;
    Ok(&addr[..len])
}

fn parse_table(mut data: &[u8]) -> io::Result<Vec<(Network, u16)>> {
    let mut routes = Vec::new();
    while !data.is_empty() {
        let bytes = data.get(..HEADER).ok_or_else(bad_route)?;
        // SAFETY: the slice covers an entire header of integer fields. Kernel
        // messages in a byte buffer may start at an unaligned address.
        let hdr = unsafe { bytes.as_ptr().cast::<libc::rt_msghdr>().read_unaligned() };
        if hdr.rtm_version as i32 != libc::RTM_VERSION || hdr.rtm_addrs & libc::RTA_DST == 0 {
            return Err(bad_route());
        }
        let len = usize::from(hdr.rtm_msglen);
        let mut fields = data.get(HEADER..len).ok_or_else(bad_route)?;
        data = &data[len..];
        let dst = next_addr(&mut fields)?;
        if dst.len() < 8 || dst[1] != libc::AF_INET as u8 {
            return Err(bad_route());
        }
        let ip = u32::from_be_bytes([dst[4], dst[5], dst[6], dst[7]]);
        if hdr.rtm_addrs & libc::RTA_GATEWAY != 0 {
            next_addr(&mut fields)?;
        }
        let mask = if hdr.rtm_flags & libc::RTF_HOST != 0 {
            u32::MAX
        } else if hdr.rtm_addrs & libc::RTA_NETMASK != 0 {
            let addr = next_addr(&mut fields)?;
            // A compact mask may omit all trailing zero octets.
            let mut bytes = [0; 4];
            for (out, byte) in bytes.iter_mut().zip(addr.iter().skip(4)) {
                *out = *byte;
            }
            u32::from_be_bytes(bytes)
        } else if ip == 0 {
            0
        } else {
            return Err(bad_route());
        };
        if mask.leading_ones() != mask.count_ones() || (mask == 0 && ip != 0) {
            return Err(bad_route());
        }
        // Ignore default routes, down/defunct entries, and ephemeral Darwin
        // route-cache entries cloned from default/ARP (RTF_WASCLONED).
        let active = hdr.rtm_flags & libc::RTF_UP != 0
            && hdr.rtm_flags & (RTF_WASCLONED | RTF_CONDEMNED | RTF_DEAD) == 0;
        if mask != 0 && active {
            routes.push((
                Network {
                    base: ip & mask,
                    mask,
                },
                hdr.rtm_index,
            ));
        }
    }
    Ok(routes)
}

fn table() -> io::Result<Vec<(Network, u16)>> {
    let mut mib = [
        libc::CTL_NET,
        libc::PF_ROUTE,
        0,
        libc::AF_INET,
        libc::NET_RT_DUMP,
        0,
    ];
    let mut len = 0;
    let mut data = Vec::<u8>::new();
    for _ in 0..2 {
        let out = if data.is_empty() {
            std::ptr::null_mut()
        } else {
            data.as_mut_ptr().cast()
        };
        // SAFETY: the first read asks for the size. On the second, len matches
        // the writable allocation. A growing table causes sysctl to fail closed.
        if unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as _,
                out,
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        if len == 0 {
            return Err(bad_route());
        }
        data.resize(len, 0);
    }
    parse_table(&data)
}

fn inet(addr: u32) -> [u8; size_of::<libc::sockaddr_in>()] {
    let mut bytes = [0; size_of::<libc::sockaddr_in>()];
    bytes[0] = bytes.len() as u8;
    bytes[1] = libc::AF_INET as u8;
    bytes[4..8].copy_from_slice(&addr.to_be_bytes());
    bytes
}

// Direct interface route. Send only RTM_ADD, never RTM_CHANGE or RTM_DELETE.
fn add_message(net: Network, index: u16, local: Ipv4Addr) -> Vec<u8> {
    let mut msg = vec![0; HEADER];
    let mut link = [0; size_of::<libc::sockaddr_dl>()];
    link[0] = link.len() as u8;
    link[1] = libc::AF_LINK as u8;
    link[2..4].copy_from_slice(&index.to_ne_bytes());
    let mut flags = libc::RTF_UP | libc::RTF_STATIC;
    let mut addrs = libc::RTA_DST | libc::RTA_GATEWAY | libc::RTA_IFP | libc::RTA_IFA;
    msg.extend(inet(net.base));
    msg.extend(link);
    if net.mask == u32::MAX {
        flags |= libc::RTF_HOST;
    } else {
        addrs |= libc::RTA_NETMASK;
        msg.extend(inet(net.mask));
    }
    msg.extend(link);
    msg.extend(inet(local.into()));
    let len = msg.len() as u16;
    msg[..2].copy_from_slice(&len.to_ne_bytes());
    msg[2] = libc::RTM_VERSION as u8;
    msg[3] = libc::RTM_ADD as u8;
    msg[4..6].copy_from_slice(&index.to_ne_bytes());
    let f = offset_of!(libc::rt_msghdr, rtm_flags);
    let a = offset_of!(libc::rt_msghdr, rtm_addrs);
    msg[f..f + 4].copy_from_slice(&flags.to_ne_bytes());
    msg[a..a + 4].copy_from_slice(&addrs.to_ne_bytes());
    msg
}

fn check_conflicts(
    local: Network,
    routes: &[Network],
    existing: &[(Network, u16)],
) -> io::Result<()> {
    if existing
        .iter()
        .any(|(net, _)| local.overlaps(*net) || routes.iter().any(|r| r.overlaps(*net)))
    {
        return Err(io::Error::new(
            ErrorKind::AddrInUse,
            "tunnel conflicts with an existing non-default IPv4 route",
        ));
    }
    Ok(())
}

/// Create a fresh device only after checking the complete proposed split.
pub fn open(config: &TunnelConfig, gateway: IpAddr) -> io::Result<Tunnel> {
    let routes = plan(config, gateway)?;
    check_conflicts(Network::host(config.address), &routes, &table()?)?;
    let mut options = tun::Configuration::default();
    // No peer is supplied. Use our own address as the point-to-point endpoint
    // and /32 so a server subnet mask never implicitly adds a connected subnet.
    options
        .address(config.address)
        .destination(config.address)
        .netmask(Ipv4Addr::BROADCAST)
        .mtu(MTU as u16)
        .up()
        .platform_config(|p| {
            // tun strips/inserts the Darwin AF header for Read/Write.
            p.packet_information(true).enable_routing(false);
        });
    let device = tun::create(&options)?;
    if !routes.is_empty() {
        let index = u16::try_from(device.tun_index()?)
            .ok()
            .filter(|i| *i != 0)
            .ok_or_else(bad_route)?;
        // SAFETY: scalar arguments only. A successful socket returns a new fd.
        let fd = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, libc::AF_INET) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd is valid and owned solely by this File.
        let mut socket = unsafe { File::from_raw_fd(fd) };
        for &route in &routes {
            let msg = add_message(route, index, config.address);
            if socket.write(&msg)? != msg.len() {
                return Err(ErrorKind::WriteZero.into());
            }
        }
        let mut installed = table()?;
        if !routes
            .iter()
            .all(|route| installed.contains(&(*route, index)))
        {
            return Err(io::Error::other(
                "could not verify tunnel routes on new interface",
            ));
        }
        // A different network or VPN may have come up after the initial check.
        let local = Network::host(config.address);
        installed.retain(|(net, owner)| *owner != index && *net != local);
        check_conflicts(local, &routes, &installed)?;
    }
    Ok(Tunnel(device))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 7);
    const GATEWAY: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
    const SUBNET: Network = Network {
        base: 0xc633_6400,
        mask: 0xffff_ff00,
    };

    fn config(routes: &[([u8; 4], u8)]) -> TunnelConfig {
        TunnelConfig {
            address: ADDRESS,
            prefix_len: Some(0),
            routes: routes
                .iter()
                .map(|(ip, bits)| ((*ip).into(), *bits))
                .collect(),
        }
    }

    #[test]
    fn only_requested_nonredundant_routes() {
        assert!(plan(&config(&[]), GATEWAY).unwrap().is_empty());
        let cfg = config(&[
            ([198, 51, 100, 14], 32),
            ([198, 51, 100, 7], 24),
            ([198, 51, 100, 0], 24),
            (ADDRESS.octets(), 32),
        ]);
        assert_eq!(plan(&cfg, GATEWAY).unwrap(), [SUBNET]);
    }

    #[test]
    fn blocks_default_special_networks_and_gateway_capture() {
        for routes in [
            vec![([0; 4], 0)],
            vec![([10; 4], 33)],
            vec![([0; 4], 1), ([128, 0, 0, 0], 1)],
            vec![([127, 0, 0, 1], 32)],
            vec![([169, 0, 0, 0], 8)],
            vec![([224, 0, 0, 0], 4)],
            vec![([255; 4], 32)],
            vec![([203, 0, 113, 0], 24)],
        ] {
            assert!(plan(&config(&routes), GATEWAY).is_err());
        }
        let mapped = IpAddr::V6(ADDRESS.to_ipv6_mapped());
        assert!(plan(&config(&[]), mapped).is_err());
        let mut cfg = config(&[]);
        cfg.address = Ipv4Addr::UNSPECIFIED;
        assert!(plan(&cfg, GATEWAY).is_err());
    }

    #[test]
    fn rejects_exact_wider_narrower_and_local_conflicts() {
        let local = Network::host(ADDRESS);
        for existing in [
            local,
            SUBNET,
            Network {
                base: 0xc633_0000,
                mask: 0xffff_0000,
            },
            Network {
                base: SUBNET.base + 1,
                mask: u32::MAX,
            },
        ] {
            let err = check_conflicts(local, &[SUBNET], &[(existing, 7)]).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::AddrInUse);
        }
        let other = Network::host(Ipv4Addr::new(198, 51, 101, 1));
        check_conflicts(local, &[SUBNET], &[(other, 7)]).unwrap();
    }

    #[test]
    fn messages_bind_to_new_interface_and_handle_darwin_masks() {
        let mut msg = add_message(SUBNET, 7, ADDRESS);
        assert_eq!(msg[3], libc::RTM_ADD as u8);
        let link = HEADER + size_of::<libc::sockaddr_in>();
        assert_eq!(msg[link + 1], libc::AF_LINK as u8);
        assert_eq!(&msg[link + 2..link + 4], &7_u16.to_ne_bytes());
        assert!(msg.ends_with(&inet(ADDRESS.into())));
        let mask = link + size_of::<libc::sockaddr_dl>();
        msg[mask] = 7;
        msg.drain(mask + 8..mask + 16);
        let len = msg.len() as u16;
        msg[..2].copy_from_slice(&len.to_ne_bytes());
        let host = Network::host(ADDRESS);
        msg.extend(add_message(host, 8, ADDRESS));
        assert_eq!(parse_table(&msg).unwrap(), [(SUBNET, 7), (host, 8)]);
        msg.pop();
        assert!(parse_table(&msg).is_err());
        msg[..2].fill(0);
        assert!(parse_table(&msg).is_err());
        let default = Network { base: 0, mask: 0 };
        let mut msg = add_message(default, 1, ADDRESS);
        msg[mask] = 0;
        assert!(parse_table(&msg).unwrap().is_empty());

        // Ephemeral Darwin cloned cache entries (e.g. default-cloned /32 routes),
        // condemned/dead entries, and routes without RTF_UP must not cause false conflicts.
        for skip_flags in [
            libc::RTF_UP | libc::RTF_GATEWAY | libc::RTF_HOST | RTF_WASCLONED,
            libc::RTF_UP | libc::RTF_HOST | libc::RTF_STATIC | RTF_CONDEMNED,
            libc::RTF_UP | libc::RTF_HOST | libc::RTF_STATIC | RTF_DEAD,
            libc::RTF_HOST | libc::RTF_STATIC,
        ] {
            let mut cached = add_message(host, 14, ADDRESS);
            let f = offset_of!(libc::rt_msghdr, rtm_flags);
            cached[f..f + 4].copy_from_slice(&skip_flags.to_ne_bytes());
            assert!(parse_table(&cached).unwrap().is_empty());
        }
    }

    #[test]
    fn macos_snapshot_parses_without_installing_routes() -> io::Result<()> {
        table().map(|_| ())
    }

    #[test]
    fn adopted_descriptor_preserves_darwin_packet_headers() -> io::Result<()> {
        use std::os::unix::net::UnixDatagram;
        use std::time::Duration;
        let (peer, device) = UnixDatagram::pair()?;
        peer.set_read_timeout(Some(Duration::from_secs(1)))?;
        device.set_read_timeout(Some(Duration::from_secs(1)))?;
        let mut tunnel = Tunnel::adopt(device.into())?;
        let mut ip = [0; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&20_u16.to_be_bytes());
        let mut wire = libc::AF_INET.to_be_bytes().to_vec();
        wire.extend_from_slice(&ip);
        tunnel.write_all(&ip)?;
        let mut buf = [0; 64];
        let n = peer.recv(&mut buf)?;
        assert_eq!(&buf[..n], wire);
        peer.send(&wire)?;
        let n = tunnel.read(&mut buf)?;
        assert_eq!(&buf[..n], ip);
        Ok(())
    }

    #[test]
    fn only_bare_ipv4_datagrams_within_mtu() {
        let mut packet = [0; MTU];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(MTU as u16).to_be_bytes());
        validate_packet(&packet).unwrap();
        assert!(validate_packet(&packet[..MTU - 1]).is_err());
        assert!(validate_packet(&[0; MTU + 1]).is_err());
        packet[0] = 0x60;
        assert!(validate_packet(&packet).is_err());
    }
}
