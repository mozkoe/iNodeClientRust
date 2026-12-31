#[cfg(target_os = "macos")]
#[path = "bin_support/gui.rs"]
mod gui;
use inode_client_rust::{frame, handshake};
use std::io::{self, BufReader};
use std::process::ExitCode;

const HELP: &str = "\
inode-rs · iNode SSL VPN 开发版
  watch [秒数]       监听 macOS 接口变化，默认 30 秒，范围 1–3600 秒
  self-test          用合成响应验证 NET_EXTEND 和 IPv4 帧
  --version, -V      显示版本
  --help, -h         显示帮助";

#[cfg(target_os = "macos")]
fn interfaces(s: inode_client_rust::network::Summary) {
    println!(
        "非回环 UP 接口 {} · 有 IPv4 {} · 有 IPv6 {} · utun {}",
        s.up, s.ipv4, s.ipv6, s.utun
    );
}

fn watch(seconds: u64) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        println!("监听接口变化 {seconds} 秒，可按 Ctrl+C 结束。");
        inode_client_rust::network::watch(std::time::Duration::from_secs(seconds), interfaces)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = seconds;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "接口监听仅支持 macOS",
        ))
    }
}

fn self_test() -> io::Result<()> {
    // Synthetic TEST-NET addresses. No sockets, credentials, or filesystem access.
    let mut wire = b"HTTP/1.1 200 OK\r\nIPADDRESS: 192.0.2.8\r\nSUBNETMASK: 24\r\n\
                     ROUTES: 198.51.100.0/24;\r\n\r\n"
        .to_vec();
    let packet = [
        0x45, 0, 0, 20, 0, 0, 0, 0, 64, 253, 0x8d, 0xb0, 192, 0, 2, 8, 198, 51, 100, 1,
    ];
    frame::write_ipv4(&mut wire, &packet)?;
    let mut stream = BufReader::with_capacity(7, wire.as_slice());
    let config = handshake::read_response(&mut stream)?;
    let mut received = [0; 1500];
    if config.address.octets() != [192, 0, 2, 8]
        || config.prefix_len != Some(24)
        || config.routes != [(std::net::Ipv4Addr::new(198, 51, 100, 0), 24)]
        || frame::read_ipv4(&mut stream, &mut received)? != Some(packet.len())
        || received[..packet.len()] != packet
        || frame::read_ipv4(&mut stream, &mut received)?.is_some()
    {
        return Err(io::Error::other("离线数据流校验失败"));
    }
    println!("离线自检通过 · NET_EXTEND 响应、IPv4 路由和数据帧收发。");
    Ok(())
}

fn run() -> io::Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let cmd = args.first().and_then(|s| s.to_str()).unwrap_or("");
    match (cmd, args.len()) {
        #[cfg(target_os = "macos")]
        ("__gui", 1) => return gui::run(),
        #[cfg(all(target_os = "macos", feature = "openvpn3"))]
        (command @ ("__ovpn" | "__ovpn-check"), 1) => {
            return inode_client_rust::openvpn::run(command == "__ovpn-check");
        }
        #[cfg(target_os = "macos")]
        ("__utun-helper", _) => {
            let params = args[1..]
                .iter()
                .map(|a| {
                    a.to_str()
                        .map(str::to_owned)
                        .ok_or(io::ErrorKind::InvalidInput)
                })
                .collect::<Result<Vec<_>, _>>()?;
            return inode_client_rust::device_helper::serve(&params);
        }
        #[cfg(target_os = "macos")]
        ("__utun-daemon", 1) => return inode_client_rust::device_helper::serve_daemon(),
        #[cfg(target_os = "macos")]
        ("__utun-daemon-status", 1) => {
            println!(
                "{}",
                inode_client_rust::device_helper::daemon_status_info()?.format_report()
            );
        }
        #[cfg(target_os = "macos")]
        ("__utun-daemon-install", 1) => match inode_client_rust::device_helper::install_daemon() {
            Ok(()) => println!("INSTALLED"),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => println!("CANCELLED"),
            Err(e) => return Err(e),
        },
        #[cfg(target_os = "macos")]
        ("__utun-daemon-uninstall", 1) => {
            match inode_client_rust::device_helper::uninstall_daemon() {
                Ok(()) => println!("NOT_INSTALLED"),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => println!("CANCELLED"),
                Err(e) => return Err(e),
            }
        }
        #[cfg(target_os = "macos")]
        ("--service-version" | "__utun-daemon-version", 1) => {
            println!(
                "inode-helper {}",
                inode_client_rust::device_helper::DAEMON_SERVICE_VERSION
            );
        }
        ("--version" | "-V", 1) => println!("inode-rs {}", env!("CARGO_PKG_VERSION")),
        ("--help" | "-h", 1) | (_, 0) => println!("{HELP}"),
        ("self-test", 1) => return self_test(),
        ("watch", 1) => return watch(30),
        ("watch", 2) => {
            let seconds = args[1]
                .to_str()
                .and_then(|s| s.parse::<u64>().ok())
                .filter(|n| (1..=3600).contains(n))
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "秒数应为 1–3600"))?;
            return watch(seconds);
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "参数无效，请查看 --help",
            ));
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("inode-rs · {e}");
            ExitCode::FAILURE
        }
    }
}
