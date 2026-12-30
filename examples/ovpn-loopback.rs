//! Test-only packet endpoint for scripts/test-openvpn-loopback. This executable
//! is never shipped in the app and does not request system network privileges.
use inode_client_rust::openvpn::{Request, connect};
use std::io::{self, Read};
use std::os::unix::net::UnixDatagram;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;
use zeroize::Zeroizing;

fn main() -> io::Result<()> {
    let file = std::env::args_os()
        .nth(1)
        .ok_or(io::ErrorKind::InvalidInput)?;
    let config = std::fs::read_to_string(file)?;
    let mut request = Request {
        config,
        username: String::new(),
        password: String::new(),
        reconnect: false,
        use_daemon: false,
    };
    // Only the fixture's pipe carries the synthetic account and password.
    if request.config.lines().any(|line| line == "auth-user-pass") {
        let mut input = Zeroizing::new(String::new());
        io::stdin().lock().take(512).read_to_string(&mut input)?;
        let mut fields = input.lines();
        let (Some(user), Some(pass), None) = (fields.next(), fields.next(), fields.next()) else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        if input.len() == 512 || user.is_empty() || pass.is_empty() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        request.username = user.to_owned();
        request.password = pass.to_owned();
    }
    let (endpoint, application) = UnixDatagram::pair()?;
    let mut fd = Some(endpoint);
    let stop = Arc::new(AtomicBool::new(false));
    let finished = Arc::clone(&stop);
    let (tx, rx) = std::sync::mpsc::channel();
    let peer = std::thread::spawn(move || -> io::Result<()> {
        let result = (|| {
            rx.recv_timeout(Duration::from_secs(9))
                .map_err(|_| io::ErrorKind::TimedOut)?;
            application.set_read_timeout(Some(Duration::from_secs(3)))?;
            let packet = [
                0, 0, 0, 2, 0x45, 0, 0, 25, 0, 0, 0, 0, 64, 253, 0x3d, 0x5f, 10, 77, 8, 2, 198, 51,
                100, 7, 104, 101, 108, 108, 111,
            ];
            application.send(&packet)?;
            let mut buf = [0u8; 1504];
            let size = application.recv(&mut buf)?;
            let mut expected = packet;
            expected[16..20].copy_from_slice(&packet[20..24]);
            expected[20..24].copy_from_slice(&packet[16..20]);
            expected[24..].copy_from_slice(b"world");
            if buf[..size] != expected {
                return Err(io::ErrorKind::InvalidData.into());
            }
            Ok(())
        })();
        finished.store(true, Ordering::Relaxed);
        result
    });
    let result = connect(
        request,
        stop,
        move |c, remote, _| {
            if !remote.is_loopback()
                || c.address.octets() != [10, 77, 8, 2]
                || c.prefix_len != Some(24)
                || !c
                    .routes
                    .iter()
                    .any(|(ip, n)| ip.octets() == [198, 51, 100, 0] && *n == 24)
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
            fd.take()
                .map(Into::into)
                .ok_or_else(|| io::ErrorKind::AlreadyExists.into())
        },
        move |event| {
            println!("{event}");
            if event == "ONLINE" {
                let _ = tx.send(());
            }
        },
    );
    result?;
    peer.join()
        .map_err(|_| io::Error::other("packet fixture failed"))?
}
