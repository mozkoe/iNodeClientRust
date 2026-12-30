//! H3C SSL VPN transport, packet handling and host diagnostics.
#[cfg(target_os = "macos")]
mod apple_tls;
mod auth;
#[cfg(target_os = "macos")]
pub mod forward;
pub mod frame;
pub mod handshake;
mod http;
#[cfg(target_os = "macos")]
pub mod network;
pub mod session;
pub mod tls;
#[cfg(target_os = "macos")]
pub mod utun;

#[cfg(target_os = "macos")]
pub mod reconnect;

#[cfg(target_os = "macos")]
pub mod device_helper;

#[cfg(all(target_os = "macos", feature = "openvpn3"))]
pub mod openvpn;
