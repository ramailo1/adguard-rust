use dashmap::{DashMap, DashSet};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tracing::{info, warn};

/// Configuration for the WinDivert transparent interceptor.
#[derive(Debug, Clone)]
pub struct WinDivertConfig {
    pub http_port: u16,
    pub https_port: u16,
    pub dns_port: u16,
    /// When true, outbound UDP/443 (QUIC / HTTP/3) is dropped so browsers fall back to TCP/443 for full filtering.
    pub block_quic: bool,
}

/// Checks whether the current process has Windows Administrator privileges.
pub fn is_elevated() -> bool {
    #[cfg(windows)]
    {
        use std::mem::size_of;
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        use windows_sys::Win32::Security::{
            GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut ret_len: u32 = 0;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                (&mut elevation as *mut TOKEN_ELEVATION).cast(),
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret_len,
            );
            CloseHandle(token);
            ok != 0 && elevation.TokenIsElevated != 0
        }
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Builds the WinDivert network filter string for capturing HTTP(80), HTTPS(443), DNS(53), and optional QUIC(UDP/443).
pub fn build_filter_expression(cfg: &WinDivertConfig) -> String {
    let quic_clause = if cfg.block_quic {
        " or (udp and udp.DstPort == 443)"
    } else {
        ""
    };
    format!(
        "((outbound and ip and ip.DstAddr != 127.0.0.1 and ((tcp and (tcp.DstPort == 80 or tcp.DstPort == 443)) or (udp and udp.DstPort == 53){})) or (inbound and ip and ((tcp and (tcp.SrcPort == {} or tcp.SrcPort == {})) or (udp and udp.SrcPort == {}))))",
        quic_clause, cfg.http_port, cfg.https_port, cfg.dns_port
    )
}

/// Parses an IPv4 packet's header lengths and transport ports, performing NAT rewrite for redirection.
/// Returns `true` if the packet was modified and needs checksum recalculation + reinjection.
pub fn rewrite_ipv4_packet(
    pkt: &mut [u8],
    is_outbound: bool,
    cfg: &WinDivertConfig,
    nat_table: &DashMap<u16, SocketAddr>,
    bypass_ports: &DashSet<u16>,
) -> bool {
    if pkt.len() < 20 {
        return false;
    }
    let version = pkt[0] >> 4;
    if version != 4 {
        return false;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    if pkt.len() < ihl + 8 {
        return false;
    }

    let proto = pkt[9];
    let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
    let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);

    // Only rewrite TCP (6) and UDP (17).
    if proto != 6 && proto != 17 {
        return false;
    }

    let loopback = Ipv4Addr::LOCALHOST.octets();

    if is_outbound {
        // Never intercept our own proxy/DoH outbound sockets.
        if bypass_ports.contains(&src_port) {
            return false;
        }
        let redirect_port = match (proto, dst_port) {
            (6, 80) => cfg.http_port,
            (6, 443) => cfg.https_port,
            (17, 53) => cfg.dns_port,
            _ => return false,
        };

        // Record original destination so proxy & reverse-NAT can recover it.
        nat_table.insert(src_port, SocketAddr::V4(SocketAddrV4::new(dst_ip, dst_port)));

        // Rewrite destination to 127.0.0.1:<redirect_port>.
        pkt[16..20].copy_from_slice(&loopback);
        pkt[ihl + 2..ihl + 4].copy_from_slice(&redirect_port.to_be_bytes());
        true
    } else {
        // Reverse-NAT packets coming back from local proxy/DNS listeners.
        let is_from_proxy = matches!(
            (proto, src_port),
            (6, p) if p == cfg.http_port || p == cfg.https_port
        ) || (proto == 17 && src_port == cfg.dns_port);

        if !is_from_proxy || src_ip != Ipv4Addr::LOCALHOST {
            return false;
        }

        if let Some(orig) = nat_table.get(&dst_port) {
            if let SocketAddr::V4(v4) = *orig {
                let orig_ip = v4.ip().octets();
                let orig_port = v4.port().to_be_bytes();
                pkt[12..16].copy_from_slice(&orig_ip);
                pkt[ihl..ihl + 2].copy_from_slice(&orig_port);
                return true;
            }
        }
        false
    }
}

/// Handle to a running background WinDivert packet redirection loop.
pub struct WinDivertHandle {
    stop_flag: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl WinDivertHandle {
    /// Starts the WinDivert transparent interceptor thread.
    /// Returns an error cleanly (without panicking) if not elevated or if WinDivert driver cannot load.
    pub fn start(
        cfg: WinDivertConfig,
        nat_table: Arc<DashMap<u16, SocketAddr>>,
        bypass_ports: Arc<DashSet<u16>>,
    ) -> anyhow::Result<Self> {
        if !is_elevated() {
            anyhow::bail!(
                "WinDivert transparent interception requires Administrator privileges. Run as Administrator or switch to System Proxy mode."
            );
        }

        #[cfg(windows)]
        {
            use windivert::prelude::*;

            let filter = build_filter_expression(&cfg);
            let wd = WinDivert::network(&filter, 0, WinDivertFlags::new()).map_err(|e| {
                anyhow::anyhow!(
                    "Failed to open WinDivert driver (ensure WinDivert64.sys is next to executable): {}",
                    e
                )
            })?;

            info!("WinDivert opened with filter: {}", filter);
            let stop_flag = Arc::new(AtomicBool::new(false));
            let stop_clone = stop_flag.clone();

            let thread = std::thread::Builder::new()
                .name("windivert-loop".to_string())
                .spawn(move || {
                    let mut buf = vec![0u8; 65535];
                    while !stop_clone.load(Ordering::Relaxed) {
                        match wd.recv(Some(&mut buf)) {
                            Ok(mut packet) => {
                                let is_outbound = packet.address.outbound();
                                if is_outbound && cfg.block_quic && is_outbound_udp_443(&packet.data) {
                                    // Drop QUIC/HTTP3 so clients fall back cleanly to TCP/443 HTTPS filtering.
                                    continue;
                                }
                                let modified = rewrite_ipv4_packet(
                                    packet.data.to_mut(),
                                    is_outbound,
                                    &cfg,
                                    &nat_table,
                                    &bypass_ports,
                                );
                                if modified {
                                    let _ = packet.recalculate_checksums(windivert_sys::ChecksumFlags::new());
                                }
                                if let Err(e) = wd.send(&packet) {
                                    warn!("WinDivert send error: {}", e);
                                }
                            }
                            Err(e) => {
                                if stop_clone.load(Ordering::Relaxed) {
                                    break;
                                }
                                warn!("WinDivert recv error: {}", e);
                            }
                        }
                    }
                    info!("WinDivert loop stopped");
                })?;

            Ok(Self {
                stop_flag,
                thread: Some(thread),
            })
        }

        #[cfg(not(windows))]
        {
            let _ = (cfg, nat_table, bypass_ports);
            anyhow::bail!("WinDivert is only supported on Windows")
        }
    }

    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        if let Some(handle) = self.thread.take() {
            // Note: wd.recv() may block until a packet arrives; do not hang UI shutdown forever.
            drop(handle);
        }
    }
}

impl Drop for WinDivertHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Returns true if an IPv4 packet is UDP with destination port 443 (QUIC / HTTP/3).
pub fn is_outbound_udp_443(pkt: &[u8]) -> bool {
    if pkt.len() < 20 || (pkt[0] >> 4) != 4 || pkt[9] != 17 {
        return false;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    if pkt.len() < ihl + 8 {
        return false;
    }
    u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]) == 443
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_ipv4_tcp_packet(
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
    ) -> Vec<u8> {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45; // IPv4, IHL=5 (20 bytes)
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&src_ip);
        pkt[16..20].copy_from_slice(&dst_ip);
        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt
    }

    #[test]
    fn outbound_https_is_redirected_and_recorded_in_nat() {
        let cfg = WinDivertConfig {
            http_port: 8080,
            https_port: 8443,
            dns_port: 5353,
            block_quic: true,
        };
        assert!(build_filter_expression(&cfg).contains("udp.DstPort == 443"));
        let nat = DashMap::new();
        let bypass = DashSet::new();

        let mut pkt = sample_ipv4_tcp_packet([192, 168, 1, 10], [93, 184, 216, 34], 54321, 443);
        let modified = rewrite_ipv4_packet(&mut pkt, true, &cfg, &nat, &bypass);
        assert!(modified);
        assert_eq!(&pkt[16..20], &[127, 0, 0, 1]);
        assert_eq!(u16::from_be_bytes([pkt[22], pkt[23]]), 8443);
        assert_eq!(
            *nat.get(&54321).unwrap(),
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(93, 184, 216, 34), 443))
        );

        // Reverse-NAT return packet from local proxy back to client.
        let mut reply = sample_ipv4_tcp_packet([127, 0, 0, 1], [192, 168, 1, 10], 8443, 54321);
        let rev = rewrite_ipv4_packet(&mut reply, false, &cfg, &nat, &bypass);
        assert!(rev);
        assert_eq!(&reply[12..16], &[93, 184, 216, 34]);
        assert_eq!(u16::from_be_bytes([reply[20], reply[21]]), 443);
    }

    #[test]
    fn bypass_ports_are_never_redirected() {
        let cfg = WinDivertConfig {
            http_port: 8080,
            https_port: 8443,
            dns_port: 5353,
            block_quic: false,
        };
        let nat = DashMap::new();
        let bypass = DashSet::new();
        bypass.insert(55000);

        let mut pkt = sample_ipv4_tcp_packet([192, 168, 1, 10], [1, 1, 1, 1], 55000, 443);
        let modified = rewrite_ipv4_packet(&mut pkt, true, &cfg, &nat, &bypass);
        assert!(!modified);
        assert_eq!(&pkt[16..20], &[1, 1, 1, 1]);
    }
}
