pub mod dnscrypt;
pub mod doq;
pub mod stamp;

use core_types::{
    now_ms, DnsBlockingMode, FilterDecision, FilterLogEntry, LogAction, LogBlockType, LogProtocol,
};
use dashmap::{DashMap, DashSet};
use filter_engine::FilterEngine;
use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use parking_lot::RwLock;
use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{broadcast, watch};
use tokio_rustls::TlsConnector;
use tracing::{debug, info, warn};

pub type LogSink = Arc<dyn Fn(FilterLogEntry) + Send + Sync>;

struct CacheEntry {
    wire_response: Vec<u8>,
    expires_at: Instant,
}

/// Shared runtime configuration for the running DNS proxy.
pub struct DnsProxyState {
    pub enabled: AtomicBool,
    pub upstream_doh: RwLock<String>,
    pub fallback_upstreams: RwLock<Vec<String>>,
    pub timeout_ms: AtomicU64,
    pub servfail_on_failure: AtomicBool,
    pub block_ech: AtomicBool,
    pub parallel_queries: AtomicBool,
    pub excluded_wifi_ssids: RwLock<Vec<String>>,
    cached_ssid: RwLock<(Option<String>, Instant)>,
    pub blocking_mode: RwLock<DnsBlockingMode>,
    pub custom_ipv4: RwLock<Ipv4Addr>,
    pub custom_ipv6: RwLock<Ipv6Addr>,
    pub exclusions: RwLock<Vec<String>>,
    pub dns_blocked: AtomicU64,
    pub total_queries: AtomicU64,
    pub next_log_id: AtomicU64,
}

impl DnsProxyState {
    pub fn new(upstream_doh: String, enabled: bool) -> Self {
        Self {
            enabled: AtomicBool::new(enabled),
            upstream_doh: RwLock::new(upstream_doh),
            fallback_upstreams: RwLock::new(vec!["udp://1.1.1.1:53".to_string()]),
            timeout_ms: AtomicU64::new(5000),
            servfail_on_failure: AtomicBool::new(false),
            block_ech: AtomicBool::new(false),
            parallel_queries: AtomicBool::new(false),
            excluded_wifi_ssids: RwLock::new(Vec::new()),
            cached_ssid: RwLock::new((None, Instant::now() - Duration::from_secs(60))),
            blocking_mode: RwLock::new(DnsBlockingMode::UnspecifiedAddress),
            custom_ipv4: RwLock::new(Ipv4Addr::UNSPECIFIED),
            custom_ipv6: RwLock::new(Ipv6Addr::UNSPECIFIED),
            exclusions: RwLock::new(Vec::new()),
            dns_blocked: AtomicU64::new(0),
            total_queries: AtomicU64::new(0),
            next_log_id: AtomicU64::new(1),
        }
    }
}

/// Parsed DNS upstream protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamTarget {
    Doh(String),
    Dot { host: String, port: u16 },
    Doq { host: String, port: u16 },
    DnsCrypt(stamp::DnsCryptStamp),
    Udp(SocketAddr),
}

/// Parses a DNS server address (`https://`, `tls://`, `quic://`, `sdns://`, `h3://`, `udp://`, IP, or `system`).
pub fn parse_upstream_target(raw: &str) -> UpstreamTarget {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("system") {
        return UpstreamTarget::Udp(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53));
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("sdns://") {
        if let Ok(decoded) = stamp::parse_sdns_stamp(trimmed) {
            return match decoded {
                stamp::DecodedStamp::DnsCrypt(c) => UpstreamTarget::DnsCrypt(c),
                stamp::DecodedStamp::Doh(u) => UpstreamTarget::Doh(u),
                stamp::DecodedStamp::Dot { host, port } => UpstreamTarget::Dot { host, port },
                stamp::DecodedStamp::Doq { host, port } => UpstreamTarget::Doq { host, port },
            };
        }
    }
    if lower.starts_with("https://") {
        return UpstreamTarget::Doh(trimmed.to_string());
    }
    if lower.starts_with("h3://") {
        let rest = &trimmed[5..];
        return UpstreamTarget::Doh(format!("https://{rest}"));
    }
    if lower.starts_with("quic://") {
        let rest = &trimmed[7..];
        let authority = rest.split('/').next().unwrap_or(rest);
        let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
            (h.to_string(), p.parse::<u16>().unwrap_or(853))
        } else {
            (authority.to_string(), 853)
        };
        return UpstreamTarget::Doq { host, port };
    }
    if lower.starts_with("tls://") {
        let rest = &trimmed[6..];
        let authority = rest.split('/').next().unwrap_or(rest);
        let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
            (h.to_string(), p.parse::<u16>().unwrap_or(853))
        } else {
            (authority.to_string(), 853)
        };
        return UpstreamTarget::Dot { host, port };
    }
    let udp_part = if lower.starts_with("udp://") {
        &trimmed[6..]
    } else {
        trimmed
    };
    if let Ok(sock) = udp_part.parse::<SocketAddr>() {
        return UpstreamTarget::Udp(sock);
    }
    if let Ok(ip) = udp_part.parse::<IpAddr>() {
        return UpstreamTarget::Udp(SocketAddr::new(ip, 53));
    }
    UpstreamTarget::Udp(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53))
}

/// Strips HTTPS (65) and SVCB (64) records from DNS answer/additional sections to block ECH.
pub fn strip_ech_records(wire_response: &[u8]) -> Vec<u8> {
    let Ok(mut msg) = Message::from_bytes(wire_response) else {
        return wire_response.to_vec();
    };
    let is_ech_rr = |r: &Record| matches!(r.record_type(), RecordType::HTTPS | RecordType::SVCB);
    let before = msg.answers().len() + msg.additionals().len();
    msg.answers_mut().retain(|r| !is_ech_rr(r));
    msg.additionals_mut().retain(|r| !is_ech_rr(r));
    let after = msg.answers().len() + msg.additionals().len();
    if before == after {
        return wire_response.to_vec();
    }
    msg.to_bytes().unwrap_or_else(|_| wire_response.to_vec())
}

/// Async local DNS proxy with filter-engine blocking, configurable blocking mode, TTL cache, and DoH upstream.
pub struct DnsProxy {
    listen_addr: SocketAddr,
    filter_engine: Arc<FilterEngine>,
    state: Arc<DnsProxyState>,
    cache: Arc<DashMap<String, CacheEntry>>,
    client: reqwest::Client,
    log_tx: Option<broadcast::Sender<FilterLogEntry>>,
    log_sink: Option<LogSink>,
    #[allow(dead_code)]
    bypass_ports: Arc<DashSet<u16>>,
}

impl DnsProxy {
    pub fn new(
        listen_addr: SocketAddr,
        filter_engine: Arc<FilterEngine>,
        upstream_doh: String,
        enabled: bool,
        bypass_ports: Arc<DashSet<u16>>,
    ) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .pool_max_idle_per_host(8)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        Self {
            listen_addr,
            filter_engine,
            state: Arc::new(DnsProxyState::new(upstream_doh, enabled)),
            cache: Arc::new(DashMap::new()),
            client,
            log_tx: None,
            log_sink: None,
            bypass_ports,
        }
    }

    pub fn with_log_channel(mut self, tx: broadcast::Sender<FilterLogEntry>) -> Self {
        self.log_tx = Some(tx);
        self
    }

    pub fn with_log_sink(mut self, sink: LogSink) -> Self {
        self.log_sink = Some(sink);
        self
    }

    pub fn state(&self) -> Arc<DnsProxyState> {
        self.state.clone()
    }

    pub async fn run(self, mut shutdown_rx: watch::Receiver<bool>) -> anyhow::Result<()> {
        let socket = Arc::new(UdpSocket::bind(self.listen_addr).await?);
        info!("DNS proxy listening on udp://{}", socket.local_addr()?);

        let mut buf = vec![0u8; 4096];
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        info!("DNS proxy shutting down");
                        break;
                    }
                }
                recv = socket.recv_from(&mut buf) => {
                    let (len, peer) = match recv {
                        Ok(pair) => pair,
                        Err(e) => { warn!("DNS UDP recv error: {}", e); continue; }
                    };
                    let raw = buf[..len].to_vec();
                    let socket_clone = socket.clone();
                    let filter = self.filter_engine.clone();
                    let state = self.state.clone();
                    let cache = self.cache.clone();
                    let client = self.client.clone();
                    let log_tx = self.log_tx.clone();
                    let log_sink = self.log_sink.clone();

                    tokio::spawn(async move {
                        match handle_dns_packet(
                            &raw,
                            &filter,
                            &state,
                            &cache,
                            &client,
                            log_tx.as_ref(),
                            log_sink.as_ref(),
                        ).await {
                            Ok(resp) => {
                                if let Err(e) = socket_clone.send_to(&resp, peer).await {
                                    debug!("DNS send_to {} failed: {}", peer, e);
                                }
                            }
                            Err(e) => debug!("DNS packet handling error: {}", e),
                        }
                    });
                }
            }
        }
        Ok(())
    }
}

pub(crate) async fn handle_dns_packet(
    raw_query: &[u8],
    filter_engine: &FilterEngine,
    state: &DnsProxyState,
    cache: &DashMap<String, CacheEntry>,
    client: &reqwest::Client,
    log_tx: Option<&broadcast::Sender<FilterLogEntry>>,
    log_sink: Option<&LogSink>,
) -> anyhow::Result<Vec<u8>> {
    let query = Message::from_bytes(raw_query)?;
    let first_query = match query.queries().first() {
        Some(q) => q.clone(),
        None => return build_servfail(&query),
    };

    let qname_raw = first_query.name().to_utf8();
    let domain = qname_raw.trim_end_matches('.').to_ascii_lowercase();
    let qtype = first_query.query_type();
    let qtype_str = format!("{:?}", qtype);

    state.total_queries.fetch_add(1, Ordering::Relaxed);

    let is_excluded = state
        .exclusions
        .read()
        .iter()
        .any(|ex| domain == *ex || domain.ends_with(&format!(".{}", ex)));

    let is_wifi_excluded = {
        let excluded_ssids = state.excluded_wifi_ssids.read();
        if excluded_ssids.is_empty() {
            false
        } else {
            let ssid = {
                let mut cached = state.cached_ssid.write();
                if cached.1.elapsed() >= Duration::from_secs(30) {
                    cached.0 = windows_net::current_wifi_ssid();
                    cached.1 = Instant::now();
                }
                cached.0.clone()
            };
            ssid.map(|s| excluded_ssids.iter().any(|ex| ex.eq_ignore_ascii_case(&s)))
                .unwrap_or(false)
        }
    };

    if state.enabled.load(Ordering::Relaxed) && !is_excluded && !is_wifi_excluded {
        if let FilterDecision::Blocked {
            rule,
            filter_name,
            is_tracker: _,
            block_type,
        } = filter_engine.check_domain_dns(&domain)
        {
            state.dns_blocked.fetch_add(1, Ordering::Relaxed);
            emit_log(
                log_tx,
                log_sink,
                FilterLogEntry {
                    id: state.next_log_id.fetch_add(1, Ordering::Relaxed),
                    timestamp_ms: now_ms(),
                    protocol: LogProtocol::DNS,
                    method_or_qtype: qtype_str,
                    domain: domain.clone(),
                    url: format!("dns://{}", domain),
                    action: LogAction::Blocked,
                    block_type,
                    is_third_party: false,
                    rule: Some(rule),
                    filter_list: Some(filter_name),
                    process_name: None,
                    status_code: None,
                    tls_version: None,
                    cert_issuer: None,
                    client_hello_encrypted: false,
                    request_headers: BTreeMap::new(),
                    response_headers: BTreeMap::new(),
                    size_bytes: 0,
                },
            );
            let mode = *state.blocking_mode.read();
            let v4 = *state.custom_ipv4.read();
            let v6 = *state.custom_ipv6.read();
            return build_blocked_response_with_mode(&query, qtype, mode, v4, v6);
        }
    }

    let cache_key = format!("{}:{}", domain, qtype_str);
    if let Some(entry) = cache.get(&cache_key) {
        if Instant::now() < entry.expires_at {
            let mut resp = entry.wire_response.clone();
            if resp.len() >= 2 && raw_query.len() >= 2 {
                resp[0] = raw_query[0];
                resp[1] = raw_query[1];
            }
            return Ok(resp);
        }
    }

    let primary = state.upstream_doh.read().clone();
    let mut upstreams = vec![primary];
    for fb in state.fallback_upstreams.read().iter() {
        if !fb.trim().is_empty() && !upstreams.contains(fb) {
            upstreams.push(fb.clone());
        }
    }
    let timeout = Duration::from_millis(state.timeout_ms.load(Ordering::Relaxed).clamp(500, 30_000));
    let parallel = state.parallel_queries.load(Ordering::Relaxed);

    let raw_resp = if parallel && upstreams.len() > 1 {
        let mut set = tokio::task::JoinSet::new();
        for u in upstreams {
            let c = client.clone();
            let qbytes = raw_query.to_vec();
            set.spawn(async move {
                tokio::time::timeout(timeout, forward_upstream(&c, &u, &qbytes)).await
            });
        }
        let mut found = None;
        while let Some(res) = set.join_next().await {
            if let Ok(Ok(Ok(bytes))) = res {
                found = Some(bytes);
                set.abort_all();
                break;
            }
        }
        match found {
            Some(b) => Ok(b),
            None => Err(anyhow::anyhow!("All parallel DNS upstreams failed")),
        }
    } else {
        let mut last_err = anyhow::anyhow!("No DNS upstreams configured");
        let mut found = None;
        for u in upstreams {
            match tokio::time::timeout(timeout, forward_upstream(client, &u, raw_query)).await {
                Ok(Ok(bytes)) => {
                    found = Some(bytes);
                    break;
                }
                Ok(Err(e)) => last_err = e,
                Err(_) => last_err = anyhow::anyhow!("DNS upstream {} timed out", u),
            }
        }
        match found {
            Some(b) => Ok(b),
            None => Err(last_err),
        }
    };

    let resp_bytes = match raw_resp {
        Ok(b) => {
            if state.block_ech.load(Ordering::Relaxed) {
                strip_ech_records(&b)
            } else {
                b
            }
        }
        Err(e) => {
            if state.servfail_on_failure.load(Ordering::Relaxed) {
                return build_servfail(&query);
            }
            return Err(e);
        }
    };

    let ttl_secs = Message::from_bytes(&resp_bytes)
        .ok()
        .and_then(|m| m.answers().iter().map(|r| r.ttl()).min())
        .unwrap_or(60)
        .clamp(10, 3600);

    if cache.len() > 10_000 {
        cache.clear();
    }
    cache.insert(
        cache_key,
        CacheEntry {
            wire_response: resp_bytes.clone(),
            expires_at: Instant::now() + Duration::from_secs(ttl_secs as u64),
        },
    );

    emit_log(
        log_tx,
        log_sink,
        FilterLogEntry {
            id: state.next_log_id.fetch_add(1, Ordering::Relaxed),
            timestamp_ms: now_ms(),
            protocol: LogProtocol::DNS,
            method_or_qtype: qtype_str,
            domain: domain.clone(),
            url: format!("dns://{}", domain),
            action: LogAction::Allowed,
            block_type: LogBlockType::None,
            is_third_party: false,
            rule: None,
            filter_list: None,
            process_name: None,
            status_code: None,
            tls_version: None,
            cert_issuer: None,
            client_hello_encrypted: false,
            request_headers: BTreeMap::new(),
            response_headers: BTreeMap::new(),
            size_bytes: resp_bytes.len() as u64,
        },
    );

    Ok(resp_bytes)
}

async fn forward_upstream(
    client: &reqwest::Client,
    upstream: &str,
    wire_query: &[u8],
) -> anyhow::Result<Vec<u8>> {
    match parse_upstream_target(upstream) {
        UpstreamTarget::Doh(url) => forward_doh(client, &url, wire_query).await,
        UpstreamTarget::Dot { host, port } => forward_dot(&host, port, wire_query).await,
        UpstreamTarget::Doq { host, port } => doq::forward_doq(&host, port, wire_query).await,
        UpstreamTarget::DnsCrypt(stamp) => dnscrypt::forward_dnscrypt(&stamp, wire_query).await,
        UpstreamTarget::Udp(addr) => forward_udp(addr, wire_query).await,
    }
}

async fn forward_udp(addr: SocketAddr, wire_query: &[u8]) -> anyhow::Result<Vec<u8>> {
    let bind_addr: SocketAddr = if addr.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let sock = UdpSocket::bind(bind_addr).await?;
    sock.send_to(wire_query, addr).await?;
    let mut buf = vec![0u8; 4096];
    let (n, _) = sock.recv_from(&mut buf).await?;
    buf.truncate(n);
    Ok(buf)
}

async fn forward_dot(host: &str, port: u16, wire_query: &[u8]) -> anyhow::Result<Vec<u8>> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls_cfg = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(tls_cfg));

    let tcp = TcpStream::connect((host, port)).await?;
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|_| anyhow::anyhow!("Invalid DoT server name: {}", host))?;
    let mut tls = connector.connect(server_name, tcp).await?;

    // RFC 7858: 2-byte big-endian length prefix before DNS wire message.
    let len_prefix = (wire_query.len() as u16).to_be_bytes();
    tls.write_all(&len_prefix).await?;
    tls.write_all(wire_query).await?;
    tls.flush().await?;

    let mut resp_len_buf = [0u8; 2];
    tls.read_exact(&mut resp_len_buf).await?;
    let resp_len = u16::from_be_bytes(resp_len_buf) as usize;
    let mut resp = vec![0u8; resp_len];
    tls.read_exact(&mut resp).await?;
    Ok(resp)
}

async fn forward_doh(
    client: &reqwest::Client,
    upstream_url: &str,
    wire_query: &[u8],
) -> anyhow::Result<Vec<u8>> {
    let resp = client
        .post(upstream_url)
        .header("Content-Type", "application/dns-message")
        .header("Accept", "application/dns-message")
        .body(wire_query.to_vec())
        .send()
        .await?;

    if !resp.status().is_success() {
        anyhow::bail!("DoH upstream {} returned HTTP {}", upstream_url, resp.status());
    }
    Ok(resp.bytes().await?.to_vec())
}

pub fn build_blocked_response(query: &Message, qtype: RecordType) -> anyhow::Result<Vec<u8>> {
    build_blocked_response_with_mode(
        query,
        qtype,
        DnsBlockingMode::UnspecifiedAddress,
        Ipv4Addr::UNSPECIFIED,
        Ipv6Addr::UNSPECIFIED,
    )
}

pub fn build_blocked_response_with_mode(
    query: &Message,
    qtype: RecordType,
    mode: DnsBlockingMode,
    custom_v4: Ipv4Addr,
    custom_v6: Ipv6Addr,
) -> anyhow::Result<Vec<u8>> {
    let mut resp = Message::new();
    resp.set_id(query.id());
    resp.set_message_type(MessageType::Response);
    resp.set_op_code(OpCode::Query);
    resp.set_recursion_desired(query.recursion_desired());
    resp.set_recursion_available(true);

    if let Some(q) = query.queries().first() {
        resp.add_query(q.clone());
        match mode {
            DnsBlockingMode::Refused => {
                resp.set_response_code(ResponseCode::Refused);
            }
            DnsBlockingMode::NxDomain => {
                resp.set_response_code(ResponseCode::NXDomain);
            }
            DnsBlockingMode::Address | DnsBlockingMode::UnspecifiedAddress => {
                let (ip4, ip6) = if mode == DnsBlockingMode::Address {
                    (custom_v4, custom_v6)
                } else {
                    (Ipv4Addr::UNSPECIFIED, Ipv6Addr::UNSPECIFIED)
                };
                match qtype {
                    RecordType::A => {
                        resp.set_response_code(ResponseCode::NoError);
                        resp.add_answer(Record::from_rdata(q.name().clone(), 60, RData::A(A(ip4))));
                    }
                    RecordType::AAAA => {
                        resp.set_response_code(ResponseCode::NoError);
                        resp.add_answer(Record::from_rdata(q.name().clone(), 60, RData::AAAA(AAAA(ip6))));
                    }
                    _ => {
                        resp.set_response_code(ResponseCode::NXDomain);
                    }
                }
            }
        }
    } else {
        resp.set_response_code(ResponseCode::NXDomain);
    }

    Ok(resp.to_bytes()?)
}

fn build_servfail(query: &Message) -> anyhow::Result<Vec<u8>> {
    let mut resp = Message::new();
    resp.set_id(query.id());
    resp.set_message_type(MessageType::Response);
    resp.set_response_code(ResponseCode::ServFail);
    Ok(resp.to_bytes()?)
}

fn emit_log(
    log_tx: Option<&broadcast::Sender<FilterLogEntry>>,
    log_sink: Option<&LogSink>,
    entry: FilterLogEntry,
) {
    if let Some(sink) = log_sink {
        sink(entry.clone());
    }
    if let Some(tx) = log_tx {
        let _ = tx.send(entry);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::Query;
    use hickory_proto::rr::Name;
    use std::str::FromStr;

    fn sample_query(domain: &str, rtype: RecordType) -> Message {
        let mut msg = Message::new();
        msg.set_id(0x1234);
        msg.set_message_type(MessageType::Query);
        msg.set_recursion_desired(true);
        msg.add_query(Query::query(Name::from_str(domain).unwrap(), rtype));
        msg
    }

    #[test]
    fn blocked_a_query_returns_zero_ip() {
        let q = sample_query("ads.doubleclick.net.", RecordType::A);
        let bytes = build_blocked_response(&q, RecordType::A).unwrap();
        let resp = Message::from_bytes(&bytes).unwrap();
        assert_eq!(resp.id(), 0x1234);
        match resp.answers()[0].data() {
            Some(RData::A(ip)) => assert_eq!(ip.0, Ipv4Addr::UNSPECIFIED),
            other => panic!("Expected A 0.0.0.0, got {:?}", other),
        }
    }

    #[test]
    fn refused_blocking_mode_returns_refused() {
        let q = sample_query("ads.doubleclick.net.", RecordType::A);
        let bytes = build_blocked_response_with_mode(
            &q,
            RecordType::A,
            DnsBlockingMode::Refused,
            Ipv4Addr::UNSPECIFIED,
            Ipv6Addr::UNSPECIFIED,
        )
        .unwrap();
        let resp = Message::from_bytes(&bytes).unwrap();
        assert_eq!(resp.response_code(), ResponseCode::Refused);
    }

    #[tokio::test]
    async fn handle_dns_packet_blocks_matching_domain() {
        let filter = FilterEngine::with_defaults(&[]);
        let state = DnsProxyState::new("https://dns.adguard-dns.com/dns-query".to_string(), true);
        let cache = DashMap::new();
        let client = reqwest::Client::new();

        let q = sample_query("pagead2.googlesyndication.com.", RecordType::A);
        let raw = q.to_bytes().unwrap();

        let resp_bytes = handle_dns_packet(&raw, &filter, &state, &cache, &client, None, None)
            .await
            .unwrap();
        let resp = Message::from_bytes(&resp_bytes).unwrap();
        assert_eq!(state.dns_blocked.load(Ordering::Relaxed), 1);
        match resp.answers()[0].data() {
            Some(RData::A(ip)) => assert_eq!(ip.0, Ipv4Addr::UNSPECIFIED),
            other => panic!("Expected 0.0.0.0, got {:?}", other),
        }
    }

    #[test]
    fn parses_all_dns_upstream_protocols() {
        assert_eq!(
            parse_upstream_target("https://dns.adguard-dns.com/dns-query"),
            UpstreamTarget::Doh("https://dns.adguard-dns.com/dns-query".to_string())
        );
        assert_eq!(
            parse_upstream_target("tls://dns.adguard-dns.com"),
            UpstreamTarget::Dot {
                host: "dns.adguard-dns.com".to_string(),
                port: 853
            }
        );
        assert_eq!(
            parse_upstream_target("quic://dns.adguard-dns.com:853"),
            UpstreamTarget::Doq {
                host: "dns.adguard-dns.com".to_string(),
                port: 853
            }
        );
        assert_eq!(
            parse_upstream_target("1.1.1.1"),
            UpstreamTarget::Udp("1.1.1.1:53".parse().unwrap())
        );
        assert_eq!(
            parse_upstream_target("system"),
            UpstreamTarget::Udp("1.1.1.1:53".parse().unwrap())
        );
    }

    #[test]
    fn strip_ech_records_removes_https_and_svcb_rrs() {
        use hickory_proto::rr::rdata::HTTPS;
        let mut msg = Message::new();
        msg.set_id(77);
        msg.set_message_type(MessageType::Response);
        let name = Name::from_str("example.com.").unwrap();
        msg.add_answer(Record::from_rdata(
            name.clone(),
            60,
            RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
        ));
        let svcb = hickory_proto::rr::rdata::SVCB::new(1, name.clone(), vec![]);
        msg.add_answer(Record::from_rdata(name, 60, RData::HTTPS(HTTPS(svcb))));
        let bytes = msg.to_bytes().unwrap();

        let stripped = strip_ech_records(&bytes);
        let parsed = Message::from_bytes(&stripped).unwrap();
        assert_eq!(parsed.answers().len(), 1);
        assert_eq!(parsed.answers()[0].record_type(), RecordType::A);
    }
}
