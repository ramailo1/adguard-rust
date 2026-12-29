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
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::{broadcast, watch};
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

    if state.enabled.load(Ordering::Relaxed) && !is_excluded {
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

    let upstream = state.upstream_doh.read().clone();
    let resp_bytes = forward_doh(client, &upstream, raw_query).await?;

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
}
