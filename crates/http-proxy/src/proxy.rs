use crate::ca::{CertificateAuthority, CA_COMMON_NAME};
use core_types::{
    now_ms, FilterDecision, FilterLogEntry, LogAction, LogBlockType, LogProtocol,
    TrackingProtectionSettings,
};
use dashmap::{DashMap, DashSet};
use filter_engine::FilterEngine;
use parking_lot::RwLock;
use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, watch};
use tokio_rustls::{LazyConfigAcceptor, TlsConnector};
use tracing::{debug, info, warn};

pub type NatTable = Arc<DashMap<u16, SocketAddr>>;
pub type BypassPorts = Arc<DashSet<u16>>;
pub type LogSink = Arc<dyn Fn(FilterLogEntry) + Send + Sync>;

const TRANSPARENT_GIF_1X1: &[u8] = &[
    0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xff, 0xff, 0xff, 0x21, 0xf9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3b,
];

/// Live runtime toggles for the HTTP/HTTPS proxy.
pub struct ProxyState {
    pub ad_blocking_enabled: AtomicBool,
    pub stealth_mode_enabled: AtomicBool,
    pub https_filtering_enabled: AtomicBool,
    pub browsing_security_enabled: AtomicBool,
    pub parental_control_enabled: AtomicBool,
    pub block_exe_downloads: AtomicBool,
    pub stealth_config: RwLock<TrackingProtectionSettings>,
    pub ads_blocked: AtomicU64,
    pub trackers_blocked: AtomicU64,
    pub threats_blocked: AtomicU64,
    pub total_requests: AtomicU64,
    pub bytes_saved: AtomicU64,
    pub next_log_id: AtomicU64,
}

impl ProxyState {
    pub fn new(
        ad_blocking_enabled: bool,
        stealth_mode_enabled: bool,
        https_filtering_enabled: bool,
        stealth_config: TrackingProtectionSettings,
    ) -> Self {
        Self {
            ad_blocking_enabled: AtomicBool::new(ad_blocking_enabled),
            stealth_mode_enabled: AtomicBool::new(stealth_mode_enabled),
            https_filtering_enabled: AtomicBool::new(https_filtering_enabled),
            browsing_security_enabled: AtomicBool::new(true),
            parental_control_enabled: AtomicBool::new(false),
            block_exe_downloads: AtomicBool::new(false),
            stealth_config: RwLock::new(stealth_config),
            ads_blocked: AtomicU64::new(0),
            trackers_blocked: AtomicU64::new(0),
            threats_blocked: AtomicU64::new(0),
            total_requests: AtomicU64::new(0),
            bytes_saved: AtomicU64::new(0),
            next_log_id: AtomicU64::new(1),
        }
    }
}

pub struct HttpProxy {
    http_listen: SocketAddr,
    https_listen: SocketAddr,
    ca: Arc<CertificateAuthority>,
    filter_engine: Arc<FilterEngine>,
    state: Arc<ProxyState>,
    nat_table: NatTable,
    bypass_ports: BypassPorts,
    tls_connector: TlsConnector,
    log_tx: Option<broadcast::Sender<FilterLogEntry>>,
    log_sink: Option<LogSink>,
}

impl HttpProxy {
    pub fn new(
        http_listen: SocketAddr,
        https_listen: SocketAddr,
        ca: Arc<CertificateAuthority>,
        filter_engine: Arc<FilterEngine>,
        state: Arc<ProxyState>,
        nat_table: NatTable,
        bypass_ports: BypassPorts,
    ) -> Self {
        CertificateAuthority::ensure_crypto_provider();
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let client_cfg = ClientConfig::builder_with_provider(CertificateAuthority::crypto_provider())
            .with_safe_default_protocol_versions()
            .expect("valid default TLS protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth();

        Self {
            http_listen,
            https_listen,
            ca,
            filter_engine,
            state,
            nat_table,
            bypass_ports,
            tls_connector: TlsConnector::from(Arc::new(client_cfg)),
            log_tx: None,
            log_sink: None,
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

    pub async fn run(self, mut shutdown_rx: watch::Receiver<bool>) -> anyhow::Result<()> {
        let http_listener = TcpListener::bind(self.http_listen).await?;
        let https_listener = TcpListener::bind(self.https_listen).await?;
        info!(
            "HTTP proxy listening on http://{} | Transparent TLS on {}",
            http_listener.local_addr()?,
            https_listener.local_addr()?
        );

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        info!("HTTP/HTTPS proxy shutting down");
                        break;
                    }
                }
                res = http_listener.accept() => {
                    let (stream, peer) = match res {
                        Ok(p) => p,
                        Err(e) => { warn!("HTTP accept error: {}", e); continue; }
                    };
                    let ctx = self.conn_ctx();
                    tokio::spawn(async move {
                        if let Err(e) = handle_http_or_connect(stream, peer, ctx).await {
                            debug!("HTTP connection error from {}: {}", peer, e);
                        }
                    });
                }
                res = https_listener.accept() => {
                    let (stream, peer) = match res {
                        Ok(p) => p,
                        Err(e) => { warn!("HTTPS accept error: {}", e); continue; }
                    };
                    let ctx = self.conn_ctx();
                    tokio::spawn(async move {
                        if let Err(e) = handle_transparent_tls(stream, peer, ctx).await {
                            debug!("Transparent TLS error from {}: {}", peer, e);
                        }
                    });
                }
            }
        }
        Ok(())
    }

    fn conn_ctx(&self) -> ConnCtx {
        ConnCtx {
            ca: self.ca.clone(),
            filter_engine: self.filter_engine.clone(),
            state: self.state.clone(),
            nat_table: self.nat_table.clone(),
            bypass_ports: self.bypass_ports.clone(),
            tls_connector: self.tls_connector.clone(),
            log_tx: self.log_tx.clone(),
            log_sink: self.log_sink.clone(),
        }
    }
}

#[derive(Clone)]
struct ConnCtx {
    ca: Arc<CertificateAuthority>,
    filter_engine: Arc<FilterEngine>,
    state: Arc<ProxyState>,
    nat_table: NatTable,
    bypass_ports: BypassPorts,
    tls_connector: TlsConnector,
    log_tx: Option<broadcast::Sender<FilterLogEntry>>,
    log_sink: Option<LogSink>,
}

struct BypassPortGuard {
    port: u16,
    set: BypassPorts,
}

impl BypassPortGuard {
    fn register(stream: &TcpStream, set: &BypassPorts) -> Option<Self> {
        let port = stream.local_addr().ok()?.port();
        set.insert(port);
        Some(Self { port, set: set.clone() })
    }
}

impl Drop for BypassPortGuard {
    fn drop(&mut self) {
        self.set.remove(&self.port);
    }
}

async fn handle_http_or_connect(
    mut client: TcpStream,
    peer: SocketAddr,
    ctx: ConnCtx,
) -> anyhow::Result<()> {
    let head = read_http_head(&mut client).await?;
    if head.is_empty() {
        return Ok(());
    }

    let parsed = parse_request_head(&head)?;

    if parsed.method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = split_host_port(&parsed.path, 443);
        if !ctx.state.https_filtering_enabled.load(Ordering::Relaxed) {
            let mut upstream = TcpStream::connect((host.as_str(), port)).await?;
            let _guard = BypassPortGuard::register(&upstream, &ctx.bypass_ports);
            client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await?;
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            return Ok(());
        }

        client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await?;
        let server_cfg = ctx.ca.server_config_for_host(&host)?;
        let acceptor = tokio_rustls::TlsAcceptor::from(server_cfg);
        let mut tls_client = acceptor.accept(client).await?;

        let upstream = TcpStream::connect((host.as_str(), port)).await?;
        let _guard = BypassPortGuard::register(&upstream, &ctx.bypass_ports);
        let sni = ServerName::try_from(host.clone())
            .map_err(|_| anyhow::anyhow!("Invalid SNI host: {}", host))?;
        let mut tls_upstream = ctx.tls_connector.connect(sni, upstream).await?;

        filter_http_stream(&mut tls_client, &mut tls_upstream, &host, LogProtocol::HTTPS, &ctx).await?;
        return Ok(());
    }

    let target_host = parsed
        .header("host")
        .map(|s| s.to_string())
        .or_else(|| {
            ctx.nat_table
                .get(&peer.port())
                .map(|entry| format!("{}:{}", entry.ip(), entry.port()))
        })
        .unwrap_or_default();

    let (host, port) = if parsed.path.starts_with("http://") {
        let u = url::Url::parse(&parsed.path)?;
        (u.host_str().unwrap_or_default().to_string(), u.port().unwrap_or(80))
    } else {
        split_host_port(&target_host, 80)
    };
    if host.is_empty() {
        return Ok(());
    }

    let full_url = if parsed.path.starts_with("http://") {
        parsed.path.clone()
    } else {
        format!("http://{}{}", host, parsed.path)
    };

    let req_headers_map = headers_to_map(&parsed.headers);
    let is_3p = is_third_party(&host, parsed.header("referer"));
    ctx.state.total_requests.fetch_add(1, Ordering::Relaxed);
    let req_type = infer_request_type(&parsed);
    let referer = parsed.header("referer").unwrap_or(&full_url);

    if let Some((rule, filter_name, is_tracker, block_type)) =
        check_all_filters(&ctx, &host, &full_url, referer, req_type)
    {
        record_block(
            &ctx,
            LogProtocol::HTTP,
            &parsed.method,
            &host,
            &full_url,
            is_3p,
            rule,
            filter_name,
            is_tracker,
            block_type,
            req_headers_map,
        );
        write_blocked_http_response(&mut client, req_type).await?;
        return Ok(());
    }

    emit_log(
        &ctx,
        FilterLogEntry {
            id: ctx.state.next_log_id.fetch_add(1, Ordering::Relaxed),
            timestamp_ms: now_ms(),
            protocol: LogProtocol::HTTP,
            method_or_qtype: parsed.method.clone(),
            domain: host.clone(),
            url: full_url.clone(),
            action: LogAction::Allowed,
            block_type: LogBlockType::None,
            is_third_party: is_3p,
            rule: None,
            filter_list: None,
            process_name: None,
            status_code: Some(200),
            tls_version: None,
            cert_issuer: None,
            client_hello_encrypted: false,
            request_headers: req_headers_map,
            response_headers: BTreeMap::new(),
            size_bytes: 0,
        },
    );

    let mut upstream = TcpStream::connect((host.as_str(), port)).await?;
    let _guard = BypassPortGuard::register(&upstream, &ctx.bypass_ports);
    let rewritten_head = rewrite_request_head(&parsed, &host, &ctx.state, true);
    upstream.write_all(rewritten_head.as_bytes()).await?;
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

async fn handle_transparent_tls(
    client: TcpStream,
    peer: SocketAddr,
    ctx: ConnCtx,
) -> anyhow::Result<()> {
    let orig_dst = ctx.nat_table.get(&peer.port()).map(|e| *e);
    let acceptor = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), client);
    let start_handshake = acceptor.await?;

    let sni_host = start_handshake
        .client_hello()
        .server_name()
        .map(|s| s.to_string())
        .or_else(|| orig_dst.map(|addr| addr.ip().to_string()))
        .ok_or_else(|| anyhow::anyhow!("No SNI or NAT entry for transparent TLS"))?;

    let connect_addr = match orig_dst {
        Some(addr) => addr,
        None => tokio::net::lookup_host((sni_host.as_str(), 443))
            .await?
            .next()
            .ok_or_else(|| anyhow::anyhow!("DNS lookup failed for {}", sni_host))?,
    };

    let server_cfg = ctx.ca.server_config_for_host(&sni_host)?;
    let mut tls_client = start_handshake.into_stream(server_cfg).await?;

    let upstream = TcpStream::connect(connect_addr).await?;
    let _guard = BypassPortGuard::register(&upstream, &ctx.bypass_ports);
    let sni = ServerName::try_from(sni_host.clone())
        .map_err(|_| anyhow::anyhow!("Invalid SNI: {}", sni_host))?;
    let mut tls_upstream = ctx.tls_connector.connect(sni, upstream).await?;

    filter_http_stream(&mut tls_client, &mut tls_upstream, &sni_host, LogProtocol::HTTPS, &ctx).await
}

async fn filter_http_stream<C, U>(
    client: &mut C,
    upstream: &mut U,
    host: &str,
    protocol: LogProtocol,
    ctx: &ConnCtx,
) -> anyhow::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let head = read_http_head(client).await?;
    if head.is_empty() {
        return Ok(());
    }
    let mut parsed = parse_request_head(&head)?;
    let scheme = match protocol {
        LogProtocol::HTTPS => "https",
        _ => "http",
    };
    let mut full_url = if parsed.path.starts_with("http") {
        parsed.path.clone()
    } else {
        format!("{}://{}{}", scheme, host, parsed.path)
    };

    let stealth_on = ctx.state.stealth_mode_enabled.load(Ordering::Relaxed);
    let mut params_stripped = false;
    if stealth_on && ctx.state.stealth_config.read().general.strip_url_params {
        let (clean, changed) = FilterEngine::strip_tracking_params(&full_url);
        if changed {
            params_stripped = true;
            full_url = clean.clone();
            if let Ok(u) = url::Url::parse(&clean) {
                parsed.path = match u.query() {
                    Some(q) => format!("{}?{}", u.path(), q),
                    None => u.path().to_string(),
                };
            }
        }
    }

    let req_headers_map = headers_to_map(&parsed.headers);
    let is_3p = is_third_party(host, parsed.header("referer"));
    ctx.state.total_requests.fetch_add(1, Ordering::Relaxed);
    let req_type = infer_request_type(&parsed);
    let referer = parsed.header("referer").unwrap_or(&full_url);

    if let Some((rule, filter_name, is_tracker, block_type)) =
        check_all_filters(ctx, host, &full_url, referer, req_type)
    {
        record_block(
            ctx,
            protocol,
            &parsed.method,
            host,
            &full_url,
            is_3p,
            rule,
            filter_name,
            is_tracker,
            block_type,
            req_headers_map,
        );
        write_blocked_http_response(client, req_type).await?;
        return Ok(());
    }

    let css = if ctx.state.ad_blocking_enabled.load(Ordering::Relaxed) && req_type == "document" {
        ctx.filter_engine.cosmetic_css_for_url(&full_url)
    } else {
        String::new()
    };

    let want_css_injection = !css.is_empty();
    let action = if stealth_on || params_stripped || want_css_injection {
        LogAction::Modified
    } else {
        LogAction::Allowed
    };
    let block_type = if params_stripped {
        LogBlockType::RemoveParam
    } else if want_css_injection {
        LogBlockType::Cosmetic
    } else if stealth_on {
        LogBlockType::StealthMode
    } else {
        LogBlockType::None
    };

    let rewritten = rewrite_request_head(&parsed, host, &ctx.state, want_css_injection);
    upstream.write_all(rewritten.as_bytes()).await?;

    let mut resp_headers_map = BTreeMap::new();
    let mut size_bytes = 0u64;

    if want_css_injection {
        let resp_head = read_http_head(upstream).await?;
        let resp_str = String::from_utf8_lossy(&resp_head);
        let lower = resp_str.to_ascii_lowercase();
        let is_html = lower.contains("content-type: text/html");
        let is_compressed = lower.contains("content-encoding: gzip")
            || lower.contains("content-encoding: br")
            || lower.contains("content-encoding: deflate")
            || lower.contains("content-encoding: zstd");

        if is_html && !is_compressed && !lower.contains("transfer-encoding: chunked") {
            let mut body = Vec::new();
            let _ = upstream.read_to_end(&mut body).await;
            let injected_body = inject_cosmetic_css(&String::from_utf8_lossy(&body), &css);
            let out_bytes = injected_body.into_bytes();
            size_bytes = out_bytes.len() as u64;
            let out_head = update_content_length(&resp_str, out_bytes.len());
            resp_headers_map.insert("X-AdGuard-Cosmetic".to_string(), "injected".to_string());
            client.write_all(out_head.as_bytes()).await?;
            client.write_all(&out_bytes).await?;
        } else {
            client.write_all(&resp_head).await?;
            let _ = tokio::io::copy_bidirectional(client, upstream).await;
        }
    } else {
        let _ = tokio::io::copy_bidirectional(client, upstream).await;
    }

    emit_log(
        ctx,
        FilterLogEntry {
            id: ctx.state.next_log_id.fetch_add(1, Ordering::Relaxed),
            timestamp_ms: now_ms(),
            protocol,
            method_or_qtype: parsed.method.clone(),
            domain: host.to_string(),
            url: full_url,
            action,
            block_type,
            is_third_party: is_3p,
            rule: if params_stripped {
                Some("$removeparam".to_string())
            } else {
                None
            },
            filter_list: None,
            process_name: None,
            status_code: Some(200),
            tls_version: if protocol == LogProtocol::HTTPS {
                Some("TLSv1.3".to_string())
            } else {
                None
            },
            cert_issuer: if protocol == LogProtocol::HTTPS {
                Some(CA_COMMON_NAME.to_string())
            } else {
                None
            },
            client_hello_encrypted: false,
            request_headers: req_headers_map,
            response_headers: resp_headers_map,
            size_bytes,
        },
    );

    Ok(())
}

fn check_all_filters(
    ctx: &ConnCtx,
    host: &str,
    full_url: &str,
    referer: &str,
    req_type: &str,
) -> Option<(String, String, bool, LogBlockType)> {
    if ctx.state.browsing_security_enabled.load(Ordering::Relaxed) {
        if let FilterDecision::Blocked { rule, filter_name, is_tracker, block_type } =
            ctx.filter_engine.check_browsing_security(host)
        {
            return Some((rule, filter_name, is_tracker, block_type));
        }
    }
    if ctx.state.parental_control_enabled.load(Ordering::Relaxed) {
        let block_exe = ctx.state.block_exe_downloads.load(Ordering::Relaxed);
        if let FilterDecision::Blocked { rule, filter_name, is_tracker, block_type } =
            ctx.filter_engine.check_parental_control(host, full_url, block_exe)
        {
            return Some((rule, filter_name, is_tracker, block_type));
        }
    }
    if ctx.state.ad_blocking_enabled.load(Ordering::Relaxed) {
        if let FilterDecision::Blocked { rule, filter_name, is_tracker, block_type } =
            ctx.filter_engine.check_url(full_url, referer, req_type)
        {
            return Some((rule, filter_name, is_tracker, block_type));
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn record_block(
    ctx: &ConnCtx,
    protocol: LogProtocol,
    method: &str,
    host: &str,
    url: &str,
    is_third_party: bool,
    rule: String,
    filter_name: String,
    is_tracker: bool,
    block_type: LogBlockType,
    request_headers: BTreeMap<String, String>,
) {
    if block_type == LogBlockType::Safebrowsing {
        ctx.state.threats_blocked.fetch_add(1, Ordering::Relaxed);
    } else if is_tracker {
        ctx.state.trackers_blocked.fetch_add(1, Ordering::Relaxed);
    } else {
        ctx.state.ads_blocked.fetch_add(1, Ordering::Relaxed);
    }
    ctx.state.bytes_saved.fetch_add(18_432, Ordering::Relaxed);

    emit_log(
        ctx,
        FilterLogEntry {
            id: ctx.state.next_log_id.fetch_add(1, Ordering::Relaxed),
            timestamp_ms: now_ms(),
            protocol,
            method_or_qtype: method.to_string(),
            domain: host.to_string(),
            url: url.to_string(),
            action: LogAction::Blocked,
            block_type,
            is_third_party,
            rule: Some(rule),
            filter_list: Some(filter_name),
            process_name: None,
            status_code: Some(403),
            tls_version: if protocol == LogProtocol::HTTPS {
                Some("TLSv1.3".to_string())
            } else {
                None
            },
            cert_issuer: if protocol == LogProtocol::HTTPS {
                Some(CA_COMMON_NAME.to_string())
            } else {
                None
            },
            client_hello_encrypted: false,
            request_headers,
            response_headers: BTreeMap::new(),
            size_bytes: 0,
        },
    );
}

fn emit_log(ctx: &ConnCtx, entry: FilterLogEntry) {
    if let Some(sink) = &ctx.log_sink {
        sink(entry.clone());
    }
    if let Some(tx) = &ctx.log_tx {
        let _ = tx.send(entry);
    }
}

async fn write_blocked_http_response<W: AsyncWrite + Unpin>(
    stream: &mut W,
    req_type: &str,
) -> anyhow::Result<()> {
    if req_type == "image" {
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: image/gif\r\nContent-Length: {}\r\nConnection: close\r\nX-Blocked-By: AdGuard-Rust\r\n\r\n",
            TRANSPARENT_GIF_1X1.len()
        );
        stream.write_all(header.as_bytes()).await?;
        stream.write_all(TRANSPARENT_GIF_1X1).await?;
    } else {
        let resp = "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: 23\r\nConnection: close\r\nX-Blocked-By: AdGuard-Rust\r\n\r\nBlocked by AdGuard Rust";
        stream.write_all(resp.as_bytes()).await?;
    }
    Ok(())
}

pub fn inject_cosmetic_css(html: &str, css: &str) -> String {
    if css.is_empty() {
        return html.to_string();
    }
    let tag = format!("<style data-adguard-rust>{}</style>", css);
    let lower = html.to_ascii_lowercase();
    if let Some(idx) = lower.find("</head>") {
        let mut out = String::with_capacity(html.len() + tag.len());
        out.push_str(&html[..idx]);
        out.push_str(&tag);
        out.push_str(&html[idx..]);
        out
    } else {
        format!("{}{}", tag, html)
    }
}

/// Applies AdGuard v8.1 Tracking Protection (Stealth Mode) modifications to outbound HTTP headers.
pub fn apply_stealth_headers(
    headers: &mut Vec<(String, String)>,
    host: &str,
    stealth: &TrackingProtectionSettings,
) {
    let is_3p = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("referer"))
        .map(|(_, v)| is_third_party(host, Some(v)))
        .unwrap_or(false);

    headers.retain(|(k, _)| {
        let lk = k.to_ascii_lowercase();
        if stealth.misc.remove_x_client_data && lk == "x-client-data" {
            return false;
        }
        if stealth.misc.hide_user_agent_hints && lk.starts_with("sec-ch-ua-") {
            return false;
        }
        if stealth.tracking_methods.disable_third_party_cache && is_3p && (lk == "if-none-match" || lk == "etag") {
            return false;
        }
        if stealth.tracking_methods.block_third_party_authorization && is_3p && lk == "authorization" {
            return false;
        }
        if stealth.misc.hide_referer && lk == "referer" && is_3p {
            return false;
        }
        true
    });

    if stealth.misc.hide_referer && !stealth.misc.custom_referer.trim().is_empty() && is_3p {
        headers.push(("Referer".to_string(), stealth.misc.custom_referer.trim().to_string()));
    }
    if stealth.misc.hide_user_agent && !stealth.misc.custom_user_agent.trim().is_empty() {
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case("user-agent"));
        headers.push(("User-Agent".to_string(), stealth.misc.custom_user_agent.trim().to_string()));
    }
    if stealth.misc.mask_ip && !stealth.misc.custom_ip.trim().is_empty() {
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case("x-forwarded-for"));
        headers.push(("X-Forwarded-For".to_string(), stealth.misc.custom_ip.trim().to_string()));
    }
    if stealth.general.send_dnt && !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("dnt")) {
        headers.push(("DNT".to_string(), "1".to_string()));
    }
    if stealth.general.send_sec_gpc && !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("sec-gpc")) {
        headers.push(("Sec-GPC".to_string(), "1".to_string()));
    }
}

struct ParsedRequestHead {
    method: String,
    path: String,
    version: u8,
    headers: Vec<(String, String)>,
}

impl ParsedRequestHead {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn rewrite_request_head(
    parsed: &ParsedRequestHead,
    host: &str,
    state: &ProxyState,
    strip_accept_encoding: bool,
) -> String {
    let mut headers = parsed.headers.clone();

    let path = if parsed.path.starts_with("http://") || parsed.path.starts_with("https://") {
        url::Url::parse(&parsed.path)
            .map(|u| match u.query() {
                Some(q) => format!("{}?{}", u.path(), q),
                None => u.path().to_string(),
            })
            .unwrap_or_else(|_| parsed.path.clone())
    } else {
        parsed.path.clone()
    };

    if strip_accept_encoding {
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case("accept-encoding"));
        headers.push(("Accept-Encoding".to_string(), "identity".to_string()));
    }

    if state.stealth_mode_enabled.load(Ordering::Relaxed) {
        let cfg = state.stealth_config.read().clone();
        apply_stealth_headers(&mut headers, host, &cfg);
    }

    headers.retain(|(k, _)| {
        let lk = k.to_ascii_lowercase();
        lk != "proxy-connection" && lk != "connection"
    });
    headers.push(("Connection".to_string(), "close".to_string()));

    let mut out = format!("{} {} HTTP/1.{}\r\n", parsed.method, path, parsed.version);
    for (k, v) in headers {
        out.push_str(&format!("{}: {}\r\n", k, v));
    }
    out.push_str("\r\n");
    out
}

fn parse_request_head(raw: &[u8]) -> anyhow::Result<ParsedRequestHead> {
    let mut header_buf = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut header_buf);
    match req.parse(raw)? {
        httparse::Status::Complete(_) => {}
        httparse::Status::Partial => anyhow::bail!("Incomplete HTTP request head"),
    }
    Ok(ParsedRequestHead {
        method: req.method.unwrap_or("GET").to_string(),
        path: req.path.unwrap_or("/").to_string(),
        version: req.version.unwrap_or(1),
        headers: req
            .headers
            .iter()
            .map(|h| (h.name.to_string(), String::from_utf8_lossy(h.value).to_string()))
            .collect(),
    })
}

async fn read_http_head<R: AsyncRead + Unpin>(stream: &mut R) -> anyhow::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(2048);
    let mut byte = [0u8; 1];
    while buf.len() < 32 * 1024 {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            break;
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    Ok(buf)
}

fn split_host_port(authority: &str, default_port: u16) -> (String, u16) {
    if let Some((h, p)) = authority.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return (h.to_string(), port);
        }
    }
    (authority.to_string(), default_port)
}

fn is_third_party(host: &str, referer: Option<&str>) -> bool {
    let Some(ref_val) = referer else {
        return false;
    };
    let Ok(u) = url::Url::parse(ref_val) else {
        return false;
    };
    let Some(ref_host) = u.host_str() else {
        return false;
    };
    !ref_host.eq_ignore_ascii_case(host)
}

fn headers_to_map(headers: &[(String, String)]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (k, v) in headers {
        map.insert(k.clone(), v.clone());
    }
    map
}

fn infer_request_type(parsed: &ParsedRequestHead) -> &'static str {
    let p = parsed.path.to_ascii_lowercase();
    if p.ends_with(".js") || p.contains(".js?") {
        "script"
    } else if p.ends_with(".css") || p.contains(".css?") {
        "stylesheet"
    } else if p.ends_with(".png")
        || p.ends_with(".jpg")
        || p.ends_with(".jpeg")
        || p.ends_with(".gif")
        || p.ends_with(".webp")
    {
        "image"
    } else if let Some(accept) = parsed.header("accept") {
        if accept.contains("text/html") {
            "document"
        } else if accept.contains("image/") {
            "image"
        } else {
            "xmlhttprequest"
        }
    } else {
        "document"
    }
}

fn update_content_length(resp_head: &str, new_len: usize) -> String {
    let mut lines: Vec<String> = Vec::new();
    let mut replaced = false;
    for line in resp_head.split("\r\n") {
        if line.is_empty() {
            continue;
        }
        if line.to_ascii_lowercase().starts_with("content-length:") {
            lines.push(format!("Content-Length: {}", new_len));
            replaced = true;
        } else {
            lines.push(line.to_string());
        }
    }
    if !replaced {
        lines.push(format!("Content-Length: {}", new_len));
    }
    format!("{}\r\n\r\n", lines.join("\r\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stealth_strips_tracking_headers_and_adds_dnt_gpc() {
        let mut headers = vec![
            ("Host".to_string(), "example.com".to_string()),
            ("X-Client-Data".to_string(), "secret".to_string()),
            ("Referer".to_string(), "https://other.site/page".to_string()),
            ("Sec-CH-UA-Model".to_string(), "\"Pixel\"".to_string()),
            ("If-None-Match".to_string(), "etag-123".to_string()),
        ];

        let mut cfg = TrackingProtectionSettings::default();
        cfg.misc.mask_ip = true;
        cfg.misc.custom_ip = "203.0.113.42".to_string();

        apply_stealth_headers(&mut headers, "example.com", &cfg);

        assert!(!headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("x-client-data")));
        assert!(!headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("referer")));
        assert!(!headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("sec-ch-ua-model")));
        assert!(!headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("if-none-match")));
        assert!(headers.iter().any(|(k, v)| k == "DNT" && v == "1"));
        assert!(headers.iter().any(|(k, v)| k == "Sec-GPC" && v == "1"));
        assert!(headers.iter().any(|(k, v)| k == "X-Forwarded-For" && v == "203.0.113.42"));
    }

    #[test]
    fn injects_cosmetic_css_before_head_close() {
        let html = "<html><head><title>Hi</title></head><body>Ad</body></html>";
        let css = ".ad-banner { display: none !important; }";
        let out = inject_cosmetic_css(html, css);
        assert!(out.contains("<style data-adguard-rust>.ad-banner { display: none !important; }</style></head>"));
    }
}
