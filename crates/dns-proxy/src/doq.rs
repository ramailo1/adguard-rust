//! Native RFC 9250 DNS-over-QUIC (DoQ) client using `quinn` + `rustls` (`aws_lc_rs`).

use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, Endpoint};
use std::net::SocketAddr;
use std::sync::Arc;

/// Sends a single DNS wire query over a native QUIC connection (ALPN `doq`).
pub async fn forward_doq(host: &str, port: u16, wire_query: &[u8]) -> anyhow::Result<Vec<u8>> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let mut tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    tls_cfg.alpn_protocols = vec![b"doq".to_vec()];

    let quic_cfg = QuicClientConfig::try_from(tls_cfg)?;
    let client_cfg = ClientConfig::new(Arc::new(quic_cfg));

    let addr: SocketAddr = tokio::net::lookup_host((host, port))
        .await?
        .next()
        .ok_or_else(|| anyhow::anyhow!("DoQ DNS lookup failed for {host}:{port}"))?;

    let bind_addr: SocketAddr = if addr.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };

    let mut endpoint = Endpoint::client(bind_addr)?;
    endpoint.set_default_client_config(client_cfg);

    let conn = endpoint.connect(addr, host)?.await?;
    let (mut send, mut recv) = conn.open_bi().await?;

    // RFC 9250 Section 4.2: 2-byte big-endian length prefix; Message ID should be 0 on wire.
    let mut query = wire_query.to_vec();
    if query.len() >= 2 {
        query[0] = 0;
        query[1] = 0;
    }
    let len_prefix = (query.len() as u16).to_be_bytes();
    send.write_all(&len_prefix).await?;
    send.write_all(&query).await?;
    send.finish()?;

    let mut resp_len_buf = [0u8; 2];
    recv.read_exact(&mut resp_len_buf).await?;
    let resp_len = u16::from_be_bytes(resp_len_buf) as usize;
    let mut resp = vec![0u8; resp_len];
    recv.read_exact(&mut resp).await?;

    // Restore caller's original DNS transaction ID so UDP clients accept the reply.
    if resp.len() >= 2 && wire_query.len() >= 2 {
        resp[0] = wire_query[0];
        resp[1] = wire_query[1];
    }

    conn.close(0u32.into(), b"done");
    endpoint.wait_idle().await;
    Ok(resp)
}
