//! Native DNSCrypt v2 client over UDP using `ed25519-dalek` certificate verification
//! and `crypto_box::SalsaBox` (X25519 + XSalsa20-Poly1305) query encryption.

use crate::stamp::DnsCryptStamp;
use crypto_box::aead::{Aead, Nonce};
use crypto_box::{PublicKey, SalsaBox, SecretKey};
use dashmap::DashMap;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RData, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use rand::RngCore;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;

const CERT_MAGIC: &[u8; 4] = b"DNSC";
const RESPONSE_MAGIC: &[u8; 8] = b"r6fnvWJ8";
const CERT_TTL: Duration = Duration::from_secs(3600);

#[derive(Debug, Clone)]
struct VerifiedCert {
    resolver_pk: [u8; 32],
    client_magic: [u8; 8],
    expires_at: Instant,
}

fn cert_cache() -> &'static DashMap<String, VerifiedCert> {
    static CACHE: OnceLock<DashMap<String, VerifiedCert>> = OnceLock::new();
    CACHE.get_or_init(DashMap::new)
}

fn parse_stamp_addr(addr: &str) -> anyhow::Result<SocketAddr> {
    if let Ok(sock) = addr.parse::<SocketAddr>() {
        return Ok(sock);
    }
    if let Ok(ip) = addr.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, 443));
    }
    anyhow::bail!("Invalid DNSCrypt server address: {addr}")
}

fn verify_and_extract_cert(raw_cert: &[u8], provider_pk: &[u8; 32]) -> anyhow::Result<VerifiedCert> {
    // DNSCrypt v2 TXT certificate layout is 124 bytes.
    if raw_cert.len() < 124 || &raw_cert[0..4] != CERT_MAGIC {
        anyhow::bail!("Invalid DNSCrypt certificate magic or length");
    }
    // es-version 0x00 0x01 = X25519-XSalsa20Poly1305
    if raw_cert[4] != 0x00 || raw_cert[5] != 0x01 {
        anyhow::bail!("Unsupported DNSCrypt es-version");
    }
    let sig_bytes: [u8; 64] = raw_cert[8..72].try_into()?;
    let signed_payload = &raw_cert[72..124];

    let verifying_key = VerifyingKey::from_bytes(provider_pk)?;
    let signature = Signature::from_bytes(&sig_bytes);
    verifying_key
        .verify(signed_payload, &signature)
        .map_err(|_| anyhow::anyhow!("DNSCrypt certificate signature verification failed"))?;

    let resolver_pk: [u8; 32] = raw_cert[72..104].try_into()?;
    let client_magic: [u8; 8] = raw_cert[104..112].try_into()?;
    let ts_start = u32::from_be_bytes(raw_cert[116..120].try_into()?);
    let ts_end = u32::from_be_bytes(raw_cert[120..124].try_into()?);
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32;
    if now_secs < ts_start || now_secs > ts_end {
        anyhow::bail!("DNSCrypt certificate expired or not yet valid");
    }

    Ok(VerifiedCert {
        resolver_pk,
        client_magic,
        expires_at: Instant::now() + CERT_TTL,
    })
}

fn pad_query(wire_query: &[u8]) -> Vec<u8> {
    let min_len = wire_query.len() + 1;
    let padded_len = ((min_len + 63) / 64) * 64;
    let target = padded_len.max(256);
    let mut out = Vec::with_capacity(target);
    out.extend_from_slice(wire_query);
    out.push(0x80);
    out.resize(target, 0x00);
    out
}

fn unpad(data: &[u8]) -> Option<&[u8]> {
    let pos = data.iter().rposition(|&b| b != 0)?;
    if data[pos] == 0x80 {
        Some(&data[..pos])
    } else {
        None
    }
}

async fn fetch_cert(stamp: &DnsCryptStamp, server_addr: SocketAddr) -> anyhow::Result<VerifiedCert> {
    let cache_key = format!("{}|{}", stamp.addr, stamp.provider_name);
    if let Some(entry) = cert_cache().get(&cache_key) {
        if Instant::now() < entry.expires_at {
            return Ok(entry.clone());
        }
    }

    let mut msg = Message::new();
    msg.set_id(rand::random());
    msg.set_message_type(MessageType::Query);
    msg.set_op_code(OpCode::Query);
    msg.set_recursion_desired(true);
    let qname = if stamp.provider_name.ends_with('.') {
        stamp.provider_name.clone()
    } else {
        format!("{}.", stamp.provider_name)
    };
    msg.add_query(Query::query(Name::from_str(&qname)?, RecordType::TXT));
    let raw_query = msg.to_bytes()?;

    let bind_addr: SocketAddr = if server_addr.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        "[::]:0".parse().unwrap()
    };
    let sock = UdpSocket::bind(bind_addr).await?;
    sock.send_to(&raw_query, server_addr).await?;

    let mut buf = vec![0u8; 4096];
    let (n, _) = sock.recv_from(&mut buf).await?;
    let resp = Message::from_bytes(&buf[..n])?;

    for ans in resp.answers() {
        if let Some(RData::TXT(txt)) = ans.data() {
            let mut cert_bytes = Vec::new();
            for part in txt.txt_data() {
                cert_bytes.extend_from_slice(part);
            }
            if let Ok(cert) = verify_and_extract_cert(&cert_bytes, &stamp.provider_pk) {
                cert_cache().insert(cache_key, cert.clone());
                return Ok(cert);
            }
        }
    }

    anyhow::bail!("No valid DNSCrypt v2 certificate returned by {}", stamp.provider_name)
}

/// Sends a DNS wire query encrypted with DNSCrypt v2 over UDP.
pub async fn forward_dnscrypt(stamp: &DnsCryptStamp, wire_query: &[u8]) -> anyhow::Result<Vec<u8>> {
    let server_addr = parse_stamp_addr(&stamp.addr)?;
    let cert = fetch_cert(stamp, server_addr).await?;

    let mut rng = rand::rngs::OsRng;
    let client_sk = SecretKey::generate(&mut rng);
    let client_pk = client_sk.public_key();
    let server_pk = PublicKey::from(cert.resolver_pk);
    let salsa_box = SalsaBox::new(&server_pk, &client_sk);

    let mut client_nonce = [0u8; 12];
    rng.fill_bytes(&mut client_nonce);
    let mut full_nonce = [0u8; 24];
    full_nonce[..12].copy_from_slice(&client_nonce);

    let padded = pad_query(wire_query);
    let ciphertext = salsa_box
        .encrypt(Nonce::<SalsaBox>::from_slice(&full_nonce), padded.as_slice())
        .map_err(|_| anyhow::anyhow!("DNSCrypt query encryption failed"))?;

    let mut packet = Vec::with_capacity(8 + 32 + 12 + ciphertext.len());
    packet.extend_from_slice(&cert.client_magic);
    packet.extend_from_slice(client_pk.as_bytes());
    packet.extend_from_slice(&client_nonce);
    packet.extend_from_slice(&ciphertext);

    let bind_addr: SocketAddr = if server_addr.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        "[::]:0".parse().unwrap()
    };
    let sock = UdpSocket::bind(bind_addr).await?;
    sock.send_to(&packet, server_addr).await?;

    let mut buf = vec![0u8; 4096];
    let (n, _) = sock.recv_from(&mut buf).await?;
    let resp = &buf[..n];
    if resp.len() < 8 + 24 + 16 || &resp[..8] != RESPONSE_MAGIC {
        anyhow::bail!("Invalid DNSCrypt response header");
    }
    if &resp[8..20] != &client_nonce {
        anyhow::bail!("DNSCrypt response nonce mismatch");
    }
    let resp_nonce: [u8; 24] = resp[8..32].try_into()?;
    let plaintext = salsa_box
        .decrypt(Nonce::<SalsaBox>::from_slice(&resp_nonce), &resp[32..])
        .map_err(|_| anyhow::anyhow!("DNSCrypt response decryption failed"))?;

    let unpadded = unpad(&plaintext).ok_or_else(|| anyhow::anyhow!("Invalid DNSCrypt padding"))?;
    Ok(unpadded.to_vec())
}
