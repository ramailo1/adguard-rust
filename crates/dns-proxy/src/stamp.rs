//! Spec-compliant DNS Stamp (`sdns://`) decoder supporting:
//! - `0x01` DNSCrypt v2
//! - `0x02` DNS-over-HTTPS (DoH)
//! - `0x03` DNS-over-TLS (DoT)
//! - `0x04` DNS-over-QUIC (DoQ)

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsCryptStamp {
    pub addr: String,
    pub provider_pk: [u8; 32],
    pub provider_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedStamp {
    DnsCrypt(DnsCryptStamp),
    Doh(String),
    Dot { host: String, port: u16 },
    Doq { host: String, port: u16 },
}

fn read_lp_bytes<'a>(buf: &'a [u8], pos: &mut usize) -> anyhow::Result<&'a [u8]> {
    if *pos >= buf.len() {
        anyhow::bail!("Truncated DNS stamp length prefix");
    }
    let len = buf[*pos] as usize;
    *pos += 1;
    if *pos + len > buf.len() {
        anyhow::bail!("Truncated DNS stamp field");
    }
    let slice = &buf[*pos..*pos + len];
    *pos += len;
    Ok(slice)
}

fn read_lp_str(buf: &[u8], pos: &mut usize) -> anyhow::Result<String> {
    let bytes = read_lp_bytes(buf, pos)?;
    Ok(std::str::from_utf8(bytes)?.to_string())
}

fn skip_hashes(buf: &[u8], pos: &mut usize) -> anyhow::Result<()> {
    loop {
        if *pos >= buf.len() {
            anyhow::bail!("Truncated DNS stamp hashes");
        }
        let vlen = buf[*pos];
        *pos += 1;
        let len = (vlen & 0x7f) as usize;
        if *pos + len > buf.len() {
            anyhow::bail!("Truncated DNS stamp hash entry");
        }
        *pos += len;
        if (vlen & 0x80) == 0 {
            break;
        }
    }
    Ok(())
}

fn split_host_port(raw: &str, default_port: u16) -> (String, u16) {
    if let Some(rest) = raw.strip_prefix('[') {
        if let Some((ip6, tail)) = rest.split_once(']') {
            let port = tail
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(default_port);
            return (ip6.to_string(), port);
        }
    }
    if let Some((h, p)) = raw.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return (h.to_string(), port);
        }
    }
    (raw.to_string(), default_port)
}

/// Decodes a `sdns://...` stamp string into a typed `DecodedStamp`.
pub fn parse_sdns_stamp(raw: &str) -> anyhow::Result<DecodedStamp> {
    let encoded = raw
        .trim()
        .strip_prefix("sdns://")
        .ok_or_else(|| anyhow::anyhow!("DNS stamp must start with sdns://"))?;
    let bytes = URL_SAFE_NO_PAD.decode(encoded.trim_end_matches('='))?;
    if bytes.len() < 9 {
        anyhow::bail!("DNS stamp too short");
    }

    let proto = bytes[0];
    let mut pos = 9; // 1 byte proto + 8 bytes properties

    match proto {
        0x01 => {
            let addr = read_lp_str(&bytes, &mut pos)?;
            let pk_bytes = read_lp_bytes(&bytes, &mut pos)?;
            if pk_bytes.len() != 32 {
                anyhow::bail!("DNSCrypt stamp public key must be 32 bytes");
            }
            let mut provider_pk = [0u8; 32];
            provider_pk.copy_from_slice(pk_bytes);
            let provider_name = read_lp_str(&bytes, &mut pos)?;
            Ok(DecodedStamp::DnsCrypt(DnsCryptStamp {
                addr,
                provider_pk,
                provider_name,
            }))
        }
        0x02 => {
            let _addr = read_lp_str(&bytes, &mut pos)?;
            skip_hashes(&bytes, &mut pos)?;
            let host_port = read_lp_str(&bytes, &mut pos)?;
            let path = read_lp_str(&bytes, &mut pos)?;
            let clean_path = if path.starts_with('/') {
                path
            } else {
                format!("/{path}")
            };
            Ok(DecodedStamp::Doh(format!("https://{host_port}{clean_path}")))
        }
        0x03 => {
            let _addr = read_lp_str(&bytes, &mut pos)?;
            skip_hashes(&bytes, &mut pos)?;
            let host_port = read_lp_str(&bytes, &mut pos)?;
            let (host, port) = split_host_port(&host_port, 853);
            Ok(DecodedStamp::Dot { host, port })
        }
        0x04 => {
            let _addr = read_lp_str(&bytes, &mut pos)?;
            skip_hashes(&bytes, &mut pos)?;
            let host_port = read_lp_str(&bytes, &mut pos)?;
            let (host, port) = split_host_port(&host_port, 853);
            Ok(DecodedStamp::Doq { host, port })
        }
        other => anyhow::bail!("Unsupported DNS stamp protocol byte: 0x{other:02x}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_lp(s: &[u8]) -> Vec<u8> {
        let mut out = vec![s.len() as u8];
        out.extend_from_slice(s);
        out
    }

    #[test]
    fn decodes_dnscrypt_stamp() {
        let mut raw = vec![0x01];
        raw.extend_from_slice(&0u64.to_le_bytes());
        raw.extend(encode_lp(b"94.140.14.14:5443"));
        raw.extend(encode_lp(&[0xab; 32]));
        raw.extend(encode_lp(b"2.dnscrypt.default.ns1.adguard.com"));
        let stamp = format!("sdns://{}", URL_SAFE_NO_PAD.encode(raw));

        let decoded = parse_sdns_stamp(&stamp).unwrap();
        assert_eq!(
            decoded,
            DecodedStamp::DnsCrypt(DnsCryptStamp {
                addr: "94.140.14.14:5443".to_string(),
                provider_pk: [0xab; 32],
                provider_name: "2.dnscrypt.default.ns1.adguard.com".to_string(),
            })
        );
    }

    #[test]
    fn decodes_doh_dot_doq_stamps() {
        // DoH
        let mut doh = vec![0x02];
        doh.extend_from_slice(&0u64.to_le_bytes());
        doh.extend(encode_lp(b"94.140.14.14"));
        doh.push(0); // empty hash list
        doh.extend(encode_lp(b"dns.adguard-dns.com"));
        doh.extend(encode_lp(b"/dns-query"));
        assert_eq!(
            parse_sdns_stamp(&format!("sdns://{}", URL_SAFE_NO_PAD.encode(doh))).unwrap(),
            DecodedStamp::Doh("https://dns.adguard-dns.com/dns-query".to_string())
        );

        // DoT
        let mut dot = vec![0x03];
        dot.extend_from_slice(&0u64.to_le_bytes());
        dot.extend(encode_lp(b"94.140.14.14"));
        dot.push(0);
        dot.extend(encode_lp(b"dns.adguard-dns.com"));
        assert_eq!(
            parse_sdns_stamp(&format!("sdns://{}", URL_SAFE_NO_PAD.encode(dot))).unwrap(),
            DecodedStamp::Dot {
                host: "dns.adguard-dns.com".to_string(),
                port: 853,
            }
        );

        // DoQ
        let mut doq = vec![0x04];
        doq.extend_from_slice(&0u64.to_le_bytes());
        doq.extend(encode_lp(b"94.140.14.14"));
        doq.push(0);
        doq.extend(encode_lp(b"dns.adguard-dns.com:853"));
        assert_eq!(
            parse_sdns_stamp(&format!("sdns://{}", URL_SAFE_NO_PAD.encode(doq))).unwrap(),
            DecodedStamp::Doq {
                host: "dns.adguard-dns.com".to_string(),
                port: 853,
            }
        );
    }
}
