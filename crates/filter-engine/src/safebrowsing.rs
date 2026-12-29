//! Privacy-preserving Safe Browsing v2 SHA-256 hash-prefix lookup
//! with in-memory TTL caching and fail-open timeout.

use dashmap::DashMap;
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};

const SAFE_BROWSING_ENDPOINT: &str = "https://sb.adtidy.org/safebrowsing-lookup-hash.html";
const CLEAN_TTL: Duration = Duration::from_secs(60 * 60);
const THREAT_TTL: Duration = Duration::from_secs(24 * 60 * 60);
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);

pub struct SafeBrowsingLookup {
    cache: DashMap<String, (bool, Instant)>,
    client: reqwest::Client,
}

impl Default for SafeBrowsingLookup {
    fn default() -> Self {
        Self::new()
    }
}

impl SafeBrowsingLookup {
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .timeout(LOOKUP_TIMEOUT)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            cache: DashMap::new(),
            client,
        }
    }

    /// Returns `true` if `domain` is flagged as malicious/phishing by the cached or live lookup.
    pub async fn is_threat(&self, domain: &str) -> bool {
        let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if normalized.is_empty() {
            return false;
        }
        let full_hash = sha256_hex(&format!("{normalized}/"));
        if let Some(entry) = self.cache.get(&full_hash) {
            let (is_bad, expires) = *entry;
            if Instant::now() < expires {
                return is_bad;
            }
        }

        let prefix = &full_hash[..4];
        let url = format!("{SAFE_BROWSING_ENDPOINT}?prefixes={prefix}");
        let is_bad = match self.client.get(&url).send().await {
            Ok(resp) if resp.status().is_success() => {
                let body = resp.text().await.unwrap_or_default();
                parse_safebrowsing_response(&body, &full_hash)
            }
            Ok(resp) if resp.status().as_u16() == 204 => false,
            _ => return false, // Fail open on transient network/timeout errors without poisoning cache.
        };

        if self.cache.len() > 20_000 {
            self.cache.clear();
        }
        let ttl = if is_bad { THREAT_TTL } else { CLEAN_TTL };
        self.cache.insert(full_hash, (is_bad, Instant::now() + ttl));
        is_bad
    }
}

/// Computes lowercase hex-encoded SHA-256 digest of `input`.
pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Returns `true` if `full_hash` (case-insensitive) appears in the newline/whitespace-delimited API response.
pub fn parse_safebrowsing_response(body: &str, full_hash: &str) -> bool {
    let needle = full_hash.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return false;
    }
    body.lines()
        .map(|l| l.trim().to_ascii_lowercase())
        .any(|line| line == needle || line.ends_with(&needle))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_hex_matches_known_vector() {
        assert_eq!(
            sha256_hex("hello"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    #[test]
    fn parses_safebrowsing_hash_response() {
        let target = sha256_hex("bad.example/");
        let body = format!("malware:{}\n0000aaaa\n", target.to_ascii_uppercase());
        assert!(parse_safebrowsing_response(&body, &target));
        assert!(!parse_safebrowsing_response("0000aaaa\n1111bbbb\n", &target));
    }
}
