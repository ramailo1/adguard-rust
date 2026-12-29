use anyhow::Context;
use dashmap::DashMap;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use time::{Duration, OffsetDateTime};

pub const CA_COMMON_NAME: &str = "AdGuard Rust Local CA";

/// Manages the local Root CA and caches dynamically minted per-host TLS `ServerConfig`s.
pub struct CertificateAuthority {
    ca_cert: Certificate,
    ca_key: KeyPair,
    ca_cert_der: CertificateDer<'static>,
    pub ca_cert_path: PathBuf,
    pub ca_key_path: PathBuf,
    leaf_cache: DashMap<String, Arc<ServerConfig>>,
}

impl CertificateAuthority {
    /// Returns the shared post-quantum-capable `aws-lc-rs` crypto provider for `rustls`.
    pub fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
        Arc::new(rustls::crypto::aws_lc_rs::default_provider())
    }

    /// Installs the `aws-lc-rs` crypto provider for `rustls` safely (idempotent).
    pub fn ensure_crypto_provider() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }

    /// Loads an existing CA from `dir`, or generates and persists a new 10-year Root CA.
    pub fn load_or_create(dir: &Path) -> anyhow::Result<Self> {
        Self::ensure_crypto_provider();
        fs::create_dir_all(dir)
            .with_context(|| format!("Failed to create CA directory {:?}", dir))?;

        let ca_cert_path = dir.join("ca.crt");
        let ca_key_path = dir.join("ca.key");

        let (ca_cert, ca_key) = if ca_cert_path.exists() && ca_key_path.exists() {
            let cert_pem = fs::read_to_string(&ca_cert_path)?;
            let key_pem = fs::read_to_string(&ca_key_path)?;
            let key = KeyPair::from_pem(&key_pem)?;
            let params = CertificateParams::from_ca_cert_pem(&cert_pem)?;
            let cert = params.self_signed(&key)?;
            (cert, key)
        } else {
            let (cert, key) = generate_root_ca()?;
            fs::write(&ca_cert_path, cert.pem())?;
            fs::write(&ca_key_path, key.serialize_pem())?;
            (cert, key)
        };

        let ca_cert_der = ca_cert.der().clone();

        Ok(Self {
            ca_cert,
            ca_key,
            ca_cert_der,
            ca_cert_path,
            ca_key_path,
            leaf_cache: DashMap::new(),
        })
    }

    /// Creates an ephemeral in-memory Root CA (useful for tests).
    pub fn ephemeral() -> anyhow::Result<Self> {
        Self::ensure_crypto_provider();
        let (ca_cert, ca_key) = generate_root_ca()?;
        let ca_cert_der = ca_cert.der().clone();
        Ok(Self {
            ca_cert,
            ca_key,
            ca_cert_der,
            ca_cert_path: PathBuf::new(),
            ca_key_path: PathBuf::new(),
            leaf_cache: DashMap::new(),
        })
    }

    /// Returns a cached (or freshly minted) `rustls::ServerConfig` signed by the local Root CA.
    pub fn server_config_for_host(&self, host: &str) -> anyhow::Result<Arc<ServerConfig>> {
        let key = host.trim().to_ascii_lowercase();
        if let Some(existing) = self.leaf_cache.get(&key) {
            return Ok(existing.clone());
        }

        let (leaf_der, leaf_key_der) = self.mint_leaf_cert(&key)?;
        let config = ServerConfig::builder_with_provider(Self::crypto_provider())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(vec![leaf_der, self.ca_cert_der.clone()], leaf_key_der)?;

        let arc = Arc::new(config);
        // Bound cache size simply to avoid unbounded growth.
        if self.leaf_cache.len() > 2048 {
            self.leaf_cache.clear();
        }
        self.leaf_cache.insert(key, arc.clone());
        Ok(arc)
    }

    fn mint_leaf_cert(
        &self,
        host: &str,
    ) -> anyhow::Result<(CertificateDer<'static>, PrivateKeyDer<'static>)> {
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, host);
        params.distinguished_name = dn;
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::days(1);
        params.not_after = now + Duration::days(397);

        if let Ok(ip) = host.parse::<IpAddr>() {
            params.subject_alt_names = vec![SanType::IpAddress(ip)];
        } else {
            params.subject_alt_names = vec![SanType::DnsName(host.to_string().try_into()?)];
        }

        let leaf_key = KeyPair::generate()?;
        let leaf_cert = params.signed_by(&leaf_key, &self.ca_cert, &self.ca_key)?;
        Ok((
            leaf_cert.der().clone(),
            PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
        ))
    }
}

fn generate_root_ca() -> anyhow::Result<(Certificate, KeyPair)> {
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, CA_COMMON_NAME);
    dn.push(DnType::OrganizationName, "AdGuard Rust");
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];

    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::days(1);
    params.not_after = now + Duration::days(3650);

    let key = KeyPair::generate()?;
    let cert = params.self_signed(&key)?;
    Ok((cert, key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_ca_and_mints_leaf_cert() {
        let ca = CertificateAuthority::ephemeral().unwrap();
        let cfg1 = ca.server_config_for_host("example.com").unwrap();
        let cfg2 = ca.server_config_for_host("EXAMPLE.COM").unwrap();
        assert!(Arc::ptr_eq(&cfg1, &cfg2), "Leaf config should be cached");

        let ip_cfg = ca.server_config_for_host("127.0.0.1").unwrap();
        assert!(!Arc::ptr_eq(&cfg1, &ip_cfg));
    }
}
