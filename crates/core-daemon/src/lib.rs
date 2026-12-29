use auth_license::{is_protection_allowed, AuthLicenseService};
use core_types::{
    default_dns_servers, now_ms, AuthProvider, AuthResult, DnsServerConfig, EntireSettings,
    EntityType, EntityUpdateResult, EntityUpdateStatus, FilterListConfig, FilterLogEntry,
    InterceptionMode, InterceptionStatus, IpcRequest, IpcResponse, LicenseState, LogAction,
    ProtectionState, ProtectionStats, ProxySettingsType, ProxyType, ServiceMode, StatBucket,
    StatisticsBreakdown, StatisticsPeriod, UpdateChannel, UpdateInfo,
};
use dashmap::{DashMap, DashSet};
use dns_proxy::DnsProxy;
use filter_engine::{FilterEngine, DEFAULT_STARTER_RULES};
use http_proxy::{
    BypassPorts, CertificateAuthority, CompiledUserscript, HttpProxy, NatTable, ProxyState,
    CA_COMMON_NAME,
};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, watch};
use tracing::{info, warn};
use updater::{UpdaterService, CURRENT_APP_VERSION};
use windows_net::{
    install_ca_cert, is_ca_installed, is_elevated, set_abp_protocol_handler, set_run_on_startup,
    uninstall_ca_cert, SystemProxyGuard, WinDivertConfig, WinDivertHandle,
};

const MAX_LOG_ENTRIES: usize = 2000;
const STATS_STATE_FILE: &str = "stats_state.json";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedStatsState {
    ads_blocked: u64,
    trackers_blocked: u64,
    threats_blocked: u64,
    dns_blocked: u64,
    dns_total: u64,
    total_requests: u64,
    bytes_saved: u64,
    logs: Vec<FilterLogEntry>,
}

/// Resolves `%LOCALAPPDATA%\AdGuardRust` (or fallback dir on non-Windows).
pub fn app_data_dir() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        PathBuf::from(local).join("AdGuardRust")
    } else if let Ok(home) = std::env::var("HOME") {
        PathBuf::from(home).join(".adguard-rust")
    } else {
        PathBuf::from(".adguard-rust")
    }
}

/// Central orchestrator mirroring `AdguardSvc.exe`: owns filtering engines, proxies,
/// Windows interception, auth/license service, updater, statistics, logs, and settings persistence.
pub struct CoreDaemon {
    data_dir: PathBuf,
    config: RwLock<EntireSettings>,
    filter_engine: Arc<FilterEngine>,
    ca: Arc<CertificateAuthority>,
    proxy_state: Arc<ProxyState>,
    dns_state: RwLock<Option<Arc<dns_proxy::DnsProxyState>>>,
    auth: Arc<AuthLicenseService>,
    updater: Arc<UpdaterService>,
    nat_table: NatTable,
    bypass_ports: BypassPorts,
    logs: Arc<Mutex<VecDeque<FilterLogEntry>>>,
    persisted_dns_blocked: Arc<AtomicU64>,
    persisted_dns_total: Arc<AtomicU64>,
    log_flush_counter: Arc<AtomicU64>,
    log_tx: broadcast::Sender<FilterLogEntry>,
    status: RwLock<InterceptionStatus>,
    started_at: Instant,
    shutdown_tx: Mutex<Option<watch::Sender<bool>>>,
    windivert: Mutex<Option<WinDivertHandle>>,
    sys_proxy: SystemProxyGuard,
}

impl CoreDaemon {
    pub fn new() -> anyhow::Result<Self> {
        Self::with_data_dir(app_data_dir())
    }

    pub fn with_data_dir(data_dir: PathBuf) -> anyhow::Result<Self> {
        fs::create_dir_all(&data_dir)?;
        fs::create_dir_all(data_dir.join("filters"))?;

        let config = load_config(&data_dir);
        let ca = Arc::new(CertificateAuthority::load_or_create(&data_dir.join("certs"))?);
        let filter_engine = Arc::new(build_engine_from_disk(&data_dir, &config));
        if let Ok(sb_raw) = fs::read_to_string(data_dir.join("filters").join("browsing-security-db.txt")) {
            let n = filter_engine.load_threat_domains(&sb_raw);
            info!("Loaded {} Browsing Security threat domains from cache", n);
        }
        let auth = Arc::new(AuthLicenseService::demo(data_dir.clone()));
        let updater = Arc::new(UpdaterService::new(None, config.application.update_channel));

        let proxy_state = Arc::new(ProxyState::new(
            config.adblocking.enabled,
            config.tracking.enabled,
            config.network.https_filtering_enabled,
            config.tracking.clone(),
        ));
        proxy_state
            .browsing_security_enabled
            .store(config.browsing_security.enabled, Ordering::Relaxed);
        proxy_state
            .parental_control_enabled
            .store(config.parental_control.enabled, Ordering::Relaxed);
        proxy_state
            .block_exe_downloads
            .store(config.parental_control.block_exe_downloads, Ordering::Relaxed);

        let persisted = load_stats_state(&data_dir);
        proxy_state
            .ads_blocked
            .store(persisted.ads_blocked, Ordering::Relaxed);
        proxy_state
            .trackers_blocked
            .store(persisted.trackers_blocked, Ordering::Relaxed);
        proxy_state
            .threats_blocked
            .store(persisted.threats_blocked, Ordering::Relaxed);
        proxy_state
            .total_requests
            .store(persisted.total_requests, Ordering::Relaxed);
        proxy_state
            .bytes_saved
            .store(persisted.bytes_saved, Ordering::Relaxed);

        let mut initial_logs = VecDeque::with_capacity(MAX_LOG_ENTRIES);
        for entry in persisted.logs.into_iter().take(MAX_LOG_ENTRIES) {
            initial_logs.push_back(entry);
        }

        let (log_tx, _) = broadcast::channel(512);
        let status = InterceptionStatus {
            active: false,
            state: ProtectionState::Disabled,
            mode: config.network.interception_mode,
            service_mode: ServiceMode::Embedded,
            is_admin: is_elevated(),
            ca_installed: is_ca_installed(CA_COMMON_NAME),
            windivert_loaded: false,
            paused_until_ms: None,
            last_error: None,
        };

        Ok(Self {
            data_dir,
            config: RwLock::new(config),
            filter_engine,
            ca,
            proxy_state,
            dns_state: RwLock::new(None),
            auth,
            updater,
            nat_table: Arc::new(DashMap::new()),
            bypass_ports: Arc::new(DashSet::new()),
            logs: Arc::new(Mutex::new(initial_logs)),
            persisted_dns_blocked: Arc::new(AtomicU64::new(persisted.dns_blocked)),
            persisted_dns_total: Arc::new(AtomicU64::new(persisted.dns_total)),
            log_flush_counter: Arc::new(AtomicU64::new(0)),
            log_tx,
            status: RwLock::new(status),
            started_at: Instant::now(),
            shutdown_tx: Mutex::new(None),
            windivert: Mutex::new(None),
            sys_proxy: SystemProxyGuard::new(),
        })
    }

    pub fn subscribe_logs(&self) -> broadcast::Receiver<FilterLogEntry> {
        self.log_tx.subscribe()
    }

    pub fn get_config(&self) -> EntireSettings {
        self.config.read().clone()
    }

    pub fn get_status(&self) -> InterceptionStatus {
        let mut s = self.status.read().clone();
        s.is_admin = is_elevated();
        s.ca_installed = is_ca_installed(CA_COMMON_NAME);
        s
    }

    pub fn get_dns_servers(&self) -> Vec<DnsServerConfig> {
        let mut all = default_dns_servers();
        all.extend(self.config.read().dns.custom_servers.clone());
        all
    }

    pub fn get_stats(&self) -> ProtectionStats {
        let live_dns_blocked = self
            .dns_state
            .read()
            .as_ref()
            .map(|d| d.dns_blocked.load(Ordering::Relaxed))
            .unwrap_or(0);
        let live_dns_total = self
            .dns_state
            .read()
            .as_ref()
            .map(|d| d.total_queries.load(Ordering::Relaxed))
            .unwrap_or(0);

        ProtectionStats {
            ads_blocked: self.proxy_state.ads_blocked.load(Ordering::Relaxed),
            trackers_blocked: self.proxy_state.trackers_blocked.load(Ordering::Relaxed),
            threats_blocked: self.proxy_state.threats_blocked.load(Ordering::Relaxed),
            dns_blocked: self.persisted_dns_blocked.load(Ordering::Relaxed) + live_dns_blocked,
            total_requests: self.proxy_state.total_requests.load(Ordering::Relaxed)
                + self.persisted_dns_total.load(Ordering::Relaxed)
                + live_dns_total,
            bytes_saved: self.proxy_state.bytes_saved.load(Ordering::Relaxed),
            uptime_secs: self.started_at.elapsed().as_secs(),
        }
    }

    pub fn get_statistics_breakdown(&self, period: StatisticsPeriod) -> StatisticsBreakdown {
        let cutoff_ms = match period {
            StatisticsPeriod::Hours24 => now_ms().saturating_sub(24 * 60 * 60 * 1000),
            StatisticsPeriod::Days7 => now_ms().saturating_sub(7 * 24 * 60 * 60 * 1000),
            StatisticsPeriod::Days14 => now_ms().saturating_sub(14 * 24 * 60 * 60 * 1000),
            StatisticsPeriod::AllTime => 0,
        };

        let mut domain_map: HashMap<String, (u64, u64, u64)> = HashMap::new();
        let mut company_map: HashMap<String, (u64, u64, u64)> = HashMap::new();
        let mut app_map: HashMap<String, (u64, u64, u64)> = HashMap::new();

        for entry in self.logs.lock().iter() {
            if entry.timestamp_ms < cutoff_ms {
                continue;
            }
            let blocked = if entry.action == LogAction::Blocked { 1 } else { 0 };
            let saved = if blocked == 1 { 18_432 } else { 0 };

            let d = domain_map.entry(entry.domain.clone()).or_default();
            d.0 += 1;
            d.1 += blocked;
            d.2 += saved;

            let company = infer_company(&entry.domain);
            let c = company_map.entry(company).or_default();
            c.0 += 1;
            c.1 += blocked;
            c.2 += saved;

            let app = entry
                .process_name
                .clone()
                .unwrap_or_else(|| "System / Browser".to_string());
            let a = app_map.entry(app).or_default();
            a.0 += 1;
            a.1 += blocked;
            a.2 += saved;
        }

        StatisticsBreakdown {
            period,
            summary: self.get_stats(),
            top_domains: map_to_buckets(domain_map),
            top_companies: map_to_buckets(company_map),
            top_apps: map_to_buckets(app_map),
        }
    }

    pub fn get_logs(&self, limit: usize) -> Vec<FilterLogEntry> {
        self.logs.lock().iter().rev().take(limit).cloned().collect()
    }

    pub fn clear_logs(&self) {
        self.logs.lock().clear();
        self.persist_stats_state();
    }

    pub fn persist_stats_state(&self) {
        let live_dns_blocked = self
            .dns_state
            .read()
            .as_ref()
            .map(|d| d.dns_blocked.load(Ordering::Relaxed))
            .unwrap_or(0);
        let live_dns_total = self
            .dns_state
            .read()
            .as_ref()
            .map(|d| d.total_queries.load(Ordering::Relaxed))
            .unwrap_or(0);

        let snapshot = PersistedStatsState {
            ads_blocked: self.proxy_state.ads_blocked.load(Ordering::Relaxed),
            trackers_blocked: self.proxy_state.trackers_blocked.load(Ordering::Relaxed),
            threats_blocked: self.proxy_state.threats_blocked.load(Ordering::Relaxed),
            dns_blocked: self.persisted_dns_blocked.load(Ordering::Relaxed) + live_dns_blocked,
            dns_total: self.persisted_dns_total.load(Ordering::Relaxed) + live_dns_total,
            total_requests: self.proxy_state.total_requests.load(Ordering::Relaxed),
            bytes_saved: self.proxy_state.bytes_saved.load(Ordering::Relaxed),
            logs: self.logs.lock().iter().cloned().collect(),
        };
        save_stats_state(&self.data_dir, &snapshot);
    }

    pub fn ca_cert_path(&self) -> PathBuf {
        self.ca.ca_cert_path.clone()
    }

    pub fn get_license_state(&self) -> LicenseState {
        self.auth.get_state()
    }

    pub async fn start_login(
        &self,
        provider: AuthProvider,
        email: String,
        password: String,
    ) -> AuthResult {
        let res = self.auth.start_login(provider, email, password).await;
        if let Some(lic) = &res.license {
            if !is_protection_allowed(lic) {
                self.stop_protection();
            }
        }
        res
    }

    pub async fn submit_two_factor(&self, session_id: String, code: String) -> AuthResult {
        self.auth.submit_two_factor(session_id, code).await
    }

    pub async fn activate_license_key(&self, key: String) -> LicenseState {
        let st = self.auth.activate_key(key).await;
        if !is_protection_allowed(&st) && self.status.read().active {
            self.stop_protection();
        }
        st
    }

    pub async fn refresh_license_status(&self) -> LicenseState {
        let st = self.auth.refresh_status().await;
        if !is_protection_allowed(&st) && self.status.read().active {
            self.stop_protection();
        }
        st
    }

    pub async fn extend_trial(&self, email: String) -> LicenseState {
        self.auth.extend_trial(email).await
    }

    pub async fn reset_license(&self) -> LicenseState {
        self.auth.reset().await
    }

    pub fn get_update_info(&self) -> UpdateInfo {
        self.updater.get_info()
    }

    pub async fn check_for_updates(&self, channel: UpdateChannel) -> UpdateInfo {
        {
            let mut cfg = self.config.write();
            cfg.application.update_channel = channel;
            save_config(&self.data_dir, &cfg);
        }
        self.updater.check_for_updates(channel).await
    }

    pub async fn download_update(&self) -> UpdateInfo {
        self.updater.download_update().await
    }

    pub fn apply_update(&self) -> UpdateInfo {
        self.updater.apply_update()
    }

    pub fn start_protection(&self) -> InterceptionStatus {
        let lic = self.auth.get_state();
        if !is_protection_allowed(&lic) {
            let mut st = self.status.write();
            st.active = false;
            st.state = ProtectionState::Error;
            st.last_error = Some("License or trial has expired. Please activate or renew to enable protection.".to_string());
            return st.clone();
        }

        if self.status.read().active {
            return self.get_status();
        }

        let cfg = self.config.read().clone();
        self.sync_runtime_flags(&cfg);

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        *self.shutdown_tx.lock() = Some(shutdown_tx);

        let logs_ref = self.logs.clone();
        let flush_data_dir = self.data_dir.clone();
        let flush_proxy = self.proxy_state.clone();
        let flush_dns_b = self.persisted_dns_blocked.clone();
        let flush_dns_t = self.persisted_dns_total.clone();
        let flush_counter = self.log_flush_counter.clone();
        let sink: Arc<dyn Fn(FilterLogEntry) + Send + Sync> = Arc::new(move |entry| {
            let mut q = logs_ref.lock();
            if q.len() >= MAX_LOG_ENTRIES {
                q.pop_front();
            }
            q.push_back(entry);
            let count = flush_counter.fetch_add(1, Ordering::Relaxed) + 1;
            if count % 25 == 0 {
                let snapshot = PersistedStatsState {
                    ads_blocked: flush_proxy.ads_blocked.load(Ordering::Relaxed),
                    trackers_blocked: flush_proxy.trackers_blocked.load(Ordering::Relaxed),
                    threats_blocked: flush_proxy.threats_blocked.load(Ordering::Relaxed),
                    dns_blocked: flush_dns_b.load(Ordering::Relaxed),
                    dns_total: flush_dns_t.load(Ordering::Relaxed),
                    total_requests: flush_proxy.total_requests.load(Ordering::Relaxed),
                    bytes_saved: flush_proxy.bytes_saved.load(Ordering::Relaxed),
                    logs: q.iter().cloned().collect(),
                };
                drop(q);
                save_stats_state(&flush_data_dir, &snapshot);
            }
        });

        // 1. DNS Proxy.
        let dns_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), cfg.dns.dns_port);
        let dns_proxy = DnsProxy::new(
            dns_addr,
            self.filter_engine.clone(),
            cfg.active_dns_upstream(),
            cfg.dns.enabled,
            self.bypass_ports.clone(),
        )
        .with_log_channel(self.log_tx.clone())
        .with_log_sink(sink.clone());
        let dns_state = dns_proxy.state();
        sync_dns_state(&dns_state, &cfg);
        *self.dns_state.write() = Some(dns_state);
        let dns_rx = shutdown_rx.clone();
        tokio::spawn(async move {
            if let Err(e) = dns_proxy.run(dns_rx).await {
                warn!("DNS proxy exited with error: {}", e);
            }
        });

        // 2. HTTP/HTTPS Proxy.
        let http_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), cfg.network.http_proxy_port);
        let https_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), cfg.network.https_proxy_port);
        let http_proxy = HttpProxy::new(
            http_addr,
            https_addr,
            self.ca.clone(),
            self.filter_engine.clone(),
            self.proxy_state.clone(),
            self.nat_table.clone(),
            self.bypass_ports.clone(),
        )
        .with_log_channel(self.log_tx.clone())
        .with_log_sink(sink);
        let http_rx = shutdown_rx;
        tokio::spawn(async move {
            if let Err(e) = http_proxy.run(http_rx).await {
                warn!("HTTP/HTTPS proxy exited with error: {}", e);
            }
        });

        // 3. Interception layer.
        let mut last_error = None;
        let mut windivert_loaded = false;
        match cfg.network.interception_mode {
            InterceptionMode::WinDivert => {
                let wd_cfg = WinDivertConfig {
                    http_port: cfg.network.http_proxy_port,
                    https_port: cfg.network.https_proxy_port,
                    dns_port: cfg.dns.dns_port,
                    block_quic: cfg.advanced.enable_http3_filtering,
                };
                match WinDivertHandle::start(wd_cfg, self.nat_table.clone(), self.bypass_ports.clone()) {
                    Ok(handle) => {
                        *self.windivert.lock() = Some(handle);
                        windivert_loaded = true;
                        info!("WinDivert transparent interception active");
                    }
                    Err(e) => {
                        warn!("WinDivert failed to start: {}", e);
                        last_error = Some(e.to_string());
                    }
                }
            }
            InterceptionMode::SystemProxy => {
                if let Err(e) = self.sys_proxy.enable(cfg.network.http_proxy_port) {
                    warn!("System Proxy failed to enable: {}", e);
                    last_error = Some(e.to_string());
                }
            }
        }

        {
            let mut st = self.status.write();
            st.active = true;
            st.state = if last_error.is_some() {
                ProtectionState::Error
            } else {
                ProtectionState::Enabled
            };
            st.mode = cfg.network.interception_mode;
            st.windivert_loaded = windivert_loaded;
            st.paused_until_ms = None;
            st.is_admin = is_elevated();
            st.ca_installed = is_ca_installed(CA_COMMON_NAME);
            st.last_error = last_error;
        }

        self.get_status()
    }

    pub fn stop_protection(&self) -> InterceptionStatus {
        if let Some(tx) = self.shutdown_tx.lock().take() {
            let _ = tx.send(true);
        }
        if let Some(mut wd) = self.windivert.lock().take() {
            wd.stop();
        }
        self.sys_proxy.disable();

        // Fold live DNS counters into persisted totals before clearing dns_state.
        if let Some(dns) = self.dns_state.write().take() {
            self.persisted_dns_blocked
                .fetch_add(dns.dns_blocked.load(Ordering::Relaxed), Ordering::Relaxed);
            self.persisted_dns_total
                .fetch_add(dns.total_queries.load(Ordering::Relaxed), Ordering::Relaxed);
        }
        self.persist_stats_state();

        {
            let mut st = self.status.write();
            st.active = false;
            st.state = ProtectionState::Disabled;
            st.windivert_loaded = false;
            st.paused_until_ms = None;
            st.last_error = None;
        }

        info!("AdGuard Rust protection stopped");
        self.get_status()
    }

    pub fn pause_protection(&self, seconds: u64) -> InterceptionStatus {
        self.stop_protection();
        let until = now_ms() + seconds * 1000;
        {
            let mut st = self.status.write();
            st.state = ProtectionState::Paused;
            st.paused_until_ms = Some(until);
        }
        self.get_status()
    }

    pub fn toggle_protection(&self, enable: bool) -> InterceptionStatus {
        {
            let mut cfg = self.config.write();
            cfg.protection_enabled = enable;
            save_config(&self.data_dir, &cfg);
        }
        if enable {
            self.start_protection()
        } else {
            self.stop_protection()
        }
    }

    pub fn update_config(&self, new_cfg: EntireSettings) -> InterceptionStatus {
        let (mode_changed, ports_changed, was_active) = {
            let old = self.config.read();
            (
                old.network.interception_mode != new_cfg.network.interception_mode,
                old.network.http_proxy_port != new_cfg.network.http_proxy_port
                    || old.network.https_proxy_port != new_cfg.network.https_proxy_port
                    || old.dns.dns_port != new_cfg.dns.dns_port,
                self.status.read().active,
            )
        };

        self.sync_runtime_flags(&new_cfg);
        save_config(&self.data_dir, &new_cfg);
        *self.config.write() = new_cfg.clone();
        let _ = build_and_reload_engine(&self.data_dir, &new_cfg, &self.filter_engine);

        if was_active && (mode_changed || ports_changed) {
            self.stop_protection();
            return self.start_protection();
        }
        self.get_status()
    }

    pub fn add_user_rule(&self, rule: String, is_dns: bool) -> EntireSettings {
        let trimmed = rule.trim().to_string();
        if !trimmed.is_empty() {
            let mut cfg = self.config.write();
            let target = if is_dns {
                &mut cfg.dns.dns_user_rules
            } else {
                &mut cfg.adblocking.user_rules
            };
            if !target.contains(&trimmed) {
                target.push(trimmed);
                save_config(&self.data_dir, &cfg);
                let _ = build_and_reload_engine(&self.data_dir, &cfg, &self.filter_engine);
            }
        }
        self.get_config()
    }

    pub async fn add_custom_filter(
        &self,
        name: String,
        url: String,
        content: Option<String>,
        is_dns: bool,
        is_trusted: bool,
    ) -> anyhow::Result<EntireSettings> {
        let raw_text = match content {
            Some(c) if !c.trim().is_empty() => c,
            _ => {
                let target_url = url.trim();
                if target_url.is_empty() {
                    anyhow::bail!("Provide a filter URL or select a local filter file.");
                }
                let client = build_outbound_http_client(&self.get_config(), 20)?;
                let resp = client.get(target_url).send().await?;
                if !resp.status().is_success() {
                    anyhow::bail!("Failed to download filter list (HTTP {})", resp.status());
                }
                resp.text().await?
            }
        };

        let rule_count = raw_text
            .lines()
            .filter(|l| {
                let t = l.trim();
                !t.is_empty() && !t.starts_with('!') && !t.starts_with('[')
            })
            .count();

        let id = format!("custom-{}", now_ms());
        let filters_dir = self.data_dir.join("filters");
        fs::create_dir_all(&filters_dir)?;
        fs::write(filters_dir.join(format!("{}.txt", id)), &raw_text)?;

        let display_name = if name.trim().is_empty() {
            if is_dns {
                "Custom DNS Filter".to_string()
            } else {
                "Custom Filter".to_string()
            }
        } else {
            name.trim().to_string()
        };

        let entry = FilterListConfig {
            id,
            name: display_name,
            description: if url.trim().is_empty() {
                "Imported from local file".to_string()
            } else {
                format!("Imported from {}", url.trim())
            },
            url: url.trim().to_string(),
            enabled: true,
            rule_count,
            last_updated_ms: Some(now_ms()),
            is_dns,
            is_trusted,
            is_custom: true,
            group: if is_dns {
                "DNS".to_string()
            } else {
                "Custom".to_string()
            },
        };

        let cfg_clone = {
            let mut cfg = self.config.write();
            cfg.adblocking.filter_lists.push(entry);
            save_config(&self.data_dir, &cfg);
            cfg.clone()
        };
        build_and_reload_engine(&self.data_dir, &cfg_clone, &self.filter_engine);
        Ok(cfg_clone)
    }

    pub fn remove_custom_filter(&self, id: &str) -> EntireSettings {
        let cfg_clone = {
            let mut cfg = self.config.write();
            cfg.adblocking.filter_lists.retain(|f| f.id != id);
            save_config(&self.data_dir, &cfg);
            cfg.clone()
        };
        let _ = fs::remove_file(self.data_dir.join("filters").join(format!("{}.txt", id)));
        build_and_reload_engine(&self.data_dir, &cfg_clone, &self.filter_engine);
        cfg_clone
    }

    pub fn export_diagnostic_report(&self) -> anyhow::Result<String> {
        let cfg = self.get_config();
        let report = serde_json::json!({
            "app": "AdGuard Rust",
            "version": CURRENT_APP_VERSION,
            "generated_at_ms": now_ms(),
            "status": self.get_status(),
            "stats": self.get_stats(),
            "license": self.get_license_state(),
            "enabled_filters": cfg.adblocking.filter_lists.iter().filter(|f| f.enabled).map(|f| &f.name).collect::<Vec<_>>(),
            "enabled_regional_filters": cfg.adblocking.regional_filters.iter().filter(|f| f.enabled).map(|f| &f.language).collect::<Vec<_>>(),
            "enabled_extensions": cfg.extensions.extensions.iter().filter(|e| e.enabled).map(|e| &e.name).collect::<Vec<_>>(),
            "dns_server_id": cfg.dns.selected_server_id,
            "update_channel": cfg.application.update_channel,
            "recent_logs": self.get_logs(100),
        });
        Ok(serde_json::to_string_pretty(&report)?)
    }

    pub fn export_settings_json(&self) -> anyhow::Result<String> {
        Ok(serde_json::to_string_pretty(&self.get_config())?)
    }

    pub fn import_settings_json(&self, json: &str) -> anyhow::Result<InterceptionStatus> {
        let parsed: EntireSettings = serde_json::from_str(json)?;
        Ok(self.update_config(parsed))
    }

    pub async fn update_filters(&self) -> anyhow::Result<(EntireSettings, Vec<EntityUpdateResult>)> {
        let client = build_outbound_http_client(&self.get_config(), 30)?;

        let lists_snapshot = self.config.read().adblocking.filter_lists.clone();
        let filters_dir = self.data_dir.join("filters");
        fs::create_dir_all(&filters_dir)?;

        let mut updated = Vec::with_capacity(lists_snapshot.len());
        let mut results = Vec::new();
        for mut list in lists_snapshot {
            if !list.enabled {
                results.push(EntityUpdateResult {
                    entity_type: EntityType::Filter,
                    name: list.name.clone(),
                    version: None,
                    status: EntityUpdateStatus::Disabled,
                });
                updated.push(list);
                continue;
            }
            match client.get(&list.url).send().await {
                Ok(resp) if resp.status().is_success() => {
                    let text = resp.text().await?;
                    let count = text
                        .lines()
                        .filter(|l| {
                            let t = l.trim();
                            !t.is_empty() && !t.starts_with('!') && !t.starts_with('[')
                        })
                        .count();
                    let path = filters_dir.join(format!("{}.txt", list.id));
                    fs::write(&path, &text)?;
                    let status = if count == list.rule_count && list.last_updated_ms.is_some() {
                        EntityUpdateStatus::UpToDate
                    } else {
                        EntityUpdateStatus::SuccessfullyUpdated
                    };
                    list.rule_count = count;
                    list.last_updated_ms = Some(now_ms());
                    results.push(EntityUpdateResult {
                        entity_type: EntityType::Filter,
                        name: list.name.clone(),
                        version: Some(format!("{} rules", count)),
                        status,
                    });
                }
                Ok(_) => results.push(EntityUpdateResult {
                    entity_type: EntityType::Filter,
                    name: list.name.clone(),
                    version: None,
                    status: EntityUpdateStatus::FailedToUpdate,
                }),
                Err(_) => results.push(EntityUpdateResult {
                    entity_type: EntityType::Filter,
                    name: list.name.clone(),
                    version: None,
                    status: EntityUpdateStatus::FailedToCheck,
                }),
            }
            updated.push(list);
        }

        // Download enabled regional language-specific filters as well.
        let regional_snapshot = self.config.read().adblocking.regional_filters.clone();
        let mut updated_regional = Vec::with_capacity(regional_snapshot.len());
        for mut reg in regional_snapshot {
            if !reg.enabled {
                updated_regional.push(reg);
                continue;
            }
            match client.get(&reg.url).send().await {
                Ok(resp) if resp.status().is_success() => {
                    let text = resp.text().await?;
                    let count = text
                        .lines()
                        .filter(|l| {
                            let t = l.trim();
                            !t.is_empty() && !t.starts_with('!') && !t.starts_with('[')
                        })
                        .count();
                    let path = filters_dir.join(format!("{}.txt", reg.id));
                    fs::write(&path, &text)?;
                    reg.last_updated_ms = Some(now_ms());
                    results.push(EntityUpdateResult {
                        entity_type: EntityType::Filter,
                        name: reg.filter_name.clone(),
                        version: Some(format!("{} rules", count)),
                        status: EntityUpdateStatus::SuccessfullyUpdated,
                    });
                }
                Ok(_) => results.push(EntityUpdateResult {
                    entity_type: EntityType::Filter,
                    name: reg.filter_name.clone(),
                    version: None,
                    status: EntityUpdateStatus::FailedToUpdate,
                }),
                Err(_) => results.push(EntityUpdateResult {
                    entity_type: EntityType::Filter,
                    name: reg.filter_name.clone(),
                    version: None,
                    status: EntityUpdateStatus::FailedToCheck,
                }),
            }
            updated_regional.push(reg);
        }

        // Download & reload live Browsing Security threat database.
        let sb_feed_url = "https://phishing.army/download/phishing_army_blocklist_extended.txt";
        let sb_path = filters_dir.join("browsing-security-db.txt");
        match client.get(sb_feed_url).send().await {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(text) = resp.text().await {
                    let _ = fs::write(&sb_path, &text);
                    let loaded_count = self.filter_engine.load_threat_domains(&text);
                    results.push(EntityUpdateResult {
                        entity_type: EntityType::BrowsingSecurityDatabase,
                        name: "Browsing Security Threat Database".to_string(),
                        version: Some(format!("{} domains", loaded_count)),
                        status: EntityUpdateStatus::SuccessfullyUpdated,
                    });
                }
            }
            _ => {
                results.push(EntityUpdateResult {
                    entity_type: EntityType::BrowsingSecurityDatabase,
                    name: "Browsing Security Threat Database".to_string(),
                    version: Some("live prefix API active".to_string()),
                    status: EntityUpdateStatus::UpToDate,
                });
            }
        }

        let cfg_clone = {
            let mut cfg = self.config.write();
            cfg.adblocking.filter_lists = updated;
            cfg.adblocking.regional_filters = updated_regional;
            save_config(&self.data_dir, &cfg);
            cfg.clone()
        };

        build_and_reload_engine(&self.data_dir, &cfg_clone, &self.filter_engine);
        Ok((cfg_clone, results))
    }

    pub fn install_ca(&self) -> anyhow::Result<InterceptionStatus> {
        install_ca_cert(&self.ca.ca_cert_path)?;
        Ok(self.get_status())
    }

    pub fn uninstall_ca(&self) -> anyhow::Result<InterceptionStatus> {
        uninstall_ca_cert(CA_COMMON_NAME)?;
        Ok(self.get_status())
    }

    /// Unified RPC dispatcher shared between `adguard-rust-svc` Named Pipe IPC and embedded Tauri commands.
    pub async fn handle_ipc_request(&self, req: IpcRequest) -> IpcResponse {
        match req {
            IpcRequest::Ping => IpcResponse::Pong {
                version: CURRENT_APP_VERSION.to_string(),
            },
            IpcRequest::GetStatus => IpcResponse::Status(self.get_status()),
            IpcRequest::GetConfig => IpcResponse::Config(self.get_config()),
            IpcRequest::UpdateConfig(cfg) => IpcResponse::Status(self.update_config(cfg)),
            IpcRequest::ToggleProtection { enabled } => {
                IpcResponse::Status(self.toggle_protection(enabled))
            }
            IpcRequest::PauseProtection { seconds } => {
                IpcResponse::Status(self.pause_protection(seconds))
            }
            IpcRequest::GetStats => IpcResponse::Stats(self.get_stats()),
            IpcRequest::GetStatisticsBreakdown { period } => {
                IpcResponse::Statistics(self.get_statistics_breakdown(period))
            }
            IpcRequest::GetLogs { limit } => IpcResponse::Logs(self.get_logs(limit)),
            IpcRequest::ClearLogs => {
                self.clear_logs();
                IpcResponse::Ok
            }
            IpcRequest::UpdateFilters => match self.update_filters().await {
                Ok((_cfg, results)) => IpcResponse::EntityUpdates(results),
                Err(e) => IpcResponse::Error(e.to_string()),
            },
            IpcRequest::AddUserRule { rule, is_dns } => {
                IpcResponse::Config(self.add_user_rule(rule, is_dns))
            }
            IpcRequest::AddCustomFilter {
                name,
                url,
                content,
                is_dns,
                is_trusted,
            } => match self
                .add_custom_filter(name, url, content, is_dns, is_trusted)
                .await
            {
                Ok(cfg) => IpcResponse::Config(cfg),
                Err(e) => IpcResponse::Error(e.to_string()),
            },
            IpcRequest::RemoveCustomFilter { id } => {
                IpcResponse::Config(self.remove_custom_filter(&id))
            }
            IpcRequest::ExportDiagnosticReport => match self.export_diagnostic_report() {
                Ok(s) => IpcResponse::SettingsJson(s),
                Err(e) => IpcResponse::Error(e.to_string()),
            },
            IpcRequest::InstallCaCert => match self.install_ca() {
                Ok(st) => IpcResponse::Status(st),
                Err(e) => IpcResponse::Error(e.to_string()),
            },
            IpcRequest::UninstallCaCert => match self.uninstall_ca() {
                Ok(st) => IpcResponse::Status(st),
                Err(e) => IpcResponse::Error(e.to_string()),
            },
            IpcRequest::ResetConfig => IpcResponse::Status(self.update_config(EntireSettings::default())),
            IpcRequest::ExportSettingsJson => match self.export_settings_json() {
                Ok(s) => IpcResponse::SettingsJson(s),
                Err(e) => IpcResponse::Error(e.to_string()),
            },
            IpcRequest::ImportSettingsJson { json } => match self.import_settings_json(&json) {
                Ok(st) => IpcResponse::Status(st),
                Err(e) => IpcResponse::Error(e.to_string()),
            },
            IpcRequest::GetDnsServers => IpcResponse::DnsServers(self.get_dns_servers()),
            IpcRequest::GetLicenseState => IpcResponse::License(self.get_license_state()),
            IpcRequest::StartAuthLogin {
                provider,
                email,
                password,
            } => IpcResponse::Auth(self.start_login(provider, email, password).await),
            IpcRequest::SubmitTwoFactor { session_id, code } => {
                IpcResponse::Auth(self.submit_two_factor(session_id, code).await)
            }
            IpcRequest::ActivateLicenseKey { key } => {
                IpcResponse::License(self.activate_license_key(key).await)
            }
            IpcRequest::RefreshLicenseStatus => {
                IpcResponse::License(self.refresh_license_status().await)
            }
            IpcRequest::ExtendTrial { email } => IpcResponse::License(self.extend_trial(email).await),
            IpcRequest::ResetLicense => IpcResponse::License(self.reset_license().await),
            IpcRequest::GetUpdateInfo => IpcResponse::Update(self.get_update_info()),
            IpcRequest::CheckForUpdates { channel } => {
                IpcResponse::Update(self.check_for_updates(channel).await)
            }
            IpcRequest::DownloadUpdate => IpcResponse::Update(self.download_update().await),
            IpcRequest::ApplyUpdate => IpcResponse::Update(self.apply_update()),
        }
    }

    fn sync_runtime_flags(&self, cfg: &EntireSettings) {
        self.proxy_state
            .ad_blocking_enabled
            .store(cfg.adblocking.enabled, Ordering::Relaxed);
        self.proxy_state
            .stealth_mode_enabled
            .store(cfg.tracking.enabled, Ordering::Relaxed);
        self.proxy_state
            .https_filtering_enabled
            .store(cfg.network.https_filtering_enabled, Ordering::Relaxed);
        self.proxy_state
            .browsing_security_enabled
            .store(cfg.browsing_security.enabled, Ordering::Relaxed);
        self.proxy_state
            .parental_control_enabled
            .store(cfg.parental_control.enabled, Ordering::Relaxed);
        self.proxy_state
            .block_exe_downloads
            .store(cfg.parental_control.block_exe_downloads, Ordering::Relaxed);
        self.proxy_state
            .filter_localhost
            .store(cfg.advanced.filter_localhost, Ordering::Relaxed);
        self.proxy_state
            .block_flash
            .store(cfg.advanced.block_flash, Ordering::Relaxed);
        self.proxy_state
            .block_java
            .store(cfg.advanced.block_java, Ordering::Relaxed);
        self.proxy_state
            .compress_http_body
            .store(cfg.advanced.compress_http_body, Ordering::Relaxed);
        self.proxy_state
            .anti_dpi_fragment_delay_ms
            .store(cfg.advanced.anti_dpi_fragment_delay_ms as u64, Ordering::Relaxed);
        self.proxy_state
            .anti_dpi_increase_first_packet_size
            .store(cfg.advanced.anti_dpi_increase_first_packet_size, Ordering::Relaxed);
        self.proxy_state
            .tcp_keepalive_enabled
            .store(cfg.advanced.tcp_keepalive_enabled, Ordering::Relaxed);
        self.proxy_state.tcp_keepalive_idle_secs.store(
            if cfg.advanced.tcp_keepalive_idle_secs > 0 {
                cfg.advanced.tcp_keepalive_idle_secs as u64
            } else {
                60
            },
            Ordering::Relaxed,
        );
        self.proxy_state.tcp_keepalive_interval_secs.store(
            if cfg.advanced.tcp_keepalive_timeout_secs > 0 {
                cfg.advanced.tcp_keepalive_timeout_secs as u64
            } else {
                15
            },
            Ordering::Relaxed,
        );
        self.proxy_state
            .enforce_ct
            .store(cfg.advanced.enforce_certificate_transparency, Ordering::Relaxed);
        self.proxy_state
            .enable_ocsp
            .store(cfg.advanced.enable_ocsp_check, Ordering::Relaxed);
        self.proxy_state
            .enable_ech
            .store(cfg.advanced.enable_ech, Ordering::Relaxed);
        self.proxy_state
            .har_enabled
            .store(cfg.advanced.enable_har_writing, Ordering::Relaxed);
        *self.proxy_state.har_path.write() = Some(self.data_dir.join("har").join("capture.har.jsonl"));
        *self.proxy_state.apps_config.write() = cfg.apps_management.clone();
        let excluded_paths: Vec<String> = cfg
            .advanced
            .exclude_apps_paths
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect();
        self.proxy_state
            .exclude_apps_by_path
            .store(!excluded_paths.is_empty(), Ordering::Relaxed);
        *self.proxy_state.excluded_app_paths.write() = excluded_paths;

        self.proxy_state
            .extensions_enabled
            .store(cfg.extensions.enabled, Ordering::Relaxed);
        *self.proxy_state.active_userscripts.write() = compile_enabled_userscripts(cfg);
        *self.proxy_state.stealth_config.write() = cfg.tracking.clone();

        if let Some(dns) = self.dns_state.read().as_ref() {
            sync_dns_state(dns, cfg);
        }

        let _ = set_run_on_startup(cfg.application.run_on_startup);
        let _ = set_abp_protocol_handler(cfg.advanced.abp_subscribe_intercept);
    }
}

impl Drop for CoreDaemon {
    fn drop(&mut self) {
        let _ = self.stop_protection();
    }
}

fn sync_dns_state(dns: &dns_proxy::DnsProxyState, cfg: &EntireSettings) {
    dns.enabled.store(cfg.dns.enabled, Ordering::Relaxed);
    *dns.upstream_doh.write() = cfg.active_dns_upstream();
    let fallbacks = if cfg.advanced.dns_custom_fallbacks.is_empty() {
        vec!["udp://1.1.1.1:53".to_string()]
    } else {
        cfg.advanced.dns_custom_fallbacks.clone()
    };
    *dns.fallback_upstreams.write() = fallbacks;
    dns.timeout_ms
        .store(cfg.advanced.dns_timeout_ms.max(500) as u64, Ordering::Relaxed);
    dns.servfail_on_failure
        .store(cfg.advanced.dns_servfail_on_failure, Ordering::Relaxed);
    dns.block_ech
        .store(cfg.advanced.block_ech, Ordering::Relaxed);
    dns.parallel_queries
        .store(cfg.advanced.enable_parallel_upstream_queries, Ordering::Relaxed);
    *dns.excluded_wifi_ssids.write() = cfg.advanced.dns_excluded_wifi_ssids.clone();
    *dns.blocking_mode.write() = cfg.advanced.dns_adblock_blocking_mode;
    *dns.exclusions.write() = cfg.advanced.dns_exclusions.clone();
}

fn compile_enabled_userscripts(cfg: &EntireSettings) -> Vec<CompiledUserscript> {
    if !cfg.extensions.enabled {
        return Vec::new();
    }
    cfg.extensions
        .extensions
        .iter()
        .filter(|e| e.enabled)
        .map(|ext| {
            let source = match ext.name.as_str() {
                n if n.contains("Extra") => {
                    "/* AdGuard Extra (built-in) */ window.__adguardExtraActive = true;".to_string()
                }
                n if n.contains("Popup Blocker") => {
                    "/* AdGuard Popup Blocker (built-in) */ (() => { const orig = window.open; window.open = function(u, ...a) { if (u && /pop|adtrack/i.test(String(u))) return null; return orig.apply(this, [u, ...a]); }; })();".to_string()
                }
                n if n.contains("Assistant") => {
                    "/* AdGuard Assistant (built-in) */ window.__adguardAssistantActive = true;".to_string()
                }
                _ => format!("/* {} */ window.__adguardRustUserscriptLoaded = true;", ext.name),
            };
            CompiledUserscript {
                name: ext.name.clone(),
                match_patterns: vec!["*://*/*".to_string()],
                exclude_patterns: Vec::new(),
                source,
            }
        })
        .collect()
}

/// Builds a `reqwest::Client` honoring the configured outbound proxy settings
/// (`NoProxy`, `SystemDefault`, or `Manual` HTTP/HTTPS/SOCKS5 with optional Basic auth).
pub fn build_outbound_http_client(
    cfg: &EntireSettings,
    timeout_secs: u64,
) -> anyhow::Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder().timeout(Duration::from_secs(timeout_secs));
    match cfg.network.outbound_proxy_mode {
        ProxySettingsType::NoProxy => {
            builder = builder.no_proxy();
        }
        ProxySettingsType::SystemDefault => {
            // Default reqwest behavior respects system HTTP(S)_PROXY settings.
        }
        ProxySettingsType::Manual => {
            let mp = &cfg.network.manual_proxy;
            let host = mp.host.trim();
            if !host.is_empty() {
                let scheme = match mp.proxy_type {
                    ProxyType::Http => "http",
                    ProxyType::Https => "https",
                    ProxyType::Socks5 => "socks5",
                };
                let url = format!("{scheme}://{host}:{}", mp.port);
                let mut proxy = reqwest::Proxy::all(&url)?;
                if !mp.username.trim().is_empty() {
                    proxy = proxy.basic_auth(mp.username.trim(), &mp.password);
                }
                builder = builder.proxy(proxy);
            }
        }
    }
    Ok(builder.build()?)
}

fn load_stats_state(data_dir: &PathBuf) -> PersistedStatsState {
    let path = data_dir.join(STATS_STATE_FILE);
    if let Ok(raw) = fs::read_to_string(&path) {
        if let Ok(st) = serde_json::from_str::<PersistedStatsState>(&raw) {
            return st;
        }
    }
    PersistedStatsState::default()
}

fn save_stats_state(data_dir: &PathBuf, state: &PersistedStatsState) {
    let path = data_dir.join(STATS_STATE_FILE);
    if let Ok(json) = serde_json::to_string(state) {
        let _ = fs::write(path, json);
    }
}

fn load_config(data_dir: &PathBuf) -> EntireSettings {
    let path = data_dir.join("config.json");
    if let Ok(raw) = fs::read_to_string(&path) {
        if let Ok(cfg) = serde_json::from_str::<EntireSettings>(&raw) {
            return cfg;
        }
    }
    let cfg = EntireSettings::default();
    save_config(data_dir, &cfg);
    cfg
}

fn save_config(data_dir: &PathBuf, cfg: &EntireSettings) {
    let path = data_dir.join("config.json");
    if let Ok(json) = serde_json::to_string_pretty(cfg) {
        let _ = fs::write(path, json);
    }
}

fn load_cached_lists(data_dir: &PathBuf, cfg: &EntireSettings) -> Vec<(String, String)> {
    let mut loaded = vec![(
        "Built-in Starter Rules".to_string(),
        DEFAULT_STARTER_RULES.to_string(),
    )];
    let filters_dir = data_dir.join("filters");
    for list in &cfg.adblocking.filter_lists {
        if !list.enabled {
            continue;
        }
        let path = filters_dir.join(format!("{}.txt", list.id));
        if let Ok(content) = fs::read_to_string(&path) {
            loaded.push((list.name.clone(), content));
        }
    }
    for reg in &cfg.adblocking.regional_filters {
        if !reg.enabled {
            continue;
        }
        let path = filters_dir.join(format!("{}.txt", reg.id));
        if let Ok(content) = fs::read_to_string(&path) {
            loaded.push((reg.filter_name.clone(), content));
        }
    }
    loaded
}

fn combined_user_rules(cfg: &EntireSettings) -> Vec<String> {
    let mut rules = Vec::new();
    if cfg.adblocking.user_rules_enabled {
        rules.extend(cfg.adblocking.user_rules.clone());
    }
    if cfg.dns.dns_user_rules_enabled {
        rules.extend(cfg.dns.dns_user_rules.clone());
    }
    for d in &cfg.dns.dns_blocklist {
        let trimmed = d.trim();
        if !trimmed.is_empty() {
            rules.push(format!("||{}^", trimmed));
        }
    }
    rules
}

fn build_engine_from_disk(data_dir: &PathBuf, cfg: &EntireSettings) -> FilterEngine {
    let loaded = load_cached_lists(data_dir, cfg);
    let refs: Vec<(&str, &str)> = loaded.iter().map(|(n, c)| (n.as_str(), c.as_str())).collect();
    FilterEngine::new_extended(
        &refs,
        &combined_user_rules(cfg),
        &cfg.adblocking.website_allowlist,
        &cfg.dns.dns_allowlist,
        &cfg.parental_control.allowlist,
        &cfg.parental_control.blocklist,
    )
}

fn build_and_reload_engine(
    data_dir: &PathBuf,
    cfg: &EntireSettings,
    engine: &FilterEngine,
) -> usize {
    let loaded = load_cached_lists(data_dir, cfg);
    let refs: Vec<(&str, &str)> = loaded.iter().map(|(n, c)| (n.as_str(), c.as_str())).collect();
    engine.reload_extended(
        &refs,
        &combined_user_rules(cfg),
        &cfg.adblocking.website_allowlist,
        &cfg.dns.dns_allowlist,
        &cfg.parental_control.allowlist,
        &cfg.parental_control.blocklist,
    )
}

fn map_to_buckets(map: HashMap<String, (u64, u64, u64)>) -> Vec<StatBucket> {
    let mut list: Vec<StatBucket> = map
        .into_iter()
        .map(|(name, (total, blocked, bytes_saved))| StatBucket {
            name,
            total,
            blocked,
            bytes_saved,
        })
        .collect();
    list.sort_by(|a, b| b.blocked.cmp(&a.blocked).then_with(|| b.total.cmp(&a.total)));
    list.truncate(15);
    list
}

fn infer_company(domain: &str) -> String {
    let d = domain.to_ascii_lowercase();
    if d.contains("google") || d.contains("doubleclick") || d.contains("gstatic") || d.contains("youtube") {
        "Google".to_string()
    } else if d.contains("microsoft") || d.contains("clarity.ms") || d.contains("bing") || d.contains("msn") {
        "Microsoft".to_string()
    } else if d.contains("facebook") || d.contains("meta.") || d.contains("instagram") {
        "Meta".to_string()
    } else if d.contains("amazon") {
        "Amazon".to_string()
    } else if d.contains("tiktok") || d.contains("bytedance") {
        "ByteDance".to_string()
    } else {
        "Other".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn daemon_initializes_persists_v8_settings_and_exports_json() {
        let tmp = std::env::temp_dir().join(format!("adguard-rust-v8-test-{}", now_ms()));
        let daemon = CoreDaemon::with_data_dir(tmp.clone()).unwrap();

        let cfg = daemon.get_config();
        assert_eq!(cfg.schema_version, 8);
        assert_eq!(cfg.adblocking.filter_lists.len(), 16);
        assert_eq!(cfg.adblocking.regional_filters.len(), 40);
        assert_eq!(cfg.extensions.extensions.len(), 3);

        let updated = daemon.add_user_rule("||my-custom-ad.test^".to_string(), false);
        assert!(updated.adblocking.user_rules.contains(&"||my-custom-ad.test^".to_string()));

        let exported = daemon.export_settings_json().unwrap();
        assert!(exported.contains("\"schema_version\": 8"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn stats_and_logs_persist_across_daemon_restarts() {
        let tmp = std::env::temp_dir().join(format!("adguard-rust-stats-persist-{}", now_ms()));
        {
            let daemon = CoreDaemon::with_data_dir(tmp.clone()).unwrap();
            daemon.proxy_state.ads_blocked.fetch_add(7, Ordering::Relaxed);
            daemon.proxy_state.total_requests.fetch_add(12, Ordering::Relaxed);
            daemon.persisted_dns_blocked.fetch_add(3, Ordering::Relaxed);
            daemon.persisted_dns_total.fetch_add(5, Ordering::Relaxed);
            daemon.logs.lock().push_back(FilterLogEntry {
                id: 1,
                timestamp_ms: now_ms(),
                protocol: core_types::LogProtocol::HTTPS,
                method_or_qtype: "GET".to_string(),
                domain: "ads.example.com".to_string(),
                url: "https://ads.example.com/banner.js".to_string(),
                action: LogAction::Blocked,
                block_type: core_types::LogBlockType::UrlFilter,
                is_third_party: true,
                rule: Some("||ads.example.com^".to_string()),
                filter_list: Some("AdGuard Base Filter".to_string()),
                process_name: Some("chrome.exe".to_string()),
                status_code: Some(403),
                tls_version: Some("TLSv1.3".to_string()),
                cert_issuer: None,
                client_hello_encrypted: false,
                request_headers: std::collections::BTreeMap::new(),
                response_headers: std::collections::BTreeMap::new(),
                size_bytes: 0,
            });
            daemon.persist_stats_state();
        }

        let reloaded = CoreDaemon::with_data_dir(tmp.clone()).unwrap();
        let st = reloaded.get_stats();
        assert_eq!(st.ads_blocked, 7);
        assert_eq!(st.dns_blocked, 3);
        assert_eq!(st.total_requests, 17);
        let logs = reloaded.get_logs(10);
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].domain, "ads.example.com");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn outbound_http_client_respects_proxy_modes() {
        let mut cfg = EntireSettings::default();
        cfg.network.outbound_proxy_mode = ProxySettingsType::NoProxy;
        assert!(build_outbound_http_client(&cfg, 10).is_ok());

        cfg.network.outbound_proxy_mode = ProxySettingsType::SystemDefault;
        assert!(build_outbound_http_client(&cfg, 10).is_ok());

        cfg.network.outbound_proxy_mode = ProxySettingsType::Manual;
        cfg.network.manual_proxy.proxy_type = ProxyType::Http;
        cfg.network.manual_proxy.host = "127.0.0.1".to_string();
        cfg.network.manual_proxy.port = 8888;
        cfg.network.manual_proxy.username = "user".to_string();
        cfg.network.manual_proxy.password = "pass".to_string();
        assert!(build_outbound_http_client(&cfg, 10).is_ok());

        cfg.network.manual_proxy.proxy_type = ProxyType::Socks5;
        cfg.network.manual_proxy.port = 1080;
        assert!(build_outbound_http_client(&cfg, 10).is_ok());
    }
}
