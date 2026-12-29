use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

// =============================================================================
// Core Enums
// =============================================================================

/// Traffic interception mode on Windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum InterceptionMode {
    #[default]
    WinDivert,
    SystemProxy,
}

/// Network driver preference mirroring AdGuard v8.1 Windows drivers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum DriverPreference {
    #[default]
    WinDivert,
    Wfp,
    Tdi,
    SockFilter,
}

/// How the UI connects to the protection engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ServiceMode {
    #[default]
    Embedded,
    RemoteService,
}

/// Update channel matching AdGuard for Windows v8.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum UpdateChannel {
    #[default]
    Release,
    Beta,
    Nightly,
}

/// App color theme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ColorTheme {
    #[default]
    Dark,
    Light,
    Auto,
}

/// Filter subscription update check interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum FilterUpdateInterval {
    #[default]
    Default,
    Hour1,
    Hour3,
    Hour6,
    Hour12,
    Hour24,
    Hour48,
    Disabled,
}

/// Logging verbosity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum LogLevel {
    #[default]
    Info,
    Debug,
}

/// Tracking protection preset levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum TrackingSettingsLevel {
    #[default]
    Standard,
    High,
    Extreme,
    Custom,
}

/// Anti-DPI TLS ClientHello split strategies matching AdGuard v8.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ClientHelloSplitStrategy {
    SplitPacketAtSpecifiedOffset,
    SplitTlsRecordAtSpecifiedOffset,
    #[default]
    SplitTlsRecordAtStartOfSni,
    SplitTlsRecordAtEndOfSni,
    SplitTlsRecordAtMiddleOfSni,
    SplitTlsRecordAtRandomPlaceOfSni,
}

/// DNS protocol types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum DnsServerProtocol {
    Dns,
    Dnscrypt,
    #[default]
    Doh,
    Dot,
    Doq,
}

/// DNS blocking response mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum DnsBlockingMode {
    Refused,
    NxDomain,
    Address,
    #[default]
    UnspecifiedAddress,
}

/// DNS fallback strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum DnsFallbackMode {
    None,
    #[default]
    System,
    Custom,
}

/// Secure DNS filtering strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum SecureDnsFilteringMethod {
    #[default]
    FilterTransparently,
    RedirectToChosenDnsServer,
}

/// EV certificate filtering mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum FilterEvCertificateMode {
    #[default]
    None,
    All,
    Selected,
}

/// Outbound proxy configuration mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ProxySettingsType {
    NoProxy,
    #[default]
    SystemDefault,
    Manual,
}

/// Outbound proxy protocol type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ProxyType {
    #[default]
    Http,
    Https,
    Socks5,
}

/// Application category for Apps Management.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ApplicationCategory {
    #[default]
    MyApps,
    Browsers,
    SystemApps,
    Other,
}

/// Extension kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ExtensionType {
    #[default]
    Userscript,
    Userstyle,
}

/// Protocol observed in the filtering log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LogProtocol {
    HTTP,
    HTTPS,
    DNS,
}

/// Action taken by the filtering engine on a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LogAction {
    Blocked,
    Allowed,
    Modified,
}

/// Detailed block type matching AdGuard v8.1 `LogRecordBlockType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum LogBlockType {
    #[default]
    None,
    UrlFilter,
    ParentalControl,
    Safebrowsing,
    StealthMode,
    Cosmetic,
    Replace,
    HtmlElement,
    Csp,
    Cookie,
    Header,
    Permissions,
    JsonPrune,
    Hls,
    RemoveParam,
    ReferrerPolicy,
    Extension,
    UrlTransform,
    XmlPrune,
}

/// Statistics aggregation period.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum StatisticsPeriod {
    #[default]
    Hours24,
    Days7,
    Days14,
    AllTime,
}

/// Protection runtime state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ProtectionState {
    Enabled,
    Enabling,
    #[default]
    Disabled,
    Disabling,
    Paused,
    Error,
    Restarting,
}

// =============================================================================
// Settings Schema (AdGuard v8.1 EntireSettings)
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplicationSettings {
    pub run_on_startup: bool,
    pub auto_update_enabled: bool,
    pub language_code: String,
    pub color_theme: ColorTheme,
    pub update_channel: UpdateChannel,
    pub filter_update_interval: FilterUpdateInterval,
    pub log_level: LogLevel,
    pub send_telemetry: bool,
}

impl Default for ApplicationSettings {
    fn default() -> Self {
        Self {
            run_on_startup: true,
            auto_update_enabled: true,
            language_code: "en".to_string(),
            color_theme: ColorTheme::Dark,
            update_channel: UpdateChannel::Release,
            filter_update_interval: FilterUpdateInterval::Default,
            log_level: LogLevel::Info,
            send_telemetry: false,
        }
    }
}

/// Configuration for a filter list subscription.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilterListConfig {
    pub id: String,
    pub name: String,
    pub description: String,
    pub url: String,
    pub enabled: bool,
    pub rule_count: usize,
    pub last_updated_ms: Option<u64>,
    pub is_dns: bool,
    pub is_trusted: bool,
    pub is_custom: bool,
    pub group: String,
}

/// Regional language-specific ad blocking filter configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegionalFilterConfig {
    pub id: String,
    pub language: String,
    pub filter_name: String,
    pub url: String,
    pub enabled: bool,
    pub last_updated_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdblockingSettings {
    pub enabled: bool,
    pub basic_protection_enabled: bool,
    pub block_search_ads_and_self_promotion: bool,
    pub disable_windows_os_ads: bool,
    pub auto_detect_language_filters: bool,
    pub user_rules_enabled: bool,
    pub website_allowlist: Vec<String>,
    pub filter_lists: Vec<FilterListConfig>,
    pub regional_filters: Vec<RegionalFilterConfig>,
    pub user_rules: Vec<String>,
}

impl Default for AdblockingSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            basic_protection_enabled: true,
            block_search_ads_and_self_promotion: true,
            disable_windows_os_ads: true,
            auto_detect_language_filters: true,
            user_rules_enabled: true,
            website_allowlist: vec!["localhost".to_string()],
            filter_lists: default_filter_lists(),
            regional_filters: default_regional_filters(),
            user_rules: vec![
                "! Add custom AdGuard/EasyList/uBO rules below".to_string(),
                "! Example: ||ads.example.com^".to_string(),
                "! Example allow: @@||trusted.example.com^".to_string(),
            ],
        }
    }
}

/// Complete built-in regional language-specific AdGuard filters (matching AdGuard v8.1).
pub fn default_regional_filters() -> Vec<RegionalFilterConfig> {
    let entries: &[(&str, &str, &str, &str, bool)] = &[
        ("ar", "Arabic", "AdGuard Arabic filter", "https://filters.adtidy.org/extension/ublock/filters/103.txt", false),
        ("bg", "Bulgarian", "Bulgarian Adblock list", "https://filters.adtidy.org/extension/ublock/filters/103.txt", false),
        ("zh", "Chinese", "AdGuard Chinese filter", "https://filters.adtidy.org/extension/ublock/filters/224.txt", false),
        ("hr", "Croatian", "AdGuard Croatian filter", "https://filters.adtidy.org/extension/ublock/filters/109.txt", false),
        ("cs", "Czech", "EasyList Czech and Slovak", "https://filters.adtidy.org/extension/ublock/filters/110.txt", false),
        ("da", "Danish", "Schacks Adblock Plus liste", "https://filters.adtidy.org/extension/ublock/filters/112.txt", false),
        ("nl", "Dutch", "AdGuard Dutch filter", "https://filters.adtidy.org/extension/ublock/filters/8.txt", false),
        ("en", "English", "AdGuard Base English filter", "https://filters.adtidy.org/extension/ublock/filters/2.txt", true),
        ("et", "Estonian", "Eesti saitidele kohandatud filter", "https://filters.adtidy.org/extension/ublock/filters/212.txt", false),
        ("fa", "Farsi, Tajik, Pashto", "AdGuard Persian filter", "https://filters.adtidy.org/extension/ublock/filters/250.txt", false),
        ("fi", "Finnish", "Adblock List for Finland", "https://filters.adtidy.org/extension/ublock/filters/113.txt", false),
        ("fo", "Faroese", "Faroese Adblock List", "https://filters.adtidy.org/extension/ublock/filters/238.txt", false),
        ("fr", "French", "AdGuard French filter", "https://filters.adtidy.org/extension/ublock/filters/16.txt", true),
        ("de", "German", "AdGuard German filter", "https://filters.adtidy.org/extension/ublock/filters/6.txt", false),
        ("el", "Greek", "Greek AdBlock Filter", "https://filters.adtidy.org/extension/ublock/filters/114.txt", false),
        ("he", "Hebrew", "EasyList Hebrew", "https://filters.adtidy.org/extension/ublock/filters/108.txt", false),
        ("hi", "Hindi", "IndianList", "https://filters.adtidy.org/extension/ublock/filters/216.txt", false),
        ("hu", "Hungarian", "hufilter", "https://filters.adtidy.org/extension/ublock/filters/217.txt", false),
        ("is", "Icelandic", "Icelandic ABP List", "https://filters.adtidy.org/extension/ublock/filters/218.txt", false),
        ("id", "Indonesian", "ABPindo", "https://filters.adtidy.org/extension/ublock/filters/228.txt", false),
        ("it", "Italian", "AdGuard Italian filter", "https://filters.adtidy.org/extension/ublock/filters/25.txt", false),
        ("ja", "Japanese", "AdGuard Japanese filter", "https://filters.adtidy.org/extension/ublock/filters/7.txt", false),
        ("ko", "Korean", "AdGuard Korean filter", "https://filters.adtidy.org/extension/ublock/filters/227.txt", false),
        ("lv", "Latvian", "Latvian List", "https://filters.adtidy.org/extension/ublock/filters/220.txt", false),
        ("lt", "Lithuanian", "EasyList Lithuania", "https://filters.adtidy.org/extension/ublock/filters/219.txt", false),
        ("mk", "Macedonian", "Macedonian adBlock Filters", "https://filters.adtidy.org/extension/ublock/filters/221.txt", false),
        ("no", "Norwegian", "Dandelion Sprout's Nordic Filters", "https://filters.adtidy.org/extension/ublock/filters/222.txt", false),
        ("pl", "Polish", "AdGuard Polish filter", "https://filters.adtidy.org/extension/ublock/filters/225.txt", false),
        ("pt", "Portuguese", "AdGuard Portuguese filter", "https://filters.adtidy.org/extension/ublock/filters/23.txt", false),
        ("ro", "Romanian", "ROList", "https://filters.adtidy.org/extension/ublock/filters/226.txt", false),
        ("ru", "Russian", "AdGuard Russian filter", "https://filters.adtidy.org/extension/ublock/filters/1.txt", false),
        ("sr", "Serbian", "Dandelion Sprout's Serbo-Croatian List", "https://filters.adtidy.org/extension/ublock/filters/229.txt", false),
        ("sk", "Slovak", "EasyList Czech and Slovak", "https://filters.adtidy.org/extension/ublock/filters/110.txt", false),
        ("es", "Spanish", "AdGuard Spanish filter", "https://filters.adtidy.org/extension/ublock/filters/9.txt", false),
        ("sv", "Swedish", "Frellwit's Swedish Filter", "https://filters.adtidy.org/extension/ublock/filters/231.txt", false),
        ("th", "Thai", "EasyList Thailand", "https://filters.adtidy.org/extension/ublock/filters/232.txt", false),
        ("tr", "Turkish", "AdGuard Turkish filter", "https://filters.adtidy.org/extension/ublock/filters/13.txt", false),
        ("uk", "Ukrainian", "AdGuard Ukrainian filter", "https://filters.adtidy.org/extension/ublock/filters/23.txt", false),
        ("vi", "Vietnamese", "ABPVN List", "https://filters.adtidy.org/extension/ublock/filters/234.txt", false),
        ("other", "Other", "Other regional community filters", "https://filters.adtidy.org/extension/ublock/filters/249.txt", false),
    ];
    entries
        .iter()
        .map(|(id, lang, name, url, enabled)| RegionalFilterConfig {
            id: format!("reg-{}", id),
            language: lang.to_string(),
            filter_name: name.to_string(),
            url: url.to_string(),
            enabled: *enabled,
            last_updated_ms: None,
        })
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrackingGeneralSettings {
    pub block_trackers: bool,
    pub strip_url_params: bool,
    pub hide_search_queries: bool,
    pub send_dnt: bool,
    pub send_sec_gpc: bool,
}

impl Default for TrackingGeneralSettings {
    fn default() -> Self {
        Self {
            block_trackers: true,
            strip_url_params: true,
            hide_search_queries: false,
            send_dnt: true,
            send_sec_gpc: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrackingMethodsSettings {
    pub block_third_party_cookies: bool,
    pub third_party_cookies_ttl_min: u32,
    pub block_first_party_cookies: bool,
    pub first_party_cookies_ttl_min: u32,
    pub disable_third_party_cache: bool,
    pub block_third_party_authorization: bool,
}

impl Default for TrackingMethodsSettings {
    fn default() -> Self {
        Self {
            block_third_party_cookies: false,
            third_party_cookies_ttl_min: 180,
            block_first_party_cookies: false,
            first_party_cookies_ttl_min: 4320,
            disable_third_party_cache: true,
            block_third_party_authorization: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TrackingBrowserApiSettings {
    pub prevent_webrtc_ip_leak: bool,
    pub block_push_api: bool,
    pub block_location_api: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrackingWindowsSettings {
    pub disable_windows_telemetry: bool,
    pub disable_windows_recall: bool,
    pub turn_off_advertising_id: bool,
    pub disable_windows_defender_samples: bool,
    pub disable_wap_push_routing: bool,
}

impl Default for TrackingWindowsSettings {
    fn default() -> Self {
        Self {
            disable_windows_telemetry: true,
            disable_windows_recall: false,
            turn_off_advertising_id: true,
            disable_windows_defender_samples: false,
            disable_wap_push_routing: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AntiDpiConfig {
    pub enabled: bool,
    pub http_space_juggling: bool,
    pub client_hello_split_size: u16,
    pub client_hello_strategy: ClientHelloSplitStrategy,
    pub http_split_size: u16,
}

impl Default for AntiDpiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            http_space_juggling: false,
            client_hello_split_size: 40,
            client_hello_strategy: ClientHelloSplitStrategy::SplitTlsRecordAtStartOfSni,
            http_split_size: 40,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrackingMiscSettings {
    pub hide_referer: bool,
    pub custom_referer: String,
    pub hide_user_agent: bool,
    pub custom_user_agent: String,
    pub hide_user_agent_hints: bool,
    pub mask_ip: bool,
    pub custom_ip: String,
    pub remove_x_client_data: bool,
    pub anti_dpi: AntiDpiConfig,
}

impl Default for TrackingMiscSettings {
    fn default() -> Self {
        Self {
            hide_referer: true,
            custom_referer: String::new(),
            hide_user_agent: false,
            custom_user_agent: String::new(),
            hide_user_agent_hints: true,
            mask_ip: false,
            custom_ip: String::new(),
            remove_x_client_data: true,
            anti_dpi: AntiDpiConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrackingProtectionSettings {
    pub enabled: bool,
    pub level: TrackingSettingsLevel,
    pub general: TrackingGeneralSettings,
    pub tracking_methods: TrackingMethodsSettings,
    pub browser_api: TrackingBrowserApiSettings,
    pub windows_tracking: TrackingWindowsSettings,
    pub misc: TrackingMiscSettings,
}

impl Default for TrackingProtectionSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            level: TrackingSettingsLevel::Standard,
            general: TrackingGeneralSettings::default(),
            tracking_methods: TrackingMethodsSettings::default(),
            browser_api: TrackingBrowserApiSettings::default(),
            windows_tracking: TrackingWindowsSettings::default(),
            misc: TrackingMiscSettings::default(),
        }
    }
}

/// Backward-compatible alias for `http-proxy` helper functions.
pub type StealthConfig = TrackingProtectionSettings;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnnoyancesBlockingSettings {
    pub enabled: bool,
    pub consented: bool,
    pub block_cookie_notices: bool,
    pub block_popups: bool,
    pub block_mobile_app_banners: bool,
    pub block_widgets: bool,
    pub block_support_chats: bool,
    pub block_other_annoyances: bool,
}

impl Default for AnnoyancesBlockingSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            consented: false,
            block_cookie_notices: true,
            block_popups: true,
            block_mobile_app_banners: true,
            block_widgets: true,
            block_support_chats: false,
            block_other_annoyances: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsServerConfig {
    pub id: String,
    pub name: String,
    pub provider: String,
    pub description: String,
    pub protocol: DnsServerProtocol,
    pub address: String,
    pub is_custom: bool,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsProtectionSettings {
    pub enabled: bool,
    pub selected_server_id: String,
    pub custom_servers: Vec<DnsServerConfig>,
    pub dns_filters_enabled: bool,
    pub dns_user_rules_enabled: bool,
    pub dns_allowlist: Vec<String>,
    pub dns_blocklist: Vec<String>,
    pub dns_user_rules: Vec<String>,
    pub dns_port: u16,
}

impl Default for DnsProtectionSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            selected_server_id: "adguard-doh".to_string(),
            custom_servers: Vec::new(),
            dns_filters_enabled: true,
            dns_user_rules_enabled: true,
            dns_allowlist: Vec::new(),
            dns_blocklist: Vec::new(),
            dns_user_rules: vec!["! Add DNS filtering rules below".to_string()],
            dns_port: 5353,
        }
    }
}

pub fn default_dns_servers() -> Vec<DnsServerConfig> {
    vec![
        DnsServerConfig {
            id: "system-dns".to_string(),
            name: "System DNS".to_string(),
            provider: "System".to_string(),
            description: "Uses your operating system or router default DNS server".to_string(),
            protocol: DnsServerProtocol::Dns,
            address: "system".to_string(),
            is_custom: false,
            tags: vec!["Regular".to_string(), "Default".to_string()],
        },
        DnsServerConfig {
            id: "adguard-doh".to_string(),
            name: "AdGuard DNS".to_string(),
            provider: "AdGuard".to_string(),
            description: "Blocks ads, trackers, and phishing domains over HTTPS".to_string(),
            protocol: DnsServerProtocol::Doh,
            address: "https://dns.adguard-dns.com/dns-query".to_string(),
            is_custom: false,
            tags: vec!["AdBlocking".to_string(), "NoLogs".to_string(), "Encrypted".to_string()],
        },
        DnsServerConfig {
            id: "adguard-unfiltered-doh".to_string(),
            name: "AdGuard DNS Non-filtering".to_string(),
            provider: "AdGuard".to_string(),
            description: "Encrypted DNS without ad or tracker blocking".to_string(),
            protocol: DnsServerProtocol::Doh,
            address: "https://unfiltered.adguard-dns.com/dns-query".to_string(),
            is_custom: false,
            tags: vec!["NoLogs".to_string(), "Encrypted".to_string()],
        },
        DnsServerConfig {
            id: "adguard-family-doh".to_string(),
            name: "AdGuard DNS Family".to_string(),
            provider: "AdGuard".to_string(),
            description: "Blocks ads, trackers, adult sites, and enables Safe Search".to_string(),
            protocol: DnsServerProtocol::Doh,
            address: "https://family.adguard-dns.com/dns-query".to_string(),
            is_custom: false,
            tags: vec!["AdBlocking".to_string(), "SafeSearch".to_string(), "Encrypted".to_string()],
        },
        DnsServerConfig {
            id: "adguard-doq".to_string(),
            name: "AdGuard DNS (DoQ)".to_string(),
            provider: "AdGuard".to_string(),
            description: "DNS-over-QUIC protocol preset".to_string(),
            protocol: DnsServerProtocol::Doq,
            address: "quic://dns.adguard-dns.com".to_string(),
            is_custom: false,
            tags: vec!["AdBlocking".to_string(), "DoQ".to_string()],
        },
        DnsServerConfig {
            id: "adguard-dot".to_string(),
            name: "AdGuard DNS (DoT)".to_string(),
            provider: "AdGuard".to_string(),
            description: "DNS-over-TLS protocol preset".to_string(),
            protocol: DnsServerProtocol::Dot,
            address: "tls://dns.adguard-dns.com".to_string(),
            is_custom: false,
            tags: vec!["AdBlocking".to_string(), "DoT".to_string()],
        },
        DnsServerConfig {
            id: "adguard-dnscrypt".to_string(),
            name: "AdGuard DNS (DNSCrypt)".to_string(),
            provider: "AdGuard".to_string(),
            description: "DNSCrypt encrypted protocol preset".to_string(),
            protocol: DnsServerProtocol::Dnscrypt,
            address: "sdns://AQMAAAAAAAAAETk0LjE0MC4xNC4xNDo1NDQzINErR_JS3PLCu_iZEIbq95zkSV2LFsigxDIuUso_OQhzIjIuZG5zY3J5cHQuZGVmYXVsdC5uczEuYWRndWFyZC5jb20".to_string(),
            is_custom: false,
            tags: vec!["AdBlocking".to_string(), "DNSCrypt".to_string()],
        },
        DnsServerConfig {
            id: "cloudflare-doh".to_string(),
            name: "Cloudflare DNS (1.1.1.1)".to_string(),
            provider: "Cloudflare".to_string(),
            description: "Fast, privacy-first DNS-over-HTTPS resolver".to_string(),
            protocol: DnsServerProtocol::Doh,
            address: "https://cloudflare-dns.com/dns-query".to_string(),
            is_custom: false,
            tags: vec!["NoLogs".to_string(), "Encrypted".to_string()],
        },
        DnsServerConfig {
            id: "cloudflare-security-doh".to_string(),
            name: "Cloudflare Malware Blocking".to_string(),
            provider: "Cloudflare".to_string(),
            description: "Blocks malware domains using Cloudflare security feed".to_string(),
            protocol: DnsServerProtocol::Doh,
            address: "https://security.cloudflare-dns.com/dns-query".to_string(),
            is_custom: false,
            tags: vec!["Security".to_string(), "Encrypted".to_string()],
        },
        DnsServerConfig {
            id: "quad9-doh".to_string(),
            name: "Quad9".to_string(),
            provider: "Quad9".to_string(),
            description: "Blocks known malware and phishing domains".to_string(),
            protocol: DnsServerProtocol::Doh,
            address: "https://dns.quad9.net/dns-query".to_string(),
            is_custom: false,
            tags: vec!["Security".to_string(), "NoLogs".to_string(), "Encrypted".to_string()],
        },
        DnsServerConfig {
            id: "google-doh".to_string(),
            name: "Google Public DNS".to_string(),
            provider: "Google".to_string(),
            description: "Global public DNS-over-HTTPS resolver".to_string(),
            protocol: DnsServerProtocol::Doh,
            address: "https://dns.google/dns-query".to_string(),
            is_custom: false,
            tags: vec!["Encrypted".to_string()],
        },
        DnsServerConfig {
            id: "mullvad-adblock-doh".to_string(),
            name: "Mullvad Adblock DNS".to_string(),
            provider: "Mullvad".to_string(),
            description: "Strict no-logs DNS blocking ads and trackers".to_string(),
            protocol: DnsServerProtocol::Doh,
            address: "https://adblock.dns.mullvad.net/dns-query".to_string(),
            is_custom: false,
            tags: vec!["AdBlocking".to_string(), "NoLogs".to_string(), "Encrypted".to_string()],
        },
        DnsServerConfig {
            id: "opendns-doh".to_string(),
            name: "Cisco OpenDNS".to_string(),
            provider: "OpenDNS".to_string(),
            description: "Reliable DNS-over-HTTPS with phishing protection".to_string(),
            protocol: DnsServerProtocol::Doh,
            address: "https://doh.opendns.com/dns-query".to_string(),
            is_custom: false,
            tags: vec!["Security".to_string(), "Encrypted".to_string()],
        },
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowsingSecuritySettings {
    pub enabled: bool,
    pub notify_blocked: bool,
    pub sound_notifications: bool,
    pub send_anonymous_stats: bool,
}

impl Default for BrowsingSecuritySettings {
    fn default() -> Self {
        Self {
            enabled: true,
            notify_blocked: true,
            sound_notifications: false,
            send_anonymous_stats: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ParentalControlSettings {
    pub enabled: bool,
    pub block_adult_websites: bool,
    pub safe_search: bool,
    pub block_exe_downloads: bool,
    pub password_protected: bool,
    pub password_hash: Option<String>,
    pub allowlist: Vec<String>,
    pub blocklist: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtensionItem {
    pub id: String,
    pub name: String,
    pub version: String,
    pub enabled: bool,
    pub description: String,
    pub homepage: String,
    pub unsafe_csp: bool,
    pub ext_type: ExtensionType,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtensionsSettings {
    pub enabled: bool,
    pub auto_detect: bool,
    pub extensions: Vec<ExtensionItem>,
}

impl Default for ExtensionsSettings {
    fn default() -> Self {
        let now = now_ms();
        Self {
            enabled: true,
            auto_detect: true,
            extensions: vec![
                ExtensionItem {
                    id: "adguard-assistant-beta".to_string(),
                    name: "AdGuard Assistant (Beta)".to_string(),
                    version: "4.4.18-beta.0".to_string(),
                    enabled: false,
                    description: "Legacy in-page assistant widget for managing filtering on any website.".to_string(),
                    homepage: "https://adguard.com".to_string(),
                    unsafe_csp: false,
                    ext_type: ExtensionType::Userscript,
                    content: "// ==UserScript==\n// @name AdGuard Assistant (Beta)\n// @version 4.4.18-beta.0\n// ==/UserScript==\n".to_string(),
                },
                ExtensionItem {
                    id: "adguard-extra-beta".to_string(),
                    name: "AdGuard Extra (Beta)".to_string(),
                    version: "1.1.44-beta.1".to_string(),
                    enabled: true,
                    description: "Handles complex ads, ad re-injection, and anti-adblock circumvention.".to_string(),
                    homepage: "https://adguard.com".to_string(),
                    unsafe_csp: false,
                    ext_type: ExtensionType::Userscript,
                    content: "// ==UserScript==\n// @name AdGuard Extra (Beta)\n// @version 1.1.44-beta.1\n// ==/UserScript==\n".to_string(),
                },
                ExtensionItem {
                    id: "adguard-popup-blocker-beta".to_string(),
                    name: "AdGuard Popup Blocker (Beta)".to_string(),
                    version: "2.5.120-beta.1".to_string(),
                    enabled: true,
                    description: "Blocks unwanted popup windows and pop-under tabs across websites.".to_string(),
                    homepage: "https://adguard.com".to_string(),
                    unsafe_csp: false,
                    ext_type: ExtensionType::Userscript,
                    content: format!("// ==UserScript==\n// @name AdGuard Popup Blocker (Beta)\n// @version 2.5.120-beta.1\n// @updated {}\n// ==/UserScript==\n", now),
                },
            ],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManualProxyConfiguration {
    pub proxy_type: ProxyType,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
}

impl Default for ManualProxyConfiguration {
    fn default() -> Self {
        Self {
            proxy_type: ProxyType::Http,
            host: String::new(),
            port: 8080,
            username: String::new(),
            password: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkSettings {
    pub interception_mode: InterceptionMode,
    pub driver_preference: DriverPreference,
    pub use_as_http_proxy: bool,
    pub http_proxy_port: u16,
    pub https_proxy_port: u16,
    pub https_filtering_enabled: bool,
    pub filter_ev_certificates: FilterEvCertificateMode,
    pub https_exclusions: Vec<String>,
    pub ev_exclusions: Vec<String>,
    pub outbound_proxy_mode: ProxySettingsType,
    pub manual_proxy: ManualProxyConfiguration,
}

impl Default for NetworkSettings {
    fn default() -> Self {
        Self {
            interception_mode: InterceptionMode::WinDivert,
            driver_preference: DriverPreference::WinDivert,
            use_as_http_proxy: false,
            http_proxy_port: 8080,
            https_proxy_port: 8443,
            https_filtering_enabled: true,
            filter_ev_certificates: FilterEvCertificateMode::None,
            https_exclusions: vec![
                "bankofamerica.com".to_string(),
                "chase.com".to_string(),
                "paypal.com".to_string(),
            ],
            ev_exclusions: Vec::new(),
            outbound_proxy_mode: ProxySettingsType::SystemDefault,
            manual_proxy: ManualProxyConfiguration::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilteredAppConfig {
    pub id: String,
    pub name: String,
    pub executable: String,
    pub category: ApplicationCategory,
    pub route_traffic: bool,
    pub filter_traffic: bool,
    pub filter_https: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppsManagementSettings {
    pub filter_unknown_apps_by_default: bool,
    pub apps: Vec<FilteredAppConfig>,
}

impl Default for AppsManagementSettings {
    fn default() -> Self {
        Self {
            filter_unknown_apps_by_default: true,
            apps: vec![
                FilteredAppConfig {
                    id: "chrome".to_string(),
                    name: "Google Chrome".to_string(),
                    executable: "chrome.exe".to_string(),
                    category: ApplicationCategory::Browsers,
                    route_traffic: true,
                    filter_traffic: true,
                    filter_https: true,
                },
                FilteredAppConfig {
                    id: "msedge".to_string(),
                    name: "Microsoft Edge".to_string(),
                    executable: "msedge.exe".to_string(),
                    category: ApplicationCategory::Browsers,
                    route_traffic: true,
                    filter_traffic: true,
                    filter_https: true,
                },
                FilteredAppConfig {
                    id: "firefox".to_string(),
                    name: "Mozilla Firefox".to_string(),
                    executable: "firefox.exe".to_string(),
                    category: ApplicationCategory::Browsers,
                    route_traffic: true,
                    filter_traffic: true,
                    filter_https: true,
                },
                FilteredAppConfig {
                    id: "discord".to_string(),
                    name: "Discord".to_string(),
                    executable: "Discord.exe".to_string(),
                    category: ApplicationCategory::MyApps,
                    route_traffic: true,
                    filter_traffic: true,
                    filter_https: false,
                },
                FilteredAppConfig {
                    id: "spotify".to_string(),
                    name: "Spotify".to_string(),
                    executable: "Spotify.exe".to_string(),
                    category: ApplicationCategory::MyApps,
                    route_traffic: true,
                    filter_traffic: true,
                    filter_https: true,
                },
                FilteredAppConfig {
                    id: "svchost".to_string(),
                    name: "Windows Host Process".to_string(),
                    executable: "svchost.exe".to_string(),
                    category: ApplicationCategory::SystemApps,
                    route_traffic: true,
                    filter_traffic: false,
                    filter_https: false,
                },
            ],
        }
    }
}

/// All 33 Windows Advanced Settings matching AdGuard for Windows v8.1.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowsAdvancedSettings {
    pub exclude_apps_paths: String,
    pub exclude_ip_ranges_enabled: bool,
    pub excluded_ip_ranges: Vec<String>,
    pub tcp_keepalive_enabled: bool,
    pub tcp_keepalive_idle_secs: u32,
    pub tcp_keepalive_timeout_secs: u32,
    pub use_redirect_driver: bool,
    pub filter_localhost: bool,
    pub show_quic: bool,
    pub enable_http3_filtering: bool,
    pub compress_http_body: bool,
    pub block_java: bool,
    pub block_flash: bool,
    pub anti_dpi_fragment_delay_ms: u32,
    pub anti_dpi_increase_first_packet_size: bool,
    pub enforce_certificate_transparency: bool,
    pub enable_ocsp_check: bool,
    pub enable_ech: bool,
    pub dns_fallback_mode: DnsFallbackMode,
    pub dns_custom_fallbacks: Vec<String>,
    pub dns_timeout_ms: u32,
    pub dns_exclusions: Vec<String>,
    pub dns_servfail_on_failure: bool,
    pub dns_custom_bootstraps: Vec<String>,
    pub dns_adblock_blocking_mode: DnsBlockingMode,
    pub dns_hosts_blocking_mode: DnsBlockingMode,
    pub dns_custom_ipv4: String,
    pub dns_custom_ipv6: String,
    pub dns_excluded_wifi_ssids: Vec<String>,
    pub filter_secure_dns: bool,
    pub secure_dns_method: SecureDnsFilteringMethod,
    pub enable_dns_transparent: bool,
    pub block_ech: bool,
    pub enable_http3_for_dns: bool,
    pub enable_parallel_upstream_queries: bool,
    pub enable_popup_notifications: bool,
    pub enable_filter_update_notifications: bool,
    pub abp_subscribe_intercept: bool,
    pub enable_har_writing: bool,
    pub show_adguard_vpn_in_settings: bool,
    pub show_on_start: bool,
    pub filter_on_service_start: bool,
}

impl Default for WindowsAdvancedSettings {
    fn default() -> Self {
        Self {
            exclude_apps_paths: String::new(),
            exclude_ip_ranges_enabled: false,
            excluded_ip_ranges: vec!["10.0.0.0/8".to_string(), "192.168.0.0/16".to_string()],
            tcp_keepalive_enabled: true,
            tcp_keepalive_idle_secs: 0,
            tcp_keepalive_timeout_secs: 0,
            use_redirect_driver: true,
            filter_localhost: false,
            show_quic: false,
            enable_http3_filtering: true,
            compress_http_body: false,
            block_java: false,
            block_flash: true,
            anti_dpi_fragment_delay_ms: 0,
            anti_dpi_increase_first_packet_size: false,
            enforce_certificate_transparency: true,
            enable_ocsp_check: true,
            enable_ech: false,
            dns_fallback_mode: DnsFallbackMode::System,
            dns_custom_fallbacks: Vec::new(),
            dns_timeout_ms: 5000,
            dns_exclusions: Vec::new(),
            dns_servfail_on_failure: false,
            dns_custom_bootstraps: Vec::new(),
            dns_adblock_blocking_mode: DnsBlockingMode::UnspecifiedAddress,
            dns_hosts_blocking_mode: DnsBlockingMode::UnspecifiedAddress,
            dns_custom_ipv4: "0.0.0.0".to_string(),
            dns_custom_ipv6: "::".to_string(),
            dns_excluded_wifi_ssids: Vec::new(),
            filter_secure_dns: true,
            secure_dns_method: SecureDnsFilteringMethod::FilterTransparently,
            enable_dns_transparent: false,
            block_ech: false,
            enable_http3_for_dns: false,
            enable_parallel_upstream_queries: false,
            enable_popup_notifications: true,
            enable_filter_update_notifications: true,
            abp_subscribe_intercept: true,
            enable_har_writing: false,
            show_adguard_vpn_in_settings: true,
            show_on_start: true,
            filter_on_service_start: true,
        }
    }
}

/// Complete AdGuard v8.1 settings tree (exportable/importable as `.adg` JSON).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntireSettings {
    pub schema_version: u32,
    pub protection_enabled: bool,
    pub application: ApplicationSettings,
    pub adblocking: AdblockingSettings,
    pub tracking: TrackingProtectionSettings,
    pub annoyances: AnnoyancesBlockingSettings,
    pub dns: DnsProtectionSettings,
    pub browsing_security: BrowsingSecuritySettings,
    pub parental_control: ParentalControlSettings,
    pub extensions: ExtensionsSettings,
    pub network: NetworkSettings,
    pub apps_management: AppsManagementSettings,
    pub advanced: WindowsAdvancedSettings,
}

impl Default for EntireSettings {
    fn default() -> Self {
        Self {
            schema_version: 8,
            protection_enabled: true,
            application: ApplicationSettings::default(),
            adblocking: AdblockingSettings::default(),
            tracking: TrackingProtectionSettings::default(),
            annoyances: AnnoyancesBlockingSettings::default(),
            dns: DnsProtectionSettings::default(),
            browsing_security: BrowsingSecuritySettings::default(),
            parental_control: ParentalControlSettings::default(),
            extensions: ExtensionsSettings::default(),
            network: NetworkSettings::default(),
            apps_management: AppsManagementSettings::default(),
            advanced: WindowsAdvancedSettings::default(),
        }
    }
}

impl EntireSettings {
    /// Resolves the active DoH upstream URL from `dns.selected_server_id`.
    pub fn active_dns_upstream(&self) -> String {
        let mut all = default_dns_servers();
        all.extend(self.dns.custom_servers.clone());
        all.into_iter()
            .find(|s| s.id == self.dns.selected_server_id)
            .map(|s| {
                if s.address.starts_with("https://") {
                    s.address
                } else {
                    "https://dns.adguard-dns.com/dns-query".to_string()
                }
            })
            .unwrap_or_else(|| "https://dns.adguard-dns.com/dns-query".to_string())
    }
}

pub type AppConfig = EntireSettings;

/// Built-in default AdGuard & DNS filter list catalog.
pub fn default_filter_lists() -> Vec<FilterListConfig> {
    vec![
        // Ad blocking
        FilterListConfig {
            id: "adguard-base".to_string(),
            name: "AdGuard Base Filter".to_string(),
            description: "Core ad blocking rules for web pages and media".to_string(),
            url: "https://filters.adtidy.org/extension/ublock/filters/2.txt".to_string(),
            enabled: true,
            rule_count: 0,
            last_updated_ms: None,
            is_dns: false,
            is_trusted: true,
            is_custom: false,
            group: "Ad blocking".to_string(),
        },
        FilterListConfig {
            id: "adguard-mobile-ads".to_string(),
            name: "AdGuard Mobile Ads Filter".to_string(),
            description: "Blocks ads on mobile versions of websites and mobile web apps".to_string(),
            url: "https://filters.adtidy.org/extension/ublock/filters/11.txt".to_string(),
            enabled: false,
            rule_count: 0,
            last_updated_ms: None,
            is_dns: false,
            is_trusted: true,
            is_custom: false,
            group: "Ad blocking".to_string(),
        },
        FilterListConfig {
            id: "adguard-search-ads".to_string(),
            name: "AdGuard Search Ads & Self-Promotion".to_string(),
            description: "Blocks search result ads and website self-promotion banners".to_string(),
            url: "https://filters.adtidy.org/extension/ublock/filters/10.txt".to_string(),
            enabled: true,
            rule_count: 0,
            last_updated_ms: None,
            is_dns: false,
            is_trusted: true,
            is_custom: false,
            group: "Ad blocking".to_string(),
        },
        // Privacy
        FilterListConfig {
            id: "adguard-tracking".to_string(),
            name: "AdGuard Tracking Protection".to_string(),
            description: "Blocks analytics, telemetry, and cross-site trackers".to_string(),
            url: "https://filters.adtidy.org/extension/ublock/filters/3.txt".to_string(),
            enabled: true,
            rule_count: 0,
            last_updated_ms: None,
            is_dns: false,
            is_trusted: true,
            is_custom: false,
            group: "Privacy".to_string(),
        },
        FilterListConfig {
            id: "adguard-url-tracking".to_string(),
            name: "AdGuard URL Tracking Filter".to_string(),
            description: "Strips tracking parameters like utm_*, fbclid, and gclid from URLs".to_string(),
            url: "https://filters.adtidy.org/extension/ublock/filters/17.txt".to_string(),
            enabled: true,
            rule_count: 0,
            last_updated_ms: None,
            is_dns: false,
            is_trusted: true,
            is_custom: false,
            group: "Privacy".to_string(),
        },
        // Social
        FilterListConfig {
            id: "adguard-social".to_string(),
            name: "AdGuard Social Media Filter".to_string(),
            description: "Blocks Like buttons, share widgets, and embedded social trackers".to_string(),
            url: "https://filters.adtidy.org/extension/ublock/filters/4.txt".to_string(),
            enabled: false,
            rule_count: 0,
            last_updated_ms: None,
            is_dns: false,
            is_trusted: true,
            is_custom: false,
            group: "Social".to_string(),
        },
        // Annoyances
        FilterListConfig {
            id: "adguard-cookie-notices".to_string(),
            name: "AdGuard Cookie Notices Filter".to_string(),
            description: "Blocks cookie consent banners and GDPR notices".to_string(),
            url: "https://filters.adtidy.org/extension/ublock/filters/18.txt".to_string(),
            enabled: false,
            rule_count: 0,
            last_updated_ms: None,
            is_dns: false,
            is_trusted: true,
            is_custom: false,
            group: "Annoyances".to_string(),
        },
        FilterListConfig {
            id: "adguard-popups".to_string(),
            name: "AdGuard Popups Filter".to_string(),
            description: "Blocks newsletter sign-ups and intrusive popup overlays".to_string(),
            url: "https://filters.adtidy.org/extension/ublock/filters/19.txt".to_string(),
            enabled: false,
            rule_count: 0,
            last_updated_ms: None,
            is_dns: false,
            is_trusted: true,
            is_custom: false,
            group: "Annoyances".to_string(),
        },
        FilterListConfig {
            id: "adguard-mobile-app-banners".to_string(),
            name: "AdGuard Mobile App Banners Filter".to_string(),
            description: "Blocks irritating banners promoting mobile apps".to_string(),
            url: "https://filters.adtidy.org/extension/ublock/filters/20.txt".to_string(),
            enabled: false,
            rule_count: 0,
            last_updated_ms: None,
            is_dns: false,
            is_trusted: true,
            is_custom: false,
            group: "Annoyances".to_string(),
        },
        FilterListConfig {
            id: "adguard-widgets".to_string(),
            name: "AdGuard Widgets Filter".to_string(),
            description: "Blocks third-party widgets, support chats, and assistant boxes".to_string(),
            url: "https://filters.adtidy.org/extension/ublock/filters/22.txt".to_string(),
            enabled: false,
            rule_count: 0,
            last_updated_ms: None,
            is_dns: false,
            is_trusted: true,
            is_custom: false,
            group: "Annoyances".to_string(),
        },
        FilterListConfig {
            id: "adguard-other-annoyances".to_string(),
            name: "AdGuard Other Annoyances Filter".to_string(),
            description: "Blocks miscellaneous annoying page elements and prompts".to_string(),
            url: "https://filters.adtidy.org/extension/ublock/filters/21.txt".to_string(),
            enabled: false,
            rule_count: 0,
            last_updated_ms: None,
            is_dns: false,
            is_trusted: true,
            is_custom: false,
            group: "Annoyances".to_string(),
        },
        // DNS blocklists
        FilterListConfig {
            id: "adguard-dns".to_string(),
            name: "AdGuard DNS Filter".to_string(),
            description: "System-wide DNS blocklist for ads, trackers, and telemetry".to_string(),
            url: "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt".to_string(),
            enabled: true,
            rule_count: 0,
            last_updated_ms: None,
            is_dns: true,
            is_trusted: true,
            is_custom: false,
            group: "DNS".to_string(),
        },
        FilterListConfig {
            id: "oisd-small".to_string(),
            name: "OISD Blocklist (Small)".to_string(),
            description: "Balanced domain-level blocklist with minimal false positives".to_string(),
            url: "https://small.oisd.nl/".to_string(),
            enabled: false,
            rule_count: 0,
            last_updated_ms: None,
            is_dns: true,
            is_trusted: true,
            is_custom: false,
            group: "DNS".to_string(),
        },
        FilterListConfig {
            id: "hagezi-light".to_string(),
            name: "HaGeZi Multi Light".to_string(),
            description: "Lightweight multi-source DNS ad, tracker, and telemetry blocklist".to_string(),
            url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/light.txt".to_string(),
            enabled: false,
            rule_count: 0,
            last_updated_ms: None,
            is_dns: true,
            is_trusted: true,
            is_custom: false,
            group: "DNS".to_string(),
        },
        FilterListConfig {
            id: "stevenblack-hosts".to_string(),
            name: "StevenBlack Hosts".to_string(),
            description: "Unified hosts file combining adware and malware domains".to_string(),
            url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts".to_string(),
            enabled: false,
            rule_count: 0,
            last_updated_ms: None,
            is_dns: true,
            is_trusted: false,
            is_custom: false,
            group: "DNS".to_string(),
        },
        FilterListConfig {
            id: "nocoin".to_string(),
            name: "NoCoin Filter List".to_string(),
            description: "Blocks browser-based cryptomining domains".to_string(),
            url: "https://raw.githubusercontent.com/hoshsadiq/adblock-nocoin-list/master/hosts.txt".to_string(),
            enabled: false,
            rule_count: 0,
            last_updated_ms: None,
            is_dns: true,
            is_trusted: true,
            is_custom: false,
            group: "DNS".to_string(),
        },
    ]
}

// =============================================================================
// Updater Models
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum UpdateState {
    #[default]
    Idle,
    Checking,
    Available,
    Downloading,
    ReadyToUpdate,
    Updating,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateInfo {
    pub channel: UpdateChannel,
    pub current_version: String,
    pub available_version: Option<String>,
    pub version_title: Option<String>,
    pub release_notes: Option<String>,
    pub download_url: Option<String>,
    pub page_url: Option<String>,
    pub forced: bool,
    pub major: bool,
    pub state: UpdateState,
    pub progress_pct: u8,
    pub last_checked_ms: Option<u64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntityType {
    Filter,
    Extension,
    BrowsingSecurityDatabase,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntityUpdateStatus {
    UpToDate,
    SuccessfullyUpdated,
    FailedToCheck,
    FailedToUpdate,
    Disabled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntityUpdateResult {
    pub entity_type: EntityType,
    pub name: String,
    pub version: Option<String>,
    pub status: EntityUpdateStatus,
}

// =============================================================================
// Auth, License & Subscription Models (AdGuard v8.1)
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActivationType {
    Account,
    Key,
    Trial,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum AuthProvider {
    #[default]
    Email,
    Google,
    Apple,
    Facebook,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum AuthSessionStatus {
    #[default]
    Idle,
    Pending,
    TwoFactorRequired,
    Authenticated,
    UserBlocked,
    NoEligibleKeys,
    InvalidCredentials,
    InvalidTwoFactorCode,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthResult {
    pub status: AuthSessionStatus,
    pub session_id: Option<String>,
    pub email: Option<String>,
    pub provider: AuthProvider,
    pub message: Option<String>,
    pub license: Option<LicenseState>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum LicenseStatus {
    Active,
    #[default]
    Trial,
    Expired,
    WrongKey,
    AlreadyActivated,
    Blocked,
    NotExist,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum LicenseType {
    #[default]
    Standard,
    Personal,
    Family,
    Bonus,
    Beta,
    Lifetime,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum SubscriptionState {
    #[default]
    Active,
    PastDue,
    Paused,
    Deleted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubscriptionInfo {
    pub state: SubscriptionState,
    pub duration: String,
    pub next_bill_date_ms: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum TrialStatus {
    #[default]
    UnregisteredStarted,
    UnregisteredExpired,
    RegisteredStarted,
    RegisteredExpired,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LicenseState {
    pub status: LicenseStatus,
    pub license_type: LicenseType,
    pub license_key: Option<String>,
    pub user_email: Option<String>,
    pub trial_status: Option<TrialStatus>,
    pub trial_extended: bool,
    pub active_devices: u32,
    pub max_devices: u32,
    pub expiration_date_ms: Option<u64>,
    pub days_to_expire: i32,
    pub subscription: Option<SubscriptionInfo>,
    pub last_verified_ms: u64,
    pub backend_mode: String,
    pub message: Option<String>,
}

impl Default for LicenseState {
    fn default() -> Self {
        let now = now_ms();
        Self {
            status: LicenseStatus::Active,
            license_type: LicenseType::Standard,
            license_key: None,
            user_email: None,
            trial_status: None,
            trial_extended: false,
            active_devices: 1,
            max_devices: 1,
            expiration_date_ms: None,
            days_to_expire: 0,
            subscription: None,
            last_verified_ms: now,
            backend_mode: "PluggableBackend (Unrestricted)".to_string(),
            message: Some(
                "No external license backend configured — plug in AdGuardHttpBackend for production verification."
                    .to_string(),
            ),
        }
    }
}

// =============================================================================
// Runtime Stats, Logs & Status
// =============================================================================

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProtectionStats {
    pub ads_blocked: u64,
    pub trackers_blocked: u64,
    pub threats_blocked: u64,
    pub dns_blocked: u64,
    pub total_requests: u64,
    pub bytes_saved: u64,
    pub uptime_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatBucket {
    pub name: String,
    pub total: u64,
    pub blocked: u64,
    pub bytes_saved: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatisticsBreakdown {
    pub period: StatisticsPeriod,
    pub summary: ProtectionStats,
    pub top_domains: Vec<StatBucket>,
    pub top_companies: Vec<StatBucket>,
    pub top_apps: Vec<StatBucket>,
}

/// Single entry in the real-time filtering log.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilterLogEntry {
    pub id: u64,
    pub timestamp_ms: u64,
    pub protocol: LogProtocol,
    pub method_or_qtype: String,
    pub domain: String,
    pub url: String,
    pub action: LogAction,
    pub block_type: LogBlockType,
    pub is_third_party: bool,
    pub rule: Option<String>,
    pub filter_list: Option<String>,
    pub process_name: Option<String>,
    pub status_code: Option<u16>,
    pub tls_version: Option<String>,
    pub cert_issuer: Option<String>,
    pub client_hello_encrypted: bool,
    pub request_headers: BTreeMap<String, String>,
    pub response_headers: BTreeMap<String, String>,
    pub size_bytes: u64,
}

/// Current status of traffic interception and system integration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterceptionStatus {
    pub active: bool,
    pub state: ProtectionState,
    pub mode: InterceptionMode,
    pub service_mode: ServiceMode,
    pub is_admin: bool,
    pub ca_installed: bool,
    pub windivert_loaded: bool,
    pub paused_until_ms: Option<u64>,
    pub last_error: Option<String>,
}

impl Default for InterceptionStatus {
    fn default() -> Self {
        Self {
            active: false,
            state: ProtectionState::Disabled,
            mode: InterceptionMode::WinDivert,
            service_mode: ServiceMode::Embedded,
            is_admin: false,
            ca_installed: false,
            windivert_loaded: false,
            paused_until_ms: None,
            last_error: None,
        }
    }
}

/// Outcome of checking a URL or domain against the filter engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FilterDecision {
    Blocked {
        rule: String,
        filter_name: String,
        is_tracker: bool,
        block_type: LogBlockType,
    },
    Allowed,
}

// =============================================================================
// IPC Protocol (adguard-rust-svc <-> Desktop UI)
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", content = "payload")]
pub enum IpcRequest {
    Ping,
    GetStatus,
    GetConfig,
    UpdateConfig(EntireSettings),
    ToggleProtection { enabled: bool },
    PauseProtection { seconds: u64 },
    GetStats,
    GetStatisticsBreakdown { period: StatisticsPeriod },
    GetLogs { limit: usize },
    ClearLogs,
    UpdateFilters,
    AddUserRule { rule: String, is_dns: bool },
    AddCustomFilter {
        name: String,
        url: String,
        content: Option<String>,
        is_dns: bool,
        is_trusted: bool,
    },
    RemoveCustomFilter { id: String },
    ExportDiagnosticReport,
    InstallCaCert,
    UninstallCaCert,
    ResetConfig,
    ExportSettingsJson,
    ImportSettingsJson { json: String },
    GetDnsServers,
    // Auth & License
    GetLicenseState,
    StartAuthLogin { provider: AuthProvider, email: String, password: String },
    SubmitTwoFactor { session_id: String, code: String },
    ActivateLicenseKey { key: String },
    RefreshLicenseStatus,
    ExtendTrial { email: String },
    ResetLicense,
    // Updater
    GetUpdateInfo,
    CheckForUpdates { channel: UpdateChannel },
    DownloadUpdate,
    ApplyUpdate,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data")]
pub enum IpcResponse {
    Pong { version: String },
    Status(InterceptionStatus),
    Config(EntireSettings),
    Stats(ProtectionStats),
    Statistics(StatisticsBreakdown),
    Logs(Vec<FilterLogEntry>),
    DnsServers(Vec<DnsServerConfig>),
    SettingsJson(String),
    EntityUpdates(Vec<EntityUpdateResult>),
    Auth(AuthResult),
    License(LicenseState),
    Update(UpdateInfo),
    Ok,
    Error(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", content = "data")]
pub enum IpcEvent {
    FilterLog(FilterLogEntry),
    StatsUpdated(ProtectionStats),
    StatusUpdated(InterceptionStatus),
    LicenseUpdated(LicenseState),
    UpdateStateChanged(UpdateInfo),
}

// =============================================================================
// Utilities
// =============================================================================

/// Current UNIX timestamp in milliseconds.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Heuristic to classify whether a matched rule/filter relates to tracking.
pub fn looks_like_tracker(filter_name: &str, domain: &str) -> bool {
    let fname = filter_name.to_ascii_lowercase();
    if fname.contains("tracking") || fname.contains("privacy") || fname.contains("telemetry") {
        return true;
    }
    let d = domain.to_ascii_lowercase();
    [
        "analytics",
        "telemetry",
        "tracking",
        "tracker",
        "metrics",
        "pixel",
        "clarity.ms",
        "hotjar",
        "mixpanel",
        "amplitude",
        "segment.",
        "sentry",
    ]
    .iter()
    .any(|kw| d.contains(kw))
}
