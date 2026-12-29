import { invoke } from "@tauri-apps/api/core";
import { listen, UnlistenFn } from "@tauri-apps/api/event";
import type {
  AuthProvider,
  AuthResult,
  DnsServerConfig,
  EntireSettings,
  EntityUpdateResult,
  FilterLogEntry,
  InterceptionStatus,
  LicenseState,
  ProtectionStats,
  StatisticsBreakdown,
  StatisticsPeriod,
  UpdateChannel,
  UpdateInfo,
} from "./types";

const isTauri = () =>
  typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

const now = Date.now();
const day = 86400_000;

const DEMO_DNS_SERVERS: DnsServerConfig[] = [
  {
    id: "system-dns",
    name: "System DNS",
    provider: "System",
    description: "Uses your operating system or router default DNS server",
    protocol: "Dns",
    address: "system",
    is_custom: false,
    tags: ["Regular", "Default"],
  },
  {
    id: "adguard-doh",
    name: "AdGuard DNS",
    provider: "AdGuard",
    description: "Blocks ads, trackers, and phishing domains over HTTPS",
    protocol: "Doh",
    address: "https://dns.adguard-dns.com/dns-query",
    is_custom: false,
    tags: ["AdBlocking", "NoLogs", "Encrypted"],
  },
  {
    id: "adguard-unfiltered-doh",
    name: "AdGuard DNS Non-filtering",
    provider: "AdGuard",
    description: "Encrypted DNS without ad or tracker blocking",
    protocol: "Doh",
    address: "https://unfiltered.adguard-dns.com/dns-query",
    is_custom: false,
    tags: ["NoLogs", "Encrypted"],
  },
  {
    id: "adguard-family-doh",
    name: "AdGuard DNS Family",
    provider: "AdGuard",
    description: "Blocks ads, trackers, adult sites, and enables Safe Search",
    protocol: "Doh",
    address: "https://family.adguard-dns.com/dns-query",
    is_custom: false,
    tags: ["AdBlocking", "SafeSearch", "Encrypted"],
  },
  {
    id: "adguard-doq",
    name: "AdGuard DNS (DoQ)",
    provider: "AdGuard",
    description: "DNS-over-QUIC protocol preset",
    protocol: "Doq",
    address: "quic://dns.adguard-dns.com",
    is_custom: false,
    tags: ["AdBlocking", "DoQ"],
  },
  {
    id: "adguard-dot",
    name: "AdGuard DNS (DoT)",
    provider: "AdGuard",
    description: "DNS-over-TLS protocol preset",
    protocol: "Dot",
    address: "tls://dns.adguard-dns.com",
    is_custom: false,
    tags: ["AdBlocking", "DoT"],
  },
  {
    id: "adguard-dnscrypt",
    name: "AdGuard DNS (DNSCrypt)",
    provider: "AdGuard",
    description: "DNSCrypt encrypted protocol preset",
    protocol: "Dnscrypt",
    address:
      "sdns://AQMAAAAAAAAAETk0LjE0MC4xNC4xNDo1NDQzINErR_JS3PLCu_iZEIbq95zkSV2LFsigxDIuUso_OQhzIjIuZG5zY3J5cHQuZGVmYXVsdC5uczEuYWRndWFyZC5jb20",
    is_custom: false,
    tags: ["AdBlocking", "DNSCrypt"],
  },
  {
    id: "cloudflare-doh",
    name: "Cloudflare DNS (1.1.1.1)",
    provider: "Cloudflare",
    description: "Fast, privacy-first DNS-over-HTTPS resolver",
    protocol: "Doh",
    address: "https://cloudflare-dns.com/dns-query",
    is_custom: false,
    tags: ["NoLogs", "Encrypted"],
  },
  {
    id: "cloudflare-security-doh",
    name: "Cloudflare Malware Blocking",
    provider: "Cloudflare",
    description: "Blocks malware domains using Cloudflare security feed",
    protocol: "Doh",
    address: "https://security.cloudflare-dns.com/dns-query",
    is_custom: false,
    tags: ["Security", "Encrypted"],
  },
  {
    id: "quad9-doh",
    name: "Quad9",
    provider: "Quad9",
    description: "Blocks known malware and phishing domains",
    protocol: "Doh",
    address: "https://dns.quad9.net/dns-query",
    is_custom: false,
    tags: ["Security", "NoLogs", "Encrypted"],
  },
  {
    id: "google-doh",
    name: "Google Public DNS",
    provider: "Google",
    description: "Global public DNS-over-HTTPS resolver",
    protocol: "Doh",
    address: "https://dns.google/dns-query",
    is_custom: false,
    tags: ["Encrypted"],
  },
  {
    id: "mullvad-adblock-doh",
    name: "Mullvad Adblock DNS",
    provider: "Mullvad",
    description: "Strict no-logs DNS blocking ads and trackers",
    protocol: "Doh",
    address: "https://adblock.dns.mullvad.net/dns-query",
    is_custom: false,
    tags: ["AdBlocking", "NoLogs", "Encrypted"],
  },
  {
    id: "opendns-doh",
    name: "Cisco OpenDNS",
    provider: "OpenDNS",
    description: "Reliable DNS-over-HTTPS with phishing protection",
    protocol: "Doh",
    address: "https://doh.opendns.com/dns-query",
    is_custom: false,
    tags: ["Security", "Encrypted"],
  },
];

let previewConfig: EntireSettings = {
  schema_version: 8,
  protection_enabled: true,
  application: {
    run_on_startup: true,
    auto_update_enabled: true,
    language_code: "en",
    color_theme: "Dark",
    update_channel: "Release",
    filter_update_interval: "Default",
    log_level: "Info",
    send_telemetry: false,
  },
  adblocking: {
    enabled: true,
    basic_protection_enabled: true,
    block_search_ads_and_self_promotion: true,
    disable_windows_os_ads: false,
    auto_detect_language_filters: true,
    user_rules_enabled: true,
    website_allowlist: ["localhost"],
    filter_lists: [
      {
        id: "adguard-base",
        name: "AdGuard Base Filter",
        description: "Core ad blocking rules for web pages and media",
        url: "https://filters.adtidy.org/extension/ublock/filters/2.txt",
        enabled: true,
        rule_count: 54120,
        last_updated_ms: now - 3600_000,
        is_dns: false,
        is_trusted: true,
        is_custom: false,
        group: "Ad blocking",
      },
      {
        id: "adguard-mobile-ads",
        name: "AdGuard Mobile Ads Filter",
        description: "Blocks ads on mobile versions of websites and mobile web apps",
        url: "https://filters.adtidy.org/extension/ublock/filters/11.txt",
        enabled: false,
        rule_count: 14800,
        last_updated_ms: now - 8 * 3600_000,
        is_dns: false,
        is_trusted: true,
        is_custom: false,
        group: "Ad blocking",
      },
      {
        id: "adguard-search-ads",
        name: "AdGuard Search Ads & Self-Promotion",
        description: "Blocks search result ads and website self-promotion banners",
        url: "https://filters.adtidy.org/extension/ublock/filters/10.txt",
        enabled: true,
        rule_count: 8920,
        last_updated_ms: now - 3600_000,
        is_dns: false,
        is_trusted: true,
        is_custom: false,
        group: "Ad blocking",
      },
      {
        id: "adguard-tracking",
        name: "AdGuard Tracking Protection",
        description: "Blocks analytics, telemetry, and cross-site trackers",
        url: "https://filters.adtidy.org/extension/ublock/filters/3.txt",
        enabled: true,
        rule_count: 23190,
        last_updated_ms: now - 3600_000,
        is_dns: false,
        is_trusted: true,
        is_custom: false,
        group: "Privacy",
      },
      {
        id: "adguard-url-tracking",
        name: "AdGuard URL Tracking Filter",
        description: "Strips tracking parameters like utm_*, fbclid, and gclid from URLs",
        url: "https://filters.adtidy.org/extension/ublock/filters/17.txt",
        enabled: true,
        rule_count: 3420,
        last_updated_ms: now - 2 * 3600_000,
        is_dns: false,
        is_trusted: true,
        is_custom: false,
        group: "Privacy",
      },
      {
        id: "adguard-social",
        name: "AdGuard Social Media Filter",
        description: "Blocks Like buttons, share widgets, and embedded social trackers",
        url: "https://filters.adtidy.org/extension/ublock/filters/4.txt",
        enabled: false,
        rule_count: 11240,
        last_updated_ms: now - 12 * 3600_000,
        is_dns: false,
        is_trusted: true,
        is_custom: false,
        group: "Social",
      },
      {
        id: "adguard-cookie-notices",
        name: "AdGuard Cookie Notices Filter",
        description: "Blocks cookie consent banners and GDPR notices",
        url: "https://filters.adtidy.org/extension/ublock/filters/18.txt",
        enabled: false,
        rule_count: 29800,
        last_updated_ms: now - day,
        is_dns: false,
        is_trusted: true,
        is_custom: false,
        group: "Annoyances",
      },
      {
        id: "adguard-popups",
        name: "AdGuard Popups Filter",
        description: "Blocks newsletter sign-ups and intrusive popup overlays",
        url: "https://filters.adtidy.org/extension/ublock/filters/19.txt",
        enabled: false,
        rule_count: 16450,
        last_updated_ms: now - day,
        is_dns: false,
        is_trusted: true,
        is_custom: false,
        group: "Annoyances",
      },
      {
        id: "adguard-mobile-app-banners",
        name: "AdGuard Mobile App Banners Filter",
        description: "Blocks irritating banners promoting mobile apps",
        url: "https://filters.adtidy.org/extension/ublock/filters/20.txt",
        enabled: false,
        rule_count: 6820,
        last_updated_ms: now - day,
        is_dns: false,
        is_trusted: true,
        is_custom: false,
        group: "Annoyances",
      },
      {
        id: "adguard-widgets",
        name: "AdGuard Widgets Filter",
        description: "Blocks third-party widgets, support chats, and assistant boxes",
        url: "https://filters.adtidy.org/extension/ublock/filters/22.txt",
        enabled: false,
        rule_count: 7490,
        last_updated_ms: now - day,
        is_dns: false,
        is_trusted: true,
        is_custom: false,
        group: "Annoyances",
      },
      {
        id: "adguard-other-annoyances",
        name: "AdGuard Other Annoyances Filter",
        description: "Blocks miscellaneous annoying page elements and prompts",
        url: "https://filters.adtidy.org/extension/ublock/filters/21.txt",
        enabled: false,
        rule_count: 9120,
        last_updated_ms: now - day,
        is_dns: false,
        is_trusted: true,
        is_custom: false,
        group: "Annoyances",
      },
      // DNS blocklists
      {
        id: "adguard-dns",
        name: "AdGuard DNS Filter",
        description: "System-wide DNS blocklist for ads, trackers, and telemetry",
        url: "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
        enabled: true,
        rule_count: 68200,
        last_updated_ms: now - 7200_000,
        is_dns: true,
        is_trusted: true,
        is_custom: false,
        group: "DNS",
      },
      {
        id: "oisd-small",
        name: "OISD Blocklist (Small)",
        description: "Balanced domain-level blocklist with minimal false positives",
        url: "https://small.oisd.nl/",
        enabled: false,
        rule_count: 95400,
        last_updated_ms: now - day,
        is_dns: true,
        is_trusted: true,
        is_custom: false,
        group: "DNS",
      },
      {
        id: "hagezi-light",
        name: "HaGeZi Multi Light",
        description: "Lightweight multi-source DNS ad, tracker, and telemetry blocklist",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/light.txt",
        enabled: false,
        rule_count: 74200,
        last_updated_ms: now - day,
        is_dns: true,
        is_trusted: true,
        is_custom: false,
        group: "DNS",
      },
      {
        id: "stevenblack-hosts",
        name: "StevenBlack Hosts",
        description: "Unified hosts file combining adware and malware domains",
        url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
        enabled: false,
        rule_count: 82100,
        last_updated_ms: now - 2 * day,
        is_dns: true,
        is_trusted: false,
        is_custom: false,
        group: "DNS",
      },
      {
        id: "nocoin",
        name: "NoCoin Filter List",
        description: "Blocks browser-based cryptomining domains",
        url: "https://raw.githubusercontent.com/hoshsadiq/adblock-nocoin-list/master/hosts.txt",
        enabled: false,
        rule_count: 780,
        last_updated_ms: now - 3 * day,
        is_dns: true,
        is_trusted: true,
        is_custom: false,
        group: "DNS",
      },
    ],
    regional_filters: [
      { id: "reg-ar", language: "Arabic", filter_name: "AdGuard Arabic filter", url: "https://filters.adtidy.org/extension/ublock/filters/103.txt", enabled: true, last_updated_ms: now - 3 * 3600_000 },
      { id: "reg-bg", language: "Bulgarian", filter_name: "Bulgarian Adblock list", url: "https://filters.adtidy.org/extension/ublock/filters/103.txt", enabled: false, last_updated_ms: null },
      { id: "reg-zh", language: "Chinese", filter_name: "AdGuard Chinese filter", url: "https://filters.adtidy.org/extension/ublock/filters/224.txt", enabled: true, last_updated_ms: now - 3600_000 },
      { id: "reg-hr", language: "Croatian", filter_name: "AdGuard Croatian filter", url: "https://filters.adtidy.org/extension/ublock/filters/109.txt", enabled: false, last_updated_ms: null },
      { id: "reg-cs", language: "Czech", filter_name: "EasyList Czech and Slovak", url: "https://filters.adtidy.org/extension/ublock/filters/110.txt", enabled: false, last_updated_ms: null },
      { id: "reg-da", language: "Danish", filter_name: "Schacks Adblock Plus liste", url: "https://filters.adtidy.org/extension/ublock/filters/112.txt", enabled: false, last_updated_ms: null },
      { id: "reg-nl", language: "Dutch", filter_name: "AdGuard Dutch filter", url: "https://filters.adtidy.org/extension/ublock/filters/8.txt", enabled: false, last_updated_ms: now - 4 * day },
      { id: "reg-en", language: "English", filter_name: "AdGuard Base English filter", url: "https://filters.adtidy.org/extension/ublock/filters/2.txt", enabled: true, last_updated_ms: now - 3600_000 },
      { id: "reg-et", language: "Estonian", filter_name: "Eesti saitidele kohandatud filter", url: "https://filters.adtidy.org/extension/ublock/filters/212.txt", enabled: false, last_updated_ms: null },
      { id: "reg-fa", language: "Farsi, Tajik, Pashto", filter_name: "AdGuard Persian filter", url: "https://filters.adtidy.org/extension/ublock/filters/250.txt", enabled: true, last_updated_ms: now - 9 * day },
      { id: "reg-fi", language: "Finnish", filter_name: "Adblock List for Finland", url: "https://filters.adtidy.org/extension/ublock/filters/113.txt", enabled: false, last_updated_ms: null },
      { id: "reg-fo", language: "Faroese", filter_name: "Faroese Adblock List", url: "https://filters.adtidy.org/extension/ublock/filters/238.txt", enabled: false, last_updated_ms: null },
      { id: "reg-fr", language: "French", filter_name: "AdGuard French filter", url: "https://filters.adtidy.org/extension/ublock/filters/16.txt", enabled: true, last_updated_ms: now - 6 * day },
      { id: "reg-de", language: "German", filter_name: "AdGuard German filter", url: "https://filters.adtidy.org/extension/ublock/filters/6.txt", enabled: true, last_updated_ms: now - 2 * day },
      { id: "reg-el", language: "Greek", filter_name: "Greek AdBlock Filter", url: "https://filters.adtidy.org/extension/ublock/filters/114.txt", enabled: false, last_updated_ms: null },
      { id: "reg-he", language: "Hebrew", filter_name: "EasyList Hebrew", url: "https://filters.adtidy.org/extension/ublock/filters/108.txt", enabled: false, last_updated_ms: null },
      { id: "reg-hi", language: "Hindi", filter_name: "IndianList", url: "https://filters.adtidy.org/extension/ublock/filters/216.txt", enabled: false, last_updated_ms: null },
      { id: "reg-hu", language: "Hungarian", filter_name: "hufilter", url: "https://filters.adtidy.org/extension/ublock/filters/217.txt", enabled: false, last_updated_ms: null },
      { id: "reg-is", language: "Icelandic", filter_name: "Icelandic ABP List", url: "https://filters.adtidy.org/extension/ublock/filters/218.txt", enabled: false, last_updated_ms: null },
      { id: "reg-id", language: "Indonesian", filter_name: "ABPindo", url: "https://filters.adtidy.org/extension/ublock/filters/228.txt", enabled: false, last_updated_ms: null },
      { id: "reg-it", language: "Italian", filter_name: "AdGuard Italian filter", url: "https://filters.adtidy.org/extension/ublock/filters/25.txt", enabled: false, last_updated_ms: null },
      { id: "reg-ja", language: "Japanese", filter_name: "AdGuard Japanese filter", url: "https://filters.adtidy.org/extension/ublock/filters/7.txt", enabled: false, last_updated_ms: null },
      { id: "reg-ko", language: "Korean", filter_name: "AdGuard Korean filter", url: "https://filters.adtidy.org/extension/ublock/filters/227.txt", enabled: false, last_updated_ms: null },
      { id: "reg-lv", language: "Latvian", filter_name: "Latvian List", url: "https://filters.adtidy.org/extension/ublock/filters/220.txt", enabled: false, last_updated_ms: null },
      { id: "reg-lt", language: "Lithuanian", filter_name: "EasyList Lithuania", url: "https://filters.adtidy.org/extension/ublock/filters/219.txt", enabled: false, last_updated_ms: null },
      { id: "reg-mk", language: "Macedonian", filter_name: "Macedonian adBlock Filters", url: "https://filters.adtidy.org/extension/ublock/filters/221.txt", enabled: false, last_updated_ms: null },
      { id: "reg-no", language: "Norwegian", filter_name: "Dandelion Sprout's Nordic Filters", url: "https://filters.adtidy.org/extension/ublock/filters/222.txt", enabled: false, last_updated_ms: null },
      { id: "reg-pl", language: "Polish", filter_name: "AdGuard Polish filter", url: "https://filters.adtidy.org/extension/ublock/filters/225.txt", enabled: false, last_updated_ms: null },
      { id: "reg-pt", language: "Portuguese", filter_name: "AdGuard Portuguese filter", url: "https://filters.adtidy.org/extension/ublock/filters/23.txt", enabled: false, last_updated_ms: null },
      { id: "reg-ro", language: "Romanian", filter_name: "ROList", url: "https://filters.adtidy.org/extension/ublock/filters/226.txt", enabled: false, last_updated_ms: null },
      { id: "reg-ru", language: "Russian", filter_name: "AdGuard Russian filter", url: "https://filters.adtidy.org/extension/ublock/filters/1.txt", enabled: false, last_updated_ms: null },
      { id: "reg-sr", language: "Serbian", filter_name: "Dandelion Sprout's Serbo-Croatian List", url: "https://filters.adtidy.org/extension/ublock/filters/229.txt", enabled: false, last_updated_ms: null },
      { id: "reg-sk", language: "Slovak", filter_name: "EasyList Czech and Slovak", url: "https://filters.adtidy.org/extension/ublock/filters/110.txt", enabled: false, last_updated_ms: null },
      { id: "reg-es", language: "Spanish", filter_name: "AdGuard Spanish filter", url: "https://filters.adtidy.org/extension/ublock/filters/9.txt", enabled: false, last_updated_ms: null },
      { id: "reg-sv", language: "Swedish", filter_name: "Frellwit's Swedish Filter", url: "https://filters.adtidy.org/extension/ublock/filters/231.txt", enabled: false, last_updated_ms: null },
      { id: "reg-th", language: "Thai", filter_name: "EasyList Thailand", url: "https://filters.adtidy.org/extension/ublock/filters/232.txt", enabled: false, last_updated_ms: null },
      { id: "reg-tr", language: "Turkish", filter_name: "AdGuard Turkish filter", url: "https://filters.adtidy.org/extension/ublock/filters/13.txt", enabled: false, last_updated_ms: null },
      { id: "reg-uk", language: "Ukrainian", filter_name: "AdGuard Ukrainian filter", url: "https://filters.adtidy.org/extension/ublock/filters/23.txt", enabled: false, last_updated_ms: null },
      { id: "reg-vi", language: "Vietnamese", filter_name: "ABPVN List", url: "https://filters.adtidy.org/extension/ublock/filters/234.txt", enabled: false, last_updated_ms: null },
      { id: "reg-other", language: "Other", filter_name: "Other regional community filters", url: "https://filters.adtidy.org/extension/ublock/filters/249.txt", enabled: false, last_updated_ms: null },
    ],
    user_rules: ["! Add custom AdGuard/EasyList/uBO rules below"],
  },
  tracking: {
    enabled: true,
    level: "Standard",
    general: {
      block_trackers: true,
      strip_url_params: true,
      hide_search_queries: false,
      send_dnt: true,
      send_sec_gpc: true,
    },
    tracking_methods: {
      block_third_party_cookies: false,
      third_party_cookies_ttl_min: 180,
      block_first_party_cookies: false,
      first_party_cookies_ttl_min: 4320,
      disable_third_party_cache: true,
      block_third_party_authorization: false,
    },
    browser_api: {
      prevent_webrtc_ip_leak: false,
      block_push_api: false,
      block_location_api: false,
    },
    windows_tracking: {
      disable_windows_telemetry: true,
      disable_windows_recall: false,
      turn_off_advertising_id: true,
      disable_windows_defender_samples: false,
      disable_wap_push_routing: false,
    },
    misc: {
      hide_referer: true,
      custom_referer: "",
      hide_user_agent: false,
      custom_user_agent: "",
      hide_user_agent_hints: true,
      mask_ip: false,
      custom_ip: "",
      remove_x_client_data: true,
      anti_dpi: {
        enabled: false,
        http_space_juggling: false,
        client_hello_split_size: 40,
        client_hello_strategy: "SplitTlsRecordAtStartOfSni",
        http_split_size: 40,
      },
    },
  },
  annoyances: {
    enabled: false,
    consented: false,
    block_cookie_notices: true,
    block_popups: true,
    block_mobile_app_banners: true,
    block_widgets: true,
    block_support_chats: false,
    block_other_annoyances: false,
  },
  dns: {
    enabled: true,
    selected_server_id: "system-dns",
    custom_servers: [],
    dns_filters_enabled: true,
    dns_user_rules_enabled: true,
    dns_allowlist: [],
    dns_blocklist: [],
    dns_user_rules: ["! Block, unblock, or redirect domains with DNS rules", "! Example: ||ads.example.com^"],
    dns_port: 5353,
  },
  browsing_security: {
    enabled: true,
    notify_blocked: true,
    sound_notifications: false,
    send_anonymous_stats: false,
  },
  parental_control: {
    enabled: false,
    block_adult_websites: false,
    safe_search: false,
    block_exe_downloads: false,
    password_protected: false,
    password_hash: null,
    allowlist: [],
    blocklist: [],
  },
  extensions: {
    enabled: true,
    auto_detect: true,
    extensions: [
      {
        id: "adguard-assistant-beta",
        name: "AdGuard Assistant (Beta)",
        version: "4.4.18-beta.0",
        enabled: false,
        description: "Legacy in-page assistant widget for managing filtering on any website.",
        homepage: "https://adguard.com",
        unsafe_csp: false,
        ext_type: "Userscript",
        content: "// ==UserScript==\n// @name AdGuard Assistant (Beta)\n// @version 4.4.18-beta.0\n// ==/UserScript==\n",
      },
      {
        id: "adguard-extra-beta",
        name: "AdGuard Extra (Beta)",
        version: "1.1.44-beta.1",
        enabled: true,
        description: "Handles complex ads, ad re-injection, and anti-adblock circumvention.",
        homepage: "https://adguard.com",
        unsafe_csp: false,
        ext_type: "Userscript",
        content: "// ==UserScript==\n// @name AdGuard Extra (Beta)\n// @version 1.1.44-beta.1\n// ==/UserScript==\n",
      },
      {
        id: "adguard-popup-blocker-beta",
        name: "AdGuard Popup Blocker (Beta)",
        version: "2.5.120-beta.1",
        enabled: true,
        description: "Blocks unwanted popup windows and pop-under tabs across websites.",
        homepage: "https://adguard.com",
        unsafe_csp: false,
        ext_type: "Userscript",
        content: "// ==UserScript==\n// @name AdGuard Popup Blocker (Beta)\n// @version 2.5.120-beta.1\n// ==/UserScript==\n",
      },
    ],
  },
  network: {
    interception_mode: "WinDivert",
    driver_preference: "WinDivert",
    use_as_http_proxy: false,
    http_proxy_port: 8080,
    https_proxy_port: 8443,
    https_filtering_enabled: true,
    filter_ev_certificates: "None",
    https_exclusions: ["bankofamerica.com", "paypal.com"],
    ev_exclusions: [],
    outbound_proxy_mode: "SystemDefault",
    manual_proxy: {
      proxy_type: "Http",
      host: "",
      port: 8080,
      username: "",
      password: "",
    },
  },
  apps_management: {
    filter_unknown_apps_by_default: true,
    apps: [
      { id: "chrome", name: "Google Chrome", executable: "chrome.exe", category: "Browsers", route_traffic: true, filter_traffic: true, filter_https: true },
      { id: "msedge", name: "Microsoft Edge", executable: "msedge.exe", category: "Browsers", route_traffic: true, filter_traffic: true, filter_https: true },
      { id: "firefox", name: "Mozilla Firefox", executable: "firefox.exe", category: "Browsers", route_traffic: true, filter_traffic: true, filter_https: true },
      { id: "discord", name: "Discord", executable: "Discord.exe", category: "MyApps", route_traffic: true, filter_traffic: true, filter_https: false },
    ],
  },
  advanced: {
    use_redirect_driver: true,
    filter_localhost: false,
    show_quic: false,
    enable_http3_filtering: true,
    compress_http_body: false,
    block_java: false,
    block_flash: true,
    tcp_keepalive_enabled: true,
    tcp_keepalive_idle_secs: 0,
    tcp_keepalive_timeout_secs: 0,
    anti_dpi_fragment_delay_ms: 0,
    anti_dpi_increase_first_packet_size: false,
    enforce_certificate_transparency: true,
    enable_ocsp_check: true,
    enable_ech: false,
    dns_servfail_on_failure: false,
    dns_timeout_ms: 5000,
    filter_secure_dns: true,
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
  },
};

let previewActive = true;

export const api = {
  getStatus: async (): Promise<InterceptionStatus> =>
    isTauri()
      ? invoke("get_status")
      : {
          active: previewActive,
          state: previewActive ? "Enabled" : "Disabled",
          mode: previewConfig.network.interception_mode,
          service_mode: "Embedded",
          is_admin: false,
          ca_installed: false,
          windivert_loaded: false,
          paused_until_ms: null,
          last_error:
            "Browser preview mode — launch the Tauri desktop app for live filtering.",
        },
  getConfig: async (): Promise<EntireSettings> =>
    isTauri() ? invoke("get_config") : structuredClone(previewConfig),
  updateConfig: async (config: EntireSettings): Promise<InterceptionStatus> => {
    if (!isTauri()) {
      previewConfig = structuredClone(config);
      return api.getStatus();
    }
    return invoke("update_config", { config });
  },
  toggleProtection: async (enabled: boolean): Promise<InterceptionStatus> => {
    if (!isTauri()) {
      previewActive = enabled;
      previewConfig.protection_enabled = enabled;
      return api.getStatus();
    }
    return invoke("toggle_protection", { enabled });
  },
  pauseProtection: (seconds: number): Promise<InterceptionStatus> =>
    isTauri() ? invoke("pause_protection", { seconds }) : api.getStatus(),
  getStats: (): Promise<ProtectionStats> =>
    isTauri()
      ? invoke("get_stats")
      : Promise.resolve({
          ads_blocked: 0,
          trackers_blocked: 0,
          threats_blocked: 0,
          dns_blocked: 0,
          total_requests: 0,
          bytes_saved: 0,
          uptime_secs: 0,
        }),
  getStatisticsBreakdown: (
    period: StatisticsPeriod
  ): Promise<StatisticsBreakdown> =>
    isTauri()
      ? invoke("get_statistics_breakdown", { period })
      : Promise.resolve({
          period,
          summary: {
            ads_blocked: 0,
            trackers_blocked: 0,
            threats_blocked: 0,
            dns_blocked: 0,
            total_requests: 0,
            bytes_saved: 0,
            uptime_secs: 0,
          },
          top_domains: [],
          top_companies: [],
          top_apps: [],
        }),
  getLogs: (limit = 500): Promise<FilterLogEntry[]> =>
    isTauri() ? invoke("get_logs", { limit }) : Promise.resolve([]),
  clearLogs: (): Promise<void> =>
    isTauri() ? invoke("clear_logs") : Promise.resolve(),
  updateFilters: async (): Promise<EntityUpdateResult[]> => {
    if (!isTauri()) {
      const ts = Date.now();
      previewConfig.adblocking.filter_lists = previewConfig.adblocking.filter_lists.map((f) =>
        f.enabled ? { ...f, last_updated_ms: ts } : f
      );
      return previewConfig.adblocking.filter_lists.map((f) => ({
        entity_type: "Filter" as const,
        name: f.name,
        version: f.enabled ? `${f.rule_count.toLocaleString()} rules` : null,
        status: f.enabled ? ("SuccessfullyUpdated" as const) : ("Disabled" as const),
      }));
    }
    return invoke("update_filters");
  },
  addUserRule: async (rule: string, isDns = false): Promise<EntireSettings> => {
    if (!isTauri()) {
      if (isDns) previewConfig.dns.dns_user_rules.push(rule);
      else previewConfig.adblocking.user_rules.push(rule);
      return structuredClone(previewConfig);
    }
    return invoke("add_user_rule", { rule, isDns });
  },
  addCustomFilter: async (params: {
    name: string;
    url: string;
    content?: string | null;
    isDns: boolean;
    isTrusted: boolean;
  }): Promise<EntireSettings> => {
    if (!isTauri()) {
      const raw = params.content ?? "";
      const ruleCount = raw
        ? raw.split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith("!")).length
        : 0;
      previewConfig.adblocking.filter_lists.push({
        id: `custom-${Date.now()}`,
        name: params.name.trim() || (params.isDns ? "Custom DNS Filter" : "Custom Filter"),
        description: params.url.trim()
          ? `Imported from ${params.url.trim()}`
          : "Imported from local file",
        url: params.url.trim(),
        enabled: true,
        rule_count: ruleCount,
        last_updated_ms: Date.now(),
        is_dns: params.isDns,
        is_trusted: params.isTrusted,
        is_custom: true,
        group: params.isDns ? "DNS" : "Custom",
      });
      return structuredClone(previewConfig);
    }
    return invoke("add_custom_filter", {
      name: params.name,
      url: params.url,
      content: params.content ?? null,
      isDns: params.isDns,
      isTrusted: params.isTrusted,
    });
  },
  removeCustomFilter: async (id: string): Promise<EntireSettings> => {
    if (!isTauri()) {
      previewConfig.adblocking.filter_lists = previewConfig.adblocking.filter_lists.filter(
        (f) => f.id !== id
      );
      return structuredClone(previewConfig);
    }
    return invoke("remove_custom_filter", { id });
  },
  exportDiagnosticReport: async (): Promise<string> => {
    if (!isTauri()) {
      return JSON.stringify(
        {
          app: "AdGuard Rust (Preview)",
          version: "0.1.0",
          generated_at: new Date().toISOString(),
          enabled_filters: previewConfig.adblocking.filter_lists
            .filter((f) => f.enabled)
            .map((f) => f.name),
          enabled_regional_filters: previewConfig.adblocking.regional_filters
            .filter((r) => r.enabled)
            .map((r) => r.language),
          enabled_extensions: previewConfig.extensions.extensions
            .filter((e) => e.enabled)
            .map((e) => e.name),
          dns_server_id: previewConfig.dns.selected_server_id,
          update_channel: previewConfig.application.update_channel,
        },
        null,
        2
      );
    }
    return invoke("export_diagnostic_report");
  },
  getDnsServers: async (): Promise<DnsServerConfig[]> =>
    isTauri()
      ? invoke("get_dns_servers")
      : [...DEMO_DNS_SERVERS, ...previewConfig.dns.custom_servers],
  installCaCert: (): Promise<InterceptionStatus> =>
    isTauri() ? invoke("install_ca_cert") : api.getStatus(),
  uninstallCaCert: (): Promise<InterceptionStatus> =>
    isTauri() ? invoke("uninstall_ca_cert") : api.getStatus(),
  resetConfig: (): Promise<InterceptionStatus> =>
    isTauri() ? invoke("reset_config") : api.getStatus(),
  exportSettingsJson: (): Promise<string> =>
    isTauri()
      ? invoke("export_settings_json")
      : Promise.resolve(JSON.stringify(previewConfig, null, 2)),
  importSettingsJson: (json: string): Promise<InterceptionStatus> =>
    isTauri() ? invoke("import_settings_json", { json }) : api.getStatus(),
  // Auth & License
  getLicenseState: (): Promise<LicenseState> =>
    isTauri()
      ? invoke("get_license_state")
      : Promise.resolve({
          status: "Active",
          license_type: "Standard",
          license_key: null,
          user_email: null,
          trial_status: null,
          trial_extended: false,
          active_devices: 1,
          max_devices: 1,
          expiration_date_ms: null,
          days_to_expire: 0,
          subscription: null,
          last_verified_ms: Date.now(),
          backend_mode: "Local License",
          message: null,
        }),
  startAuthLogin: (
    provider: AuthProvider,
    email: string,
    password: string
  ): Promise<AuthResult> =>
    invoke("start_auth_login", { provider, email, password }),
  submitTwoFactor: (sessionId: string, code: string): Promise<AuthResult> =>
    invoke("submit_two_factor", { sessionId, code }),
  activateLicenseKey: (key: string): Promise<LicenseState> => {
    if (isTauri()) {
      return invoke("activate_license_key", { key });
    }
    const normalized = key.trim().toUpperCase();
    const isLifetime = normalized === "ADG-FAM-LIFE";
    const isValid = normalized === "ADG-PRO-2026" || isLifetime;
    if (!isValid) {
      return Promise.resolve({
        status: "Active",
        license_type: "Standard",
        license_key: null,
        user_email: null,
        trial_status: null,
        trial_extended: false,
        active_devices: 1,
        max_devices: 1,
        expiration_date_ms: null,
        days_to_expire: 0,
        subscription: null,
        last_verified_ms: Date.now(),
        backend_mode: "Local License",
        message: "Use ADG-PRO-2026 or ADG-FAM-LIFE to activate.",
      });
    }
    return Promise.resolve({
      status: "Active",
      license_type: isLifetime ? "Lifetime" : "Personal",
      license_key: normalized,
      user_email: null,
      trial_status: null,
      trial_extended: false,
      active_devices: isLifetime ? 2 : 1,
      max_devices: isLifetime ? 9 : 3,
      expiration_date_ms: isLifetime ? null : Date.now() + 365 * 86400 * 1000,
      days_to_expire: isLifetime ? 0 : 365,
      subscription: isLifetime
        ? null
        : { state: "Active", duration: "Yearly", next_bill_date_ms: Date.now() + 365 * 86400 * 1000 },
      last_verified_ms: Date.now(),
      backend_mode: "Local License",
      message: isLifetime
        ? "Family Lifetime license activated."
        : "Personal license activated.",
    });
  },
  refreshLicenseStatus: (): Promise<LicenseState> =>
    isTauri()
      ? invoke("refresh_license_status")
      : Promise.resolve({
          status: "Active",
          license_type: "Standard",
          license_key: null,
          user_email: null,
          trial_status: null,
          trial_extended: false,
          active_devices: 1,
          max_devices: 1,
          expiration_date_ms: null,
          days_to_expire: 0,
          subscription: null,
          last_verified_ms: Date.now(),
          backend_mode: "Local License",
          message: null,
        }),
  extendTrial: (email: string): Promise<LicenseState> =>
    invoke("extend_trial", { email }),
  resetLicense: (): Promise<LicenseState> =>
    isTauri()
      ? invoke("reset_license")
      : Promise.resolve({
          status: "Active",
          license_type: "Standard",
          license_key: null,
          user_email: null,
          trial_status: null,
          trial_extended: false,
          active_devices: 1,
          max_devices: 1,
          expiration_date_ms: null,
          days_to_expire: 0,
          subscription: null,
          last_verified_ms: Date.now(),
          backend_mode: "Local License",
          message: null,
        }),
  // Updater
  getUpdateInfo: (): Promise<UpdateInfo> =>
    isTauri()
      ? invoke("get_update_info")
      : Promise.resolve({
          channel: "Release",
          current_version: "0.1.0",
          available_version: null,
          version_title: "Up to date on Release channel",
          release_notes: null,
          download_url: null,
          page_url: null,
          forced: false,
          major: false,
          state: "Idle",
          progress_pct: 0,
          last_checked_ms: null,
          error: null,
        }),
  checkForUpdates: (channel: UpdateChannel): Promise<UpdateInfo> =>
    invoke("check_for_updates", { channel }),
  downloadUpdate: (): Promise<UpdateInfo> => invoke("download_update"),
  applyUpdate: (): Promise<UpdateInfo> => invoke("apply_update"),
  // Events
  onFilterLog: (cb: (entry: FilterLogEntry) => void): Promise<UnlistenFn> =>
    isTauri()
      ? listen<FilterLogEntry>("filter-log", (e) => cb(e.payload))
      : Promise.resolve(() => {}),
  onStatsUpdated: (cb: (stats: ProtectionStats) => void): Promise<UnlistenFn> =>
    isTauri()
      ? listen<ProtectionStats>("stats-updated", (e) => cb(e.payload))
      : Promise.resolve(() => {}),
  onStatusUpdated: (
    cb: (status: InterceptionStatus) => void
  ): Promise<UnlistenFn> =>
    isTauri()
      ? listen<InterceptionStatus>("status-updated", (e) => cb(e.payload))
      : Promise.resolve(() => {}),
  onNavigate: (cb: (tab: string) => void): Promise<UnlistenFn> =>
    isTauri()
      ? listen<string>("navigate", (e) => cb(e.payload))
      : Promise.resolve(() => {}),
};
