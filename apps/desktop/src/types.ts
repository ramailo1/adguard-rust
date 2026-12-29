export type InterceptionMode = "WinDivert" | "SystemProxy";
export type DriverPreference = "WinDivert" | "Wfp" | "Tdi" | "SockFilter";
export type ServiceMode = "Embedded" | "RemoteService";
export type UpdateChannel = "Release" | "Beta" | "Nightly";
export type ColorTheme = "Dark" | "Light" | "Auto";
export type FilterUpdateInterval =
  | "Default"
  | "Hour1"
  | "Hour3"
  | "Hour6"
  | "Hour12"
  | "Hour24"
  | "Hour48"
  | "Disabled";
export type LogLevel = "Info" | "Debug";
export type TrackingSettingsLevel = "Standard" | "High" | "Extreme" | "Custom";
export type ClientHelloSplitStrategy =
  | "SplitPacketAtSpecifiedOffset"
  | "SplitTlsRecordAtSpecifiedOffset"
  | "SplitTlsRecordAtStartOfSni"
  | "SplitTlsRecordAtEndOfSni"
  | "SplitTlsRecordAtMiddleOfSni"
  | "SplitTlsRecordAtRandomPlaceOfSni";
export type DnsServerProtocol = "Dns" | "Dnscrypt" | "Doh" | "Dot" | "Doq";
export type DnsBlockingMode =
  | "Refused"
  | "NxDomain"
  | "Address"
  | "UnspecifiedAddress";
export type DnsFallbackMode = "None" | "System" | "Custom";
export type SecureDnsFilteringMethod =
  | "FilterTransparently"
  | "RedirectToChosenDnsServer";
export type FilterEvCertificateMode = "None" | "All" | "Selected";
export type ProxySettingsType = "NoProxy" | "SystemDefault" | "Manual";
export type ProxyType = "Http" | "Https" | "Socks5";
export type ApplicationCategory =
  | "MyApps"
  | "Browsers"
  | "SystemApps"
  | "Other";
export type ExtensionType = "Userscript" | "Userstyle";
export type LogProtocol = "HTTP" | "HTTPS" | "DNS";
export type LogAction = "Blocked" | "Allowed" | "Modified";
export type StatisticsPeriod = "Hours24" | "Days7" | "Days14" | "AllTime";
export type ProtectionState =
  | "Enabled"
  | "Enabling"
  | "Disabled"
  | "Disabling"
  | "Paused"
  | "Error"
  | "Restarting";

export interface FilterListConfig {
  id: string;
  name: string;
  description: string;
  url: string;
  enabled: boolean;
  rule_count: number;
  last_updated_ms: number | null;
  is_dns: boolean;
  is_trusted: boolean;
  is_custom: boolean;
  group: string;
}

export interface DnsServerConfig {
  id: string;
  name: string;
  provider: string;
  description: string;
  protocol: DnsServerProtocol;
  address: string;
  is_custom: boolean;
  tags: string[];
}

export interface ExtensionItem {
  id: string;
  name: string;
  version: string;
  enabled: boolean;
  description: string;
  homepage: string;
  unsafe_csp: boolean;
  ext_type: ExtensionType;
  content: string;
}

export interface FilteredAppConfig {
  id: string;
  name: string;
  executable: string;
  category: ApplicationCategory;
  route_traffic: boolean;
  filter_traffic: boolean;
  filter_https: boolean;
}

export interface RegionalFilterConfig {
  id: string;
  language: string;
  filter_name: string;
  url: string;
  enabled: boolean;
  last_updated_ms: number | null;
}

export interface EntireSettings {
  schema_version: number;
  protection_enabled: boolean;
  application: {
    run_on_startup: boolean;
    auto_update_enabled: boolean;
    language_code: string;
    color_theme: ColorTheme;
    update_channel: UpdateChannel;
    filter_update_interval: FilterUpdateInterval;
    log_level: LogLevel;
    send_telemetry: boolean;
  };
  adblocking: {
    enabled: boolean;
    basic_protection_enabled: boolean;
    block_search_ads_and_self_promotion: boolean;
    disable_windows_os_ads: boolean;
    auto_detect_language_filters: boolean;
    user_rules_enabled: boolean;
    website_allowlist: string[];
    filter_lists: FilterListConfig[];
    regional_filters: RegionalFilterConfig[];
    user_rules: string[];
  };
  tracking: {
    enabled: boolean;
    level: TrackingSettingsLevel;
    general: {
      block_trackers: boolean;
      strip_url_params: boolean;
      hide_search_queries: boolean;
      send_dnt: boolean;
      send_sec_gpc: boolean;
    };
    tracking_methods: {
      block_third_party_cookies: boolean;
      third_party_cookies_ttl_min: number;
      block_first_party_cookies: boolean;
      first_party_cookies_ttl_min: number;
      disable_third_party_cache: boolean;
      block_third_party_authorization: boolean;
    };
    browser_api: {
      prevent_webrtc_ip_leak: boolean;
      block_push_api: boolean;
      block_location_api: boolean;
    };
    windows_tracking: {
      disable_windows_telemetry: boolean;
      disable_windows_recall: boolean;
      turn_off_advertising_id: boolean;
      disable_windows_defender_samples: boolean;
      disable_wap_push_routing: boolean;
    };
    misc: {
      hide_referer: boolean;
      custom_referer: string;
      hide_user_agent: boolean;
      custom_user_agent: string;
      hide_user_agent_hints: boolean;
      mask_ip: boolean;
      custom_ip: string;
      remove_x_client_data: boolean;
      anti_dpi: {
        enabled: boolean;
        http_space_juggling: boolean;
        client_hello_split_size: number;
        client_hello_strategy: ClientHelloSplitStrategy;
        http_split_size: number;
      };
    };
  };
  annoyances: {
    enabled: boolean;
    consented: boolean;
    block_cookie_notices: boolean;
    block_popups: boolean;
    block_mobile_app_banners: boolean;
    block_widgets: boolean;
    block_support_chats: boolean;
    block_other_annoyances: boolean;
  };
  dns: {
    enabled: boolean;
    selected_server_id: string;
    custom_servers: DnsServerConfig[];
    dns_filters_enabled: boolean;
    dns_user_rules_enabled: boolean;
    dns_allowlist: string[];
    dns_blocklist: string[];
    dns_user_rules: string[];
    dns_port: number;
  };
  browsing_security: {
    enabled: boolean;
    notify_blocked: boolean;
    sound_notifications: boolean;
    send_anonymous_stats: boolean;
  };
  parental_control: {
    enabled: boolean;
    block_adult_websites: boolean;
    safe_search: boolean;
    block_exe_downloads: boolean;
    password_protected: boolean;
    password_hash: string | null;
    allowlist: string[];
    blocklist: string[];
  };
  extensions: {
    enabled: boolean;
    auto_detect: boolean;
    extensions: ExtensionItem[];
  };
  network: {
    interception_mode: InterceptionMode;
    driver_preference: DriverPreference;
    use_as_http_proxy: boolean;
    http_proxy_port: number;
    https_proxy_port: number;
    https_filtering_enabled: boolean;
    filter_ev_certificates: FilterEvCertificateMode;
    https_exclusions: string[];
    ev_exclusions: string[];
    outbound_proxy_mode: ProxySettingsType;
    manual_proxy: {
      proxy_type: ProxyType;
      host: string;
      port: number;
      username: string;
      password: string;
    };
  };
  apps_management: {
    filter_unknown_apps_by_default: boolean;
    apps: FilteredAppConfig[];
  };
  advanced: Record<string, boolean | number | string | string[]>;
}

export type UpdateState =
  | "Idle"
  | "Checking"
  | "Available"
  | "Downloading"
  | "ReadyToUpdate"
  | "Updating"
  | "Error";

export interface UpdateInfo {
  channel: UpdateChannel;
  current_version: string;
  available_version: string | null;
  version_title: string | null;
  release_notes: string | null;
  download_url: string | null;
  page_url: string | null;
  forced: boolean;
  major: boolean;
  state: UpdateState;
  progress_pct: number;
  last_checked_ms: number | null;
  error: string | null;
}

export interface EntityUpdateResult {
  entity_type: "Filter" | "Extension" | "BrowsingSecurityDatabase";
  name: string;
  version: string | null;
  status:
    | "UpToDate"
    | "SuccessfullyUpdated"
    | "FailedToCheck"
    | "FailedToUpdate"
    | "Disabled";
}

export type AuthProvider = "Email" | "Google" | "Apple" | "Facebook";
export type AuthSessionStatus =
  | "Idle"
  | "Pending"
  | "TwoFactorRequired"
  | "Authenticated"
  | "UserBlocked"
  | "NoEligibleKeys"
  | "InvalidCredentials"
  | "InvalidTwoFactorCode";

export interface LicenseState {
  status:
    | "Active"
    | "Trial"
    | "Expired"
    | "WrongKey"
    | "AlreadyActivated"
    | "Blocked"
    | "NotExist";
  license_type: "Standard" | "Personal" | "Family" | "Bonus" | "Beta" | "Lifetime";
  license_key: string | null;
  user_email: string | null;
  trial_status: string | null;
  trial_extended: boolean;
  active_devices: number;
  max_devices: number;
  expiration_date_ms: number | null;
  days_to_expire: number;
  subscription: {
    state: "Active" | "PastDue" | "Paused" | "Deleted";
    duration: string;
    next_bill_date_ms: number | null;
  } | null;
  last_verified_ms: number;
  backend_mode: string;
  message: string | null;
}

export interface AuthResult {
  status: AuthSessionStatus;
  session_id: string | null;
  email: string | null;
  provider: AuthProvider;
  message: string | null;
  license: LicenseState | null;
}

export interface ProtectionStats {
  ads_blocked: number;
  trackers_blocked: number;
  threats_blocked: number;
  dns_blocked: number;
  total_requests: number;
  bytes_saved: number;
  uptime_secs: number;
}

export interface StatBucket {
  name: string;
  total: number;
  blocked: number;
  bytes_saved: number;
}

export interface StatisticsBreakdown {
  period: StatisticsPeriod;
  summary: ProtectionStats;
  top_domains: StatBucket[];
  top_companies: StatBucket[];
  top_apps: StatBucket[];
}

export interface FilterLogEntry {
  id: number;
  timestamp_ms: number;
  protocol: LogProtocol;
  method_or_qtype: string;
  domain: string;
  url: string;
  action: LogAction;
  block_type: string;
  is_third_party: boolean;
  rule: string | null;
  filter_list: string | null;
  process_name: string | null;
  status_code: number | null;
  tls_version: string | null;
  cert_issuer: string | null;
  client_hello_encrypted: boolean;
  request_headers: Record<string, string>;
  response_headers: Record<string, string>;
  size_bytes: number;
}

export interface InterceptionStatus {
  active: boolean;
  state: ProtectionState;
  mode: InterceptionMode;
  service_mode: ServiceMode;
  is_admin: boolean;
  ca_installed: boolean;
  windivert_loaded: boolean;
  paused_until_ms: number | null;
  last_error: string | null;
}
