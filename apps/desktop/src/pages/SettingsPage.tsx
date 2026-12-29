import { useState } from "react";
import {
  ArrowLeft,
  ChevronRight,
  Download,
  RotateCcw,
  Search,
  Upload,
} from "lucide-react";
import { api } from "../api";
import { Toggle } from "../components/UiPrimitives";
import type {
  AuthProvider,
  DriverPreference,
  EntireSettings,
  FilterEvCertificateMode,
  InterceptionStatus,
  LicenseState,
  ProxySettingsType,
  ProxyType,
  UpdateChannel,
} from "../types";

export type SettingsSubTab =
  | "general"
  | "network"
  | "license"
  | "advanced"
  | "about";

type NetworkSubView = "main" | "https" | "ev" | "proxy" | "driver";

interface AdvSettingDef {
  key: string;
  title: string;
  desc: string;
  warning?: string;
}

const ADVANCED_SECTIONS: { title: string; items: AdvSettingDef[] }[] = [
  {
    title: "Filtering",
    items: [
      { key: "use_redirect_driver", title: "Use redirect driver mode", desc: "Redirects all traffic to the local proxy server for filtering. When turned off, filters traffic without redirecting." },
      { key: "filter_localhost", title: "Filter localhost", desc: "Filters loopback connections." },
      { key: "show_quic", title: "Show QUIC in the filtering log", desc: "Includes QUIC records for blocked requests in the filtering log." },
      { key: "enable_http3_filtering", title: "Filter HTTP/3", desc: "Filters traffic sent over HTTP/3, the latest version of HTTP based on QUIC." },
      { key: "compress_http_body", title: "Compress HTTP response body", desc: "Reduces the size of the HTTP response body using the original algorithm or GZip." },
      { key: "block_java", title: "Block Java", desc: "Disables Java plugins on websites and web services. Does not disable JavaScript." },
      { key: "block_flash", title: "Block Flash", desc: "Enhances protection and speeds up website loading by blocking Flash Player support." },
      { key: "tcp_keepalive_enabled", title: "TCP keepalive for outgoing sockets", desc: "Sends a keepalive probe after the specified time interval." },
    ],
  },
  {
    title: "Tracking protection",
    items: [
      { key: "anti_dpi_increase_first_packet_size", title: "Increase first packet size", desc: "Increases the size of the first packet in a connection to several kilobytes." },
    ],
  },
  {
    title: "HTTPS filtering",
    items: [
      { key: "enforce_certificate_transparency", title: "Check certificate transparency", desc: "Validates the authenticity of all domain certificates against Chrome Certificate Transparency Policy." },
      { key: "enable_ocsp_check", title: "OCSP checking", desc: "Automatically checks the revocation status of SSL certificates." },
      { key: "enable_ech", title: "Encrypted Client Hello", desc: "Uses the local DNS proxy to look up ECH configs and encrypts ClientHellos if necessary." },
    ],
  },
  {
    title: "DNS protection",
    items: [
      { key: "dns_servfail_on_failure", title: "SERVFAIL failure response", desc: "Sends a SERVFAIL response if all upstreams, including fallback ones, fail to reply." },
      { key: "filter_secure_dns", title: "Filter secure DNS", desc: "Filters encrypted DNS requests in addition to plain DNS requests." },
      { key: "enable_dns_transparent", title: "Transparent DNS filtering", desc: "Filters plain DNS requests without redirecting them to the DNS proxy when System DNS is selected." },
      { key: "block_ech", title: "Block Encrypted Client Hello", desc: "Strips Encrypted Client Hello (ECH) parameters from responses." },
      { key: "enable_http3_for_dns", title: "Use HTTP/3 for DNS-over-HTTPS", desc: "Speeds up connection by using HTTP/3 for DNS-over-HTTPS upstreams." },
      { key: "enable_parallel_upstream_queries", title: "Query DNS upstreams in parallel", desc: "Speeds up resolving by sending requests to all servers simultaneously." },
    ],
  },
  {
    title: "Miscellaneous",
    items: [
      { key: "enable_popup_notifications", title: "Receive AdGuard pop-up notifications", desc: "Displays desktop pop-up notifications." },
      { key: "enable_filter_update_notifications", title: "Get notified about automatic filter and userscript updates", desc: "Shows notifications after background updates." },
      { key: "abp_subscribe_intercept", title: "Automatically intercept filter subscription URLs", desc: "Intercepts abp:subscribe links and opens a custom filter dialog." },
      { key: "enable_har_writing", title: "Capture HAR", desc: "Logs all filtered HTTP requests in HAR 1.2 format for analysis with Fiddler.", warning: "May slow down your device. Use for debugging purposes only" },
      { key: "show_adguard_vpn_in_settings", title: "Show AdGuard VPN in Protection", desc: "Shows AdGuard VPN integration panel." },
      { key: "show_on_start", title: "Open AdGuard at system startup", desc: "Displays the AdGuard main window after the device boots." },
      { key: "filter_on_service_start", title: "Enable filtering at system startup", desc: "Filters traffic even if the app window is closed." },
    ],
  },
];

export function SettingsPage({
  initialSubTab,
  config,
  status,
  license,
  onSetLicense,
  onUpdateConfig,
  onSetStatus,
  showToast,
}: {
  initialSubTab?: SettingsSubTab;
  config: EntireSettings;
  status: InterceptionStatus;
  license: LicenseState;
  onSetLicense: (l: LicenseState) => void;
  onUpdateConfig: (next: EntireSettings) => void;
  onSetStatus: (s: InterceptionStatus) => void;
  showToast: (msg: string) => void;
}) {
  const [subTab, setSubTab] = useState<SettingsSubTab>(initialSubTab ?? "general");
  const [netSub, setNetSub] = useState<NetworkSubView>("main");
  const [advSearch, setAdvSearch] = useState("");
  const [newExclusion, setNewExclusion] = useState("");
  const [newEvExclusion, setNewEvExclusion] = useState("");

  // Auth / License UI state
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [twoFaSession, setTwoFaSession] = useState<string | null>(null);
  const [twoFaCode, setTwoFaCode] = useState("");
  const [licenseKey, setLicenseKey] = useState("");
  const [trialEmail, setTrialEmail] = useState("");
  const [authMsg, setAuthMsg] = useState<string | null>(null);

  const handleLogin = async (provider: AuthProvider) => {
    const res = await api.startAuthLogin(provider, email, password);
    setAuthMsg(res.message ?? res.status);
    if (res.status === "TwoFactorRequired" && res.session_id) {
      setTwoFaSession(res.session_id);
    } else if (res.license) {
      onSetLicense(res.license);
      setTwoFaSession(null);
    }
  };

  const handleVerify2Fa = async () => {
    if (!twoFaSession) return;
    const res = await api.submitTwoFactor(twoFaSession, twoFaCode);
    setAuthMsg(res.message ?? res.status);
    if (res.license) {
      onSetLicense(res.license);
      setTwoFaSession(null);
      setTwoFaCode("");
    }
  };

  const handleActivateKey = async () => {
    const next = await api.activateLicenseKey(licenseKey);
    onSetLicense(next);
    setAuthMsg(next.message ?? next.status);
  };

  const handleExport = async () => {
    const json = await api.exportSettingsJson();
    const blob = new Blob([json], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "adguard-rust-settings.adg";
    a.click();
    URL.revokeObjectURL(url);
    showToast("Exported settings (.adg JSON).");
  };

  const handleImport = () => {
    const input = document.createElement("input");
    input.type = "file";
    input.accept = ".adg,.json";
    input.onchange = async () => {
      const file = input.files?.[0];
      if (!file) return;
      const text = await file.text();
      const st = await api.importSettingsJson(text);
      onSetStatus(st);
      const fresh = await api.getConfig();
      onUpdateConfig(fresh);
      showToast("Settings imported successfully.");
    };
    input.click();
  };

  const evModeLabel =
    config.network.filter_ev_certificates === "All"
      ? "Filter all"
      : config.network.filter_ev_certificates === "Selected"
      ? "Filter selected websites"
      : "Do not filter";

  const driverLabel =
    config.network.driver_preference === "WinDivert"
      ? "WinDivert (Rust Transparent)"
      : config.network.driver_preference === "SockFilter"
      ? "SockFilter (Experimental)"
      : config.network.driver_preference;

  return (
    <div className="mx-auto max-w-5xl space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-xl font-bold">Settings</h1>
        <div className="flex flex-wrap gap-1.5 rounded-lg border border-adguard-border bg-adguard-surface p-1 text-xs">
          {(
            [
              ["general", "General"],
              ["network", "Network"],
              ["license", "License & Account"],
              ["advanced", "Advanced settings"],
              ["about", "About"],
            ] as [SettingsSubTab, string][]
          ).map(([id, label]) => (
            <button
              key={id}
              onClick={() => {
                setSubTab(id);
                setNetSub("main");
              }}
              className={`rounded-md px-3 py-1.5 font-medium transition ${
                subTab === id
                  ? "bg-adguard-emerald text-white"
                  : "text-slate-400 hover:text-white"
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {/* ================= GENERAL ================= */}
      {subTab === "general" && (
        <div className="space-y-4">
          <div className="rounded-xl border border-adguard-border bg-adguard-surface p-5 space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <span>Launch AdGuard Rust at Windows startup</span>
              <Toggle
                checked={config.application.run_on_startup}
                onChange={(v) =>
                  onUpdateConfig({
                    ...config,
                    application: { ...config.application, run_on_startup: v },
                  })
                }
              />
            </div>
            <div className="flex items-center justify-between">
              <span>Automatically check for app updates</span>
              <Toggle
                checked={config.application.auto_update_enabled}
                onChange={(v) =>
                  onUpdateConfig({
                    ...config,
                    application: { ...config.application, auto_update_enabled: v },
                  })
                }
              />
            </div>
            <div className="flex items-center justify-between">
              <span>Send anonymized app usage telemetry</span>
              <Toggle
                checked={config.application.send_telemetry}
                onChange={(v) =>
                  onUpdateConfig({
                    ...config,
                    application: { ...config.application, send_telemetry: v },
                  })
                }
              />
            </div>
            <div className="grid grid-cols-3 gap-3 pt-2">
              <div>
                <label className="text-slate-400">Update Channel</label>
                <select
                  value={config.application.update_channel}
                  onChange={(e) =>
                    onUpdateConfig({
                      ...config,
                      application: {
                        ...config.application,
                        update_channel: e.target.value as UpdateChannel,
                      },
                    })
                  }
                  className="mt-1 w-full rounded-lg border border-adguard-border bg-adguard-bg px-3 py-2 text-xs text-white"
                >
                  <option value="Release">Release (Stable)</option>
                  <option value="Beta">Beta</option>
                  <option value="Nightly">Nightly (Experimental)</option>
                </select>
              </div>
              <div>
                <label className="text-slate-400">Filter Update Interval</label>
                <select
                  value={config.application.filter_update_interval}
                  onChange={(e) =>
                    onUpdateConfig({
                      ...config,
                      application: {
                        ...config.application,
                        filter_update_interval: e.target.value as typeof config.application.filter_update_interval,
                      },
                    })
                  }
                  className="mt-1 w-full rounded-lg border border-adguard-border bg-adguard-bg px-3 py-2 text-xs text-white"
                >
                  <option value="Default">Default</option>
                  <option value="Hour1">Every 1 hour</option>
                  <option value="Hour3">Every 3 hours</option>
                  <option value="Hour6">Every 6 hours</option>
                  <option value="Hour12">Every 12 hours</option>
                  <option value="Hour24">Every 24 hours</option>
                  <option value="Hour48">Every 48 hours</option>
                  <option value="Disabled">Disabled</option>
                </select>
              </div>
              <div>
                <label className="text-slate-400">Log Level</label>
                <select
                  value={config.application.log_level}
                  onChange={(e) =>
                    onUpdateConfig({
                      ...config,
                      application: {
                        ...config.application,
                        log_level: e.target.value as typeof config.application.log_level,
                      },
                    })
                  }
                  className="mt-1 w-full rounded-lg border border-adguard-border bg-adguard-bg px-3 py-2 text-xs text-white"
                >
                  <option value="Info">Default (Info)</option>
                  <option value="Debug">Debug</option>
                </select>
              </div>
            </div>
          </div>

          <div className="flex flex-wrap gap-2">
            <button
              onClick={handleExport}
              className="flex items-center gap-1.5 rounded-lg border border-adguard-border bg-adguard-surface px-4 py-2 text-xs font-semibold"
            >
              <Download className="h-3.5 w-3.5" /> Export Settings (.adg)
            </button>
            <button
              onClick={handleImport}
              className="flex items-center gap-1.5 rounded-lg border border-adguard-border bg-adguard-surface px-4 py-2 text-xs font-semibold"
            >
              <Upload className="h-3.5 w-3.5" /> Import Settings (.adg)
            </button>
            <button
              onClick={async () => {
                const st = await api.resetConfig();
                onSetStatus(st);
                onUpdateConfig(await api.getConfig());
                showToast("Settings reset to defaults.");
              }}
              className="flex items-center gap-1.5 rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-2 text-xs font-semibold text-rose-200"
            >
              <RotateCcw className="h-3.5 w-3.5" /> Reset to Defaults
            </button>
          </div>
        </div>
      )}

      {/* ================= NETWORK (AdGuard v8.1 Drill-Down) ================= */}
      {subTab === "network" && netSub === "main" && (
        <div className="space-y-4">
          <div className="rounded-xl border border-adguard-border bg-adguard-surface p-5 space-y-4 text-xs">
            <div className="flex items-start justify-between gap-4">
              <div className="flex-1">
                <div className="text-sm font-semibold text-white">Use AdGuard as an HTTP proxy</div>
                <p className="mt-0.5 text-slate-400">
                  All traffic passing through this proxy will be filtered. You can also use it to filter traffic on other devices in your local network.
                </p>
                <div className="mt-3 max-w-xs">
                  <label className="text-slate-400">Port</label>
                  <input
                    type="number"
                    value={config.network.http_proxy_port}
                    onChange={(e) =>
                      onUpdateConfig({
                        ...config,
                        network: { ...config.network, http_proxy_port: Number(e.target.value) || 8080 },
                      })
                    }
                    className="mt-1 w-full rounded-lg border border-adguard-border bg-adguard-bg px-3 py-1.5 text-white"
                  />
                </div>
              </div>
              <Toggle
                checked={config.network.use_as_http_proxy}
                onChange={(v) =>
                  onUpdateConfig({
                    ...config,
                    network: {
                      ...config.network,
                      use_as_http_proxy: v,
                      interception_mode: v ? "SystemProxy" : "WinDivert",
                    },
                  })
                }
              />
            </div>

            <div className="border-t border-adguard-border pt-3 flex items-center justify-between">
              <button
                onClick={() => setNetSub("https")}
                className="flex flex-1 items-center justify-between pr-4 text-left"
              >
                <div>
                  <div className="text-sm font-semibold text-white">HTTPS filtering</div>
                  <div className="text-slate-400">Filters traffic sent over HTTPS</div>
                </div>
                <ChevronRight className="h-4 w-4 text-slate-400" />
              </button>
              <div className="border-l border-adguard-border pl-3">
                <Toggle
                  checked={config.network.https_filtering_enabled}
                  onChange={(v) =>
                    onUpdateConfig({
                      ...config,
                      network: { ...config.network, https_filtering_enabled: v },
                    })
                  }
                />
              </div>
            </div>

            <div className="border-t border-adguard-border pt-3 flex items-center justify-between">
              <button
                onClick={() => setNetSub("proxy")}
                className="flex flex-1 items-center justify-between pr-4 text-left"
              >
                <div>
                  <div className="text-sm font-semibold text-white">Proxy for app and filter updates</div>
                  <div className="text-slate-400">Allows you to select a proxy server for updating the app and filters</div>
                </div>
                <ChevronRight className="h-4 w-4 text-slate-400" />
              </button>
              <div className="border-l border-adguard-border pl-3">
                <Toggle
                  checked={config.network.outbound_proxy_mode !== "NoProxy"}
                  onChange={(v) =>
                    onUpdateConfig({
                      ...config,
                      network: {
                        ...config.network,
                        outbound_proxy_mode: v ? "SystemDefault" : "NoProxy",
                      },
                    })
                  }
                />
              </div>
            </div>

            <button
              onClick={() => setNetSub("driver")}
              className="w-full border-t border-adguard-border pt-3 flex items-center justify-between text-left"
            >
              <div>
                <div className="text-sm font-semibold text-white">Network driver</div>
                <div className="text-adguard-emerald">{driverLabel}</div>
              </div>
              <ChevronRight className="h-4 w-4 text-slate-400" />
            </button>
          </div>
        </div>
      )}

      {/* NETWORK -> HTTPS FILTERING */}
      {subTab === "network" && netSub === "https" && (
        <div className="space-y-4 text-xs">
          <button onClick={() => setNetSub("main")} className="flex items-center gap-1.5 text-slate-400 hover:text-white">
            <ArrowLeft className="h-3.5 w-3.5" /> Back to Network
          </button>
          <div className="rounded-xl border border-adguard-border bg-adguard-surface p-5 space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-lg font-bold text-white">HTTPS filtering</h2>
                <p className="text-slate-400">Filters traffic sent over HTTPS</p>
              </div>
              <Toggle
                checked={config.network.https_filtering_enabled}
                onChange={(v) =>
                  onUpdateConfig({ ...config, network: { ...config.network, https_filtering_enabled: v } })
                }
              />
            </div>

            <div className="border-t border-adguard-border pt-4 space-y-2">
              <div className="text-sm font-semibold text-white">Security certificate</div>
              <div className="text-slate-400">
                Status:{" "}
                {status.ca_installed ? (
                  <span className="font-semibold text-adguard-emerald">Installed &amp; Trusted</span>
                ) : (
                  <span className="font-semibold text-amber-300">Not Installed</span>
                )}{" "}
                · Local 10-year Root CA (AdGuard Rust Local CA)
              </div>
              <div className="flex flex-wrap gap-2 pt-1">
                <button
                  onClick={async () => {
                    try {
                      onSetStatus(await api.installCaCert());
                      showToast("Certificate installed.");
                    } catch (e) {
                      showToast(String(e));
                    }
                  }}
                  className="rounded-lg bg-adguard-emerald px-4 py-1.5 font-semibold text-white"
                >
                  Reinstall certificate
                </button>
                <button
                  onClick={async () => {
                    try {
                      onSetStatus(await api.uninstallCaCert());
                      showToast("Certificate uninstalled.");
                    } catch (e) {
                      showToast(String(e));
                    }
                  }}
                  className="rounded-lg border border-adguard-border px-4 py-1.5 font-semibold text-slate-200"
                >
                  Uninstall certificate
                </button>
              </div>
            </div>

            <div className="border-t border-adguard-border pt-4 space-y-2">
              <div className="flex items-center justify-between">
                <div>
                  <div className="text-sm font-semibold text-white">Website allowlist (HTTPS exclusions)</div>
                  <div className="text-slate-400">
                    HTTPS traffic isn&apos;t filtered for {config.network.https_exclusions.length} websites
                  </div>
                </div>
              </div>
              <div className="flex gap-2">
                <input
                  value={newExclusion}
                  onChange={(e) => setNewExclusion(e.target.value)}
                  placeholder="Add domain (e.g. bank.com)"
                  className="flex-1 rounded-lg border border-adguard-border bg-adguard-bg px-3 py-1.5 text-white"
                />
                <button
                  onClick={() => {
                    if (!newExclusion.trim()) return;
                    onUpdateConfig({
                      ...config,
                      network: {
                        ...config.network,
                        https_exclusions: [...config.network.https_exclusions, newExclusion.trim()],
                      },
                    });
                    setNewExclusion("");
                  }}
                  className="rounded-lg bg-adguard-emerald px-3 py-1.5 font-semibold text-white"
                >
                  Add
                </button>
              </div>
              <div className="flex flex-wrap gap-1.5 pt-1">
                {config.network.https_exclusions.map((d) => (
                  <span
                    key={d}
                    className="flex items-center gap-1 rounded-full bg-adguard-bg px-2.5 py-1 text-[11px] text-slate-200"
                  >
                    {d}
                    <button
                      onClick={() =>
                        onUpdateConfig({
                          ...config,
                          network: {
                            ...config.network,
                            https_exclusions: config.network.https_exclusions.filter((x) => x !== d),
                          },
                        })
                      }
                      className="text-rose-300"
                    >
                      ×
                    </button>
                  </span>
                ))}
              </div>
            </div>

            <button
              onClick={() => setNetSub("ev")}
              className="w-full border-t border-adguard-border pt-4 flex items-center justify-between text-left"
            >
              <div>
                <div className="text-sm font-semibold text-white">Filter websites with EV certificates</div>
                <div className="text-adguard-emerald">{evModeLabel}</div>
              </div>
              <ChevronRight className="h-4 w-4 text-slate-400" />
            </button>
          </div>
        </div>
      )}

      {/* NETWORK -> EV CERTIFICATES */}
      {subTab === "network" && netSub === "ev" && (
        <div className="space-y-4 text-xs">
          <button onClick={() => setNetSub("https")} className="flex items-center gap-1.5 text-slate-400 hover:text-white">
            <ArrowLeft className="h-3.5 w-3.5" /> Back to HTTPS filtering
          </button>
          <div className="rounded-xl border border-adguard-border bg-adguard-surface p-5 space-y-3">
            <h2 className="text-lg font-bold text-white">Filter websites with EV certificates</h2>
            <p className="text-slate-400">
              Extended Validation (EV) security certificates require extensive business validation and are mostly used by banks.
            </p>
            {(
              [
                ["None", "Do not filter"],
                ["All", "Filter all"],
                ["Selected", `Filter selected websites (${config.network.ev_exclusions.length} on list)`],
              ] as [FilterEvCertificateMode, string][]
            ).map(([mode, label]) => (
              <label key={mode} className="flex cursor-pointer items-center gap-3 rounded-lg bg-adguard-bg/60 px-4 py-3">
                <input
                  type="radio"
                  name="evMode"
                  checked={config.network.filter_ev_certificates === mode}
                  onChange={() =>
                    onUpdateConfig({
                      ...config,
                      network: { ...config.network, filter_ev_certificates: mode },
                    })
                  }
                  className="accent-adguard-emerald"
                />
                <span className="font-medium text-white">{label}</span>
              </label>
            ))}

            {config.network.filter_ev_certificates === "Selected" && (
              <div className="space-y-2 pt-2">
                <div className="flex gap-2">
                  <input
                    value={newEvExclusion}
                    onChange={(e) => setNewEvExclusion(e.target.value)}
                    placeholder="Add EV domain..."
                    className="flex-1 rounded-lg border border-adguard-border bg-adguard-bg px-3 py-1.5 text-white"
                  />
                  <button
                    onClick={() => {
                      if (!newEvExclusion.trim()) return;
                      onUpdateConfig({
                        ...config,
                        network: {
                          ...config.network,
                          ev_exclusions: [...config.network.ev_exclusions, newEvExclusion.trim()],
                        },
                      });
                      setNewEvExclusion("");
                    }}
                    className="rounded-lg bg-adguard-emerald px-3 py-1.5 font-semibold text-white"
                  >
                    Add
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* NETWORK -> OUTBOUND PROXY */}
      {subTab === "network" && netSub === "proxy" && (
        <div className="space-y-4 text-xs">
          <button onClick={() => setNetSub("main")} className="flex items-center gap-1.5 text-slate-400 hover:text-white">
            <ArrowLeft className="h-3.5 w-3.5" /> Back to Network
          </button>
          <div className="rounded-xl border border-adguard-border bg-adguard-surface p-5 space-y-3">
            <h2 className="text-lg font-bold text-white">Proxy for app and filter updates</h2>
            {(
              [
                ["SystemDefault", "Use system proxy", "Detects if a proxy server is defined in the device settings."],
                ["NoProxy", "No proxy", "Receives updates directly, bypassing any proxy servers."],
                ["Manual", "Use custom proxy", "Receives updates using the proxy server specified below."],
              ] as [ProxySettingsType, string, string][]
            ).map(([mode, title, desc]) => (
              <label key={mode} className="flex cursor-pointer items-start gap-3 rounded-lg bg-adguard-bg/60 px-4 py-3">
                <input
                  type="radio"
                  name="proxyMode"
                  checked={config.network.outbound_proxy_mode === mode}
                  onChange={() =>
                    onUpdateConfig({
                      ...config,
                      network: { ...config.network, outbound_proxy_mode: mode },
                    })
                  }
                  className="mt-0.5 accent-adguard-emerald"
                />
                <div>
                  <div className="font-semibold text-white">{title}</div>
                  <div className="text-slate-400">{desc}</div>
                </div>
              </label>
            ))}

            {config.network.outbound_proxy_mode === "Manual" && (
              <div className="grid gap-3 pt-2 sm:grid-cols-2">
                <div>
                  <label className="text-slate-400">Proxy type</label>
                  <select
                    value={config.network.manual_proxy.proxy_type}
                    onChange={(e) =>
                      onUpdateConfig({
                        ...config,
                        network: {
                          ...config.network,
                          manual_proxy: {
                            ...config.network.manual_proxy,
                            proxy_type: e.target.value as ProxyType,
                          },
                        },
                      })
                    }
                    className="mt-1 w-full rounded-lg border border-adguard-border bg-adguard-bg px-3 py-1.5 text-white"
                  >
                    <option value="Http">HTTP</option>
                    <option value="Https">HTTPS</option>
                    <option value="Socks5">SOCKS5</option>
                  </select>
                </div>
                <div>
                  <label className="text-slate-400">Port</label>
                  <input
                    type="number"
                    value={config.network.manual_proxy.port}
                    onChange={(e) =>
                      onUpdateConfig({
                        ...config,
                        network: {
                          ...config.network,
                          manual_proxy: {
                            ...config.network.manual_proxy,
                            port: Number(e.target.value) || 8080,
                          },
                        },
                      })
                    }
                    className="mt-1 w-full rounded-lg border border-adguard-border bg-adguard-bg px-3 py-1.5 text-white"
                  />
                </div>
                <div>
                  <label className="text-slate-400">Proxy server</label>
                  <input
                    value={config.network.manual_proxy.host}
                    onChange={(e) =>
                      onUpdateConfig({
                        ...config,
                        network: {
                          ...config.network,
                          manual_proxy: { ...config.network.manual_proxy, host: e.target.value },
                        },
                      })
                    }
                    placeholder="Domain or IP address"
                    className="mt-1 w-full rounded-lg border border-adguard-border bg-adguard-bg px-3 py-1.5 text-white"
                  />
                </div>
                <div>
                  <label className="text-slate-400">Username</label>
                  <input
                    value={config.network.manual_proxy.username}
                    onChange={(e) =>
                      onUpdateConfig({
                        ...config,
                        network: {
                          ...config.network,
                          manual_proxy: { ...config.network.manual_proxy, username: e.target.value },
                        },
                      })
                    }
                    className="mt-1 w-full rounded-lg border border-adguard-border bg-adguard-bg px-3 py-1.5 text-white"
                  />
                </div>
                <div className="sm:col-span-2">
                  <label className="text-slate-400">Password</label>
                  <input
                    type="password"
                    value={config.network.manual_proxy.password}
                    onChange={(e) =>
                      onUpdateConfig({
                        ...config,
                        network: {
                          ...config.network,
                          manual_proxy: { ...config.network.manual_proxy, password: e.target.value },
                        },
                      })
                    }
                    className="mt-1 w-full rounded-lg border border-adguard-border bg-adguard-bg px-3 py-1.5 text-white"
                  />
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* NETWORK -> DRIVER */}
      {subTab === "network" && netSub === "driver" && (
        <div className="space-y-4 text-xs">
          <button onClick={() => setNetSub("main")} className="flex items-center gap-1.5 text-slate-400 hover:text-white">
            <ArrowLeft className="h-3.5 w-3.5" /> Back to Network
          </button>
          <div className="rounded-xl border border-adguard-border bg-adguard-surface p-5 space-y-3">
            <h2 className="text-lg font-bold text-white">Network driver</h2>
            {(
              [
                ["WinDivert", "WinDivert (Rust Transparent)", "User-mode transparent packet redirection without custom kernel driver crashes."],
                ["SockFilter", "SockFilter (Experimental)", "Network driver developed by AdGuard."],
                ["Wfp", "WFP", "Network driver from Microsoft for Windows 8 and newer."],
                ["Tdi", "TDI", "Outdated networking interface from Microsoft — support ends soon."],
              ] as [DriverPreference, string, string][]
            ).map(([drv, title, desc]) => (
              <label key={drv} className="flex cursor-pointer items-start gap-3 rounded-lg bg-adguard-bg/60 px-4 py-3">
                <input
                  type="radio"
                  name="driverPref"
                  checked={config.network.driver_preference === drv}
                  onChange={() =>
                    onUpdateConfig({
                      ...config,
                      network: { ...config.network, driver_preference: drv },
                    })
                  }
                  className="mt-0.5 accent-adguard-emerald"
                />
                <div>
                  <div className="font-semibold text-white">{title}</div>
                  <div className="text-slate-400">{desc}</div>
                </div>
              </label>
            ))}
          </div>
        </div>
      )}

      {/* ================= LICENSE & ACCOUNT ================= */}
      {subTab === "license" && (
        <div className="space-y-4">
          <div className="rounded-xl border border-adguard-border bg-adguard-surface p-5 flex flex-wrap items-center justify-between gap-4">
            <div>
              <div className="flex items-center gap-2">
                <span className="text-base font-bold text-white">
                  {license.status} · {license.license_type}
                </span>
                <span className="rounded-full bg-slate-800 px-2 py-0.5 text-[10px] font-mono text-slate-300">
                  {license.backend_mode}
                </span>
              </div>
              <p className="mt-1 text-xs text-slate-400">
                {license.user_email ? `Account: ${license.user_email} · ` : ""}
                Devices: {license.active_devices}/{license.max_devices} · Days left:{" "}
                {license.license_type === "Lifetime" ? "Lifetime" : license.days_to_expire}
              </p>
              {license.subscription && (
                <p className="mt-0.5 text-xs text-sky-300">
                  Subscription: {license.subscription.state} ({license.subscription.duration})
                </p>
              )}
              {license.message && (
                <p className="mt-1 text-xs text-amber-200">{license.message}</p>
              )}
            </div>
            <div className="flex gap-2">
              <button
                onClick={async () => {
                  const st = await api.refreshLicenseStatus();
                  onSetLicense(st);
                  showToast("License status refreshed.");
                }}
                className="rounded-lg border border-adguard-border px-3 py-1.5 text-xs font-semibold"
              >
                Refresh Status
              </button>
              <button
                onClick={async () => {
                  const st = await api.resetLicense();
                  onSetLicense(st);
                  showToast("License reset to default trial.");
                }}
                className="rounded-lg border border-rose-500/30 px-3 py-1.5 text-xs font-semibold text-rose-200"
              >
                Reset License
              </button>
            </div>
          </div>

          {authMsg && (
            <div className="rounded-lg border border-sky-500/30 bg-sky-500/10 px-4 py-2.5 text-xs text-sky-100">
              {authMsg}
            </div>
          )}

          <div className="grid gap-4 md:grid-cols-2">
            <div className="rounded-xl border border-adguard-border bg-adguard-surface p-5 space-y-3 text-xs">
              <h2 className="text-sm font-bold">Sign in with AdGuard Account</h2>
              <p className="text-[11px] text-slate-400">
                Demo tips: include <code>2fa</code> in email for 2FA (code <code>123456</code>),{" "}
                <code>blocked</code> or <code>nokey</code> to test error states.
              </p>
              <input
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="Email (e.g. user+2fa@example.com)"
                className="w-full rounded-lg border border-adguard-border bg-adguard-bg px-3 py-2"
              />
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Password"
                className="w-full rounded-lg border border-adguard-border bg-adguard-bg px-3 py-2"
              />
              <button
                onClick={() => handleLogin("Email")}
                className="w-full rounded-lg bg-adguard-emerald py-2 font-semibold text-white"
              >
                Log in with Email
              </button>
              <div className="grid grid-cols-3 gap-2">
                {(["Google", "Apple", "Facebook"] as AuthProvider[]).map((p) => (
                  <button
                    key={p}
                    onClick={() => handleLogin(p)}
                    className="rounded-lg border border-adguard-border py-1.5 font-medium hover:bg-adguard-surface-elevated"
                  >
                    {p}
                  </button>
                ))}
              </div>

              {twoFaSession && (
                <div className="space-y-2 border-t border-adguard-border pt-3">
                  <div className="font-semibold text-amber-200">
                    Two-Factor Authentication Code
                  </div>
                  <div className="flex gap-2">
                    <input
                      value={twoFaCode}
                      onChange={(e) => setTwoFaCode(e.target.value)}
                      placeholder="123456"
                      className="flex-1 rounded-lg border border-adguard-border bg-adguard-bg px-3 py-1.5 font-mono"
                    />
                    <button
                      onClick={handleVerify2Fa}
                      className="rounded-lg bg-adguard-emerald px-3 py-1.5 font-semibold text-white"
                    >
                      Verify
                    </button>
                  </div>
                </div>
              )}
            </div>

            <div className="space-y-4">
              <div className="rounded-xl border border-adguard-border bg-adguard-surface p-5 space-y-3 text-xs">
                <h2 className="text-sm font-bold">Activate License Key</h2>
                <p className="text-[11px] text-slate-400">
                  Demo keys: <code>ADG-PRO-2026</code>, <code>ADG-FAM-LIFE</code>,{" "}
                  <code>ADG-PAST-DUE</code>, <code>ADG-EXPIRED</code>,{" "}
                  <code>ADG-MAXDEV</code>, <code>ADG-BLOCKED</code>.
                </p>
                <div className="flex gap-2">
                  <input
                    value={licenseKey}
                    onChange={(e) => setLicenseKey(e.target.value)}
                    placeholder="ADG-PRO-2026"
                    className="flex-1 rounded-lg border border-adguard-border bg-adguard-bg px-3 py-2 font-mono uppercase"
                  />
                  <button
                    onClick={handleActivateKey}
                    className="rounded-lg bg-adguard-emerald px-4 py-2 font-semibold text-white"
                  >
                    Activate
                  </button>
                </div>
              </div>

              <div className="rounded-xl border border-adguard-border bg-adguard-surface p-5 space-y-3 text-xs">
                <h2 className="text-sm font-bold">Extend Free Trial (14 → 30 Days)</h2>
                <div className="flex gap-2">
                  <input
                    value={trialEmail}
                    onChange={(e) => setTrialEmail(e.target.value)}
                    placeholder="you@example.com"
                    className="flex-1 rounded-lg border border-adguard-border bg-adguard-bg px-3 py-2"
                  />
                  <button
                    onClick={async () => {
                      const next = await api.extendTrial(trialEmail);
                      onSetLicense(next);
                      showToast("Trial extended to 30 days!");
                    }}
                    className="rounded-lg bg-sky-500 px-4 py-2 font-semibold text-white"
                  >
                    Extend
                  </button>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* ================= ADVANCED SETTINGS (5 Grouped v8.1 Sections) ================= */}
      {subTab === "advanced" && (
        <div className="space-y-4">
          <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-2.5 text-xs text-amber-200">
            Changing these settings may affect AdGuard&apos;s stability, security settings, and performance.
          </div>
          <div className="relative">
            <Search className="absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
            <input
              value={advSearch}
              onChange={(e) => setAdvSearch(e.target.value)}
              placeholder="Search advanced settings..."
              className="w-full rounded-xl border border-adguard-border bg-adguard-surface py-2 pl-9 pr-4 text-xs"
            />
          </div>

          {ADVANCED_SECTIONS.map((section) => {
            const items = section.items.filter(
              (item) =>
                !advSearch.trim() ||
                item.title.toLowerCase().includes(advSearch.toLowerCase()) ||
                item.desc.toLowerCase().includes(advSearch.toLowerCase()) ||
                item.key.includes(advSearch.toLowerCase())
            );
            if (items.length === 0) return null;
            return (
              <div key={section.title} className="space-y-2">
                <h2 className="px-1 text-sm font-bold text-white">{section.title}</h2>
                <div className="space-y-2 rounded-xl border border-adguard-border bg-adguard-surface p-4">
                  {items.map((item) => (
                    <div
                      key={item.key}
                      className="flex items-center justify-between gap-4 rounded-lg bg-adguard-bg/60 px-4 py-2.5 text-xs"
                    >
                      <div>
                        <div className="font-semibold text-white">{item.title}</div>
                        <div className="text-[11px] text-slate-400">{item.desc}</div>
                        {item.warning && (
                          <div className="mt-0.5 text-[11px] font-medium text-amber-400">
                            {item.warning}
                          </div>
                        )}
                      </div>
                      <Toggle
                        checked={Boolean(config.advanced[item.key])}
                        onChange={(v) =>
                          onUpdateConfig({
                            ...config,
                            advanced: { ...config.advanced, [item.key]: v },
                          })
                        }
                      />
                    </div>
                  ))}
                  {section.title === "Tracking protection" && (
                    <div className="flex items-center justify-between rounded-lg bg-adguard-bg/60 px-4 py-2.5 text-xs">
                      <div>
                        <div className="font-semibold text-white">Fragmentation delay (ms)</div>
                        <div className="text-[11px] text-slate-400">
                          Adds a delay before the second fragment of a ClientHello or HTTP request.
                        </div>
                      </div>
                      <input
                        type="number"
                        value={Number(config.advanced.anti_dpi_fragment_delay_ms ?? 0)}
                        onChange={(e) =>
                          onUpdateConfig({
                            ...config,
                            advanced: {
                              ...config.advanced,
                              anti_dpi_fragment_delay_ms: Number(e.target.value) || 0,
                            },
                          })
                        }
                        className="w-24 rounded-lg border border-adguard-border bg-adguard-bg px-2.5 py-1 text-right text-white"
                      />
                    </div>
                  )}
                  {section.title === "DNS protection" && (
                    <div className="flex items-center justify-between rounded-lg bg-adguard-bg/60 px-4 py-2.5 text-xs">
                      <div>
                        <div className="font-semibold text-white">DNS server timeout (ms)</div>
                        <div className="text-[11px] text-slate-400">
                          Time before falling back to secondary/system DNS server.
                        </div>
                      </div>
                      <input
                        type="number"
                        value={Number(config.advanced.dns_timeout_ms ?? 5000)}
                        onChange={(e) =>
                          onUpdateConfig({
                            ...config,
                            advanced: {
                              ...config.advanced,
                              dns_timeout_ms: Number(e.target.value) || 5000,
                            },
                          })
                        }
                        className="w-24 rounded-lg border border-adguard-border bg-adguard-bg px-2.5 py-1 text-right text-white"
                      />
                    </div>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* ================= ABOUT ================= */}
      {subTab === "about" && (
        <div className="rounded-xl border border-adguard-border bg-adguard-surface p-6 space-y-3 text-xs text-slate-300">
          <h2 className="text-lg font-bold text-white">AdGuard Rust for Windows v0.1.0</h2>
          <p>
            Modular Rust + Tauri v2 re-implementation modeled directly on AdGuard for Windows v8.1:
            two-process <code>adguard-rust-svc</code> daemon + Named Pipe IPC, Brave{" "}
            <code>adblock-rust</code> filter engine, async DoH DNS proxy, rustls HTTPS MITM proxy,
            WinDivert transparent interception, Update Channels, and pluggable Auth/License/Subscription
            verification traits.
          </p>
        </div>
      )}
    </div>
  );
}
