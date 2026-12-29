import {
  AlertCircle,
  CheckCircle2,
  EyeOff,
  Globe,
  Lock,
  Shield,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
} from "lucide-react";
import { formatUptime } from "../components/UiPrimitives";
import type {
  EntireSettings,
  InterceptionStatus,
  LicenseState,
  ProtectionStats,
  UpdateInfo,
} from "../types";

export function HomePage({
  config,
  status,
  stats,
  license: _license,
  updateInfo,
  onToggleProtection,
  onUpdateConfig,
  onUpdateFilters,
  onInstallCa,
  updatingFilters,
  onNavigate,
}: {
  config: EntireSettings;
  status: InterceptionStatus;
  stats: ProtectionStats;
  license: LicenseState | null;
  updateInfo: UpdateInfo | null;
  onToggleProtection: () => void;
  onUpdateConfig: (next: EntireSettings) => void;
  onUpdateFilters: () => void;
  onInstallCa: () => void;
  updatingFilters: boolean;
  onNavigate: (tab: string) => void;
}) {
  const interceptionReady =
    status.windivert_loaded || status.mode === "SystemProxy";
  const caReady =
    status.ca_installed || !config.network.https_filtering_enabled;
  const filtersReady = config.adblocking.filter_lists.some(
    (f) => f.enabled && f.last_updated_ms !== null && f.rule_count > 0
  );
  const setupIncomplete = !interceptionReady || !caReady || !filtersReady;

  return (
    <div className="mx-auto max-w-5xl space-y-5">
      {/* Main Shield Card */}
      <div
        className={`flex flex-col items-center justify-between gap-6 rounded-2xl border bg-adguard-surface p-7 sm:flex-row transition-colors ${
          status.active ? "border-adguard-border" : "border-rose-500/40"
        }`}
      >
        <div className="flex items-center gap-5">
          <button
            onClick={onToggleProtection}
            title={status.active ? "Disable Protection" : "Enable Protection"}
            className={`flex h-24 w-24 items-center justify-center rounded-full border-4 transition-all ${
              status.active
                ? "border-adguard-emerald/40 bg-adguard-emerald/15 text-adguard-emerald shadow-[0_0_40px_rgba(103,178,121,0.25)] hover:bg-adguard-emerald/25"
                : "border-rose-500/50 bg-rose-500/15 text-rose-400 shadow-[0_0_32px_rgba(244,63,94,0.22)] hover:bg-rose-500/25"
            }`}
          >
            {status.active ? (
              <ShieldCheck className="h-11 w-11" />
            ) : (
              <ShieldOff className="h-11 w-11" />
            )}
          </button>
          <div>
            <h1
              className={`text-2xl font-bold ${
                status.active ? "text-white" : "text-rose-400"
              }`}
            >
              {status.active
                ? "Protection is enabled"
                : "Protection is disabled"}
            </h1>
            <p className="mt-1 text-sm text-slate-400">
              {status.active
                ? `${
                    status.mode === "WinDivert"
                      ? "WinDivert transparent interception"
                      : "Windows System Proxy"
                  } · ${
                    status.service_mode === "RemoteService"
                      ? "Connected to adguard-rust-svc"
                      : "Embedded Engine"
                  } · Uptime ${formatUptime(stats.uptime_secs)}`
                : "All filtering is currently stopped. Click the shield or Enable to resume protection."}
            </p>
            <div className="mt-3 flex flex-wrap gap-2 text-[11px]">
              <span
                className={`rounded-full px-2.5 py-0.5 font-medium ${
                  !status.active
                    ? "bg-rose-500/15 text-rose-300"
                    : status.windivert_loaded
                    ? "bg-adguard-emerald-soft text-adguard-emerald"
                    : "bg-slate-800 text-slate-300"
                }`}
              >
                {!status.active
                  ? "Stopped"
                  : status.windivert_loaded
                  ? "WinDivert Active"
                  : status.mode === "SystemProxy"
                  ? "System Proxy"
                  : "WinDivert Standby"}
              </span>
              <span
                className={`rounded-full px-2.5 py-0.5 font-medium ${
                  status.is_admin
                    ? "bg-adguard-emerald-soft text-adguard-emerald"
                    : "bg-amber-500/15 text-amber-300"
                }`}
              >
                {status.is_admin ? "Admin Elevated" : "Standard User"}
              </span>
              <span
                className={`rounded-full px-2.5 py-0.5 font-medium ${
                  status.ca_installed
                    ? "bg-adguard-emerald-soft text-adguard-emerald"
                    : "bg-slate-800 text-slate-300"
                }`}
              >
                {status.ca_installed ? "Root CA Trusted" : "CA Not Installed"}
              </span>
              <span className="rounded-full bg-sky-500/15 px-2.5 py-0.5 font-medium text-sky-300">
                {config.application.update_channel} Channel
              </span>
            </div>
          </div>
        </div>
        <button
          onClick={onToggleProtection}
          className={`rounded-xl px-6 py-2.5 text-sm font-semibold transition ${
            status.active
              ? "border border-rose-500/40 bg-rose-500/15 text-rose-300 hover:bg-rose-500/25"
              : "bg-adguard-emerald text-white hover:bg-adguard-emerald-hover"
          }`}
        >
          {status.active ? "Disable" : "Enable Protection"}
        </button>
      </div>

      {/* Complete Your Setup Checklist */}
      {setupIncomplete && (
        <div className="rounded-xl border border-amber-500/30 bg-adguard-surface p-5 space-y-3">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-bold text-white">
                Complete Your Setup for Full Protection
              </h2>
              <p className="text-xs text-slate-400">
                Finish the items below so live HTTP/HTTPS/DNS filtering works across Windows.
              </p>
            </div>
          </div>
          <div className="space-y-2 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-adguard-bg/60 px-4 py-2.5">
              <div className="flex items-center gap-2.5">
                {interceptionReady ? (
                  <CheckCircle2 className="h-4 w-4 text-adguard-emerald" />
                ) : (
                  <AlertCircle className="h-4 w-4 text-amber-400" />
                )}
                <div>
                  <span className="font-semibold text-white">Traffic Interception</span>
                  <span className="ml-2 text-slate-400">
                    {interceptionReady
                      ? "Active"
                      : "WinDivert requires WinDivert64.sys + Admin, or use System Proxy"}
                  </span>
                </div>
              </div>
              {!interceptionReady && (
                <button
                  onClick={() =>
                    onUpdateConfig({
                      ...config,
                      network: { ...config.network, interception_mode: "SystemProxy" },
                    })
                  }
                  className="rounded-lg bg-adguard-emerald px-3 py-1 font-semibold text-white hover:bg-adguard-emerald-hover"
                >
                  Switch to System Proxy
                </button>
              )}
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-adguard-bg/60 px-4 py-2.5">
              <div className="flex items-center gap-2.5">
                {caReady ? (
                  <CheckCircle2 className="h-4 w-4 text-adguard-emerald" />
                ) : (
                  <AlertCircle className="h-4 w-4 text-amber-400" />
                )}
                <div>
                  <span className="font-semibold text-white">HTTPS Root CA Certificate</span>
                  <span className="ml-2 text-slate-400">
                    {caReady
                      ? "Trusted"
                      : "Required to inspect HTTPS ads & inject cosmetic CSS"}
                  </span>
                </div>
              </div>
              {!caReady && (
                <button
                  onClick={onInstallCa}
                  className="rounded-lg bg-adguard-emerald px-3 py-1 font-semibold text-white hover:bg-adguard-emerald-hover"
                >
                  Install Certificate
                </button>
              )}
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-adguard-bg/60 px-4 py-2.5">
              <div className="flex items-center gap-2.5">
                {filtersReady ? (
                  <CheckCircle2 className="h-4 w-4 text-adguard-emerald" />
                ) : (
                  <AlertCircle className="h-4 w-4 text-amber-400" />
                )}
                <div>
                  <span className="font-semibold text-white">Filter Lists Downloaded</span>
                  <span className="ml-2 text-slate-400">
                    {filtersReady
                      ? "Loaded from disk cache"
                      : "Using small built-in starter rules until updated"}
                  </span>
                </div>
              </div>
              {!filtersReady && (
                <button
                  onClick={onUpdateFilters}
                  disabled={updatingFilters}
                  className="rounded-lg bg-adguard-emerald px-3 py-1 font-semibold text-white hover:bg-adguard-emerald-hover disabled:opacity-60"
                >
                  {updatingFilters ? "Downloading..." : "Download Filters"}
                </button>
              )}
            </div>

            <div className="flex items-center justify-between gap-2 rounded-lg bg-adguard-bg/40 px-4 py-2 text-[11px] text-slate-400">
              <span>
                <strong className="text-slate-300">Browser Assistant Extension:</strong>{" "}
                Native Messaging host linking to the browser extension is not yet wired in v0.1 (planned for v0.2).
              </span>
              <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[10px] text-slate-300">
                Roadmap
              </span>
            </div>
          </div>
        </div>
      )}

      {/* Update Alert Banner */}
      {updateInfo?.available_version && (
        <div className="flex items-center justify-between gap-3 rounded-xl border border-sky-500/30 bg-sky-500/10 px-4 py-3 text-xs text-sky-100">
          <div>
            <div className="font-semibold">
              Version {updateInfo.available_version} available ({updateInfo.channel})
            </div>
            <div className="text-[11px] opacity-80">
              Open Updates to review release notes and install.
            </div>
          </div>
          <button
            onClick={() => onNavigate("updates")}
            className="shrink-0 rounded-lg bg-sky-500/20 px-3 py-1.5 font-medium hover:bg-sky-500/30"
          >
            View
          </button>
        </div>
      )}

      {/* Quick Module Icon Tiles (Click to Toggle Active / Inactive) */}
      <div className="space-y-2.5">
        <div className="flex items-center justify-between px-1">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
            Quick Modules
          </h2>
          <span className="text-[11px] text-slate-500">
            Click an icon to enable or disable
          </span>
        </div>
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 md:grid-cols-5">
          {[
            {
              title: "Ad Blocking",
              desc: `${
                config.adblocking.filter_lists.filter((f) => f.enabled).length
              } filters enabled · Basic & Windows OS ads`,
              checked: config.adblocking.enabled,
              onChange: (v: boolean) =>
                onUpdateConfig({
                  ...config,
                  adblocking: { ...config.adblocking, enabled: v },
                }),
              icon: Shield,
            },
            {
              title: "Tracking",
              desc: `Level: ${config.tracking.level} · Stealth Mode & Anti-DPI`,
              checked: config.tracking.enabled,
              onChange: (v: boolean) =>
                onUpdateConfig({
                  ...config,
                  tracking: { ...config.tracking, enabled: v },
                }),
              icon: EyeOff,
            },
            {
              title: "DNS",
              desc: `Encrypted DNS on 127.0.0.1:${config.dns.dns_port}`,
              checked: config.dns.enabled,
              onChange: (v: boolean) =>
                onUpdateConfig({
                  ...config,
                  dns: { ...config.dns, enabled: v },
                }),
              icon: Globe,
            },
            {
              title: "Security",
              desc: "Blocks malicious and phishing websites",
              checked: config.browsing_security.enabled,
              onChange: (v: boolean) =>
                onUpdateConfig({
                  ...config,
                  browsing_security: {
                    ...config.browsing_security,
                    enabled: v,
                  },
                }),
              icon: ShieldAlert,
            },
            {
              title: "HTTPS",
              desc: "Inspects encrypted TLS traffic using local Root CA",
              checked: config.network.https_filtering_enabled,
              onChange: (v: boolean) =>
                onUpdateConfig({
                  ...config,
                  network: {
                    ...config.network,
                    https_filtering_enabled: v,
                  },
                }),
              icon: Lock,
            },
          ].map(({ title, desc, checked, onChange, icon: Icon }) => (
            <button
              key={title}
              type="button"
              aria-pressed={checked}
              title={desc}
              onClick={() => onChange(!checked)}
              className={`group flex flex-col items-center justify-center gap-3 rounded-2xl border p-5 text-center transition-all ${
                checked
                  ? "border-adguard-emerald/50 bg-adguard-emerald/10 shadow-[0_0_24px_rgba(103,178,121,0.12)] hover:border-adguard-emerald/75 hover:bg-adguard-emerald/15"
                  : "border-adguard-border bg-adguard-surface/60 hover:border-slate-600 hover:bg-adguard-surface"
              }`}
            >
              <div
                className={`flex h-12 w-12 items-center justify-center rounded-xl transition-all ${
                  checked
                    ? "bg-adguard-emerald/20 text-adguard-emerald shadow-[0_0_16px_rgba(103,178,121,0.25)]"
                    : "bg-slate-800/80 text-slate-500 group-hover:text-slate-300"
                }`}
              >
                <Icon className="h-6 w-6" />
              </div>
              <div className="space-y-1">
                <div
                  className={`text-sm font-semibold transition-colors ${
                    checked ? "text-white" : "text-slate-400 group-hover:text-slate-200"
                  }`}
                >
                  {title}
                </div>
                <div className="inline-flex items-center gap-1.5 text-[11px] font-medium">
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${
                      checked ? "bg-adguard-emerald" : "bg-slate-600"
                    }`}
                  />
                  <span className={checked ? "text-adguard-emerald" : "text-slate-500"}>
                    {checked ? "Active" : "Inactive"}
                  </span>
                </div>
              </div>
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}
