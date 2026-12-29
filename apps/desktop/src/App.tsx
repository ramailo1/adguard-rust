import { useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  AppWindow,
  BarChart3,
  CheckCircle2,
  Headphones,
  Home,
  Moon,
  RefreshCw,
  Settings,
  Shield,
  ShieldCheck,
  Sun,
} from "lucide-react";
import { api } from "./api";
import { AppsManagementPage } from "./pages/AppsManagementPage";
import { FilteringLogPage } from "./pages/FilteringLogPage";
import { HomePage } from "./pages/HomePage";
import { ProtectionPage } from "./pages/ProtectionPage";
import { SettingsPage, SettingsSubTab } from "./pages/SettingsPage";
import { StatisticsPage } from "./pages/StatisticsPage";
import { SupportPage } from "./pages/SupportPage";
import { UpdatesPage } from "./pages/UpdatesPage";
import type {
  DnsServerConfig,
  EntireSettings,
  EntityUpdateResult,
  FilterLogEntry,
  InterceptionStatus,
  LicenseState,
  ProtectionStats,
  UpdateInfo,
} from "./types";

type NavTab =
  | "home"
  | "protection"
  | "statistics"
  | "apps"
  | "log"
  | "updates"
  | "support"
  | "settings";

export default function App() {
  const [tab, setTab] = useState<NavTab>("home");
  const [settingsSubTab, setSettingsSubTab] = useState<SettingsSubTab>("general");
  const [config, setConfig] = useState<EntireSettings | null>(null);
  const [status, setStatus] = useState<InterceptionStatus | null>(null);
  const [stats, setStats] = useState<ProtectionStats>({
    ads_blocked: 0,
    trackers_blocked: 0,
    threats_blocked: 0,
    dns_blocked: 0,
    total_requests: 0,
    bytes_saved: 0,
    uptime_secs: 0,
  });
  const [logs, setLogs] = useState<FilterLogEntry[]>([]);
  const [dnsServers, setDnsServers] = useState<DnsServerConfig[]>([]);
  const [license, setLicense] = useState<LicenseState | null>(null);
  const [updateInfo, setUpdateInfo] = useState<UpdateInfo | null>(null);
  const [entityResults, setEntityResults] = useState<EntityUpdateResult[]>([]);
  const [updatingFilters, setUpdatingFilters] = useState(false);
  const [toast, setToast] = useState<string | null>(null);

  const showToast = (msg: string) => {
    setToast(msg);
    setTimeout(() => setToast(null), 3200);
  };

  useEffect(() => {
    Promise.all([
      api.getConfig(),
      api.getStatus(),
      api.getStats(),
      api.getLogs(400),
      api.getDnsServers(),
      api.getLicenseState(),
      api.getUpdateInfo(),
    ]).then(([cfg, st, s, l, servers, lic, upd]) => {
      setConfig(cfg);
      setStatus(st);
      setStats(s);
      setLogs(l);
      setDnsServers(servers);
      setLicense(lic);
      setUpdateInfo(upd);
    });

    const uLog = api.onFilterLog((entry) =>
      setLogs((prev) => [entry, ...prev].slice(0, 800))
    );
    const uStats = api.onStatsUpdated(setStats);
    const uStatus = api.onStatusUpdated(setStatus);
    const uNav = api.onNavigate((target) => {
      if (target === "log") setTab("log");
    });

    return () => {
      uLog.then((f) => f());
      uStats.then((f) => f());
      uStatus.then((f) => f());
      uNav.then((f) => f());
    };
  }, []);

  useEffect(() => {
    const theme = config?.application.color_theme ?? "Dark";
    const apply = (isLight: boolean) => {
      document.documentElement.classList.toggle("light", isLight);
      document.documentElement.classList.toggle("dark", !isLight);
    };
    if (theme === "Light") {
      apply(true);
      return;
    }
    if (theme === "Dark") {
      apply(false);
      return;
    }
    const mq = window.matchMedia("(prefers-color-scheme: light)");
    apply(mq.matches);
    const handler = (e: MediaQueryListEvent) => apply(e.matches);
    mq.addEventListener("change", handler);
    return () => mq.removeEventListener("change", handler);
  }, [config?.application.color_theme]);

  const persistConfig = async (next: EntireSettings) => {
    setConfig(next);
    const st = await api.updateConfig(next);
    setStatus(st);
  };

  const handleToggleProtection = async () => {
    if (!config || !status) return;
    const nextEnabled = !status.active;
    const st = await api.toggleProtection(nextEnabled);
    setStatus(st);
    setConfig({ ...config, protection_enabled: nextEnabled });
  };

  const handleInstallCa = async () => {
    try {
      const st = await api.installCaCert();
      setStatus(st);
      showToast("Root CA certificate installed.");
    } catch (e) {
      showToast(`Certificate install failed: ${String(e)}`);
    }
  };

  const handleUpdateFilters = async () => {
    setUpdatingFilters(true);
    try {
      const results = await api.updateFilters();
      setEntityResults(results);
      setConfig(await api.getConfig());
      showToast("Filters and databases updated.");
    } catch (e) {
      showToast(`Filter update failed: ${String(e)}`);
    } finally {
      setUpdatingFilters(false);
    }
  };

  const handleQuickRule = async (domain: string, allow: boolean, isDns: boolean) => {
    const rule = allow ? `@@||${domain}^` : `||${domain}^`;
    const updated = await api.addUserRule(rule, isDns);
    setConfig(updated);
    showToast(`Added ${isDns ? "DNS " : ""}rule: ${rule}`);
  };

  const navigateFromChild = (target: string) => {
    if (target === "settings-license") {
      setSettingsSubTab("license");
      setTab("settings");
    } else if (target === "updates") {
      setTab("updates");
    }
  };

  if (!config || !status || !license || !updateInfo) {
    return (
      <div className="flex h-screen items-center justify-center bg-adguard-bg text-slate-300">
        Loading AdGuard Rust...
      </div>
    );
  }

  const navItems: { id: NavTab; label: string; icon: typeof Shield }[] = [
    { id: "home", label: "Home", icon: Home },
    { id: "protection", label: "Protection", icon: ShieldCheck },
    { id: "statistics", label: "Statistics", icon: BarChart3 },
    { id: "apps", label: "Apps Management", icon: AppWindow },
    { id: "log", label: "Filtering Log", icon: Activity },
    { id: "updates", label: "Updates", icon: RefreshCw },
    { id: "support", label: "Support", icon: Headphones },
    { id: "settings", label: "Settings", icon: Settings },
  ];

  return (
    <div className="flex h-screen bg-adguard-bg text-slate-100 select-none">
      {/* Sidebar */}
      <aside className="flex w-56 flex-col border-r border-adguard-border bg-adguard-surface p-4">
        <div className="mb-6 flex items-center gap-2.5 px-2">
          <div
            className={`flex h-9 w-9 items-center justify-center rounded-xl text-white shadow-lg transition-colors ${
              status.active
                ? "bg-adguard-emerald shadow-adguard-emerald/20"
                : "bg-rose-500 shadow-rose-500/20"
            }`}
          >
            <Shield className="h-5 w-5" />
          </div>
          <div>
            <div className="text-sm font-semibold tracking-tight text-white">
              AdGuard Rust
            </div>
            <div className="text-[11px] text-slate-400">
              v{updateInfo.current_version} · {config.application.update_channel}
            </div>
          </div>
        </div>

        <nav className="flex-1 space-y-1">
          {navItems.map(({ id, label, icon: Icon }) => {
            const active = tab === id;
            return (
              <button
                key={id}
                onClick={() => setTab(id)}
                className={`flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition ${
                  active
                    ? "bg-adguard-emerald-soft text-adguard-emerald"
                    : "text-slate-300 hover:bg-adguard-surface-elevated hover:text-white"
                }`}
              >
                <Icon className="h-4 w-4" />
                {label}
              </button>
            );
          })}
        </nav>

        <div className="mt-auto space-y-2">
          <button
            type="button"
            onClick={() => {
              const nextTheme =
                config.application.color_theme === "Light" ? "Dark" : "Light";
              persistConfig({
                ...config,
                application: { ...config.application, color_theme: nextTheme },
              });
            }}
            className="flex w-full items-center justify-between rounded-lg border border-adguard-border bg-adguard-bg/70 px-3 py-2 text-xs font-medium text-slate-300 transition hover:bg-adguard-surface-elevated"
            title="Switch between Light and Dark mode"
          >
            <span className="flex items-center gap-2">
              {config.application.color_theme === "Light" ? (
                <Moon className="h-3.5 w-3.5 text-adguard-emerald" />
              ) : (
                <Sun className="h-3.5 w-3.5 text-amber-400" />
              )}
              {config.application.color_theme === "Light"
                ? "Dark Mode"
                : "Light Mode"}
            </span>
            <span className="text-[10px] text-slate-400">
              {config.application.color_theme}
            </span>
          </button>

          <div className="rounded-lg border border-adguard-border bg-adguard-bg/70 p-3 text-xs">
            <div className="flex items-center gap-2 font-medium text-slate-200">
              <span
                className={`h-2 w-2 rounded-full transition-colors ${
                  status.active ? "bg-adguard-emerald" : "bg-rose-500"
                }`}
              />
              {status.service_mode === "RemoteService"
                ? "adguard-rust-svc"
                : "Embedded Engine"}
            </div>
            <div className="mt-1 text-[11px] text-slate-400">
              {status.mode} · {status.is_admin ? "Admin" : "User"}
            </div>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <main className="flex-1 overflow-y-auto p-6">
        {status.last_error && (
          <div className="mb-4 flex items-start gap-3 rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-xs text-amber-200">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
            <div className="flex-1">
              <div className="font-semibold text-amber-100">Interception Notice</div>
              <p className="mt-0.5 opacity-90">{status.last_error}</p>
            </div>
            {config.network.interception_mode === "WinDivert" && (
              <button
                onClick={() =>
                  persistConfig({
                    ...config,
                    network: { ...config.network, interception_mode: "SystemProxy" },
                  })
                }
                className="shrink-0 rounded-lg bg-amber-500/20 px-3 py-1.5 font-medium text-amber-100 hover:bg-amber-500/30"
              >
                Switch to System Proxy
              </button>
            )}
          </div>
        )}

        {toast && (
          <div className="fixed bottom-5 right-5 z-50 flex items-center gap-2 rounded-xl border border-adguard-emerald/40 bg-adguard-surface-elevated px-4 py-2.5 text-sm text-white shadow-xl">
            <CheckCircle2 className="h-4 w-4 text-adguard-emerald" />
            {toast}
          </div>
        )}

        {tab === "home" && (
          <HomePage
            config={config}
            status={status}
            stats={stats}
            license={license}
            updateInfo={updateInfo}
            onToggleProtection={handleToggleProtection}
            onUpdateConfig={persistConfig}
            onUpdateFilters={handleUpdateFilters}
            onInstallCa={handleInstallCa}
            updatingFilters={updatingFilters}
            onNavigate={navigateFromChild}
          />
        )}

        {tab === "protection" && (
          <ProtectionPage
            config={config}
            dnsServers={dnsServers}
            onUpdateConfig={persistConfig}
            onSetConfig={setConfig}
            onSetDnsServers={setDnsServers}
            onUpdateFilters={handleUpdateFilters}
            updatingFilters={updatingFilters}
            showToast={showToast}
          />
        )}

        {tab === "statistics" && <StatisticsPage />}

        {tab === "apps" && (
          <AppsManagementPage config={config} onUpdateConfig={persistConfig} />
        )}

        {tab === "log" && (
          <FilteringLogPage
            logs={logs}
            onClearLogs={() => setLogs([])}
            onQuickRule={handleQuickRule}
            showToast={showToast}
          />
        )}

        {tab === "updates" && (
          <UpdatesPage
            config={config}
            updateInfo={updateInfo}
            entityResults={entityResults}
            onSetUpdateInfo={setUpdateInfo}
            onUpdateConfig={persistConfig}
            onUpdateFilters={handleUpdateFilters}
            updatingFilters={updatingFilters}
            showToast={showToast}
          />
        )}

        {tab === "support" && (
          <SupportPage
            config={config}
            onUpdateConfig={persistConfig}
            showToast={showToast}
          />
        )}

        {tab === "settings" && (
          <SettingsPage
            initialSubTab={settingsSubTab}
            config={config}
            status={status}
            license={license}
            onSetLicense={setLicense}
            onUpdateConfig={persistConfig}
            onSetStatus={setStatus}
            showToast={showToast}
          />
        )}
      </main>
    </div>
  );
}
