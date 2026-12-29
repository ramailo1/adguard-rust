import { useMemo, useState } from "react";
import {
  ArrowLeft,
  BellOff,
  ChevronRight,
  Chrome,
  EyeOff,
  Globe,
  Link2,
  Lock,
  Plus,
  Puzzle,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  Trash2,
  Upload,
  Users,
} from "lucide-react";
import { api } from "../api";
import { Toggle } from "../components/UiPrimitives";
import type {
  DnsServerConfig,
  DnsServerProtocol,
  EntireSettings,
  ExtensionType,
  TrackingSettingsLevel,
} from "../types";

type ModuleKey =
  | "adblocking"
  | "tracking"
  | "annoyances"
  | "dns"
  | "security"
  | "parental"
  | "extensions"
  | "assistant"
  | "vpn";

type AdblockSubView = "main" | "filters" | "languages" | "user_rules";
type DnsSubView = "main" | "servers" | "filters" | "user_rules";

function formatUpdated(ts: number | null): string {
  if (!ts) return "Not updated yet";
  return `Updated: ${new Date(ts).toLocaleString()}`;
}

export function ProtectionPage({
  config,
  dnsServers,
  onUpdateConfig,
  onSetConfig,
  onSetDnsServers,
  onUpdateFilters,
  updatingFilters,
  showToast,
}: {
  config: EntireSettings;
  dnsServers: DnsServerConfig[];
  onUpdateConfig: (next: EntireSettings) => void;
  onSetConfig: (next: EntireSettings) => void;
  onSetDnsServers: (servers: DnsServerConfig[]) => void;
  onUpdateFilters: () => void;
  updatingFilters: boolean;
  showToast: (msg: string) => void;
}) {
  const [mod, setMod] = useState<ModuleKey>("adblocking");
  const [adSub, setAdSub] = useState<AdblockSubView>("main");
  const [dnsSub, setDnsSub] = useState<DnsSubView>("main");

  const [showConsent, setShowConsent] = useState(false);
  const [userRulesDraft, setUserRulesDraft] = useState(
    config.adblocking.user_rules.join("\n")
  );
  const [dnsRulesDraft, setDnsRulesDraft] = useState(
    config.dns.dns_user_rules.join("\n")
  );

  // Search states
  const [langSearch, setLangSearch] = useState("");
  const [langFilterMode, setLangFilterMode] = useState<"all" | "enabled" | "disabled">("all");
  const [filterSearch, setFilterSearch] = useState("");
  const [dnsFilterSearch, setDnsFilterSearch] = useState("");
  const [dnsProtoFilter, setDnsProtoFilter] = useState<"All" | DnsServerProtocol>("All");

  // Add custom filter (Adblock or DNS) state
  const [showAddFilter, setShowAddFilter] = useState<null | "ad" | "dns">(null);
  const [customFilterName, setCustomFilterName] = useState("");
  const [customFilterUrl, setCustomFilterUrl] = useState("");
  const [customFilterContent, setCustomFilterContent] = useState<string | null>(null);
  const [customFilterFileName, setCustomFilterFileName] = useState("");
  const [customFilterTrusted, setCustomFilterTrusted] = useState(false);
  const [importingFilter, setImportingFilter] = useState(false);

  // Add custom DNS server state
  const [showAddDnsServer, setShowAddDnsServer] = useState(false);
  const [newDnsName, setNewDnsName] = useState("");
  const [newDnsDesc, setNewDnsDesc] = useState("");
  const [newDnsProto, setNewDnsProto] = useState<DnsServerProtocol>("Doh");
  const [newDnsAddress, setNewDnsAddress] = useState("");

  // Add extension state
  const [showAddExt, setShowAddExt] = useState(false);
  const [extName, setExtName] = useState("");
  const [extUrl, setExtUrl] = useState("");
  const [extType, setExtType] = useState<ExtensionType>("Userscript");
  const [extContent, setExtContent] = useState("");

  const applyTrackingPreset = (level: TrackingSettingsLevel) => {
    const t = structuredClone(config.tracking);
    t.level = level;
    t.enabled = true;
    if (level === "Standard") {
      t.general.block_trackers = true;
      t.general.strip_url_params = true;
      t.tracking_methods.block_third_party_cookies = false;
      t.tracking_methods.block_first_party_cookies = false;
      t.browser_api.prevent_webrtc_ip_leak = false;
    } else if (level === "High") {
      t.general.block_trackers = true;
      t.general.strip_url_params = true;
      t.tracking_methods.block_third_party_cookies = true;
      t.tracking_methods.third_party_cookies_ttl_min = 180;
      t.tracking_methods.block_first_party_cookies = false;
      t.misc.hide_referer = true;
      t.misc.remove_x_client_data = true;
    } else if (level === "Extreme") {
      t.general.block_trackers = true;
      t.general.strip_url_params = true;
      t.general.hide_search_queries = true;
      t.tracking_methods.block_third_party_cookies = true;
      t.tracking_methods.block_first_party_cookies = true;
      t.tracking_methods.block_third_party_authorization = true;
      t.browser_api.prevent_webrtc_ip_leak = true;
      t.browser_api.block_push_api = true;
      t.browser_api.block_location_api = true;
      t.misc.hide_user_agent_hints = true;
    }
    onUpdateConfig({ ...config, tracking: t });
  };

  const handlePickFilterFile = () => {
    const input = document.createElement("input");
    input.type = "file";
    input.accept = ".txt,.hosts,.list";
    input.onchange = async () => {
      const file = input.files?.[0];
      if (!file) return;
      const text = await file.text();
      setCustomFilterContent(text);
      setCustomFilterFileName(file.name);
      if (!customFilterName.trim()) {
        setCustomFilterName(file.name.replace(/\.(txt|hosts|list)$/i, ""));
      }
    };
    input.click();
  };

  const handleSubmitCustomFilter = async (isDns: boolean) => {
    if (!customFilterUrl.trim() && !customFilterContent) {
      showToast("Provide a filter URL link or choose a local file.");
      return;
    }
    setImportingFilter(true);
    try {
      const updated = await api.addCustomFilter({
        name: customFilterName,
        url: customFilterUrl,
        content: customFilterContent,
        isDns,
        isTrusted: customFilterTrusted,
      });
      onSetConfig(updated);
      setShowAddFilter(null);
      setCustomFilterName("");
      setCustomFilterUrl("");
      setCustomFilterContent(null);
      setCustomFilterFileName("");
      setCustomFilterTrusted(false);
      showToast(`${isDns ? "DNS filter" : "Filter"} imported and enabled.`);
    } catch (e) {
      showToast(`Import failed: ${String(e)}`);
    } finally {
      setImportingFilter(false);
    }
  };

  const handleRemoveFilter = async (id: string) => {
    const updated = await api.removeCustomFilter(id);
    onSetConfig(updated);
    showToast("Custom filter removed.");
  };

  const handleAddCustomDnsServer = () => {
    if (!newDnsName.trim() || !newDnsAddress.trim()) {
      showToast("Enter both a server name and upstream address.");
      return;
    }
    const server: DnsServerConfig = {
      id: `custom-dns-${Date.now()}`,
      name: newDnsName.trim(),
      provider: "Custom",
      description: newDnsDesc.trim() || "Custom DNS server",
      protocol: newDnsProto,
      address: newDnsAddress.trim().split(/\r?\n/)[0].trim(),
      is_custom: true,
      tags: ["Custom", newDnsProto],
    };
    const nextConfig: EntireSettings = {
      ...config,
      dns: {
        ...config.dns,
        selected_server_id: server.id,
        custom_servers: [...config.dns.custom_servers, server],
      },
    };
    onUpdateConfig(nextConfig);
    onSetDnsServers([...dnsServers, server]);
    setShowAddDnsServer(false);
    setNewDnsName("");
    setNewDnsDesc("");
    setNewDnsAddress("");
    showToast(`Added and selected DNS server: ${server.name}`);
  };

  const handleDeleteCustomDnsServer = (id: string) => {
    const nextCustom = config.dns.custom_servers.filter((s) => s.id !== id);
    const nextSelected =
      config.dns.selected_server_id === id ? "system-dns" : config.dns.selected_server_id;
    onUpdateConfig({
      ...config,
      dns: { ...config.dns, custom_servers: nextCustom, selected_server_id: nextSelected },
    });
    onSetDnsServers(dnsServers.filter((s) => s.id !== id));
    showToast("Custom DNS server deleted.");
  };

  const handleAddExtensionFile = () => {
    const input = document.createElement("input");
    input.type = "file";
    input.accept = ".js,.css,.txt";
    input.onchange = async () => {
      const file = input.files?.[0];
      if (!file) return;
      const text = await file.text();
      setExtContent(text);
      if (!extName.trim()) setExtName(file.name.replace(/\.(js|css|txt)$/i, ""));
      if (file.name.toLowerCase().endsWith(".css")) setExtType("Userstyle");
    };
    input.click();
  };

  const handleSaveExtension = () => {
    if (!extName.trim()) {
      showToast("Enter an extension name.");
      return;
    }
    const item = {
      id: `ext-${Date.now()}`,
      name: extName.trim(),
      version: "1.0.0",
      enabled: true,
      description: extUrl.trim() ? `Imported from ${extUrl.trim()}` : "Custom extension",
      homepage: extUrl.trim() || "https://adguard.com",
      unsafe_csp: false,
      ext_type: extType,
      content: extContent || `// ${extName.trim()}\n`,
    };
    onUpdateConfig({
      ...config,
      extensions: {
        ...config.extensions,
        extensions: [...config.extensions.extensions, item],
      },
    });
    setShowAddExt(false);
    setExtName("");
    setExtUrl("");
    setExtContent("");
    showToast(`Installed extension: ${item.name}`);
  };

  const activeDnsServer =
    dnsServers.find((s) => s.id === config.dns.selected_server_id) ?? dnsServers[0];

  const adFilterLists = useMemo(() => {
    const q = filterSearch.trim().toLowerCase();
    return config.adblocking.filter_lists.filter(
      (f) =>
        !f.is_dns &&
        (!q ||
          f.name.toLowerCase().includes(q) ||
          f.description.toLowerCase().includes(q) ||
          f.group.toLowerCase().includes(q))
    );
  }, [config.adblocking.filter_lists, filterSearch]);

  const dnsFilterLists = useMemo(() => {
    const q = dnsFilterSearch.trim().toLowerCase();
    return config.adblocking.filter_lists.filter(
      (f) =>
        f.is_dns &&
        (!q ||
          f.name.toLowerCase().includes(q) ||
          f.description.toLowerCase().includes(q))
    );
  }, [config.adblocking.filter_lists, dnsFilterSearch]);

  const filteredRegional = useMemo(() => {
    const q = langSearch.trim().toLowerCase();
    return (config.adblocking.regional_filters ?? []).filter((r) => {
      if (langFilterMode === "enabled" && !r.enabled) return false;
      if (langFilterMode === "disabled" && r.enabled) return false;
      return (
        !q ||
        r.language.toLowerCase().includes(q) ||
        r.filter_name.toLowerCase().includes(q)
      );
    });
  }, [config.adblocking.regional_filters, langSearch, langFilterMode]);

  const filteredDnsServers = useMemo(() => {
    return dnsServers.filter(
      (s) => dnsProtoFilter === "All" || s.protocol === dnsProtoFilter
    );
  }, [dnsServers, dnsProtoFilter]);

  const modules: { id: ModuleKey; label: string; icon: typeof Shield; active: boolean }[] = [
    { id: "adblocking", label: "Ad blocking", icon: Shield, active: config.adblocking.enabled },
    { id: "tracking", label: "Tracking protection", icon: EyeOff, active: config.tracking.enabled },
    { id: "annoyances", label: "Annoyance blocking", icon: BellOff, active: config.annoyances.enabled },
    { id: "dns", label: "DNS protection", icon: Globe, active: config.dns.enabled },
    { id: "security", label: "Browsing security", icon: ShieldAlert, active: config.browsing_security.enabled },
    { id: "parental", label: "Parental control", icon: Users, active: config.parental_control.enabled },
    { id: "extensions", label: "Extensions", icon: Puzzle, active: config.extensions.enabled },
    { id: "assistant", label: "Browser Assistant", icon: Chrome, active: false },
    { id: "vpn", label: "AdGuard VPN", icon: Lock, active: false },
  ];

  const renderImportFilterPanel = (isDns: boolean) => (
    <div className="rounded-xl border border-adguard-emerald/40 bg-adguard-surface-elevated p-4 space-y-3 text-xs">
      <div className="flex items-center justify-between">
        <h4 className="font-semibold text-white">
          {isDns ? "Add DNS filter (from URL link or file)" : "Add custom filter (from URL link or file)"}
        </h4>
        <button
          onClick={() => setShowAddFilter(null)}
          className="text-slate-400 hover:text-white"
        >
          Cancel
        </button>
      </div>
      <div className="grid gap-3 sm:grid-cols-2">
        <div>
          <label className="text-slate-400">Filter name</label>
          <input
            value={customFilterName}
            onChange={(e) => setCustomFilterName(e.target.value)}
            placeholder={isDns ? "e.g. My DNS Blocklist" : "e.g. My Custom Filter"}
            className="mt-1 w-full rounded-lg border border-adguard-border bg-adguard-bg px-3 py-1.5 text-white"
          />
        </div>
        <div>
          <label className="flex items-center gap-1 text-slate-400">
            <Link2 className="h-3 w-3" /> Import from URL link
          </label>
          <input
            value={customFilterUrl}
            onChange={(e) => setCustomFilterUrl(e.target.value)}
            placeholder="https://example.com/filter.txt"
            className="mt-1 w-full rounded-lg border border-adguard-border bg-adguard-bg px-3 py-1.5 font-mono text-[11px] text-white"
          />
        </div>
      </div>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <button
            onClick={handlePickFilterFile}
            className="flex items-center gap-1.5 rounded-lg border border-adguard-border bg-adguard-bg px-3 py-1.5 font-medium text-slate-200 hover:border-adguard-emerald"
          >
            <Upload className="h-3.5 w-3.5" />
            {customFilterFileName ? `File: ${customFilterFileName}` : "Import from local file (.txt / hosts)"}
          </button>
          <label className="flex items-center gap-1.5 text-slate-300">
            <input
              type="checkbox"
              checked={customFilterTrusted}
              onChange={(e) => setCustomFilterTrusted(e.target.checked)}
              className="accent-adguard-emerald"
            />
            Trusted filter
          </label>
        </div>
        <button
          onClick={() => handleSubmitCustomFilter(isDns)}
          disabled={importingFilter}
          className="rounded-lg bg-adguard-emerald px-4 py-1.5 font-semibold text-white hover:bg-adguard-emerald-hover disabled:opacity-60"
        >
          {importingFilter ? "Importing..." : "Add & Enable Filter"}
        </button>
      </div>
    </div>
  );

  return (
    <div className="flex h-full gap-5">
      {/* Module Selector Column */}
      <div className="w-56 shrink-0 space-y-1">
        <h2 className="mb-3 px-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
          Protection Modules
        </h2>
        {modules.map(({ id, label, icon: Icon, active }) => (
          <button
            key={id}
            onClick={() => {
              setMod(id);
              setAdSub("main");
              setDnsSub("main");
              setShowAddFilter(null);
            }}
            className={`flex w-full items-center justify-between rounded-lg px-3 py-2 text-left text-xs font-medium transition ${
              mod === id
                ? "bg-adguard-emerald-soft text-adguard-emerald"
                : "text-slate-300 hover:bg-adguard-surface"
            }`}
          >
            <span className="flex items-center gap-2.5">
              <Icon className="h-4 w-4" />
              {label}
            </span>
            <span
              className={`h-2 w-2 rounded-full ${
                active ? "bg-adguard-emerald" : "bg-slate-600"
              }`}
            />
          </button>
        ))}
      </div>

      {/* Module Details */}
      <div className="flex-1 overflow-y-auto pr-1 space-y-5">
        {/* ================= AD BLOCKING ================= */}
        {mod === "adblocking" && adSub === "main" && (
          <>
            <div className="flex items-center justify-between rounded-xl border border-adguard-border bg-adguard-surface p-5">
              <div>
                <h1 className="text-lg font-bold">Ad blocking</h1>
                <p className="text-xs text-slate-400">
                  Blocks unwanted ads like popups, banners, video ads, and Windows ads.
                </p>
              </div>
              <Toggle
                checked={config.adblocking.enabled}
                onChange={(v) =>
                  onUpdateConfig({ ...config, adblocking: { ...config.adblocking, enabled: v } })
                }
              />
            </div>

            <div className="space-y-2 rounded-xl border border-adguard-border bg-adguard-surface p-4">
              {/* Basic protection */}
              <div className="flex items-center justify-between rounded-lg bg-adguard-bg/60 px-4 py-3 text-xs">
                <div>
                  <div className="font-semibold text-white">Basic protection</div>
                  <div className="text-slate-400">Removes most ads from websites</div>
                  {!config.adblocking.basic_protection_enabled && (
                    <div className="mt-1 font-medium text-amber-400">
                      Without Basic protection, most ads won&apos;t be blocked
                    </div>
                  )}
                </div>
                <Toggle
                  checked={config.adblocking.basic_protection_enabled}
                  onChange={(v) =>
                    onUpdateConfig({
                      ...config,
                      adblocking: { ...config.adblocking, basic_protection_enabled: v },
                    })
                  }
                />
              </div>

              {/* Search ads & Windows OS ads */}
              <div className="flex items-center justify-between rounded-lg bg-adguard-bg/60 px-4 py-3 text-xs">
                <div>
                  <div className="font-semibold text-white">Block search ads and self-promotion</div>
                  <div className="text-slate-400">
                    Blocks ads in search results and self-promotion of websites
                  </div>
                </div>
                <Toggle
                  checked={config.adblocking.block_search_ads_and_self_promotion}
                  onChange={(v) =>
                    onUpdateConfig({
                      ...config,
                      adblocking: { ...config.adblocking, block_search_ads_and_self_promotion: v },
                    })
                  }
                />
              </div>

              <div className="flex items-center justify-between rounded-lg bg-adguard-bg/60 px-4 py-3 text-xs">
                <div>
                  <div className="font-semibold text-white">Disable Windows OS ads</div>
                  <div className="text-slate-400">
                    Blocks Microsoft ads in Start menu suggestions, sponsored apps, or tips
                  </div>
                </div>
                <Toggle
                  checked={config.adblocking.disable_windows_os_ads}
                  onChange={(v) =>
                    onUpdateConfig({
                      ...config,
                      adblocking: { ...config.adblocking, disable_windows_os_ads: v },
                    })
                  }
                />
              </div>

              {/* Language-specific ad blocking drill-down */}
              <div className="flex items-center justify-between rounded-lg bg-adguard-bg/60 px-4 py-3 text-xs">
                <button
                  onClick={() => setAdSub("languages")}
                  className="flex flex-1 items-center justify-between pr-4 text-left"
                >
                  <div>
                    <div className="font-semibold text-white">Language-specific ad blocking</div>
                    <div className="text-slate-400">
                      Blocks ads on websites in specified languages (
                      {(config.adblocking.regional_filters ?? []).filter((r) => r.enabled).length} enabled)
                    </div>
                  </div>
                  <ChevronRight className="h-4 w-4 text-slate-400" />
                </button>
                <div className="border-l border-adguard-border pl-3">
                  <Toggle
                    checked={config.adblocking.auto_detect_language_filters}
                    onChange={(v) =>
                      onUpdateConfig({
                        ...config,
                        adblocking: { ...config.adblocking, auto_detect_language_filters: v },
                      })
                    }
                  />
                </div>
              </div>

              {/* AdGuard filters drill-down */}
              <div className="flex items-center justify-between rounded-lg bg-adguard-bg/60 px-4 py-3 text-xs">
                <button
                  onClick={() => setAdSub("filters")}
                  className="flex flex-1 items-center justify-between pr-2 text-left"
                >
                  <div>
                    <div className="font-semibold text-white">AdGuard filters</div>
                    <div className="text-slate-400">
                      Manage built-in and custom ad blocking filter lists (
                      {config.adblocking.filter_lists.filter((f) => !f.is_dns && f.enabled).length}{" "}
                      enabled)
                    </div>
                  </div>
                  <ChevronRight className="h-4 w-4 text-slate-400" />
                </button>
              </div>

              {/* User rules drill-down */}
              <div className="flex items-center justify-between rounded-lg bg-adguard-bg/60 px-4 py-3 text-xs">
                <button
                  onClick={() => {
                    setUserRulesDraft(config.adblocking.user_rules.join("\n"));
                    setAdSub("user_rules");
                  }}
                  className="flex flex-1 items-center justify-between pr-4 text-left"
                >
                  <div>
                    <div className="font-semibold text-white">User rules</div>
                    <div className="text-slate-400">
                      Contains manually added rules and rules created via filtering log
                    </div>
                  </div>
                  <ChevronRight className="h-4 w-4 text-slate-400" />
                </button>
                <div className="border-l border-adguard-border pl-3">
                  <Toggle
                    checked={config.adblocking.user_rules_enabled}
                    onChange={(v) =>
                      onUpdateConfig({
                        ...config,
                        adblocking: { ...config.adblocking, user_rules_enabled: v },
                      })
                    }
                  />
                </div>
              </div>
            </div>
          </>
        )}

        {/* AD BLOCKING -> ADGUARD FILTERS */}
        {mod === "adblocking" && adSub === "filters" && (
          <div className="space-y-4">
            <button
              onClick={() => setAdSub("main")}
              className="flex items-center gap-1.5 text-xs text-slate-400 hover:text-white"
            >
              <ArrowLeft className="h-3.5 w-3.5" /> Back
            </button>

            <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-adguard-border bg-adguard-surface p-5">
              <div>
                <h1 className="text-lg font-bold">AdGuard filters</h1>
                <p className="text-xs text-slate-400">
                  Enable, search, update, or import built-in and custom filter lists.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <div className="relative">
                  <Search className="absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-400" />
                  <input
                    value={filterSearch}
                    onChange={(e) => setFilterSearch(e.target.value)}
                    placeholder="Search filters..."
                    className="w-44 rounded-lg border border-adguard-border bg-adguard-bg py-1.5 pl-8 pr-3 text-xs text-white"
                  />
                </div>
                <button
                  onClick={onUpdateFilters}
                  disabled={updatingFilters}
                  className="flex items-center gap-1.5 whitespace-nowrap rounded-lg border border-adguard-border bg-adguard-bg px-3 py-1.5 text-xs font-semibold text-slate-200 hover:border-adguard-emerald disabled:opacity-60"
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${updatingFilters ? "animate-spin" : ""}`} />
                  Update filters
                </button>
                <button
                  onClick={() => setShowAddFilter(showAddFilter === "ad" ? null : "ad")}
                  className="flex items-center gap-1 whitespace-nowrap rounded-lg bg-adguard-emerald px-3 py-1.5 text-xs font-semibold text-white"
                >
                  <Plus className="h-3.5 w-3.5" /> Add filter
                </button>
              </div>
            </div>

            {showAddFilter === "ad" && renderImportFilterPanel(false)}

            <div className="space-y-2">
              {adFilterLists.map((list) => (
                <div
                  key={list.id}
                  className="flex items-center justify-between gap-3 rounded-xl border border-adguard-border bg-adguard-surface px-4 py-3"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2 text-sm font-semibold">
                      <span>{list.name}</span>
                      <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-300">
                        {list.group}
                      </span>
                      {list.is_trusted && (
                        <span className="rounded bg-adguard-emerald-soft px-1.5 py-0.5 text-[10px] text-adguard-emerald">
                          Trusted
                        </span>
                      )}
                    </div>
                    <p className="text-xs text-slate-400">{list.description}</p>
                    <p className="mt-0.5 text-[11px] text-slate-500">
                      {list.rule_count.toLocaleString()} rules · {formatUpdated(list.last_updated_ms)}
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    {list.is_custom && (
                      <button
                        onClick={() => handleRemoveFilter(list.id)}
                        className="rounded-lg p-1.5 text-rose-300 hover:bg-rose-500/15"
                        title="Remove custom filter"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    )}
                    <Toggle
                      checked={list.enabled}
                      onChange={(v) =>
                        onUpdateConfig({
                          ...config,
                          adblocking: {
                            ...config.adblocking,
                            filter_lists: config.adblocking.filter_lists.map((f) =>
                              f.id === list.id ? { ...f, enabled: v } : f
                            ),
                          },
                        })
                      }
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* AD BLOCKING -> LANGUAGES */}
        {mod === "adblocking" && adSub === "languages" && (
          <div className="space-y-4">
            <button
              onClick={() => setAdSub("main")}
              className="flex items-center gap-1.5 text-xs text-slate-400 hover:text-white"
            >
              <ArrowLeft className="h-3.5 w-3.5" /> Back
            </button>
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-adguard-border bg-adguard-surface p-5">
              <div>
                <h1 className="text-lg font-bold">Language-specific ad blocking</h1>
                <p className="text-xs text-slate-400">
                  {(config.adblocking.regional_filters ?? []).filter((r) => r.enabled).length} of{" "}
                  {(config.adblocking.regional_filters ?? []).length} regional language filters enabled.
                </p>
              </div>
              <div className="flex items-center gap-3">
                <button
                  onClick={onUpdateFilters}
                  disabled={updatingFilters}
                  className="flex items-center gap-1.5 rounded-lg bg-adguard-emerald px-3 py-1.5 text-xs font-semibold text-white"
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${updatingFilters ? "animate-spin" : ""}`} />
                  Update Language Filters
                </button>
                <Toggle
                  checked={config.adblocking.auto_detect_language_filters}
                  onChange={(v) =>
                    onUpdateConfig({
                      ...config,
                      adblocking: { ...config.adblocking, auto_detect_language_filters: v },
                    })
                  }
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <div className="relative flex-1 min-w-[200px]">
                <Search className="absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
                <input
                  value={langSearch}
                  onChange={(e) => setLangSearch(e.target.value)}
                  placeholder="Search languages..."
                  className="w-full rounded-xl border border-adguard-border bg-adguard-surface py-2 pl-9 pr-4 text-xs text-white"
                />
              </div>
              {(["all", "enabled", "disabled"] as const).map((mode) => (
                <button
                  key={mode}
                  onClick={() => setLangFilterMode(mode)}
                  className={`rounded-full px-3 py-1.5 text-xs font-medium capitalize ${
                    langFilterMode === mode
                      ? "bg-adguard-emerald text-white"
                      : "bg-adguard-surface text-slate-400 hover:text-white"
                  }`}
                >
                  {mode}
                </button>
              ))}
            </div>

            <div className="space-y-2">
              {filteredRegional.map((reg) => (
                <div
                  key={reg.id}
                  className="flex items-center justify-between rounded-xl border border-adguard-border bg-adguard-surface px-4 py-3 text-xs"
                  title={reg.filter_name}
                >
                  <div>
                    <div className="text-sm font-semibold text-white">{reg.language}</div>
                    <div className="text-slate-400">{reg.filter_name} · {formatUpdated(reg.last_updated_ms)}</div>
                  </div>
                  <Toggle
                    checked={reg.enabled}
                    onChange={(v) =>
                      onUpdateConfig({
                        ...config,
                        adblocking: {
                          ...config.adblocking,
                          regional_filters: config.adblocking.regional_filters.map((item) =>
                            item.id === reg.id ? { ...item, enabled: v } : item
                          ),
                        },
                      })
                    }
                  />
                </div>
              ))}
            </div>
          </div>
        )}

        {/* AD BLOCKING -> USER RULES */}
        {mod === "adblocking" && adSub === "user_rules" && (
          <div className="space-y-4">
            <button
              onClick={() => setAdSub("main")}
              className="flex items-center gap-1.5 text-xs text-slate-400 hover:text-white"
            >
              <ArrowLeft className="h-3.5 w-3.5" /> Back
            </button>
            <div className="rounded-xl border border-adguard-border bg-adguard-surface p-5 space-y-3">
              <div className="flex items-center justify-between">
                <div>
                  <h1 className="text-lg font-bold">User rules</h1>
                  <p className="text-xs text-slate-400">
                    AdGuard / EasyList / uBO syntax (one rule per line).
                  </p>
                </div>
                <button
                  onClick={() => {
                    onUpdateConfig({
                      ...config,
                      adblocking: {
                        ...config.adblocking,
                        user_rules: userRulesDraft.split(/\r?\n/),
                      },
                    });
                    showToast("User rules saved.");
                  }}
                  className="rounded-lg bg-adguard-emerald px-4 py-1.5 text-xs font-semibold text-white"
                >
                  Save Rules
                </button>
              </div>
              <textarea
                value={userRulesDraft}
                onChange={(e) => setUserRulesDraft(e.target.value)}
                rows={12}
                className="w-full rounded-lg border border-adguard-border bg-adguard-bg p-3 font-mono text-xs text-slate-200"
              />
            </div>
          </div>
        )}

        {/* ================= TRACKING PROTECTION ================= */}
        {mod === "tracking" && (
          <>
            <div className="flex items-center justify-between rounded-xl border border-adguard-border bg-adguard-surface p-5">
              <div>
                <h1 className="text-lg font-bold">Tracking Protection (Stealth Mode)</h1>
                <p className="text-xs text-slate-400">
                  All 5 v8.1 groups: General, Tracking methods, Browser API, Windows Tracking & Anti-DPI.
                </p>
              </div>
              <Toggle
                checked={config.tracking.enabled}
                onChange={(v) =>
                  onUpdateConfig({ ...config, tracking: { ...config.tracking, enabled: v } })
                }
              />
            </div>

            <div className="grid grid-cols-4 gap-2">
              {(["Standard", "High", "Extreme", "Custom"] as TrackingSettingsLevel[]).map((lvl) => (
                <button
                  key={lvl}
                  onClick={() => applyTrackingPreset(lvl)}
                  className={`rounded-lg border py-2 text-xs font-semibold transition ${
                    config.tracking.level === lvl
                      ? "border-adguard-emerald bg-adguard-emerald-soft text-adguard-emerald"
                      : "border-adguard-border bg-adguard-surface text-slate-300"
                  }`}
                >
                  {lvl}
                </button>
              ))}
            </div>

            <div className="space-y-4">
              <div className="rounded-xl border border-adguard-border bg-adguard-surface p-4 space-y-2">
                <h3 className="text-xs font-semibold uppercase text-slate-400">General</h3>
                {[
                  ["block_trackers", "Block trackers"],
                  ["strip_url_params", "Strip tracking parameters from URLs (utm_*, fbclid, gclid)"],
                  ["hide_search_queries", "Hide search queries"],
                  ["send_dnt", "Send Do-Not-Track (DNT: 1)"],
                  ["send_sec_gpc", "Send Global Privacy Control (Sec-GPC: 1)"],
                ].map(([k, label]) => (
                  <div key={k} className="flex items-center justify-between rounded-lg bg-adguard-bg/60 px-3 py-2 text-xs">
                    <span>{label}</span>
                    <Toggle
                      checked={Boolean(config.tracking.general[k as keyof typeof config.tracking.general])}
                      onChange={(v) =>
                        onUpdateConfig({
                          ...config,
                          tracking: {
                            ...config.tracking,
                            level: "Custom",
                            general: { ...config.tracking.general, [k]: v },
                          },
                        })
                      }
                    />
                  </div>
                ))}
              </div>

              <div className="rounded-xl border border-adguard-border bg-adguard-surface p-4 space-y-2">
                <h3 className="text-xs font-semibold uppercase text-slate-400">Tracking Methods & Cookies</h3>
                {[
                  ["block_third_party_cookies", "Self-destruction of third-party cookies"],
                  ["block_first_party_cookies", "Self-destruction of first-party cookies"],
                  ["disable_third_party_cache", "Disable third-party cache (ETag / If-None-Match)"],
                  ["block_third_party_authorization", "Block third-party Authorization header"],
                ].map(([k, label]) => (
                  <div key={k} className="flex items-center justify-between rounded-lg bg-adguard-bg/60 px-3 py-2 text-xs">
                    <span>{label}</span>
                    <Toggle
                      checked={Boolean(config.tracking.tracking_methods[k as keyof typeof config.tracking.tracking_methods])}
                      onChange={(v) =>
                        onUpdateConfig({
                          ...config,
                          tracking: {
                            ...config.tracking,
                            level: "Custom",
                            tracking_methods: { ...config.tracking.tracking_methods, [k]: v },
                          },
                        })
                      }
                    />
                  </div>
                ))}
              </div>

              <div className="rounded-xl border border-adguard-border bg-adguard-surface p-4 space-y-2">
                <h3 className="text-xs font-semibold uppercase text-slate-400">Browser API & Windows Tracking</h3>
                {[
                  ["prevent_webrtc_ip_leak", "Prevent WebRTC IP leak", "browser_api"],
                  ["block_push_api", "Block Push API", "browser_api"],
                  ["block_location_api", "Block Location API", "browser_api"],
                  ["disable_windows_telemetry", "Disable Windows Telemetry", "windows_tracking"],
                  ["disable_windows_recall", "Disable Windows Recall", "windows_tracking"],
                  ["turn_off_advertising_id", "Turn off Advertising ID", "windows_tracking"],
                  ["disable_windows_defender_samples", "Disable Defender auto-samples", "windows_tracking"],
                  ["disable_wap_push_routing", "Disable WAP Push Routing Service", "windows_tracking"],
                ].map(([k, label, group]) => {
                  const g = group as "browser_api" | "windows_tracking";
                  const checked = Boolean((config.tracking[g] as Record<string, boolean>)[k]);
                  return (
                    <div key={k} className="flex items-center justify-between rounded-lg bg-adguard-bg/60 px-3 py-2 text-xs">
                      <span>{label}</span>
                      <Toggle
                        checked={checked}
                        onChange={(v) =>
                          onUpdateConfig({
                            ...config,
                            tracking: {
                              ...config.tracking,
                              level: "Custom",
                              [g]: { ...config.tracking[g], [k]: v },
                            },
                          })
                        }
                      />
                    </div>
                  );
                })}
              </div>

              <div className="rounded-xl border border-adguard-border bg-adguard-surface p-4 space-y-3">
                <h3 className="text-xs font-semibold uppercase text-slate-400">Miscellaneous & Anti-DPI</h3>
                <div className="flex items-center justify-between rounded-lg bg-adguard-bg/60 px-3 py-2 text-xs">
                  <span>Remove X-Client-Data header</span>
                  <Toggle
                    checked={config.tracking.misc.remove_x_client_data}
                    onChange={(v) =>
                      onUpdateConfig({
                        ...config,
                        tracking: { ...config.tracking, misc: { ...config.tracking.misc, remove_x_client_data: v } },
                      })
                    }
                  />
                </div>
                <div className="flex items-center justify-between rounded-lg bg-adguard-bg/60 px-3 py-2 text-xs">
                  <span>Hide Referer from third parties</span>
                  <Toggle
                    checked={config.tracking.misc.hide_referer}
                    onChange={(v) =>
                      onUpdateConfig({
                        ...config,
                        tracking: { ...config.tracking, misc: { ...config.tracking.misc, hide_referer: v } },
                      })
                    }
                  />
                </div>
                <div className="flex items-center justify-between rounded-lg bg-adguard-bg/60 px-3 py-2 text-xs">
                  <span>Enable Anti-DPI (ClientHello SNI split & HTTP fragmentation)</span>
                  <Toggle
                    checked={config.tracking.misc.anti_dpi.enabled}
                    onChange={(v) =>
                      onUpdateConfig({
                        ...config,
                        tracking: {
                          ...config.tracking,
                          misc: {
                            ...config.tracking.misc,
                            anti_dpi: { ...config.tracking.misc.anti_dpi, enabled: v },
                          },
                        },
                      })
                    }
                  />
                </div>
              </div>
            </div>
          </>
        )}

        {/* ================= ANNOYANCES ================= */}
        {mod === "annoyances" && (
          <div className="space-y-4">
            <div className="flex items-center justify-between rounded-xl border border-adguard-border bg-adguard-surface p-5">
              <div>
                <h1 className="text-lg font-bold">Annoyance Blocking</h1>
                <p className="text-xs text-slate-400">
                  Cookie notices, popups, mobile app banners, widgets, and support chats.
                </p>
              </div>
              <Toggle
                checked={config.annoyances.enabled}
                onChange={(v) => {
                  if (v && !config.annoyances.consented) setShowConsent(true);
                  else onUpdateConfig({ ...config, annoyances: { ...config.annoyances, enabled: v } });
                }}
              />
            </div>
            {showConsent && (
              <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-5 text-xs">
                <h3 className="text-sm font-bold text-amber-100">Annoyance Filter Consent Required</h3>
                <p className="mt-1 text-amber-200/90">
                  Annoyance filters block elements like cookie banners and mandatory prompts. Enable?
                </p>
                <div className="mt-3 flex gap-2">
                  <button
                    onClick={() => {
                      onUpdateConfig({
                        ...config,
                        annoyances: { ...config.annoyances, enabled: true, consented: true },
                      });
                      setShowConsent(false);
                    }}
                    className="rounded-lg bg-adguard-emerald px-3 py-1.5 font-semibold text-white"
                  >
                    Enable
                  </button>
                  <button
                    onClick={() => setShowConsent(false)}
                    className="rounded-lg border border-adguard-border px-3 py-1.5 text-slate-200"
                  >
                    Cancel
                  </button>
                </div>
              </div>
            )}
            <div className="rounded-xl border border-adguard-border bg-adguard-surface p-4 space-y-2">
              {[
                ["block_cookie_notices", "Cookie notices"],
                ["block_popups", "Popups"],
                ["block_mobile_app_banners", "Mobile app banners"],
                ["block_widgets", "Social & page widgets"],
                ["block_support_chats", "Online support chats & assistants"],
                ["block_other_annoyances", "Other annoyances"],
              ].map(([k, label]) => (
                <div key={k} className="flex items-center justify-between rounded-lg bg-adguard-bg/60 px-3 py-2 text-xs">
                  <span>{label}</span>
                  <Toggle
                    checked={Boolean(config.annoyances[k as keyof typeof config.annoyances])}
                    onChange={(v) =>
                      onUpdateConfig({
                        ...config,
                        annoyances: { ...config.annoyances, [k]: v },
                      })
                    }
                  />
                </div>
              ))}
            </div>
          </div>
        )}

        {/* ================= DNS PROTECTION ================= */}
        {mod === "dns" && dnsSub === "main" && (
          <div className="space-y-4">
            <div className="flex items-center justify-between rounded-xl border border-adguard-border bg-adguard-surface p-5">
              <div>
                <h1 className="text-lg font-bold">DNS protection</h1>
                <p className="text-xs text-slate-400">
                  Protects you from ads, trackers, and threats at the DNS level (127.0.0.1:{config.dns.dns_port}).
                </p>
              </div>
              <Toggle
                checked={config.dns.enabled}
                onChange={(v) => onUpdateConfig({ ...config, dns: { ...config.dns, enabled: v } })}
              />
            </div>

            <div className="space-y-2 rounded-xl border border-adguard-border bg-adguard-surface p-4">
              {/* DNS server drill-down */}
              <button
                onClick={() => setDnsSub("servers")}
                className="flex w-full items-center justify-between rounded-lg bg-adguard-bg/60 px-4 py-3.5 text-left text-xs hover:bg-adguard-surface-elevated"
              >
                <div>
                  <div className="text-sm font-semibold text-white">DNS server</div>
                  <div className="mt-0.5 text-slate-400">
                    Allows to select a DNS server to resolve DNS requests, block ads and trackers, and encrypt DNS traffic
                  </div>
                  <div className="mt-2 font-semibold text-adguard-emerald">
                    Current: {activeDnsServer?.name ?? "System DNS"} ({activeDnsServer?.protocol ?? "Dns"})
                  </div>
                </div>
                <ChevronRight className="h-4 w-4 text-slate-400" />
              </button>

              {/* DNS filters drill-down */}
              <div className="flex items-center justify-between rounded-lg bg-adguard-bg/60 px-4 py-3.5 text-xs">
                <button
                  onClick={() => setDnsSub("filters")}
                  className="flex flex-1 items-center justify-between pr-4 text-left"
                >
                  <div>
                    <div className="text-sm font-semibold text-white">DNS filters</div>
                    <div className="mt-0.5 text-slate-400">
                      Allows to add DNS filters from URL link or file to block ads and trackers at the domain level (
                      {config.adblocking.filter_lists.filter((f) => f.is_dns && f.enabled).length} enabled)
                    </div>
                  </div>
                  <ChevronRight className="h-4 w-4 text-slate-400" />
                </button>
                <div className="border-l border-adguard-border pl-3">
                  <Toggle
                    checked={config.dns.dns_filters_enabled}
                    onChange={(v) =>
                      onUpdateConfig({ ...config, dns: { ...config.dns, dns_filters_enabled: v } })
                    }
                  />
                </div>
              </div>

              {/* DNS user rules drill-down */}
              <div className="flex items-center justify-between rounded-lg bg-adguard-bg/60 px-4 py-3.5 text-xs">
                <button
                  onClick={() => {
                    setDnsRulesDraft(config.dns.dns_user_rules.join("\n"));
                    setDnsSub("user_rules");
                  }}
                  className="flex flex-1 items-center justify-between pr-4 text-left"
                >
                  <div>
                    <div className="text-sm font-semibold text-white">DNS user rules</div>
                    <div className="mt-0.5 text-slate-400">
                      Block, unblock, or redirect domains with your user rules
                    </div>
                  </div>
                  <ChevronRight className="h-4 w-4 text-slate-400" />
                </button>
                <div className="border-l border-adguard-border pl-3">
                  <Toggle
                    checked={config.dns.dns_user_rules_enabled}
                    onChange={(v) =>
                      onUpdateConfig({ ...config, dns: { ...config.dns, dns_user_rules_enabled: v } })
                    }
                  />
                </div>
              </div>
            </div>
          </div>
        )}

        {/* DNS -> SERVERS */}
        {mod === "dns" && dnsSub === "servers" && (
          <div className="space-y-4">
            <button
              onClick={() => setDnsSub("main")}
              className="flex items-center gap-1.5 text-xs text-slate-400 hover:text-white"
            >
              <ArrowLeft className="h-3.5 w-3.5" /> Back to DNS protection
            </button>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h1 className="text-lg font-bold">DNS server</h1>
                <p className="text-xs text-slate-400">
                  Choose System DNS, a recommended provider, or add your own custom DNS server.
                </p>
              </div>
              <button
                onClick={() => setShowAddDnsServer(!showAddDnsServer)}
                className="flex items-center gap-1 rounded-lg bg-adguard-emerald px-3 py-1.5 text-xs font-semibold text-white"
              >
                <Plus className="h-3.5 w-3.5" /> Add a custom DNS server
              </button>
            </div>

            {showAddDnsServer && (
              <div className="rounded-xl border border-adguard-emerald/40 bg-adguard-surface-elevated p-4 space-y-3 text-xs">
                <h4 className="font-semibold text-white">Add a custom DNS server</h4>
                <div className="grid gap-3 sm:grid-cols-3">
                  <input
                    value={newDnsName}
                    onChange={(e) => setNewDnsName(e.target.value)}
                    placeholder="Server name"
                    className="rounded-lg border border-adguard-border bg-adguard-bg px-3 py-1.5 text-white"
                  />
                  <select
                    value={newDnsProto}
                    onChange={(e) => setNewDnsProto(e.target.value as DnsServerProtocol)}
                    className="rounded-lg border border-adguard-border bg-adguard-bg px-3 py-1.5 text-white"
                  >
                    <option value="Doh">DNS-over-HTTPS (DoH)</option>
                    <option value="Dot">DNS-over-TLS (DoT)</option>
                    <option value="Doq">DNS-over-QUIC (DoQ)</option>
                    <option value="Dnscrypt">DNSCrypt</option>
                    <option value="Dns">Regular DNS</option>
                  </select>
                  <input
                    value={newDnsDesc}
                    onChange={(e) => setNewDnsDesc(e.target.value)}
                    placeholder="Description (optional)"
                    className="rounded-lg border border-adguard-border bg-adguard-bg px-3 py-1.5 text-white"
                  />
                </div>
                <textarea
                  value={newDnsAddress}
                  onChange={(e) => setNewDnsAddress(e.target.value)}
                  rows={2}
                  placeholder="IP, sdns://, https://, tls:// or quic:// (one per line)"
                  className="w-full rounded-lg border border-adguard-border bg-adguard-bg p-2.5 font-mono text-[11px] text-white"
                />
                <div className="flex justify-end gap-2">
                  <button
                    onClick={() => setShowAddDnsServer(false)}
                    className="rounded-lg border border-adguard-border px-3 py-1.5 text-slate-300"
                  >
                    Cancel
                  </button>
                  <button
                    onClick={handleAddCustomDnsServer}
                    className="rounded-lg bg-adguard-emerald px-4 py-1.5 font-semibold text-white"
                  >
                    Save and select
                  </button>
                </div>
              </div>
            )}

            <div className="flex flex-wrap gap-1.5 text-xs">
              {(["All", "Doh", "Dot", "Doq", "Dnscrypt", "Dns"] as const).map((p) => (
                <button
                  key={p}
                  onClick={() => setDnsProtoFilter(p)}
                  className={`rounded-full px-3 py-1 font-medium ${
                    dnsProtoFilter === p
                      ? "bg-adguard-emerald text-white"
                      : "bg-adguard-surface text-slate-400 hover:text-white"
                  }`}
                >
                  {p === "Dns" ? "Regular" : p}
                </button>
              ))}
            </div>

            <div className="grid gap-3 md:grid-cols-2">
              {filteredDnsServers.map((srv) => {
                const selected = config.dns.selected_server_id === srv.id;
                return (
                  <div
                    key={srv.id}
                    onClick={() =>
                      onUpdateConfig({ ...config, dns: { ...config.dns, selected_server_id: srv.id } })
                    }
                    className={`cursor-pointer rounded-xl border p-4 text-left transition ${
                      selected
                        ? "border-adguard-emerald bg-adguard-emerald-soft"
                        : "border-adguard-border bg-adguard-surface hover:border-slate-500"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-sm font-semibold text-white">{srv.name}</span>
                      <div className="flex items-center gap-1.5">
                        <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] font-mono text-slate-300">
                          {srv.protocol === "Dns" ? "Regular" : srv.protocol}
                        </span>
                        {srv.is_custom && (
                          <button
                            onClick={(e) => {
                              e.stopPropagation();
                              handleDeleteCustomDnsServer(srv.id);
                            }}
                            className="rounded p-1 text-rose-300 hover:bg-rose-500/20"
                          >
                            <Trash2 className="h-3 w-3" />
                          </button>
                        )}
                      </div>
                    </div>
                    <p className="mt-1 text-xs text-slate-400">{srv.description}</p>
                    <p className="mt-1 truncate font-mono text-[10px] text-slate-500">{srv.address}</p>
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {/* DNS -> FILTERS */}
        {mod === "dns" && dnsSub === "filters" && (
          <div className="space-y-4">
            <button
              onClick={() => setDnsSub("main")}
              className="flex items-center gap-1.5 text-xs text-slate-400 hover:text-white"
            >
              <ArrowLeft className="h-3.5 w-3.5" /> Back to DNS protection
            </button>
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-adguard-border bg-adguard-surface p-5">
              <div>
                <h1 className="text-lg font-bold">DNS filters</h1>
                <p className="text-xs text-slate-400">
                  Enable built-in DNS blocklists or import custom filter rules from a URL link or local file.
                </p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  onClick={onUpdateFilters}
                  disabled={updatingFilters}
                  className="flex items-center gap-1.5 rounded-lg border border-adguard-border px-3 py-1.5 text-xs font-semibold text-slate-200"
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${updatingFilters ? "animate-spin" : ""}`} />
                  Update
                </button>
                <button
                  onClick={() => setShowAddFilter(showAddFilter === "dns" ? null : "dns")}
                  className="flex items-center gap-1 rounded-lg bg-adguard-emerald px-3 py-1.5 text-xs font-semibold text-white"
                >
                  <Plus className="h-3.5 w-3.5" /> Add DNS filter
                </button>
              </div>
            </div>

            {showAddFilter === "dns" && renderImportFilterPanel(true)}

            <div className="relative">
              <Search className="absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
              <input
                value={dnsFilterSearch}
                onChange={(e) => setDnsFilterSearch(e.target.value)}
                placeholder="Search DNS filters..."
                className="w-full rounded-xl border border-adguard-border bg-adguard-surface py-2 pl-9 pr-4 text-xs text-white"
              />
            </div>

            <div className="space-y-2">
              {dnsFilterLists.map((list) => (
                <div
                  key={list.id}
                  className="flex items-center justify-between gap-3 rounded-xl border border-adguard-border bg-adguard-surface px-4 py-3"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2 text-sm font-semibold">
                      <span>{list.name}</span>
                      <span className="rounded bg-violet-500/20 px-1.5 py-0.5 text-[10px] text-violet-300">
                        DNS
                      </span>
                      {list.is_custom && (
                        <span className="rounded bg-sky-500/20 px-1.5 py-0.5 text-[10px] text-sky-300">
                          Custom
                        </span>
                      )}
                    </div>
                    <p className="text-xs text-slate-400">{list.description}</p>
                    <p className="mt-0.5 text-[11px] text-slate-500">
                      {list.rule_count.toLocaleString()} rules · {formatUpdated(list.last_updated_ms)}
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    {list.is_custom && (
                      <button
                        onClick={() => handleRemoveFilter(list.id)}
                        className="rounded-lg p-1.5 text-rose-300 hover:bg-rose-500/15"
                        title="Remove DNS filter"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    )}
                    <Toggle
                      checked={list.enabled}
                      onChange={(v) =>
                        onUpdateConfig({
                          ...config,
                          adblocking: {
                            ...config.adblocking,
                            filter_lists: config.adblocking.filter_lists.map((f) =>
                              f.id === list.id ? { ...f, enabled: v } : f
                            ),
                          },
                        })
                      }
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* DNS -> USER RULES */}
        {mod === "dns" && dnsSub === "user_rules" && (
          <div className="space-y-4">
            <button
              onClick={() => setDnsSub("main")}
              className="flex items-center gap-1.5 text-xs text-slate-400 hover:text-white"
            >
              <ArrowLeft className="h-3.5 w-3.5" /> Back to DNS protection
            </button>
            <div className="rounded-xl border border-adguard-border bg-adguard-surface p-5 space-y-3">
              <div className="flex items-center justify-between">
                <div>
                  <h1 className="text-lg font-bold">DNS user rules</h1>
                  <p className="text-xs text-slate-400">
                    Block, unblock, or redirect domains using AdGuard DNS or hosts syntax.
                  </p>
                </div>
                <button
                  onClick={() => {
                    onUpdateConfig({
                      ...config,
                      dns: { ...config.dns, dns_user_rules: dnsRulesDraft.split(/\r?\n/) },
                    });
                    showToast("DNS user rules saved.");
                  }}
                  className="rounded-lg bg-adguard-emerald px-4 py-1.5 text-xs font-semibold text-white"
                >
                  Save DNS Rules
                </button>
              </div>
              <textarea
                value={dnsRulesDraft}
                onChange={(e) => setDnsRulesDraft(e.target.value)}
                rows={12}
                className="w-full rounded-lg border border-adguard-border bg-adguard-bg p-3 font-mono text-xs text-slate-200"
              />
            </div>
          </div>
        )}

        {/* ================= BROWSING SECURITY ================= */}
        {mod === "security" && (
          <div className="space-y-4">
            <div className="flex items-center justify-between rounded-xl border border-adguard-border bg-adguard-surface p-5">
              <div>
                <h1 className="text-lg font-bold">Browsing Security</h1>
                <p className="text-xs text-slate-400">
                  Protects against malicious, phishing, and fraudulent websites.
                </p>
              </div>
              <Toggle
                checked={config.browsing_security.enabled}
                onChange={(v) =>
                  onUpdateConfig({
                    ...config,
                    browsing_security: { ...config.browsing_security, enabled: v },
                  })
                }
              />
            </div>
            <div className="rounded-xl border border-adguard-border bg-adguard-surface p-4 space-y-2">
              {[
                ["notify_blocked", "Show notifications when a threat is blocked"],
                ["sound_notifications", "Play sound notification on threat block"],
                ["send_anonymous_stats", "Send anonymized security telemetry to help improve DB"],
              ].map(([k, label]) => (
                <div key={k} className="flex items-center justify-between rounded-lg bg-adguard-bg/60 px-3 py-2 text-xs">
                  <span>{label}</span>
                  <Toggle
                    checked={Boolean(config.browsing_security[k as keyof typeof config.browsing_security])}
                    onChange={(v) =>
                      onUpdateConfig({
                        ...config,
                        browsing_security: { ...config.browsing_security, [k]: v },
                      })
                    }
                  />
                </div>
              ))}
            </div>
          </div>
        )}

        {/* ================= PARENTAL CONTROL ================= */}
        {mod === "parental" && (
          <div className="space-y-4">
            <div className="flex items-center justify-between rounded-xl border border-adguard-border bg-adguard-surface p-5">
              <div>
                <h1 className="text-lg font-bold">Parental Control</h1>
                <p className="text-xs text-slate-400">
                  Block adult websites, enforce Safe Search, and restrict executable downloads.
                </p>
              </div>
              <Toggle
                checked={config.parental_control.enabled}
                onChange={(v) =>
                  onUpdateConfig({
                    ...config,
                    parental_control: { ...config.parental_control, enabled: v },
                  })
                }
              />
            </div>
            <div className="rounded-xl border border-adguard-border bg-adguard-surface p-4 space-y-2">
              {[
                ["block_adult_websites", "Block adult websites"],
                ["safe_search", "Enforce Safe Search across search engines"],
                ["block_exe_downloads", "Block .exe / .msi executable downloads"],
                ["password_protected", "Protect settings with password"],
              ].map(([k, label]) => (
                <div key={k} className="flex items-center justify-between rounded-lg bg-adguard-bg/60 px-3 py-2 text-xs">
                  <span>{label}</span>
                  <Toggle
                    checked={Boolean(config.parental_control[k as keyof typeof config.parental_control])}
                    onChange={(v) =>
                      onUpdateConfig({
                        ...config,
                        parental_control: { ...config.parental_control, [k]: v },
                      })
                    }
                  />
                </div>
              ))}
            </div>
          </div>
        )}

        {/* ================= EXTENSIONS ================= */}
        {mod === "extensions" && (
          <div className="space-y-4">
            <div className="flex items-center justify-between rounded-xl border border-adguard-border bg-adguard-surface p-5">
              <div>
                <h1 className="text-lg font-bold">Extensions</h1>
                <p className="text-xs text-slate-400">
                  Allows adding userscripts and userstyles to extend AdGuard&apos;s functionality.
                </p>
              </div>
              <Toggle
                checked={config.extensions.enabled}
                onChange={(v) =>
                  onUpdateConfig({ ...config, extensions: { ...config.extensions, enabled: v } })
                }
              />
            </div>

            <div className="flex items-center justify-between rounded-xl border border-adguard-border bg-adguard-surface px-4 py-3 text-xs">
              <div>
                <div className="font-semibold text-white">Automatically detect userscripts</div>
                <div className="text-slate-400">
                  Detects userscripts you&apos;re trying to install and offers to add them directly.
                </div>
              </div>
              <Toggle
                checked={config.extensions.auto_detect}
                onChange={(v) =>
                  onUpdateConfig({ ...config, extensions: { ...config.extensions, auto_detect: v } })
                }
              />
            </div>

            <div className="flex items-center justify-between">
              <h2 className="text-sm font-bold text-white">Installed extensions</h2>
              <button
                onClick={() => setShowAddExt(!showAddExt)}
                className="flex items-center gap-1 rounded-lg bg-adguard-emerald px-3 py-1.5 text-xs font-semibold text-white"
              >
                <Plus className="h-3.5 w-3.5" /> Add extension
              </button>
            </div>

            {showAddExt && (
              <div className="rounded-xl border border-adguard-emerald/40 bg-adguard-surface-elevated p-4 space-y-3 text-xs">
                <div className="grid gap-3 sm:grid-cols-3">
                  <input
                    value={extName}
                    onChange={(e) => setExtName(e.target.value)}
                    placeholder="Extension name"
                    className="rounded-lg border border-adguard-border bg-adguard-bg px-3 py-1.5 text-white"
                  />
                  <input
                    value={extUrl}
                    onChange={(e) => setExtUrl(e.target.value)}
                    placeholder="Source URL (optional)"
                    className="rounded-lg border border-adguard-border bg-adguard-bg px-3 py-1.5 text-white"
                  />
                  <select
                    value={extType}
                    onChange={(e) => setExtType(e.target.value as ExtensionType)}
                    className="rounded-lg border border-adguard-border bg-adguard-bg px-3 py-1.5 text-white"
                  >
                    <option value="Userscript">Userscript (.js)</option>
                    <option value="Userstyle">Userstyle (.css)</option>
                  </select>
                </div>
                <div className="flex items-center justify-between">
                  <button
                    onClick={handleAddExtensionFile}
                    className="flex items-center gap-1.5 rounded-lg border border-adguard-border bg-adguard-bg px-3 py-1.5"
                  >
                    <Upload className="h-3.5 w-3.5" /> Import from file (.js / .css)
                  </button>
                  <button
                    onClick={handleSaveExtension}
                    className="rounded-lg bg-adguard-emerald px-4 py-1.5 font-semibold text-white"
                  >
                    Install
                  </button>
                </div>
              </div>
            )}

            <div className="space-y-2">
              {config.extensions.extensions.map((ext) => (
                <div
                  key={ext.id}
                  className="flex items-center justify-between rounded-xl border border-adguard-border bg-adguard-surface px-4 py-3.5 text-xs"
                >
                  <div className="flex items-start gap-3">
                    <input
                      type="checkbox"
                      checked={ext.enabled}
                      onChange={(e) =>
                        onUpdateConfig({
                          ...config,
                          extensions: {
                            ...config.extensions,
                            extensions: config.extensions.extensions.map((item) =>
                              item.id === ext.id ? { ...item, enabled: e.target.checked } : item
                            ),
                          },
                        })
                      }
                      className="mt-1 h-4 w-4 accent-adguard-emerald"
                    />
                    <div>
                      <div className="text-sm font-semibold text-white">{ext.name}</div>
                      <div className="text-slate-400">
                        {ext.ext_type} · {ext.version}
                      </div>
                      <div className="mt-0.5 text-[11px] text-slate-500">{ext.description}</div>
                    </div>
                  </div>
                  <button
                    onClick={() =>
                      onUpdateConfig({
                        ...config,
                        extensions: {
                          ...config.extensions,
                          extensions: config.extensions.extensions.filter((i) => i.id !== ext.id),
                        },
                      })
                    }
                    className="rounded-lg p-1.5 text-slate-400 hover:bg-rose-500/15 hover:text-rose-300"
                    title="Remove extension"
                  >
                    <Trash2 className="h-4 w-4" />
                  </button>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* ================= BROWSER ASSISTANT ================= */}
        {mod === "assistant" && (
          <div className="relative overflow-hidden rounded-xl border border-adguard-border bg-adguard-surface">
            <div
              aria-hidden="true"
              className="p-6 space-y-3 blur-[3px] opacity-45 pointer-events-none select-none"
            >
              <h1 className="text-lg font-bold">AdGuard Browser Assistant</h1>
              <p className="text-xs text-slate-400">
                Companion browser extension lets you manage filtering per website, block elements manually,
                and report missed ads. Native Messaging manifests can be registered for Chrome, Edge, and Firefox.
              </p>
              <div className="grid gap-2 sm:grid-cols-3 text-xs">
                {["Google Chrome", "Microsoft Edge", "Mozilla Firefox"].map((b) => (
                  <div key={b} className="rounded-lg border border-adguard-border bg-adguard-bg/60 p-3">
                    <div className="font-semibold">{b}</div>
                    <div className="mt-1 text-[11px] text-slate-400">Native Messaging host</div>
                  </div>
                ))}
              </div>
            </div>
            <div className="absolute inset-0 z-10 flex flex-col items-center justify-center gap-2 bg-adguard-bg/45 backdrop-blur-[1px] cursor-not-allowed">
              <span className="inline-flex items-center gap-1.5 rounded-full border border-adguard-emerald/40 bg-adguard-surface/95 px-3.5 py-1 text-xs font-semibold text-adguard-emerald shadow-sm">
                Coming Soon
              </span>
              <span className="px-6 text-center text-[11px] text-slate-300">
                Browser Assistant native messaging integration will be available in a future update
              </span>
            </div>
          </div>
        )}

        {/* ================= ADGUARD VPN ================= */}
        {mod === "vpn" && (
          <div className="relative overflow-hidden rounded-xl border border-adguard-border bg-adguard-surface">
            <div
              aria-hidden="true"
              className="p-6 space-y-3 blur-[3px] opacity-45 pointer-events-none select-none"
            >
              <h1 className="text-lg font-bold">AdGuard VPN Integration</h1>
              <p className="text-xs text-slate-400">
                Coordinate route exclusions and seamless coexistence with AdGuard VPN when both apps run on the same system.
              </p>
              <div className="rounded-lg border border-adguard-border bg-adguard-bg/60 p-4 text-xs text-slate-300">
                Tunnel status · Route coordination · Integrated exclusions
              </div>
            </div>
            <div className="absolute inset-0 z-10 flex flex-col items-center justify-center gap-2 bg-adguard-bg/45 backdrop-blur-[1px] cursor-not-allowed">
              <span className="inline-flex items-center gap-1.5 rounded-full border border-adguard-emerald/40 bg-adguard-surface/95 px-3.5 py-1 text-xs font-semibold text-adguard-emerald shadow-sm">
                Coming Soon
              </span>
              <span className="px-6 text-center text-[11px] text-slate-300">
                VPN integration will be available in a future update
              </span>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
