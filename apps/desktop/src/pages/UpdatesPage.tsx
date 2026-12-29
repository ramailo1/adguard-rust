import { useState } from "react";
import { CheckCircle2, Download, Filter, Package, Puzzle, RefreshCw } from "lucide-react";
import { api } from "../api";
import type {
  EntireSettings,
  EntityUpdateResult,
  UpdateChannel,
  UpdateInfo,
} from "../types";

export function UpdatesPage({
  config,
  updateInfo,
  entityResults,
  onSetUpdateInfo,
  onUpdateConfig,
  onUpdateFilters,
  updatingFilters,
  showToast,
}: {
  config: EntireSettings;
  updateInfo: UpdateInfo;
  entityResults: EntityUpdateResult[];
  onSetUpdateInfo: (u: UpdateInfo) => void;
  onUpdateConfig: (next: EntireSettings) => void;
  onUpdateFilters: () => void;
  updatingFilters: boolean;
  showToast: (msg: string) => void;
}) {
  const [busy, setBusy] = useState(false);

  const checkAll = async (channel: UpdateChannel = config.application.update_channel) => {
    setBusy(true);
    try {
      if (channel !== config.application.update_channel) {
        onUpdateConfig({
          ...config,
          application: { ...config.application, update_channel: channel },
        });
      }
      const [res] = await Promise.all([
        api.checkForUpdates(channel),
        Promise.resolve(onUpdateFilters()),
      ]);
      onSetUpdateInfo(res);
    } finally {
      setBusy(false);
    }
  };

  const handleDownload = async () => {
    setBusy(true);
    try {
      const res = await api.downloadUpdate();
      onSetUpdateInfo(res);
    } finally {
      setBusy(false);
    }
  };

  const handleApply = async () => {
    const res = await api.applyUpdate();
    onSetUpdateInfo(res);
    showToast(`Updated to ${res.current_version}!`);
  };

  const isBusy = busy || updatingFilters;

  const filterResults = entityResults.filter((r) => r.entity_type === "Filter");
  const extensionResults = entityResults.filter((r) => r.entity_type === "Extension");

  const filtersUpdated = filterResults.filter(
    (r) => r.status === "SuccessfullyUpdated"
  ).length;
  const filtersUpToDate = filterResults.filter(
    (r) => r.status === "UpToDate"
  ).length;
  const filtersFailed = filterResults.filter(
    (r) => r.status === "FailedToUpdate" || r.status === "FailedToCheck"
  ).length;

  const extUpdated = extensionResults.filter(
    (r) => r.status === "SuccessfullyUpdated"
  ).length;

  const enabledFiltersCount =
    config.adblocking.filter_lists.filter((f) => f.enabled).length +
    config.adblocking.regional_filters.filter((f) => f.enabled).length;
  const enabledExtensionsCount = config.extensions.extensions.filter(
    (e) => e.enabled
  ).length;

  const appStatusLabel =
    updateInfo.state === "Available"
      ? `v${updateInfo.available_version} available`
      : updateInfo.state === "Downloading"
      ? `Downloading ${updateInfo.progress_pct}%`
      : updateInfo.state === "ReadyToUpdate"
      ? "Ready to install"
      : updateInfo.state === "Checking" || isBusy
      ? "Checking..."
      : "Up to date";

  const totalReadyFilters = filtersUpdated + filtersUpToDate;

  const filtersValueLabel = isBusy
    ? "Updating..."
    : filterResults.length > 0
    ? filtersUpdated > 0
      ? `${filtersUpdated} updated`
      : "Up to date"
    : `${enabledFiltersCount} active`;

  const filtersSubLabel =
    filterResults.length > 0
      ? filtersFailed > 0
        ? `${totalReadyFilters} up to date · ${filtersFailed} failed`
        : `All ${totalReadyFilters} filters up to date`
      : "Not checked yet";

  const extensionsValueLabel = isBusy
    ? "Checking..."
    : entityResults.length > 0
    ? extUpdated > 0
      ? `${extUpdated} updated`
      : "Up to date"
    : `${enabledExtensionsCount} active`;

  const extensionsSubLabel =
    entityResults.length > 0
      ? `All ${enabledExtensionsCount} extensions up to date`
      : "Not checked yet";

  return (
    <div className="mx-auto max-w-4xl space-y-6">
      <div>
        <h1 className="text-xl font-bold text-white">Updates</h1>
        <p className="text-xs text-slate-400">
          Check for application, filter, and extension updates in one click.
        </p>
      </div>

      {/* Update Channel Selector */}
      <div className="grid gap-3 md:grid-cols-3">
        {(
          [
            ["Release", "Most stable and tested builds."],
            ["Beta", "Relatively stable preview features."],
            ["Nightly", "Frequent builds; may be unstable."],
          ] as [UpdateChannel, string][]
        ).map(([ch, desc]) => (
          <button
            key={ch}
            type="button"
            onClick={() => checkAll(ch)}
            disabled={isBusy}
            className={`rounded-xl border p-4 text-left transition disabled:opacity-60 ${
              config.application.update_channel === ch
                ? "border-adguard-emerald bg-adguard-emerald-soft"
                : "border-adguard-border bg-adguard-surface hover:border-slate-500"
            }`}
          >
            <div className="text-sm font-semibold text-white">{ch}</div>
            <div className="mt-1 text-xs text-slate-400">{desc}</div>
          </button>
        ))}
      </div>

      {/* Unified One-Click Update Card */}
      <div className="rounded-2xl border border-adguard-border bg-adguard-surface p-6 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <div className="flex items-center gap-2.5">
              <h2 className="text-base font-bold text-white">
                AdGuard Rust v{updateInfo.current_version}
              </h2>
              <span className="rounded-full border border-adguard-border bg-adguard-bg px-2.5 py-0.5 text-[11px] font-medium text-slate-300">
                {updateInfo.channel} Channel
              </span>
            </div>
            <p className="mt-1 text-xs text-slate-400">
              {updateInfo.error
                ? updateInfo.error
                : updateInfo.last_checked_ms
                ? `Last checked ${new Date(updateInfo.last_checked_ms).toLocaleTimeString()}`
                : "Click Check for Updates to scan app, filters, and extensions."}
            </p>
          </div>

          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => checkAll()}
              disabled={isBusy}
              className="flex items-center gap-2 rounded-xl bg-adguard-emerald px-4 py-2 text-xs font-semibold text-white transition hover:bg-adguard-emerald-hover disabled:opacity-60"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${isBusy ? "animate-spin" : ""}`} />
              {isBusy ? "Checking..." : "Check for Updates"}
            </button>
            {updateInfo.state === "Available" && (
              <button
                type="button"
                onClick={handleDownload}
                disabled={isBusy}
                className="flex items-center gap-1.5 rounded-xl border border-adguard-emerald/40 bg-adguard-emerald-soft px-4 py-2 text-xs font-semibold text-adguard-emerald"
              >
                <Download className="h-3.5 w-3.5" />
                Download v{updateInfo.available_version}
              </button>
            )}
            {updateInfo.state === "ReadyToUpdate" && (
              <button
                type="button"
                onClick={handleApply}
                className="flex items-center gap-1.5 rounded-xl bg-sky-500 px-4 py-2 text-xs font-semibold text-white"
              >
                <CheckCircle2 className="h-3.5 w-3.5" />
                Install Update
              </button>
            )}
          </div>
        </div>

        {/* Summary Counters (no long filter list) */}
        <div className="grid gap-3 sm:grid-cols-3">
          <div className="rounded-xl border border-adguard-border bg-adguard-bg/60 p-4">
            <div className="flex items-center gap-2 text-xs text-slate-400">
              <Package className="h-4 w-4 text-adguard-emerald" />
              App Update
            </div>
            <div className="mt-2 text-base font-bold text-white">
              {appStatusLabel}
            </div>
            <div className="mt-0.5 text-[11px] text-slate-400">
              {updateInfo.available_version
                ? `Channel: ${updateInfo.channel}`
                : `Version ${updateInfo.current_version}`}
            </div>
          </div>

          <div className="rounded-xl border border-adguard-border bg-adguard-bg/60 p-4">
            <div className="flex items-center gap-2 text-xs text-slate-400">
              <Filter className="h-4 w-4 text-sky-400" />
              Filters
            </div>
            <div className="mt-2 text-base font-bold text-white">
              {filtersValueLabel}
            </div>
            <div className="mt-0.5 text-[11px] text-slate-400">
              {filtersSubLabel}
            </div>
          </div>

          <div className="rounded-xl border border-adguard-border bg-adguard-bg/60 p-4">
            <div className="flex items-center gap-2 text-xs text-slate-400">
              <Puzzle className="h-4 w-4 text-violet-400" />
              Extensions
            </div>
            <div className="mt-2 text-base font-bold text-white">
              {extensionsValueLabel}
            </div>
            <div className="mt-0.5 text-[11px] text-slate-400">
              {extensionsSubLabel}
            </div>
          </div>
        </div>

        {updateInfo.state === "Downloading" && (
          <div className="h-2 w-full overflow-hidden rounded-full bg-adguard-bg">
            <div
              className="h-full bg-adguard-emerald transition-all"
              style={{ width: `${updateInfo.progress_pct}%` }}
            />
          </div>
        )}

        {updateInfo.release_notes && updateInfo.available_version && (
          <pre className="whitespace-pre-wrap rounded-lg border border-adguard-border bg-adguard-bg/60 p-3 text-xs text-slate-300">
            {updateInfo.release_notes}
          </pre>
        )}
      </div>
    </div>
  );
}
