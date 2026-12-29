import { useState } from "react";
import { Download, RefreshCw } from "lucide-react";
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

  const checkChannel = async (channel: UpdateChannel) => {
    setBusy(true);
    try {
      onUpdateConfig({
        ...config,
        application: { ...config.application, update_channel: channel },
      });
      const res = await api.checkForUpdates(channel);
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

  return (
    <div className="mx-auto max-w-4xl space-y-6">
      <div>
        <h1 className="text-xl font-bold">Updates & Channels</h1>
        <p className="text-xs text-slate-400">
          Switch between Release, Beta, and Nightly channels and update filters/databases.
        </p>
      </div>

      {/* Channel selector */}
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
            onClick={() => checkChannel(ch)}
            className={`rounded-xl border p-4 text-left transition ${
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

      {/* App Update Status Card */}
      <div className="rounded-xl border border-adguard-border bg-adguard-surface p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="text-sm font-bold text-white">
              Current version: {updateInfo.current_version} ({updateInfo.channel})
            </div>
            <div className="mt-0.5 text-xs text-slate-400">
              State: <span className="font-mono text-adguard-emerald">{updateInfo.state}</span>
              {updateInfo.version_title ? ` · ${updateInfo.version_title}` : ""}
            </div>
          </div>
          <div className="flex gap-2">
            <button
              onClick={() => checkChannel(config.application.update_channel)}
              disabled={busy}
              className="flex items-center gap-1.5 rounded-lg border border-adguard-border px-3 py-1.5 text-xs font-semibold text-slate-200"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${busy ? "animate-spin" : ""}`} />
              Check Now
            </button>
            {updateInfo.state === "Available" && (
              <button
                onClick={handleDownload}
                disabled={busy}
                className="flex items-center gap-1.5 rounded-lg bg-adguard-emerald px-3 py-1.5 text-xs font-semibold text-white"
              >
                <Download className="h-3.5 w-3.5" />
                Download {updateInfo.available_version}
              </button>
            )}
            {updateInfo.state === "ReadyToUpdate" && (
              <button
                onClick={handleApply}
                className="rounded-lg bg-sky-500 px-3 py-1.5 text-xs font-semibold text-white"
              >
                Apply Update
              </button>
            )}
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

        {updateInfo.release_notes && (
          <pre className="whitespace-pre-wrap rounded-lg bg-adguard-bg p-3 text-xs text-slate-300">
            {updateInfo.release_notes}
          </pre>
        )}
      </div>

      {/* Filters & Entities */}
      <div className="rounded-xl border border-adguard-border bg-adguard-surface p-5 space-y-3">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-sm font-bold">Filters, Extensions & Threat Databases</h2>
            <p className="text-xs text-slate-400">
              Update all enabled AdGuard filter lists and databases.
            </p>
          </div>
          <button
            onClick={onUpdateFilters}
            disabled={updatingFilters}
            className="flex items-center gap-1.5 rounded-lg bg-adguard-emerald px-3 py-1.5 text-xs font-semibold text-white"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${updatingFilters ? "animate-spin" : ""}`} />
            Update Entities
          </button>
        </div>

        {entityResults.length > 0 && (
          <div className="divide-y divide-adguard-border/60 rounded-lg border border-adguard-border bg-adguard-bg/50 text-xs">
            {entityResults.map((r) => (
              <div key={r.name} className="flex items-center justify-between px-4 py-2.5">
                <div>
                  <span className="font-medium text-white">{r.name}</span>
                  <span className="ml-2 text-[10px] text-slate-500">{r.entity_type}</span>
                </div>
                <span className="font-mono text-[11px] text-adguard-emerald">
                  {r.status} {r.version ? `(${r.version})` : ""}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
