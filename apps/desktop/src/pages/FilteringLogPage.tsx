import { useMemo, useState } from "react";
import { Download, Search, Trash2, X } from "lucide-react";
import { api } from "../api";
import type { FilterLogEntry } from "../types";

export function FilteringLogPage({
  logs,
  onClearLogs,
  onQuickRule,
  showToast,
}: {
  logs: FilterLogEntry[];
  onClearLogs: () => void;
  onQuickRule: (domain: string, allow: boolean, isDns: boolean) => void;
  showToast: (msg: string) => void;
}) {
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState<
    "all" | "blocked" | "allowed" | "modified" | "dns" | "https" | "thirdparty"
  >("all");
  const [selected, setSelected] = useState<FilterLogEntry | null>(null);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return logs.filter((entry) => {
      if (filter === "blocked" && entry.action !== "Blocked") return false;
      if (filter === "allowed" && entry.action !== "Allowed") return false;
      if (filter === "modified" && entry.action !== "Modified") return false;
      if (filter === "dns" && entry.protocol !== "DNS") return false;
      if (filter === "https" && entry.protocol !== "HTTPS") return false;
      if (filter === "thirdparty" && !entry.is_third_party) return false;
      if (q) {
        return (
          entry.domain.toLowerCase().includes(q) ||
          entry.url.toLowerCase().includes(q) ||
          (entry.rule ?? "").toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [logs, filter, search]);

  const exportJson = () => {
    const blob = new Blob([JSON.stringify(filtered, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `adguard-rust-log-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
    showToast("Exported filtering log JSON.");
  };

  return (
    <div className="flex h-full gap-4">
      <div className="flex min-w-0 flex-1 flex-col space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="text-xl font-bold">Filtering Log</h1>
            <p className="text-xs text-slate-400">
              Click any entry to inspect TLS, certificate, headers, and matched rule.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <div className="relative">
              <Search className="absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-400" />
              <input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search domain or rule..."
                className="w-56 rounded-lg border border-adguard-border bg-adguard-surface py-1.5 pl-8 pr-3 text-xs text-white focus:border-adguard-emerald focus:outline-none"
              />
            </div>
            <button
              onClick={exportJson}
              className="flex items-center gap-1 rounded-lg border border-adguard-border bg-adguard-surface px-2.5 py-1.5 text-xs text-slate-200 hover:bg-adguard-surface-elevated"
            >
              <Download className="h-3.5 w-3.5" />
              Export JSON
            </button>
            <button
              onClick={async () => {
                await api.clearLogs();
                onClearLogs();
                setSelected(null);
              }}
              className="flex items-center gap-1 rounded-lg border border-adguard-border bg-adguard-surface px-2.5 py-1.5 text-xs text-slate-300 hover:bg-adguard-surface-elevated"
            >
              <Trash2 className="h-3.5 w-3.5" />
              Clear
            </button>
          </div>
        </div>

        <div className="flex flex-wrap gap-2">
          {(
            [
              ["all", "All"],
              ["blocked", "Blocked"],
              ["allowed", "Allowed"],
              ["modified", "Modified"],
              ["dns", "DNS"],
              ["https", "HTTPS"],
              ["thirdparty", "3rd-party"],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              onClick={() => setFilter(id)}
              className={`rounded-full px-3 py-1 text-xs font-medium ${
                filter === id
                  ? "bg-adguard-emerald text-white"
                  : "bg-adguard-surface text-slate-400 hover:text-white"
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        <div className="flex-1 overflow-auto rounded-xl border border-adguard-border bg-adguard-surface">
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 border-b border-adguard-border bg-adguard-surface-elevated text-slate-400">
              <tr>
                <th className="px-3 py-2.5">Time</th>
                <th className="px-3 py-2.5">Proto</th>
                <th className="px-3 py-2.5">Status</th>
                <th className="px-3 py-2.5">Type</th>
                <th className="px-3 py-2.5">Domain</th>
                <th className="px-3 py-2.5">Rule</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-adguard-border/60">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-12 text-center text-slate-500">
                    Filtering log is empty.
                  </td>
                </tr>
              ) : (
                filtered.map((entry) => (
                  <tr
                    key={entry.id}
                    onClick={() => setSelected(entry)}
                    className={`cursor-pointer hover:bg-adguard-surface-elevated/70 ${
                      selected?.id === entry.id ? "bg-adguard-emerald-soft" : ""
                    }`}
                  >
                    <td className="whitespace-nowrap px-3 py-2 text-slate-500">
                      {new Date(entry.timestamp_ms).toLocaleTimeString()}
                    </td>
                    <td className="px-3 py-2 font-mono text-slate-300">
                      {entry.protocol}
                    </td>
                    <td className="px-3 py-2">
                      <span
                        className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                          entry.action === "Blocked"
                            ? "bg-rose-500/15 text-rose-300"
                            : entry.action === "Modified"
                            ? "bg-sky-500/15 text-sky-300"
                            : "bg-adguard-emerald-soft text-adguard-emerald"
                        }`}
                      >
                        {entry.action}
                      </span>
                    </td>
                    <td className="px-3 py-2 text-[11px] text-slate-400">
                      {entry.block_type === "None" ? "—" : entry.block_type}
                    </td>
                    <td className="max-w-[220px] truncate px-3 py-2 text-slate-100">
                      {entry.domain}
                    </td>
                    <td className="max-w-[180px] truncate px-3 py-2 font-mono text-[11px] text-slate-400">
                      {entry.rule ?? "—"}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Request Inspector Drawer */}
      {selected && (
        <aside className="flex w-80 shrink-0 flex-col rounded-xl border border-adguard-border bg-adguard-surface p-4 text-xs">
          <div className="mb-3 flex items-center justify-between border-b border-adguard-border pb-2">
            <h2 className="font-bold text-white">Request Details</h2>
            <button onClick={() => setSelected(null)} className="text-slate-400 hover:text-white">
              <X className="h-4 w-4" />
            </button>
          </div>
          <div className="flex-1 space-y-3 overflow-y-auto pr-1">
            <div>
              <div className="text-[10px] uppercase text-slate-500">URL</div>
              <div className="break-all font-mono text-[11px] text-slate-200">
                {selected.url}
              </div>
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <div className="text-[10px] uppercase text-slate-500">Protocol</div>
                <div>{selected.protocol} · {selected.method_or_qtype}</div>
              </div>
              <div>
                <div className="text-[10px] uppercase text-slate-500">Status Code</div>
                <div>{selected.status_code ?? "—"}</div>
              </div>
              <div>
                <div className="text-[10px] uppercase text-slate-500">Block Type</div>
                <div>{selected.block_type}</div>
              </div>
              <div>
                <div className="text-[10px] uppercase text-slate-500">Party</div>
                <div>{selected.is_third_party ? "Third-party" : "First-party"}</div>
              </div>
            </div>
            {selected.tls_version && (
              <div className="rounded-lg bg-adguard-bg/70 p-2.5">
                <div className="text-[10px] uppercase text-slate-500">TLS / Certificate</div>
                <div className="mt-1">Version: {selected.tls_version}</div>
                <div>Issuer: {selected.cert_issuer ?? "—"}</div>
                <div>
                  ClientHello: {selected.client_hello_encrypted ? "Encrypted (ECH)" : "Not encrypted"}
                </div>
              </div>
            )}
            {selected.rule && (
              <div>
                <div className="text-[10px] uppercase text-slate-500">Matched Rule</div>
                <div className="mt-1 rounded bg-adguard-bg p-2 font-mono text-[11px] text-adguard-emerald">
                  {selected.rule}
                </div>
              </div>
            )}
            {Object.keys(selected.request_headers).length > 0 && (
              <div>
                <div className="text-[10px] uppercase text-slate-500">Request Headers</div>
                <div className="mt-1 space-y-1 rounded bg-adguard-bg p-2 font-mono text-[10px]">
                  {Object.entries(selected.request_headers).map(([k, v]) => (
                    <div key={k} className="break-all">
                      <span className="text-sky-300">{k}:</span> {v}
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
          <div className="mt-3 flex gap-2 border-t border-adguard-border pt-3">
            {selected.action === "Blocked" ? (
              <button
                onClick={() =>
                  onQuickRule(selected.domain, true, selected.protocol === "DNS")
                }
                className="flex-1 rounded-lg bg-adguard-emerald-soft py-1.5 font-semibold text-adguard-emerald hover:bg-adguard-emerald/30"
              >
                Allow Domain
              </button>
            ) : (
              <button
                onClick={() =>
                  onQuickRule(selected.domain, false, selected.protocol === "DNS")
                }
                className="flex-1 rounded-lg bg-rose-500/15 py-1.5 font-semibold text-rose-300 hover:bg-rose-500/25"
              >
                Block Domain
              </button>
            )}
          </div>
        </aside>
      )}
    </div>
  );
}
