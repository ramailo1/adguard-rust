import { useEffect, useState } from "react";
import { api } from "../api";
import { formatBytes } from "../components/UiPrimitives";
import type { StatisticsBreakdown, StatisticsPeriod } from "../types";

export function StatisticsPage() {
  const [period, setPeriod] = useState<StatisticsPeriod>("Hours24");
  const [data, setData] = useState<StatisticsBreakdown | null>(null);

  useEffect(() => {
    api.getStatisticsBreakdown(period).then(setData);
  }, [period]);

  return (
    <div className="mx-auto max-w-5xl space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold">Statistics</h1>
          <p className="text-xs text-slate-400">
            Breakdown by top domains, companies, and apps.
          </p>
        </div>
        <div className="flex gap-1.5 rounded-lg border border-adguard-border bg-adguard-surface p-1 text-xs">
          {(
            [
              ["Hours24", "24h"],
              ["Days7", "7d"],
              ["Days14", "14d"],
              ["AllTime", "All Time"],
            ] as [StatisticsPeriod, string][]
          ).map(([id, label]) => (
            <button
              key={id}
              onClick={() => setPeriod(id)}
              className={`rounded-md px-3 py-1 font-medium transition ${
                period === id
                  ? "bg-adguard-emerald text-white"
                  : "text-slate-400 hover:text-white"
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {data && (
        <>
          <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
            {[
              ["Total Requests", data.summary.total_requests.toLocaleString()],
              ["Ads Blocked", data.summary.ads_blocked.toLocaleString()],
              ["Trackers Blocked", data.summary.trackers_blocked.toLocaleString()],
              ["Data Saved", formatBytes(data.summary.bytes_saved)],
            ].map(([label, val]) => (
              <div
                key={label}
                className="rounded-xl border border-adguard-border bg-adguard-surface p-4"
              >
                <div className="text-xs text-slate-400">{label}</div>
                <div className="mt-1 text-2xl font-bold text-white">{val}</div>
              </div>
            ))}
          </div>

          <div className="grid gap-4 md:grid-cols-3">
            {[
              { title: "Top Domains", items: data.top_domains },
              { title: "Top Companies", items: data.top_companies },
              { title: "Top Apps", items: data.top_apps },
            ].map((section) => (
              <div
                key={section.title}
                className="rounded-xl border border-adguard-border bg-adguard-surface p-4"
              >
                <h2 className="mb-3 text-sm font-semibold">{section.title}</h2>
                {section.items.length === 0 ? (
                  <p className="py-8 text-center text-xs text-slate-500">
                    No activity recorded yet.
                  </p>
                ) : (
                  <div className="space-y-2 text-xs">
                    {section.items.map((row) => (
                      <div
                        key={row.name}
                        className="flex items-center justify-between rounded-lg bg-adguard-bg/60 px-3 py-2"
                      >
                        <span className="truncate font-medium text-slate-200">
                          {row.name}
                        </span>
                        <span className="ml-2 shrink-0 text-adguard-emerald">
                          {row.blocked} / {row.total}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>
        </>
      )}
    </div>
  );
}
