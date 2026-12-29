import { useState } from "react";
import { Plus } from "lucide-react";
import { Toggle } from "../components/UiPrimitives";
import type { ApplicationCategory, EntireSettings } from "../types";

export function AppsManagementPage({
  config,
  onUpdateConfig,
}: {
  config: EntireSettings;
  onUpdateConfig: (next: EntireSettings) => void;
}) {
  const [cat, setCat] = useState<"All" | ApplicationCategory>("All");
  const [newName, setNewName] = useState("");
  const [newExe, setNewExe] = useState("");

  const apps = config.apps_management.apps.filter(
    (a) => cat === "All" || a.category === cat
  );

  const updateApp = (
    id: string,
    patch: Partial<(typeof config.apps_management.apps)[number]>
  ) => {
    onUpdateConfig({
      ...config,
      apps_management: {
        ...config.apps_management,
        apps: config.apps_management.apps.map((a) =>
          a.id === id ? { ...a, ...patch } : a
        ),
      },
    });
  };

  const addApp = () => {
    if (!newName.trim() || !newExe.trim()) return;
    onUpdateConfig({
      ...config,
      apps_management: {
        ...config.apps_management,
        apps: [
          ...config.apps_management.apps,
          {
            id: `app-${Date.now()}`,
            name: newName.trim(),
            executable: newExe.trim(),
            category: "MyApps",
            route_traffic: true,
            filter_traffic: true,
            filter_https: true,
          },
        ],
      },
    });
    setNewName("");
    setNewExe("");
  };

  return (
    <div className="mx-auto max-w-5xl space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold">Apps Management</h1>
          <p className="text-xs text-slate-400">
            Control Route Traffic, Filter Traffic, and Filter HTTPS per executable.
          </p>
        </div>
        <div className="flex items-center gap-2 text-xs">
          <span className="text-slate-400">Filter unknown apps by default</span>
          <Toggle
            checked={config.apps_management.filter_unknown_apps_by_default}
            onChange={(v) =>
              onUpdateConfig({
                ...config,
                apps_management: {
                  ...config.apps_management,
                  filter_unknown_apps_by_default: v,
                },
              })
            }
          />
        </div>
      </div>

      <div className="flex gap-2">
        {(["All", "Browsers", "MyApps", "SystemApps", "Other"] as const).map((c) => (
          <button
            key={c}
            onClick={() => setCat(c)}
            className={`rounded-full px-3 py-1 text-xs font-medium ${
              cat === c
                ? "bg-adguard-emerald text-white"
                : "bg-adguard-surface text-slate-400 hover:text-white"
            }`}
          >
            {c}
          </button>
        ))}
      </div>

      <div className="overflow-hidden rounded-xl border border-adguard-border bg-adguard-surface">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-adguard-border bg-adguard-surface-elevated text-slate-400">
            <tr>
              <th className="px-4 py-2.5">Application</th>
              <th className="px-4 py-2.5">Category</th>
              <th className="px-4 py-2.5 text-center">Route Traffic</th>
              <th className="px-4 py-2.5 text-center">Filter Traffic</th>
              <th className="px-4 py-2.5 text-center">Filter HTTPS</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-adguard-border/60">
            {apps.map((app) => (
              <tr key={app.id}>
                <td className="px-4 py-3">
                  <div className="font-semibold text-white">{app.name}</div>
                  <div className="font-mono text-[11px] text-slate-400">
                    {app.executable}
                  </div>
                </td>
                <td className="px-4 py-3 text-slate-300">{app.category}</td>
                <td className="px-4 py-3 text-center">
                  <Toggle
                    checked={app.route_traffic}
                    onChange={(v) => updateApp(app.id, { route_traffic: v })}
                  />
                </td>
                <td className="px-4 py-3 text-center">
                  <Toggle
                    checked={app.filter_traffic}
                    onChange={(v) => updateApp(app.id, { filter_traffic: v })}
                  />
                </td>
                <td className="px-4 py-3 text-center">
                  <Toggle
                    checked={app.filter_https}
                    onChange={(v) => updateApp(app.id, { filter_https: v })}
                  />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="flex flex-wrap items-center gap-2 rounded-xl border border-adguard-border bg-adguard-surface p-4 text-xs">
        <input
          value={newName}
          onChange={(e) => setNewName(e.target.value)}
          placeholder="App name (e.g. Brave)"
          className="rounded-lg border border-adguard-border bg-adguard-bg px-3 py-1.5"
        />
        <input
          value={newExe}
          onChange={(e) => setNewExe(e.target.value)}
          placeholder="Executable (e.g. brave.exe)"
          className="rounded-lg border border-adguard-border bg-adguard-bg px-3 py-1.5 font-mono"
        />
        <button
          onClick={addApp}
          className="flex items-center gap-1 rounded-lg bg-adguard-emerald px-3 py-1.5 font-semibold text-white"
        >
          <Plus className="h-3.5 w-3.5" />
          Add Application
        </button>
      </div>
    </div>
  );
}
