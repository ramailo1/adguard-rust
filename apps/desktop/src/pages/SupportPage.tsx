import { useState } from "react";
import {
  ArrowLeft,
  Check,
  ChevronDown,
  ChevronRight,
  Download,
  FileText,
  HelpCircle,
  MessageSquare,
  Send,
  ShieldBan,
  Star,
} from "lucide-react";
import { api } from "../api";
import type { EntireSettings, LogLevel } from "../types";

type SupportView = "menu" | "contact" | "logs";

export function SupportPage({
  config,
  onUpdateConfig,
  showToast,
}: {
  config: EntireSettings;
  onUpdateConfig: (next: EntireSettings) => void;
  showToast: (msg: string) => void;
}) {
  const [view, setView] = useState<SupportView>("menu");
  const [logMenuOpen, setLogMenuOpen] = useState(false);
  const [email, setEmail] = useState("");
  const [problemType, setProblemType] = useState<"bug" | "feature" | "custom">("bug");
  const [message, setMessage] = useState("");
  const [includeDiagnostics, setIncludeDiagnostics] = useState(true);
  const [submitted, setSubmitted] = useState(false);

  const handleExportDiagnostics = async () => {
    const json = await api.exportDiagnosticReport();
    const blob = new Blob([json], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `adguard-rust-diagnostics-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
    showToast("Exported logs & diagnostic report JSON.");
  };

  const handleSelectLogLevel = (level: LogLevel) => {
    onUpdateConfig({
      ...config,
      application: { ...config.application, log_level: level },
    });
    setLogMenuOpen(false);
    showToast(`Logging level set to ${level === "Debug" ? "Debug" : "Default"}.`);
  };

  const handleSubmit = async () => {
    if (!email.trim() || !message.trim()) {
      showToast("Please enter both your email address and message.");
      return;
    }
    if (includeDiagnostics) {
      await api.exportDiagnosticReport();
    }
    setSubmitted(true);
    showToast("Support submission recorded locally — configure your endpoint URL to send.");
  };

  if (view === "contact") {
    return (
      <div className="mx-auto max-w-4xl space-y-5 text-xs">
        <button
          onClick={() => setView("menu")}
          className="flex items-center gap-1.5 text-slate-400 hover:text-white"
        >
          <ArrowLeft className="h-3.5 w-3.5" /> Back to Support
        </button>
        <div className="rounded-xl border border-adguard-border bg-adguard-surface p-6 space-y-4">
          <div>
            <h1 className="text-xl font-bold text-white">Contact support</h1>
            <p className="mt-1 text-slate-400">
              External support endpoint not configured — wire your own backend URL to submit messages.
            </p>
          </div>
          {submitted ? (
            <div className="rounded-xl border border-adguard-emerald/40 bg-adguard-emerald-soft p-4 text-adguard-emerald">
              <div className="font-semibold">Message recorded locally!</div>
              <p className="mt-1 text-slate-200">
                No external URL is hardcoded; connect your own support API endpoint to deliver messages
                {includeDiagnostics ? " with the diagnostic bundle" : ""}.
              </p>
              <button
                onClick={() => {
                  setSubmitted(false);
                  setMessage("");
                }}
                className="mt-3 rounded-lg bg-adguard-emerald px-3 py-1.5 font-semibold text-white"
              >
                Send another message
              </button>
            </div>
          ) : (
            <>
              <div className="grid gap-4 sm:grid-cols-2">
                <div>
                  <label className="text-slate-400">Your email address</label>
                  <input
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="you@example.com"
                    className="mt-1 w-full rounded-lg border border-adguard-border bg-adguard-bg px-3 py-2 text-white"
                  />
                </div>
                <div>
                  <label className="text-slate-400">Problem type</label>
                  <select
                    value={problemType}
                    onChange={(e) =>
                      setProblemType(e.target.value as "bug" | "feature" | "custom")
                    }
                    className="mt-1 w-full rounded-lg border border-adguard-border bg-adguard-bg px-3 py-2 text-white"
                  >
                    <option value="bug">Bug report</option>
                    <option value="feature">Feature request</option>
                    <option value="custom">Custom question</option>
                  </select>
                </div>
              </div>
              <div>
                <label className="text-slate-400">Message</label>
                <textarea
                  value={message}
                  onChange={(e) => setMessage(e.target.value)}
                  rows={5}
                  placeholder="Describe the issue, missed ads, or crash details..."
                  className="mt-1 w-full rounded-lg border border-adguard-border bg-adguard-bg p-3 text-white"
                />
              </div>
              <label className="flex items-start gap-2.5 rounded-lg bg-adguard-bg/60 p-3 text-slate-300">
                <input
                  type="checkbox"
                  checked={includeDiagnostics}
                  onChange={(e) => setIncludeDiagnostics(e.target.checked)}
                  className="mt-0.5 h-4 w-4 accent-adguard-emerald"
                />
                <span>
                  <span className="font-semibold text-white">
                    Include diagnostic report in the message
                  </span>
                  <span className="block text-[11px] text-slate-400">
                    Contains app version, enabled filters &amp; extensions, DNS configuration, and recent filtering logs.
                  </span>
                </span>
              </label>
              <div className="flex justify-end">
                <button
                  onClick={handleSubmit}
                  className="flex items-center gap-1.5 rounded-lg bg-adguard-emerald px-5 py-2 font-semibold text-white"
                >
                  <Send className="h-3.5 w-3.5" /> Send message
                </button>
              </div>
            </>
          )}
        </div>
      </div>
    );
  }

  if (view === "logs") {
    const isDebug = config.application.log_level === "Debug";
    return (
      <div className="mx-auto max-w-4xl space-y-5 text-xs">
        <button
          onClick={() => setView("menu")}
          className="flex items-center gap-1.5 text-slate-400 hover:text-white"
        >
          <ArrowLeft className="h-3.5 w-3.5" /> Back to Support
        </button>
        <div className="rounded-xl border border-adguard-border bg-adguard-surface p-6 space-y-5">
          <h1 className="text-xl font-bold text-white">Logs</h1>

          {/* Logging level dropdown matching AdGuard v8.1 screenshot */}
          <div className="space-y-1.5">
            <label className="block text-xs text-slate-400">Logging level</label>
            <div className="relative max-w-xl">
              <button
                type="button"
                onClick={() => setLogMenuOpen((v) => !v)}
                className="flex w-full items-center justify-between rounded-lg border border-adguard-border bg-adguard-bg px-4 py-2.5 text-left text-sm text-white transition hover:border-slate-500"
              >
                <span>{isDebug ? "Debug" : "Default"}</span>
                <ChevronDown
                  className={`h-4 w-4 text-slate-400 transition-transform ${
                    logMenuOpen ? "rotate-180" : ""
                  }`}
                />
              </button>

              {logMenuOpen && (
                <div className="mt-1 overflow-hidden rounded-xl border border-adguard-border bg-adguard-surface-elevated shadow-2xl">
                  <button
                    type="button"
                    onClick={() => handleSelectLogLevel("Info")}
                    className="flex w-full items-center justify-between px-4 py-3 text-left hover:bg-adguard-bg/60"
                  >
                    <span className="text-sm font-semibold text-white">Default</span>
                    {!isDebug && <Check className="h-4 w-4 text-adguard-emerald" />}
                  </button>
                  <button
                    type="button"
                    onClick={() => handleSelectLogLevel("Debug")}
                    className="flex w-full items-center justify-between border-t border-adguard-border/70 px-4 py-3 text-left hover:bg-adguard-bg/60"
                  >
                    <div>
                      <div className="text-sm font-semibold text-white">Debug</div>
                      <div className="text-xs text-slate-400">
                        Logs extra events. Used for diagnosing problems
                      </div>
                      <div className="mt-0.5 text-xs font-medium text-amber-400">
                        May slow down the app
                      </div>
                    </div>
                    {isDebug && <Check className="h-4 w-4 shrink-0 text-adguard-emerald" />}
                  </button>
                </div>
              )}
            </div>
          </div>

          <div className="border-t border-adguard-border pt-4">
            <button
              onClick={handleExportDiagnostics}
              className="flex items-center gap-2 rounded-lg bg-adguard-emerald px-4 py-2 font-semibold text-white hover:bg-adguard-emerald-hover"
            >
              <Download className="h-4 w-4" /> Export logs &amp; system info (.json)
            </button>
          </div>
        </div>
      </div>
    );
  }

  const GITHUB_ISSUES_URL = "https://github.com/ramailo1/adguard-rust/issues";
  const openGitHubIssue = (templateTitle?: string) => {
    const url = templateTitle
      ? `${GITHUB_ISSUES_URL}/new?title=${encodeURIComponent(templateTitle)}`
      : GITHUB_ISSUES_URL;
    window.open(url, "_blank", "noopener,noreferrer");
  };

  const items = [
    {
      title: "FAQ",
      desc: "Browse known questions and answers on GitHub Issues",
      icon: HelpCircle,
      action: () => openGitHubIssue(),
    },
    {
      title: "Contact support",
      desc: "Open a bug report, feature request, or question on GitHub Issues",
      icon: Send,
      action: () => openGitHubIssue("[Support] "),
    },
    {
      title: "Report incorrect blocking",
      desc: 'Report missed ads or "broken" websites on GitHub Issues',
      icon: ShieldBan,
      action: () => openGitHubIssue("[Filter Issue] "),
    },
    {
      title: "Discuss",
      desc: "Join discussions and track progress on GitHub Issues",
      icon: MessageSquare,
      action: () => openGitHubIssue(),
    },
    {
      title: "Rate app",
      desc: "Share feedback or suggestions on GitHub Issues",
      icon: Star,
      action: () => openGitHubIssue("[Feedback] "),
    },
    {
      title: "Logs",
      desc: "Manage logging level and export logs",
      icon: FileText,
      action: () => setView("logs"),
    },
  ];

  return (
    <div className="mx-auto max-w-4xl space-y-5">
      <h1 className="text-2xl font-bold text-white">Support</h1>
      <div className="divide-y divide-adguard-border/70 rounded-xl border border-adguard-border bg-adguard-surface">
        {items.map(({ title, desc, icon: Icon, action }) => (
          <button
            key={title}
            onClick={action}
            className="flex w-full items-center justify-between gap-4 px-5 py-4 text-left transition hover:bg-adguard-surface-elevated"
          >
            <div className="flex items-center gap-4">
              <Icon className="h-5 w-5 text-adguard-emerald" />
              <div>
                <div className="text-sm font-semibold text-white">{title}</div>
                <div className="text-xs text-slate-400">{desc}</div>
              </div>
            </div>
            <ChevronRight className="h-4 w-4 text-slate-400" />
          </button>
        ))}
      </div>
    </div>
  );
}
