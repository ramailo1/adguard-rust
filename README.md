<p align="center">
  <img src="docs/logo.png" width="110" alt="AdGuard Rust Logo" />
</p>

<h1 align="center">AdGuard Rust (Windows)</h1>

<p align="center">
  A high-performance, modular <strong>Rust + Tauri v2</strong> re-implementation of <strong>AdGuard for Windows v8.1</strong> — built to eliminate kernel driver crashes, reduce memory/CPU overhead, and ship as a lightweight native Windows desktop app.
</p>

<p align="center">
  <a href="https://github.com/ramailo1/adguard-rust/releases/tag/v0.1.0"><img src="https://img.shields.io/badge/release-v0.1.0-64c481?style=flat-square" alt="Release v0.1.0" /></a>
  <img src="https://img.shields.io/badge/stack-Rust%20%2B%20Tauri%20v2-3da061?style=flat-square" alt="Rust + Tauri v2" />
  <img src="https://img.shields.io/badge/platform-Windows%20x64%20%26%20x86-2d6cdf?style=flat-square" alt="Windows x64 & x86" />
  <img src="https://img.shields.io/badge/build-0%20warnings-64c481?style=flat-square" alt="Build: 0 Warnings" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-2d6cdf?style=flat-square" alt="License: MIT" /></a>
</p>

---

## Screenshots

| Home Dashboard | Protection & Filters |
| :---: | :---: |
| <img src="docs/screenshots/home.png" alt="Home Dashboard" /> | <img src="docs/screenshots/protection.png" alt="Protection & Filters" /> |
| **Statistics** | **Settings** |
| <img src="docs/screenshots/statistics.png" alt="Statistics" /> | <img src="docs/screenshots/settings.png" alt="Settings" /> |

---

## Download (Windows x64 & x86)

Pre-built **v0.1.0** native Windows binaries (built via GitHub Actions on MSVC) are available on the [Releases page](https://github.com/ramailo1/adguard-rust/releases/tag/v0.1.0):

| Package | Architecture | Size | Description |
| --- | --- | --- | --- |
| [`AdGuard.Rust_0.1.0_x64-setup.exe`](https://github.com/ramailo1/adguard-rust/releases/download/v0.1.0/AdGuard.Rust_0.1.0_x64-setup.exe) | Windows 64-bit (`x64`) | ~8.6 MB | Native NSIS installer (desktop, daemon, `WinDivert.dll`) |
| [`AdGuard.Rust_0.1.0_x86-setup.exe`](https://github.com/ramailo1/adguard-rust/releases/download/v0.1.0/AdGuard.Rust_0.1.0_x86-setup.exe) | Windows 32-bit (`x86`) | ~7.7 MB | Native NSIS installer (32-bit Windows) |
| [`AdGuard-Rust-0.1.0-win64-portable.zip`](https://github.com/ramailo1/adguard-rust/releases/download/v0.1.0/AdGuard-Rust-0.1.0-win64-portable.zip) | Windows 64-bit (`x64`) | ~12.9 MB | Portable bundle (extract & run) |
| [`AdGuard-Rust-0.1.0-win32-portable.zip`](https://github.com/ramailo1/adguard-rust/releases/download/v0.1.0/AdGuard-Rust-0.1.0-win32-portable.zip) | Windows 32-bit (`x86`) | ~10.8 MB | Portable bundle (32-bit Windows) |

> **Native Windows App:** The React/TypeScript UI is compiled once by Vite and embedded directly inside `adguard-rust-desktop.exe`, rendered via Windows' built-in **Microsoft Edge WebView2** control. No Node.js, Vite, or local web server runs on end-user machines. All ad blocking, DNS proxying, HTTPS filtering, WinDivert packet redirection, and IPC execute natively in compiled Rust.

> **Per-Device HTTPS Root CA:** On first run, each installation generates its own unique cryptographic key pair and self-signed 10-year Root CA (`AdGuard Rust Local CA`) locally via `KeyPair::generate()`. No private key or certificate is ever bundled in the installer or shared across users.

---

## Two-Process Architecture (Mirroring `AdguardSvc.exe` + `Adguard.exe`)

```text
┌──────────────────────────────────────────────────────────┐
│  apps/desktop  (Tauri v2 + React + TypeScript + Tailwind)│
│  Home · Protection (9) · Stats · Apps · Log · Updates    │
│  Support · Settings (General · Network · License · Adv.) │
└───────────────────────────┬──────────────────────────────┘
                            │  Windows Named Pipe IPC
                            │  \\.\pipe\adguard-rust-svc
                            │  (auto-falls back to embedded)
┌───────────────────────────▼──────────────────────────────┐
│  adguard-rust-svc  (crates/service-bin + core-daemon)    │
│  ├── filter-engine   (adblock-rust + CSS + URL strip)    │
│  ├── dns-proxy       (UDP + DoH + TTL + blocking modes)  │
│  ├── http-proxy      (rustls MITM + Stealth + Anti-DPI)  │
│  ├── windows-net     (WinDivert NAT + CA + System Proxy) │
│  ├── auth-license    (LicenseBackend trait + demo/HTTP)  │
│  └── updater         (Release / Beta / Nightly channels) │
└──────────────────────────────────────────────────────────┘
```

---

## Feature & Parity Highlights (v0.1.0)

| Feature Area | Classic AdGuard v8.1 | AdGuard Rust v0.1.0 |
| --- | --- | --- |
| **Core Architecture** | `AdguardSvc.exe` + `Adguard.exe` (Protobuf IPC) | `adguard-rust-svc` + Tauri v2 desktop app (Named Pipe JSON IPC + embedded fallback) |
| **Filters & Languages** | CoreLibs + `AdGuardFLM.dll` + regional filters | `filter-engine` (`adblock-rust`), **16 built-in filters** + **40 language-specific regional filters** with real list fetching/updating, DNS suffix index, cosmetic CSS, and URL parameter stripping |
| **DNS Protection** | DnsLibs (`Regular`, `DNSCrypt`, `DoH`, `DoT`, `DoQ`) | **13 DNS providers** (starting with `System DNS`) + **Custom DNS**, **DNS filters** importable from URL or local file, async `tokio` + DoH proxy, TTL cache, and configurable blocking modes (`0.0.0.0`, `NXDOMAIN`, `REFUSED`, custom IP) |
| **Packet Interception** | WFP / TDI / SockFilter drivers | User-mode **WinDivert** transparent NAT redirector + `BypassPorts` + Windows System Proxy fallback |
| **HTTPS Filtering** | Local Root CA + MITM proxy | `rustls` (`aws_lc_rs` + post-quantum default provider) + `rcgen` per-device Root CA, dynamic per-host leaf certs, Stealth Mode, cosmetic CSS injection, Browsing Security & Parental Control |
| **Extensions** | Userscripts / Assistant / Extra / Popup Blocker | **3 built-in userscripts** with management and auto-detection controls |
| **Branding & System Tray** | Shield tray icon + installer | Custom flat vector emerald shield logo, NSIS header/sidebar graphics, and **dynamic green/red system tray icons** synced to protection state |
| **Protection UX** | Main shield toggle + status | Clean **Enable / Disable** toggle (emerald green when active, red when disabled) + **Complete Your Setup** checklist on Home |
| **Support & Logging** | Support links + logging level + report export | **Default / Debug** logging level dropdown, diagnostic report export, and unlinked placeholder support actions ready for team-supplied URLs |
| **Update Channels** | `Release` / `Beta` / `Nightly` | `crates/updater` (`Release`/`Beta`/`Nightly` state machine, progress, release notes) |
| **Auth / Licensing** | OAuth + 2FA + License Key + Subscription | Pluggable `LicenseBackend` trait (`AdGuardHttpBackend`, `LocalDemoBackend`) — no trial warning/lockout; ready for AdGuard's production verification backend |
| **Settings & Export** | Windows Advanced Settings + `.adg` export | Full `EntireSettings` schema v8, searchable Advanced Settings (5 groups), `.adg` JSON import/export |

---

## Workspace Layout (11 Crates)

```text
adguard-rust/
├── crates/
│   ├── core-types/      # Complete AdGuard v8.1 serde schema + IPC envelopes
│   ├── filter-engine/   # Network, DNS, cosmetic CSS, URL strip, SafeBrowsing, Parental Control
│   ├── dns-proxy/       # Async UDP DNS proxy + DoH + TTL cache + blocking modes
│   ├── http-proxy/      # Per-device Root CA, dynamic leaf certs, Stealth Mode, cosmetic CSS injection
│   ├── windows-net/     # WinDivert NAT redirector, certutil CA store, System Proxy guard
│   ├── auth-license/    # Pluggable LicenseBackend trait, HTTP backend, LocalDemoBackend
│   ├── updater/         # Release / Beta / Nightly update channel service & state machine
│   ├── ipc/             # Windows Named Pipe RPC server/client (+ TCP fallback)
│   ├── core-daemon/     # Central service orchestrator, filter updater, stats, logs, config persistence
│   └── service-bin/     # Standalone `adguard-rust-svc` daemon executable
├── apps/
│   └── desktop/         # Tauri v2 thin IPC client (`adguard-rust-desktop`) + React UI + System Tray
├── docs/                # README logo & app screenshots
└── .github/             # CODEOWNERS & Windows x64/x86 release workflow
```

---

## Building & Development Setup

The workspace builds cleanly with **0 errors and 0 warnings** across TypeScript, Vite, Rust, the linker, and NSIS.

### 1. Prerequisites
- **Node.js** 18+ and npm
- **Rust** stable toolchain (`rustup` — [https://rustup.rs](https://rustup.rs/))
- **Microsoft Edge WebView2** (pre-installed on Windows 10/11)
- **Visual Studio 2022 C++ Build Tools** (recommended for `windows-msvc` builds, both `x64` and `x86`)

### 2. Install Visual Studio 2022 C++ Build Tools

Download manually from Microsoft:
- **Official download page:** [Visual Studio 2022 C++ Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/)
- **Direct installer link:** [`vs_BuildTools.exe`](https://aka.ms/vs/17/release/vs_BuildTools.exe)

Or install directly from a terminal (**Administrator** PowerShell or Command Prompt):

**Option A — Using `winget` (PowerShell or Command Prompt):**
```powershell
winget install --id Microsoft.VisualStudio.2022.BuildTools --override "--quiet --wait --norestart --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
```

**Option B — Download & install with PowerShell (no `winget` required):**
```powershell
Invoke-WebRequest -Uri "https://aka.ms/vs/17/release/vs_BuildTools.exe" -OutFile "$env:TEMP\vs_BuildTools.exe"
Start-Process -FilePath "$env:TEMP\vs_BuildTools.exe" -ArgumentList "--quiet --wait --norestart --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended" -Wait
```

**Option C — Download & install with Command Prompt (`cmd.exe`):**
```cmd
curl -L -o "%TEMP%\vs_BuildTools.exe" "https://aka.ms/vs/17/release/vs_BuildTools.exe" && "%TEMP%\vs_BuildTools.exe" --quiet --wait --norestart --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended
```

> **Alternative (no Admin / no Visual Studio):** You can also compile `x86_64-pc-windows-gnu` using a portable **WinLibs MinGW-w64 (MSVCRT)** toolchain with both `%USERPROFILE%\.cargo\bin` and MinGW's `bin\` directory on `PATH`. `apps/desktop/src-tauri/build.rs` automatically provides a unified Windows manifest and suppresses MinGW's duplicate `default-manifest.o` via GCC `-specs=`.

### 3. Build, Test & Package

```powershell
# 1. Frontend type-check & production bundle
cd apps\desktop
npm install
npm run build

# 2. Run all Rust workspace unit tests (17 tests, 0 warnings)
cd ..\..
cargo test --workspace

# 3. Run standalone daemon (run as Administrator for WinDivert packet redirection)
cargo run --bin adguard-rust-svc

# 4. Run Tauri desktop app in dev mode (connects to daemon if running, otherwise embedded)
cd apps\desktop
npm run tauri dev

# 5. Build native Windows NSIS installer (output in target/release/bundle/nsis/)
npm run tauri build -- --bundles nsis
```

---

## Demo Testing Credentials (`LocalDemoBackend`)

- **Account Login:** Enter any valid email + password.
  - Include `2fa` in email → triggers Authenticator 2FA screen (code: `123456`).
  - Include `blocked` or `nokey` → triggers account blocked / no eligible keys states.
- **License Keys:**
  - `ADG-PRO-2026` → Active Personal (1/3 devices, Active yearly subscription)
  - `ADG-FAM-LIFE` → Active Family Lifetime (2/9 devices)
  - `ADG-PAST-DUE` → Active with `PastDue` subscription warning
  - `ADG-EXPIRED`, `ADG-MAXDEV`, `ADG-BLOCKED` → error states (expired/blocked disables protection)

---

## Contributing

Direct pushes to `main` are protected. Please fork the repository and submit a **Pull Request** for review by `@ramailo1`.

---

## License

This project is licensed under the [MIT License](LICENSE).
