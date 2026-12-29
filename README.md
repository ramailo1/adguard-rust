# AdGuard Rust (Windows) — v8.1 Architecture Parity

A high-performance, modular **Rust + Tauri v2** re-implementation of **AdGuard for Windows v8.1**, designed to eliminate kernel driver crashes, minimize RAM/CPU footprint, and deliver a warning-free native Windows desktop experience ready for review by the AdGuard team.

---

## Download (Windows x64)

Pre-built **v0.1.0** release packages are available on the [Releases page](https://github.com/ramailo1/adguard-rust/releases/tag/v0.1.0):

| Package | Description |
| --- | --- |
| **`AdGuard Rust_0.1.0_x64-setup.exe`** | Native Windows NSIS installer (bundles `adguard-rust-desktop.exe`, `adguard-rust-svc.exe`, and `WinDivert.dll`) |
| **`AdGuard-Rust-0.1.0-win64-portable.zip`** | Portable x64 bundle (extract and run without installing) |

> **Native Windows App:** The React/TypeScript UI is compiled once by Vite and embedded directly inside `adguard-rust-desktop.exe`, rendered through Windows' built-in **Microsoft Edge WebView2** control. No Node.js, Vite, or local web server runs on end-user machines. All ad blocking, DNS proxying, HTTPS filtering, WinDivert redirection, and IPC run natively in Rust.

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
| **HTTPS Filtering** | Local Root CA + MITM proxy | `rustls` (`aws_lc_rs` + post-quantum default provider) + `rcgen` Root CA, dynamic per-host leaf certs, Stealth Mode, cosmetic CSS injection, Browsing Security & Parental Control |
| **Extensions** | Userscripts / Assistant / Extra / Popup Blocker | **3 built-in userscripts** with management and auto-detection controls |
| **Protection UX** | Main shield toggle + status | Clean **Enable / Disable** toggle (emerald green when active, red when disabled; no Pause clutter) + **Complete Your Setup** checklist on Home |
| **Support & Logging** | Support links + logging level + report export | **Default / Debug** logging level dropdown, diagnostic report export, and unlinked placeholder support actions (`FAQ`, `Contact support`, `Report incorrect blocking`, `Discuss`, `Rate app`) ready for team-supplied URLs |
| **Update Channels** | `Release` / `Beta` / `Nightly` | `crates/updater` (`Release`/`Beta`/`Nightly` state machine, progress, release notes) |
| **Auth / Licensing** | OAuth + 2FA + License Key + Subscription | Pluggable `LicenseBackend` trait (`AdGuardHttpBackend`, `LocalDemoBackend`). No trial lockout or warning banner — ready to wire directly to AdGuard's production verification backend |
| **Settings & Export** | Windows Advanced Settings + `.adg` export | Full `EntireSettings` schema v8, searchable Advanced Settings (5 groups), `.adg` JSON import/export |

---

## Workspace Layout (11 Crates)

```text
adguard-rust/
├── crates/
│   ├── core-types/      # Complete AdGuard v8.1 serde schema + IPC envelopes
│   ├── filter-engine/   # Network, DNS, cosmetic CSS, URL strip, SafeBrowsing, Parental Control
│   ├── dns-proxy/       # Async UDP DNS proxy + DoH + TTL cache + blocking modes
│   ├── http-proxy/      # Root CA, dynamic leaf certs, Stealth Mode, cosmetic CSS injection
│   ├── windows-net/     # WinDivert NAT redirector, certutil CA store, System Proxy guard
│   ├── auth-license/    # Pluggable LicenseBackend trait, HTTP backend, LocalDemoBackend
│   ├── updater/         # Release / Beta / Nightly update channel service & state machine
│   ├── ipc/             # Windows Named Pipe RPC server/client (+ TCP fallback)
│   ├── core-daemon/     # Central service orchestrator, filter updater, stats, logs, config persistence
│   └── service-bin/     # Standalone `adguard-rust-svc` daemon executable
└── apps/
    └── desktop/         # Tauri v2 thin IPC client (`adguard-rust-desktop`) + React UI + System Tray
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

## Building, Testing & Packaging

The workspace builds cleanly with **0 errors and 0 warnings** across TypeScript, Vite, Rust, and the linker (including a unified Windows application manifest on `windows-gnu` in `apps/desktop/src-tauri/build.rs`).

### Prerequisites
- **Node.js** 18+ and npm
- **Rust** stable toolchain:
  - **`x86_64-pc-windows-gnu`** (zero-UAC portable build using WinLibs MinGW-w64 MSVCRT) **OR**
  - **`x86_64-pc-windows-msvc`** (requires Visual Studio 2022 C++ Build Tools)

### Commands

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

> **Tip for `windows-gnu` (WinLibs MinGW-w64):** Ensure both `%USERPROFILE%\.cargo\bin` and your MinGW-w64 `bin\` directory are on `PATH` before running `cargo` or `npm run tauri build`. `apps/desktop/src-tauri/build.rs` automatically supplies a unified manifest (Common-Controls v6 + `longPathAware` + `asInvoker` + Windows 10/11 compatibility) and omits MinGW's duplicate `default-manifest.o` via GCC `-specs=`.

---

## License

Prepared as an architecture and performance evaluation project for review by the AdGuard team.
