#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use core_daemon::CoreDaemon;
use core_types::{
    AuthProvider, AuthResult, DnsServerConfig, EntireSettings, EntityUpdateResult,
    FilterLogEntry, InterceptionStatus, IpcRequest, IpcResponse, LicenseState, ProtectionStats,
    ServiceMode, StatisticsBreakdown, StatisticsPeriod, UpdateChannel, UpdateInfo,
};
use ipc::IpcClient;
use std::sync::Arc;
use std::time::Duration;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State};
use tracing::info;
use tracing_subscriber::EnvFilter;

const TRAY_ICON_ACTIVE: &[u8] = include_bytes!("../icons/tray-active.png");
const TRAY_ICON_DISABLED: &[u8] = include_bytes!("../icons/tray-disabled.png");

fn update_tray_icon(app: &AppHandle, active: bool) {
    if let Some(tray) = app.tray_by_id("main-tray") {
        let bytes = if active {
            TRAY_ICON_ACTIVE
        } else {
            TRAY_ICON_DISABLED
        };
        if let Ok(img) = tauri::image::Image::from_bytes(bytes) {
            let _ = tray.set_icon(Some(img));
        }
        let tip = if active {
            "AdGuard Rust — Protection enabled"
        } else {
            "AdGuard Rust — Protection disabled"
        };
        let _ = tray.set_tooltip(Some(tip));
    }
}

/// Thin facade that routes every command either to the standalone `adguard-rust-svc`
/// Windows Named Pipe daemon (two-process mode) or to an embedded `CoreDaemon` fallback.
enum EngineBackend {
    Remote(IpcClient),
    Embedded(Arc<CoreDaemon>),
}

impl EngineBackend {
    async fn call(&self, req: IpcRequest) -> IpcResponse {
        match self {
            EngineBackend::Remote(client) => client
                .call(req)
                .await
                .unwrap_or_else(|e| IpcResponse::Error(format!("Service IPC error: {}", e))),
            EngineBackend::Embedded(daemon) => daemon.handle_ipc_request(req).await,
        }
    }

    fn service_mode(&self) -> ServiceMode {
        match self {
            EngineBackend::Remote(_) => ServiceMode::RemoteService,
            EngineBackend::Embedded(_) => ServiceMode::Embedded,
        }
    }

    fn stop_if_embedded(&self) {
        if let EngineBackend::Embedded(d) = self {
            d.stop_protection();
        }
    }
}

struct AppState {
    backend: Arc<EngineBackend>,
}

fn map_err(resp: IpcResponse) -> String {
    match resp {
        IpcResponse::Error(e) => e,
        _ => "Unexpected IPC response variant".to_string(),
    }
}

#[tauri::command]
async fn get_status(state: State<'_, AppState>) -> Result<InterceptionStatus, String> {
    match state.backend.call(IpcRequest::GetStatus).await {
        IpcResponse::Status(mut s) => {
            s.service_mode = state.backend.service_mode();
            Ok(s)
        }
        other => Err(map_err(other)),
    }
}

#[tauri::command]
async fn get_config(state: State<'_, AppState>) -> Result<EntireSettings, String> {
    match state.backend.call(IpcRequest::GetConfig).await {
        IpcResponse::Config(c) => Ok(c),
        other => Err(map_err(other)),
    }
}

#[tauri::command]
async fn update_config(
    app: AppHandle,
    state: State<'_, AppState>,
    config: EntireSettings,
) -> Result<InterceptionStatus, String> {
    match state.backend.call(IpcRequest::UpdateConfig(config)).await {
        IpcResponse::Status(mut s) => {
            s.service_mode = state.backend.service_mode();
            update_tray_icon(&app, s.active);
            Ok(s)
        }
        other => Err(map_err(other)),
    }
}

#[tauri::command]
async fn toggle_protection(
    app: AppHandle,
    state: State<'_, AppState>,
    enabled: bool,
) -> Result<InterceptionStatus, String> {
    match state
        .backend
        .call(IpcRequest::ToggleProtection { enabled })
        .await
    {
        IpcResponse::Status(mut s) => {
            s.service_mode = state.backend.service_mode();
            update_tray_icon(&app, s.active);
            Ok(s)
        }
        other => Err(map_err(other)),
    }
}

#[tauri::command]
async fn pause_protection(
    state: State<'_, AppState>,
    seconds: u64,
) -> Result<InterceptionStatus, String> {
    match state
        .backend
        .call(IpcRequest::PauseProtection { seconds })
        .await
    {
        IpcResponse::Status(mut s) => {
            s.service_mode = state.backend.service_mode();
            Ok(s)
        }
        other => Err(map_err(other)),
    }
}

#[tauri::command]
async fn get_stats(state: State<'_, AppState>) -> Result<ProtectionStats, String> {
    match state.backend.call(IpcRequest::GetStats).await {
        IpcResponse::Stats(s) => Ok(s),
        other => Err(map_err(other)),
    }
}

#[tauri::command]
async fn get_statistics_breakdown(
    state: State<'_, AppState>,
    period: StatisticsPeriod,
) -> Result<StatisticsBreakdown, String> {
    match state
        .backend
        .call(IpcRequest::GetStatisticsBreakdown { period })
        .await
    {
        IpcResponse::Statistics(s) => Ok(s),
        other => Err(map_err(other)),
    }
}

#[tauri::command]
async fn get_logs(
    state: State<'_, AppState>,
    limit: Option<usize>,
) -> Result<Vec<FilterLogEntry>, String> {
    match state
        .backend
        .call(IpcRequest::GetLogs {
            limit: limit.unwrap_or(500),
        })
        .await
    {
        IpcResponse::Logs(l) => Ok(l),
        other => Err(map_err(other)),
    }
}

#[tauri::command]
async fn clear_logs(state: State<'_, AppState>) -> Result<(), String> {
    match state.backend.call(IpcRequest::ClearLogs).await {
        IpcResponse::Ok => Ok(()),
        other => Err(map_err(other)),
    }
}

#[tauri::command]
async fn update_filters(state: State<'_, AppState>) -> Result<Vec<EntityUpdateResult>, String> {
    match state.backend.call(IpcRequest::UpdateFilters).await {
        IpcResponse::EntityUpdates(r) => Ok(r),
        other => Err(map_err(other)),
    }
}

#[tauri::command]
async fn add_user_rule(
    state: State<'_, AppState>,
    rule: String,
    is_dns: Option<bool>,
) -> Result<EntireSettings, String> {
    match state
        .backend
        .call(IpcRequest::AddUserRule {
            rule,
            is_dns: is_dns.unwrap_or(false),
        })
        .await
    {
        IpcResponse::Config(c) => Ok(c),
        other => Err(map_err(other)),
    }
}

#[tauri::command]
async fn add_custom_filter(
    state: State<'_, AppState>,
    name: String,
    url: String,
    content: Option<String>,
    is_dns: bool,
    is_trusted: bool,
) -> Result<EntireSettings, String> {
    match state
        .backend
        .call(IpcRequest::AddCustomFilter {
            name,
            url,
            content,
            is_dns,
            is_trusted,
        })
        .await
    {
        IpcResponse::Config(c) => Ok(c),
        other => Err(map_err(other)),
    }
}

#[tauri::command]
async fn remove_custom_filter(
    state: State<'_, AppState>,
    id: String,
) -> Result<EntireSettings, String> {
    match state
        .backend
        .call(IpcRequest::RemoveCustomFilter { id })
        .await
    {
        IpcResponse::Config(c) => Ok(c),
        other => Err(map_err(other)),
    }
}

#[tauri::command]
async fn export_diagnostic_report(state: State<'_, AppState>) -> Result<String, String> {
    match state.backend.call(IpcRequest::ExportDiagnosticReport).await {
        IpcResponse::SettingsJson(s) => Ok(s),
        other => Err(map_err(other)),
    }
}

#[tauri::command]
async fn get_dns_servers(state: State<'_, AppState>) -> Result<Vec<DnsServerConfig>, String> {
    match state.backend.call(IpcRequest::GetDnsServers).await {
        IpcResponse::DnsServers(s) => Ok(s),
        other => Err(map_err(other)),
    }
}

#[tauri::command]
async fn install_ca_cert(state: State<'_, AppState>) -> Result<InterceptionStatus, String> {
    match state.backend.call(IpcRequest::InstallCaCert).await {
        IpcResponse::Status(s) => Ok(s),
        other => Err(map_err(other)),
    }
}

#[tauri::command]
async fn uninstall_ca_cert(state: State<'_, AppState>) -> Result<InterceptionStatus, String> {
    match state.backend.call(IpcRequest::UninstallCaCert).await {
        IpcResponse::Status(s) => Ok(s),
        other => Err(map_err(other)),
    }
}

#[tauri::command]
async fn reset_config(state: State<'_, AppState>) -> Result<InterceptionStatus, String> {
    match state.backend.call(IpcRequest::ResetConfig).await {
        IpcResponse::Status(s) => Ok(s),
        other => Err(map_err(other)),
    }
}

#[tauri::command]
async fn export_settings_json(state: State<'_, AppState>) -> Result<String, String> {
    match state.backend.call(IpcRequest::ExportSettingsJson).await {
        IpcResponse::SettingsJson(s) => Ok(s),
        other => Err(map_err(other)),
    }
}

#[tauri::command]
async fn import_settings_json(
    state: State<'_, AppState>,
    json: String,
) -> Result<InterceptionStatus, String> {
    match state
        .backend
        .call(IpcRequest::ImportSettingsJson { json })
        .await
    {
        IpcResponse::Status(s) => Ok(s),
        other => Err(map_err(other)),
    }
}

#[tauri::command]
async fn get_license_state(state: State<'_, AppState>) -> Result<LicenseState, String> {
    match state.backend.call(IpcRequest::GetLicenseState).await {
        IpcResponse::License(l) => Ok(l),
        other => Err(map_err(other)),
    }
}

#[tauri::command]
async fn start_auth_login(
    state: State<'_, AppState>,
    provider: AuthProvider,
    email: String,
    password: String,
) -> Result<AuthResult, String> {
    match state
        .backend
        .call(IpcRequest::StartAuthLogin {
            provider,
            email,
            password,
        })
        .await
    {
        IpcResponse::Auth(a) => Ok(a),
        other => Err(map_err(other)),
    }
}

#[tauri::command]
async fn submit_two_factor(
    state: State<'_, AppState>,
    session_id: String,
    code: String,
) -> Result<AuthResult, String> {
    match state
        .backend
        .call(IpcRequest::SubmitTwoFactor { session_id, code })
        .await
    {
        IpcResponse::Auth(a) => Ok(a),
        other => Err(map_err(other)),
    }
}

#[tauri::command]
async fn activate_license_key(
    state: State<'_, AppState>,
    key: String,
) -> Result<LicenseState, String> {
    match state
        .backend
        .call(IpcRequest::ActivateLicenseKey { key })
        .await
    {
        IpcResponse::License(l) => Ok(l),
        other => Err(map_err(other)),
    }
}

#[tauri::command]
async fn refresh_license_status(state: State<'_, AppState>) -> Result<LicenseState, String> {
    match state.backend.call(IpcRequest::RefreshLicenseStatus).await {
        IpcResponse::License(l) => Ok(l),
        other => Err(map_err(other)),
    }
}

#[tauri::command]
async fn extend_trial(state: State<'_, AppState>, email: String) -> Result<LicenseState, String> {
    match state.backend.call(IpcRequest::ExtendTrial { email }).await {
        IpcResponse::License(l) => Ok(l),
        other => Err(map_err(other)),
    }
}

#[tauri::command]
async fn reset_license(state: State<'_, AppState>) -> Result<LicenseState, String> {
    match state.backend.call(IpcRequest::ResetLicense).await {
        IpcResponse::License(l) => Ok(l),
        other => Err(map_err(other)),
    }
}

#[tauri::command]
async fn get_update_info(state: State<'_, AppState>) -> Result<UpdateInfo, String> {
    match state.backend.call(IpcRequest::GetUpdateInfo).await {
        IpcResponse::Update(u) => Ok(u),
        other => Err(map_err(other)),
    }
}

#[tauri::command]
async fn check_for_updates(
    state: State<'_, AppState>,
    channel: UpdateChannel,
) -> Result<UpdateInfo, String> {
    match state
        .backend
        .call(IpcRequest::CheckForUpdates { channel })
        .await
    {
        IpcResponse::Update(u) => Ok(u),
        other => Err(map_err(other)),
    }
}

#[tauri::command]
async fn download_update(state: State<'_, AppState>) -> Result<UpdateInfo, String> {
    match state.backend.call(IpcRequest::DownloadUpdate).await {
        IpcResponse::Update(u) => Ok(u),
        other => Err(map_err(other)),
    }
}

#[tauri::command]
async fn apply_update(state: State<'_, AppState>) -> Result<UpdateInfo, String> {
    match state.backend.call(IpcRequest::ApplyUpdate).await {
        IpcResponse::Update(u) => Ok(u),
        other => Err(map_err(other)),
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .try_init();

    // Connect to standalone adguard-rust-svc via Named Pipe if running; otherwise boot embedded daemon.
    let probe_rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    let client = IpcClient::new();
    let backend = if probe_rt.block_on(client.is_service_running()) {
        info!("Connected to standalone adguard-rust-svc via IPC");
        Arc::new(EngineBackend::Remote(client))
    } else {
        info!("No standalone adguard-rust-svc detected; starting embedded CoreDaemon");
        let daemon = Arc::new(CoreDaemon::new().expect("Failed to initialize CoreDaemon"));
        Arc::new(EngineBackend::Embedded(daemon))
    };

    let backend_setup = backend.clone();
    let backend_exit = backend.clone();

    tauri::Builder::default()
        .manage(AppState { backend })
        .setup(move |app| {
            // Auto-start embedded daemon protection & live event forwarding.
            if let EngineBackend::Embedded(daemon) = backend_setup.as_ref() {
                if daemon.get_config().protection_enabled {
                    let d = daemon.clone();
                    tauri::async_runtime::spawn(async move {
                        let _ = d.start_protection();
                    });
                }
                let app_handle = app.handle().clone();
                let mut log_rx = daemon.subscribe_logs();
                tauri::async_runtime::spawn(async move {
                    while let Ok(entry) = log_rx.recv().await {
                        let _ = app_handle.emit("filter-log", &entry);
                    }
                });
            }

            // Push periodic stats snapshots to the UI every 1.5s.
            let stats_handle = app.handle().clone();
            let stats_backend = backend_setup.clone();
            tauri::async_runtime::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_millis(1500));
                loop {
                    interval.tick().await;
                    if let IpcResponse::Stats(s) = stats_backend.call(IpcRequest::GetStats).await {
                        let _ = stats_handle.emit("stats-updated", &s);
                    }
                }
            });

            // AdGuard v8.1 System Tray menu.
            let open_i = MenuItem::with_id(app, "open", "Open AdGuard Rust", true, None::<&str>)?;
            let toggle_i = MenuItem::with_id(app, "toggle", "Enable / Disable Protection", true, None::<&str>)?;
            let filters_i = MenuItem::with_id(app, "filters", "Check for Filter Updates", true, None::<&str>)?;
            let log_i = MenuItem::with_id(app, "log", "Open Filtering Log", true, None::<&str>)?;
            let close_keep_i = MenuItem::with_id(app, "close_ui", "Close UI (Keep Service Filtering)", true, None::<&str>)?;
            let quit_i = MenuItem::with_id(app, "quit", "Exit AdGuard Rust", true, None::<&str>)?;
            let menu = Menu::with_items(
                app,
                &[&open_i, &toggle_i, &filters_i, &log_i, &close_keep_i, &quit_i],
            )?;

            let tray_backend = backend_setup.clone();
            let initial_tray_icon = tauri::image::Image::from_bytes(TRAY_ICON_ACTIVE)?;
            let _tray = TrayIconBuilder::with_id("main-tray")
                .icon(initial_tray_icon)
                .menu(&menu)
                .tooltip("AdGuard Rust — Protection enabled")
                .on_menu_event(move |app, event| {
                    let b = tray_backend.clone();
                    let h = app.clone();
                    match event.id.as_ref() {
                        "open" => {
                            if let Some(w) = app.get_webview_window("main") {
                                let _ = w.show();
                                let _ = w.set_focus();
                            }
                        }
                        "log" => {
                            if let Some(w) = app.get_webview_window("main") {
                                let _ = w.show();
                                let _ = w.set_focus();
                            }
                            let _ = app.emit("navigate", "log");
                        }
                        "toggle" => {
                            tauri::async_runtime::spawn(async move {
                                if let IpcResponse::Status(st) = b.call(IpcRequest::GetStatus).await {
                                    if let IpcResponse::Status(next) = b
                                        .call(IpcRequest::ToggleProtection { enabled: !st.active })
                                        .await
                                    {
                                        update_tray_icon(&h, next.active);
                                        let _ = h.emit("status-updated", &next);
                                    }
                                }
                            });
                        }
                        "filters" => {
                            tauri::async_runtime::spawn(async move {
                                let _ = b.call(IpcRequest::UpdateFilters).await;
                            });
                        }
                        "close_ui" => {
                            if let Some(w) = app.get_webview_window("main") {
                                let _ = w.hide();
                            }
                        }
                        "quit" => {
                            b.stop_if_embedded();
                            app.exit(0);
                        }
                        _ => {}
                    }
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        if let Some(window) = tray.app_handle().get_webview_window("main") {
                            let _ = window.show();
                            let _ = window.set_focus();
                        }
                    }
                })
                .build(app)?;

            Ok(())
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let _ = window.hide();
                api.prevent_close();
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_status,
            get_config,
            update_config,
            toggle_protection,
            pause_protection,
            get_stats,
            get_statistics_breakdown,
            get_logs,
            clear_logs,
            update_filters,
            add_user_rule,
            add_custom_filter,
            remove_custom_filter,
            export_diagnostic_report,
            get_dns_servers,
            install_ca_cert,
            uninstall_ca_cert,
            reset_config,
            export_settings_json,
            import_settings_json,
            get_license_state,
            start_auth_login,
            submit_two_factor,
            activate_license_key,
            refresh_license_status,
            extend_trial,
            reset_license,
            get_update_info,
            check_for_updates,
            download_update,
            apply_update,
        ])
        .build(tauri::generate_context!())
        .expect("Error while building AdGuard Rust desktop application")
        .run(move |_app, event| {
            if let tauri::RunEvent::Exit = event {
                backend_exit.stop_if_embedded();
            }
        });
}

fn main() {
    run();
}
