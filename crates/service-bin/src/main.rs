use core_daemon::CoreDaemon;
use core_types::IpcEvent;
use ipc::{IpcServer, RequestHandler};
use std::sync::Arc;
use tokio::sync::broadcast;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .try_init();

    info!("Starting adguard-rust-svc daemon...");
    let daemon = Arc::new(CoreDaemon::new()?);

    if daemon.get_config().protection_enabled {
        let _ = daemon.start_protection();
    }

    let (event_tx, _) = broadcast::channel::<IpcEvent>(512);

    // Bridge filter logs into IPC event stream.
    let mut log_rx = daemon.subscribe_logs();
    let tx_logs = event_tx.clone();
    tokio::spawn(async move {
        while let Ok(entry) = log_rx.recv().await {
            let _ = tx_logs.send(IpcEvent::FilterLog(entry));
        }
    });

    // Periodically push stats updates to connected UI clients.
    let stats_daemon = daemon.clone();
    let tx_stats = event_tx.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_millis(1500));
        loop {
            interval.tick().await;
            let _ = tx_stats.send(IpcEvent::StatsUpdated(stats_daemon.get_stats()));
        }
    });

    let rpc_daemon = daemon.clone();
    let handler: RequestHandler = Arc::new(move |req| {
        let d = rpc_daemon.clone();
        Box::pin(async move { d.handle_ipc_request(req).await })
    });

    let server = IpcServer::new(handler, event_tx);
    tokio::select! {
        res = server.run() => {
            if let Err(e) = res {
                tracing::error!("IPC server error: {}", e);
            }
        }
        _ = tokio::signal::ctrl_c() => {
            info!("Shutdown signal received; stopping adguard-rust-svc");
        }
    }

    daemon.stop_protection();
    info!("adguard-rust-svc exited cleanly");
    Ok(())
}
