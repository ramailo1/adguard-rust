use core_types::{IpcEvent, IpcRequest, IpcResponse};
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
#[cfg(not(windows))]
use tokio::net::TcpStream;
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use tracing::{debug, info, warn};

/// Default Windows Named Pipe path mirroring `AdguardSvc.exe` IPC channel.
pub const DEFAULT_PIPE_NAME: &str = r"\\.\pipe\adguard-rust-svc";
/// Loopback TCP fallback port (used when running non-Windows or testing without Named Pipe).
pub const DEFAULT_TCP_ADDR: &str = "127.0.0.1:49876";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "frame", content = "body")]
enum WireFrame {
    Response(IpcResponse),
    Event(IpcEvent),
}

pub type RequestHandler =
    Arc<dyn Fn(IpcRequest) -> Pin<Box<dyn Future<Output = IpcResponse> + Send>> + Send + Sync>;

/// Multi-client IPC server accepting newline-delimited JSON requests and broadcasting `IpcEvent`s.
pub struct IpcServer {
    handler: RequestHandler,
    event_tx: broadcast::Sender<IpcEvent>,
}

impl IpcServer {
    pub fn new(handler: RequestHandler, event_tx: broadcast::Sender<IpcEvent>) -> Self {
        Self { handler, event_tx }
    }

    /// Runs the IPC server on Windows Named Pipe (plus TCP loopback fallback on non-Windows).
    pub async fn run(self) -> anyhow::Result<()> {
        #[cfg(windows)]
        {
            self.run_named_pipe(DEFAULT_PIPE_NAME).await
        }
        #[cfg(not(windows))]
        {
            self.run_tcp(DEFAULT_TCP_ADDR).await
        }
    }

    #[cfg(windows)]
    async fn run_named_pipe(self, pipe_name: &str) -> anyhow::Result<()> {
        use tokio::net::windows::named_pipe::ServerOptions;
        info!("IPC Named Pipe server listening on {}", pipe_name);

        let mut first = true;
        loop {
            let server = ServerOptions::new()
                .first_pipe_instance(first)
                .create(pipe_name)?;
            first = false;

            server.connect().await?;
            let handler = self.handler.clone();
            let event_rx = self.event_tx.subscribe();
            tokio::spawn(async move {
                if let Err(e) = serve_stream(server, handler, event_rx).await {
                    debug!("IPC client disconnected: {}", e);
                }
            });
        }
    }

    pub async fn run_tcp(self, addr: &str) -> anyhow::Result<()> {
        let listener = TcpListener::bind(addr).await?;
        info!("IPC TCP server listening on {}", listener.local_addr()?);
        loop {
            let (stream, peer) = listener.accept().await?;
            debug!("IPC TCP client connected from {}", peer);
            let handler = self.handler.clone();
            let event_rx = self.event_tx.subscribe();
            tokio::spawn(async move {
                if let Err(e) = serve_stream(stream, handler, event_rx).await {
                    debug!("IPC TCP client {} disconnected: {}", peer, e);
                }
            });
        }
    }
}

async fn serve_stream<S>(
    stream: S,
    handler: RequestHandler,
    mut event_rx: broadcast::Receiver<IpcEvent>,
) -> anyhow::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();

    loop {
        line.clear();
        tokio::select! {
            n = reader.read_line(&mut line) => {
                let bytes = n?;
                if bytes == 0 {
                    break;
                }
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let resp = match serde_json::from_str::<IpcRequest>(trimmed) {
                    Ok(req) => handler(req).await,
                    Err(e) => IpcResponse::Error(format!("Invalid IPC request: {}", e)),
                };
                let frame = WireFrame::Response(resp);
                let mut payload = serde_json::to_string(&frame)?;
                payload.push('\n');
                write_half.write_all(payload.as_bytes()).await?;
            }
            evt = event_rx.recv() => {
                match evt {
                    Ok(event) => {
                        let frame = WireFrame::Event(event);
                        let mut payload = serde_json::to_string(&frame)?;
                        payload.push('\n');
                        if let Err(e) = write_half.write_all(payload.as_bytes()).await {
                            warn!("IPC event write failed: {}", e);
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }

    Ok(())
}

/// Thin RPC client used by `apps/desktop/src-tauri` to talk to `adguard-rust-svc`.
pub struct IpcClient {
    pipe_or_addr: String,
}

impl Default for IpcClient {
    fn default() -> Self {
        Self::new()
    }
}

impl IpcClient {
    pub fn new() -> Self {
        #[cfg(windows)]
        let target = DEFAULT_PIPE_NAME.to_string();
        #[cfg(not(windows))]
        let target = DEFAULT_TCP_ADDR.to_string();
        Self {
            pipe_or_addr: target,
        }
    }

    /// Sends a single RPC request and waits for the matching `IpcResponse` (skipping async events).
    pub async fn call(&self, req: IpcRequest) -> anyhow::Result<IpcResponse> {
        #[cfg(windows)]
        {
            use tokio::net::windows::named_pipe::ClientOptions;
            let stream = ClientOptions::new().open(&self.pipe_or_addr)?;
            call_over_stream(stream, req).await
        }
        #[cfg(not(windows))]
        {
            let stream = TcpStream::connect(&self.pipe_or_addr).await?;
            call_over_stream(stream, req).await
        }
    }

    /// Quick connectivity check against a running `adguard-rust-svc` process.
    pub async fn is_service_running(&self) -> bool {
        matches!(
            self.call(IpcRequest::Ping).await,
            Ok(IpcResponse::Pong { .. })
        )
    }
}

async fn call_over_stream<S>(mut stream: S, req: IpcRequest) -> anyhow::Result<IpcResponse>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut payload = serde_json::to_string(&req)?;
    payload.push('\n');
    stream.write_all(payload.as_bytes()).await?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            anyhow::bail!("IPC server closed connection before responding");
        }
        let frame: WireFrame = serde_json::from_str(line.trim())?;
        if let WireFrame::Response(resp) = frame {
            return Ok(resp);
        }
    }
}
