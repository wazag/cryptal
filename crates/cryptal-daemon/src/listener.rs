// SAFETY: libc::getuid() is always safe to call — it has no preconditions.
#![allow(unsafe_code)]
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use tokio::net::UnixListener;

/// Default IPC socket/pipe path.
///
/// On Windows: `\\.\pipe\cryptal-<USERNAME>` (from `USERNAME` env var).
/// On unix:    `$XDG_RUNTIME_DIR/cryptal.sock` or `/tmp/cryptal-<uid>.sock`.
///
/// `--socket X` (or `CRYPTAL_SOCKET=X`) semantics:
///   - Windows: the raw value `X` is used as the pipe name.
///   - Unix:    the raw value `X` is the filesystem socket path.
#[cfg(not(windows))]
pub fn default_socket_path() -> PathBuf {
    if let Ok(p) = std::env::var("CRYPTAL_SOCKET") {
        return PathBuf::from(p);
    }
    if let Some(run) = std::env::var_os("XDG_RUNTIME_DIR") {
        return PathBuf::from(run).join("cryptal.sock");
    }
    let tmp = std::env::temp_dir();
    let uid = unsafe { libc::getuid() };
    tmp.join(format!("cryptal-{uid}.sock"))
}

/// On Windows, derive the default named-pipe name from the `USERNAME` env var.
/// Yields e.g. `\\.\pipe\cryptal-alice`.
#[cfg(windows)]
pub fn default_socket_path() -> PathBuf {
    if let Ok(p) = std::env::var("CRYPTAL_SOCKET") {
        return PathBuf::from(p);
    }
    let user = std::env::var("USERNAME").unwrap_or_else(|_| "user".to_string());
    PathBuf::from(format!(r"\\.\pipe\cryptal-{user}"))
}

/// Convert a `socket_path` `PathBuf` to a Windows named-pipe name string.
/// On Windows the `PathBuf` already holds the pipe name (set by
/// `default_socket_path` or by the user via `--socket`), so this just
/// stringifies it.
#[cfg(windows)]
pub fn pipe_name(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

#[cfg(unix)]
pub fn bind_unix(path: &Path) -> std::io::Result<UnixListener> {
    if path.exists() {
        // Stale socket from a crashed daemon. Safe to remove because the
        // single-instance flock acquired in main.rs guarantees no live
        // daemon owns this socket.
        std::fs::remove_file(path)?;
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let listener = UnixListener::bind(path)?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(listener)
}

pub fn parse_tcp_addr(s: &str) -> std::io::Result<SocketAddr> {
    s.parse::<SocketAddr>()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))
}

pub fn is_loopback(addr: &SocketAddr) -> bool {
    addr.ip().is_loopback()
}

/// Accept named-pipe connections in a loop and serve each with HTTP/1.1.
///
/// Takes the already-created `first_server` (which must have been created with
/// `first_pipe_instance(true)` in main so the singleton guard fired before
/// spawning this task).
///
/// After accepting each connection a fresh server instance is pre-created
/// before spawning the per-connection handler, so the next client can connect
/// immediately while we handle the current one.
///
/// The `service` feature of `hyper-util` supplies `TowerToHyperService` which
/// bridges the tower `Service` (that `axum::Router` implements) to hyper's
/// internal service trait.
#[cfg(windows)]
pub async fn serve_named_pipe_from(
    mut server: tokio::net::windows::named_pipe::NamedPipeServer,
    pipe_name: &str,
    app: axum::Router,
) -> std::io::Result<()> {
    use hyper::server::conn::http1;
    use hyper_util::rt::TokioIo;
    use hyper_util::service::TowerToHyperService;
    use tokio::net::windows::named_pipe::ServerOptions;

    loop {
        // Wait for the next client to connect.
        server.connect().await?;
        // Take ownership of the connected instance.
        let connected = server;
        // Pre-create the next server instance so subsequent clients can connect
        // while we are still handling the current one.
        server = ServerOptions::new().create(pipe_name)?;

        let svc = app.clone();
        tokio::spawn(async move {
            let io = TokioIo::new(connected);
            let svc = TowerToHyperService::new(svc);
            if let Err(e) = http1::Builder::new().serve_connection(io, svc).await {
                tracing::debug!("named-pipe connection error: {e}");
            }
        });
    }
}
