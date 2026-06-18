// SAFETY: libc::getuid() is always safe to call — it has no preconditions.
#![allow(unsafe_code)]
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use tokio::net::UnixListener;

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
    #[cfg(unix)]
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
