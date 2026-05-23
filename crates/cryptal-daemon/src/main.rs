mod auth;
mod capability;
mod environments;
mod error;
mod folders;
mod health;
mod identities;
mod identity_kinds;
mod imports;
mod listener;
mod lock;
mod projects;
mod secrets;
mod state;
mod tags;
mod tls;
mod tokens;

use axum::{Router, routing::get};
use clap::Parser;
use cryptal_core::crypto::Key32;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "cryptal-daemon", version)]
struct Args {
    /// Data directory (db lives here). Default: per-user data dir.
    #[arg(long)]
    data_dir: Option<PathBuf>,
    /// Socket path. Default: $XDG_RUNTIME_DIR/cryptal.sock or $TMPDIR fallback.
    #[arg(long)]
    socket: Option<PathBuf>,
}

fn load_root_key(config_dir: &PathBuf) -> cryptal_core::Result<Key32> {
    if let Ok(s) = std::env::var("CRYPTAL_ROOT_KEY") {
        return Key32::from_base64(&s);
    }
    let path = config_dir.join("root.key");
    if path.exists() {
        let s = std::fs::read_to_string(&path)?;
        return Key32::from_base64(&s);
    }
    std::fs::create_dir_all(config_dir)?;
    let k = Key32::random();
    let b64 = k.to_base64();
    std::fs::write(&path, &b64)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }
    tracing::warn!(path=?path, "generated new cryptal root key");
    Ok(k)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let args = Args::parse();

    let data_dir = args
        .data_dir
        .or_else(|| dirs::data_dir().map(|d| d.join("cryptal")))
        .expect("could not resolve data dir");
    let config_dir = dirs::config_dir()
        .map(|d| d.join("cryptal"))
        .expect("could not resolve config dir");
    let socket_path = args.socket.unwrap_or_else(listener::default_socket_path);

    // Single-instance lock: prevents two daemons from racing the socket
    // bind or writing the DB concurrently. Held for the lifetime of the
    // process; OS releases it on exit (clean or crash).
    let lock_path = socket_path.with_extension("lock");
    let _lock = lock::acquire(&lock_path).map_err(|e| {
        anyhow::anyhow!("cannot start cryptal-daemon: {e}. Another instance may be running.")
    })?;

    let root_key = load_root_key(&config_dir)?;
    let state = state::AppState::new(data_dir.join("cryptal.db"), root_key)?;

    let app: Router = Router::new()
        .route("/v1/health", get(health::get_health))
        .merge(projects::router())
        .merge(environments::router())
        .merge(folders::router())
        .merge(secrets::router())
        .merge(tags::router())
        .merge(identities::router(&state.cap_table))
        .merge(identity_kinds::router(&state.cap_table))
        .merge(imports::router())
        .merge(tokens::router(&state.cap_table))
        .with_state(state.clone());

    let unix = listener::bind_unix(&socket_path)?;
    tracing::info!(socket=?socket_path, "cryptal-daemon listening");

    axum::serve(unix, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut sigterm = signal(SignalKind::terminate()).expect("install SIGTERM handler");
    let mut sigint = signal(SignalKind::interrupt()).expect("install SIGINT handler");
    tokio::select! {
        _ = sigterm.recv() => tracing::info!("SIGTERM received, shutting down"),
        _ = sigint.recv()  => tracing::info!("SIGINT received, shutting down"),
    }
}
