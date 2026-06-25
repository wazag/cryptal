mod admin;
mod audit;
mod auth;
mod capability;
mod dynamic;
mod dynamic_secrets;
mod environments;
mod error;
mod events;
mod folders;
mod health;
mod identities;
mod identity_kinds;
mod imports;
mod listener;
mod lock;
mod members;
mod openapi;
mod projects;
mod scheduler;
mod secrets;
mod state;
mod tags;
mod tls;
mod tokens;
mod web;

use axum::{Json, Router, routing::get};
use clap::Parser;
use cryptal_core::crypto::Key32;
use openapi::ApiDoc;
use std::net::SocketAddr;
use std::path::PathBuf;
use utoipa::OpenApi as _;

#[derive(Parser)]
#[command(name = "cryptal-daemon", version)]
struct Args {
    /// Data directory (db lives here). Default: per-user data dir.
    #[arg(long)]
    data_dir: Option<PathBuf>,
    /// Socket path / pipe name. Default: platform-specific per-user path.
    /// On Windows, the value is used as a named-pipe name (e.g. \\.\pipe\my-pipe).
    /// On unix, the value is a filesystem socket path.
    #[arg(long)]
    socket: Option<PathBuf>,
    /// Optional TCP listen address (e.g. 127.0.0.1:8443).
    #[arg(long, env = "CRYPTAL_LISTEN_TCP")]
    listen_tcp: Option<String>,
    /// PEM-encoded TLS cert chain (override auto-gen).
    #[arg(long, env = "CRYPTAL_TLS_CERT")]
    tls_cert: Option<PathBuf>,
    /// PEM-encoded TLS private key (override auto-gen).
    #[arg(long, env = "CRYPTAL_TLS_KEY")]
    tls_key: Option<PathBuf>,
    /// Disable TLS on TCP listener (refused for non-loopback binds).
    #[arg(long, env = "CRYPTAL_NO_TLS")]
    no_tls: bool,
    /// Automatically rotate the KMS key when it is this many days old (0 = disabled).
    #[arg(long, env = "CRYPTAL_KMS_ROTATE_DAYS")]
    kms_rotate_days: Option<u32>,
    /// Emit a warning audit row when the root key is this many days old (0 = disabled).
    #[arg(long, env = "CRYPTAL_ROOT_REMIND_DAYS")]
    root_remind_days: Option<u32>,
    /// How often (in seconds) the background rotation-check task wakes up.
    #[arg(
        long,
        env = "CRYPTAL_ROTATION_CHECK_INTERVAL_SECS",
        default_value_t = 3600
    )]
    rotation_check_interval_secs: u64,
    /// How often (in seconds) the lease-sweep pass revokes expired dynamic-secret leases.
    /// 0 or unset = disabled.
    #[arg(long, env = "CRYPTAL_LEASE_SWEEP_SECS")]
    lease_sweep_secs: Option<u64>,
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

async fn get_openapi() -> Json<utoipa::openapi::OpenApi> {
    Json(ApiDoc::openapi())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let args = Args::parse();

    // Validate TLS flag combinations early.
    if args.tls_cert.is_some() != args.tls_key.is_some() {
        anyhow::bail!("--tls-cert and --tls-key must be provided together");
    }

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
    // On Windows the named-pipe first_pipe_instance flag is the primary
    // singleton guard; the lock file is a secondary belt-and-suspenders.
    let lock_path = socket_path.with_extension("lock");
    let _lock = lock::acquire(&lock_path).map_err(|e| {
        anyhow::anyhow!("cannot start cryptal-daemon: {e}. Another instance may be running.")
    })?;

    let root_key_source = if std::env::var("CRYPTAL_ROOT_KEY").is_ok() {
        state::RootKeySource::Env
    } else {
        state::RootKeySource::File(config_dir.join("root.key"))
    };
    let root_key = load_root_key(&config_dir)?;

    let norm = |d: Option<u32>| d.filter(|&n| n > 0);
    let norm_u64 = |d: Option<u64>| d.filter(|&n| n > 0);
    let rotation_policy = state::RotationPolicy {
        kms_rotate_days: norm(args.kms_rotate_days),
        root_remind_days: norm(args.root_remind_days),
        check_interval: std::time::Duration::from_secs(args.rotation_check_interval_secs.max(1)),
        lease_sweep_interval: norm_u64(args.lease_sweep_secs).map(std::time::Duration::from_secs),
    };

    let state = state::AppState::new(
        data_dir.join("cryptal.db"),
        root_key,
        root_key_source,
        rotation_policy,
    )?;

    let _scheduler = scheduler::spawn(state.clone(), shutdown_signal());

    // Build sub-routers. `public` has no auth middleware; `protected` has it
    // applied only on the TCP path. Each route module that needs explicit
    // capability annotations takes &state.cap_table.
    let public_router: Router<state::AppState> = Router::new()
        .route("/v1/health", get(health::get_health))
        .route("/v1/openapi.json", get(get_openapi));

    let protected_router: Router<state::AppState> = Router::new()
        .merge(projects::router())
        .merge(environments::router())
        .merge(folders::router())
        .merge(secrets::router())
        .merge(tags::router())
        .merge(imports::router())
        .merge(identity_kinds::router(&state.cap_table))
        .merge(identities::router(&state.cap_table))
        .merge(tokens::router(&state.cap_table))
        .merge(audit::router())
        .merge(members::router(&state.cap_table))
        .merge(events::router())
        .merge(admin::router())
        .merge(dynamic_secrets::router());

    // ---- UDS (unix only) ----
    #[cfg(unix)]
    let uds_handle = {
        let uds_app: Router = public_router
            .clone()
            .merge(protected_router.clone())
            .with_state(state.clone())
            .fallback(web::spa_fallback)
            .layer(axum::middleware::from_fn(web::security_headers));
        let unix_listener = listener::bind_unix(&socket_path)?;
        tracing::info!(socket=?socket_path, "cryptal-daemon UDS listener");
        tokio::spawn(async move {
            let _ = axum::serve(unix_listener, uds_app)
                .with_graceful_shutdown(shutdown_signal())
                .await;
        })
    };

    // ---- Named pipe (windows only) ----
    // The singleton guard is enforced by ServerOptions::first_pipe_instance(true)
    // inside serve_named_pipe: if another daemon already owns the pipe that call
    // returns ERROR_ACCESS_DENIED and we bail out here via `?`.
    #[cfg(windows)]
    let pipe_handle = {
        let pipe_app: Router = public_router
            .clone()
            .merge(protected_router.clone())
            .with_state(state.clone())
            .fallback(web::spa_fallback)
            .layer(axum::middleware::from_fn(web::security_headers));
        let pipe_name = listener::pipe_name(&socket_path);
        tracing::info!(pipe=%pipe_name, "cryptal-daemon named-pipe listener");
        // Eagerly bind (and singleton-check) before entering the background task.
        // We call serve_named_pipe synchronously for the first create() so any
        // ERROR_ACCESS_DENIED surfaces immediately and propagates through `?`.
        // The actual accept loop then runs on the spawned task.
        use tokio::net::windows::named_pipe::ServerOptions;
        // Bind now (first_pipe_instance guard fires here if another daemon runs).
        let first_server = ServerOptions::new()
            .first_pipe_instance(true)
            .create(&pipe_name)
            .map_err(|e| anyhow::anyhow!("cannot bind named pipe {pipe_name}: {e}"))?;
        let pipe_name_clone = pipe_name.clone();
        tokio::spawn(async move {
            if let Err(e) =
                listener::serve_named_pipe_from(first_server, &pipe_name_clone, pipe_app).await
            {
                tracing::error!("named pipe listener error: {e}");
            }
        })
    };

    // ---- TCP (optional) ----
    let tcp_handle = if let Some(tcp_addr_str) = args.listen_tcp {
        let addr = listener::parse_tcp_addr(&tcp_addr_str)?;
        if args.no_tls && !listener::is_loopback(&addr) {
            anyhow::bail!("--no-tls refused for non-loopback bind {tcp_addr_str}");
        }

        let protected_with_auth: Router<state::AppState> = protected_router.route_layer(
            axum::middleware::from_fn_with_state(state.clone(), auth::layer),
        );

        let tcp_app: Router = public_router
            .merge(protected_with_auth)
            .with_state(state.clone())
            .fallback(web::spa_fallback)
            .layer(axum::middleware::from_fn(web::security_headers));

        if args.no_tls {
            tracing::warn!("TCP listener plaintext (--no-tls), loopback only");
            let listener = tokio::net::TcpListener::bind(addr).await?;
            tracing::info!(addr=%addr, "cryptal-daemon TCP listener (plaintext)");
            Some(tokio::spawn(async move {
                let _ = axum::serve(
                    listener,
                    tcp_app.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .with_graceful_shutdown(shutdown_signal())
                .await;
            }))
        } else {
            let tls_material = match (args.tls_cert, args.tls_key) {
                (Some(c), Some(k)) => tls::load_user_supplied(&c, &k)?,
                (None, None) => {
                    let san = if listener::is_loopback(&addr) {
                        None
                    } else {
                        Some(addr.ip().to_string())
                    };
                    tls::load_or_generate_self_signed(&config_dir, san.as_deref())?
                }
                _ => unreachable!("validated above"),
            };
            tracing::info!(
                addr=%addr,
                fingerprint=%tls_material.fingerprint_hex(),
                "cryptal-daemon TCP listener (TLS)",
            );
            if let Some(cert_path) = &tls_material.cert_path {
                tracing::info!(
                    "trust this server with: --tls-server-cert {} (or pin fingerprint {})",
                    cert_path.display(),
                    tls_material.fingerprint_hex().replace(':', ""),
                );
            }
            let rustls_cfg = tls_material.rustls_config()?;
            let server_config =
                axum_server::tls_rustls::RustlsConfig::from_config(std::sync::Arc::new(rustls_cfg));
            Some(tokio::spawn(async move {
                let _ = axum_server::bind_rustls(addr, server_config)
                    .serve(tcp_app.into_make_service_with_connect_info::<SocketAddr>())
                    .await;
            }))
        }
    } else {
        None
    };

    #[cfg(unix)]
    uds_handle.await.ok();
    #[cfg(windows)]
    pipe_handle.await.ok();
    if let Some(h) = tcp_handle {
        h.await.ok();
    }
    Ok(())
}

/// Unix shutdown: SIGTERM or SIGINT.
#[cfg(unix)]
async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut sigterm = signal(SignalKind::terminate()).expect("install SIGTERM handler");
    let mut sigint = signal(SignalKind::interrupt()).expect("install SIGINT handler");
    tokio::select! {
        _ = sigterm.recv() => tracing::info!("SIGTERM received, shutting down"),
        _ = sigint.recv()  => tracing::info!("SIGINT received, shutting down"),
    }
}

/// Windows shutdown: Ctrl+C.
#[cfg(windows)]
async fn shutdown_signal() {
    tokio::signal::ctrl_c().await.ok();
    tracing::info!("Ctrl+C received, shutting down");
}
