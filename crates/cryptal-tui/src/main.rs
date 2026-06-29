//! `cryptal-tui` — interactive terminal UI for the Cryptal secrets manager.

mod model;
mod runtime;
mod style;
mod update;
mod view;

use std::path::PathBuf;

use clap::Parser;
use cryptal_connect::{build_client, load, resolve_target};

use crate::model::App;

// ---------------------------------------------------------------------------
// Clap args  — mirrors the global flags from `cryptal-cli`
// ---------------------------------------------------------------------------

/// Interactive terminal UI for the Cryptal secrets manager.
#[derive(Parser)]
#[command(name = "cryptal-tui", version, about)]
#[allow(clippy::struct_excessive_bools)]
struct Args {
    /// Project slug (sets the initial context).
    #[arg(short = 'p', long, env = "CRYPTAL_PROJECT")]
    project: Option<String>,

    /// Environment slug (sets the initial context).
    #[arg(short = 'e', long, env = "CRYPTAL_ENV")]
    env: Option<String>,

    /// Secret path prefix (default `/`).
    #[arg(long, env = "CRYPTAL_PATH")]
    path: Option<String>,

    /// Unix domain socket path (local connection).
    #[arg(long, env = "CRYPTAL_SOCKET")]
    socket: Option<String>,

    /// Remote daemon URL (e.g. `https://host:8443`).
    #[arg(long, env = "CRYPTAL_URL")]
    url: Option<String>,

    /// Bearer token for the remote daemon.
    #[arg(long, env = "CRYPTAL_TOKEN")]
    token: Option<String>,

    /// Trust the given CA/server certificate file (PEM) for TLS.
    #[arg(long, env = "CRYPTAL_TRUST_CERT", value_name = "PATH")]
    trust_cert: Option<PathBuf>,

    /// Trust a server certificate by its SHA-256 fingerprint (64 hex chars).
    #[arg(long, env = "CRYPTAL_TRUST_FINGERPRINT", value_name = "HEX")]
    trust_fingerprint: Option<String>,

    /// Trust the OS certificate store for TLS verification.
    #[arg(long, env = "CRYPTAL_TRUST_SYSTEM")]
    trust_system: bool,
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        // Ensure terminal is restored before printing the error (the runtime
        // guard handles most cases, but be safe here too).
        ratatui::restore();
        eprintln!("cryptal-tui: {e}");
        std::process::exit(1);
    }
}

async fn run() -> anyhow::Result<()> {
    let args = Args::parse();

    // Load the saved cli.toml config (non-fatal: missing file → empty config).
    let config = load().unwrap_or_default();

    // Resolve connection target (mirrors CLI precedence).
    let target = resolve_target(
        args.socket.as_deref(),
        args.url.as_deref(),
        args.token.as_deref(),
        args.trust_cert.as_ref().and_then(|p| p.to_str()),
        args.trust_fingerprint.as_deref(),
        args.trust_system,
        |k| std::env::var(k).ok(),
        &config,
    )
    .map_err(|e| anyhow::anyhow!("connection: {e}"))?;

    // Build the client (auto-spawns the local daemon if needed).
    let client = build_client(&target)
        .await
        .map_err(|e| anyhow::anyhow!("client: {e}"))?;

    // Seed initial context from flags / env (optional — TUI can start at the
    // Projects screen even without a context set).
    let app = App::new().with_context(args.project, args.env, args.path);

    runtime::run(client, app).await
}
