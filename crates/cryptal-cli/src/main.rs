//! `cryptal` — CLI entry point, clap command tree, and dispatch.

mod commands;
mod config;
mod connect;
mod context;
mod output;

use clap::{Parser, Subcommand};
use commands::export::ExportFormat;
use output::CliError;
use std::path::PathBuf;

// ---------------------------------------------------------------------------
// Clap definitions
// ---------------------------------------------------------------------------

#[derive(Parser)]
#[allow(clippy::struct_excessive_bools)]
#[command(
    name = "cryptal",
    version,
    about = "Cryptal secret manager CLI",
    long_about = "Manage secrets with the Cryptal daemon. Local-first over a Unix \
                  domain socket; remote via `cryptal login`."
)]
pub(crate) struct Cli {
    // ---- connection flags (global) ----
    /// Project slug.
    #[arg(short = 'p', long, env = "CRYPTAL_PROJECT", global = true)]
    pub(crate) project: Option<String>,

    /// Environment slug.
    #[arg(short = 'e', long, env = "CRYPTAL_ENV", global = true)]
    pub(crate) env: Option<String>,

    /// Secret path prefix (default `/`).
    #[arg(long, env = "CRYPTAL_PATH", global = true)]
    pub(crate) path: Option<String>,

    /// Unix domain socket path (local connection).
    #[arg(long, env = "CRYPTAL_SOCKET", global = true)]
    pub(crate) socket: Option<String>,

    /// Remote daemon URL (e.g. `https://host:8443`).
    #[arg(long, env = "CRYPTAL_URL", global = true)]
    pub(crate) url: Option<String>,

    /// Bearer token for the remote daemon.
    #[arg(long, env = "CRYPTAL_TOKEN", global = true)]
    pub(crate) token: Option<String>,

    /// Trust the given CA/server certificate file (PEM) for TLS.
    #[arg(long, env = "CRYPTAL_TRUST_CERT", global = true, value_name = "PATH")]
    pub(crate) trust_cert: Option<PathBuf>,

    /// Trust a server certificate by its SHA-256 fingerprint (64 hex chars).
    #[arg(
        long,
        env = "CRYPTAL_TRUST_FINGERPRINT",
        global = true,
        value_name = "HEX"
    )]
    pub(crate) trust_fingerprint: Option<String>,

    /// Trust the OS certificate store for TLS verification.
    #[arg(long, env = "CRYPTAL_TRUST_SYSTEM", global = true)]
    pub(crate) trust_system: bool,

    /// Output results as JSON.
    #[arg(long, global = true)]
    pub(crate) json: bool,

    /// Suppress non-essential output.
    #[arg(short = 'q', long, global = true)]
    pub(crate) quiet: bool,

    #[command(subcommand)]
    pub(crate) command: Command,
}

// ---------------------------------------------------------------------------
// Subcommands
// ---------------------------------------------------------------------------

#[derive(Subcommand)]
enum Command {
    /// Show connection target, auth status, and resolved context.
    Status,

    /// Authenticate to a remote daemon and save credentials to cli.toml.
    Login(LoginArgs),

    /// Remove saved remote credentials from cli.toml.
    Logout,

    /// Write a `.cryptal` context file in the current directory.
    Init(InitArgs),

    /// Read and write secrets.
    Secrets {
        #[command(subcommand)]
        subcommand: SecretsCmd,
    },

    /// Fetch secrets and exec a command with them injected as env vars.
    Run(RunArgs),

    /// Print secrets in a scriptable format (dotenv / json / shell).
    Export(ExportArgs),
}

// ---- Login ----

#[derive(Parser)]
struct LoginArgs {
    /// Remote daemon URL.
    #[arg(long)]
    url: String,

    /// Bearer token.
    #[arg(long)]
    token: String,

    /// Trust a CA/server certificate file (PEM).
    #[arg(long, value_name = "PATH")]
    trust_cert: Option<PathBuf>,

    /// Trust by SHA-256 fingerprint (64 hex chars).
    #[arg(long, value_name = "HEX")]
    trust_fingerprint: Option<String>,

    /// Trust the OS certificate store.
    #[arg(long)]
    trust_system: bool,
}

// ---- Init ----

#[derive(Parser)]
struct InitArgs {
    /// Project slug.
    #[arg(long, short = 'p')]
    project: String,

    /// Environment slug.
    #[arg(long, short = 'e')]
    env: String,

    /// Secret path prefix (default `/`).
    #[arg(long, default_value = "/")]
    path: String,

    /// Overwrite an existing `.cryptal` file without prompting.
    #[arg(long)]
    force: bool,
}

// ---- Secrets ----

#[derive(Subcommand)]
enum SecretsCmd {
    /// List secrets at the resolved path.
    List(SecretsListArgs),

    /// Print a secret's value.
    Get(SecretsGetArgs),

    /// Create or update a secret.
    Set(SecretsSetArgs),

    /// Delete a secret.
    Delete(SecretsDeleteArgs),
}

#[derive(Parser)]
struct SecretsListArgs {
    /// Include secrets in sub-folders.
    #[arg(long)]
    recursive: bool,

    /// Print secret values (hidden by default).
    #[arg(long)]
    reveal: bool,

    /// Filter by tag slugs (comma-separated).
    #[arg(long, value_delimiter = ',')]
    tags: Vec<String>,

    /// Use the import-resolved view.
    #[arg(long)]
    imports: bool,
}

#[derive(Parser)]
struct SecretsGetArgs {
    /// Secret name.
    name: String,

    /// Use the import-resolved view.
    #[arg(long)]
    imports: bool,
}

#[derive(Parser)]
struct SecretsSetArgs {
    /// Secret name.
    name: String,

    /// Secret value (omit to use `--stdin`).
    value: Option<String>,

    /// Read the value from stdin.
    #[arg(long)]
    stdin: bool,

    /// Optional comment / description.
    #[arg(long)]
    comment: Option<String>,
}

#[derive(Parser)]
struct SecretsDeleteArgs {
    /// Secret name.
    name: String,

    /// Skip confirmation prompt.
    #[arg(long, short = 'y')]
    yes: bool,
}

// ---- Run ----

#[derive(Parser)]
struct RunArgs {
    /// Include secrets from sub-folders.
    #[arg(long)]
    recursive: bool,

    /// Use the import-resolved view.
    #[arg(long)]
    imports: bool,

    /// Command and arguments to execute.
    #[arg(last = true, required = true)]
    cmd: Vec<String>,
}

// ---- Export ----

#[derive(Parser)]
struct ExportArgs {
    /// Include secrets from sub-folders.
    #[arg(long)]
    recursive: bool,

    /// Use the import-resolved view.
    #[arg(long)]
    imports: bool,

    /// Output format.
    #[arg(long, default_value = "dotenv", value_enum)]
    format: ExportFormat,
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    let result = dispatch(cli).await;

    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(e.exit_code());
    }
}

async fn dispatch(cli: Cli) -> Result<(), CliError> {
    match &cli.command {
        Command::Status => commands::status::run(&cli).await,
        _ => dispatch_owned(cli).await,
    }
}

async fn dispatch_owned(cli: Cli) -> Result<(), CliError> {
    match cli.command {
        Command::Status => unreachable!("status handled in dispatch"),

        Command::Login(args) => {
            commands::auth::login(
                &args.url,
                &args.token,
                args.trust_cert.as_ref().and_then(|p| p.to_str()),
                args.trust_fingerprint.as_deref(),
                args.trust_system,
                cli.quiet,
            )
            .await
        }

        Command::Logout => commands::auth::logout(cli.quiet).await,

        Command::Init(args) => {
            commands::init::run(&args.project, &args.env, &args.path, args.force).await
        }

        Command::Secrets { subcommand } => {
            dispatch_secrets(
                subcommand,
                cli.project.as_deref(),
                cli.env.as_deref(),
                cli.path.as_deref(),
                cli.json,
                cli.quiet,
            )
            .await
        }

        Command::Run(args) => {
            commands::run::run(
                cli.project.as_deref().unwrap_or(""),
                cli.env.as_deref().unwrap_or(""),
                cli.path.as_deref().unwrap_or("/"),
                args.recursive,
                args.imports,
                &args.cmd,
            )
            .await
        }

        Command::Export(args) => {
            commands::export::run(
                cli.project.as_deref().unwrap_or(""),
                cli.env.as_deref().unwrap_or(""),
                cli.path.as_deref().unwrap_or("/"),
                args.recursive,
                args.imports,
                args.format,
            )
            .await
        }
    }
}

async fn dispatch_secrets(
    cmd: SecretsCmd,
    project: Option<&str>,
    env: Option<&str>,
    path: Option<&str>,
    json: bool,
    quiet: bool,
) -> Result<(), CliError> {
    match cmd {
        SecretsCmd::List(args) => {
            commands::secrets::list(
                project,
                env,
                path,
                args.recursive,
                args.reveal,
                &args.tags,
                args.imports,
                json,
            )
            .await
        }
        SecretsCmd::Get(args) => {
            commands::secrets::get(project, env, path, &args.name, args.imports, json).await
        }
        SecretsCmd::Set(args) => {
            commands::secrets::set(
                project,
                env,
                path,
                &args.name,
                args.value.as_deref(),
                args.stdin,
                args.comment.as_deref(),
                quiet,
            )
            .await
        }
        SecretsCmd::Delete(args) => {
            commands::secrets::delete(project, env, path, &args.name, args.yes, quiet).await
        }
    }
}
