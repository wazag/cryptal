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

    /// Manage projects.
    Projects {
        #[command(subcommand)]
        subcommand: ProjectsCmd,
    },

    /// Manage environments (alias: env).
    #[command(alias = "env")]
    Environments {
        #[command(subcommand)]
        subcommand: EnvironmentsCmd,
    },

    /// Manage secret folders.
    Folders {
        #[command(subcommand)]
        subcommand: FoldersCmd,
    },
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

// ---- Projects ----

#[derive(Subcommand)]
enum ProjectsCmd {
    /// List all projects.
    List,
    /// Create a new project.
    Create(ProjectsCreateArgs),
    /// Show a project.
    Get(ProjectsGetArgs),
    /// Update a project.
    Update(ProjectsUpdateArgs),
    /// Delete a project.
    Delete(ProjectsDeleteArgs),
}

#[derive(Parser)]
struct ProjectsCreateArgs {
    /// Project slug.
    slug: String,
    /// Display name.
    #[arg(long)]
    name: String,
}

#[derive(Parser)]
struct ProjectsGetArgs {
    /// Project slug.
    slug: String,
}

#[derive(Parser)]
struct ProjectsUpdateArgs {
    /// Project slug.
    slug: String,
    /// New display name.
    #[arg(long)]
    name: Option<String>,
}

#[derive(Parser)]
struct ProjectsDeleteArgs {
    /// Project slug.
    slug: String,
    /// Skip confirmation prompt.
    #[arg(long, short = 'y')]
    yes: bool,
}

// ---- Environments ----

#[derive(Subcommand)]
enum EnvironmentsCmd {
    /// List environments in the current project.
    List,
    /// Create a new environment.
    Create(EnvironmentsCreateArgs),
    /// Show an environment.
    Get(EnvironmentsGetArgs),
    /// Update an environment.
    Update(EnvironmentsUpdateArgs),
    /// Delete an environment.
    Delete(EnvironmentsDeleteArgs),
}

#[derive(Parser)]
struct EnvironmentsCreateArgs {
    /// Environment slug.
    slug: String,
    /// Display name.
    #[arg(long)]
    name: String,
    /// Sort position (lower = earlier).
    #[arg(long)]
    position: Option<i64>,
}

#[derive(Parser)]
struct EnvironmentsGetArgs {
    /// Environment slug.
    slug: String,
}

#[derive(Parser)]
struct EnvironmentsUpdateArgs {
    /// Environment slug.
    slug: String,
    /// New display name.
    #[arg(long)]
    name: Option<String>,
    /// New sort position.
    #[arg(long)]
    position: Option<i64>,
}

#[derive(Parser)]
struct EnvironmentsDeleteArgs {
    /// Environment slug.
    slug: String,
    /// Skip confirmation prompt.
    #[arg(long, short = 'y')]
    yes: bool,
}

// ---- Folders ----

#[derive(Subcommand)]
enum FoldersCmd {
    /// List folders at a path.
    List(FoldersListArgs),
    /// Create a new folder.
    Create(FoldersCreateArgs),
    /// Rename or reparent a folder.
    Update(FoldersUpdateArgs),
    /// Delete a folder.
    Delete(FoldersDeleteArgs),
}

#[derive(Parser)]
struct FoldersListArgs {
    /// Path to list under (overrides context path).
    #[arg(long)]
    path: Option<String>,
}

#[derive(Parser)]
struct FoldersCreateArgs {
    /// Parent folder path.
    #[arg(long)]
    parent: String,
    /// Folder name.
    #[arg(long)]
    name: String,
}

#[derive(Parser)]
struct FoldersUpdateArgs {
    /// Folder path to update.
    path: String,
    /// New name.
    #[arg(long)]
    name: Option<String>,
    /// New parent path.
    #[arg(long)]
    parent: Option<String>,
}

#[derive(Parser)]
struct FoldersDeleteArgs {
    /// Folder path to delete.
    path: String,
    /// Skip confirmation prompt.
    #[arg(long, short = 'y')]
    yes: bool,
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
        Command::Projects { .. }
        | Command::Environments { .. }
        | Command::Folders { .. }
        | Command::Login(_)
        | Command::Logout
        | Command::Init(_)
        | Command::Secrets { .. }
        | Command::Run(_)
        | Command::Export(_) => dispatch_owned(cli).await,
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

        Command::Projects { subcommand } => {
            dispatch_projects(subcommand, cli.json, cli.quiet).await
        }

        Command::Environments { subcommand } => {
            dispatch_environments(subcommand, cli.project.as_deref(), cli.json, cli.quiet).await
        }

        Command::Folders { subcommand } => {
            dispatch_folders(
                subcommand,
                cli.project.as_deref(),
                cli.env.as_deref(),
                cli.path.as_deref(),
                cli.json,
                cli.quiet,
            )
            .await
        }
    }
}

async fn dispatch_projects(cmd: ProjectsCmd, json: bool, quiet: bool) -> Result<(), CliError> {
    match cmd {
        ProjectsCmd::List => commands::projects::list(json).await,
        ProjectsCmd::Create(a) => commands::projects::create(&a.slug, &a.name, quiet).await,
        ProjectsCmd::Get(a) => commands::projects::get(&a.slug, json).await,
        ProjectsCmd::Update(a) => {
            commands::projects::update(&a.slug, a.name.as_deref(), quiet).await
        }
        ProjectsCmd::Delete(a) => commands::projects::delete(&a.slug, a.yes, quiet).await,
    }
}

async fn dispatch_environments(
    cmd: EnvironmentsCmd,
    project: Option<&str>,
    json: bool,
    quiet: bool,
) -> Result<(), CliError> {
    match cmd {
        EnvironmentsCmd::List => commands::environments::list(project, json).await,
        EnvironmentsCmd::Create(a) => {
            commands::environments::create(project, &a.slug, &a.name, a.position, quiet).await
        }
        EnvironmentsCmd::Get(a) => commands::environments::get(project, &a.slug, json).await,
        EnvironmentsCmd::Update(a) => {
            commands::environments::update(project, &a.slug, a.name.as_deref(), a.position, quiet)
                .await
        }
        EnvironmentsCmd::Delete(a) => {
            commands::environments::delete(project, &a.slug, a.yes, quiet).await
        }
    }
}

async fn dispatch_folders(
    cmd: FoldersCmd,
    project: Option<&str>,
    env: Option<&str>,
    path: Option<&str>,
    json: bool,
    quiet: bool,
) -> Result<(), CliError> {
    match cmd {
        FoldersCmd::List(a) => {
            commands::folders::list(project, env, path, a.path.as_deref(), json).await
        }
        FoldersCmd::Create(a) => {
            commands::folders::create(project, env, path, &a.parent, &a.name, quiet).await
        }
        FoldersCmd::Update(a) => {
            commands::folders::update(
                project,
                env,
                path,
                &a.path,
                a.name.as_deref(),
                a.parent.as_deref(),
                quiet,
            )
            .await
        }
        FoldersCmd::Delete(a) => {
            commands::folders::delete(project, env, path, &a.path, a.yes, quiet).await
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
