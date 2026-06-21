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

    /// Manage secret tags.
    Tags {
        #[command(subcommand)]
        subcommand: TagsCmd,
    },

    /// Manage folder imports (at the context path).
    Imports {
        #[command(subcommand)]
        subcommand: ImportsCmd,
    },

    /// Manage identities.
    Identities {
        #[command(subcommand)]
        subcommand: IdentitiesCmd,
    },

    /// Manage identity kinds.
    #[command(name = "identity-kinds")]
    IdentityKinds {
        #[command(subcommand)]
        subcommand: IdentityKindsCmd,
    },

    /// Manage access tokens.
    Tokens {
        #[command(subcommand)]
        subcommand: TokensCmd,
    },

    /// Rotate encryption keys (owner only).
    Admin {
        #[command(subcommand)]
        subcommand: AdminCmd,
    },

    /// Query the audit log.
    Audit {
        #[command(subcommand)]
        subcommand: AuditCmd,
    },

    /// Manage RBAC role assignments.
    #[command(name = "members")]
    Members {
        #[command(subcommand)]
        subcommand: MembersCmd,
    },

    /// Manage dynamic-secret providers and leases.
    #[command(name = "dynamic-secrets")]
    DynamicSecrets {
        #[command(subcommand)]
        subcommand: DynamicSecretsCmd,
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

    /// Apply personal-shadow resolution (personal overrides shadow shared secrets).
    #[arg(long)]
    resolve: bool,

    /// Expand `${...}` secret references in the returned value.
    #[arg(long)]
    expand: bool,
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

    /// Expand `${...}` secret references in injected values.
    #[arg(long)]
    expand: bool,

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

    /// Expand `${...}` secret references in exported values.
    #[arg(long)]
    expand: bool,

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
    name: String,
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

// ---- Tags ----

#[derive(Subcommand)]
enum TagsCmd {
    /// List tags in the current project.
    List,
    /// Create a new tag.
    Create(TagsCreateArgs),
    /// Show a tag.
    Get(TagsGetArgs),
    /// Update a tag.
    Update(TagsUpdateArgs),
    /// Delete a tag.
    Delete(TagsDeleteArgs),
    /// Attach a tag to a secret.
    Attach(TagsAttachArgs),
    /// Detach a tag from a secret.
    Detach(TagsDetachArgs),
}

#[derive(Parser)]
struct TagsCreateArgs {
    /// Tag slug.
    slug: String,
    /// Optional color (e.g. `#ff0000`).
    #[arg(long)]
    color: Option<String>,
}

#[derive(Parser)]
struct TagsGetArgs {
    /// Tag slug.
    slug: String,
}

#[derive(Parser)]
struct TagsUpdateArgs {
    /// Current tag slug.
    slug: String,
    /// New tag slug.
    #[arg(long = "slug")]
    new_slug: Option<String>,
    /// New color.
    #[arg(long)]
    color: Option<String>,
}

#[derive(Parser)]
struct TagsDeleteArgs {
    /// Tag slug.
    slug: String,
    /// Skip confirmation prompt.
    #[arg(long, short = 'y')]
    yes: bool,
}

#[derive(Parser)]
struct TagsAttachArgs {
    /// Secret name.
    name: String,
    /// Tag slug to attach.
    #[arg(long)]
    tag: String,
    /// Secret path (overrides context path).
    #[arg(long)]
    path: Option<String>,
}

#[derive(Parser)]
struct TagsDetachArgs {
    /// Secret name.
    name: String,
    /// Tag slug to detach.
    #[arg(long)]
    tag: String,
    /// Secret path (overrides context path).
    #[arg(long)]
    path: Option<String>,
}

// ---- Imports ----

#[derive(Subcommand)]
enum ImportsCmd {
    /// List folder imports at the context path.
    List,
    /// Create a folder import.
    Create(ImportsCreateArgs),
    /// Update a folder import.
    Update(ImportsUpdateArgs),
    /// Delete a folder import.
    Delete(ImportsDeleteArgs),
}

#[derive(Parser)]
struct ImportsCreateArgs {
    /// Source environment slug.
    #[arg(long)]
    source_env: String,
    /// Source folder path.
    #[arg(long)]
    source_path: String,
    /// Include sub-folders recursively.
    #[arg(long)]
    recursive: bool,
    /// Sort position (lower = earlier).
    #[arg(long)]
    position: Option<i64>,
}

#[derive(Parser)]
struct ImportsUpdateArgs {
    /// Import ID.
    id: String,
    /// New source environment slug.
    #[arg(long)]
    source_env: Option<String>,
    /// New source folder path.
    #[arg(long)]
    source_path: Option<String>,
    /// Set recursive (true/false).
    #[arg(long)]
    recursive: Option<bool>,
    /// New sort position.
    #[arg(long)]
    position: Option<i64>,
}

#[derive(Parser)]
struct ImportsDeleteArgs {
    /// Import ID.
    id: String,
    /// Skip confirmation prompt.
    #[arg(long, short = 'y')]
    yes: bool,
}

// ---- Identities ----

#[derive(Subcommand)]
enum IdentitiesCmd {
    /// List all identities.
    List,
    /// Create a new identity.
    Create(IdentitiesCreateArgs),
    /// Show an identity.
    Get(IdentitiesGetArgs),
    /// Update an identity.
    Update(IdentitiesUpdateArgs),
    /// Delete an identity.
    Delete(IdentitiesDeleteArgs),
}

#[derive(Parser)]
struct IdentitiesCreateArgs {
    /// Display name.
    #[arg(long)]
    name: String,
    /// Identity kind slug.
    #[arg(long)]
    kind: String,
}

#[derive(Parser)]
struct IdentitiesGetArgs {
    /// Identity ID.
    id: String,
}

#[derive(Parser)]
struct IdentitiesUpdateArgs {
    /// Identity ID.
    id: String,
    /// New display name.
    #[arg(long)]
    name: Option<String>,
    /// New identity kind slug.
    #[arg(long)]
    kind: Option<String>,
}

#[derive(Parser)]
struct IdentitiesDeleteArgs {
    /// Identity ID.
    id: String,
    /// Skip confirmation prompt.
    #[arg(long, short = 'y')]
    yes: bool,
}

// ---- Identity kinds ----

#[derive(Subcommand)]
enum IdentityKindsCmd {
    /// List all identity kinds.
    List,
    /// Create a new identity kind.
    Create(IdentityKindsCreateArgs),
    /// Delete an identity kind.
    Delete(IdentityKindsDeleteArgs),
}

#[derive(Parser)]
struct IdentityKindsCreateArgs {
    /// Kind slug.
    slug: String,
    /// Optional description.
    #[arg(long)]
    description: Option<String>,
}

#[derive(Parser)]
struct IdentityKindsDeleteArgs {
    /// Kind slug.
    slug: String,
    /// Skip confirmation prompt.
    #[arg(long, short = 'y')]
    yes: bool,
}

// ---- Tokens ----

#[derive(Subcommand)]
enum TokensCmd {
    /// List access tokens for an identity.
    List(TokensListArgs),
    /// Mint a new access token.
    Mint(TokensMintArgs),
    /// Revoke an access token.
    Revoke(TokensRevokeArgs),
}

#[derive(Parser)]
struct TokensListArgs {
    /// Identity ID whose tokens to list.
    #[arg(long)]
    identity: String,
}

#[derive(Parser)]
struct TokensMintArgs {
    /// Identity ID to mint for.
    #[arg(long)]
    identity: String,
    /// Comma-separated capability scopes (e.g. `secrets:*:read,projects:*:read`).
    #[arg(long, value_delimiter = ',', required = true)]
    scope: Vec<String>,
    /// Token lifetime (e.g. `30d`, `12h`, `90m`, `3600s`). Omit for no expiry.
    #[arg(long)]
    expires_in: Option<String>,
}

#[derive(Parser)]
struct TokensRevokeArgs {
    /// Token ID to revoke.
    token_id: String,
    /// Skip confirmation prompt.
    #[arg(long, short = 'y')]
    yes: bool,
}

// ---- Admin ----

#[derive(Subcommand)]
enum AdminCmd {
    /// Rotate the KMS key (re-wraps all project DEKs under a fresh KMS key).
    #[command(name = "rotate-kms-key")]
    RotateKmsKey(AdminRotateKmsKeyArgs),
    /// Rotate the root key.
    #[command(name = "rotate-root-key")]
    RotateRootKey(AdminRotateRootKeyArgs),
    /// Show rotation status for KMS and root keys.
    #[command(name = "rotation-status")]
    RotationStatus,
}

#[derive(Parser)]
struct AdminRotateKmsKeyArgs {
    /// Skip confirmation prompt.
    #[arg(long, short = 'y')]
    yes: bool,
}

#[derive(Parser)]
struct AdminRotateRootKeyArgs {
    /// New root key in base64 (omit to generate a random one).
    #[arg(long)]
    new_key: Option<String>,
    /// Skip confirmation prompt.
    #[arg(long, short = 'y')]
    yes: bool,
}

// ---- Audit ----

#[derive(Subcommand)]
enum AuditCmd {
    /// List audit events.
    List(AuditListArgs),
}

#[derive(Parser)]
struct AuditListArgs {
    /// Filter by actor identity ID.
    #[arg(long)]
    actor: Option<String>,
    /// Filter by action (e.g. `secret:put`).
    #[arg(long)]
    action: Option<String>,
    /// Events since this unix timestamp.
    #[arg(long)]
    since: Option<i64>,
    /// Events until this unix timestamp.
    #[arg(long)]
    until: Option<i64>,
    /// Maximum number of events to return.
    #[arg(long)]
    limit: Option<i64>,
    /// Offset for pagination.
    #[arg(long)]
    offset: Option<i64>,
}

// ---- Members ----

#[derive(Subcommand)]
enum MembersCmd {
    /// Assign a role to an identity.
    Assign(MembersAssignArgs),
    /// List role assignments.
    List(MembersListArgs),
    /// Remove role assignment(s) from an identity.
    Remove(MembersRemoveArgs),
}

#[derive(Parser)]
struct MembersAssignArgs {
    /// Identity ID.
    #[arg(long)]
    identity: String,
    /// Role to assign (owner|admin|member|viewer).
    #[arg(long)]
    role: String,
    /// Project slug (omit for instance scope).
    #[arg(long)]
    project: Option<String>,
}

#[derive(Parser)]
struct MembersListArgs {
    /// Project slug (omit for instance scope).
    #[arg(long)]
    project: Option<String>,
}

#[derive(Parser)]
struct MembersRemoveArgs {
    /// Identity ID.
    #[arg(long)]
    identity: String,
    /// Specific role to remove (omit to remove all roles in scope).
    #[arg(long)]
    role: Option<String>,
    /// Project slug (omit for instance scope).
    #[arg(long)]
    project: Option<String>,
    /// Skip confirmation prompt.
    #[arg(long, short = 'y')]
    yes: bool,
}

// ---- Dynamic secrets ----

#[derive(Subcommand)]
enum DynamicSecretsCmd {
    /// Manage dynamic-secret provider configurations.
    Provider {
        #[command(subcommand)]
        subcommand: ProviderCmd,
    },

    /// Issue credentials from a dynamic-secret provider.
    Creds(DynamicCredsArgs),

    /// Manage issued credential leases.
    Leases {
        #[command(subcommand)]
        subcommand: LeasesCmd,
    },
}

#[derive(Subcommand)]
enum ProviderCmd {
    /// Create or update a dynamic-secret provider.
    Set(ProviderSetArgs),
    /// List providers for the current project.
    List,
    /// Delete a provider.
    Delete(ProviderDeleteArgs),
}

#[derive(Parser)]
struct ProviderSetArgs {
    /// Provider name.
    name: String,
    /// Provider kind (currently only `postgres`).
    #[arg(long, default_value = "postgres")]
    kind: String,
    /// Admin DSN (e.g. `postgres://admin:pw@host/db`). NEVER logged or stored in plaintext.
    #[arg(long)]
    dsn: String,
    /// Default credential TTL in seconds.
    #[arg(long)]
    ttl: i64,
    /// Path to a SQL template file for credential creation.
    #[arg(long, value_name = "FILE")]
    creation_sql: Option<String>,
    /// Path to a SQL template file for credential revocation.
    #[arg(long, value_name = "FILE")]
    revocation_sql: Option<String>,
}

#[derive(Parser)]
struct ProviderDeleteArgs {
    /// Provider name.
    name: String,
    /// Skip confirmation prompt.
    #[arg(long, short = 'y')]
    yes: bool,
}

#[derive(Parser)]
struct DynamicCredsArgs {
    /// Provider name to issue credentials from.
    provider: String,
    /// Credential TTL in seconds (overrides provider default).
    #[arg(long)]
    ttl: Option<i64>,
}

#[derive(Subcommand)]
enum LeasesCmd {
    /// List leases for the current project.
    List(LeasesListArgs),
    /// Revoke a lease.
    Revoke(LeasesRevokeArgs),
}

#[derive(Parser)]
struct LeasesListArgs {
    /// Include revoked leases.
    #[arg(long)]
    all: bool,
}

#[derive(Parser)]
struct LeasesRevokeArgs {
    /// Lease ID to revoke.
    id: String,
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
        | Command::Tags { .. }
        | Command::Imports { .. }
        | Command::Identities { .. }
        | Command::IdentityKinds { .. }
        | Command::Tokens { .. }
        | Command::Admin { .. }
        | Command::Audit { .. }
        | Command::Members { .. }
        | Command::DynamicSecrets { .. }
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
                args.expand,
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
                args.expand,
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

        Command::Tags { subcommand } => {
            dispatch_tags(
                subcommand,
                cli.project.as_deref(),
                cli.env.as_deref(),
                cli.path.as_deref(),
                cli.json,
                cli.quiet,
            )
            .await
        }

        Command::Imports { subcommand } => {
            dispatch_imports(
                subcommand,
                cli.project.as_deref(),
                cli.env.as_deref(),
                cli.path.as_deref(),
                cli.json,
                cli.quiet,
            )
            .await
        }

        Command::Identities { subcommand } => {
            dispatch_identities(subcommand, cli.json, cli.quiet).await
        }

        Command::IdentityKinds { subcommand } => {
            dispatch_identity_kinds(subcommand, cli.json, cli.quiet).await
        }

        Command::Tokens { subcommand } => dispatch_tokens(subcommand, cli.json, cli.quiet).await,

        Command::Audit { subcommand } => {
            dispatch_audit(subcommand, cli.project.as_deref(), cli.json).await
        }

        Command::Members { subcommand } => dispatch_members(subcommand, cli.json, cli.quiet).await,

        Command::Admin { subcommand } => dispatch_admin(subcommand, cli.json, cli.quiet).await,

        Command::DynamicSecrets { subcommand } => {
            dispatch_dynamic_secrets(subcommand, cli.project.as_deref(), cli.json, cli.quiet).await
        }
    }
}

async fn dispatch_projects(cmd: ProjectsCmd, json: bool, quiet: bool) -> Result<(), CliError> {
    match cmd {
        ProjectsCmd::List => commands::projects::list(json).await,
        ProjectsCmd::Create(a) => commands::projects::create(&a.slug, &a.name, quiet).await,
        ProjectsCmd::Get(a) => commands::projects::get(&a.slug, json).await,
        ProjectsCmd::Update(a) => commands::projects::update(&a.slug, &a.name, quiet).await,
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
            commands::secrets::get(
                project,
                env,
                path,
                &args.name,
                args.imports,
                args.resolve,
                args.expand,
                json,
            )
            .await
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

async fn dispatch_tags(
    cmd: TagsCmd,
    project: Option<&str>,
    env: Option<&str>,
    path: Option<&str>,
    json: bool,
    quiet: bool,
) -> Result<(), CliError> {
    match cmd {
        TagsCmd::List => commands::tags::list(project, json).await,
        TagsCmd::Create(a) => {
            commands::tags::create(project, &a.slug, a.color.as_deref(), quiet).await
        }
        TagsCmd::Get(a) => commands::tags::get(project, &a.slug, json).await,
        TagsCmd::Update(a) => {
            commands::tags::update(
                project,
                &a.slug,
                a.new_slug.as_deref(),
                a.color.as_deref(),
                quiet,
            )
            .await
        }
        TagsCmd::Delete(a) => commands::tags::delete(project, &a.slug, a.yes, quiet).await,
        TagsCmd::Attach(a) => {
            commands::tags::attach(
                project,
                env,
                a.path.as_deref().or(path),
                &a.name,
                &a.tag,
                quiet,
            )
            .await
        }
        TagsCmd::Detach(a) => {
            commands::tags::detach(
                project,
                env,
                a.path.as_deref().or(path),
                &a.name,
                &a.tag,
                quiet,
            )
            .await
        }
    }
}

async fn dispatch_imports(
    cmd: ImportsCmd,
    project: Option<&str>,
    env: Option<&str>,
    path: Option<&str>,
    json: bool,
    quiet: bool,
) -> Result<(), CliError> {
    match cmd {
        ImportsCmd::List => commands::imports::list(project, env, path, json).await,
        ImportsCmd::Create(a) => {
            commands::imports::create(
                project,
                env,
                path,
                &a.source_env,
                &a.source_path,
                a.recursive,
                a.position,
                quiet,
            )
            .await
        }
        ImportsCmd::Update(a) => {
            commands::imports::update(
                project,
                env,
                path,
                &a.id,
                a.source_env.as_deref(),
                a.source_path.as_deref(),
                a.recursive,
                a.position,
                quiet,
            )
            .await
        }
        ImportsCmd::Delete(a) => {
            commands::imports::delete(project, env, path, &a.id, a.yes, quiet).await
        }
    }
}

async fn dispatch_identities(cmd: IdentitiesCmd, json: bool, quiet: bool) -> Result<(), CliError> {
    match cmd {
        IdentitiesCmd::List => commands::identities::list(json).await,
        IdentitiesCmd::Create(a) => commands::identities::create(&a.name, &a.kind, quiet).await,
        IdentitiesCmd::Get(a) => commands::identities::get(&a.id, json).await,
        IdentitiesCmd::Update(a) => {
            commands::identities::update(&a.id, a.name.as_deref(), a.kind.as_deref(), quiet).await
        }
        IdentitiesCmd::Delete(a) => commands::identities::delete(&a.id, a.yes, quiet).await,
    }
}

async fn dispatch_identity_kinds(
    cmd: IdentityKindsCmd,
    json: bool,
    quiet: bool,
) -> Result<(), CliError> {
    match cmd {
        IdentityKindsCmd::List => commands::identity_kinds::list(json).await,
        IdentityKindsCmd::Create(a) => {
            commands::identity_kinds::create(&a.slug, a.description.as_deref(), quiet).await
        }
        IdentityKindsCmd::Delete(a) => {
            commands::identity_kinds::delete(&a.slug, a.yes, quiet).await
        }
    }
}

async fn dispatch_tokens(cmd: TokensCmd, json: bool, quiet: bool) -> Result<(), CliError> {
    match cmd {
        TokensCmd::List(a) => commands::tokens::list(&a.identity, json).await,
        TokensCmd::Mint(a) => {
            commands::tokens::mint(&a.identity, &a.scope, a.expires_in.as_deref(), quiet).await
        }
        TokensCmd::Revoke(a) => commands::tokens::revoke(&a.token_id, a.yes, quiet).await,
    }
}

async fn dispatch_audit(cmd: AuditCmd, project: Option<&str>, json: bool) -> Result<(), CliError> {
    match cmd {
        AuditCmd::List(a) => {
            commands::audit::list(
                project,
                a.actor.as_deref(),
                a.action.as_deref(),
                a.since,
                a.until,
                a.limit,
                a.offset,
                json,
            )
            .await
        }
    }
}

async fn dispatch_members(cmd: MembersCmd, json: bool, quiet: bool) -> Result<(), CliError> {
    match cmd {
        MembersCmd::Assign(a) => {
            commands::members::assign(&a.identity, &a.role, a.project.as_deref(), quiet).await
        }
        MembersCmd::List(a) => commands::members::list(a.project.as_deref(), json).await,
        MembersCmd::Remove(a) => {
            commands::members::remove(
                &a.identity,
                a.role.as_deref(),
                a.project.as_deref(),
                a.yes,
                quiet,
            )
            .await
        }
    }
}

async fn dispatch_admin(cmd: AdminCmd, json: bool, quiet: bool) -> Result<(), CliError> {
    match cmd {
        AdminCmd::RotateKmsKey(a) => commands::admin::rotate_kms_key(a.yes, json, quiet).await,
        AdminCmd::RotateRootKey(a) => {
            commands::admin::rotate_root_key(a.new_key.as_deref(), a.yes, json, quiet).await
        }
        AdminCmd::RotationStatus => commands::admin::rotation_status(json, quiet).await,
    }
}

async fn dispatch_dynamic_secrets(
    cmd: DynamicSecretsCmd,
    project: Option<&str>,
    json: bool,
    quiet: bool,
) -> Result<(), CliError> {
    match cmd {
        DynamicSecretsCmd::Provider { subcommand } => match subcommand {
            ProviderCmd::Set(a) => {
                commands::dynamic_secrets::provider_set(
                    project,
                    &a.name,
                    &a.kind,
                    &a.dsn,
                    a.ttl,
                    a.creation_sql.as_deref(),
                    a.revocation_sql.as_deref(),
                    quiet,
                )
                .await
            }
            ProviderCmd::List => commands::dynamic_secrets::provider_list(project, json).await,
            ProviderCmd::Delete(a) => {
                commands::dynamic_secrets::provider_delete(project, &a.name, a.yes, quiet).await
            }
        },
        DynamicSecretsCmd::Creds(a) => {
            commands::dynamic_secrets::creds(project, &a.provider, a.ttl, json).await
        }
        DynamicSecretsCmd::Leases { subcommand } => match subcommand {
            LeasesCmd::List(a) => {
                commands::dynamic_secrets::leases_list(project, a.all, json).await
            }
            LeasesCmd::Revoke(a) => {
                commands::dynamic_secrets::leases_revoke(project, &a.id, a.yes, quiet).await
            }
        },
    }
}
