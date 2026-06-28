//! Pure application state — no I/O, fully unit-testable.

use cryptal_proto::{
    AccessTokenMetaDto, AuditEventDto, EnvironmentDto, FolderDto, IdentityDto, LeaseView,
    ProjectDto, ProviderConfigView, RoleAssignmentDto, RotationStatusResponse, SecretDto,
    SecretVersionMetaDto, ServerEvent,
};

// ---------------------------------------------------------------------------
// Browser list item
// ---------------------------------------------------------------------------

/// A single entry in the Browser screen: either a subfolder or a secret.
#[derive(Debug, Clone)]
pub enum BrowserItem {
    Folder(FolderDto),
    Secret(SecretDto),
}

// ---------------------------------------------------------------------------
// Screen
// ---------------------------------------------------------------------------

/// Which top-level screen is currently active.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Screen {
    /// List of all projects.
    Projects,
    /// List of environments for the selected project.
    Environments,
    /// Folder + secret browser at the current path.
    Browser,
    /// Version history and metadata for a single secret.
    SecretDetail,
    /// Audit event log.
    Audit,
    /// Admin hub menu — entry point for admin sub-screens.
    Admin,
    /// Role-assignment / member listing.
    Members,
    /// Identity listing.
    Identities,
    /// Key-rotation status (KMS + root).
    Rotation,
    /// Access tokens for a selected identity.
    Tokens,
    /// Dynamic-secret providers + leases (per-project).
    DynamicSecrets,
}

// ---------------------------------------------------------------------------
// Admin hub
// ---------------------------------------------------------------------------

/// Admin hub menu entries, in display order.
pub const ADMIN_MENU: &[&str] = &["Members", "Identities", "Rotation", "Dynamic Secrets"];

// ---------------------------------------------------------------------------
// Dynamic Secrets focus
// ---------------------------------------------------------------------------

/// Which of the two stacked tables on the Dynamic Secrets screen has keyboard focus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DynFocus {
    /// The Providers table is focused.
    Providers,
    /// The Leases table is focused.
    Leases,
}

// ---------------------------------------------------------------------------
// Loaded payload
// ---------------------------------------------------------------------------

/// Data payloads delivered by completed async commands.
#[derive(Debug)]
pub enum Loaded {
    Projects(Vec<ProjectDto>),
    Environments(Vec<EnvironmentDto>),
    /// Combined folder+secret listing for the Browser screen.
    Browser {
        folders: Vec<FolderDto>,
        secrets: Vec<SecretDto>,
    },
    /// Version history for the currently selected secret.
    /// The `SecretDto` itself is already stored in `App.detail_secret`.
    SecretDetail {
        versions: Vec<SecretVersionMetaDto>,
    },
    /// Plaintext value of a revealed secret.
    Reveal(String),
    /// Audit event listing.
    Audit(Vec<AuditEventDto>),
    /// Role-assignment / member listing.
    Members(Vec<RoleAssignmentDto>),
    /// Identity listing.
    Identities(Vec<IdentityDto>),
    /// Key-rotation status.
    Rotation(RotationStatusResponse),
    /// Access token listing for a single identity.
    Tokens(Vec<AccessTokenMetaDto>),
    /// Dynamic-secret providers and leases for the current project.
    Dynamic {
        providers: Vec<ProviderConfigView>,
        leases: Vec<LeaseView>,
    },
}

// ---------------------------------------------------------------------------
// Messages (input to update)
// ---------------------------------------------------------------------------

pub enum Msg {
    Key(crossterm::event::KeyEvent),
    Loaded(Loaded),
    Failed(String),
    /// Live server-sent event received from the SSE feed.
    Event(ServerEvent),
    /// A mutation succeeded; carries a human-readable status line.
    Saved(String),
    /// A one-time secret was returned by a mutation; open the secret_once overlay.
    SecretMinted(SecretOnce),
    /// Programmatic quit signal — constructed in tests; reserved for the
    /// runtime to send a clean-shutdown message via its mpsc channel.
    #[allow(dead_code)]
    Quit,
}

/// Hand-written `Debug` for `Msg` that delegates to `SecretOnce`'s redacting Debug.
impl std::fmt::Debug for Msg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Msg::Key(k) => f.debug_tuple("Key").field(k).finish(),
            Msg::Loaded(l) => f.debug_tuple("Loaded").field(l).finish(),
            Msg::Failed(e) => f.debug_tuple("Failed").field(e).finish(),
            Msg::Event(e) => f.debug_tuple("Event").field(e).finish(),
            Msg::Saved(s) => f.debug_tuple("Saved").field(s).finish(),
            // SecretOnce's own Debug redacts the value.
            Msg::SecretMinted(s) => f.debug_tuple("SecretMinted").field(s).finish(),
            Msg::Quit => write!(f, "Quit"),
        }
    }
}

// ---------------------------------------------------------------------------
// Reveal mode
// ---------------------------------------------------------------------------

/// Controls how a secret value is rendered when revealed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevealMode {
    Raw,
    Resolved,
    Expanded,
}

// ---------------------------------------------------------------------------
// Input overlay
// ---------------------------------------------------------------------------

/// What to do with the captured buffer when the input overlay is submitted.
#[derive(Debug, Clone, PartialEq)]
pub enum InputAction {
    /// Step 1 of "new secret": the buffer holds the secret NAME. On submit,
    /// re-open the overlay as `SecretValue { name }`.
    NewSecretName,
    /// Step 2 of "new secret", or "edit existing": the buffer holds the VALUE.
    /// On submit, emit `Cmd::PutSecret`. `name` is already known.
    SecretValue { name: String },
    /// The buffer holds a folder name. On submit, emit `Cmd::CreateFolder`.
    NewFolderName,
}

/// Active text-input overlay state; `None` on `App` means no overlay is open.
pub struct InputState {
    pub prompt: String,
    pub buffer: String,
    pub action: InputAction,
    /// True when `buffer` holds a secret value — must be redacted in Debug.
    pub secret: bool,
}

/// Hand-written `Debug` that redacts the buffer when `self.secret` is true.
///
/// This ensures that nested `{:?}` on `App` (which defers to `InputState`'s
/// `Debug`) never leaks a plaintext secret buffer.
impl std::fmt::Debug for InputState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let buf: &dyn std::fmt::Debug = if self.secret {
            &"<redacted>"
        } else {
            &self.buffer
        };
        f.debug_struct("InputState")
            .field("prompt", &self.prompt)
            .field("buffer", buf)
            .field("action", &self.action)
            .field("secret", &self.secret)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Confirm overlay
// ---------------------------------------------------------------------------

/// Which destructive action is pending confirmation.
#[derive(Debug, Clone, PartialEq)]
pub enum ConfirmAction {
    DeleteSecret {
        project: String,
        env: String,
        path: String,
        name: String,
    },
    RestoreVersion {
        project: String,
        env: String,
        path: String,
        name: String,
        version: i64,
    },
    /// Delete an identity by ID.
    DeleteIdentity { id: String, name: String },
    /// Remove a role assignment.
    RemoveMember {
        project: Option<String>,
        identity_id: String,
        role: String,
    },
    /// Revoke an access token by ID.
    RevokeToken { token_id: String },
    /// Rotate the KMS key (re-wraps all project DEKs).
    RotateKms,
    /// Rotate the root key.
    RotateRoot,
    /// Delete a dynamic-secret provider.
    DeleteProvider { project: String, name: String },
    /// Revoke a dynamic-secret lease.
    RevokeLease { project: String, lease_id: String },
}

/// Active confirm overlay state; `None` on `App` means no overlay is open.
#[derive(Debug, Clone, PartialEq)]
pub struct ConfirmState {
    pub prompt: String,
    pub action: ConfirmAction,
}

// ---------------------------------------------------------------------------
// Form overlay
// ---------------------------------------------------------------------------

/// Describes what kind of input a form field accepts.
#[derive(Debug, Clone, PartialEq)]
pub enum FieldKind {
    /// Free text. When `secret` is true, the value is redacted in `Debug`.
    Text { secret: bool },
    /// Pick one of a fixed option list. `value` on `FormField` always equals
    /// one of these options.
    Select { options: Vec<String> },
}

/// A single field inside a form overlay.
pub struct FormField {
    pub label: String,
    /// Current text value, or the selected option for `Select`.
    pub value: String,
    pub kind: FieldKind,
    /// When `true`, the field may be left empty on submit.
    pub optional: bool,
}

/// Hand-written `Debug` that redacts any `Text { secret: true }` field's value.
impl std::fmt::Debug for FormField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let val: &dyn std::fmt::Debug = match &self.kind {
            FieldKind::Text { secret: true } => &"<redacted>",
            _ => &self.value,
        };
        f.debug_struct("FormField")
            .field("label", &self.label)
            .field("value", val)
            .field("kind", &self.kind)
            .field("optional", &self.optional)
            .finish()
    }
}

/// What action to perform when the form is submitted.
#[derive(Debug, Clone, PartialEq)]
pub enum FormAction {
    CreateIdentity,
    /// Scope captured at form-open time.
    AssignMember {
        project: Option<String>,
    },
    /// Mint an access token for the given identity; scope + expiry captured
    /// from the form fields on submit.
    MintToken {
        identity_id: String,
    },
    /// Create or update a dynamic-secret provider.  `project` captured at form-open time.
    PutProvider {
        project: String,
    },
}

/// Active multi-field form overlay state; `None` on `App` means no form is open.
pub struct FormState {
    pub title: String,
    pub fields: Vec<FormField>,
    /// Which field currently has keyboard focus.
    pub focused: usize,
    pub action: FormAction,
}

/// Hand-written `Debug` that delegates to `FormField`'s redacting `Debug`.
impl std::fmt::Debug for FormState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FormState")
            .field("title", &self.title)
            .field("fields", &self.fields)
            .field("focused", &self.focused)
            .field("action", &self.action)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// One-time secret overlay
// ---------------------------------------------------------------------------

/// A secret returned by the daemon that is shown to the user EXACTLY once
/// (minted access token, issued DB password, env-backed rotated root key).
/// `value` is redacted in Debug, cleared on dismiss, never logged/persisted.
pub struct SecretOnce {
    pub title: String,
    pub label: String,
    /// THE one-time secret — only ever lives here, transiently.
    pub value: String,
    /// Non-secret context (id, scope, expires, persisted=false…).
    pub extra: Vec<(String, String)>,
}

/// Hand-written `Debug` for `SecretOnce` that prints `value` as `"<redacted>"`.
impl std::fmt::Debug for SecretOnce {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretOnce")
            .field("title", &self.title)
            .field("label", &self.label)
            .field("value", &"<redacted>")
            .field("extra", &self.extra)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Commands (output of update — async work for the runtime)
// ---------------------------------------------------------------------------

/// Async work items produced by `update` and executed by the runtime.
///
/// `PartialEq` is derived so tests can `assert_eq!` the emitted commands.
/// A hand-written `Debug` replaces the derived one so that `PutSecret.value`
/// is never printed in logs or panic dumps.
#[derive(Clone, PartialEq)]
pub enum Cmd {
    /// Request the full project listing from the daemon.
    Projects,
    /// Request the environment listing for the given project slug.
    Environments(String),
    /// Request folders + secrets at `path` inside `project`/`env`.
    Browse {
        project: String,
        env: String,
        path: String,
    },
    /// Fetch version history for a single secret.
    LoadSecretDetail {
        project: String,
        env: String,
        path: String,
        name: String,
    },
    /// Reveal a secret value in the given mode.
    Reveal {
        project: String,
        env: String,
        path: String,
        name: String,
        mode: RevealMode,
    },
    /// Fetch the audit event log.
    LoadAudit {
        project: Option<String>,
        limit: i64,
        offset: i64,
    },
    /// Create or update a secret value.  `value` is redacted in `Debug`.
    PutSecret {
        project: String,
        env: String,
        path: String,
        name: String,
        value: String,
    },
    /// Create a new folder at `parent_path`.
    CreateFolder {
        project: String,
        env: String,
        parent_path: String,
        name: String,
    },
    /// Delete a secret.
    DeleteSecret {
        project: String,
        env: String,
        path: String,
        name: String,
    },
    /// Restore a secret to a prior version.
    RestoreVersion {
        project: String,
        env: String,
        path: String,
        name: String,
        version: i64,
    },
    /// Fetch role assignments (members).  `project` is `None` for instance-scope.
    LoadMembers { project: Option<String> },
    /// Fetch identity listing.
    LoadIdentities,
    /// Fetch key-rotation status.
    LoadRotation,
    /// Fetch access tokens for the given identity.
    LoadTokens { identity_id: String },
    /// Fetch dynamic-secret providers + leases for the given project.
    LoadDynamic { project: String },
    /// Create a new identity.
    CreateIdentity { name: String, kind: String },
    /// Delete an identity.
    DeleteIdentity { id: String },
    /// Assign a role to an identity.
    AssignMember {
        project: Option<String>,
        identity_id: String,
        role: String,
    },
    /// Remove a role from an identity.
    RemoveMember {
        project: Option<String>,
        identity_id: String,
        role: String,
    },
    /// Mint an access token for the given identity.
    /// `expires_days` is the number of days until expiry; runtime converts to
    /// an absolute epoch-ms timestamp.  `None` means no expiry.
    MintToken {
        identity_id: String,
        scope: Vec<String>,
        expires_days: Option<i64>,
    },
    /// Revoke an access token by ID.
    RevokeToken { token_id: String },
    /// Rotate the KMS key (re-wraps all project DEKs).
    RotateKmsKey,
    /// Rotate the root key.  Runtime calls `rotate_root_key(None)`.
    RotateRootKey,
    /// Create or update a dynamic-secret provider.  `dsn` is redacted in `Debug`.
    PutProvider {
        project: String,
        name: String,
        kind: String,
        ttl: i64,
        dsn: String,
        creation_sql: Option<String>,
        revocation_sql: Option<String>,
    },
    /// Delete a dynamic-secret provider.
    DeleteProvider { project: String, name: String },
    /// Issue credentials from the given dynamic-secret provider.
    IssueCreds {
        project: String,
        provider: String,
        ttl: Option<i64>,
    },
    /// Revoke a dynamic-secret lease.
    RevokeLease { project: String, lease_id: String },
}

/// Hand-written `Debug` for `Cmd` that redacts `PutSecret.value`.
impl std::fmt::Debug for Cmd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Cmd::Projects => write!(f, "Projects"),
            Cmd::Environments(p) => f.debug_tuple("Environments").field(p).finish(),
            Cmd::Browse { project, env, path } => f
                .debug_struct("Browse")
                .field("project", project)
                .field("env", env)
                .field("path", path)
                .finish(),
            Cmd::LoadSecretDetail {
                project,
                env,
                path,
                name,
            } => f
                .debug_struct("LoadSecretDetail")
                .field("project", project)
                .field("env", env)
                .field("path", path)
                .field("name", name)
                .finish(),
            Cmd::Reveal {
                project,
                env,
                path,
                name,
                mode,
            } => f
                .debug_struct("Reveal")
                .field("project", project)
                .field("env", env)
                .field("path", path)
                .field("name", name)
                .field("mode", mode)
                .finish(),
            Cmd::LoadAudit {
                project,
                limit,
                offset,
            } => f
                .debug_struct("LoadAudit")
                .field("project", project)
                .field("limit", limit)
                .field("offset", offset)
                .finish(),
            Cmd::PutSecret {
                project,
                env,
                path,
                name,
                value: _,
            } => f
                .debug_struct("PutSecret")
                .field("project", project)
                .field("env", env)
                .field("path", path)
                .field("name", name)
                .field("value", &"<redacted>")
                .finish(),
            Cmd::CreateFolder {
                project,
                env,
                parent_path,
                name,
            } => f
                .debug_struct("CreateFolder")
                .field("project", project)
                .field("env", env)
                .field("parent_path", parent_path)
                .field("name", name)
                .finish(),
            Cmd::DeleteSecret {
                project,
                env,
                path,
                name,
            } => f
                .debug_struct("DeleteSecret")
                .field("project", project)
                .field("env", env)
                .field("path", path)
                .field("name", name)
                .finish(),
            Cmd::RestoreVersion {
                project,
                env,
                path,
                name,
                version,
            } => f
                .debug_struct("RestoreVersion")
                .field("project", project)
                .field("env", env)
                .field("path", path)
                .field("name", name)
                .field("version", version)
                .finish(),
            Cmd::LoadMembers { project } => f
                .debug_struct("LoadMembers")
                .field("project", project)
                .finish(),
            Cmd::LoadIdentities => write!(f, "LoadIdentities"),
            Cmd::LoadRotation => write!(f, "LoadRotation"),
            Cmd::LoadTokens { identity_id } => f
                .debug_struct("LoadTokens")
                .field("identity_id", identity_id)
                .finish(),
            Cmd::LoadDynamic { project } => f
                .debug_struct("LoadDynamic")
                .field("project", project)
                .finish(),
            Cmd::CreateIdentity { name, kind } => f
                .debug_struct("CreateIdentity")
                .field("name", name)
                .field("kind", kind)
                .finish(),
            Cmd::DeleteIdentity { id } => f.debug_struct("DeleteIdentity").field("id", id).finish(),
            Cmd::AssignMember {
                project,
                identity_id,
                role,
            } => f
                .debug_struct("AssignMember")
                .field("project", project)
                .field("identity_id", identity_id)
                .field("role", role)
                .finish(),
            Cmd::RemoveMember {
                project,
                identity_id,
                role,
            } => f
                .debug_struct("RemoveMember")
                .field("project", project)
                .field("identity_id", identity_id)
                .field("role", role)
                .finish(),
            // None of MintToken/RevokeToken/RotateKmsKey/RotateRootKey carry
            // an input secret — the SECRETS come back in the RESPONSE, not the
            // Cmd — so all fields can be printed normally.
            Cmd::MintToken {
                identity_id,
                scope,
                expires_days,
            } => f
                .debug_struct("MintToken")
                .field("identity_id", identity_id)
                .field("scope", scope)
                .field("expires_days", expires_days)
                .finish(),
            Cmd::RevokeToken { token_id } => f
                .debug_struct("RevokeToken")
                .field("token_id", token_id)
                .finish(),
            Cmd::RotateKmsKey => write!(f, "RotateKmsKey"),
            Cmd::RotateRootKey => write!(f, "RotateRootKey"),
            // dsn carries the admin database password — redact it in Debug, mirroring PutSecret.value.
            Cmd::PutProvider {
                project,
                name,
                kind,
                ttl,
                dsn: _,
                creation_sql,
                revocation_sql,
            } => f
                .debug_struct("PutProvider")
                .field("project", project)
                .field("name", name)
                .field("kind", kind)
                .field("ttl", ttl)
                .field("dsn", &"<redacted>")
                .field("creation_sql", creation_sql)
                .field("revocation_sql", revocation_sql)
                .finish(),
            Cmd::DeleteProvider { project, name } => f
                .debug_struct("DeleteProvider")
                .field("project", project)
                .field("name", name)
                .finish(),
            Cmd::IssueCreds {
                project,
                provider,
                ttl,
            } => f
                .debug_struct("IssueCreds")
                .field("project", project)
                .field("provider", provider)
                .field("ttl", ttl)
                .finish(),
            Cmd::RevokeLease { project, lease_id } => f
                .debug_struct("RevokeLease")
                .field("project", project)
                .field("lease_id", lease_id)
                .finish(),
        }
    }
}

// ---------------------------------------------------------------------------
// App — the full application state
// ---------------------------------------------------------------------------

/// Maximum number of live SSE events held in memory.
pub const EVENTS_CAP: usize = 200;

/// The entire application state. Plain data, no I/O.
pub struct App {
    // --- navigation breadcrumb ---
    pub project: Option<String>,
    pub env: Option<String>,
    /// Current browser path (defaults to `/`).
    pub path: String,

    // --- loaded lists ---
    pub projects: Vec<ProjectDto>,
    pub environments: Vec<EnvironmentDto>,
    /// Combined folder+secret items for the Browser screen.
    pub browser_items: Vec<BrowserItem>,

    // --- per-screen selection index ---
    pub selected: usize,

    // --- screen ---
    pub screen: Screen,

    // --- status ---
    /// True while an async load is in flight.
    pub loading: bool,
    /// Last error or informational hint shown in the status bar.
    pub status: Option<String>,
    /// Set to true to exit the event loop.
    pub should_quit: bool,
    /// Show the help overlay.
    pub show_help: bool,

    // --- secret detail ---
    /// The secret whose detail screen is being displayed.
    pub detail_secret: Option<SecretDto>,
    /// Version metadata list for the detail screen.
    pub detail_versions: Vec<SecretVersionMetaDto>,
    /// Revealed plaintext value; cleared on any navigation away.
    pub reveal: Option<String>,
    /// How the revealed value should be rendered.
    pub reveal_mode: RevealMode,

    // --- audit ---
    pub audit_events: Vec<AuditEventDto>,
    /// Page size for audit log fetches (default 50).
    pub audit_limit: i64,
    /// Current offset into the audit log (default 0).
    pub audit_offset: i64,

    // --- live SSE feed ---
    /// Ring buffer of recent server events, capped at [`EVENTS_CAP`].
    pub events: std::collections::VecDeque<ServerEvent>,
    /// Whether the live-feed overlay is visible; toggled by `e`.
    pub show_feed: bool,

    // --- filter ---
    /// Active filter string; `None` means no filter is applied.
    pub filter: Option<String>,
    /// `true` while the user is typing a filter expression.
    pub filter_input_mode: bool,

    // --- SSE change hint ---
    /// Set when an incoming event matches the current screen's data.
    pub changed_hint: bool,

    // --- input overlay ---
    /// Active text-input overlay; `None` means no overlay is open.
    pub input: Option<InputState>,

    // --- confirm overlay ---
    /// Active confirm overlay (yes/no gate for destructive actions); `None` means
    /// no overlay is open.
    pub confirm: Option<ConfirmState>,

    // --- form overlay ---
    /// Active multi-field form overlay; `None` means no form is open.
    pub form: Option<FormState>,

    // --- one-time secret overlay ---
    /// A minted secret displayed exactly once; cleared on any key press.
    /// `SecretOnce`'s own Debug redacts the value.
    pub secret_once: Option<SecretOnce>,

    // --- admin screens ---
    /// Role-assignment listing (Members screen).
    pub members: Vec<RoleAssignmentDto>,
    /// Identity listing (Identities screen).
    pub identities: Vec<IdentityDto>,
    /// Key-rotation status (Rotation screen); `None` until first load.
    pub rotation: Option<RotationStatusResponse>,
    /// Access-token listing for the Tokens screen (metadata only — no plaintext).
    pub tokens: Vec<AccessTokenMetaDto>,
    /// The identity whose tokens are displayed; set when entering the Tokens screen.
    pub tokens_identity: Option<IdentityDto>,
    /// Dynamic-secret provider configurations for the DynamicSecrets screen.
    pub dyn_providers: Vec<ProviderConfigView>,
    /// Dynamic-secret lease listing for the DynamicSecrets screen.
    pub dyn_leases: Vec<LeaseView>,
    /// Which table (Providers or Leases) has keyboard focus on the DynamicSecrets screen.
    pub dyn_focus: DynFocus,

    /// Current wall-clock epoch (milliseconds), refreshed by the runtime before each
    /// draw. The view is render-only and must not read the clock, so it reads this
    /// instead (e.g. to mark dynamic-secret leases as expired).
    pub now_ms: i64,
    /// Whether the current `status` line is an error (red) vs. a success/info message
    /// (green). Set by the `Msg::Failed` (error) and `Msg::Saved`/`Msg::SecretMinted`
    /// (success) arms.
    pub status_is_error: bool,
    /// Vertical scroll offset (in lines) for the help overlay, so the full keymap is
    /// reachable on terminals shorter than the help content.
    pub help_scroll: u16,
}

impl App {
    /// Create the initial application state.
    pub fn new() -> Self {
        Self {
            project: None,
            env: None,
            path: "/".to_string(),
            projects: Vec::new(),
            environments: Vec::new(),
            browser_items: Vec::new(),
            selected: 0,
            screen: Screen::Projects,
            loading: false,
            status: None,
            should_quit: false,
            show_help: false,
            detail_secret: None,
            detail_versions: Vec::new(),
            reveal: None,
            reveal_mode: RevealMode::Raw,
            audit_events: Vec::new(),
            audit_limit: 50,
            audit_offset: 0,
            events: std::collections::VecDeque::new(),
            show_feed: false,
            filter: None,
            filter_input_mode: false,
            changed_hint: false,
            input: None,
            confirm: None,
            form: None,
            secret_once: None,
            members: Vec::new(),
            identities: Vec::new(),
            rotation: None,
            tokens: Vec::new(),
            tokens_identity: None,
            dyn_providers: Vec::new(),
            dyn_leases: Vec::new(),
            dyn_focus: DynFocus::Providers,
            now_ms: 0,
            status_is_error: false,
            help_scroll: 0,
        }
    }

    /// Seed the initial context from CLI flags / environment resolution.
    ///
    /// When both `project` and `env` are provided the TUI can jump straight to
    /// Browser; the runtime calls this before the first `LoadProjects` command.
    pub fn with_context(
        mut self,
        project: Option<String>,
        env: Option<String>,
        path: Option<String>,
    ) -> Self {
        self.project = project;
        self.env = env;
        if let Some(p) = path {
            self.path = p;
        }
        self
    }

    // ---- helpers ----

    /// Length of the active list on the current screen.
    pub fn active_list_len(&self) -> usize {
        match self.screen {
            Screen::Projects => self.projects.len(),
            Screen::Environments => self.environments.len(),
            Screen::Browser => self.browser_items.len(),
            Screen::SecretDetail => self.detail_versions.len(),
            Screen::Audit => self.audit_events.len(),
            Screen::Admin => ADMIN_MENU.len(),
            Screen::Members => self.members.len(),
            Screen::Identities => self.identities.len(),
            Screen::Rotation => self.rotation.as_ref().map_or(0, |_| 2), // kms + root rows
            Screen::Tokens => self.tokens.len(),
            Screen::DynamicSecrets => match self.dyn_focus {
                DynFocus::Providers => self.dyn_providers.len(),
                DynFocus::Leases => self.dyn_leases.len(),
            },
        }
    }

    /// Clear the revealed secret value.
    pub fn clear_reveal(&mut self) {
        self.reveal = None;
    }

    /// Move selection down by 1, clamped.
    pub fn select_next(&mut self) {
        let len = self.active_list_len();
        if len == 0 {
            return;
        }
        if self.selected + 1 < len {
            self.selected += 1;
        }
    }

    /// Move selection up by 1, clamped.
    pub fn select_prev(&mut self) {
        if self.selected > 0 {
            self.selected -= 1;
        }
    }

    /// Jump to the first item.
    pub fn select_first(&mut self) {
        self.selected = 0;
    }

    /// Jump to the last item (no-op on empty list).
    pub fn select_last(&mut self) {
        let len = self.active_list_len();
        if len > 0 {
            self.selected = len - 1;
        }
    }
}

impl Default for App {
    fn default() -> Self {
        Self::new()
    }
}

/// Hand-written `Debug` that redacts the `reveal` field so that a panic dump
/// or accidental `dbg!(app)` never leaks a plaintext secret value.
///
/// Mirrors the approach used for `SecretWithValueDto` in `cryptal-proto`.
impl std::fmt::Debug for App {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("App")
            .field("project", &self.project)
            .field("env", &self.env)
            .field("path", &self.path)
            .field("screen", &self.screen)
            .field("selected", &self.selected)
            .field("loading", &self.loading)
            .field("status", &self.status)
            .field("should_quit", &self.should_quit)
            .field("show_help", &self.show_help)
            .field(
                "reveal",
                if self.reveal.is_some() {
                    &"<redacted>"
                } else {
                    &"None"
                },
            )
            .field("reveal_mode", &self.reveal_mode)
            .field("audit_limit", &self.audit_limit)
            .field("audit_offset", &self.audit_offset)
            .field("show_feed", &self.show_feed)
            .field("filter", &self.filter)
            .field("filter_input_mode", &self.filter_input_mode)
            .field("changed_hint", &self.changed_hint)
            // `InputState`'s own Debug redacts the buffer when `secret=true`,
            // so delegating to it is sufficient to keep the plaintext out.
            .field("input", &self.input)
            .field("confirm", &self.confirm)
            // `FormState`'s own Debug redacts any `Text { secret: true }` field,
            // so delegating to it is safe.
            .field("form", &self.form)
            // `SecretOnce`'s own Debug redacts `value`, so delegating is safe.
            .field("secret_once", &self.secret_once)
            // The bulky loaded lists (members/identities/tokens/dyn_providers/
            // dyn_leases) are intentionally omitted via `finish_non_exhaustive`,
            // consistent with how `projects`/`environments`/`events` are already
            // dropped. In particular `dyn_providers`'s `ProviderConfigView` carries
            // `creation_sql`/`revocation_sql` templates that may embed literal
            // credentials — keeping them out of the Debug body avoids leaking them
            // to stderr/logs on a panic backtrace.
            .field("tokens_identity", &self.tokens_identity)
            .field("rotation", &self.rotation)
            .field("dyn_focus", &self.dyn_focus)
            .field("now_ms", &self.now_ms)
            .field("status_is_error", &self.status_is_error)
            .field("help_scroll", &self.help_scroll)
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// `format!("{app:?}")` must never contain plaintext when `reveal` is set.
    #[test]
    fn debug_redacts_reveal_when_some() {
        let mut app = App::new();
        app.reveal = Some("super_secret_value_1234".to_string());
        let debug_str = format!("{app:?}");
        assert!(
            !debug_str.contains("super_secret_value_1234"),
            "Debug output must not contain the plaintext reveal value"
        );
        assert!(
            debug_str.contains("<redacted>"),
            "Debug output must contain the redaction marker"
        );
    }

    /// A panic backtrace dumps `{app:?}`. `ProviderConfigView` carries
    /// `creation_sql`/`revocation_sql` templates that may embed literal
    /// credentials, so `dyn_providers` must NOT appear in the Debug body.
    #[test]
    fn debug_omits_provider_sql_templates() {
        let mut app = App::new();
        app.dyn_providers = vec![ProviderConfigView {
            name: "pg-main".to_string(),
            kind: "postgres".to_string(),
            default_ttl_secs: 3600,
            creation_sql: "CREATE USER x PASSWORD 'leaky_password_123'".to_string(),
            revocation_sql: "DROP USER x".to_string(),
            created_at: 0,
            updated_at: 0,
        }];
        let debug_str = format!("{app:?}");
        assert!(
            !debug_str.contains("leaky_password_123"),
            "App Debug must not contain provider SQL templates"
        );
        assert!(
            !debug_str.contains("dyn_providers"),
            "dyn_providers must be omitted from the Debug body"
        );
    }

    /// When `reveal` is `None`, the debug output should say `None` (not leak
    /// any previous value).
    #[test]
    fn debug_shows_none_when_reveal_is_none() {
        let app = App::new();
        let debug_str = format!("{app:?}");
        // The field should appear with the sentinel "None" string.
        assert!(
            debug_str.contains("None"),
            "Debug output should indicate reveal is None"
        );
        assert!(
            !debug_str.contains("<redacted>"),
            "No redaction marker when reveal is None"
        );
    }

    #[test]
    fn confirm_state_debug_shows_action_fields() {
        let cs = ConfirmState {
            prompt: "Delete 'KEY'? (y/N)".to_string(),
            action: ConfirmAction::DeleteSecret {
                project: "proj".to_string(),
                env: "prod".to_string(),
                path: "/".to_string(),
                name: "KEY".to_string(),
            },
        };
        let s = format!("{cs:?}");
        // All fields must be visible (no secret data in confirm).
        assert!(s.contains("DeleteSecret"));
        assert!(s.contains("KEY"));
    }

    #[test]
    fn app_debug_includes_confirm_field() {
        let mut app = App::new();
        app.confirm = Some(ConfirmState {
            prompt: "Delete 'X'? (y/N)".to_string(),
            action: ConfirmAction::DeleteSecret {
                project: "p".to_string(),
                env: "e".to_string(),
                path: "/".to_string(),
                name: "X".to_string(),
            },
        });
        let s = format!("{app:?}");
        assert!(
            s.contains("confirm"),
            "App Debug must include the confirm field"
        );
    }

    #[test]
    fn cmd_delete_secret_debug_shows_all_fields() {
        let cmd = Cmd::DeleteSecret {
            project: "proj".to_string(),
            env: "prod".to_string(),
            path: "/".to_string(),
            name: "MY_KEY".to_string(),
        };
        let s = format!("{cmd:?}");
        assert!(s.contains("DeleteSecret"));
        assert!(s.contains("MY_KEY"));
    }

    #[test]
    fn cmd_restore_version_debug_shows_version() {
        let cmd = Cmd::RestoreVersion {
            project: "proj".to_string(),
            env: "prod".to_string(),
            path: "/".to_string(),
            name: "MY_KEY".to_string(),
            version: 3,
        };
        let s = format!("{cmd:?}");
        assert!(s.contains("RestoreVersion"));
        assert!(s.contains('3'));
    }

    #[test]
    fn form_state_debug_redacts_secret_text_field() {
        let form = FormState {
            title: "Test form".into(),
            fields: vec![FormField {
                label: "password".into(),
                value: "sekret".into(),
                kind: FieldKind::Text { secret: true },
                optional: false,
            }],
            focused: 0,
            action: FormAction::CreateIdentity,
        };
        let s = format!("{form:?}");
        assert!(
            !s.contains("sekret"),
            "secret field value must be redacted; got: {s}"
        );
        assert!(
            s.contains("<redacted>"),
            "must contain redaction marker; got: {s}"
        );
    }

    #[test]
    fn form_state_debug_shows_non_secret_text_field() {
        let form = FormState {
            title: "New identity".into(),
            fields: vec![FormField {
                label: "name".into(),
                value: "alice".into(),
                kind: FieldKind::Text { secret: false },
                optional: false,
            }],
            focused: 0,
            action: FormAction::CreateIdentity,
        };
        let s = format!("{form:?}");
        assert!(
            s.contains("alice"),
            "non-secret value must appear in debug; got: {s}"
        );
    }

    #[test]
    fn app_debug_does_not_contain_secret_form_value() {
        let mut app = App::new();
        app.form = Some(FormState {
            title: "DSN".into(),
            fields: vec![FormField {
                label: "dsn".into(),
                value: "postgres://user:sekret@host/db".into(),
                kind: FieldKind::Text { secret: true },
                optional: false,
            }],
            focused: 0,
            action: FormAction::CreateIdentity,
        });
        let s = format!("{app:?}");
        assert!(
            !s.contains("sekret"),
            "app debug must not leak secret form value; got: {s}"
        );
    }

    #[test]
    fn cmd_create_identity_debug_shows_fields() {
        let cmd = Cmd::CreateIdentity {
            name: "alice".into(),
            kind: "user".into(),
        };
        let s = format!("{cmd:?}");
        assert!(s.contains("CreateIdentity"));
        assert!(s.contains("alice"));
    }

    #[test]
    fn cmd_assign_member_debug_shows_fields() {
        let cmd = Cmd::AssignMember {
            project: Some("my-proj".into()),
            identity_id: "id-abc".into(),
            role: "member".into(),
        };
        let s = format!("{cmd:?}");
        assert!(s.contains("AssignMember"));
        assert!(s.contains("my-proj"));
        assert!(s.contains("id-abc"));
    }

    #[test]
    fn confirm_action_delete_identity_debug() {
        let ca = ConfirmAction::DeleteIdentity {
            id: "id-1".into(),
            name: "alice".into(),
        };
        let s = format!("{ca:?}");
        assert!(s.contains("DeleteIdentity"));
        assert!(s.contains("alice"));
    }
}
