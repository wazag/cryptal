//! Pure application state — no I/O, fully unit-testable.

use cryptal_proto::{EnvironmentDto, FolderDto, ProjectDto, SecretDto};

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
    // Future screens (5.A.2): SecretDetail, Audit, LiveFeed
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
}

// ---------------------------------------------------------------------------
// Messages (input to update)
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub enum Msg {
    Key(crossterm::event::KeyEvent),
    Loaded(Loaded),
    Failed(String),
    /// Programmatic quit signal — constructed in tests; reserved for the
    /// runtime to send a clean-shutdown message via its mpsc channel.
    #[allow(dead_code)]
    Quit,
}

// ---------------------------------------------------------------------------
// Commands (output of update — async work for the runtime)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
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
}

// ---------------------------------------------------------------------------
// App — the full application state
// ---------------------------------------------------------------------------

/// The entire application state. Plain data, no I/O.
#[derive(Debug)]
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
        }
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
