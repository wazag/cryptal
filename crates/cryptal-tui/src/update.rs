//! Pure state transitions.  No I/O — takes an `App` + `Msg`, mutates `App`,
//! returns the list of async `Cmd`s the runtime must execute.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::model::{App, BrowserItem, Cmd, Loaded, Msg, Screen};

/// Apply `msg` to `app` and return any async commands that should be spawned.
///
/// This function is **pure** — it performs no I/O, no allocations beyond
/// `Vec`, no blocking.
pub fn update(app: &mut App, msg: Msg) -> Vec<Cmd> {
    match msg {
        Msg::Key(key) => handle_key(app, key),
        Msg::Loaded(loaded) => {
            apply_loaded(app, loaded);
            vec![]
        }
        Msg::Failed(err) => {
            app.loading = false;
            app.status = Some(err);
            vec![]
        }
        Msg::Quit => {
            app.should_quit = true;
            vec![]
        }
    }
}

// ---------------------------------------------------------------------------
// Key handling
// ---------------------------------------------------------------------------

fn handle_key(app: &mut App, key: KeyEvent) -> Vec<Cmd> {
    // Ctrl-C always quits regardless of screen.
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
        app.should_quit = true;
        return vec![];
    }

    match key.code {
        // ---- quit ----
        KeyCode::Char('q') => {
            app.should_quit = true;
            vec![]
        }

        // ---- help overlay ----
        KeyCode::Char('?') => {
            app.show_help = !app.show_help;
            vec![]
        }

        // ---- movement: j / Down ----
        KeyCode::Char('j') | KeyCode::Down => {
            app.select_next();
            vec![]
        }

        // ---- movement: k / Up ----
        KeyCode::Char('k') | KeyCode::Up => {
            app.select_prev();
            vec![]
        }

        // ---- jump to first / last ----
        KeyCode::Char('g') => {
            app.select_first();
            vec![]
        }
        KeyCode::Char('G') => {
            app.select_last();
            vec![]
        }

        // ---- descend: Enter / l / Right ----
        KeyCode::Enter | KeyCode::Char('l') | KeyCode::Right => descend(app),

        // ---- back: Esc / h / Left ----
        KeyCode::Esc | KeyCode::Char('h') | KeyCode::Left => go_back(app),

        _ => vec![],
    }
}

/// Descend into the selected item on the current screen.
fn descend(app: &mut App) -> Vec<Cmd> {
    match app.screen {
        Screen::Projects => {
            let Some(project) = app.projects.get(app.selected) else {
                return vec![];
            };
            let slug = project.slug.clone();
            app.project = Some(slug.clone());
            app.env = None;
            app.path = "/".to_string();
            app.screen = Screen::Environments;
            app.selected = 0;
            app.loading = true;
            app.status = None;
            vec![Cmd::Environments(slug)]
        }

        Screen::Environments => {
            let Some(env) = app.environments.get(app.selected) else {
                return vec![];
            };
            let env_slug = env.slug.clone();
            let project = app.project.clone().unwrap_or_else(|| "unknown".to_string());
            app.env = Some(env_slug.clone());
            app.path = "/".to_string();
            app.screen = Screen::Browser;
            app.selected = 0;
            app.loading = true;
            app.status = None;
            vec![Cmd::Browse {
                project,
                env: env_slug,
                path: "/".to_string(),
            }]
        }

        Screen::Browser => {
            let Some(item) = app.browser_items.get(app.selected) else {
                return vec![];
            };
            match item {
                BrowserItem::Folder(f) => {
                    // Descend into subfolder
                    let new_path = f.path.clone();
                    let project = app.project.clone().unwrap_or_else(|| "unknown".to_string());
                    let env = app.env.clone().unwrap_or_else(|| "unknown".to_string());
                    app.path = new_path.clone();
                    app.selected = 0;
                    app.loading = true;
                    app.status = None;
                    vec![Cmd::Browse {
                        project,
                        env,
                        path: new_path,
                    }]
                }
                BrowserItem::Secret(_) => {
                    // Secret detail is 5.A.2 — show a placeholder status
                    app.status = Some("secret detail view: coming in task 5.A.2".to_string());
                    vec![]
                }
            }
        }
    }
}

/// Go back up the navigation stack.
fn go_back(app: &mut App) -> Vec<Cmd> {
    match app.screen {
        Screen::Projects => {
            // Already at the top — nothing to do
            vec![]
        }

        Screen::Environments => {
            app.screen = Screen::Projects;
            app.project = None;
            app.env = None;
            app.path = "/".to_string();
            app.selected = 0;
            app.status = None;
            vec![]
        }

        Screen::Browser => {
            // Pop one path segment, or go back to Environments if at root.
            let at_root = app.path == "/" || app.path.is_empty();
            if at_root {
                app.screen = Screen::Environments;
                app.path = "/".to_string();
                app.selected = 0;
                app.status = None;
                vec![]
            } else {
                // Pop the last path segment.
                let parent = pop_path_segment(&app.path);
                let project = app.project.clone().unwrap_or_else(|| "unknown".to_string());
                let env = app.env.clone().unwrap_or_else(|| "unknown".to_string());
                app.path = parent.clone();
                app.selected = 0;
                app.loading = true;
                app.status = None;
                vec![Cmd::Browse {
                    project,
                    env,
                    path: parent,
                }]
            }
        }
    }
}

/// Remove the last path segment from a `/`-delimited path.
/// `/foo/bar` → `/foo`, `/foo` → `/`, `/` → `/`
fn pop_path_segment(path: &str) -> String {
    // Trim trailing slash to normalise, then find the last `/`.
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return "/".to_string();
    }
    match trimmed.rfind('/') {
        Some(0) => "/".to_string(),              // `/foo` → `/`
        Some(idx) => trimmed[..idx].to_string(), // `/foo/bar` → `/foo`
        None => "/".to_string(),
    }
}

// ---------------------------------------------------------------------------
// Apply loaded data
// ---------------------------------------------------------------------------

fn apply_loaded(app: &mut App, loaded: Loaded) {
    app.loading = false;
    // Always reset selection to 0 when fresh data arrives — the previous
    // cursor position is meaningless in a new list.
    app.selected = 0;
    match loaded {
        Loaded::Projects(projects) => {
            app.projects = projects;
            app.screen = Screen::Projects;
        }
        Loaded::Environments(environments) => {
            app.environments = environments;
        }
        Loaded::Browser { folders, secrets } => {
            let mut items: Vec<BrowserItem> =
                folders.into_iter().map(BrowserItem::Folder).collect();
            items.extend(secrets.into_iter().map(BrowserItem::Secret));
            app.browser_items = items;
        }
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::App;
    use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyEventState, KeyModifiers};
    use cryptal_proto::{EnvironmentDto, FolderDto, ProjectDto, SecretDto};

    fn key(code: KeyCode) -> Msg {
        Msg::Key(KeyEvent {
            code,
            modifiers: KeyModifiers::NONE,
            kind: KeyEventKind::Press,
            state: KeyEventState::NONE,
        })
    }

    fn key_ctrl(code: KeyCode) -> Msg {
        Msg::Key(KeyEvent {
            code,
            modifiers: KeyModifiers::CONTROL,
            kind: KeyEventKind::Press,
            state: KeyEventState::NONE,
        })
    }

    fn project(slug: &str) -> ProjectDto {
        ProjectDto {
            id: slug.to_string(),
            slug: slug.to_string(),
            name: slug.to_string(),
            created_at: 0,
            updated_at: 0,
        }
    }

    fn environment(slug: &str, project_id: &str) -> EnvironmentDto {
        EnvironmentDto {
            id: slug.to_string(),
            project_id: project_id.to_string(),
            slug: slug.to_string(),
            name: slug.to_string(),
            position: 0,
            created_at: 0,
            updated_at: 0,
        }
    }

    fn folder(name: &str, path: &str) -> FolderDto {
        FolderDto {
            id: name.to_string(),
            environment_id: "env".to_string(),
            parent_id: None,
            name: name.to_string(),
            path: path.to_string(),
            created_at: 0,
            updated_at: 0,
        }
    }

    fn secret(name: &str) -> SecretDto {
        SecretDto {
            id: name.to_string(),
            folder_id: "f".to_string(),
            path: "/".to_string(),
            name: name.to_string(),
            current_version: 1,
            created_at: 0,
            updated_at: 0,
        }
    }

    // ---- selection clamping ----

    #[test]
    fn selection_down_stops_at_last() {
        let mut app = App::new();
        app.projects = vec![project("a"), project("b")];
        app.selected = 1; // already at last
        update(&mut app, key(KeyCode::Char('j')));
        assert_eq!(app.selected, 1, "should clamp at last");
    }

    #[test]
    fn selection_up_stops_at_zero() {
        let mut app = App::new();
        app.projects = vec![project("a")];
        app.selected = 0;
        update(&mut app, key(KeyCode::Char('k')));
        assert_eq!(app.selected, 0, "should clamp at 0");
    }

    #[test]
    fn selection_on_empty_list_no_panic() {
        let mut app = App::new();
        // projects is empty
        update(&mut app, key(KeyCode::Down));
        assert_eq!(app.selected, 0);
        update(&mut app, key(KeyCode::Up));
        assert_eq!(app.selected, 0);
    }

    #[test]
    fn g_jumps_to_first() {
        let mut app = App::new();
        app.projects = vec![project("a"), project("b"), project("c")];
        app.selected = 2;
        update(&mut app, key(KeyCode::Char('g')));
        assert_eq!(app.selected, 0);
    }

    #[test]
    fn capital_g_jumps_to_last() {
        let mut app = App::new();
        app.projects = vec![project("a"), project("b"), project("c")];
        app.selected = 0;
        update(&mut app, key(KeyCode::Char('G')));
        assert_eq!(app.selected, 2);
    }

    // ---- Projects → Environments ----

    #[test]
    fn enter_on_projects_sets_project_and_emits_load_environments() {
        let mut app = App::new();
        app.projects = vec![project("my-proj")];
        app.selected = 0;

        let cmds = update(&mut app, key(KeyCode::Enter));

        assert_eq!(app.screen, Screen::Environments);
        assert_eq!(app.project, Some("my-proj".to_string()));
        assert_eq!(app.selected, 0);
        assert!(app.loading);
        assert_eq!(cmds.len(), 1);
        assert!(matches!(&cmds[0], Cmd::Environments(s) if s == "my-proj"));
    }

    #[test]
    fn enter_on_empty_projects_is_noop() {
        let mut app = App::new();
        let cmds = update(&mut app, key(KeyCode::Enter));
        assert_eq!(app.screen, Screen::Projects);
        assert!(cmds.is_empty());
    }

    // ---- Environments → Browser ----

    #[test]
    fn enter_on_environments_sets_env_and_emits_load_browser() {
        let mut app = App::new();
        app.project = Some("proj".to_string());
        app.screen = Screen::Environments;
        app.environments = vec![environment("prod", "proj")];
        app.selected = 0;

        let cmds = update(&mut app, key(KeyCode::Enter));

        assert_eq!(app.screen, Screen::Browser);
        assert_eq!(app.env, Some("prod".to_string()));
        assert_eq!(app.path, "/");
        assert!(app.loading);
        assert_eq!(cmds.len(), 1);
        assert!(matches!(&cmds[0], Cmd::Browse { project, env, path }
                if project == "proj" && env == "prod" && path == "/"));
    }

    // ---- Browser folder descent ----

    #[test]
    fn enter_on_folder_in_browser_descends_and_emits_load_browser() {
        let mut app = App::new();
        app.project = Some("proj".to_string());
        app.env = Some("prod".to_string());
        app.path = "/".to_string();
        app.screen = Screen::Browser;
        app.browser_items = vec![BrowserItem::Folder(folder("config", "/config"))];
        app.selected = 0;

        let cmds = update(&mut app, key(KeyCode::Enter));

        assert_eq!(app.path, "/config");
        assert!(app.loading);
        assert_eq!(cmds.len(), 1);
        assert!(matches!(&cmds[0], Cmd::Browse { project, env, path }
                if project == "proj" && env == "prod" && path == "/config"));
    }

    // ---- Browser secret placeholder ----

    #[test]
    fn enter_on_secret_in_browser_shows_placeholder_status() {
        let mut app = App::new();
        app.project = Some("proj".to_string());
        app.env = Some("prod".to_string());
        app.path = "/".to_string();
        app.screen = Screen::Browser;
        app.browser_items = vec![BrowserItem::Secret(secret("API_KEY"))];
        app.selected = 0;

        let cmds = update(&mut app, key(KeyCode::Enter));

        // Still on Browser screen
        assert_eq!(app.screen, Screen::Browser);
        // Status message set
        assert!(app.status.is_some());
        let s = app.status.as_deref().unwrap();
        assert!(s.contains("5.A.2"), "expected 5.A.2 mention, got: {s}");
        assert!(cmds.is_empty());
    }

    // ---- Esc / back navigation ----

    #[test]
    fn esc_from_environments_goes_back_to_projects() {
        let mut app = App::new();
        app.screen = Screen::Environments;
        app.project = Some("p".to_string());
        app.selected = 2;

        let cmds = update(&mut app, key(KeyCode::Esc));

        assert_eq!(app.screen, Screen::Projects);
        assert_eq!(app.project, None);
        assert_eq!(app.selected, 0);
        assert!(cmds.is_empty());
    }

    #[test]
    fn esc_from_browser_at_root_goes_to_environments() {
        let mut app = App::new();
        app.screen = Screen::Browser;
        app.path = "/".to_string();
        app.selected = 1;

        let cmds = update(&mut app, key(KeyCode::Esc));

        assert_eq!(app.screen, Screen::Environments);
        assert_eq!(app.selected, 0);
        assert!(cmds.is_empty());
    }

    #[test]
    fn esc_from_browser_subpath_pops_segment_and_reloads() {
        let mut app = App::new();
        app.project = Some("proj".to_string());
        app.env = Some("prod".to_string());
        app.path = "/foo/bar".to_string();
        app.screen = Screen::Browser;

        let cmds = update(&mut app, key(KeyCode::Esc));

        assert_eq!(app.path, "/foo");
        assert_eq!(app.screen, Screen::Browser);
        assert!(app.loading);
        assert_eq!(cmds.len(), 1);
        assert!(matches!(&cmds[0], Cmd::Browse { path, .. } if path == "/foo"));
    }

    #[test]
    fn h_is_alias_for_esc() {
        let mut app = App::new();
        app.screen = Screen::Environments;
        app.project = Some("p".to_string());

        update(&mut app, key(KeyCode::Char('h')));

        assert_eq!(app.screen, Screen::Projects);
    }

    // ---- Loaded payloads ----

    #[test]
    fn loaded_projects_populates_list_and_resets_selection() {
        let mut app = App::new();
        app.selected = 5; // pretend we were deep in a list

        let projs = vec![project("a"), project("b"), project("c")];
        update(&mut app, Msg::Loaded(Loaded::Projects(projs)));

        assert_eq!(app.projects.len(), 3);
        assert!(!app.loading);
        assert_eq!(app.selected, 0, "selection should be clamped to 0");
    }

    #[test]
    fn loaded_projects_clamps_selection_within_bounds() {
        let mut app = App::new();
        app.selected = 1;
        let projs = vec![project("only")];
        update(&mut app, Msg::Loaded(Loaded::Projects(projs)));
        assert_eq!(app.selected, 0);
    }

    #[test]
    fn failed_sets_status_and_clears_loading() {
        let mut app = App::new();
        app.loading = true;

        update(&mut app, Msg::Failed("something went wrong".to_string()));

        assert!(!app.loading);
        assert_eq!(app.status.as_deref(), Some("something went wrong"));
    }

    // ---- quit ----

    #[test]
    fn q_sets_should_quit() {
        let mut app = App::new();
        update(&mut app, key(KeyCode::Char('q')));
        assert!(app.should_quit);
    }

    #[test]
    fn quit_msg_sets_should_quit() {
        let mut app = App::new();
        update(&mut app, Msg::Quit);
        assert!(app.should_quit);
    }

    #[test]
    fn ctrl_c_sets_should_quit() {
        let mut app = App::new();
        update(&mut app, key_ctrl(KeyCode::Char('c')));
        assert!(app.should_quit);
    }

    // ---- help overlay ----

    #[test]
    fn question_mark_toggles_help() {
        let mut app = App::new();
        assert!(!app.show_help);
        update(&mut app, key(KeyCode::Char('?')));
        assert!(app.show_help);
        update(&mut app, key(KeyCode::Char('?')));
        assert!(!app.show_help);
    }

    // ---- path pop utility ----

    #[test]
    fn pop_path_segment_root_stays_root() {
        assert_eq!(pop_path_segment("/"), "/");
    }

    #[test]
    fn pop_path_segment_single_level() {
        assert_eq!(pop_path_segment("/foo"), "/");
    }

    #[test]
    fn pop_path_segment_two_levels() {
        assert_eq!(pop_path_segment("/foo/bar"), "/foo");
    }

    #[test]
    fn pop_path_segment_trailing_slash() {
        assert_eq!(pop_path_segment("/foo/bar/"), "/foo");
    }
}
