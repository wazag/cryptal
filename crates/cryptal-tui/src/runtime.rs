//! I/O runtime: terminal lifecycle, tokio event loop, and async `Cmd` dispatch.
//!
//! This is the only module that performs I/O.  All state transitions are
//! delegated to `update::update`, all rendering to `view::view`.

use std::time::Duration;

use crossterm::event::{Event, EventStream, KeyEventKind};
use futures_util::StreamExt as _;
use tokio::sync::mpsc;
use tokio::time::interval;

use cryptal_client::Client;
use cryptal_proto::{SecretDto, SecretWithValueDto};

use crate::model::{App, Cmd, Loaded, Msg};
use crate::update::update;
use crate::view::view;

// ---------------------------------------------------------------------------
// Terminal guard — ensures raw mode / alt screen are restored on drop/panic
// ---------------------------------------------------------------------------

/// RAII guard that restores the terminal on drop (normal exit, error, or panic).
struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        // Best-effort restore — ratatui::restore() returns () so we just call it.
        ratatui::restore();
    }
}

// ---------------------------------------------------------------------------
// Public entry point
// ---------------------------------------------------------------------------

/// Run the TUI event loop.
///
/// - `client` must already be built and connected.
/// - `app` should have context pre-seeded from CLI flags if available.
pub async fn run(client: Client, mut app: App) -> anyhow::Result<()> {
    // Install a panic hook that restores the terminal before unwinding.
    // We keep the original hook so it still prints the panic message.
    let original_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        // Restore terminal state so the panic message is visible.
        ratatui::restore();
        original_hook(info);
    }));

    // Initialise terminal: raw mode + alternate screen.
    let mut terminal = ratatui::init();

    // The guard ensures `ratatui::restore()` is called even if we return via `?`.
    let _guard = TerminalGuard;

    // Channel for completed async `Cmd` results.
    let (tx, mut rx) = mpsc::channel::<Msg>(64);

    // Redraw tick (250 ms): keeps the "Loading…" spinner from going stale.
    let mut tick = interval(Duration::from_millis(250));

    // Crossterm async event stream.
    let mut events = EventStream::new();

    // On startup: load projects (or seed from context).
    // --- 5.A.2 seam: SSE stream would be started here via subscribe_events() ---
    let initial_cmds = vec![Cmd::Projects];
    for cmd in initial_cmds {
        spawn_cmd(cmd, client.clone(), tx.clone());
    }

    // Initial draw.
    terminal.draw(|f| view(&app, f))?;

    loop {
        tokio::select! {
            // Redraw tick (keeps loading spinner alive + periodic refresh)
            _ = tick.tick() => {
                terminal.draw(|f| view(&app, f))?;
            }

            // Key / resize events from crossterm
            maybe_event = events.next() => {
                match maybe_event {
                    Some(Ok(Event::Key(key))) if key.kind == KeyEventKind::Press => {
                        let cmds = update(&mut app, Msg::Key(key));
                        for cmd in cmds {
                            spawn_cmd(cmd, client.clone(), tx.clone());
                        }
                        terminal.draw(|f| view(&app, f))?;
                    }
                    Some(Ok(Event::Resize(_, _))) => {
                        terminal.draw(|f| view(&app, f))?;
                    }
                    Some(Err(e)) => {
                        // I/O error reading events — surface as status message.
                        let cmds = update(&mut app, Msg::Failed(format!("input error: {e}")));
                        debug_assert!(cmds.is_empty());
                        terminal.draw(|f| view(&app, f))?;
                    }
                    _ => {}
                }
            }

            // Results from spawned async commands (Loaded / Failed / Quit)
            Some(msg) = rx.recv() => {
                let cmds = update(&mut app, msg);
                for cmd in cmds {
                    spawn_cmd(cmd, client.clone(), tx.clone());
                }
                terminal.draw(|f| view(&app, f))?;
            }
        }

        if app.should_quit {
            break;
        }
    }

    // `_guard` drops here, restoring the terminal.
    Ok(())
}

// ---------------------------------------------------------------------------
// Command executor
// ---------------------------------------------------------------------------

/// Spawn an async task to execute `cmd` and send the result back via `tx`.
fn spawn_cmd(cmd: Cmd, client: Client, tx: mpsc::Sender<Msg>) {
    tokio::spawn(async move {
        let msg = execute_cmd(cmd, &client).await;
        // If the receiver has dropped (app quitting), silently discard.
        let _ = tx.send(msg).await;
    });
}

/// Execute a single `Cmd` against the `Client` and return a `Msg`.
async fn execute_cmd(cmd: Cmd, client: &Client) -> Msg {
    match cmd {
        Cmd::Projects => match client.list_projects().await {
            Ok(resp) => Msg::Loaded(Loaded::Projects(resp.projects)),
            Err(e) => Msg::Failed(format!("load projects: {e}")),
        },

        Cmd::Environments(project) => match client.list_environments(&project).await {
            Ok(resp) => Msg::Loaded(Loaded::Environments(resp.environments)),
            Err(e) => Msg::Failed(format!("load environments: {e}")),
        },

        Cmd::Browse { project, env, path } => {
            // Run both requests concurrently.
            let (folders_res, secrets_res) = tokio::join!(
                client.list_folders(&project, &env, &path),
                client.list_secrets(&project, &env, &path, false, false, &[], false),
            );

            match (folders_res, secrets_res) {
                (Ok(f), Ok(s)) => {
                    // Convert SecretWithValueDto → SecretDto (drop the value —
                    // we never need it in navigation; secrets are display-name only).
                    let secrets: Vec<SecretDto> =
                        s.secrets.into_iter().map(into_secret_dto).collect();
                    Msg::Loaded(Loaded::Browser {
                        folders: f.folders,
                        secrets,
                    })
                }
                (Err(e), _) => Msg::Failed(format!("load folders: {e}")),
                (_, Err(e)) => Msg::Failed(format!("load secrets: {e}")),
            }
        }
    }
}

/// Convert a `SecretWithValueDto` (which contains the plaintext value) into a
/// `SecretDto` (metadata only).  The value is immediately dropped — we never
/// store or display secret values in the navigation flow.
fn into_secret_dto(s: SecretWithValueDto) -> SecretDto {
    SecretDto {
        id: s.id,
        folder_id: s.folder_id,
        path: s.path,
        name: s.name,
        current_version: s.current_version,
        created_at: s.created_at,
        updated_at: s.updated_at,
    }
}
