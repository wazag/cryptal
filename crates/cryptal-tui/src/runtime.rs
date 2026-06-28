//! I/O runtime: terminal lifecycle, tokio event loop, and async `Cmd` dispatch.
//!
//! This is the only module that performs I/O.  All state transitions are
//! delegated to `update::update`, all rendering to `view::view`.

use std::pin::Pin;
use std::time::Duration;

use crossterm::event::{Event, EventStream, KeyEventKind};
use futures_util::StreamExt as _;
use tokio::sync::mpsc;
use tokio::time::interval;

use cryptal_client::Client;
use cryptal_proto::{SecretDto, SecretWithValueDto, ServerEvent};

use crate::model::{App, Cmd, Loaded, Msg, RevealMode, SecretOnce};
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

/// Refresh the model's wall-clock, then render. `view` is render-only and must not
/// read the clock, so the only I/O layer (this runtime) stamps `app.now_ms` here and
/// the view consumes it (e.g. to mark dynamic-secret leases as expired).
fn redraw(terminal: &mut ratatui::DefaultTerminal, app: &mut App) -> std::io::Result<()> {
    app.now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    terminal.draw(|f| view(app, f))?;
    Ok(())
}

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

    // Try to subscribe to SSE live events.  If the daemon doesn't support it
    // (or the connection is TCP without event support), we gracefully degrade.
    #[allow(clippy::type_complexity)]
    let mut sse_stream: Option<
        Pin<
            Box<
                dyn futures_util::Stream<Item = Result<ServerEvent, cryptal_client::ClientError>>
                    + Send
                    + 'static,
            >,
        >,
    > = match client.subscribe_events().await {
        Ok(s) => Some(Box::pin(s)),
        Err(e) => {
            let _ = update(
                &mut app,
                Msg::Failed(format!("events: {e} (live feed disabled)")),
            );
            None
        }
    };

    // On startup: load projects (or seed from context).
    let initial_cmds = vec![Cmd::Projects];
    for cmd in initial_cmds {
        spawn_cmd(cmd, client.clone(), tx.clone());
    }

    // Initial draw.
    redraw(&mut terminal, &mut app)?;

    loop {
        tokio::select! {
            // Redraw tick (keeps loading spinner alive + periodic refresh)
            _ = tick.tick() => {
                redraw(&mut terminal, &mut app)?;
            }

            // Key / resize events from crossterm
            maybe_event = events.next() => {
                match maybe_event {
                    Some(Ok(Event::Key(key))) if key.kind == KeyEventKind::Press => {
                        let cmds = update(&mut app, Msg::Key(key));
                        for cmd in cmds {
                            spawn_cmd(cmd, client.clone(), tx.clone());
                        }
                        redraw(&mut terminal, &mut app)?;
                    }
                    Some(Ok(Event::Resize(_, _))) => {
                        redraw(&mut terminal, &mut app)?;
                    }
                    Some(Err(e)) => {
                        // I/O error reading events — surface as status message.
                        let cmds = update(&mut app, Msg::Failed(format!("input error: {e}")));
                        debug_assert!(cmds.is_empty());
                        redraw(&mut terminal, &mut app)?;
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
                redraw(&mut terminal, &mut app)?;
            }

            // SSE live event stream — only polled when the stream is active.
            sse_event = async {
                match sse_stream {
                    Some(ref mut s) => s.next().await,
                    None => std::future::pending().await,
                }
            } => {
                match sse_event {
                    Some(Ok(event)) => {
                        let cmds = update(&mut app, Msg::Event(event));
                        debug_assert!(cmds.is_empty());
                        redraw(&mut terminal, &mut app)?;
                    }
                    Some(Err(e)) => {
                        sse_stream = None;
                        let _ = update(
                            &mut app,
                            Msg::Failed(format!("events disconnected: {e}")),
                        );
                        redraw(&mut terminal, &mut app)?;
                    }
                    None => {
                        // Stream ended cleanly.
                        sse_stream = None;
                        app.status = Some("events stream ended".to_string());
                        redraw(&mut terminal, &mut app)?;
                    }
                }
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

        Cmd::LoadSecretDetail {
            project,
            env,
            path,
            name,
        } => match client
            .list_versions_for_secret(&project, &env, &path, &name)
            .await
        {
            Ok(resp) => Msg::Loaded(Loaded::SecretDetail {
                versions: resp.versions,
            }),
            Err(e) => Msg::Failed(format!("load secret detail: {e}")),
        },

        Cmd::Reveal {
            project,
            env,
            path,
            name,
            mode,
        } => {
            let result = match mode {
                RevealMode::Raw => client
                    .get_secret(&project, &env, &path, &name, false, false)
                    .await
                    .map(|s| s.value),
                RevealMode::Resolved => client
                    .get_secret_resolved(&project, &env, &path, &name)
                    .await
                    .map(|s| s.value),
                RevealMode::Expanded => client
                    .get_secret_expanded(&project, &env, &path, &name, true)
                    .await
                    .map(|s| s.value),
            };
            match result {
                Ok(value) => Msg::Loaded(Loaded::Reveal(value)),
                Err(e) => Msg::Failed(format!("reveal: {e}")),
            }
        }

        Cmd::LoadAudit {
            project,
            limit,
            offset,
        } => {
            match client
                .list_audit_events(
                    project.as_deref(),
                    None,
                    None,
                    None,
                    None,
                    Some(limit),
                    Some(offset),
                )
                .await
            {
                Ok(resp) => Msg::Loaded(Loaded::Audit(resp.events)),
                Err(e) => Msg::Failed(format!("load audit: {e}")),
            }
        }

        Cmd::PutSecret {
            project,
            env,
            path,
            name,
            value,
        } => {
            match client
                .put_secret(&project, &env, &path, &name, &value, None)
                .await
            {
                Ok(_dto) => Msg::Saved(format!("set {name}")), // drop returned plaintext
                Err(e) => Msg::Failed(format!("set secret: {e}")),
            }
        }

        Cmd::CreateFolder {
            project,
            env,
            parent_path,
            name,
        } => match client
            .create_folder(&project, &env, &parent_path, &name)
            .await
        {
            Ok(_) => Msg::Saved(format!("created folder {name}")),
            Err(e) => Msg::Failed(format!("create folder: {e}")),
        },

        Cmd::DeleteSecret {
            project,
            env,
            path,
            name,
        } => match client.delete_secret(&project, &env, &path, &name).await {
            Ok(()) => Msg::Saved(format!("deleted {name}")),
            Err(e) => Msg::Failed(format!("delete secret: {e}")),
        },

        Cmd::RestoreVersion {
            project,
            env,
            path,
            name,
            version,
        } => {
            match client
                .restore_secret_version(&project, &env, &path, &name, version, None)
                .await
            {
                Ok(_) => Msg::Saved(format!("restored {name} to v{version}")),
                Err(e) => Msg::Failed(format!("restore version: {e}")),
            }
        }

        Cmd::LoadMembers { project } => match client.list_members(project.as_deref()).await {
            Ok(resp) => Msg::Loaded(Loaded::Members(resp.members)),
            Err(e) => Msg::Failed(format!("load members: {e}")),
        },

        Cmd::LoadIdentities => match client.list_identities().await {
            Ok(resp) => Msg::Loaded(Loaded::Identities(resp.identities)),
            Err(e) => Msg::Failed(format!("load identities: {e}")),
        },

        Cmd::LoadRotation => match client.rotation_status().await {
            Ok(resp) => Msg::Loaded(Loaded::Rotation(resp)),
            Err(e) => Msg::Failed(format!("load rotation status: {e}")),
        },

        Cmd::LoadTokens { identity_id } => match client.list_tokens(&identity_id).await {
            Ok(resp) => Msg::Loaded(Loaded::Tokens(resp.tokens)),
            Err(e) => Msg::Failed(format!("load tokens: {e}")),
        },

        Cmd::LoadDynamic { project } => {
            let (p, l) = tokio::join!(
                client.dynamic_list_providers(&project),
                client.dynamic_list_leases(&project, true),
            );
            match (p, l) {
                (Ok(pr), Ok(le)) => Msg::Loaded(Loaded::Dynamic {
                    providers: pr.providers,
                    leases: le.leases,
                }),
                (Err(e), _) => Msg::Failed(format!("load dynamic providers: {e}")),
                (_, Err(e)) => Msg::Failed(format!("load dynamic leases: {e}")),
            }
        }

        Cmd::CreateIdentity { name, kind } => match client.create_identity(&name, &kind).await {
            Ok(id) => Msg::Saved(format!("created identity {}", id.name)),
            Err(e) => Msg::Failed(format!("create identity: {e}")),
        },

        Cmd::DeleteIdentity { id } => match client.delete_identity(&id).await {
            Ok(()) => Msg::Saved(format!("deleted identity {id}")),
            Err(e) => Msg::Failed(format!("delete identity: {e}")),
        },

        Cmd::AssignMember {
            project,
            identity_id,
            role,
        } => match client
            .assign_member(project.as_deref(), &identity_id, &role)
            .await
        {
            Ok(_) => Msg::Saved(format!("assigned {role} to {identity_id}")),
            Err(e) => Msg::Failed(format!("assign member: {e}")),
        },

        Cmd::RemoveMember {
            project,
            identity_id,
            role,
        } => match client
            .remove_member(project.as_deref(), &identity_id, Some(&role))
            .await
        {
            Ok(()) => Msg::Saved(format!("removed {role} from {identity_id}")),
            Err(e) => Msg::Failed(format!("remove member: {e}")),
        },

        Cmd::MintToken {
            identity_id,
            scope,
            expires_days,
        } => {
            // Convert days → absolute epoch-ms.  Clock read is allowed in runtime.
            let expires_at = expires_days.map(|d| {
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|dur| dur.as_millis() as i64)
                    .unwrap_or(0);
                now_ms + d * 86_400_000
            });
            match client.mint_token(&identity_id, &scope, expires_at).await {
                Ok(resp) => {
                    // resp.token flows ONLY into SecretOnce.value — never into
                    // a Saved/Failed string, a log, or the extra vec.
                    Msg::SecretMinted(SecretOnce {
                        title: "Access token minted".into(),
                        label: "token".into(),
                        value: resp.token,
                        extra: vec![
                            ("id".into(), resp.meta.id),
                            ("scope".into(), resp.meta.scope.join(",")),
                            (
                                "expires".into(),
                                resp.meta
                                    .expires_at
                                    .map(|e| e.to_string())
                                    .unwrap_or_else(|| "never".into()),
                            ),
                        ],
                    })
                }
                Err(e) => Msg::Failed(format!("mint token: {e}")),
            }
        }

        Cmd::RevokeToken { token_id } => match client.revoke_token(&token_id).await {
            Ok(()) => Msg::Saved(format!("revoked token {token_id}")),
            Err(e) => Msg::Failed(format!("revoke token: {e}")),
        },

        Cmd::PutProvider {
            project,
            name,
            kind,
            ttl,
            dsn,
            creation_sql,
            revocation_sql,
        } => {
            match client
                .dynamic_put_provider(
                    &project,
                    &name,
                    &kind,
                    ttl,
                    &dsn,
                    creation_sql.as_deref(),
                    revocation_sql.as_deref(),
                )
                .await
            {
                // Drop returned ProviderConfigView; never echo dsn/sql in status.
                Ok(_) => Msg::Saved(format!("saved provider {name}")),
                Err(e) => Msg::Failed(format!("put provider: {e}")),
            }
        }

        Cmd::DeleteProvider { project, name } => {
            match client.dynamic_delete_provider(&project, &name).await {
                Ok(()) => Msg::Saved(format!("deleted provider {name}")),
                Err(e) => Msg::Failed(format!("delete provider: {e}")),
            }
        }

        Cmd::IssueCreds {
            project,
            provider,
            ttl,
        } => match client.dynamic_issue_creds(&project, &provider, ttl).await {
            Ok(resp) => Msg::SecretMinted(SecretOnce {
                title: "Dynamic credentials issued".into(),
                label: "password".into(),
                // password flows ONLY into SecretOnce.value — never into extra, Saved, Failed, or logs.
                value: resp.password,
                extra: vec![
                    ("username".into(), resp.username),
                    ("expires".into(), resp.expires_at.to_string()),
                ],
            }),
            Err(e) => Msg::Failed(format!("issue creds: {e}")),
        },

        Cmd::RevokeLease { project, lease_id } => {
            match client.dynamic_revoke_lease(&project, &lease_id).await {
                Ok(()) => Msg::Saved(format!("revoked lease {lease_id}")),
                Err(e) => Msg::Failed(format!("revoke lease: {e}")),
            }
        }

        Cmd::RotateKmsKey => match client.rotate_kms_key().await {
            Ok(resp) => Msg::Saved(format!("re-wrapped {} project DEKs", resp.rotated_projects)),
            Err(e) => Msg::Failed(format!("rotate kms: {e}")),
        },

        Cmd::RotateRootKey => match client.rotate_root_key(None).await {
            Ok(resp) => {
                if resp.persisted {
                    Msg::Saved("root key rotated and persisted to root.key".into())
                } else {
                    match resp.new_root_key {
                        Some(key) => {
                            // key flows ONLY into SecretOnce.value — never into
                            // a Saved/Failed string, a log, or the extra vec.
                            Msg::SecretMinted(SecretOnce {
                                title: "New root key — SAVE NOW".into(),
                                label: "root key".into(),
                                value: key,
                                extra: vec![
                                    ("persisted".into(), "false".into()),
                                    ("action".into(), "set CRYPTAL_ROOT_KEY and restart".into()),
                                ],
                            })
                        }
                        None => Msg::Saved("root key rotated".into()),
                    }
                }
            }
            Err(e) => Msg::Failed(format!("rotate root key: {e}")),
        },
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
