//! Pure state transitions.  No I/O — takes an `App` + `Msg`, mutates `App`,
//! returns the list of async `Cmd`s the runtime must execute.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::model::{
    ADMIN_MENU, App, BrowserItem, Cmd, ConfirmAction, ConfirmState, DynFocus, EVENTS_CAP,
    FieldKind, FormAction, FormField, FormState, InputAction, InputState, Loaded, Msg, RevealMode,
    Screen,
};

/// Upper bound for the help-overlay scroll offset. The view clamps further to the
/// actual (content − viewport) height; this just prevents unbounded growth from
/// repeated key presses. Comfortably exceeds the help content length.
const HELP_MAX_SCROLL: u16 = 60;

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
            app.status_is_error = true;
            vec![]
        }
        Msg::Saved(s) => {
            app.loading = false;
            app.status = Some(s);
            app.status_is_error = false;
            app.input = None;
            app.confirm = None;
            // Kick off a refresh of the current screen so the change shows.
            // refresh_current sets loading=true, which is correct for the
            // next render cycle — but we set it to false first so the status
            // line can paint briefly before the spinner appears.
            refresh_current(app)
        }
        Msg::SecretMinted(s) => {
            app.loading = false;
            app.status_is_error = false;
            app.secret_once = Some(s);
            app.form = None;
            // The underlying list changed (new token / rotation), so refresh.
            refresh_current(app)
        }
        Msg::Event(event) => {
            // Push to the ring buffer; evict oldest if full.
            app.events.push_back(event.clone());
            if app.events.len() > EVENTS_CAP {
                app.events.pop_front();
            }

            // Set changed_hint when the event matches the current view.
            let project = app.project.as_deref().unwrap_or("");
            let env = app.env.as_deref().unwrap_or("");
            if event.project == project && event.env == env {
                match &app.screen {
                    Screen::Browser => {
                        if event.path.starts_with(app.path.as_str()) {
                            app.changed_hint = true;
                        }
                    }
                    Screen::SecretDetail => {
                        let detail_path = app
                            .detail_secret
                            .as_ref()
                            .map(|s| s.path.as_str())
                            .unwrap_or("");
                        let detail_name = app
                            .detail_secret
                            .as_ref()
                            .map(|s| s.name.as_str())
                            .unwrap_or("");
                        if event.path == detail_path && event.name == detail_name {
                            app.changed_hint = true;
                        }
                    }
                    _ => {}
                }
            }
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
    // ----- secret_once overlay: ANY key (including Ctrl-C) dismisses the
    // one-time secret rather than quitting or acting on the underlying screen.
    // This ensures a freshly-minted secret can always be copied and dismissed.
    if app.secret_once.is_some() {
        app.secret_once = None;
        return vec![];
    }

    // Ctrl-C always quits regardless of screen.
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
        app.clear_reveal();
        app.should_quit = true;
        return vec![];
    }

    // ----- form overlay: route all keys to the form while it is open -----
    if app.form.is_some() {
        match key.code {
            KeyCode::Esc => {
                app.form = None;
            }
            KeyCode::Enter => return submit_form(app),
            KeyCode::Tab | KeyCode::Down => form_focus_next(app),
            KeyCode::BackTab | KeyCode::Up => form_focus_prev(app),
            KeyCode::Left => form_select_prev(app),
            KeyCode::Right => form_select_next(app),
            KeyCode::Backspace => form_text_backspace(app),
            KeyCode::Char(c) => form_text_input(app, c),
            _ => {}
        }
        return vec![];
    }

    // ----- input overlay: route all keys to the buffer while it is open -----
    if app.input.is_some() {
        match key.code {
            KeyCode::Esc => {
                app.input = None; // cancel, drop buffer
            }
            KeyCode::Backspace => {
                if let Some(i) = app.input.as_mut() {
                    i.buffer.pop();
                }
            }
            KeyCode::Char(c) => {
                if let Some(i) = app.input.as_mut() {
                    i.buffer.push(c);
                }
            }
            KeyCode::Enter => return submit_input(app),
            _ => {}
        }
        return vec![];
    }

    // ----- confirm overlay: route y/n/Esc while it is open -----
    if app.confirm.is_some() {
        match key.code {
            KeyCode::Char('y') | KeyCode::Char('Y') => return submit_confirm(app),
            KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                app.confirm = None;
            }
            _ => {}
        }
        return vec![];
    }

    // ----- filter input mode: route chars to the filter buffer -----
    if app.filter_input_mode {
        match key.code {
            KeyCode::Esc => {
                app.filter_input_mode = false;
                app.filter = None; // Cancel clears filter
            }
            KeyCode::Enter => {
                app.filter_input_mode = false;
                // Keep filter active
            }
            KeyCode::Backspace => {
                if let Some(ref mut f) = app.filter {
                    f.pop();
                }
            }
            KeyCode::Char(c) => {
                if let Some(ref mut f) = app.filter {
                    f.push(c);
                }
            }
            _ => {}
        }
        return vec![];
    }

    // ----- help overlay: scroll keys + close while it is open -----
    if app.show_help {
        match key.code {
            KeyCode::Char('?') | KeyCode::Esc | KeyCode::Char('q') => {
                app.show_help = false;
                app.help_scroll = 0;
            }
            KeyCode::Down | KeyCode::Char('j') => {
                app.help_scroll = (app.help_scroll + 1).min(HELP_MAX_SCROLL);
            }
            KeyCode::Up | KeyCode::Char('k') => {
                app.help_scroll = app.help_scroll.saturating_sub(1);
            }
            KeyCode::PageDown => {
                app.help_scroll = (app.help_scroll + 10).min(HELP_MAX_SCROLL);
            }
            KeyCode::PageUp => {
                app.help_scroll = app.help_scroll.saturating_sub(10);
            }
            KeyCode::Char('g') | KeyCode::Home => app.help_scroll = 0,
            KeyCode::Char('G') | KeyCode::End => app.help_scroll = HELP_MAX_SCROLL,
            _ => {}
        }
        return vec![];
    }

    match key.code {
        // ---- quit ----
        KeyCode::Char('q') => {
            app.clear_reveal();
            app.should_quit = true;
            vec![]
        }

        // ---- help overlay ----
        KeyCode::Char('?') => {
            app.show_help = true;
            app.help_scroll = 0;
            vec![]
        }

        // ---- enter filter mode ----
        KeyCode::Char('/') => {
            app.filter_input_mode = true;
            app.filter = Some(String::new());
            vec![]
        }

        // ---- toggle live feed pane ----
        KeyCode::Char('e') => {
            app.show_feed = !app.show_feed;
            vec![]
        }

        // ---- Tab on DynamicSecrets — toggle focus between Providers and Leases ----
        KeyCode::Tab if app.screen == Screen::DynamicSecrets => {
            app.dyn_focus = match app.dyn_focus {
                DynFocus::Providers => DynFocus::Leases,
                DynFocus::Leases => DynFocus::Providers,
            };
            app.selected = 0;
            vec![]
        }

        // ---- 'i' on DynamicSecrets — issue creds for the selected provider ----
        KeyCode::Char('i') if app.screen == Screen::DynamicSecrets => {
            if app.dyn_focus != DynFocus::Providers {
                app.status = Some("switch to providers (Tab) to issue creds".to_string());
                return vec![];
            }
            let Some(project) = app.project.clone() else {
                app.status = Some("no project context".to_string());
                return vec![];
            };
            let Some(p) = app.dyn_providers.get(app.selected) else {
                return vec![];
            };
            let provider = p.name.clone();
            app.loading = true;
            app.status = None;
            vec![Cmd::IssueCreds {
                project,
                provider,
                ttl: None,
            }]
        }

        // ---- 'D' on DynamicSecrets — delete the selected provider (confirm gate) ----
        KeyCode::Char('D') if app.screen == Screen::DynamicSecrets => {
            if app.dyn_focus != DynFocus::Providers {
                // Only makes sense on a provider row
                return vec![];
            }
            let Some(project) = app.project.clone() else {
                app.status = Some("no project context".to_string());
                return vec![];
            };
            let Some(p) = app.dyn_providers.get(app.selected) else {
                return vec![];
            };
            let name = p.name.clone();
            app.confirm = Some(ConfirmState {
                prompt: format!("Delete provider '{name}'? (y/N)"),
                action: ConfirmAction::DeleteProvider { project, name },
            });
            vec![]
        }

        // ---- 'x' on DynamicSecrets — revoke the selected lease (confirm gate) ----
        KeyCode::Char('x') if app.screen == Screen::DynamicSecrets => {
            if app.dyn_focus != DynFocus::Leases {
                app.status = Some("switch to leases (Tab) to revoke".to_string());
                return vec![];
            }
            let Some(project) = app.project.clone() else {
                app.status = Some("no project context".to_string());
                return vec![];
            };
            let Some(l) = app.dyn_leases.get(app.selected) else {
                return vec![];
            };
            let lease_id = l.id.clone();
            app.confirm = Some(ConfirmState {
                prompt: format!("Revoke lease {lease_id}? (y/N)"),
                action: ConfirmAction::RevokeLease { project, lease_id },
            });
            vec![]
        }

        // ---- 'a' on DynamicSecrets — open put-provider form ----
        KeyCode::Char('a') if app.screen == Screen::DynamicSecrets => {
            let Some(project) = app.project.clone() else {
                app.status = Some("no project — open a project first".to_string());
                return vec![];
            };
            app.form = Some(FormState {
                title: "New dynamic provider".into(),
                fields: vec![
                    FormField {
                        label: "name".into(),
                        value: String::new(),
                        kind: FieldKind::Text { secret: false },
                        optional: false,
                    },
                    FormField {
                        label: "kind".into(),
                        value: "postgres".into(),
                        kind: FieldKind::Select {
                            options: vec!["postgres".into()],
                        },
                        optional: false,
                    },
                    FormField {
                        label: "default ttl (secs)".into(),
                        value: "3600".into(),
                        kind: FieldKind::Text { secret: false },
                        optional: false,
                    },
                    FormField {
                        label: "admin DSN".into(),
                        value: String::new(),
                        kind: FieldKind::Text { secret: true },
                        optional: false,
                    },
                    FormField {
                        label: "creation SQL (optional)".into(),
                        value: String::new(),
                        kind: FieldKind::Text { secret: false },
                        optional: true,
                    },
                    FormField {
                        label: "revocation SQL (optional)".into(),
                        value: String::new(),
                        kind: FieldKind::Text { secret: false },
                        optional: true,
                    },
                ],
                focused: 0,
                action: FormAction::PutProvider { project },
            });
            vec![]
        }

        // ---- 'a' on Tokens — mint token for the current identity ----
        KeyCode::Char('a') if app.screen == Screen::Tokens => {
            let Some(identity) = app.tokens_identity.clone() else {
                app.status = Some("no identity selected".to_string());
                return vec![];
            };
            app.form = Some(FormState {
                title: format!("Mint token for {}", identity.name),
                fields: vec![
                    FormField {
                        label: "scope (comma-separated)".into(),
                        value: String::new(),
                        kind: FieldKind::Text { secret: false },
                        optional: false,
                    },
                    FormField {
                        label: "expires (days, blank=never)".into(),
                        value: String::new(),
                        kind: FieldKind::Text { secret: false },
                        optional: true,
                    },
                ],
                focused: 0,
                action: FormAction::MintToken {
                    identity_id: identity.id.clone(),
                },
            });
            vec![]
        }

        // ---- 'a' on Identities — open create-identity form ----
        KeyCode::Char('a') if app.screen == Screen::Identities => {
            app.form = Some(FormState {
                title: "New identity".into(),
                fields: vec![
                    FormField {
                        label: "name".into(),
                        value: String::new(),
                        kind: FieldKind::Text { secret: false },
                        optional: false,
                    },
                    FormField {
                        label: "kind".into(),
                        value: "user".into(),
                        kind: FieldKind::Text { secret: false },
                        optional: true,
                    },
                ],
                focused: 0,
                action: FormAction::CreateIdentity,
            });
            vec![]
        }

        // ---- 'a' on Members — open assign-member form ----
        KeyCode::Char('a') if app.screen == Screen::Members => {
            app.form = Some(FormState {
                title: "Assign member".into(),
                fields: vec![
                    FormField {
                        label: "identity_id".into(),
                        value: String::new(),
                        kind: FieldKind::Text { secret: false },
                        optional: false,
                    },
                    FormField {
                        label: "role".into(),
                        value: "member".into(),
                        kind: FieldKind::Select {
                            options: vec![
                                "viewer".into(),
                                "member".into(),
                                "admin".into(),
                                "owner".into(),
                            ],
                        },
                        optional: false,
                    },
                ],
                focused: 0,
                action: FormAction::AssignMember {
                    project: app.project.clone(),
                },
            });
            vec![]
        }

        // ---- jump to Audit screen ----
        KeyCode::Char('a') => {
            app.clear_reveal();
            app.screen = Screen::Audit;
            app.selected = 0;
            app.audit_offset = 0;
            app.loading = true;
            app.status = None;
            vec![Cmd::LoadAudit {
                project: app.project.clone(),
                limit: app.audit_limit,
                offset: 0,
            }]
        }

        // ---- jump to Admin hub ----
        KeyCode::Char('m') => {
            app.clear_reveal();
            app.screen = Screen::Admin;
            app.selected = 0;
            app.status = None;
            vec![]
        }

        // ---- 'R' — re-fetch current screen data ----
        KeyCode::Char('R') => {
            app.changed_hint = false;
            refresh_current(app)
        }

        // ---- reveal on SecretDetail ----
        KeyCode::Char('r') if app.screen == Screen::SecretDetail => {
            if app.reveal.is_some() {
                app.clear_reveal();
                return vec![];
            }
            let Some(s) = &app.detail_secret else {
                return vec![];
            };
            let project = app.project.clone().unwrap_or_default();
            let env = app.env.clone().unwrap_or_default();
            let path = s.path.clone();
            let name = s.name.clone();
            let mode = app.reveal_mode.clone();
            vec![Cmd::Reveal {
                project,
                env,
                path,
                name,
                mode,
            }]
        }

        // ---- cycle reveal mode on SecretDetail ----
        KeyCode::Char('i') if app.screen == Screen::SecretDetail => {
            app.reveal_mode = match app.reveal_mode {
                RevealMode::Raw => RevealMode::Resolved,
                RevealMode::Resolved => RevealMode::Expanded,
                RevealMode::Expanded => RevealMode::Raw,
            };
            // If currently revealed, re-reveal with the new mode.
            if app.reveal.is_some() {
                app.clear_reveal();
                let Some(s) = &app.detail_secret else {
                    return vec![];
                };
                let project = app.project.clone().unwrap_or_default();
                let env = app.env.clone().unwrap_or_default();
                let path = s.path.clone();
                let name = s.name.clone();
                let mode = app.reveal_mode.clone();
                return vec![Cmd::Reveal {
                    project,
                    env,
                    path,
                    name,
                    mode,
                }];
            }
            vec![]
        }

        // ---- new secret (Browser only) ----
        KeyCode::Char('n') if app.screen == Screen::Browser => {
            app.input = Some(InputState {
                prompt: "New secret name".to_string(),
                buffer: String::new(),
                action: InputAction::NewSecretName,
                secret: false,
            });
            vec![]
        }

        // ---- new folder (Browser only) ----
        KeyCode::Char('N') if app.screen == Screen::Browser => {
            app.input = Some(InputState {
                prompt: "New folder name".to_string(),
                buffer: String::new(),
                action: InputAction::NewFolderName,
                secret: false,
            });
            vec![]
        }

        // ---- set/edit secret value (SecretDetail only) ----
        KeyCode::Char('s') if app.screen == Screen::SecretDetail => {
            let Some(s) = &app.detail_secret else {
                return vec![];
            };
            let name = s.name.clone();
            app.input = Some(InputState {
                prompt: "Value".to_string(),
                buffer: String::new(),
                action: InputAction::SecretValue { name },
                secret: true,
            });
            vec![]
        }

        // ---- 'd' on Tokens — revoke the selected token ----
        KeyCode::Char('d') if app.screen == Screen::Tokens => {
            if let Some(t) = app.tokens.get(app.selected) {
                app.confirm = Some(ConfirmState {
                    prompt: format!("Revoke token {}? (y/N)", t.id),
                    action: ConfirmAction::RevokeToken {
                        token_id: t.id.clone(),
                    },
                });
            }
            vec![]
        }

        // ---- 'd' on Identities — delete selected identity ----
        KeyCode::Char('d') if app.screen == Screen::Identities => {
            if let Some(id_dto) = app.identities.get(app.selected) {
                app.confirm = Some(ConfirmState {
                    prompt: format!("Delete identity '{}' ({})? (y/N)", id_dto.name, id_dto.id),
                    action: ConfirmAction::DeleteIdentity {
                        id: id_dto.id.clone(),
                        name: id_dto.name.clone(),
                    },
                });
            }
            vec![]
        }

        // ---- 'd' on Members — remove selected member ----
        KeyCode::Char('d') if app.screen == Screen::Members => {
            if let Some(m) = app.members.get(app.selected) {
                app.confirm = Some(ConfirmState {
                    prompt: format!(
                        "Remove {} role '{}' from {}? (y/N)",
                        m.project.as_deref().unwrap_or("instance"),
                        m.role,
                        m.identity_id
                    ),
                    action: ConfirmAction::RemoveMember {
                        project: m.project.clone(),
                        identity_id: m.identity_id.clone(),
                        role: m.role.clone(),
                    },
                });
            }
            vec![]
        }

        // ---- delete selected secret (Browser only) ----
        KeyCode::Char('d') if app.screen == Screen::Browser => {
            match app.browser_items.get(app.selected) {
                Some(BrowserItem::Secret(s)) => {
                    let name = s.name.clone();
                    let path = s.path.clone();
                    app.confirm = Some(ConfirmState {
                        prompt: format!("Delete secret '{name}'? (y/N)"),
                        action: ConfirmAction::DeleteSecret {
                            project: app.project.clone().unwrap_or_default(),
                            env: app.env.clone().unwrap_or_default(),
                            path,
                            name,
                        },
                    });
                }
                Some(BrowserItem::Folder(_)) | None => {
                    app.status = Some("select a secret to delete".to_string());
                }
            }
            vec![]
        }

        // ---- delete current secret (SecretDetail only) ----
        KeyCode::Char('d') if app.screen == Screen::SecretDetail => {
            if let Some(s) = &app.detail_secret {
                let name = s.name.clone();
                let path = s.path.clone();
                app.confirm = Some(ConfirmState {
                    prompt: format!("Delete secret '{name}'? (y/N)"),
                    action: ConfirmAction::DeleteSecret {
                        project: app.project.clone().unwrap_or_default(),
                        env: app.env.clone().unwrap_or_default(),
                        path,
                        name,
                    },
                });
            }
            vec![]
        }

        // ---- restore selected version (SecretDetail only) ----
        KeyCode::Char('u') if app.screen == Screen::SecretDetail => {
            let secret_info = app
                .detail_secret
                .as_ref()
                .map(|s| (s.name.clone(), s.path.clone()));
            let version = app.detail_versions.get(app.selected).map(|v| v.version);
            if let (Some((name, path)), Some(version)) = (secret_info, version) {
                app.confirm = Some(ConfirmState {
                    prompt: format!("Restore '{name}' to version {version}? (y/N)"),
                    action: ConfirmAction::RestoreVersion {
                        project: app.project.clone().unwrap_or_default(),
                        env: app.env.clone().unwrap_or_default(),
                        path,
                        name,
                        version,
                    },
                });
            }
            vec![]
        }

        // ---- 'k' on Rotation — rotate KMS key (via confirm) ----
        KeyCode::Char('k') if app.screen == Screen::Rotation => {
            app.confirm = Some(ConfirmState {
                prompt: "Rotate KMS key? Re-wraps all project DEKs. (y/N)".to_string(),
                action: ConfirmAction::RotateKms,
            });
            vec![]
        }

        // ---- 'o' on Rotation — rotate root key (via confirm) ----
        KeyCode::Char('o') if app.screen == Screen::Rotation => {
            app.confirm = Some(ConfirmState {
                prompt: "Rotate ROOT key? All data stays encrypted; you must save the new key if returned. (y/N)".to_string(),
                action: ConfirmAction::RotateRoot,
            });
            vec![]
        }

        // ---- Audit pagination ----
        KeyCode::Char('n') if app.screen == Screen::Audit => {
            app.audit_offset += app.audit_limit;
            app.loading = true;
            vec![Cmd::LoadAudit {
                project: app.project.clone(),
                limit: app.audit_limit,
                offset: app.audit_offset,
            }]
        }
        KeyCode::Char('p') if app.screen == Screen::Audit => {
            app.audit_offset = (app.audit_offset - app.audit_limit).max(0);
            app.loading = true;
            vec![Cmd::LoadAudit {
                project: app.project.clone(),
                limit: app.audit_limit,
                offset: app.audit_offset,
            }]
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

/// Handle Enter inside the input overlay: take the buffer, clear the overlay,
/// and act on the `InputAction` continuation.
///
/// Pure — no I/O; returns `Cmd`s for the runtime to execute.
fn submit_input(app: &mut App) -> Vec<Cmd> {
    let Some(state) = app.input.take() else {
        return vec![];
    };

    match state.action {
        InputAction::NewSecretName => {
            let name = state.buffer.trim().to_string();
            if name.is_empty() {
                app.status = Some("name cannot be empty".to_string());
                return vec![];
            }
            // Step 2: open value overlay with the name carried along.
            app.input = Some(InputState {
                prompt: "Value".to_string(),
                buffer: String::new(),
                action: InputAction::SecretValue { name },
                secret: true,
            });
            vec![]
        }

        InputAction::SecretValue { name } => {
            // Do NOT trim the value — leading/trailing whitespace may be intentional.
            let value = state.buffer;
            let project = app.project.clone().unwrap_or_default();
            let env = app.env.clone().unwrap_or_default();
            let path = app.path.clone();
            app.loading = true;
            app.status = None;
            vec![Cmd::PutSecret {
                project,
                env,
                path,
                name,
                value,
            }]
        }

        InputAction::NewFolderName => {
            let name = state.buffer.trim().to_string();
            if name.is_empty() {
                app.status = Some("folder name cannot be empty".to_string());
                return vec![];
            }
            let project = app.project.clone().unwrap_or_default();
            let env = app.env.clone().unwrap_or_default();
            let parent_path = app.path.clone();
            app.loading = true;
            app.status = None;
            vec![Cmd::CreateFolder {
                project,
                env,
                parent_path,
                name,
            }]
        }
    }
}

/// Handle `y` inside the confirm overlay: take the pending action, clear the overlay,
/// and emit the appropriate `Cmd`.
///
/// Pure — no I/O; returns `Cmd`s for the runtime to execute.
fn submit_confirm(app: &mut App) -> Vec<Cmd> {
    let Some(state) = app.confirm.take() else {
        return vec![];
    };
    app.loading = true;
    app.status = None;
    match state.action {
        ConfirmAction::DeleteSecret {
            project,
            env,
            path,
            name,
        } => {
            // Deleting the secret we're viewing: leave the (now-dead) detail
            // screen so the post-delete refresh reloads the Browser instead of
            // 404-ing on LoadSecretDetail for the deleted secret.
            if app.screen == Screen::SecretDetail {
                app.screen = Screen::Browser;
                app.detail_secret = None;
                app.detail_versions.clear();
                app.clear_reveal();
                app.selected = 0;
            }
            vec![Cmd::DeleteSecret {
                project,
                env,
                path,
                name,
            }]
        }
        ConfirmAction::RestoreVersion {
            project,
            env,
            path,
            name,
            version,
        } => vec![Cmd::RestoreVersion {
            project,
            env,
            path,
            name,
            version,
        }],
        ConfirmAction::DeleteIdentity { id, .. } => {
            vec![Cmd::DeleteIdentity { id }]
        }
        ConfirmAction::RemoveMember {
            project,
            identity_id,
            role,
        } => {
            vec![Cmd::RemoveMember {
                project,
                identity_id,
                role,
            }]
        }
        ConfirmAction::RevokeToken { token_id } => {
            vec![Cmd::RevokeToken { token_id }]
        }
        ConfirmAction::RotateKms => {
            vec![Cmd::RotateKmsKey]
        }
        ConfirmAction::RotateRoot => {
            vec![Cmd::RotateRootKey]
        }
        ConfirmAction::DeleteProvider { project, name } => {
            vec![Cmd::DeleteProvider { project, name }]
        }
        ConfirmAction::RevokeLease { project, lease_id } => {
            vec![Cmd::RevokeLease { project, lease_id }]
        }
    }
}

// ---------------------------------------------------------------------------
// Form overlay helpers
// ---------------------------------------------------------------------------

/// Move focus to the next field (wraps).
fn form_focus_next(app: &mut App) {
    if let Some(form) = app.form.as_mut() {
        let len = form.fields.len();
        if len > 0 {
            form.focused = (form.focused + 1) % len;
        }
    }
}

/// Move focus to the previous field (wraps).
fn form_focus_prev(app: &mut App) {
    if let Some(form) = app.form.as_mut() {
        let len = form.fields.len();
        if len > 0 {
            form.focused = (form.focused + len - 1) % len;
        }
    }
}

/// Cycle the focused Select field to the next option. No-op on Text fields.
fn form_select_next(app: &mut App) {
    if let Some(form) = app.form.as_mut() {
        let field = &mut form.fields[form.focused];
        if let FieldKind::Select { options } = &field.kind {
            let options = options.clone();
            if options.is_empty() {
                return;
            }
            let idx = options.iter().position(|o| o == &field.value).unwrap_or(0);
            field.value = options[(idx + 1) % options.len()].clone();
        }
    }
}

/// Cycle the focused Select field to the previous option. No-op on Text fields.
fn form_select_prev(app: &mut App) {
    if let Some(form) = app.form.as_mut() {
        let field = &mut form.fields[form.focused];
        if let FieldKind::Select { options } = &field.kind {
            let options = options.clone();
            if options.is_empty() {
                return;
            }
            let idx = options.iter().position(|o| o == &field.value).unwrap_or(0);
            field.value = options[(idx + options.len() - 1) % options.len()].clone();
        }
    }
}

/// Append a char to the focused Text field. No-op on Select fields.
fn form_text_input(app: &mut App, c: char) {
    if let Some(form) = app.form.as_mut() {
        let field = &mut form.fields[form.focused];
        if matches!(field.kind, FieldKind::Text { .. }) {
            field.value.push(c);
        }
    }
}

/// Pop the last char from the focused Text field. No-op on Select fields.
fn form_text_backspace(app: &mut App) {
    if let Some(form) = app.form.as_mut() {
        let field = &mut form.fields[form.focused];
        if matches!(field.kind, FieldKind::Text { .. }) {
            field.value.pop();
        }
    }
}

/// Validate and submit the form. Returns Cmds to the runtime, or sets
/// `app.status` and re-stores the form on validation error.
///
/// Pure — no I/O.
fn submit_form(app: &mut App) -> Vec<Cmd> {
    let Some(form) = app.form.take() else {
        return vec![];
    };

    match form.action.clone() {
        FormAction::CreateIdentity => {
            let name = form.fields[0].value.trim().to_string();
            if name.is_empty() {
                app.status = Some("name required".to_string());
                app.form = Some(form); // re-store so user can fix
                return vec![];
            }
            let kind = form.fields[1].value.trim().to_string();
            let kind = if kind.is_empty() {
                "user".to_string()
            } else {
                kind
            };
            app.loading = true;
            app.status = None;
            vec![Cmd::CreateIdentity { name, kind }]
        }
        FormAction::AssignMember { project } => {
            let identity_id = form.fields[0].value.trim().to_string();
            if identity_id.is_empty() {
                app.status = Some("identity_id required".to_string());
                app.form = Some(form);
                return vec![];
            }
            let role = form.fields[1].value.clone();
            app.loading = true;
            app.status = None;
            vec![Cmd::AssignMember {
                project,
                identity_id,
                role,
            }]
        }
        FormAction::MintToken { identity_id } => {
            // Parse scope: split on ',', trim each part, drop empties.
            let scope: Vec<String> = form.fields[0]
                .value
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if scope.is_empty() {
                app.status = Some("scope required".to_string());
                app.form = Some(form);
                return vec![];
            }
            // Parse expiry: blank → None; non-blank → parse as i64 days.
            let expires_trimmed = form.fields[1].value.trim().to_string();
            let expires_days: Option<i64> = if expires_trimmed.is_empty() {
                None
            } else {
                match expires_trimmed.parse::<i64>() {
                    Ok(d) => Some(d),
                    Err(_) => {
                        app.status = Some("expires must be a number of days".to_string());
                        app.form = Some(form);
                        return vec![];
                    }
                }
            };
            app.loading = true;
            app.status = None;
            vec![Cmd::MintToken {
                identity_id,
                scope,
                expires_days,
            }]
        }
        FormAction::PutProvider { project } => {
            // Field 0: name (required)
            let name = form.fields[0].value.trim().to_string();
            if name.is_empty() {
                app.status = Some("name required".to_string());
                app.form = Some(form);
                return vec![];
            }
            // Field 1: kind (Select — value is already the selected option)
            let kind = form.fields[1].value.clone();
            // Field 2: default_ttl — parse as i64, must be positive
            let ttl_str = form.fields[2].value.trim().to_string();
            let ttl = match ttl_str.parse::<i64>() {
                Ok(v) if v > 0 => v,
                _ => {
                    app.status = Some("ttl must be a positive integer".to_string());
                    app.form = Some(form);
                    return vec![];
                }
            };
            // Field 3: admin DSN (required, NOT trimmed — DSNs cannot have leading space)
            let dsn = form.fields[3].value.clone();
            if dsn.is_empty() {
                app.status = Some("DSN required".to_string());
                app.form = Some(form);
                return vec![];
            }
            // Fields 4+5: optional SQL templates
            let creation_sql_str = form.fields[4].value.trim().to_string();
            let creation_sql = if creation_sql_str.is_empty() {
                None
            } else {
                Some(creation_sql_str)
            };
            let revocation_sql_str = form.fields[5].value.trim().to_string();
            let revocation_sql = if revocation_sql_str.is_empty() {
                None
            } else {
                Some(revocation_sql_str)
            };
            app.loading = true;
            app.status = None;
            vec![Cmd::PutProvider {
                project,
                name,
                kind,
                ttl,
                dsn,
                creation_sql,
                revocation_sql,
            }]
        }
    }
}

/// Re-emit the load command for the current screen.
fn refresh_current(app: &mut App) -> Vec<Cmd> {
    match app.screen {
        Screen::Projects => {
            app.loading = true;
            vec![Cmd::Projects]
        }
        Screen::Environments => {
            let project = app.project.clone().unwrap_or_else(|| "unknown".to_string());
            app.loading = true;
            vec![Cmd::Environments(project)]
        }
        Screen::Browser => {
            let project = app.project.clone().unwrap_or_else(|| "unknown".to_string());
            let env = app.env.clone().unwrap_or_else(|| "unknown".to_string());
            let path = app.path.clone();
            app.loading = true;
            vec![Cmd::Browse { project, env, path }]
        }
        Screen::SecretDetail => {
            let Some(s) = &app.detail_secret else {
                return vec![];
            };
            let project = app.project.clone().unwrap_or_default();
            let env = app.env.clone().unwrap_or_default();
            let path = s.path.clone();
            let name = s.name.clone();
            app.loading = true;
            vec![Cmd::LoadSecretDetail {
                project,
                env,
                path,
                name,
            }]
        }
        Screen::Audit => {
            app.loading = true;
            vec![Cmd::LoadAudit {
                project: app.project.clone(),
                limit: app.audit_limit,
                offset: app.audit_offset,
            }]
        }
        Screen::Admin => vec![],
        Screen::Members => {
            app.loading = true;
            vec![Cmd::LoadMembers {
                project: app.project.clone(),
            }]
        }
        Screen::Identities => {
            app.loading = true;
            vec![Cmd::LoadIdentities]
        }
        Screen::Rotation => {
            app.loading = true;
            vec![Cmd::LoadRotation]
        }
        Screen::Tokens => {
            if let Some(ref identity) = app.tokens_identity {
                let identity_id = identity.id.clone();
                app.loading = true;
                vec![Cmd::LoadTokens { identity_id }]
            } else {
                app.status = Some("no context to refresh".to_string());
                vec![]
            }
        }
        Screen::DynamicSecrets => {
            if let Some(project) = app.project.clone() {
                app.loading = true;
                vec![Cmd::LoadDynamic { project }]
            } else {
                app.status = Some("no context to refresh".to_string());
                vec![]
            }
        }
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
                BrowserItem::Secret(s) => {
                    // Navigate to SecretDetail screen
                    let project = app.project.clone().unwrap_or_default();
                    let env = app.env.clone().unwrap_or_default();
                    let path = s.path.clone();
                    let name = s.name.clone();
                    // Store the SecretDto in app immediately
                    app.detail_secret = Some(s.clone());
                    app.clear_reveal();
                    app.reveal_mode = RevealMode::Raw;
                    app.screen = Screen::SecretDetail;
                    app.selected = 0;
                    app.loading = true;
                    app.status = None;
                    vec![Cmd::LoadSecretDetail {
                        project,
                        env,
                        path,
                        name,
                    }]
                }
            }
        }

        // SecretDetail has no sub-items to descend into
        Screen::SecretDetail => vec![],

        // Audit has no sub-items to descend into
        Screen::Audit => vec![],

        // Admin hub: dispatch to the selected sub-screen by index so the menu
        // label and the action stay structurally in sync (renaming a label in
        // ADMIN_MENU can't silently no-op the dispatch).
        Screen::Admin => {
            // Bounds guard: ignore a selection past the end of the menu.
            if ADMIN_MENU.get(app.selected).is_none() {
                return vec![];
            }
            match app.selected {
                0 => {
                    app.screen = Screen::Members;
                    app.selected = 0;
                    app.loading = true;
                    app.status = None;
                    vec![Cmd::LoadMembers {
                        project: app.project.clone(),
                    }]
                }
                1 => {
                    app.screen = Screen::Identities;
                    app.selected = 0;
                    app.loading = true;
                    app.status = None;
                    vec![Cmd::LoadIdentities]
                }
                2 => {
                    app.screen = Screen::Rotation;
                    app.selected = 0;
                    app.loading = true;
                    app.status = None;
                    vec![Cmd::LoadRotation]
                }
                3 => match app.project.clone() {
                    Some(project) => {
                        app.screen = Screen::DynamicSecrets;
                        app.selected = 0;
                        app.loading = true;
                        app.status = None;
                        vec![Cmd::LoadDynamic { project }]
                    }
                    None => {
                        app.status = Some(
                            "dynamic secrets are per-project — open a project first".to_string(),
                        );
                        vec![]
                    }
                },
                _ => vec![],
            }
        }

        // Identities drills into Tokens for the selected identity
        Screen::Identities => {
            let Some(identity) = app.identities.get(app.selected) else {
                return vec![];
            };
            let identity = identity.clone();
            app.tokens_identity = Some(identity.clone());
            // Clear the previous identity's tokens so they are not shown under
            // the new identity's name until the fresh Loaded::Tokens arrives.
            app.tokens.clear();
            app.screen = Screen::Tokens;
            app.selected = 0;
            app.loading = true;
            app.status = None;
            vec![Cmd::LoadTokens {
                identity_id: identity.id.clone(),
            }]
        }

        // Admin leaf screens have no further sub-items
        Screen::Members | Screen::Rotation | Screen::Tokens | Screen::DynamicSecrets => vec![],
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

        Screen::SecretDetail => {
            // Clear revealed value (security: never leave plaintext in state)
            app.clear_reveal();
            app.screen = Screen::Browser;
            app.selected = 0;
            app.status = None;
            vec![]
        }

        Screen::Audit => {
            // Audit is a global jump — go back to Projects
            app.screen = Screen::Projects;
            app.selected = 0;
            app.status = None;
            vec![]
        }

        Screen::Admin => {
            // Admin hub is a global jump — go back to Projects
            app.screen = Screen::Projects;
            app.selected = 0;
            app.status = None;
            vec![]
        }

        Screen::Members | Screen::Rotation | Screen::DynamicSecrets => {
            // Admin sub-screens go back to the hub
            app.screen = Screen::Admin;
            app.selected = 0;
            app.status = None;
            vec![]
        }

        Screen::Identities => {
            // Also goes back to the hub (Tokens drills from here, not hub)
            app.screen = Screen::Admin;
            app.selected = 0;
            app.status = None;
            vec![]
        }

        Screen::Tokens => {
            // Tokens goes back to Identities
            app.screen = Screen::Identities;
            app.selected = 0;
            app.status = None;
            vec![]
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
    match loaded {
        Loaded::Projects(projects) => {
            // Always reset selection to 0 when fresh data arrives.
            app.selected = 0;
            app.projects = projects;
            app.screen = Screen::Projects;
        }
        Loaded::Environments(environments) => {
            app.selected = 0;
            app.environments = environments;
        }
        Loaded::Browser { folders, secrets } => {
            app.selected = 0;
            let mut items: Vec<BrowserItem> =
                folders.into_iter().map(BrowserItem::Folder).collect();
            items.extend(secrets.into_iter().map(BrowserItem::Secret));
            app.browser_items = items;
        }
        Loaded::SecretDetail { versions } => {
            app.detail_versions = versions;
            app.selected = 0;
            app.changed_hint = false;
        }
        Loaded::Reveal(value) => {
            // Only apply if still on the SecretDetail screen; otherwise the
            // user navigated away before the in-flight cmd completed, and we
            // must not repopulate plaintext into stale state.
            if app.screen == Screen::SecretDetail {
                app.reveal = Some(value);
            }
        }
        Loaded::Audit(events) => {
            app.selected = 0;
            app.audit_events = events;
        }
        Loaded::Members(m) => {
            app.selected = 0;
            app.members = m;
        }
        Loaded::Identities(i) => {
            app.selected = 0;
            app.identities = i;
        }
        Loaded::Rotation(r) => {
            app.selected = 0;
            app.rotation = Some(r);
        }
        Loaded::Tokens(t) => {
            app.selected = 0;
            app.tokens = t;
        }
        Loaded::Dynamic { providers, leases } => {
            app.selected = 0;
            app.dyn_providers = providers;
            app.dyn_leases = leases;
        }
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{App, EVENTS_CAP, Loaded, RevealMode, Screen};
    use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyEventState, KeyModifiers};
    use cryptal_proto::{
        AuditEventDto, EnvironmentDto, FolderDto, ProjectDto, SecretDto, SecretVersionMetaDto,
        ServerEvent,
    };
    // Note: RoleAssignmentDto, IdentityDto, KeyRotationStatus, RotationStatusResponse
    // are referenced via cryptal_proto:: in the admin helper functions below.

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

    fn version(v: i64) -> SecretVersionMetaDto {
        SecretVersionMetaDto {
            id: format!("v{v}"),
            version: v,
            created_at: 0,
            comment: None,
        }
    }

    fn audit_event(id: &str, action: &str) -> AuditEventDto {
        AuditEventDto {
            id: id.to_string(),
            ts: 1_000_000,
            actor_id: Some("alice".to_string()),
            action: action.to_string(),
            project_id: None,
            environment_id: None,
            resource_path: None,
            metadata_json: None,
        }
    }

    fn server_event(project: &str, env: &str, path: &str, name: &str) -> ServerEvent {
        ServerEvent {
            kind: "secret.put".to_string(),
            project: project.to_string(),
            env: env.to_string(),
            path: path.to_string(),
            name: name.to_string(),
            ts: 0,
        }
    }

    fn role_assignment_with_project(
        id: &str,
        identity_id: &str,
        project: Option<&str>,
        role: &str,
    ) -> cryptal_proto::RoleAssignmentDto {
        cryptal_proto::RoleAssignmentDto {
            id: id.to_string(),
            identity_id: identity_id.to_string(),
            project: project.map(|s| s.to_string()),
            role: role.to_string(),
            created_at: 0,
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

    // ---- Browser secret → SecretDetail ----

    #[test]
    fn enter_on_secret_navigates_to_detail_and_clears_reveal() {
        let mut app = App::new();
        app.project = Some("proj".to_string());
        app.env = Some("prod".to_string());
        app.path = "/".to_string();
        app.screen = Screen::Browser;
        app.browser_items = vec![BrowserItem::Secret(secret("API_KEY"))];
        app.selected = 0;
        // Pre-set a reveal to ensure it gets cleared
        app.reveal = Some("old-value".to_string());

        let cmds = update(&mut app, key(KeyCode::Enter));

        assert_eq!(app.screen, Screen::SecretDetail);
        assert!(app.reveal.is_none(), "reveal must be cleared on navigation");
        assert!(app.detail_secret.is_some());
        assert_eq!(app.detail_secret.as_ref().unwrap().name, "API_KEY");
        assert!(app.loading);
        assert_eq!(cmds.len(), 1);
        assert!(
            matches!(&cmds[0], Cmd::LoadSecretDetail { name, .. } if name == "API_KEY"),
            "expected LoadSecretDetail, got: {:?}",
            cmds
        );
    }

    // ---- reveal ----

    #[test]
    fn r_with_detail_loaded_emits_reveal_cmd() {
        let mut app = App::new();
        app.project = Some("proj".to_string());
        app.env = Some("prod".to_string());
        app.screen = Screen::SecretDetail;
        app.detail_secret = Some(secret("DB_PASS"));

        let cmds = update(&mut app, key(KeyCode::Char('r')));

        assert!(app.reveal.is_none(), "reveal not yet loaded");
        assert_eq!(cmds.len(), 1);
        assert!(
            matches!(&cmds[0], Cmd::Reveal { name, mode, .. } if name == "DB_PASS" && *mode == RevealMode::Raw)
        );
    }

    #[test]
    fn loaded_reveal_sets_reveal_field() {
        let mut app = App::new();
        app.screen = Screen::SecretDetail;
        app.loading = true;

        update(
            &mut app,
            Msg::Loaded(Loaded::Reveal("secret_value".to_string())),
        );

        assert_eq!(app.reveal.as_deref(), Some("secret_value"));
        assert!(!app.loading);
    }

    #[test]
    fn stale_reveal_dropped_when_not_on_detail_screen() {
        // An in-flight Reveal cmd completes after the user navigated to Browser.
        // The value must NOT be set — that would silently repopulate plaintext
        // into off-screen state.
        let mut app = App::new();
        app.screen = Screen::Browser;

        update(
            &mut app,
            Msg::Loaded(Loaded::Reveal("supersecret".to_string())),
        );

        assert_eq!(
            app.reveal, None,
            "stale reveal must be dropped when not on SecretDetail screen"
        );
    }

    #[test]
    fn r_again_clears_reveal() {
        let mut app = App::new();
        app.screen = Screen::SecretDetail;
        app.detail_secret = Some(secret("KEY"));
        app.reveal = Some("plaintext".to_string());

        let cmds = update(&mut app, key(KeyCode::Char('r')));

        assert!(app.reveal.is_none(), "r should toggle off reveal");
        assert!(cmds.is_empty());
    }

    #[test]
    fn nav_away_from_detail_clears_reveal() {
        // Esc from SecretDetail
        let mut app = App::new();
        app.screen = Screen::SecretDetail;
        app.reveal = Some("secret".to_string());

        update(&mut app, key(KeyCode::Esc));

        assert!(app.reveal.is_none(), "Esc must clear reveal");
        assert_eq!(app.screen, Screen::Browser);

        // 'a' from SecretDetail
        let mut app2 = App::new();
        app2.screen = Screen::SecretDetail;
        app2.reveal = Some("secret".to_string());

        update(&mut app2, key(KeyCode::Char('a')));

        assert!(app2.reveal.is_none(), "'a' must clear reveal");
        assert_eq!(app2.screen, Screen::Audit);
    }

    // ---- events ring ----

    #[test]
    fn event_msg_pushes_to_ring() {
        let mut app = App::new();
        update(&mut app, Msg::Event(server_event("p", "e", "/", "K")));
        assert_eq!(app.events.len(), 1);
    }

    #[test]
    fn event_ring_is_bounded() {
        let mut app = App::new();
        for i in 0..(EVENTS_CAP + 5) {
            update(
                &mut app,
                Msg::Event(server_event("p", "e", "/", &format!("K{i}"))),
            );
        }
        assert_eq!(
            app.events.len(),
            EVENTS_CAP,
            "ring must not exceed EVENTS_CAP"
        );
    }

    #[test]
    fn matching_event_sets_changed_hint() {
        let mut app = App::new();
        app.screen = Screen::Browser;
        app.project = Some("p".to_string());
        app.env = Some("e".to_string());
        app.path = "/".to_string();

        update(&mut app, Msg::Event(server_event("p", "e", "/", "KEY")));

        assert!(app.changed_hint);
    }

    #[test]
    fn non_matching_event_does_not_set_changed_hint() {
        let mut app = App::new();
        app.screen = Screen::Browser;
        app.project = Some("p".to_string());
        app.env = Some("e".to_string());
        app.path = "/".to_string();

        // Different project
        update(&mut app, Msg::Event(server_event("other", "e", "/", "KEY")));

        assert!(!app.changed_hint);
    }

    // ---- audit ----

    #[test]
    fn a_key_navigates_to_audit_and_emits_load() {
        let mut app = App::new();
        app.project = Some("proj".to_string());

        let cmds = update(&mut app, key(KeyCode::Char('a')));

        assert_eq!(app.screen, Screen::Audit);
        assert_eq!(app.audit_offset, 0);
        assert!(app.loading);
        assert_eq!(cmds.len(), 1);
        assert!(matches!(&cmds[0], Cmd::LoadAudit { offset, .. } if *offset == 0));
    }

    #[test]
    fn audit_n_key_pages_forward() {
        let mut app = App::new();
        app.screen = Screen::Audit;
        app.audit_offset = 0;
        app.audit_limit = 50;

        let cmds = update(&mut app, key(KeyCode::Char('n')));

        assert_eq!(app.audit_offset, 50);
        assert!(app.loading);
        assert!(matches!(&cmds[0], Cmd::LoadAudit { offset, .. } if *offset == 50));
    }

    #[test]
    fn audit_p_key_clamps_at_zero() {
        let mut app = App::new();
        app.screen = Screen::Audit;
        app.audit_offset = 0;
        app.audit_limit = 50;

        let cmds = update(&mut app, key(KeyCode::Char('p')));

        assert_eq!(app.audit_offset, 0, "should clamp at 0");
        assert!(app.loading);
        assert!(matches!(&cmds[0], Cmd::LoadAudit { offset, .. } if *offset == 0));
    }

    #[test]
    fn loaded_audit_populates_events() {
        let mut app = App::new();
        app.screen = Screen::Audit;
        app.loading = true;

        update(
            &mut app,
            Msg::Loaded(Loaded::Audit(vec![
                audit_event("1", "secret.put"),
                audit_event("2", "secret.delete"),
            ])),
        );

        assert_eq!(app.audit_events.len(), 2);
        assert!(!app.loading);
        assert_eq!(app.selected, 0);
    }

    // ---- filter ----

    #[test]
    fn slash_enters_filter_mode() {
        let mut app = App::new();
        update(&mut app, key(KeyCode::Char('/')));
        assert!(app.filter_input_mode);
        assert_eq!(app.filter.as_deref(), Some(""));
    }

    #[test]
    fn typing_in_filter_mode_appends_chars() {
        let mut app = App::new();
        app.filter_input_mode = true;
        app.filter = Some(String::new());
        update(&mut app, key(KeyCode::Char('a')));
        update(&mut app, key(KeyCode::Char('b')));
        assert_eq!(app.filter.as_deref(), Some("ab"));
    }

    #[test]
    fn esc_in_filter_mode_cancels_and_clears_filter() {
        let mut app = App::new();
        app.filter_input_mode = true;
        app.filter = Some("foo".to_string());
        update(&mut app, key(KeyCode::Esc));
        assert!(!app.filter_input_mode);
        assert!(app.filter.is_none(), "Esc must clear the filter");
    }

    #[test]
    fn enter_in_filter_mode_confirms_filter() {
        let mut app = App::new();
        app.filter_input_mode = true;
        app.filter = Some("foo".to_string());
        update(&mut app, key(KeyCode::Enter));
        assert!(!app.filter_input_mode);
        assert_eq!(app.filter.as_deref(), Some("foo"), "filter must be kept");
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
    fn q_clears_reveal_before_quit() {
        let mut app = App::new();
        app.screen = Screen::SecretDetail;
        app.reveal = Some("plaintext".to_string());

        update(&mut app, key(KeyCode::Char('q')));

        assert!(app.should_quit, "q must set should_quit");
        assert!(app.reveal.is_none(), "q must clear reveal before quitting");
    }

    #[test]
    fn ctrl_c_clears_reveal_before_quit() {
        let mut app = App::new();
        app.screen = Screen::SecretDetail;
        app.reveal = Some("plaintext".to_string());

        update(&mut app, key_ctrl(KeyCode::Char('c')));

        assert!(app.should_quit, "Ctrl-C must set should_quit");
        assert!(
            app.reveal.is_none(),
            "Ctrl-C must clear reveal before quitting"
        );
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

    #[test]
    fn help_overlay_scrolls_and_resets_on_close() {
        let mut app = App::new();
        update(&mut app, key(KeyCode::Char('?'))); // open
        assert!(app.show_help);
        assert_eq!(app.help_scroll, 0);

        update(&mut app, key(KeyCode::Down));
        update(&mut app, key(KeyCode::Char('j')));
        assert_eq!(app.help_scroll, 2);
        update(&mut app, key(KeyCode::Up));
        assert_eq!(app.help_scroll, 1);
        update(&mut app, key(KeyCode::Char('g')));
        assert_eq!(app.help_scroll, 0);

        // Scroll up at the top stays clamped at 0 (no underflow).
        update(&mut app, key(KeyCode::Up));
        assert_eq!(app.help_scroll, 0);

        // Esc closes and resets the scroll.
        update(&mut app, key(KeyCode::Down));
        update(&mut app, key(KeyCode::Esc));
        assert!(!app.show_help);
        assert_eq!(app.help_scroll, 0);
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

    // ---- secret detail version list ----

    #[test]
    fn loaded_secret_detail_populates_versions() {
        let mut app = App::new();
        app.screen = Screen::SecretDetail;
        app.detail_secret = Some(secret("KEY"));
        app.loading = true;
        app.changed_hint = true;

        update(
            &mut app,
            Msg::Loaded(Loaded::SecretDetail {
                versions: vec![version(2), version(1)],
            }),
        );

        assert_eq!(app.detail_versions.len(), 2);
        assert!(!app.loading);
        assert_eq!(app.selected, 0);
        assert!(!app.changed_hint, "changed_hint cleared on reload");
    }

    // ---- input overlay tests (5.B.1) ----

    #[test]
    fn n_on_browser_opens_new_secret_name_input() {
        use crate::model::InputAction;
        let mut app = App::new();
        app.screen = Screen::Browser;

        let cmds = update(&mut app, key(KeyCode::Char('n')));

        assert!(cmds.is_empty(), "opening input emits no Cmd");
        let input = app.input.expect("input must be open");
        assert!(!input.secret, "name input is not secret");
        assert_eq!(input.buffer, "");
        assert!(
            matches!(input.action, InputAction::NewSecretName),
            "action must be NewSecretName"
        );
    }

    #[test]
    fn typing_into_open_input_appends_and_backspace_pops() {
        let mut app = App::new();
        app.screen = Screen::Browser;
        // Open the input overlay
        update(&mut app, key(KeyCode::Char('n')));

        update(&mut app, key(KeyCode::Char('A')));
        update(&mut app, key(KeyCode::Char('B')));
        update(&mut app, key(KeyCode::Char('C')));
        assert_eq!(app.input.as_ref().unwrap().buffer, "ABC");

        update(&mut app, key(KeyCode::Backspace));
        assert_eq!(app.input.as_ref().unwrap().buffer, "AB");

        // Esc clears the overlay
        update(&mut app, key(KeyCode::Esc));
        assert!(app.input.is_none(), "Esc must clear input overlay");
    }

    #[test]
    fn submitting_new_secret_name_reopens_as_secret_value() {
        use crate::model::InputAction;
        let mut app = App::new();
        app.screen = Screen::Browser;
        app.project = Some("proj".to_string());
        app.env = Some("prod".to_string());
        // Open name input
        update(&mut app, key(KeyCode::Char('n')));
        // Type a name
        for c in "MY_VAR".chars() {
            update(&mut app, key(KeyCode::Char(c)));
        }
        // Submit
        let cmds = update(&mut app, key(KeyCode::Enter));

        assert!(cmds.is_empty(), "name submit emits no Cmd");
        let input = app.input.expect("input must still be open (step 2)");
        assert!(input.secret, "value input must be secret=true");
        assert_eq!(input.buffer, "", "value buffer starts empty");
        assert!(
            matches!(&input.action, InputAction::SecretValue { name } if name == "MY_VAR"),
            "action must be SecretValue with the typed name"
        );
    }

    #[test]
    fn submitting_secret_value_emits_put_secret_cmd() {
        let mut app = App::new();
        app.screen = Screen::Browser;
        app.project = Some("proj".to_string());
        app.env = Some("prod".to_string());
        app.path = "/".to_string();
        // Open name input, type name, submit to reach value step
        update(&mut app, key(KeyCode::Char('n')));
        for c in "DB_PASS".chars() {
            update(&mut app, key(KeyCode::Char(c)));
        }
        update(&mut app, key(KeyCode::Enter));

        // Now type value and submit
        for c in "s3cr3t".chars() {
            update(&mut app, key(KeyCode::Char(c)));
        }
        let cmds = update(&mut app, key(KeyCode::Enter));

        assert!(app.input.is_none(), "overlay must be closed after submit");
        assert_eq!(cmds.len(), 1);
        assert!(
            matches!(&cmds[0], Cmd::PutSecret { project, env, path, name, value }
                if project == "proj" && env == "prod" && path == "/" && name == "DB_PASS" && value == "s3cr3t"),
            "wrong PutSecret cmd: {:?}",
            cmds
        );
    }

    #[test]
    fn empty_name_on_submit_sets_status_no_cmd_no_reopen() {
        let mut app = App::new();
        app.screen = Screen::Browser;
        // Open name input (buffer empty)
        update(&mut app, key(KeyCode::Char('n')));

        let cmds = update(&mut app, key(KeyCode::Enter));

        assert!(cmds.is_empty(), "empty name submit must emit no Cmd");
        assert!(
            app.input.is_none(),
            "overlay must be closed (not re-opened) on empty name"
        );
        assert!(
            app.status.is_some(),
            "status must be set to an error message"
        );
    }

    #[test]
    fn capital_n_new_folder_submit_emits_create_folder_cmd() {
        let mut app = App::new();
        app.screen = Screen::Browser;
        app.project = Some("proj".to_string());
        app.env = Some("prod".to_string());
        app.path = "/config".to_string();

        update(&mut app, key(KeyCode::Char('N')));
        for c in "secrets".chars() {
            update(&mut app, key(KeyCode::Char(c)));
        }
        let cmds = update(&mut app, key(KeyCode::Enter));

        assert!(app.input.is_none(), "overlay must be closed");
        assert_eq!(cmds.len(), 1);
        assert!(
            matches!(&cmds[0], Cmd::CreateFolder { project, env, parent_path, name }
                if project == "proj" && env == "prod" && parent_path == "/config" && name == "secrets"),
            "wrong CreateFolder cmd: {:?}",
            cmds
        );
    }

    #[test]
    fn s_on_secret_detail_opens_value_input_for_existing_secret() {
        use crate::model::InputAction;
        let mut app = App::new();
        app.screen = Screen::SecretDetail;
        app.detail_secret = Some(secret("API_KEY"));

        let cmds = update(&mut app, key(KeyCode::Char('s')));

        assert!(cmds.is_empty(), "opening input emits no Cmd");
        let input = app.input.expect("input must be open");
        assert!(input.secret, "value input must be secret=true");
        assert_eq!(input.buffer, "");
        assert!(
            matches!(&input.action, InputAction::SecretValue { name } if name == "API_KEY"),
            "action must be SecretValue with the existing secret name"
        );
    }

    #[test]
    fn while_input_open_q_does_not_quit_j_does_not_move() {
        let mut app = App::new();
        app.screen = Screen::Browser;
        app.projects = vec![project("a"), project("b")];

        // Open overlay
        update(&mut app, key(KeyCode::Char('n')));
        assert!(app.input.is_some());

        // 'q' must NOT quit
        update(&mut app, key(KeyCode::Char('q')));
        assert!(!app.should_quit, "'q' must not quit while overlay is open");

        // 'j' must NOT move selection
        let sel_before = app.selected;
        update(&mut app, key(KeyCode::Char('j')));
        assert_eq!(
            app.selected, sel_before,
            "'j' must not move selection while overlay is open"
        );

        // overlay still open
        assert!(app.input.is_some());
    }

    #[test]
    fn saved_msg_sets_status_clears_input_and_returns_refresh_cmds() {
        let mut app = App::new();
        app.screen = Screen::Browser;
        app.project = Some("proj".to_string());
        app.env = Some("prod".to_string());
        app.path = "/".to_string();
        app.loading = false;
        app.input = Some(crate::model::InputState {
            prompt: "Value".to_string(),
            buffer: String::new(),
            action: crate::model::InputAction::SecretValue {
                name: "X".to_string(),
            },
            secret: true,
        });

        let cmds = update(&mut app, Msg::Saved("set X".to_string()));

        // refresh_current sets loading=true to indicate an in-flight request;
        // that is correct — Saved triggers a refresh.
        assert_eq!(app.status.as_deref(), Some("set X"), "status must be set");
        assert!(app.input.is_none(), "Saved must clear input overlay");
        assert!(!cmds.is_empty(), "Saved on Browser must return refresh Cmd");
        assert!(
            matches!(&cmds[0], Cmd::Browse { .. }),
            "refresh Cmd must be Browse for Browser screen"
        );
    }

    #[test]
    fn debug_redacts_secret_input_buffer() {
        let app = {
            let mut a = App::new();
            a.input = Some(crate::model::InputState {
                prompt: "Value".to_string(),
                buffer: "topsecret".to_string(),
                action: crate::model::InputAction::SecretValue {
                    name: "KEY".to_string(),
                },
                secret: true,
            });
            a
        };
        let debug_str = format!("{app:?}");
        assert!(
            !debug_str.contains("topsecret"),
            "Debug must not contain the secret buffer text; got: {debug_str}"
        );
    }

    // ---- confirm overlay tests (5.B.2) ----

    #[test]
    fn d_on_browser_with_secret_opens_delete_confirm() {
        use crate::model::ConfirmAction;
        let mut app = App::new();
        app.screen = Screen::Browser;
        app.browser_items = vec![BrowserItem::Secret(secret("API_KEY"))];
        app.selected = 0;

        let cmds = update(&mut app, key(KeyCode::Char('d')));

        assert!(cmds.is_empty(), "opening confirm emits no Cmd");
        let confirm = app.confirm.expect("confirm must be open");
        assert!(
            matches!(
                &confirm.action,
                ConfirmAction::DeleteSecret { name, .. } if name == "API_KEY"
            ),
            "action must be DeleteSecret for API_KEY"
        );
    }

    #[test]
    fn d_on_browser_with_folder_sets_status_no_confirm() {
        let mut app = App::new();
        app.screen = Screen::Browser;
        app.browser_items = vec![BrowserItem::Folder(folder("config", "/config"))];
        app.selected = 0;

        let cmds = update(&mut app, key(KeyCode::Char('d')));

        assert!(cmds.is_empty(), "no Cmd on folder selection");
        assert!(app.confirm.is_none(), "confirm must NOT open for folders");
        assert!(app.status.is_some(), "status must be set to hint");
    }

    #[test]
    fn confirm_y_emits_delete_secret_cmd_and_clears_confirm() {
        use crate::model::{ConfirmAction, ConfirmState};
        let mut app = App::new();
        app.confirm = Some(ConfirmState {
            prompt: "Delete 'API_KEY'? (y/N)".to_string(),
            action: ConfirmAction::DeleteSecret {
                project: "proj".to_string(),
                env: "prod".to_string(),
                path: "/".to_string(),
                name: "API_KEY".to_string(),
            },
        });

        let cmds = update(&mut app, key(KeyCode::Char('y')));

        assert!(app.confirm.is_none(), "confirm must be cleared after y");
        assert_eq!(cmds.len(), 1);
        assert!(
            matches!(&cmds[0], Cmd::DeleteSecret { name, .. } if name == "API_KEY"),
            "must emit DeleteSecret, got: {:?}",
            cmds
        );
    }

    #[test]
    fn confirm_n_cancels_no_cmd() {
        use crate::model::{ConfirmAction, ConfirmState};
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

        let cmds = update(&mut app, key(KeyCode::Char('n')));

        assert!(app.confirm.is_none(), "confirm must be cleared after n");
        assert!(cmds.is_empty(), "n must emit no Cmd");
    }

    #[test]
    fn confirm_esc_cancels_no_cmd() {
        use crate::model::{ConfirmAction, ConfirmState};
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

        let cmds = update(&mut app, key(KeyCode::Esc));

        assert!(app.confirm.is_none(), "confirm must be cleared on Esc");
        assert!(cmds.is_empty(), "Esc must emit no Cmd");
    }

    #[test]
    fn while_confirm_open_q_does_not_quit_j_does_not_move() {
        use crate::model::{ConfirmAction, ConfirmState};
        let mut app = App::new();
        app.screen = Screen::Browser;
        app.projects = vec![project("a"), project("b")];
        app.confirm = Some(ConfirmState {
            prompt: "Delete? (y/N)".to_string(),
            action: ConfirmAction::DeleteSecret {
                project: "p".to_string(),
                env: "e".to_string(),
                path: "/".to_string(),
                name: "K".to_string(),
            },
        });

        // 'q' must NOT quit
        update(&mut app, key(KeyCode::Char('q')));
        assert!(!app.should_quit, "'q' must not quit while confirm is open");

        // 'j' must NOT move selection
        let sel_before = app.selected;
        update(&mut app, key(KeyCode::Char('j')));
        assert_eq!(
            app.selected, sel_before,
            "'j' must not move selection while confirm is open"
        );

        // confirm still open
        assert!(app.confirm.is_some());
    }

    #[test]
    fn d_on_secret_detail_opens_delete_confirm_using_secret_path() {
        use crate::model::ConfirmAction;
        let mut s = secret("DB_PASS");
        s.path = "/db".to_string(); // non-root path on the secret itself
        let mut app = App::new();
        app.screen = Screen::SecretDetail;
        app.project = Some("proj".to_string());
        app.env = Some("prod".to_string());
        app.detail_secret = Some(s);

        let cmds = update(&mut app, key(KeyCode::Char('d')));

        assert!(cmds.is_empty(), "opening confirm emits no Cmd");
        let confirm = app.confirm.expect("confirm must be open");
        assert!(
            matches!(
                &confirm.action,
                ConfirmAction::DeleteSecret { name, path, .. }
                    if name == "DB_PASS" && path == "/db"
            ),
            "action must use secret's own path, got: {:?}",
            confirm.action
        );
    }

    #[test]
    fn confirm_delete_on_secret_detail_navigates_back_to_browser() {
        // Deleting the secret being viewed must leave the (now-dead) detail
        // screen so the post-delete refresh reloads the Browser, not a 404.
        let mut app = App::new();
        app.screen = Screen::SecretDetail;
        app.project = Some("proj".to_string());
        app.env = Some("prod".to_string());
        app.detail_secret = Some(secret("API_KEY"));
        app.detail_versions = vec![version(1)];
        app.reveal = Some("plaintext".to_string());

        // 'd' opens confirm, 'y' confirms.
        update(&mut app, key(KeyCode::Char('d')));
        let cmds = update(&mut app, key(KeyCode::Char('y')));

        assert!(
            matches!(&cmds[0], Cmd::DeleteSecret { name, .. } if name == "API_KEY"),
            "must emit DeleteSecret, got: {:?}",
            cmds
        );
        assert_eq!(
            app.screen,
            Screen::Browser,
            "must navigate back to Browser after deleting viewed secret"
        );
        assert!(
            app.detail_secret.is_none(),
            "detail_secret must be cleared after delete"
        );
        assert!(
            app.detail_versions.is_empty(),
            "detail_versions must be cleared after delete"
        );
        assert!(app.reveal.is_none(), "reveal must be cleared after delete");
    }

    #[test]
    fn u_on_secret_detail_with_version_opens_restore_confirm_and_y_emits_cmd() {
        use crate::model::ConfirmAction;
        let mut app = App::new();
        app.screen = Screen::SecretDetail;
        app.project = Some("proj".to_string());
        app.env = Some("prod".to_string());
        app.detail_secret = Some(secret("API_KEY"));
        app.detail_versions = vec![version(3), version(2), version(1)];
        app.selected = 0; // selects version 3

        // 'u' opens confirm
        let cmds = update(&mut app, key(KeyCode::Char('u')));
        assert!(cmds.is_empty(), "opening confirm emits no Cmd");
        assert!(
            app.confirm.is_some(),
            "confirm must be open after 'u' with versions"
        );
        assert!(
            matches!(
                &app.confirm.as_ref().unwrap().action,
                ConfirmAction::RestoreVersion { version: 3, .. }
            ),
            "action must be RestoreVersion v3"
        );

        // 'y' emits Cmd::RestoreVersion
        let cmds = update(&mut app, key(KeyCode::Char('y')));
        assert!(app.confirm.is_none(), "confirm cleared after y");
        assert_eq!(cmds.len(), 1);
        assert!(
            matches!(&cmds[0], Cmd::RestoreVersion { version: 3, name, .. } if name == "API_KEY"),
            "must emit RestoreVersion v3, got: {:?}",
            cmds
        );
    }

    #[test]
    fn u_on_secret_detail_with_empty_versions_is_noop() {
        let mut app = App::new();
        app.screen = Screen::SecretDetail;
        app.detail_secret = Some(secret("API_KEY"));
        app.detail_versions = vec![]; // empty

        let cmds = update(&mut app, key(KeyCode::Char('u')));

        assert!(cmds.is_empty(), "no Cmd emitted with empty versions");
        assert!(
            app.confirm.is_none(),
            "confirm must NOT open with empty versions"
        );
    }

    // ---- admin hub (5.C.1) ----

    fn role_assignment(
        id: &str,
        identity_id: &str,
        role: &str,
    ) -> cryptal_proto::RoleAssignmentDto {
        cryptal_proto::RoleAssignmentDto {
            id: id.to_string(),
            identity_id: identity_id.to_string(),
            project: None,
            role: role.to_string(),
            created_at: 0,
        }
    }

    fn identity(id: &str, name: &str, kind: &str) -> cryptal_proto::IdentityDto {
        cryptal_proto::IdentityDto {
            id: id.to_string(),
            name: name.to_string(),
            kind: kind.to_string(),
            created_at: 0,
        }
    }

    fn rotation_status() -> cryptal_proto::RotationStatusResponse {
        cryptal_proto::RotationStatusResponse {
            kms: cryptal_proto::KeyRotationStatus {
                last_rotated_at: 0,
                age_days: 10,
                policy_days: Some(30),
                auto: false,
                due: false,
                rotation_count: 1,
            },
            root: cryptal_proto::KeyRotationStatus {
                last_rotated_at: 0,
                age_days: 60,
                policy_days: None,
                auto: false,
                due: true,
                rotation_count: 0,
            },
        }
    }

    // Test 1: 'm' from Projects sets Screen::Admin, selected=0, emits no Cmd
    #[test]
    fn m_from_projects_opens_admin_hub() {
        let mut app = App::new();
        assert_eq!(app.screen, Screen::Projects);

        let cmds = update(&mut app, key(KeyCode::Char('m')));

        assert_eq!(app.screen, Screen::Admin, "m must navigate to Admin screen");
        assert_eq!(app.selected, 0);
        assert!(cmds.is_empty(), "m emits no Cmd");
    }

    // Test 2: Esc from Admin returns to Projects
    #[test]
    fn esc_from_admin_goes_back_to_projects() {
        let mut app = App::new();
        app.screen = Screen::Admin;
        app.selected = 1;

        let cmds = update(&mut app, key(KeyCode::Esc));

        assert_eq!(app.screen, Screen::Projects);
        assert_eq!(app.selected, 0);
        assert!(cmds.is_empty());
    }

    // Test 3a: Admin Enter on "Members" (index 0) sets screen Members, emits LoadMembers with project
    #[test]
    fn admin_enter_members_with_project_emits_load_members() {
        let mut app = App::new();
        app.screen = Screen::Admin;
        app.selected = 0; // "Members"
        app.project = Some("myproj".to_string());

        let cmds = update(&mut app, key(KeyCode::Enter));

        assert_eq!(app.screen, Screen::Members);
        assert!(app.loading);
        assert_eq!(cmds.len(), 1);
        assert!(
            matches!(&cmds[0], Cmd::LoadMembers { project } if *project == Some("myproj".to_string())),
            "must emit LoadMembers with Some(project), got: {:?}",
            cmds
        );
    }

    // Test 3b: Admin Enter on "Members" (index 0) with no project emits LoadMembers { project: None }
    #[test]
    fn admin_enter_members_without_project_emits_load_members_none() {
        let mut app = App::new();
        app.screen = Screen::Admin;
        app.selected = 0; // "Members"
        app.project = None;

        let cmds = update(&mut app, key(KeyCode::Enter));

        assert_eq!(app.screen, Screen::Members);
        assert_eq!(cmds.len(), 1);
        assert!(
            matches!(&cmds[0], Cmd::LoadMembers { project } if project.is_none()),
            "must emit LoadMembers with None project, got: {:?}",
            cmds
        );
    }

    // Test 4: Admin Enter on "Identities" (index 1) → Screen::Identities + Cmd::LoadIdentities
    #[test]
    fn admin_enter_identities_emits_load_identities() {
        let mut app = App::new();
        app.screen = Screen::Admin;
        app.selected = 1; // "Identities"

        let cmds = update(&mut app, key(KeyCode::Enter));

        assert_eq!(app.screen, Screen::Identities);
        assert!(app.loading);
        assert_eq!(cmds.len(), 1);
        assert!(
            matches!(&cmds[0], Cmd::LoadIdentities),
            "must emit LoadIdentities, got: {:?}",
            cmds
        );
    }

    // Test 5: Admin Enter on "Rotation" (index 2) → Screen::Rotation + Cmd::LoadRotation
    #[test]
    fn admin_enter_rotation_emits_load_rotation() {
        let mut app = App::new();
        app.screen = Screen::Admin;
        app.selected = 2; // "Rotation"

        let cmds = update(&mut app, key(KeyCode::Enter));

        assert_eq!(app.screen, Screen::Rotation);
        assert!(app.loading);
        assert_eq!(cmds.len(), 1);
        assert!(
            matches!(&cmds[0], Cmd::LoadRotation),
            "must emit LoadRotation, got: {:?}",
            cmds
        );
    }

    // Test 6: Esc from Members/Identities/Rotation returns to Admin
    #[test]
    fn esc_from_members_goes_to_admin() {
        let mut app = App::new();
        app.screen = Screen::Members;
        app.selected = 2;

        let cmds = update(&mut app, key(KeyCode::Esc));

        assert_eq!(app.screen, Screen::Admin);
        assert_eq!(app.selected, 0);
        assert!(cmds.is_empty());
    }

    #[test]
    fn esc_from_identities_goes_to_admin() {
        let mut app = App::new();
        app.screen = Screen::Identities;

        let cmds = update(&mut app, key(KeyCode::Esc));

        assert_eq!(app.screen, Screen::Admin);
        assert_eq!(app.selected, 0);
        assert!(cmds.is_empty());
    }

    #[test]
    fn esc_from_rotation_goes_to_admin() {
        let mut app = App::new();
        app.screen = Screen::Rotation;

        let cmds = update(&mut app, key(KeyCode::Esc));

        assert_eq!(app.screen, Screen::Admin);
        assert_eq!(app.selected, 0);
        assert!(cmds.is_empty());
    }

    // Test 7: Loaded::Members populates app.members and resets selected
    #[test]
    fn loaded_members_populates_and_resets_selection() {
        let mut app = App::new();
        app.screen = Screen::Members;
        app.loading = true;
        app.selected = 3;

        update(
            &mut app,
            Msg::Loaded(Loaded::Members(vec![
                role_assignment("r1", "i1", "admin"),
                role_assignment("r2", "i2", "viewer"),
            ])),
        );

        assert_eq!(app.members.len(), 2);
        assert_eq!(app.selected, 0, "selected must reset to 0");
        assert!(!app.loading);
    }

    // Test 7b: Loaded::Identities populates app.identities and resets selected
    #[test]
    fn loaded_identities_populates_and_resets_selection() {
        let mut app = App::new();
        app.screen = Screen::Identities;
        app.loading = true;
        app.selected = 5;

        update(
            &mut app,
            Msg::Loaded(Loaded::Identities(vec![
                identity("id1", "alice", "human"),
                identity("id2", "ci-bot", "machine"),
                identity("id3", "admin", "human"),
            ])),
        );

        assert_eq!(app.identities.len(), 3);
        assert_eq!(app.selected, 0);
        assert!(!app.loading);
    }

    // Test 7c: Loaded::Rotation sets app.rotation
    #[test]
    fn loaded_rotation_sets_rotation_field() {
        let mut app = App::new();
        app.screen = Screen::Rotation;
        app.loading = true;

        app.selected = 3; // pretend a stale cursor from a prior screen
        let rs = rotation_status();
        update(&mut app, Msg::Loaded(Loaded::Rotation(rs)));

        assert!(app.rotation.is_some(), "rotation must be set");
        assert!(!app.loading);
        assert_eq!(app.selected, 0, "selected must reset to 0 on load");
        // Check kms age_days
        assert_eq!(app.rotation.as_ref().unwrap().kms.age_days, 10);
    }

    // Test 8: active_list_len for Admin=4 (Members/Identities/Rotation/DynamicSecrets), Members=members.len(), Rotation=2
    #[test]
    fn active_list_len_admin_is_4() {
        let mut app = App::new();
        app.screen = Screen::Admin;
        assert_eq!(app.active_list_len(), 4);
    }

    #[test]
    fn active_list_len_members_matches_data() {
        let mut app = App::new();
        app.screen = Screen::Members;
        app.members = vec![
            role_assignment("r1", "i1", "admin"),
            role_assignment("r2", "i2", "viewer"),
        ];
        assert_eq!(app.active_list_len(), 2);
    }

    #[test]
    fn active_list_len_identities_matches_data() {
        let mut app = App::new();
        app.screen = Screen::Identities;
        app.identities = vec![identity("id1", "alice", "human")];
        assert_eq!(app.active_list_len(), 1);
    }

    #[test]
    fn active_list_len_rotation_is_0_before_load_and_2_after() {
        let mut app = App::new();
        app.screen = Screen::Rotation;
        // Before data loads, there are no rows — avoid a phantom cursor.
        assert_eq!(app.active_list_len(), 0, "no rows until rotation loads");
        // Once the status is loaded, two rows (kms + root) exist.
        app.rotation = Some(rotation_status());
        assert_eq!(app.active_list_len(), 2);
    }

    // Test 9: R on Members emits LoadMembers; on Identities emits LoadIdentities; on Rotation emits LoadRotation
    #[test]
    fn r_on_members_emits_load_members() {
        let mut app = App::new();
        app.screen = Screen::Members;
        app.project = Some("proj".to_string());

        let cmds = update(&mut app, key(KeyCode::Char('R')));

        assert!(app.loading);
        assert_eq!(cmds.len(), 1);
        assert!(
            matches!(&cmds[0], Cmd::LoadMembers { project } if *project == Some("proj".to_string())),
            "R on Members must emit LoadMembers, got: {:?}",
            cmds
        );
    }

    #[test]
    fn r_on_identities_emits_load_identities() {
        let mut app = App::new();
        app.screen = Screen::Identities;

        let cmds = update(&mut app, key(KeyCode::Char('R')));

        assert!(app.loading);
        assert_eq!(cmds.len(), 1);
        assert!(
            matches!(&cmds[0], Cmd::LoadIdentities),
            "R on Identities must emit LoadIdentities, got: {:?}",
            cmds
        );
    }

    #[test]
    fn r_on_rotation_emits_load_rotation() {
        let mut app = App::new();
        app.screen = Screen::Rotation;

        let cmds = update(&mut app, key(KeyCode::Char('R')));

        assert!(app.loading);
        assert_eq!(cmds.len(), 1);
        assert!(
            matches!(&cmds[0], Cmd::LoadRotation),
            "R on Rotation must emit LoadRotation, got: {:?}",
            cmds
        );
    }

    // ---- admin hub — tokens + dynamic secrets (5.C.2) ----

    fn access_token(id: &str, identity_id: &str) -> cryptal_proto::AccessTokenMetaDto {
        cryptal_proto::AccessTokenMetaDto {
            id: id.to_string(),
            identity_id: identity_id.to_string(),
            scope: vec!["project:*:read".to_string()],
            expires_at: None,
            created_at: 1_000,
            last_used_at: Some(2_000),
        }
    }

    fn provider_config(name: &str, kind: &str) -> cryptal_proto::ProviderConfigView {
        cryptal_proto::ProviderConfigView {
            name: name.to_string(),
            kind: kind.to_string(),
            default_ttl_secs: 3600,
            creation_sql: "CREATE USER ...".to_string(),
            revocation_sql: "DROP USER ...".to_string(),
            created_at: 0,
            updated_at: 0,
        }
    }

    fn lease_view(id: &str, username: &str) -> cryptal_proto::LeaseView {
        cryptal_proto::LeaseView {
            id: id.to_string(),
            config_id: "cfg1".to_string(),
            username: username.to_string(),
            created_at: 0,
            expires_at: 9_999_999,
            revoked_at: None,
        }
    }

    // 5.C.2 Test 1: Enter on Identities row drills into Tokens screen
    #[test]
    fn enter_on_identities_row_opens_tokens_screen() {
        let mut app = App::new();
        app.screen = Screen::Identities;
        app.identities = vec![identity("id-alice", "alice", "human")];
        app.selected = 0;
        // Stale tokens from a previously-viewed identity must NOT leak through.
        app.tokens = vec![access_token("t-old", "id-bob")];

        let cmds = update(&mut app, key(KeyCode::Enter));

        assert_eq!(
            app.screen,
            Screen::Tokens,
            "Enter on Identities must go to Tokens"
        );
        assert_eq!(app.selected, 0);
        assert!(app.loading);
        assert!(app.tokens_identity.is_some(), "tokens_identity must be set");
        assert_eq!(app.tokens_identity.as_ref().unwrap().id, "id-alice");
        assert!(
            app.tokens.is_empty(),
            "previous identity's tokens must be cleared on drill"
        );
        assert_eq!(cmds.len(), 1);
        assert!(
            matches!(&cmds[0], Cmd::LoadTokens { identity_id } if identity_id == "id-alice"),
            "must emit LoadTokens with the identity's id, got: {:?}",
            cmds
        );
    }

    // 5.C.2 Test 2: Esc from Tokens returns to Identities
    #[test]
    fn esc_from_tokens_goes_to_identities() {
        let mut app = App::new();
        app.screen = Screen::Tokens;
        app.selected = 2;

        let cmds = update(&mut app, key(KeyCode::Esc));

        assert_eq!(app.screen, Screen::Identities);
        assert_eq!(app.selected, 0);
        assert!(cmds.is_empty());
    }

    // 5.C.2 Test 3: Admin Enter on "Dynamic Secrets" (index 3) WITH project → DynamicSecrets + LoadDynamic
    #[test]
    fn admin_enter_dynamic_secrets_with_project_emits_load_dynamic() {
        let mut app = App::new();
        app.screen = Screen::Admin;
        app.selected = 3; // "Dynamic Secrets"
        app.project = Some("p".to_string());

        let cmds = update(&mut app, key(KeyCode::Enter));

        assert_eq!(app.screen, Screen::DynamicSecrets);
        assert!(app.loading);
        assert_eq!(cmds.len(), 1);
        assert!(
            matches!(&cmds[0], Cmd::LoadDynamic { project } if project == "p"),
            "must emit LoadDynamic with project, got: {:?}",
            cmds
        );
    }

    // 5.C.2 Test 4: Admin Enter on "Dynamic Secrets" without project → stays Admin, sets status
    #[test]
    fn admin_enter_dynamic_secrets_without_project_stays_admin_and_sets_status() {
        let mut app = App::new();
        app.screen = Screen::Admin;
        app.selected = 3; // "Dynamic Secrets"
        app.project = None;

        let cmds = update(&mut app, key(KeyCode::Enter));

        assert_eq!(
            app.screen,
            Screen::Admin,
            "must stay on Admin screen when no project"
        );
        assert!(cmds.is_empty(), "must emit no Cmd when no project");
        assert!(app.status.is_some(), "must set a status message");
    }

    // 5.C.2 Test 5: Esc from DynamicSecrets returns to Admin hub
    #[test]
    fn esc_from_dynamic_secrets_goes_to_admin() {
        let mut app = App::new();
        app.screen = Screen::DynamicSecrets;
        app.selected = 1;

        let cmds = update(&mut app, key(KeyCode::Esc));

        assert_eq!(app.screen, Screen::Admin);
        assert_eq!(app.selected, 0);
        assert!(cmds.is_empty());
    }

    // 5.C.2 Test 6a: Loaded::Tokens populates app.tokens, resets selected
    #[test]
    fn loaded_tokens_populates_and_resets_selection() {
        let mut app = App::new();
        app.screen = Screen::Tokens;
        app.loading = true;
        app.selected = 3;

        update(
            &mut app,
            Msg::Loaded(Loaded::Tokens(vec![
                access_token("t1", "id-alice"),
                access_token("t2", "id-alice"),
            ])),
        );

        assert_eq!(app.tokens.len(), 2);
        assert_eq!(app.selected, 0, "selected must reset to 0");
        assert!(!app.loading);
    }

    // 5.C.2 Test 6b: Loaded::Dynamic populates dyn_providers + dyn_leases, resets selected
    #[test]
    fn loaded_dynamic_populates_providers_and_leases() {
        let mut app = App::new();
        app.screen = Screen::DynamicSecrets;
        app.loading = true;
        app.selected = 2;

        update(
            &mut app,
            Msg::Loaded(Loaded::Dynamic {
                providers: vec![provider_config("pg-main", "postgres")],
                leases: vec![lease_view("l1", "user_abc"), lease_view("l2", "user_def")],
            }),
        );

        assert_eq!(app.dyn_providers.len(), 1);
        assert_eq!(app.dyn_leases.len(), 2);
        assert_eq!(app.selected, 0, "selected must reset to 0");
        assert!(!app.loading);
    }

    // 5.C.2 Test 7a: active_list_len for Tokens = tokens.len()
    #[test]
    fn active_list_len_tokens_matches_data() {
        let mut app = App::new();
        app.screen = Screen::Tokens;
        app.tokens = vec![access_token("t1", "id-alice"), access_token("t2", "id-bob")];
        assert_eq!(app.active_list_len(), 2);
    }

    // 5.C.2 Test 7b: active_list_len for DynamicSecrets respects dyn_focus (updated in 5.D.3)
    #[test]
    fn active_list_len_dynamic_secrets_uses_focused_table() {
        use crate::model::DynFocus;
        let mut app = App::new();
        app.screen = Screen::DynamicSecrets;
        app.dyn_providers = vec![provider_config("pg", "postgres")];
        app.dyn_leases = vec![lease_view("l1", "user1")];
        // Focus=Providers (default): len = providers.len() = 1
        assert_eq!(app.dyn_focus, DynFocus::Providers);
        assert_eq!(
            app.active_list_len(),
            1,
            "focus=Providers → providers.len()"
        );
        // Focus=Leases: len = leases.len() = 1
        app.dyn_focus = DynFocus::Leases;
        assert_eq!(app.active_list_len(), 1, "focus=Leases → leases.len()");
    }

    // 5.C.2 Test 8a: R on Tokens (with tokens_identity Some) emits LoadTokens
    #[test]
    fn r_on_tokens_with_identity_emits_load_tokens() {
        let mut app = App::new();
        app.screen = Screen::Tokens;
        app.tokens_identity = Some(identity("id-alice", "alice", "human"));

        let cmds = update(&mut app, key(KeyCode::Char('R')));

        assert!(app.loading);
        assert_eq!(cmds.len(), 1);
        assert!(
            matches!(&cmds[0], Cmd::LoadTokens { identity_id } if identity_id == "id-alice"),
            "R on Tokens must emit LoadTokens, got: {:?}",
            cmds
        );
    }

    // 5.C.2 Test 8b: R on DynamicSecrets (project Some) emits LoadDynamic
    #[test]
    fn r_on_dynamic_secrets_with_project_emits_load_dynamic() {
        let mut app = App::new();
        app.screen = Screen::DynamicSecrets;
        app.project = Some("proj-x".to_string());

        let cmds = update(&mut app, key(KeyCode::Char('R')));

        assert!(app.loading);
        assert_eq!(cmds.len(), 1);
        assert!(
            matches!(&cmds[0], Cmd::LoadDynamic { project } if project == "proj-x"),
            "R on DynamicSecrets must emit LoadDynamic, got: {:?}",
            cmds
        );
    }

    // 5.C.2 Test 9: ADMIN_MENU has 4 entries and index 3 is "Dynamic Secrets"
    #[test]
    fn admin_menu_has_four_entries_with_dynamic_secrets_last() {
        use crate::model::ADMIN_MENU;
        assert_eq!(ADMIN_MENU.len(), 4, "ADMIN_MENU must have 4 entries");
        assert_eq!(
            ADMIN_MENU[3], "Dynamic Secrets",
            "index 3 must be 'Dynamic Secrets'"
        );
    }

    // ---- form overlay tests (5.D.1) ----

    // Test 1: 'a' on Identities opens a form with 2 fields, focused=0, action=CreateIdentity
    #[test]
    fn a_on_identities_opens_create_identity_form() {
        use crate::model::{FieldKind, FormAction};
        let mut app = App::new();
        app.screen = Screen::Identities;

        let cmds = update(&mut app, key(KeyCode::Char('a')));

        assert!(cmds.is_empty(), "opening form emits no Cmd");
        let form = app.form.expect("form must be open");
        assert_eq!(form.fields.len(), 2, "create-identity form has 2 fields");
        assert_eq!(form.focused, 0, "initial focus is field 0");
        assert_eq!(form.action, FormAction::CreateIdentity);
        assert_eq!(form.fields[0].label, "name");
        assert!(matches!(
            form.fields[0].kind,
            FieldKind::Text { secret: false }
        ));
        assert!(!form.fields[0].optional, "name field is required");
        assert_eq!(form.fields[1].label, "kind");
        assert_eq!(form.fields[1].value, "user", "kind defaults to 'user'");
        assert!(form.fields[1].optional, "kind field is optional");
    }

    // Test 2: Tab moves focus 0→1→0 (wrap); BackTab/Up moves back
    #[test]
    fn form_tab_cycles_focus() {
        let mut app = App::new();
        app.screen = Screen::Identities;
        update(&mut app, key(KeyCode::Char('a'))); // open form
        assert_eq!(app.form.as_ref().unwrap().focused, 0);

        update(&mut app, key(KeyCode::Tab));
        assert_eq!(
            app.form.as_ref().unwrap().focused,
            1,
            "Tab moves to field 1"
        );

        update(&mut app, key(KeyCode::Tab));
        assert_eq!(app.form.as_ref().unwrap().focused, 0, "Tab wraps back to 0");

        update(&mut app, key(KeyCode::BackTab));
        assert_eq!(
            app.form.as_ref().unwrap().focused,
            1,
            "BackTab moves back (wraps)"
        );

        update(&mut app, key(KeyCode::Down));
        assert_eq!(app.form.as_ref().unwrap().focused, 0, "Down moves forward");

        update(&mut app, key(KeyCode::Up));
        assert_eq!(app.form.as_ref().unwrap().focused, 1, "Up moves back");
    }

    // Test 3: Typing on a Text field appends; Backspace pops; 'h'/'l' insert chars (NOT nav)
    #[test]
    fn form_text_field_typing_and_backspace() {
        let mut app = App::new();
        app.screen = Screen::Identities;
        update(&mut app, key(KeyCode::Char('a'))); // open form; field 0 is Text

        // type "hello"
        for c in "hello".chars() {
            update(&mut app, key(KeyCode::Char(c)));
        }
        assert_eq!(app.form.as_ref().unwrap().fields[0].value, "hello");

        // backspace pops 'o'
        update(&mut app, key(KeyCode::Backspace));
        assert_eq!(app.form.as_ref().unwrap().fields[0].value, "hell");

        // 'h' and 'l' insert as text chars (NOT treated as nav while on a Text field)
        update(&mut app, key(KeyCode::Char('h')));
        update(&mut app, key(KeyCode::Char('l')));
        assert_eq!(
            app.form.as_ref().unwrap().fields[0].value,
            "hellhl",
            "h and l must be inserted as text chars on a Text field"
        );
    }

    // Test 4: On a Select field, Right cycles to next option; Left cycles back; typed chars are ignored
    #[test]
    fn form_select_field_arrow_cycling_and_typed_chars_ignored() {
        let mut app = App::new();
        app.screen = Screen::Members;
        update(&mut app, key(KeyCode::Char('a'))); // open assign-member form
        // focus field 1 (role Select with options ["viewer","member","admin","owner"], default "member")
        update(&mut app, key(KeyCode::Tab));
        {
            let form = app.form.as_ref().unwrap();
            assert_eq!(form.focused, 1, "must be on the role Select field");
            assert_eq!(form.fields[1].value, "member", "default is 'member'");
        }

        // Right cycles forward: member -> admin
        update(&mut app, key(KeyCode::Right));
        assert_eq!(app.form.as_ref().unwrap().fields[1].value, "admin");

        // Right again: admin -> owner
        update(&mut app, key(KeyCode::Right));
        assert_eq!(app.form.as_ref().unwrap().fields[1].value, "owner");

        // Right wraps: owner -> viewer
        update(&mut app, key(KeyCode::Right));
        assert_eq!(app.form.as_ref().unwrap().fields[1].value, "viewer");

        // Left wraps back: viewer -> owner
        update(&mut app, key(KeyCode::Left));
        assert_eq!(app.form.as_ref().unwrap().fields[1].value, "owner");

        // Typing a char on a Select field is ignored
        let val_before = app.form.as_ref().unwrap().fields[1].value.clone();
        update(&mut app, key(KeyCode::Char('x')));
        assert_eq!(
            app.form.as_ref().unwrap().fields[1].value,
            val_before,
            "typing on a Select field must be ignored"
        );
    }

    // Test 5: Submitting CreateIdentity with a name emits Cmd::CreateIdentity; kind defaults "user"
    #[test]
    fn submit_create_identity_form_emits_cmd() {
        let mut app = App::new();
        app.screen = Screen::Identities;
        update(&mut app, key(KeyCode::Char('a'))); // open form

        // type name "alice" (kind stays default "user")
        for c in "alice".chars() {
            update(&mut app, key(KeyCode::Char(c)));
        }

        let cmds = update(&mut app, key(KeyCode::Enter));

        assert!(app.form.is_none(), "form must be closed after submit");
        assert!(app.loading, "loading must be set after submit");
        assert_eq!(cmds.len(), 1);
        assert!(
            matches!(&cmds[0], Cmd::CreateIdentity { name, kind }
                if name == "alice" && kind == "user"),
            "wrong cmd: {:?}",
            cmds
        );
    }

    // Test 6: Submitting CreateIdentity with empty name sets status and keeps form open
    #[test]
    fn submit_create_identity_empty_name_keeps_form_open() {
        let mut app = App::new();
        app.screen = Screen::Identities;
        update(&mut app, key(KeyCode::Char('a'))); // open form with empty name

        let cmds = update(&mut app, key(KeyCode::Enter));

        assert!(cmds.is_empty(), "no Cmd emitted on validation error");
        assert!(
            app.form.is_some(),
            "form must remain open on validation error"
        );
        assert!(app.status.is_some(), "status must be set");
        assert!(!app.loading, "loading must NOT be set");
    }

    // Test 7: 'a' on Members opens assign form; role Select defaults "member"; submit emits Cmd::AssignMember
    #[test]
    fn a_on_members_opens_assign_form_and_submit_emits_cmd() {
        use crate::model::FormAction;
        let mut app = App::new();
        app.screen = Screen::Members;
        app.project = Some("my-proj".into());

        let cmds = update(&mut app, key(KeyCode::Char('a')));
        assert!(cmds.is_empty(), "opening form emits no Cmd");

        {
            let form = app.form.as_ref().expect("form must be open");
            assert_eq!(form.fields.len(), 2);
            assert_eq!(form.fields[0].label, "identity_id");
            assert_eq!(form.fields[1].label, "role");
            assert_eq!(form.fields[1].value, "member", "role defaults to 'member'");
            assert_eq!(
                form.action,
                FormAction::AssignMember {
                    project: Some("my-proj".into())
                },
                "project captured at form-open time"
            );
        }

        // type identity_id
        for c in "id-alice".chars() {
            update(&mut app, key(KeyCode::Char(c)));
        }

        let cmds = update(&mut app, key(KeyCode::Enter));

        assert!(app.form.is_none(), "form closed after submit");
        assert_eq!(cmds.len(), 1);
        assert!(
            matches!(&cmds[0], Cmd::AssignMember { project, identity_id, role }
                if project == &Some("my-proj".to_string()) && identity_id == "id-alice" && role == "member"),
            "wrong cmd: {:?}",
            cmds
        );
    }

    // Test 8: 'd' on Identities opens ConfirmAction::DeleteIdentity; 'y' emits Cmd::DeleteIdentity
    #[test]
    fn d_on_identities_opens_confirm_and_y_emits_delete_cmd() {
        let mut app = App::new();
        app.screen = Screen::Identities;
        app.identities = vec![identity("id-1", "alice", "user")];
        app.selected = 0;

        let cmds = update(&mut app, key(KeyCode::Char('d')));
        assert!(cmds.is_empty(), "opening confirm emits no Cmd");
        {
            let confirm = app.confirm.as_ref().expect("confirm must be open");
            assert!(
                matches!(&confirm.action, ConfirmAction::DeleteIdentity { id, name }
                    if id == "id-1" && name == "alice"),
                "wrong confirm action: {:?}",
                confirm.action
            );
        }

        let cmds = update(&mut app, key(KeyCode::Char('y')));
        assert_eq!(cmds.len(), 1);
        assert!(
            matches!(&cmds[0], Cmd::DeleteIdentity { id } if id == "id-1"),
            "wrong Cmd: {:?}",
            cmds
        );
        assert!(app.confirm.is_none(), "confirm must be cleared after y");
    }

    // Test 9: 'd' on Members opens ConfirmAction::RemoveMember with the assignment's own
    // project/role/identity_id; 'y' emits Cmd::RemoveMember
    #[test]
    fn d_on_members_opens_confirm_and_y_emits_remove_cmd() {
        let mut app = App::new();
        app.screen = Screen::Members;
        // The assignment has its own project (may differ from app.project)
        app.members = vec![role_assignment_with_project(
            "assign-1",
            "id-bob",
            Some("their-proj"),
            "admin",
        )];
        app.selected = 0;
        app.project = Some("other-proj".into()); // app.project intentionally different

        let cmds = update(&mut app, key(KeyCode::Char('d')));
        assert!(cmds.is_empty());
        {
            let confirm = app.confirm.as_ref().expect("confirm must be open");
            assert!(
                matches!(&confirm.action, ConfirmAction::RemoveMember { project, identity_id, role }
                    if project == &Some("their-proj".to_string()) && identity_id == "id-bob" && role == "admin"),
                "must carry assignment's own project (not app.project): {:?}",
                confirm.action
            );
        }

        let cmds = update(&mut app, key(KeyCode::Char('y')));
        assert_eq!(cmds.len(), 1);
        assert!(
            matches!(&cmds[0], Cmd::RemoveMember { project, identity_id, role }
                if project == &Some("their-proj".to_string()) && identity_id == "id-bob" && role == "admin"),
            "wrong Cmd: {:?}",
            cmds
        );
    }

    // ---- 5.D.3 tests (Dynamic Secrets mutations) ----

    // Helper: put app on DynamicSecrets screen with a project set
    fn dyn_app_with_project(project: &str) -> App {
        let mut app = App::new();
        app.screen = Screen::DynamicSecrets;
        app.project = Some(project.to_string());
        app
    }

    // 5.D.3 Test 1: Tab on DynamicSecrets toggles dyn_focus Providers→Leases and resets selected
    #[test]
    fn tab_on_dynamic_secrets_toggles_focus_and_resets_selected() {
        use crate::model::DynFocus;
        let mut app = dyn_app_with_project("p");
        app.dyn_providers = vec![
            provider_config("pg", "postgres"),
            provider_config("pg2", "postgres"),
        ];
        app.dyn_leases = vec![lease_view("l1", "u1"), lease_view("l2", "u2")];
        app.selected = 1;

        // Default focus is Providers
        assert_eq!(app.dyn_focus, DynFocus::Providers);

        // Tab switches to Leases, resets selected
        update(&mut app, key(KeyCode::Tab));
        assert_eq!(app.dyn_focus, DynFocus::Leases, "Tab must switch to Leases");
        assert_eq!(app.selected, 0, "Tab must reset selected to 0");

        // Tab again switches back to Providers
        app.selected = 1;
        update(&mut app, key(KeyCode::Tab));
        assert_eq!(
            app.dyn_focus,
            DynFocus::Providers,
            "Tab must switch back to Providers"
        );
        assert_eq!(app.selected, 0, "Tab must reset selected to 0");
    }

    // 5.D.3 Test 2: active_list_len on DynamicSecrets = providers.len() when focus=Providers, leases.len() when focus=Leases
    #[test]
    fn active_list_len_dynamic_secrets_respects_focus() {
        use crate::model::DynFocus;
        let mut app = App::new();
        app.screen = Screen::DynamicSecrets;
        app.dyn_providers = vec![
            provider_config("p1", "postgres"),
            provider_config("p2", "postgres"),
        ];
        app.dyn_leases = vec![lease_view("l1", "u1")];

        // Focus=Providers (default) → len = providers.len()
        assert_eq!(app.dyn_focus, DynFocus::Providers);
        assert_eq!(
            app.active_list_len(),
            2,
            "focus=Providers → providers.len()"
        );

        // Focus=Leases → len = leases.len()
        app.dyn_focus = DynFocus::Leases;
        assert_eq!(app.active_list_len(), 1, "focus=Leases → leases.len()");
    }

    // 5.D.3 Test 3a: 'a' on DynamicSecrets with project Some opens a 6-field PutProvider form;
    //   DSN field (index 3) has FieldKind::Text{secret:true}
    #[test]
    fn a_on_dynamic_secrets_with_project_opens_put_provider_form() {
        use crate::model::{DynFocus, FieldKind, FormAction};
        let mut app = dyn_app_with_project("my-proj");
        app.dyn_focus = DynFocus::Providers;

        let cmds = update(&mut app, key(KeyCode::Char('a')));

        assert!(cmds.is_empty(), "opening form emits no Cmd");
        let form = app.form.expect("form must be open");
        assert_eq!(form.fields.len(), 6, "put-provider form has 6 fields");
        assert_eq!(form.focused, 0, "initial focus is field 0");
        assert_eq!(form.fields[0].label, "name");
        assert_eq!(form.fields[1].label, "kind");
        assert_eq!(form.fields[2].label, "default ttl (secs)");
        assert_eq!(form.fields[2].value, "3600", "default ttl is 3600");
        assert_eq!(form.fields[3].label, "admin DSN");
        assert!(
            matches!(form.fields[3].kind, FieldKind::Text { secret: true }),
            "DSN field must be Text{{secret:true}}, got: {:?}",
            form.fields[3].kind
        );
        assert!(!form.fields[3].optional, "DSN field is required");
        assert_eq!(form.fields[4].label, "creation SQL (optional)");
        assert!(form.fields[4].optional, "creation SQL is optional");
        assert_eq!(form.fields[5].label, "revocation SQL (optional)");
        assert!(form.fields[5].optional, "revocation SQL is optional");
        assert!(
            matches!(&form.action, FormAction::PutProvider { project } if project == "my-proj"),
            "action must be PutProvider with project, got: {:?}",
            form.action
        );
    }

    // 5.D.3 Test 3b: 'a' on DynamicSecrets with project None → sets status, no form
    #[test]
    fn a_on_dynamic_secrets_without_project_sets_status_no_form() {
        let mut app = App::new();
        app.screen = Screen::DynamicSecrets;
        app.project = None;

        let cmds = update(&mut app, key(KeyCode::Char('a')));

        assert!(cmds.is_empty(), "no Cmd emitted");
        assert!(app.form.is_none(), "form must NOT open");
        assert!(app.status.is_some(), "status must be set");
    }

    // 5.D.3 Test 4: Submit PutProvider form — valid fields emit Cmd::PutProvider;
    //   validation errors keep form open.
    #[test]
    fn submit_put_provider_form_emits_cmd_with_parsed_ttl_and_dsn() {
        use crate::model::Cmd;
        let mut app = dyn_app_with_project("proj");
        update(&mut app, key(KeyCode::Char('a'))); // open form

        // Field 0: name = "pg-main"
        for c in "pg-main".chars() {
            update(&mut app, key(KeyCode::Char(c)));
        }
        // Field 1: kind = "postgres" (default Select, skip)
        update(&mut app, key(KeyCode::Tab));
        update(&mut app, key(KeyCode::Tab)); // skip kind; now on ttl
        // Field 2: ttl — clear the default "3600" then type "7200"
        for _ in 0..4 {
            update(&mut app, key(KeyCode::Backspace));
        }
        for c in "7200".chars() {
            update(&mut app, key(KeyCode::Char(c)));
        }
        update(&mut app, key(KeyCode::Tab)); // to DSN
        // Field 3: DSN
        for c in "postgres://u:sekret@h/db".chars() {
            update(&mut app, key(KeyCode::Char(c)));
        }
        // Fields 4 & 5 stay blank (optional)

        let cmds = update(&mut app, key(KeyCode::Enter));

        assert!(app.form.is_none(), "form must close after submit");
        assert!(app.loading, "loading must be set");
        assert_eq!(cmds.len(), 1);
        assert!(
            matches!(&cmds[0], Cmd::PutProvider {
                project, name, kind, ttl, dsn, creation_sql, revocation_sql
            } if project == "proj"
              && name == "pg-main"
              && kind == "postgres"
              && *ttl == 7200
              && dsn == "postgres://u:sekret@h/db"
              && creation_sql.is_none()
              && revocation_sql.is_none()),
            "wrong Cmd::PutProvider: {:?}",
            cmds
        );
    }

    #[test]
    fn submit_put_provider_form_empty_name_keeps_form_open() {
        let mut app = dyn_app_with_project("proj");
        update(&mut app, key(KeyCode::Char('a'))); // open form (name empty)

        let cmds = update(&mut app, key(KeyCode::Enter));
        assert!(cmds.is_empty());
        assert!(app.form.is_some(), "form must remain open on empty name");
        assert!(app.status.is_some(), "status must be set");
        assert!(!app.loading);
    }

    #[test]
    fn submit_put_provider_form_empty_dsn_keeps_form_open() {
        let mut app = dyn_app_with_project("proj");
        update(&mut app, key(KeyCode::Char('a'))); // open form

        // Fill name
        for c in "pg".chars() {
            update(&mut app, key(KeyCode::Char(c)));
        }
        // Skip to TTL (field 2) - field 1 is select
        update(&mut app, key(KeyCode::Tab));
        update(&mut app, key(KeyCode::Tab));
        // TTL default 3600, leave it (but we need to clear the field and retype, default is "3600")
        // Just leave ttl at 3600 (already "3600" as default)
        update(&mut app, key(KeyCode::Tab)); // to DSN (field 3)
        // Leave DSN empty — submit immediately

        let cmds = update(&mut app, key(KeyCode::Enter));
        assert!(cmds.is_empty());
        assert!(app.form.is_some(), "form must remain open on empty DSN");
        assert!(app.status.is_some(), "status must be set");
    }

    #[test]
    fn submit_put_provider_form_bad_ttl_keeps_form_open() {
        let mut app = dyn_app_with_project("proj");
        update(&mut app, key(KeyCode::Char('a'))); // open form

        // Fill name
        for c in "pg".chars() {
            update(&mut app, key(KeyCode::Char(c)));
        }
        // Tab to kind (select), Tab to ttl
        update(&mut app, key(KeyCode::Tab));
        update(&mut app, key(KeyCode::Tab));
        // Clear the "3600" default and type "abc"
        for _ in 0..4 {
            update(&mut app, key(KeyCode::Backspace));
        }
        for c in "abc".chars() {
            update(&mut app, key(KeyCode::Char(c)));
        }
        // Tab to DSN
        update(&mut app, key(KeyCode::Tab));
        for c in "postgres://x".chars() {
            update(&mut app, key(KeyCode::Char(c)));
        }

        let cmds = update(&mut app, key(KeyCode::Enter));
        assert!(cmds.is_empty());
        assert!(app.form.is_some(), "form must remain open on bad TTL");
        assert!(app.status.is_some(), "status must be set");
    }

    // 5.D.3 Test 5: 'i' on DynamicSecrets with selected provider (focus=Providers) emits Cmd::IssueCreds
    #[test]
    fn i_on_dynamic_secrets_with_selected_provider_emits_issue_creds() {
        use crate::model::{Cmd, DynFocus};
        let mut app = dyn_app_with_project("proj");
        app.dyn_focus = DynFocus::Providers;
        app.dyn_providers = vec![provider_config("pg-main", "postgres")];
        app.selected = 0;

        let cmds = update(&mut app, key(KeyCode::Char('i')));

        assert!(app.loading, "loading must be set");
        assert_eq!(cmds.len(), 1);
        assert!(
            matches!(&cmds[0], Cmd::IssueCreds { project, provider, ttl }
                if project == "proj" && provider == "pg-main" && ttl.is_none()),
            "wrong Cmd::IssueCreds: {:?}",
            cmds
        );
    }

    // 5.D.3 Test 6: 'D' on a selected provider → ConfirmAction::DeleteProvider; 'y' → Cmd::DeleteProvider
    #[test]
    fn capital_d_on_dynamic_secrets_provider_opens_confirm_and_y_emits_delete_provider() {
        use crate::model::{Cmd, DynFocus};
        let mut app = dyn_app_with_project("proj");
        app.dyn_focus = DynFocus::Providers;
        app.dyn_providers = vec![provider_config("pg-main", "postgres")];
        app.selected = 0;

        let cmds = update(&mut app, key(KeyCode::Char('D')));
        assert!(cmds.is_empty(), "opening confirm emits no Cmd");
        {
            let confirm = app.confirm.as_ref().expect("confirm must be open");
            assert!(
                matches!(&confirm.action, ConfirmAction::DeleteProvider { project, name }
                    if project == "proj" && name == "pg-main"),
                "wrong confirm action: {:?}",
                confirm.action
            );
        }

        let cmds = update(&mut app, key(KeyCode::Char('y')));
        assert_eq!(cmds.len(), 1);
        assert!(
            matches!(&cmds[0], Cmd::DeleteProvider { project, name }
                if project == "proj" && name == "pg-main"),
            "wrong Cmd: {:?}",
            cmds
        );
        assert!(app.confirm.is_none(), "confirm must be cleared after y");
    }

    // 5.D.3 Test 7a: 'x' on DynamicSecrets (focus=Leases) with selected lease → ConfirmAction::RevokeLease; 'y' → Cmd::RevokeLease
    #[test]
    fn x_on_dynamic_secrets_lease_opens_confirm_and_y_emits_revoke_lease() {
        use crate::model::{Cmd, DynFocus};
        let mut app = dyn_app_with_project("proj");
        app.dyn_focus = DynFocus::Leases;
        app.dyn_leases = vec![lease_view("lease-id-1", "user_abc")];
        app.selected = 0;

        let cmds = update(&mut app, key(KeyCode::Char('x')));
        assert!(cmds.is_empty(), "opening confirm emits no Cmd");
        {
            let confirm = app.confirm.as_ref().expect("confirm must be open");
            assert!(
                matches!(&confirm.action, ConfirmAction::RevokeLease { project, lease_id }
                    if project == "proj" && lease_id == "lease-id-1"),
                "wrong confirm action: {:?}",
                confirm.action
            );
        }

        let cmds = update(&mut app, key(KeyCode::Char('y')));
        assert_eq!(cmds.len(), 1);
        assert!(
            matches!(&cmds[0], Cmd::RevokeLease { project, lease_id }
                if project == "proj" && lease_id == "lease-id-1"),
            "wrong Cmd: {:?}",
            cmds
        );
        assert!(app.confirm.is_none(), "confirm must be cleared after y");
    }

    // 5.D.3 Test 7b: 'x' with focus=Providers → sets status hint, no confirm
    #[test]
    fn x_on_dynamic_secrets_with_providers_focus_sets_status_hint() {
        use crate::model::DynFocus;
        let mut app = dyn_app_with_project("proj");
        app.dyn_focus = DynFocus::Providers;
        app.dyn_leases = vec![lease_view("l1", "u1")];

        let cmds = update(&mut app, key(KeyCode::Char('x')));
        assert!(cmds.is_empty(), "no Cmd emitted");
        assert!(app.confirm.is_none(), "no confirm when focus=Providers");
        assert!(app.status.is_some(), "status hint must be set");
    }

    // 5.D.3 Test 8: DSN redaction — Cmd::PutProvider debug does NOT contain the DSN value
    #[test]
    fn cmd_put_provider_debug_redacts_dsn() {
        use crate::model::Cmd;
        let cmd = Cmd::PutProvider {
            project: "proj".into(),
            name: "pg".into(),
            kind: "postgres".into(),
            ttl: 3600,
            dsn: "postgres://user:pw123@host/db".into(),
            creation_sql: None,
            revocation_sql: None,
        };
        let s = format!("{cmd:?}");
        assert!(
            !s.contains("pw123"),
            "Cmd::PutProvider Debug must not contain DSN password; got: {s}"
        );
        assert!(
            !s.contains("postgres://user:pw123@host/db"),
            "Cmd::PutProvider Debug must not contain the full DSN; got: {s}"
        );
        assert!(
            s.contains("<redacted>"),
            "Cmd::PutProvider Debug must contain redaction marker; got: {s}"
        );
    }

    // 5.D.3 Test 8b: App debug does not contain DSN value when form is open with secret DSN field
    #[test]
    fn app_debug_redacts_dsn_in_put_provider_form() {
        use crate::model::{FieldKind, FormAction, FormField, FormState};
        let mut app = App::new();
        app.form = Some(FormState {
            title: "New dynamic provider".into(),
            fields: vec![
                FormField {
                    label: "name".into(),
                    value: "pg".into(),
                    kind: FieldKind::Text { secret: false },
                    optional: false,
                },
                FormField {
                    label: "admin DSN".into(),
                    value: "postgres://user:dsnsecret123@host/db".into(),
                    kind: FieldKind::Text { secret: true },
                    optional: false,
                },
            ],
            focused: 1,
            action: FormAction::PutProvider {
                project: "proj".into(),
            },
        });
        let s = format!("{app:?}");
        assert!(
            !s.contains("dsnsecret123"),
            "App Debug must not contain DSN secret value; got: {s}"
        );
        assert!(
            s.contains("<redacted>"),
            "App Debug must contain redaction marker; got: {s}"
        );
    }

    // 5.D.3 Test 9 (regression): Ctrl-C dismisses a one-time secret WITHOUT quitting.
    // The secret_once dismiss block precedes the Ctrl-C-quits check in handle_key,
    // so even Ctrl-C must dismiss the minted secret rather than quit the app.
    #[test]
    fn ctrl_c_dismisses_secret_once_without_quitting() {
        use crate::model::SecretOnce;
        let mut app = App::new();
        app.secret_once = Some(SecretOnce {
            title: "Dynamic credentials issued".into(),
            label: "password".into(),
            value: "tok".into(),
            extra: vec![],
        });

        update(&mut app, key_ctrl(KeyCode::Char('c')));

        assert!(
            app.secret_once.is_none(),
            "Ctrl-C must dismiss the one-time secret"
        );
        assert!(
            !app.should_quit,
            "Ctrl-C must NOT quit while a one-time secret is open"
        );
    }

    // 5.D.3 Test 10 (regression): a validation-error re-store preserves the typed DSN
    // value (so the user can fix the form without retyping the secret) AND keeps it
    // redacted in Debug across the re-store.
    #[test]
    fn put_provider_validation_error_preserves_dsn_and_stays_redacted() {
        let mut app = dyn_app_with_project("p");
        update(&mut app, key(KeyCode::Char('a'))); // open PutProvider form

        // Fill the DSN field (index 3) directly with a secret value.
        app.form.as_mut().unwrap().fields[3].value = "postgres://u:pw@h/db".into();
        // Leave the required name field (index 0) empty → submit triggers a validation error.

        let cmds = update(&mut app, key(KeyCode::Enter));

        assert!(cmds.is_empty(), "no Cmd on validation error");
        assert!(
            app.form.is_some(),
            "form must remain open on validation error"
        );
        assert!(app.status.is_some(), "status must be set");
        // The typed DSN must survive the re-store so the user need not retype it.
        assert_eq!(
            app.form.as_ref().unwrap().fields[3].value,
            "postgres://u:pw@h/db",
            "DSN value must be preserved across the validation-error re-store"
        );
        // Redaction must hold across the re-store: Debug must not leak the DSN.
        let s = format!("{app:?}");
        assert!(
            !s.contains("pw"),
            "App Debug must not contain the DSN after re-store; got: {s}"
        );
        assert!(
            !s.contains("postgres://u:pw@h/db"),
            "App Debug must not contain the full DSN after re-store; got: {s}"
        );
    }

    // 5.D.3 Test 11 (regression): 'i' on DynamicSecrets with focus=Leases is a no-op hint
    // (mirrors x_on_dynamic_secrets_with_providers_focus_sets_status_hint).
    #[test]
    fn i_on_dynamic_secrets_with_leases_focus_sets_status_hint() {
        use crate::model::DynFocus;
        let mut app = dyn_app_with_project("p");
        app.dyn_focus = DynFocus::Leases;
        app.dyn_leases = vec![lease_view("l1", "u1")];

        let cmds = update(&mut app, key(KeyCode::Char('i')));

        assert!(cmds.is_empty(), "no Cmd when focus=Leases");
        assert!(app.status.is_some(), "status hint must be set");
    }

    // Test 10: While a form is open, 'q' does NOT quit and 'j' does NOT move selection
    #[test]
    fn while_form_open_q_does_not_quit_j_does_not_move() {
        let mut app = App::new();
        app.screen = Screen::Identities;
        app.identities = vec![
            identity("id-1", "alice", "user"),
            identity("id-2", "bob", "user"),
        ];

        update(&mut app, key(KeyCode::Char('a'))); // open form
        assert!(app.form.is_some());

        update(&mut app, key(KeyCode::Char('q')));
        assert!(!app.should_quit, "'q' must not quit while form is open");

        let sel_before = app.selected;
        update(&mut app, key(KeyCode::Char('j')));
        assert_eq!(
            app.selected, sel_before,
            "'j' must not move selection while form is open"
        );
    }

    // Test 11: A FormState with a Text{secret:true} field whose value is "sekret" →
    // format!("{:?}", app) does NOT contain "sekret"
    #[test]
    fn app_debug_redacts_secret_form_field() {
        use crate::model::{FieldKind, FormAction, FormField, FormState};
        let mut app = App::new();
        app.form = Some(FormState {
            title: "Sensitive".into(),
            fields: vec![FormField {
                label: "dsn".into(),
                value: "sekret".into(),
                kind: FieldKind::Text { secret: true },
                optional: false,
            }],
            focused: 0,
            action: FormAction::CreateIdentity,
        });
        let debug_str = format!("{app:?}");
        assert!(
            !debug_str.contains("sekret"),
            "App Debug must not leak secret form field value; got: {debug_str}"
        );
    }

    // ---- 5.D.2 tests ----

    // Test 1a: 'a' on Tokens with tokens_identity Some → opens mint form
    #[test]
    fn a_on_tokens_with_identity_opens_mint_form() {
        use crate::model::{FieldKind, FormAction};
        let mut app = App::new();
        app.screen = Screen::Tokens;
        app.tokens_identity = Some(identity("id-alice", "alice", "human"));

        let cmds = update(&mut app, key(KeyCode::Char('a')));

        assert!(cmds.is_empty(), "opening form emits no Cmd");
        let form = app.form.expect("form must be open");
        assert_eq!(form.fields.len(), 2, "mint form has 2 fields");
        assert_eq!(form.focused, 0);
        assert!(
            matches!(
                &form.action,
                FormAction::MintToken { identity_id } if identity_id == "id-alice"
            ),
            "action must be MintToken with identity_id, got: {:?}",
            form.action
        );
        assert_eq!(form.fields[0].label, "scope (comma-separated)");
        assert!(!form.fields[0].optional, "scope is required");
        assert!(matches!(
            form.fields[0].kind,
            FieldKind::Text { secret: false }
        ));
        assert_eq!(form.fields[1].label, "expires (days, blank=never)");
        assert!(form.fields[1].optional, "expires is optional");
    }

    // Test 1b: 'a' on Tokens with tokens_identity None → sets status, no form
    #[test]
    fn a_on_tokens_without_identity_sets_status_no_form() {
        let mut app = App::new();
        app.screen = Screen::Tokens;
        app.tokens_identity = None;

        let cmds = update(&mut app, key(KeyCode::Char('a')));

        assert!(cmds.is_empty(), "no Cmd emitted");
        assert!(app.form.is_none(), "form must NOT open");
        assert!(app.status.is_some(), "status must be set");
    }

    // Test 2: Submit mint form with "a,b, c" scope → Cmd::MintToken with scope=["a","b","c"], expires_days=None
    #[test]
    fn submit_mint_form_parses_scope_and_no_expiry() {
        let mut app = App::new();
        app.screen = Screen::Tokens;
        app.tokens_identity = Some(identity("id-alice", "alice", "human"));
        update(&mut app, key(KeyCode::Char('a'))); // open mint form

        // Type "a,b, c" into the scope field (field 0)
        for c in "a,b, c".chars() {
            update(&mut app, key(KeyCode::Char(c)));
        }
        // Leave expires blank (field 1 is already empty)

        let cmds = update(&mut app, key(KeyCode::Enter));

        assert!(app.form.is_none(), "form must be closed after submit");
        assert_eq!(cmds.len(), 1);
        assert!(
            matches!(&cmds[0], Cmd::MintToken { identity_id, scope, expires_days }
                if identity_id == "id-alice"
                && scope == &vec!["a".to_string(), "b".to_string(), "c".to_string()]
                && expires_days.is_none()),
            "wrong MintToken cmd: {:?}",
            cmds
        );
    }

    // Test 3: Mint form empty scope → status set, form stays open
    #[test]
    fn submit_mint_form_empty_scope_keeps_form_open() {
        let mut app = App::new();
        app.screen = Screen::Tokens;
        app.tokens_identity = Some(identity("id-alice", "alice", "human"));
        update(&mut app, key(KeyCode::Char('a'))); // open mint form with empty scope

        let cmds = update(&mut app, key(KeyCode::Enter));

        assert!(cmds.is_empty(), "no Cmd on validation error");
        assert!(app.form.is_some(), "form must remain open");
        assert!(app.status.is_some(), "status must be set");
        assert!(!app.loading, "loading must NOT be set");
    }

    // Test 4a: Mint form expiry "30" → expires_days=Some(30)
    #[test]
    fn submit_mint_form_expiry_30_days() {
        let mut app = App::new();
        app.screen = Screen::Tokens;
        app.tokens_identity = Some(identity("id-alice", "alice", "human"));
        update(&mut app, key(KeyCode::Char('a'))); // open mint form

        // Type scope
        for c in "read".chars() {
            update(&mut app, key(KeyCode::Char(c)));
        }
        // Tab to expires field
        update(&mut app, key(KeyCode::Tab));
        // Type "30"
        for c in "30".chars() {
            update(&mut app, key(KeyCode::Char(c)));
        }

        let cmds = update(&mut app, key(KeyCode::Enter));

        assert!(app.form.is_none(), "form must be closed");
        assert_eq!(cmds.len(), 1);
        assert!(
            matches!(
                &cmds[0],
                Cmd::MintToken {
                    expires_days: Some(30),
                    ..
                }
            ),
            "wrong cmd: {:?}",
            cmds
        );
    }

    // Test 4b: Mint form expiry "x" → status set, form stays open
    #[test]
    fn submit_mint_form_invalid_expiry_keeps_form_open() {
        let mut app = App::new();
        app.screen = Screen::Tokens;
        app.tokens_identity = Some(identity("id-alice", "alice", "human"));
        update(&mut app, key(KeyCode::Char('a'))); // open mint form

        // Type scope
        for c in "read".chars() {
            update(&mut app, key(KeyCode::Char(c)));
        }
        // Tab to expires field
        update(&mut app, key(KeyCode::Tab));
        // Type invalid expiry
        for c in "x".chars() {
            update(&mut app, key(KeyCode::Char(c)));
        }

        let cmds = update(&mut app, key(KeyCode::Enter));

        assert!(cmds.is_empty(), "no Cmd on invalid expiry");
        assert!(app.form.is_some(), "form must remain open");
        assert!(app.status.is_some(), "status must be set");
    }

    // Test 5: 'd' on Tokens → ConfirmAction::RevokeToken; 'y' → Cmd::RevokeToken
    #[test]
    fn d_on_tokens_opens_confirm_and_y_emits_revoke_cmd() {
        let mut app = App::new();
        app.screen = Screen::Tokens;
        app.tokens = vec![access_token("tok-123", "id-alice")];
        app.selected = 0;

        let cmds = update(&mut app, key(KeyCode::Char('d')));
        assert!(cmds.is_empty(), "opening confirm emits no Cmd");
        {
            let confirm = app.confirm.as_ref().expect("confirm must be open");
            assert!(
                matches!(
                    &confirm.action,
                    ConfirmAction::RevokeToken { token_id } if token_id == "tok-123"
                ),
                "wrong confirm action: {:?}",
                confirm.action
            );
        }

        let cmds = update(&mut app, key(KeyCode::Char('y')));
        assert_eq!(cmds.len(), 1);
        assert!(
            matches!(&cmds[0], Cmd::RevokeToken { token_id } if token_id == "tok-123"),
            "wrong Cmd: {:?}",
            cmds
        );
        assert!(app.confirm.is_none(), "confirm must be cleared after y");
    }

    // Test 6a: 'k' on Rotation → ConfirmAction::RotateKms; 'y' → Cmd::RotateKmsKey
    #[test]
    fn k_on_rotation_opens_confirm_and_y_emits_rotate_kms_cmd() {
        let mut app = App::new();
        app.screen = Screen::Rotation;

        let cmds = update(&mut app, key(KeyCode::Char('k')));
        assert!(cmds.is_empty(), "opening confirm emits no Cmd");
        assert!(
            matches!(
                &app.confirm.as_ref().unwrap().action,
                ConfirmAction::RotateKms
            ),
            "wrong action: {:?}",
            app.confirm
        );

        let cmds = update(&mut app, key(KeyCode::Char('y')));
        assert_eq!(cmds.len(), 1);
        assert!(
            matches!(&cmds[0], Cmd::RotateKmsKey),
            "wrong Cmd: {:?}",
            cmds
        );
    }

    // Test 6b: 'o' on Rotation → ConfirmAction::RotateRoot; 'y' → Cmd::RotateRootKey
    #[test]
    fn o_on_rotation_opens_confirm_and_y_emits_rotate_root_cmd() {
        let mut app = App::new();
        app.screen = Screen::Rotation;

        let cmds = update(&mut app, key(KeyCode::Char('o')));
        assert!(cmds.is_empty(), "opening confirm emits no Cmd");
        assert!(
            matches!(
                &app.confirm.as_ref().unwrap().action,
                ConfirmAction::RotateRoot
            ),
            "wrong action: {:?}",
            app.confirm
        );

        let cmds = update(&mut app, key(KeyCode::Char('y')));
        assert_eq!(cmds.len(), 1);
        assert!(
            matches!(&cmds[0], Cmd::RotateRootKey),
            "wrong Cmd: {:?}",
            cmds
        );
    }

    // Test 7: Msg::SecretMinted sets secret_once, clears loading, returns refresh Cmd, clears form
    #[test]
    fn secret_minted_msg_sets_secret_once_and_refreshes() {
        use crate::model::{FieldKind, FormAction, FormField, FormState, SecretOnce};
        let mut app = App::new();
        app.screen = Screen::Tokens;
        app.tokens_identity = Some(identity("id-alice", "alice", "human"));
        app.loading = true;
        // Simulate a form being open (it should be cleared by SecretMinted)
        app.form = Some(FormState {
            title: "Mint".into(),
            fields: vec![FormField {
                label: "scope".into(),
                value: "read".into(),
                kind: FieldKind::Text { secret: false },
                optional: false,
            }],
            focused: 0,
            action: FormAction::MintToken {
                identity_id: "id-alice".into(),
            },
        });

        let secret = SecretOnce {
            title: "Access token minted".into(),
            label: "token".into(),
            value: "tok_secret_value".into(),
            extra: vec![("id".into(), "abc".into())],
        };
        let cmds = update(&mut app, Msg::SecretMinted(secret));

        assert!(app.secret_once.is_some(), "secret_once must be set");
        // refresh_current sets loading=true; that is correct — the refresh is in-flight.
        assert!(app.loading, "loading must be true (refresh in-flight)");
        assert!(app.form.is_none(), "form must be cleared");
        // For Tokens screen, refresh emits LoadTokens (tokens_identity is Some)
        assert!(!cmds.is_empty(), "must return refresh Cmd");
        assert!(
            matches!(&cmds[0], Cmd::LoadTokens { identity_id } if identity_id == "id-alice"),
            "must refresh tokens, got: {:?}",
            cmds
        );
    }

    // Test 8: With secret_once open, any key dismisses it without quitting/acting
    #[test]
    fn secret_once_any_key_dismisses_without_acting() {
        use crate::model::SecretOnce;

        fn make_secret() -> SecretOnce {
            SecretOnce {
                title: "t".into(),
                label: "token".into(),
                value: "tok_secret".into(),
                extra: vec![],
            }
        }

        // 'q' dismisses, does NOT quit
        {
            let mut app = App::new();
            app.screen = Screen::Projects;
            app.secret_once = Some(make_secret());
            update(&mut app, key(KeyCode::Char('q')));
            assert!(app.secret_once.is_none(), "'q' must dismiss secret_once");
            assert!(!app.should_quit, "'q' must NOT quit when secret_once open");
        }

        // 'j' dismisses, does NOT move selection
        {
            let mut app = App::new();
            app.screen = Screen::Projects;
            app.projects = vec![project("a"), project("b")];
            app.selected = 0;
            app.secret_once = Some(make_secret());
            update(&mut app, key(KeyCode::Char('j')));
            assert!(app.secret_once.is_none(), "'j' must dismiss secret_once");
            assert_eq!(app.selected, 0, "'j' must NOT move selection");
        }

        // Char('x') dismisses
        {
            let mut app = App::new();
            app.secret_once = Some(make_secret());
            update(&mut app, key(KeyCode::Char('x')));
            assert!(
                app.secret_once.is_none(),
                "any key must dismiss secret_once"
            );
        }
    }

    // Test 9: App debug redacts secret_once value
    #[test]
    fn app_debug_redacts_secret_once_value() {
        use crate::model::SecretOnce;
        let mut app = App::new();
        app.secret_once = Some(SecretOnce {
            title: "Test".into(),
            label: "token".into(),
            value: "tok_secret_abc".into(),
            extra: vec![],
        });
        let debug_str = format!("{app:?}");
        assert!(
            !debug_str.contains("tok_secret_abc"),
            "App Debug must not contain the secret value; got: {debug_str}"
        );
        assert!(
            debug_str.contains("<redacted>"),
            "App Debug must contain the redaction marker; got: {debug_str}"
        );
    }

    // Test 10: SecretOnce Debug alone redacts value
    #[test]
    fn secret_once_debug_redacts_value() {
        use crate::model::SecretOnce;
        let s = SecretOnce {
            title: "New root key".into(),
            label: "root key".into(),
            value: "rk_super_secret_xyz".into(),
            extra: vec![("persisted".into(), "false".into())],
        };
        let debug_str = format!("{s:?}");
        assert!(
            !debug_str.contains("rk_super_secret_xyz"),
            "SecretOnce Debug must redact value; got: {debug_str}"
        );
        assert!(
            debug_str.contains("<redacted>"),
            "SecretOnce Debug must contain redaction marker; got: {debug_str}"
        );
        // Extra (non-secret) should still be visible
        assert!(
            debug_str.contains("false"),
            "extra must be visible in Debug; got: {debug_str}"
        );
    }
}
