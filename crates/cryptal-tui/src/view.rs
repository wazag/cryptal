//! Pure rendering — takes `&App` and writes to a ratatui `Frame`.  No state
//! mutation occurs here.

use ratatui::{
    Frame,
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style, Stylize},
    text::{Line, Span},
    widgets::{
        Block, Borders, Cell, Clear, List, ListItem, ListState, Paragraph, Row, Table, Wrap,
    },
};

use crate::model::{
    ADMIN_MENU, App, BrowserItem, ConfirmState, DynFocus, FieldKind, FormState, InputState,
    RevealMode, Screen, SecretOnce,
};

// ---------------------------------------------------------------------------
// Top-level entry point
// ---------------------------------------------------------------------------

/// Render the entire UI for the current `App` state onto `frame`.
pub fn view(app: &App, frame: &mut Frame) {
    let area = frame.area();

    // Divide into: breadcrumb (1 line) | main content (fill) | status bar (1 line)
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1), // breadcrumb
            Constraint::Fill(1),   // main content
            Constraint::Length(1), // status bar
        ])
        .split(area);

    render_breadcrumb(app, frame, chunks[0]);

    // Optionally split main area to include the live feed pane at the bottom.
    if app.show_feed {
        let main_chunks =
            Layout::vertical([Constraint::Fill(1), Constraint::Length(8)]).split(chunks[1]);
        render_main(app, frame, main_chunks[0]);
        render_feed_pane(app, frame, main_chunks[1]);
    } else {
        render_main(app, frame, chunks[1]);
    }

    render_status_bar(app, frame, chunks[2]);

    // Overlays (drawn last so they appear on top)
    if app.show_help {
        render_help_overlay(app, frame, area);
    }
    if let Some(ref form) = app.form {
        render_form_overlay(frame, area, form);
    }
    if let Some(ref input) = app.input {
        render_input_overlay(frame, area, input);
    }
    if let Some(ref confirm) = app.confirm {
        render_confirm_overlay(frame, area, confirm);
    }
    // secret_once is drawn LAST (topmost) so a freshly-minted secret is always
    // visible and copyable, regardless of any other overlay that might be open.
    if let Some(ref secret) = app.secret_once {
        render_secret_once_overlay(frame, area, secret);
    }
}

/// Render `msg` centred and dimmed inside `block` — used when a list/table is
/// empty so the user sees an explanation instead of a blank bordered box.
fn render_empty(frame: &mut Frame, area: Rect, block: Block, msg: &str) {
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let rows = Layout::vertical([
        Constraint::Fill(1),
        Constraint::Length(1),
        Constraint::Fill(1),
    ])
    .split(inner);
    let para = Paragraph::new(msg)
        .style(Style::default().fg(Color::DarkGray))
        .alignment(Alignment::Center);
    frame.render_widget(para, rows[1]);
}

// ---------------------------------------------------------------------------
// Breadcrumb
// ---------------------------------------------------------------------------

fn render_breadcrumb(app: &App, frame: &mut Frame, area: Rect) {
    let parts: Vec<Span> = {
        let mut v = vec![Span::styled("cryptal", Style::default().bold())];

        match app.screen {
            Screen::Audit => {
                v.push(Span::raw(" › "));
                v.push(Span::styled("Audit", Style::default().fg(Color::Magenta)));
            }
            Screen::Admin => {
                v.push(Span::raw(" › "));
                v.push(Span::styled("admin", Style::default().fg(Color::LightBlue)));
            }
            Screen::Members => {
                v.push(Span::raw(" › "));
                v.push(Span::styled("admin", Style::default().fg(Color::LightBlue)));
                v.push(Span::raw(" › "));
                v.push(Span::styled(
                    "members",
                    Style::default().fg(Color::White).bold(),
                ));
            }
            Screen::Identities => {
                v.push(Span::raw(" › "));
                v.push(Span::styled("admin", Style::default().fg(Color::LightBlue)));
                v.push(Span::raw(" › "));
                v.push(Span::styled(
                    "identities",
                    Style::default().fg(Color::White).bold(),
                ));
            }
            Screen::Rotation => {
                v.push(Span::raw(" › "));
                v.push(Span::styled("admin", Style::default().fg(Color::LightBlue)));
                v.push(Span::raw(" › "));
                v.push(Span::styled(
                    "rotation",
                    Style::default().fg(Color::White).bold(),
                ));
            }
            Screen::Tokens => {
                v.push(Span::raw(" › "));
                v.push(Span::styled("admin", Style::default().fg(Color::LightBlue)));
                v.push(Span::raw(" › "));
                v.push(Span::styled(
                    "identities",
                    Style::default().fg(Color::LightBlue),
                ));
                v.push(Span::raw(" › "));
                v.push(Span::styled(
                    "tokens",
                    Style::default().fg(Color::White).bold(),
                ));
            }
            Screen::DynamicSecrets => {
                v.push(Span::raw(" › "));
                v.push(Span::styled("admin", Style::default().fg(Color::LightBlue)));
                v.push(Span::raw(" › "));
                v.push(Span::styled(
                    "dynamic-secrets",
                    Style::default().fg(Color::White).bold(),
                ));
            }
            _ => {
                if let Some(proj) = &app.project {
                    v.push(Span::raw(" › "));
                    v.push(Span::styled(proj.clone(), Style::default().fg(Color::Cyan)));
                }
                if let Some(env) = &app.env {
                    v.push(Span::raw(" › "));
                    v.push(Span::styled(env.clone(), Style::default().fg(Color::Green)));
                }
                if app.screen == Screen::Browser {
                    v.push(Span::raw(" › "));
                    v.push(Span::styled(
                        app.path.clone(),
                        Style::default().fg(Color::Yellow),
                    ));
                }
                if app.screen == Screen::SecretDetail {
                    v.push(Span::raw(" › "));
                    v.push(Span::styled(
                        app.path.clone(),
                        Style::default().fg(Color::Yellow),
                    ));
                    if let Some(s) = &app.detail_secret {
                        v.push(Span::raw(" › "));
                        v.push(Span::styled(
                            s.name.clone(),
                            Style::default().fg(Color::White).bold(),
                        ));
                    }
                }
            }
        }
        v
    };
    let line = Line::from(parts);
    frame.render_widget(Paragraph::new(line), area);
}

// ---------------------------------------------------------------------------
// Main content area
// ---------------------------------------------------------------------------

fn render_main(app: &App, frame: &mut Frame, area: Rect) {
    if app.loading {
        let para = Paragraph::new("Loading…")
            .style(Style::default().fg(Color::DarkGray))
            .block(Block::default().borders(Borders::ALL));
        frame.render_widget(para, area);
        return;
    }

    match app.screen {
        Screen::Projects => render_projects(app, frame, area),
        Screen::Environments => render_environments(app, frame, area),
        Screen::Browser => render_browser(app, frame, area),
        Screen::SecretDetail => render_secret_detail(app, frame, area),
        Screen::Audit => render_audit(app, frame, area),
        Screen::Admin => render_admin_hub(app, frame, area),
        Screen::Members => render_members(app, frame, area),
        Screen::Identities => render_identities(app, frame, area),
        Screen::Rotation => render_rotation(app, frame, area),
        Screen::Tokens => render_tokens(app, frame, area),
        Screen::DynamicSecrets => render_dynamic(app, frame, area),
    }
}

// ---- Projects ----

fn render_projects(app: &App, frame: &mut Frame, area: Rect) {
    let filter = active_filter(app);
    let items: Vec<ListItem> = app
        .projects
        .iter()
        .filter(|p| {
            filter
                .map(|f| p.slug.to_lowercase().contains(f) || p.name.to_lowercase().contains(f))
                .unwrap_or(true)
        })
        .map(|p| {
            ListItem::new(Line::from(vec![
                Span::styled(p.slug.clone(), Style::default().bold()),
                Span::raw("  "),
                Span::styled(p.name.clone(), Style::default().fg(Color::DarkGray)),
            ]))
        })
        .collect();

    let title = format!(" Projects ({}) ", app.projects.len());
    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Blue));

    if items.is_empty() {
        render_empty(frame, area, block, "No projects yet.");
        return;
    }

    let list = List::new(items)
        .block(block)
        .highlight_style(
            Style::default()
                .bg(Color::Blue)
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("> ");

    let mut state = ListState::default().with_selected(Some(app.selected));
    frame.render_stateful_widget(list, area, &mut state);
}

// ---- Environments ----

fn render_environments(app: &App, frame: &mut Frame, area: Rect) {
    let filter = active_filter(app);
    let items: Vec<ListItem> = app
        .environments
        .iter()
        .filter(|e| {
            filter
                .map(|f| e.slug.to_lowercase().contains(f) || e.name.to_lowercase().contains(f))
                .unwrap_or(true)
        })
        .map(|e| {
            ListItem::new(Line::from(vec![
                Span::styled(e.slug.clone(), Style::default().bold()),
                Span::raw("  "),
                Span::styled(e.name.clone(), Style::default().fg(Color::DarkGray)),
            ]))
        })
        .collect();

    let proj = app.project.as_deref().unwrap_or("?");
    let title = format!(" Environments in {proj} ({}) ", app.environments.len());
    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Green));

    if items.is_empty() {
        render_empty(frame, area, block, "No environments yet.");
        return;
    }

    let list = List::new(items)
        .block(block)
        .highlight_style(
            Style::default()
                .bg(Color::Green)
                .fg(Color::Black)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("> ");

    let mut state = ListState::default().with_selected(Some(app.selected));
    frame.render_stateful_widget(list, area, &mut state);
}

// ---- Browser ----

fn render_browser(app: &App, frame: &mut Frame, area: Rect) {
    let filter = active_filter(app);
    let items: Vec<ListItem> = app
        .browser_items
        .iter()
        .filter(|item| {
            filter
                .map(|f| match item {
                    BrowserItem::Folder(fd) => {
                        fd.name.to_lowercase().contains(f) || fd.path.to_lowercase().contains(f)
                    }
                    BrowserItem::Secret(s) => {
                        s.name.to_lowercase().contains(f) || s.path.to_lowercase().contains(f)
                    }
                })
                .unwrap_or(true)
        })
        .map(|item| match item {
            BrowserItem::Folder(f) => ListItem::new(Line::from(vec![
                Span::styled("[dir] ", Style::default().fg(Color::Yellow)),
                Span::styled(f.name.clone(), Style::default().bold().fg(Color::Yellow)),
            ])),
            BrowserItem::Secret(s) => ListItem::new(Line::from(vec![
                Span::styled("[sec] ", Style::default().fg(Color::Cyan)),
                Span::styled(s.name.clone(), Style::default()),
            ])),
        })
        .collect();

    let proj = app.project.as_deref().unwrap_or("?");
    let env = app.env.as_deref().unwrap_or("?");
    let changed_marker = if app.changed_hint { " ●" } else { "" };
    let title = format!(
        " {proj}/{env}{}{changed_marker} ({}) ",
        app.path,
        app.browser_items.len()
    );
    let border_color = if app.changed_hint {
        Color::LightYellow
    } else {
        Color::Yellow
    };
    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(border_color));

    if items.is_empty() {
        render_empty(frame, area, block, "This folder is empty.");
        return;
    }

    let list = List::new(items)
        .block(block)
        .highlight_style(
            Style::default()
                .bg(Color::Yellow)
                .fg(Color::Black)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("> ");

    let mut state = ListState::default().with_selected(Some(app.selected));
    frame.render_stateful_widget(list, area, &mut state);
}

// ---- Secret Detail ----

fn render_secret_detail(app: &App, frame: &mut Frame, area: Rect) {
    let Some(secret) = &app.detail_secret else {
        let para =
            Paragraph::new("No secret selected.").block(Block::default().borders(Borders::ALL));
        frame.render_widget(para, area);
        return;
    };

    let name = secret.name.clone();
    let title = format!(" Secret: {name} ");
    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan));

    let created_str = format_epoch_ms(secret.created_at);
    let updated_str = format_epoch_ms(secret.updated_at);

    // Reveal mode indicator
    let mode_line = {
        let modes = [
            ("raw", RevealMode::Raw),
            ("resolved", RevealMode::Resolved),
            ("expanded", RevealMode::Expanded),
        ];
        let mut spans = vec![Span::raw("  Mode: ")];
        for (i, (label, mode)) in modes.iter().enumerate() {
            if i > 0 {
                spans.push(Span::raw(" | "));
            }
            if mode == &app.reveal_mode {
                spans.push(Span::styled(
                    *label,
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD)
                        .add_modifier(Modifier::UNDERLINED),
                ));
            } else {
                spans.push(Span::styled(*label, Style::default().fg(Color::DarkGray)));
            }
        }
        Line::from(spans)
    };

    // Revealed value line
    let value_line = if let Some(val) = &app.reveal {
        Line::from(vec![
            Span::raw("  Value: "),
            Span::styled(
                val.clone(),
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            ),
        ])
    } else {
        Line::from(vec![
            Span::raw("  Value: "),
            Span::styled(
                "«hidden — press r to reveal»",
                Style::default().fg(Color::DarkGray),
            ),
        ])
    };

    // Changed hint
    let changed_line = if app.changed_hint {
        Line::from(Span::styled(
            "  ● Secret has changed remotely — press R to refresh",
            Style::default().fg(Color::Yellow),
        ))
    } else {
        Line::from("")
    };

    // Version list
    let version_header = Line::from(vec![Span::styled(
        format!("  Versions ({}):", app.detail_versions.len()),
        Style::default().bold(),
    )]);

    let mut lines: Vec<Line> = vec![
        Line::from(vec![
            Span::raw("  Path:    "),
            Span::styled(secret.path.clone(), Style::default().fg(Color::Cyan)),
        ]),
        Line::from(vec![
            Span::raw("  Version: "),
            Span::styled(
                secret.current_version.to_string(),
                Style::default().fg(Color::Green),
            ),
        ]),
        Line::from(vec![
            Span::raw("  Created: "),
            Span::styled(created_str, Style::default().fg(Color::DarkGray)),
        ]),
        Line::from(vec![
            Span::raw("  Updated: "),
            Span::styled(updated_str, Style::default().fg(Color::DarkGray)),
        ]),
        Line::from(""),
        value_line,
        mode_line,
        Line::from(""),
        changed_line,
        Line::from(""),
        version_header,
    ];

    for (idx, ver) in app.detail_versions.iter().enumerate() {
        let ts = format_epoch_ms(ver.created_at);
        let comment = ver
            .comment
            .as_deref()
            .map(|c| format!("  — {c}"))
            .unwrap_or_default();
        let line_style = if idx == app.selected {
            Style::default()
                .bg(Color::Cyan)
                .fg(Color::Black)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default()
        };
        let prefix = if idx == app.selected { "> " } else { "  " };
        lines.push(Line::from(vec![Span::styled(
            format!("{prefix}v{} — {ts}{comment}", ver.version),
            line_style,
        )]));
    }

    let para = Paragraph::new(lines)
        .block(block)
        .wrap(Wrap { trim: false });
    frame.render_widget(para, area);
}

// ---- Audit ----

fn render_audit(app: &App, frame: &mut Frame, area: Rect) {
    let filter = active_filter(app);

    let rows: Vec<Row> = app
        .audit_events
        .iter()
        .filter(|ev| {
            filter
                .map(|f| {
                    ev.action.to_lowercase().contains(f)
                        || ev
                            .actor_id
                            .as_deref()
                            .unwrap_or("")
                            .to_lowercase()
                            .contains(f)
                        || ev
                            .resource_path
                            .as_deref()
                            .unwrap_or("")
                            .to_lowercase()
                            .contains(f)
                })
                .unwrap_or(true)
        })
        .map(|ev| {
            let ts = format_epoch_ms(ev.ts);
            let actor = ev.actor_id.as_deref().unwrap_or("—");
            let resource = ev.resource_path.as_deref().unwrap_or("—");
            Row::new(vec![
                ts,
                actor.to_string(),
                ev.action.clone(),
                resource.to_string(),
            ])
        })
        .collect();

    let page = app.audit_offset / app.audit_limit.max(1) + 1;
    let title = format!(" Audit Log — page {page} (offset {}) ", app.audit_offset);
    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Magenta));

    if rows.is_empty() {
        render_empty(frame, area, block, "No audit events.");
        return;
    }

    let table = Table::new(
        rows,
        [
            Constraint::Length(19), // timestamp
            Constraint::Length(20), // actor
            Constraint::Length(24), // action
            Constraint::Fill(1),    // resource
        ],
    )
    .header(
        Row::new(["Timestamp", "Actor", "Action", "Resource"])
            .style(Style::default().bold().fg(Color::White)),
    )
    .block(block)
    .row_highlight_style(
        Style::default()
            .bg(Color::Magenta)
            .fg(Color::White)
            .add_modifier(Modifier::BOLD),
    );

    let mut state = ratatui::widgets::TableState::default().with_selected(Some(app.selected));
    frame.render_stateful_widget(table, area, &mut state);
}

// ---- Admin Hub ----

fn render_admin_hub(app: &App, frame: &mut Frame, area: Rect) {
    let items: Vec<ListItem> = ADMIN_MENU
        .iter()
        .map(|entry| ListItem::new(Line::from(vec![Span::raw(*entry)])))
        .collect();

    let block = Block::default()
        .title(" Admin ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::LightBlue));

    let list = List::new(items)
        .block(block)
        .highlight_style(
            Style::default()
                .bg(Color::LightBlue)
                .fg(Color::Black)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("> ");

    let mut state = ListState::default().with_selected(Some(app.selected));
    frame.render_stateful_widget(list, area, &mut state);
}

// ---- Members ----

fn render_members(app: &App, frame: &mut Frame, area: Rect) {
    let rows: Vec<Row> = app
        .members
        .iter()
        .map(|m| {
            let scope = m.project.as_deref().unwrap_or("instance");
            let created = format_epoch_ms(m.created_at);
            Row::new(vec![
                m.identity_id.clone(),
                scope.to_string(),
                m.role.clone(),
                created,
            ])
        })
        .collect();

    let title = format!(" Members ({}) ", app.members.len());
    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::LightBlue));

    if rows.is_empty() {
        render_empty(frame, area, block, "No members in this scope.");
        return;
    }

    let table = Table::new(
        rows,
        [
            Constraint::Fill(1),    // identity
            Constraint::Length(16), // scope
            Constraint::Length(14), // role
            Constraint::Length(19), // created
        ],
    )
    .header(
        Row::new(["IDENTITY", "SCOPE", "ROLE", "CREATED"])
            .style(Style::default().bold().fg(Color::White)),
    )
    .block(block)
    .row_highlight_style(
        Style::default()
            .bg(Color::LightBlue)
            .fg(Color::Black)
            .add_modifier(Modifier::BOLD),
    );

    let mut state = ratatui::widgets::TableState::default().with_selected(Some(app.selected));
    frame.render_stateful_widget(table, area, &mut state);
}

// ---- Identities ----

fn render_identities(app: &App, frame: &mut Frame, area: Rect) {
    let rows: Vec<Row> = app
        .identities
        .iter()
        .map(|i| {
            let created = format_epoch_ms(i.created_at);
            Row::new(vec![i.id.clone(), i.name.clone(), i.kind.clone(), created])
        })
        .collect();

    let title = format!(" Identities ({}) ", app.identities.len());
    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::LightBlue));

    if rows.is_empty() {
        render_empty(frame, area, block, "No identities yet.");
        return;
    }

    let table = Table::new(
        rows,
        [
            Constraint::Length(26), // id
            Constraint::Fill(1),    // name
            Constraint::Length(12), // kind
            Constraint::Length(19), // created
        ],
    )
    .header(
        Row::new(["ID", "NAME", "KIND", "CREATED"]).style(Style::default().bold().fg(Color::White)),
    )
    .block(block)
    .row_highlight_style(
        Style::default()
            .bg(Color::LightBlue)
            .fg(Color::Black)
            .add_modifier(Modifier::BOLD),
    );

    let mut state = ratatui::widgets::TableState::default().with_selected(Some(app.selected));
    frame.render_stateful_widget(table, area, &mut state);
}

// ---- Rotation ----

fn render_rotation(app: &App, frame: &mut Frame, area: Rect) {
    let block = Block::default()
        .title(" Key Rotation Status ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::LightBlue));

    let rows: Vec<Row> = if let Some(rs) = &app.rotation {
        [("kms", &rs.kms), ("root", &rs.root)]
            .iter()
            .map(|(kind, ks)| {
                let last = format_epoch_ms(ks.last_rotated_at);
                let age = format!("{}d", ks.age_days);
                let policy = ks
                    .policy_days
                    .map(|d| format!("{d}d"))
                    .unwrap_or_else(|| "-".to_string());
                let due = if ks.due { "YES" } else { "no" };
                Row::new(vec![
                    kind.to_string(),
                    last,
                    age,
                    policy,
                    due.to_string(),
                    ks.rotation_count.to_string(),
                ])
            })
            .collect()
    } else {
        vec![]
    };

    let table = Table::new(
        rows,
        [
            Constraint::Length(6),  // kind
            Constraint::Length(19), // last rotated
            Constraint::Length(8),  // age
            Constraint::Length(8),  // policy
            Constraint::Length(5),  // due
            Constraint::Fill(1),    // count
        ],
    )
    .header(
        Row::new(["KIND", "LAST ROTATED", "AGE", "POLICY", "DUE", "COUNT"])
            .style(Style::default().bold().fg(Color::White)),
    )
    .block(block)
    .row_highlight_style(
        Style::default()
            .bg(Color::LightBlue)
            .fg(Color::Black)
            .add_modifier(Modifier::BOLD),
    );

    let mut state = ratatui::widgets::TableState::default().with_selected(Some(app.selected));
    frame.render_stateful_widget(table, area, &mut state);
}

// ---- Tokens ----

fn render_tokens(app: &App, frame: &mut Frame, area: Rect) {
    let identity_name = app
        .tokens_identity
        .as_ref()
        .map(|i| i.name.as_str())
        .unwrap_or("?");
    let title = format!(" Tokens — {identity_name} ({}) ", app.tokens.len());

    let rows: Vec<Row> = app
        .tokens
        .iter()
        .map(|t| {
            let scope = t.scope.join(",");
            let expires = t
                .expires_at
                .map(format_epoch_ms)
                .unwrap_or_else(|| "-".to_string());
            let created = format_epoch_ms(t.created_at);
            let last_used = t
                .last_used_at
                .map(format_epoch_ms)
                .unwrap_or_else(|| "-".to_string());
            Row::new(vec![t.id.clone(), scope, expires, created, last_used])
        })
        .collect();

    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::LightBlue));

    if rows.is_empty() {
        render_empty(frame, area, block, "No tokens for this identity.");
        return;
    }

    let table = Table::new(
        rows,
        [
            Constraint::Length(26), // id
            Constraint::Fill(1),    // scope
            Constraint::Length(19), // expires
            Constraint::Length(19), // created
            Constraint::Length(19), // last used
        ],
    )
    .header(
        Row::new(["ID", "SCOPE", "EXPIRES", "CREATED", "LAST USED"])
            .style(Style::default().bold().fg(Color::White)),
    )
    .block(block)
    .row_highlight_style(
        Style::default()
            .bg(Color::LightBlue)
            .fg(Color::Black)
            .add_modifier(Modifier::BOLD),
    );

    let mut state = ratatui::widgets::TableState::default().with_selected(Some(app.selected));
    frame.render_stateful_widget(table, area, &mut state);
}

// ---- Dynamic Secrets ----

fn render_dynamic(app: &App, frame: &mut Frame, area: Rect) {
    // Split area vertically: top half for Providers, bottom half for Leases.
    let chunks =
        Layout::vertical([Constraint::Percentage(50), Constraint::Percentage(50)]).split(area);

    let providers_focused = app.dyn_focus == DynFocus::Providers;

    // --- Providers table ---
    let provider_rows: Vec<Row> = app
        .dyn_providers
        .iter()
        .map(|p| {
            let ttl = format!("{}s", p.default_ttl_secs);
            let updated = format_epoch_ms(p.updated_at);
            Row::new(vec![p.name.clone(), p.kind.clone(), ttl, updated])
        })
        .collect();

    let provider_title = if providers_focused {
        format!(" ▸ Providers ({}) ", app.dyn_providers.len())
    } else {
        format!(" Providers ({}) ", app.dyn_providers.len())
    };
    let provider_border_color = if providers_focused {
        Color::LightBlue
    } else {
        Color::DarkGray
    };
    let provider_block = Block::default()
        .title(provider_title)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(provider_border_color));

    let provider_table = Table::new(
        provider_rows,
        [
            Constraint::Fill(1),    // name
            Constraint::Length(14), // kind
            Constraint::Length(14), // default ttl
            Constraint::Length(19), // updated
        ],
    )
    .header(
        Row::new(["NAME", "KIND", "DEFAULT TTL", "UPDATED"])
            .style(Style::default().bold().fg(Color::White)),
    )
    .block(provider_block)
    .row_highlight_style(
        Style::default()
            .bg(Color::LightBlue)
            .fg(Color::Black)
            .add_modifier(Modifier::BOLD),
    );

    if providers_focused {
        let mut state = ratatui::widgets::TableState::default().with_selected(Some(app.selected));
        frame.render_stateful_widget(provider_table, chunks[0], &mut state);
    } else {
        frame.render_widget(provider_table, chunks[0]);
    }

    // --- Leases table ---
    let lease_rows: Vec<Row> = app
        .dyn_leases
        .iter()
        .map(|l| {
            let created = format_epoch_ms(l.created_at);
            let expires = format_epoch_ms(l.expires_at);
            // Three states: revoked > expired > active. A lease past its expiry
            // that was never explicitly revoked must NOT read as "active".
            let (status_text, status_color) = match l.revoked_at {
                Some(ts) => (format!("revoked {}", format_epoch_ms(ts)), Color::DarkGray),
                None if l.expires_at < app.now_ms => ("expired".to_string(), Color::Yellow),
                None => ("active".to_string(), Color::Green),
            };
            Row::new(vec![
                Cell::from(l.id.clone()),
                Cell::from(l.username.clone()),
                Cell::from(created),
                Cell::from(expires),
                Cell::from(Span::styled(status_text, Style::default().fg(status_color))),
            ])
        })
        .collect();

    let lease_title = if !providers_focused {
        format!(" ▸ Leases ({}) ", app.dyn_leases.len())
    } else {
        format!(" Leases ({}) ", app.dyn_leases.len())
    };
    let lease_border_color = if !providers_focused {
        Color::LightBlue
    } else {
        Color::DarkGray
    };
    let lease_block = Block::default()
        .title(lease_title)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(lease_border_color));

    let lease_table = Table::new(
        lease_rows,
        [
            Constraint::Length(26), // id
            Constraint::Fill(1),    // username
            Constraint::Length(19), // created
            Constraint::Length(19), // expires
            Constraint::Length(19), // revoked
        ],
    )
    .header(
        Row::new(["ID", "USERNAME", "CREATED", "EXPIRES", "REVOKED"])
            .style(Style::default().bold().fg(Color::White)),
    )
    .block(lease_block)
    .row_highlight_style(
        Style::default()
            .bg(Color::LightBlue)
            .fg(Color::Black)
            .add_modifier(Modifier::BOLD),
    );

    if !providers_focused {
        let mut state = ratatui::widgets::TableState::default().with_selected(Some(app.selected));
        frame.render_stateful_widget(lease_table, chunks[1], &mut state);
    } else {
        frame.render_widget(lease_table, chunks[1]);
    }
}

// ---- Live Feed pane ----

fn render_feed_pane(app: &App, frame: &mut Frame, area: Rect) {
    let block = Block::default()
        .title(" Live Feed (press e to hide) ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::LightBlue));

    let inner = block.inner(area);
    frame.render_widget(block, area);

    if app.events.is_empty() {
        let para = Paragraph::new("No events yet.")
            .style(Style::default().fg(Color::DarkGray))
            .alignment(Alignment::Center);
        frame.render_widget(para, inner);
        return;
    }

    // Show newest events first (iterate in reverse).
    let max_lines = inner.height as usize;
    let lines: Vec<Line> = app
        .events
        .iter()
        .rev()
        .take(max_lines)
        .map(|ev| {
            let hms = format_hms(ev.ts);
            Line::from(vec![
                Span::styled(hms, Style::default().fg(Color::DarkGray)),
                Span::raw(" "),
                Span::styled(ev.kind.clone(), Style::default().fg(Color::LightBlue)),
                Span::raw(" "),
                Span::styled(
                    format!("{}/{}{}/{}", ev.project, ev.env, ev.path, ev.name),
                    Style::default().fg(Color::White),
                ),
            ])
        })
        .collect();

    let para = Paragraph::new(lines);
    frame.render_widget(para, inner);
}

// ---------------------------------------------------------------------------
// Status bar
// ---------------------------------------------------------------------------

fn render_status_bar(app: &App, frame: &mut Frame, area: Rect) {
    // Build hint string for the current screen.
    let hint: String = if app.filter_input_mode {
        let f = app.filter.as_deref().unwrap_or("");
        format!(" Filter: {f}█  Enter confirm  Esc cancel ")
    } else {
        let changed = if app.changed_hint { " R refresh |" } else { "" };
        let base = match app.screen {
            Screen::Projects => {
                " j/k move  Enter/l select  / filter  a audit  m admin  e feed  ?  help  q quit "
            }
            Screen::Environments => {
                " j/k move  Enter/l select  h/Esc back  / filter  a audit  m admin  e feed  ?  help  q quit "
            }
            Screen::Browser => {
                " j/k move  Enter/l select  h/Esc back  n:new  N:folder  d:del  / filter  a audit  m admin  e feed  ?  help  q quit "
            }
            Screen::SecretDetail => {
                " j/k move  r reveal  i mode  s:set  d:del  u:restore  h/Esc back  a audit  m admin  e feed  ?  help  q quit "
            }
            Screen::Audit => {
                " j/k move  n next  p prev  h/Esc back  / filter  e feed  ?  help  q quit "
            }
            Screen::Admin => " j/k move  Enter open  Esc back  e feed  ?  help  q quit ",
            Screen::Members => {
                " j/k move  a:assign  d:remove  R refresh  Esc back  e feed  ?  help  q quit "
            }
            Screen::Rotation => {
                " j/k move  k:rotate-kms  o:rotate-root  R refresh  Esc back  e feed  ?  help  q quit "
            }
            Screen::Identities => {
                " j/k move  a:new  d:delete  Enter open tokens  R refresh  Esc back  e feed  ?  help  q quit "
            }
            Screen::Tokens => {
                " j/k move  a:mint  d:revoke  R refresh  Esc back  e feed  ?  help  q quit "
            }
            Screen::DynamicSecrets => {
                " Tab switch  j/k move  a:provider  i:issue  D:del-provider  x:revoke-lease  R refresh  Esc back  ?  help  q quit "
            }
        };
        format!("{changed}{base}")
    };

    let status_text = app.status.as_deref().unwrap_or("");

    let (status_color, hint_color) = if app.filter_input_mode {
        (Color::White, Color::Yellow)
    } else if app.status_is_error {
        (Color::Red, Color::DarkGray)
    } else {
        // Success / informational status (e.g. "set KEY", "created folder").
        (Color::Green, Color::DarkGray)
    };

    let left = Span::styled(status_text, Style::default().fg(status_color));
    let right = Span::styled(hint.clone(), Style::default().fg(hint_color));

    // Lay out by DISPLAY width (not bytes — the hint/status can contain multibyte
    // glyphs). The hint is secondary: when a status is present, reserve at least
    // half the bar for it so an error message is never fully hidden behind the
    // hint on a narrow terminal; the hint takes the remaining width and is clipped
    // if it doesn't fit.
    let hint_w = Line::from(hint.as_str()).width() as u16;
    let status_w = Line::from(status_text).width() as u16;
    let reserved_status = if status_w == 0 {
        0
    } else {
        status_w.min(area.width / 2).max(1)
    };
    let hint_cols = hint_w.min(area.width.saturating_sub(reserved_status));

    let chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Fill(1), Constraint::Length(hint_cols)])
        .split(area);

    frame.render_widget(Paragraph::new(Line::from(vec![left])), chunks[0]);
    frame.render_widget(
        Paragraph::new(Line::from(vec![right])).alignment(Alignment::Right),
        chunks[1],
    );
}

// ---------------------------------------------------------------------------
// Help overlay
// ---------------------------------------------------------------------------

fn render_help_overlay(app: &App, frame: &mut Frame, area: Rect) {
    // Centre a popup.
    let popup_width = 66u16.min(area.width.saturating_sub(4));
    let popup_height = 52u16.min(area.height.saturating_sub(4));
    let x = area.x + (area.width.saturating_sub(popup_width)) / 2;
    let y = area.y + (area.height.saturating_sub(popup_height)) / 2;
    let popup_area = Rect::new(x, y, popup_width, popup_height);

    // Clear the background first.
    frame.render_widget(Clear, popup_area);

    let help_text = vec![
        Line::from(" Navigation ".bold()),
        Line::from(""),
        Line::from(vec![
            Span::styled("  j / ↓", Style::default().fg(Color::Cyan)),
            Span::raw("              Move down"),
        ]),
        Line::from(vec![
            Span::styled("  k / ↑", Style::default().fg(Color::Cyan)),
            Span::raw("              Move up"),
        ]),
        Line::from(vec![
            Span::styled("  Enter / l / →", Style::default().fg(Color::Cyan)),
            Span::raw("      Select / descend"),
        ]),
        Line::from(vec![
            Span::styled("  Esc / h / ←", Style::default().fg(Color::Cyan)),
            Span::raw("        Back / ascend"),
        ]),
        Line::from(vec![
            Span::styled("  g", Style::default().fg(Color::Cyan)),
            Span::raw("                  Jump to first"),
        ]),
        Line::from(vec![
            Span::styled("  G", Style::default().fg(Color::Cyan)),
            Span::raw("                  Jump to last"),
        ]),
        Line::from(""),
        Line::from(" Write ".bold()),
        Line::from(""),
        Line::from(vec![
            Span::styled("  n", Style::default().fg(Color::Cyan)),
            Span::raw("                  New secret  (Browser)"),
        ]),
        Line::from(vec![
            Span::styled("  N", Style::default().fg(Color::Cyan)),
            Span::raw("                  New folder  (Browser)"),
        ]),
        Line::from(vec![
            Span::styled("  s", Style::default().fg(Color::Cyan)),
            Span::raw("                  Set / edit value  (Secret Detail)"),
        ]),
        Line::from(vec![
            Span::styled("  d", Style::default().fg(Color::Cyan)),
            Span::raw("                  Delete secret  (Browser / Secret Detail)"),
        ]),
        Line::from(vec![
            Span::styled("  u", Style::default().fg(Color::Cyan)),
            Span::raw("                  Restore selected version  (Secret Detail)"),
        ]),
        Line::from(""),
        Line::from(" Secret Detail ".bold()),
        Line::from(""),
        Line::from(vec![
            Span::styled("  r", Style::default().fg(Color::Cyan)),
            Span::raw("                  Toggle reveal value"),
        ]),
        Line::from(vec![
            Span::styled("  i", Style::default().fg(Color::Cyan)),
            Span::raw("                  Cycle reveal mode (raw/resolved/expanded)"),
        ]),
        Line::from(""),
        Line::from(" Global ".bold()),
        Line::from(""),
        Line::from(vec![
            Span::styled("  a", Style::default().fg(Color::Cyan)),
            Span::raw("                  Jump to Audit log"),
        ]),
        Line::from(vec![
            Span::styled("  m", Style::default().fg(Color::Cyan)),
            Span::raw("                  Open admin hub"),
        ]),
        Line::from(vec![
            Span::styled("  e", Style::default().fg(Color::Cyan)),
            Span::raw("                  Toggle live SSE feed"),
        ]),
        Line::from(""),
        Line::from(" Admin ".bold()),
        Line::from(""),
        Line::from(vec![
            Span::styled("  m", Style::default().fg(Color::Cyan)),
            Span::raw("    Hub: Members · Identities · Rotation · Dynamic Secrets"),
        ]),
        Line::from(vec![
            Span::styled("  a", Style::default().fg(Color::Cyan)),
            Span::raw(
                "    Assign member (Members) / New identity (Identities) / Mint token (Tokens)",
            ),
        ]),
        Line::from(vec![
            Span::styled("  d", Style::default().fg(Color::Cyan)),
            Span::raw(
                "    Remove member (Members) / Delete identity (Identities) / Revoke token (Tokens)",
            ),
        ]),
        Line::from(vec![
            Span::styled("  k", Style::default().fg(Color::Cyan)),
            Span::raw("    Rotate KMS key  (Rotation) — re-wraps all project DEKs"),
        ]),
        Line::from(vec![
            Span::styled("  o", Style::default().fg(Color::Cyan)),
            Span::raw("    Rotate root key  (Rotation) — shown once if env-backed"),
        ]),
        Line::from(vec![
            Span::styled("  Enter", Style::default().fg(Color::Cyan)),
            Span::raw(" on identity → view its tokens"),
        ]),
        Line::from(vec![
            Span::styled("  Tab", Style::default().fg(Color::Cyan)),
            Span::raw("  Switch focus Providers ↔ Leases  (Dynamic Secrets)"),
        ]),
        Line::from(vec![
            Span::styled("  a", Style::default().fg(Color::Cyan)),
            Span::raw("    Create/update provider  (Dynamic Secrets)"),
        ]),
        Line::from(vec![
            Span::styled("  i", Style::default().fg(Color::Cyan)),
            Span::raw("    Issue creds for selected provider  (Dynamic Secrets)"),
        ]),
        Line::from(vec![
            Span::styled("  D", Style::default().fg(Color::Cyan)),
            Span::raw("    Delete selected provider  (Dynamic Secrets)"),
        ]),
        Line::from(vec![
            Span::styled("  x", Style::default().fg(Color::Cyan)),
            Span::raw("    Revoke selected lease  (Dynamic Secrets, focus=Leases)"),
        ]),
        Line::from(Span::styled(
            "  Minted secrets (token, password, root key) shown once — copy before dismissing",
            Style::default().fg(Color::Yellow),
        )),
        Line::from(Span::styled(
            "  DSN input redacted in logs; issued password never stored/logged",
            Style::default().fg(Color::DarkGray),
        )),
        Line::from(Span::styled(
            "  Dynamic Secrets requires a project context",
            Style::default().fg(Color::DarkGray),
        )),
        Line::from(vec![
            Span::styled("  R", Style::default().fg(Color::Cyan)),
            Span::raw("                  Refresh current screen"),
        ]),
        Line::from(vec![
            Span::styled("  /", Style::default().fg(Color::Cyan)),
            Span::raw("                  Filter current list"),
        ]),
        Line::from(vec![
            Span::styled("  ?", Style::default().fg(Color::Cyan)),
            Span::raw("                  Toggle this help"),
        ]),
        Line::from(vec![
            Span::styled("  q / Ctrl-C", Style::default().fg(Color::Cyan)),
            Span::raw("         Quit"),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled("  [dir]", Style::default().fg(Color::Yellow)),
            Span::raw("  folder    "),
            Span::styled("[sec]", Style::default().fg(Color::Cyan)),
            Span::raw("  secret"),
        ]),
        Line::from(""),
        Line::from(" ↑/↓ or j/k scroll · ? or Esc to close ".dark_gray()),
    ];

    // Clamp the scroll offset to the actual overflow so it cannot scroll past the
    // end (the inner height is the popup minus the top/bottom border rows).
    let inner_height = popup_height.saturating_sub(2);
    let max_scroll = (help_text.len() as u16).saturating_sub(inner_height);
    let scroll = app.help_scroll.min(max_scroll);

    let para = Paragraph::new(help_text)
        .block(
            Block::default()
                .title(" Help (↑/↓ scroll) ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::White)),
        )
        .wrap(Wrap { trim: false })
        .scroll((scroll, 0));

    frame.render_widget(para, popup_area);
}

// ---------------------------------------------------------------------------
// Input overlay
// ---------------------------------------------------------------------------

/// Render a single-field text-input overlay.
///
/// Modelled on `render_help_overlay`: clear the background, then draw a small
/// centered popup with the prompt and the current buffer.  The buffer is shown
/// as-is (no masking) — redaction is in `Debug`/logs, not on screen.
fn render_input_overlay(frame: &mut Frame, area: Rect, input: &InputState) {
    let popup_width = 52u16.min(area.width.saturating_sub(4));
    let popup_height = 5u16.min(area.height.saturating_sub(4));
    let x = area.x + (area.width.saturating_sub(popup_width)) / 2;
    let y = area.y + (area.height.saturating_sub(popup_height)) / 2;
    let popup_area = Rect::new(x, y, popup_width, popup_height);

    frame.render_widget(Clear, popup_area);

    let text = vec![
        Line::from(vec![
            Span::styled(
                format!("  {}:  ", input.prompt),
                Style::default().fg(Color::Cyan),
            ),
            Span::raw(input.buffer.clone()),
            // Cursor indicator
            Span::styled("█", Style::default().fg(Color::Yellow)),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "  Enter confirm  Esc cancel",
            Style::default().fg(Color::DarkGray),
        )),
    ];

    let para = Paragraph::new(text)
        .block(
            Block::default()
                .title(format!(" {} ", input.prompt))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan)),
        )
        .wrap(Wrap { trim: false });

    frame.render_widget(para, popup_area);
}

// ---------------------------------------------------------------------------
// Confirm overlay
// ---------------------------------------------------------------------------

/// Render a yes/no confirmation overlay for destructive actions.
///
/// Mirrors `render_input_overlay`: clear the background, then draw a small
/// centred popup with the prompt and `y confirm   n/Esc cancel` footer.
/// Uses a red border to signal the destructive nature of the action.
fn render_confirm_overlay(frame: &mut Frame, area: Rect, confirm: &ConfirmState) {
    let popup_width = 58u16.min(area.width.saturating_sub(4));
    let popup_height = 5u16.min(area.height.saturating_sub(4));
    let x = area.x + (area.width.saturating_sub(popup_width)) / 2;
    let y = area.y + (area.height.saturating_sub(popup_height)) / 2;
    let popup_area = Rect::new(x, y, popup_width, popup_height);

    frame.render_widget(Clear, popup_area);

    let text = vec![
        Line::from(vec![
            Span::styled("  ", Style::default()),
            Span::styled(
                confirm.prompt.clone(),
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "  y confirm   n/Esc cancel",
            Style::default().fg(Color::DarkGray),
        )),
    ];

    let para = Paragraph::new(text)
        .block(
            Block::default()
                .title(" Confirm ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Red)),
        )
        .wrap(Wrap { trim: false });

    frame.render_widget(para, popup_area);
}

// ---------------------------------------------------------------------------
// One-time secret overlay
// ---------------------------------------------------------------------------

/// Render the one-time secret overlay.
///
/// A prominent centered popup with a yellow/green border and a loud footer.
/// The secret value IS shown on screen so the user can copy it; redaction is
/// in `Debug`/logs (see `SecretOnce`'s hand-written `Debug`).
/// The overlay is dismissed (cleared) by any key press in `handle_key`.
fn render_secret_once_overlay(frame: &mut Frame, area: Rect, s: &SecretOnce) {
    // Height: title row + label+value + blank + one extra row per extra pair
    // + blank + footer + borders (2).
    let extra_count = s.extra.len() as u16;
    let popup_height = (extra_count + 6).min(area.height.saturating_sub(4));
    let popup_width = 70u16.min(area.width.saturating_sub(4));
    let x = area.x + (area.width.saturating_sub(popup_width)) / 2;
    let y = area.y + (area.height.saturating_sub(popup_height)) / 2;
    let popup_area = Rect::new(x, y, popup_width, popup_height);

    frame.render_widget(Clear, popup_area);

    let mut lines: Vec<Line> = Vec::new();

    // The secret value line — bold + prominent so it is easy to copy.
    lines.push(Line::from(vec![
        Span::styled(
            format!("  {}:  ", s.label),
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            s.value.clone(),
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        ),
    ]));

    // Non-secret context rows.
    for (k, v) in &s.extra {
        lines.push(Line::from(vec![
            Span::styled(format!("  {k}:  "), Style::default().fg(Color::DarkGray)),
            Span::raw(v.clone()),
        ]));
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "  copy now — will not be shown again · press any key to dismiss",
        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
    )));

    let para = Paragraph::new(lines)
        .block(
            Block::default()
                .title(format!(" {} ", s.title))
                .borders(Borders::ALL)
                .border_style(
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                ),
        )
        .wrap(Wrap { trim: false });

    frame.render_widget(para, popup_area);
}

// ---------------------------------------------------------------------------
// Form overlay
// ---------------------------------------------------------------------------

/// Render a multi-field form overlay.
///
/// Centered popup with one rendered row per field. The focused field is
/// highlighted in cyan-reverse. `Select` fields show `‹ value ›` arrows.
/// `Text { secret: true }` fields render the value as-is (see security note
/// in `render_input_overlay`); redaction is in `Debug`/logs, not on screen.
fn render_form_overlay(frame: &mut Frame, area: Rect, form: &FormState) {
    // Height: 1 per field + 1 blank + 1 footer + borders (2).
    let field_count = form.fields.len() as u16;
    let popup_height = (field_count + 4).min(area.height.saturating_sub(4));
    let popup_width = 60u16.min(area.width.saturating_sub(4));
    let x = area.x + (area.width.saturating_sub(popup_width)) / 2;
    let y = area.y + (area.height.saturating_sub(popup_height)) / 2;
    let popup_area = Rect::new(x, y, popup_width, popup_height);

    frame.render_widget(Clear, popup_area);

    let mut lines: Vec<Line> = Vec::new();

    for (idx, field) in form.fields.iter().enumerate() {
        let focused = idx == form.focused;

        let value_display = match &field.kind {
            FieldKind::Select { .. } => format!("‹ {} ›", field.value),
            FieldKind::Text { .. } => {
                let mut s = field.value.clone();
                if focused {
                    s.push('█'); // cursor
                }
                s
            }
        };

        let label_span = Span::styled(
            format!("  {:12} ", field.label),
            if focused {
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::DarkGray)
            },
        );
        let value_span = Span::styled(
            value_display,
            if focused {
                Style::default()
                    .bg(Color::Cyan)
                    .fg(Color::Black)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            },
        );

        lines.push(Line::from(vec![label_span, value_span]));
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "  Tab/↑↓ field   ←/→ option   Enter submit   Esc cancel",
        Style::default().fg(Color::DarkGray),
    )));

    let para = Paragraph::new(lines)
        .block(
            Block::default()
                .title(format!(" {} ", form.title))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan)),
        )
        .wrap(Wrap { trim: false });

    frame.render_widget(para, popup_area);
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Return the active filter string when non-empty, or `None`.
///
/// The filter is matched case-insensitively in each caller.
fn active_filter(app: &App) -> Option<&str> {
    app.filter.as_deref().filter(|f| !f.is_empty())
}

/// Format epoch milliseconds as `YYYY-MM-DD HH:MM:SS` (UTC, no external crates).
pub fn format_epoch_ms(ms: i64) -> String {
    let total_secs = (ms / 1000) as u64;
    let h = total_secs / 3600 % 24;
    let m = total_secs / 60 % 60;
    let s = total_secs % 60;
    let days = total_secs / 86400;
    let (year, month, day) = days_to_ymd(days);
    format!("{year:04}-{month:02}-{day:02} {h:02}:{m:02}:{s:02}")
}

/// Format epoch milliseconds as `HH:MM:SS` (UTC).
fn format_hms(ms: i64) -> String {
    let total_secs = (ms.max(0) as u64) / 1000;
    // Wait — ms is epoch millis, so we need the time-of-day.
    let h = total_secs / 3600 % 24;
    let m = total_secs / 60 % 60;
    let s = total_secs % 60;
    format!("{h:02}:{m:02}:{s:02}")
}

/// Convert days-since-Unix-epoch to (year, month, day) using the civil calendar
/// algorithm by Howard Hinnant (public domain).
/// <http://howardhinnant.com/date_algorithms.html#civil_from_days>
fn days_to_ymd(days: u64) -> (u64, u64, u64) {
    let z = days as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { y + 1 } else { y };
    (y as u64, mo, d)
}
