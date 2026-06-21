//! Pure rendering — takes `&App` and writes to a ratatui `Frame`.  No state
//! mutation occurs here.

use ratatui::{
    Frame,
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style, Stylize},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap},
};

use crate::model::{App, BrowserItem, Screen};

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
    render_main(app, frame, chunks[1]);
    render_status_bar(app, frame, chunks[2]);

    // Overlays (drawn last so they appear on top)
    if app.show_help {
        render_help_overlay(frame, area);
    }
}

// ---------------------------------------------------------------------------
// Breadcrumb
// ---------------------------------------------------------------------------

fn render_breadcrumb(app: &App, frame: &mut Frame, area: Rect) {
    let parts: Vec<Span> = {
        let mut v = vec![Span::styled("cryptal", Style::default().bold())];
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
    }
}

// ---- Projects ----

fn render_projects(app: &App, frame: &mut Frame, area: Rect) {
    let items: Vec<ListItem> = app
        .projects
        .iter()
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
    let items: Vec<ListItem> = app
        .environments
        .iter()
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
    let items: Vec<ListItem> = app
        .browser_items
        .iter()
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
    let title = format!(" {proj}/{env}{} ({}) ", app.path, app.browser_items.len());
    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Yellow));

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

// ---------------------------------------------------------------------------
// Status bar
// ---------------------------------------------------------------------------

fn render_status_bar(app: &App, frame: &mut Frame, area: Rect) {
    let hint = match app.screen {
        Screen::Projects => " j/k move  Enter/l select  ?  help  q quit ",
        Screen::Environments => " j/k move  Enter/l select  h/Esc back  ?  help  q quit ",
        Screen::Browser => " j/k move  Enter/l select  h/Esc back  ?  help  q quit ",
    };

    let status_text = app.status.as_deref().unwrap_or("");

    let left = Span::styled(status_text, Style::default().fg(Color::Red));
    let right = Span::styled(hint, Style::default().fg(Color::DarkGray));

    // Split status bar into left (error) and right (hints).
    let chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Fill(1), Constraint::Min(hint.len() as u16 + 2)])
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

fn render_help_overlay(frame: &mut Frame, area: Rect) {
    // Centre a 50×18 popup.
    let popup_width = 52u16.min(area.width.saturating_sub(4));
    let popup_height = 20u16.min(area.height.saturating_sub(4));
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
            Span::raw("         Move down"),
        ]),
        Line::from(vec![
            Span::styled("  k / ↑", Style::default().fg(Color::Cyan)),
            Span::raw("         Move up"),
        ]),
        Line::from(vec![
            Span::styled("  Enter / l / →", Style::default().fg(Color::Cyan)),
            Span::raw("  Select / descend"),
        ]),
        Line::from(vec![
            Span::styled("  Esc / h / ←", Style::default().fg(Color::Cyan)),
            Span::raw("    Back / ascend"),
        ]),
        Line::from(vec![
            Span::styled("  g", Style::default().fg(Color::Cyan)),
            Span::raw("              Jump to first"),
        ]),
        Line::from(vec![
            Span::styled("  G", Style::default().fg(Color::Cyan)),
            Span::raw("              Jump to last"),
        ]),
        Line::from(""),
        Line::from(" General ".bold()),
        Line::from(""),
        Line::from(vec![
            Span::styled("  ?", Style::default().fg(Color::Cyan)),
            Span::raw("              Toggle this help"),
        ]),
        Line::from(vec![
            Span::styled("  q / Ctrl-C", Style::default().fg(Color::Cyan)),
            Span::raw("     Quit"),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled("  [dir]", Style::default().fg(Color::Yellow)),
            Span::raw("  folder    "),
            Span::styled("[sec]", Style::default().fg(Color::Cyan)),
            Span::raw("  secret"),
        ]),
        Line::from(""),
        Line::from(" Press ? to close ".dark_gray()),
    ];

    let para = Paragraph::new(help_text)
        .block(
            Block::default()
                .title(" Help ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::White)),
        )
        .wrap(Wrap { trim: false });

    frame.render_widget(para, popup_area);
}
