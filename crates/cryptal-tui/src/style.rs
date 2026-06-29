//! Shared visual styles for the TUI.
//!
//! Colours and emphasis were previously re-spelled at each render site, which
//! drifted out of sync (e.g. the selected-row foreground was black on most
//! screens but white on one). Centralising the common styles here keeps the
//! look consistent across screens.

use ratatui::style::{Color, Modifier, Style};

/// Secondary / de-emphasised text — timestamps, slugs, inactive hints.
pub fn dim() -> Style {
    Style::default().fg(Color::DarkGray)
}

/// Table header row.
pub fn header() -> Style {
    Style::default()
        .fg(Color::White)
        .add_modifier(Modifier::BOLD)
}

/// The selected-row highlight, tinted with a per-screen `accent` colour.
///
/// The foreground is always black for legibility on the light accent
/// background; some screens previously used white here, which read
/// inconsistently as you navigated between them.
pub fn highlight(accent: Color) -> Style {
    Style::default()
        .bg(accent)
        .fg(Color::Black)
        .add_modifier(Modifier::BOLD)
}
