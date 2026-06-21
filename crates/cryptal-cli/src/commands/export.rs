//! `cryptal export` — print secrets in a scriptable format.
//!
//! Formats:
//! - `dotenv` (default): `NAME="value"` per line; value is double-quoted with
//!   `\`, `"`, and newlines escaped.
//! - `shell`: `export NAME='value'` per line; value is single-quote-escaped
//!   (`'` → `'\''`).
//! - `json`: compact JSON object `{ "NAME": "value", … }`.
//!
//! Same illegal-name and duplicate-name rules as `run` (see `run.rs`).

use anyhow::anyhow;
use clap::ValueEnum;

use cryptal_connect::{
    config,
    connect::{build_client, resolve_target},
    context,
};

use crate::{commands::run::collect_env, output::CliError};

// ---------------------------------------------------------------------------
// Output format enum
// ---------------------------------------------------------------------------

/// Selectable output format for `cryptal export`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ExportFormat {
    /// `NAME="value"` per line (default).
    Dotenv,
    /// `export NAME='value'` per line.
    Shell,
    /// Compact JSON object `{"NAME":"value",…}`.
    Json,
}

// ---------------------------------------------------------------------------
// Formatting helpers
// ---------------------------------------------------------------------------

/// Escape a value for use inside double-quotes in a `.env` file.
///
/// Escapes: `\` → `\\`, `"` → `\"`, newline → `\n`.
fn dotenv_escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// Escape a value for use inside single-quotes in a POSIX shell `export`.
///
/// Single-quoted strings cannot contain a literal `'`.  The idiomatic escape
/// is to close the quote, emit `\'`, then reopen: `'` → `'\''`.
fn shell_escape(value: &str) -> String {
    value.replace('\'', "'\\''")
}

// ---------------------------------------------------------------------------
// Shared context + client resolution
// ---------------------------------------------------------------------------

async fn resolve_context_and_client(
    flag_project: &str,
    flag_env: &str,
    flag_path: &str,
) -> Result<(cryptal_client::Client, context::Context), CliError> {
    let cwd = std::env::current_dir()
        .map_err(|e| CliError::Other(anyhow!("cannot determine cwd: {e}")))?;

    let (ctx, _) = context::resolve(
        Some(flag_project),
        Some(flag_env),
        Some(flag_path),
        |k| std::env::var(k).ok(),
        &cwd,
    )?;

    let cfg = config::load()?;
    let target = resolve_target(
        None,
        None,
        None,
        None,
        None,
        false,
        |k| std::env::var(k).ok(),
        &cfg,
    )?;
    let client = build_client(&target).await?;

    Ok((client, ctx))
}

// ---------------------------------------------------------------------------
// `export` handler
// ---------------------------------------------------------------------------

pub async fn run(
    project: &str,
    env: &str,
    path: &str,
    recursive: bool,
    imports: bool,
    expand: bool,
    format: ExportFormat,
) -> Result<(), CliError> {
    let (client, ctx) = resolve_context_and_client(project, env, path).await?;
    let pairs = collect_env(&client, &ctx, recursive, imports, expand).await?;

    match format {
        ExportFormat::Dotenv => {
            for (name, value) in &pairs {
                println!("{}=\"{}\"", name, dotenv_escape(value));
            }
        }
        ExportFormat::Shell => {
            for (name, value) in &pairs {
                println!("export {}='{}'", name, shell_escape(value));
            }
        }
        ExportFormat::Json => {
            // Collect into a serde_json map to get compact JSON.
            let map: serde_json::Map<String, serde_json::Value> = pairs
                .into_iter()
                .map(|(k, v)| (k, serde_json::Value::String(v)))
                .collect();
            let obj = serde_json::Value::Object(map);
            println!(
                "{}",
                serde_json::to_string(&obj)
                    .map_err(|e| CliError::Other(anyhow!("JSON serialisation failed: {e}")))?
            );
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Unit tests for escaping helpers
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dotenv_escape_backslash() {
        assert_eq!(dotenv_escape(r"a\b"), r"a\\b");
    }

    #[test]
    fn dotenv_escape_quote() {
        assert_eq!(dotenv_escape(r#"say "hi""#), r#"say \"hi\""#);
    }

    #[test]
    fn dotenv_escape_newline() {
        assert_eq!(dotenv_escape("line1\nline2"), r"line1\nline2");
    }

    #[test]
    fn dotenv_escape_combined() {
        // backslash + quote + newline
        assert_eq!(dotenv_escape("a\\\"b\nc"), r#"a\\\"b\nc"#);
    }

    #[test]
    fn shell_escape_single_quote() {
        assert_eq!(shell_escape("it's"), "it'\\''s");
    }

    #[test]
    fn shell_escape_no_special() {
        assert_eq!(shell_escape("hello world"), "hello world");
    }
}
