//! `cryptal tokens` subcommands — list, mint, revoke.

use std::io;
use std::time::SystemTime;

use cryptal_connect::{
    config,
    connect::{build_client, resolve_target},
};

use crate::output::{self, CliError, print_json, print_table, println_value};

// ---------------------------------------------------------------------------
// Build a client without project/env context (tokens are global).
// ---------------------------------------------------------------------------

async fn build_global_client() -> Result<cryptal_client::Client, CliError> {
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
    build_client(&target).await.map_err(CliError::from)
}

// ---------------------------------------------------------------------------
// Duration parsing: "<int><unit>" where unit ∈ s|m|h|d
// Returns the number of seconds represented by the string.
// ---------------------------------------------------------------------------

fn parse_duration_secs(s: &str) -> Result<u64, CliError> {
    if s.is_empty() {
        return Err(CliError::Usage(
            "duration must not be empty (e.g. 30d, 12h, 90m, 3600s)".into(),
        ));
    }

    let (num_str, unit) = s.split_at(s.len() - 1);
    let n: u64 = num_str.parse().map_err(|_| {
        CliError::Usage(format!(
            "invalid duration {s:?}: expected <int><unit> where unit ∈ s|m|h|d"
        ))
    })?;

    let multiplier = match unit {
        "s" => 1u64,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => {
            return Err(CliError::Usage(format!(
                "invalid duration unit {unit:?} in {s:?}: unit must be one of s, m, h, d"
            )));
        }
    };

    n.checked_mul(multiplier)
        .ok_or_else(|| CliError::Usage(format!("duration {s:?} overflows; use a smaller value")))
}

// ---------------------------------------------------------------------------
// list
// ---------------------------------------------------------------------------

pub async fn list(identity_id: &str, json: bool) -> Result<(), CliError> {
    let client = build_global_client().await?;
    let resp = client.list_tokens(identity_id).await?;

    if json {
        return print_json(&resp.tokens);
    }

    let headers = &["ID", "SCOPE", "EXPIRES", "LAST_USED"];
    let rows: Vec<Vec<String>> = resp
        .tokens
        .iter()
        .map(|t| {
            vec![
                t.id.clone(),
                t.scope.join(","),
                t.expires_at
                    .map(output::fmt_timestamp)
                    .unwrap_or_else(|| "never".to_string()),
                t.last_used_at
                    .map(output::fmt_timestamp)
                    .unwrap_or_else(|| "-".to_string()),
            ]
        })
        .collect();
    print_table(headers, &rows);
    Ok(())
}

// ---------------------------------------------------------------------------
// mint
// ---------------------------------------------------------------------------

pub async fn mint(
    identity_id: &str,
    scope: &[String],
    expires_in: Option<&str>,
    quiet: bool,
) -> Result<(), CliError> {
    if scope.is_empty() {
        return Err(CliError::Usage(
            "--scope is required and must contain at least one capability".into(),
        ));
    }

    // Compute absolute expires_at epoch from optional --expires-in duration.
    let expires_at: Option<i64> = match expires_in {
        None => None,
        Some(dur) => {
            let secs = parse_duration_secs(dur)?;
            let now = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map_err(|e| CliError::Other(anyhow::anyhow!("system clock error: {e}")))?
                .as_secs();
            let abs = now.checked_add(secs).ok_or_else(|| {
                CliError::Usage("expires_in overflows epoch; use a smaller duration".into())
            })?;
            Some(abs as i64)
        }
    };

    // Resolve the client BEFORE printing anything — any connection error must
    // not be interleaved with the token output.
    let client = build_global_client().await?;
    let resp = client.mint_token(identity_id, scope, expires_at).await?;

    // -----------------------------------------------------------------------
    // SECURITY: plaintext token → STDOUT only, once.
    // Metadata → stderr (gated on quiet).
    // Never write the plaintext to stderr.
    // -----------------------------------------------------------------------
    println_value(&resp.token);

    if !quiet {
        eprintln!("token id:  {}", resp.meta.id);
        eprintln!("scope:     {}", resp.meta.scope.join(", "));
        eprintln!(
            "expires:   {}",
            resp.meta
                .expires_at
                .map(output::fmt_timestamp)
                .unwrap_or_else(|| "never".to_string())
        );
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// revoke
// ---------------------------------------------------------------------------

pub async fn revoke(token_id: &str, yes: bool, quiet: bool) -> Result<(), CliError> {
    // Resolve the connection before prompting, so a connection error surfaces
    // before the user is asked to confirm (not after).
    let client = build_global_client().await?;
    if !yes {
        if !output::is_tty() {
            return Err(CliError::Usage(
                "refusing to revoke without --yes on a non-interactive terminal".into(),
            ));
        }
        eprint!("revoke token {token_id}? [y/N] ");
        let mut answer = String::new();
        io::stdin()
            .read_line(&mut answer)
            .map_err(|e| CliError::Other(anyhow::anyhow!("reading stdin: {e}")))?;
        let trimmed = answer.trim().to_ascii_lowercase();
        if trimmed != "y" && trimmed != "yes" {
            eprintln!("aborted");
            return Ok(());
        }
    }

    client.revoke_token(token_id).await?;
    if !quiet {
        eprintln!("revoked token {token_id}");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Unit tests for duration parsing
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_seconds() {
        assert_eq!(parse_duration_secs("3600s").unwrap(), 3600);
    }

    #[test]
    fn parse_minutes() {
        assert_eq!(parse_duration_secs("90m").unwrap(), 90 * 60);
    }

    #[test]
    fn parse_hours() {
        assert_eq!(parse_duration_secs("1h").unwrap(), 3600);
    }

    #[test]
    fn parse_days() {
        assert_eq!(parse_duration_secs("30d").unwrap(), 30 * 86400);
    }

    #[test]
    fn parse_bad_unit_is_usage_error() {
        let e = parse_duration_secs("5w").unwrap_err();
        assert!(matches!(e, CliError::Usage(_)));
    }

    #[test]
    fn parse_no_number_is_usage_error() {
        let e = parse_duration_secs("h").unwrap_err();
        assert!(matches!(e, CliError::Usage(_)));
    }

    #[test]
    fn parse_empty_is_usage_error() {
        let e = parse_duration_secs("").unwrap_err();
        assert!(matches!(e, CliError::Usage(_)));
    }
}
