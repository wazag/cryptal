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
// Expiry helpers
// ---------------------------------------------------------------------------

/// Compute an absolute `expires_at` epoch in **milliseconds** from
/// `now_ms` (u128 ms) and `dur_secs` (duration in seconds).
///
/// Separated into a pure helper so it is unit-testable without a real clock.
fn expires_at_ms(now_ms: u128, dur_secs: u64) -> Result<i64, CliError> {
    let dur_ms = (dur_secs as u128)
        .checked_mul(1000)
        .ok_or_else(|| CliError::Usage("expires_in overflows; use a smaller duration".into()))?;
    let abs_ms = now_ms.checked_add(dur_ms).ok_or_else(|| {
        CliError::Usage("expires_in overflows epoch; use a smaller duration".into())
    })?;
    i64::try_from(abs_ms)
        .map_err(|_| CliError::Usage("expires_in overflows i64; use a smaller duration".into()))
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
                    .map(|ms| output::fmt_timestamp(ms / 1000))
                    .unwrap_or_else(|| "never".to_string()),
                t.last_used_at
                    .map(|ms| output::fmt_timestamp(ms / 1000))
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

    // Compute absolute expires_at epoch (ms) from optional --expires-in duration.
    let expires_at: Option<i64> = match expires_in {
        None => None,
        Some(dur) => Some(expires_at_ms(
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map_err(|e| CliError::Other(anyhow::anyhow!("system clock error: {e}")))?
                .as_millis(),
            parse_duration_secs(dur)?,
        )?),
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
                .map(|ms| output::fmt_timestamp(ms / 1000))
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
// Unit tests for duration parsing and expires_at_ms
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

    // ── expires_at_ms ────────────────────────────────────────────────────────

    /// Basic: now_ms=1_000_000 ms, dur=86_400 s → abs = 1_000_000 + 86_400_000 ms
    #[test]
    fn expires_at_ms_one_day() {
        let result = expires_at_ms(1_000_000, 86_400).unwrap();
        assert_eq!(result, 1_000_000 + 86_400_000);
    }

    /// Zero duration: expires_at equals now_ms.
    #[test]
    fn expires_at_ms_zero_dur() {
        let result = expires_at_ms(5_000, 0).unwrap();
        assert_eq!(result, 5_000);
    }

    /// Overflow in dur_ms multiplication (u64::MAX seconds) → CliError::Usage.
    #[test]
    fn expires_at_ms_overflow_dur_mul_is_usage_error() {
        let e = expires_at_ms(0, u64::MAX).unwrap_err();
        assert!(matches!(e, CliError::Usage(_)));
    }

    /// Overflow in abs_ms addition (both at u128::MAX) → CliError::Usage.
    #[test]
    fn expires_at_ms_overflow_add_is_usage_error() {
        // now_ms close to u128::MAX, any non-zero dur overflows the add.
        let e = expires_at_ms(u128::MAX, 1).unwrap_err();
        assert!(matches!(e, CliError::Usage(_)));
    }

    /// Result must fit in i64 — a value > i64::MAX overflows → CliError::Usage.
    #[test]
    fn expires_at_ms_overflow_i64_cast_is_usage_error() {
        // i64::MAX as u128 + 1 ms puts us just past the i64 limit.
        let now_ms = i64::MAX as u128 + 1;
        let e = expires_at_ms(now_ms, 0).unwrap_err();
        assert!(matches!(e, CliError::Usage(_)));
    }
}
