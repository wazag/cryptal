//! `cryptal run` — inject secrets as env vars and exec a child process.
//!
//! ## Illegal env-var names
//! A secret name containing `=` or a NUL byte is rejected with
//! [`CliError::Usage`] (exit 2) — it is a clear user configuration error,
//! not an unexpected runtime failure.
//!
//! ## Duplicate names on `--recursive`
//! When `--recursive` is used, secrets from multiple sub-folders are flattened.
//! If the same name appears more than once the command fails with
//! [`CliError::Conflict`] (exit 5) listing every conflicting name.
//!
//! ## Child exit code
//! The CLI process exits with the child's exit code directly via
//! [`std::process::exit`].  The handler never returns `Ok(())` on success; it
//! calls `exit(code)` so the normal `Err → exit_code` path is not taken.  If
//! the child cannot be spawned (program not found, permission error, …) the
//! handler prints a diagnostic to stderr and exits 127.

use std::collections::{BTreeMap, HashMap};
use std::process::Stdio;

use anyhow::anyhow;

use cryptal_connect::{
    config,
    connect::{build_client, resolve_target},
    context,
};

use crate::output::CliError;

// ---------------------------------------------------------------------------
// Shared env-collection helper (also used by `export`)
// ---------------------------------------------------------------------------

/// Fetch secrets at the resolved context and build a sorted `(name, value)` list.
///
/// Rules:
/// - When `expand` is true, each secret's value is fetched with
///   `get_secret_expanded` (one request per secret) rather than using the
///   list-level value. This resolves any `${...}` references at read time.
/// - Calls `list_secrets` with `include_tags = false`, `tags = &[]`.
/// - Rejects any name containing `=` or a NUL byte → [`CliError::Usage`] (exit 2).
/// - On `recursive`, duplicate names across folders → [`CliError::Conflict`] (exit 5).
/// - Returns entries sorted by name for deterministic output.
pub async fn collect_env(
    client: &cryptal_client::Client,
    ctx: &context::Context,
    recursive: bool,
    imports: bool,
    expand: bool,
) -> Result<Vec<(String, String)>, CliError> {
    let resp = client
        .list_secrets(
            &ctx.project,
            &ctx.env,
            &ctx.path,
            recursive,
            false, // include_tags
            &[],
            imports,
        )
        .await?;

    // Validate names.
    for secret in &resp.secrets {
        if secret.name.contains('=') || secret.name.contains('\0') {
            return Err(CliError::Usage(format!(
                "illegal env var name: {}",
                secret.name
            )));
        }
    }

    // On recursive, detect duplicate names.
    if recursive {
        let mut seen: HashMap<&str, usize> = HashMap::new();
        for secret in &resp.secrets {
            *seen.entry(secret.name.as_str()).or_insert(0) += 1;
        }
        let mut conflicts: Vec<&str> = seen
            .into_iter()
            .filter(|(_, count)| *count > 1)
            .map(|(name, _)| name)
            .collect();
        if !conflicts.is_empty() {
            conflicts.sort_unstable();
            return Err(CliError::Conflict(format!(
                "duplicate env var name(s) across sub-folders: {}",
                conflicts.join(", ")
            )));
        }
    }

    // Build a BTreeMap so the final order is sorted by name (deterministic).
    // When expand is set, fetch each secret's expanded value individually.
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    if expand {
        for secret in resp.secrets {
            let expanded = client
                .get_secret_expanded(
                    &ctx.project,
                    &ctx.env,
                    &secret.path,
                    &secret.name,
                    false, // resolve
                )
                .await?;
            map.insert(secret.name, expanded.value);
        }
    } else {
        for secret in resp.secrets {
            map.insert(secret.name, secret.value);
        }
    }

    Ok(map.into_iter().collect())
}

// ---------------------------------------------------------------------------
// Shared context + client resolution (mirrors secrets.rs)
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
// `run` handler
// ---------------------------------------------------------------------------

/// Handler for `cryptal run [--recursive] [--imports] -- <cmd> [args…]`.
///
/// On success the CLI exits with the child's exit code; this function never
/// returns `Ok(())`.  Error cases (before the child is spawned) propagate
/// through `Err(CliError)` as normal.
pub async fn run(
    project: &str,
    env: &str,
    path: &str,
    recursive: bool,
    imports: bool,
    expand: bool,
    cmd: &[String],
) -> Result<(), CliError> {
    if cmd.is_empty() {
        return Err(CliError::Usage("no command given".into()));
    }

    let (program, args) = (&cmd[0], &cmd[1..]);

    let (client, ctx) = resolve_context_and_client(project, env, path).await?;
    let pairs = collect_env(&client, &ctx, recursive, imports, expand).await?;

    let status = std::process::Command::new(program)
        .args(args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .envs(pairs)
        .status();

    match status {
        Ok(s) => {
            let code = s.code().unwrap_or(127);
            std::process::exit(code);
        }
        Err(e) => {
            eprintln!("error: cannot exec {program}: {e}");
            std::process::exit(127);
        }
    }
}
