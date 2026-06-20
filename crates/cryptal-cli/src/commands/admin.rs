//! `cryptal admin` subcommands — key rotation (owner only).
//!
//! Both subcommands are destructive and confirm unless `--yes` / non-tty.
//! The new root key (when returned, i.e. env-backed daemon) is printed to
//! **stdout only** with a loud warning on stderr — never to logs.

use std::io;

use crate::{
    config,
    connect::{build_client, resolve_target},
    output::{self, CliError, print_json},
};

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
    build_client(&target).await
}

fn confirm_destructive(prompt: &str, yes: bool) -> Result<(), CliError> {
    if yes || !output::is_tty() {
        return Ok(());
    }
    eprint!("{prompt} [y/N] ");
    let mut answer = String::new();
    io::stdin()
        .read_line(&mut answer)
        .map_err(|e| CliError::Other(anyhow::anyhow!("reading stdin: {e}")))?;
    let trimmed = answer.trim().to_ascii_lowercase();
    if trimmed == "y" || trimmed == "yes" {
        Ok(())
    } else {
        eprintln!("aborted");
        Err(CliError::Usage("aborted".into()))
    }
}

// ---------------------------------------------------------------------------
// rotate-kms-key
// ---------------------------------------------------------------------------

pub async fn rotate_kms_key(yes: bool, json: bool, quiet: bool) -> Result<(), CliError> {
    confirm_destructive(
        "Rotate KMS key? This re-wraps all project DEKs. Continue?",
        yes,
    )?;

    let client = build_global_client().await?;
    let resp = client.rotate_kms_key().await?;

    if json {
        return print_json(&resp);
    }
    if !quiet {
        eprintln!("re-wrapped {} project DEKs", resp.rotated_projects);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// rotate-root-key
// ---------------------------------------------------------------------------

pub async fn rotate_root_key(
    new_key: Option<&str>,
    yes: bool,
    json: bool,
    quiet: bool,
) -> Result<(), CliError> {
    confirm_destructive(
        "Rotate root key? All data remains encrypted; the new key must be saved. Continue?",
        yes,
    )?;

    let client = build_global_client().await?;
    let resp = client.rotate_root_key(new_key).await?;

    if json {
        print_json(&resp)?;
        if !resp.persisted && !quiet {
            eprintln!(
                "WARNING: root key not persisted. Update CRYPTAL_ROOT_KEY and restart the daemon."
            );
        }
        return Ok(());
    }

    if resp.persisted {
        if !quiet {
            eprintln!("root key rotated and persisted to root.key");
        }
    } else {
        let key = resp
            .new_root_key
            .as_deref()
            .expect("env-backed response must include new_root_key");
        // Key to stdout only — machine-parsable, one line.
        println!("{key}");
        // Warning to stderr only.
        eprintln!();
        eprintln!("╔══════════════════════════════════════════════════════════════╗");
        eprintln!("║  SAVE THIS KEY — it will not be shown again.                ║");
        eprintln!("║  Set CRYPTAL_ROOT_KEY=<key> and restart the daemon.         ║");
        eprintln!("╚══════════════════════════════════════════════════════════════╝");
        eprintln!("  set CRYPTAL_ROOT_KEY={key}");
        eprintln!();
    }
    Ok(())
}
