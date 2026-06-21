//! `cryptal identity-kinds` subcommands — list, create, delete.

use std::io;

use cryptal_connect::{
    config,
    connect::{build_client, resolve_target},
};

use crate::output::{self, CliError, print_json, print_table};

// ---------------------------------------------------------------------------
// Build a client without project/env context (identity kinds are global).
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
// list
// ---------------------------------------------------------------------------

pub async fn list(json: bool) -> Result<(), CliError> {
    let client = build_global_client().await?;
    let resp = client.list_identity_kinds().await?;

    if json {
        return print_json(&resp.identity_kinds);
    }

    let headers = &["SLUG", "DESCRIPTION"];
    let rows: Vec<Vec<String>> = resp
        .identity_kinds
        .iter()
        .map(|k| vec![k.slug.clone(), k.description.clone().unwrap_or_default()])
        .collect();
    print_table(headers, &rows);
    Ok(())
}

// ---------------------------------------------------------------------------
// create
// ---------------------------------------------------------------------------

pub async fn create(slug: &str, description: Option<&str>, quiet: bool) -> Result<(), CliError> {
    let client = build_global_client().await?;
    client.create_identity_kind(slug, description).await?;
    if !quiet {
        eprintln!("created identity-kind {slug}");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// delete
// ---------------------------------------------------------------------------

pub async fn delete(slug: &str, yes: bool, quiet: bool) -> Result<(), CliError> {
    // Resolve the connection before prompting, so a connection error surfaces
    // before the user is asked to confirm (not after).
    let client = build_global_client().await?;
    if !yes {
        if !output::is_tty() {
            return Err(CliError::Usage(
                "refusing to delete without --yes on a non-interactive terminal".into(),
            ));
        }
        eprint!("delete identity-kind {slug}? [y/N] ");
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

    client.delete_identity_kind(slug).await?;
    if !quiet {
        eprintln!("deleted identity-kind {slug}");
    }
    Ok(())
}
