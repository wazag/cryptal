//! `cryptal identities` subcommands — list, create, get, update, delete.

use std::io;

use cryptal_connect::{
    config,
    connect::{build_client, resolve_target},
};

use crate::output::{self, CliError, print_json, print_table};

// ---------------------------------------------------------------------------
// Build a client without project/env context (identities are global).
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
    let resp = client.list_identities().await?;

    if json {
        return print_json(&resp.identities);
    }

    let headers = &["ID", "NAME", "KIND"];
    let rows: Vec<Vec<String>> = resp
        .identities
        .iter()
        .map(|i| vec![i.id.clone(), i.name.clone(), i.kind.clone()])
        .collect();
    print_table(headers, &rows);
    Ok(())
}

// ---------------------------------------------------------------------------
// create
// ---------------------------------------------------------------------------

pub async fn create(name: &str, kind: &str, quiet: bool) -> Result<(), CliError> {
    let client = build_global_client().await?;
    let identity = client.create_identity(name, kind).await?;
    if !quiet {
        eprintln!("created identity {} ({})", identity.id, identity.name);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// get
// ---------------------------------------------------------------------------

pub async fn get(id: &str, json: bool) -> Result<(), CliError> {
    let client = build_global_client().await?;
    let identity = client.get_identity(id).await?;

    if json {
        return print_json(&identity);
    }

    let headers = &["FIELD", "VALUE"];
    let rows = vec![
        vec!["id".to_string(), identity.id.clone()],
        vec!["name".to_string(), identity.name.clone()],
        vec!["kind".to_string(), identity.kind.clone()],
        vec![
            "created".to_string(),
            output::fmt_timestamp(identity.created_at / 1000),
        ],
    ];
    print_table(headers, &rows);
    Ok(())
}

// ---------------------------------------------------------------------------
// update
// ---------------------------------------------------------------------------

pub async fn update(
    id: &str,
    new_name: Option<&str>,
    new_kind: Option<&str>,
    quiet: bool,
) -> Result<(), CliError> {
    let client = build_global_client().await?;
    client.update_identity(id, new_name, new_kind).await?;
    if !quiet {
        eprintln!("updated identity {id}");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// delete
// ---------------------------------------------------------------------------

pub async fn delete(id: &str, yes: bool, quiet: bool) -> Result<(), CliError> {
    // Resolve the connection before prompting, so a connection error surfaces
    // before the user is asked to confirm (not after).
    let client = build_global_client().await?;
    if !yes {
        if !output::is_tty() {
            return Err(CliError::Usage(
                "refusing to delete without --yes on a non-interactive terminal".into(),
            ));
        }
        eprint!("delete identity {id}? [y/N] ");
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

    client.delete_identity(id).await?;
    if !quiet {
        eprintln!("deleted identity {id}");
    }
    Ok(())
}
