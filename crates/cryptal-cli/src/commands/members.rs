//! `cryptal members` subcommands — assign, list, remove.
//!
//! `--project` is optional: omit for instance scope. This command does NOT
//! use context-file project — the scope is controlled explicitly via flag.

use std::io;

use cryptal_connect::{
    config,
    connect::{build_client, resolve_target},
};

use crate::output::{self, CliError, print_json, print_table};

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
// assign
// ---------------------------------------------------------------------------

pub async fn assign(
    identity: &str,
    role: &str,
    project: Option<&str>,
    quiet: bool,
) -> Result<(), CliError> {
    let client = build_global_client().await?;
    let dto = client.assign_member(project, identity, role).await?;
    if !quiet {
        let scope_desc = project
            .map(|p| format!("project '{p}'"))
            .unwrap_or_else(|| "instance".to_string());
        eprintln!(
            "assigned role '{}' to {} in {} (assignment id: {})",
            dto.role, dto.identity_id, scope_desc, dto.id
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// list
// ---------------------------------------------------------------------------

pub async fn list(project: Option<&str>, json: bool) -> Result<(), CliError> {
    let client = build_global_client().await?;
    let resp = client.list_members(project).await?;

    if json {
        return print_json(&resp.members);
    }

    let headers = &["IDENTITY", "PROJECT", "ROLE", "ID"];
    let rows: Vec<Vec<String>> = resp
        .members
        .iter()
        .map(|m| {
            vec![
                m.identity_id.clone(),
                m.project
                    .clone()
                    .unwrap_or_else(|| "(instance)".to_string()),
                m.role.clone(),
                m.id.clone(),
            ]
        })
        .collect();
    print_table(headers, &rows);
    Ok(())
}

// ---------------------------------------------------------------------------
// remove
// ---------------------------------------------------------------------------

pub async fn remove(
    identity: &str,
    role: Option<&str>,
    project: Option<&str>,
    yes: bool,
    quiet: bool,
) -> Result<(), CliError> {
    let client = build_global_client().await?;
    if !yes {
        if !output::is_tty() {
            return Err(CliError::Usage(
                "refusing to remove without --yes on a non-interactive terminal".into(),
            ));
        }
        let scope_desc = project
            .map(|p| format!("project '{p}'"))
            .unwrap_or_else(|| "instance".to_string());
        let role_desc = role
            .map(|r| format!("role '{r}' for"))
            .unwrap_or_else(|| "all roles for".to_string());
        eprint!("remove {role_desc} identity {identity} in {scope_desc}? [y/N] ");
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
    client.remove_member(project, identity, role).await?;
    if !quiet {
        eprintln!("removed role assignment for identity {identity}");
    }
    Ok(())
}
