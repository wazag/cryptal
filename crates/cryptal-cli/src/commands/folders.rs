//! `cryptal folders` subcommands — list, create, update, delete.

use std::io;

use cryptal_connect::{
    config,
    connect::{build_client, resolve_target},
    context,
};

use crate::output::{self, CliError, print_json, print_table};

// ---------------------------------------------------------------------------
// Shared context + client resolution (mirrors secrets.rs pattern).
// ---------------------------------------------------------------------------

async fn resolve_context_and_client(
    flag_project: Option<&str>,
    flag_env: Option<&str>,
    flag_path: Option<&str>,
) -> Result<(cryptal_client::Client, context::Context), CliError> {
    let cwd = std::env::current_dir()
        .map_err(|e| CliError::Other(anyhow::anyhow!("cannot determine cwd: {e}")))?;

    let (ctx, _) = context::resolve(
        flag_project,
        flag_env,
        flag_path,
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
// list
// ---------------------------------------------------------------------------

/// `list_path` overrides the path from context when provided.
pub async fn list(
    flag_project: Option<&str>,
    flag_env: Option<&str>,
    flag_path: Option<&str>,
    list_path: Option<&str>,
    json: bool,
) -> Result<(), CliError> {
    let (client, ctx) = resolve_context_and_client(flag_project, flag_env, flag_path).await?;
    let path = list_path.unwrap_or(&ctx.path);
    let resp = client.list_folders(&ctx.project, &ctx.env, path).await?;

    if json {
        return print_json(&resp.folders);
    }

    let headers = &["PATH", "NAME"];
    let rows: Vec<Vec<String>> = resp
        .folders
        .iter()
        .map(|f| vec![f.path.clone(), f.name.clone()])
        .collect();
    print_table(headers, &rows);
    Ok(())
}

// ---------------------------------------------------------------------------
// create
// ---------------------------------------------------------------------------

pub async fn create(
    flag_project: Option<&str>,
    flag_env: Option<&str>,
    flag_path: Option<&str>,
    parent: &str,
    name: &str,
    quiet: bool,
) -> Result<(), CliError> {
    let (client, ctx) = resolve_context_and_client(flag_project, flag_env, flag_path).await?;
    let folder = client
        .create_folder(&ctx.project, &ctx.env, parent, name)
        .await?;
    if !quiet {
        eprintln!("created folder {}", folder.path);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// update
// ---------------------------------------------------------------------------

pub async fn update(
    flag_project: Option<&str>,
    flag_env: Option<&str>,
    flag_path: Option<&str>,
    path: &str,
    new_name: Option<&str>,
    new_parent: Option<&str>,
    quiet: bool,
) -> Result<(), CliError> {
    if new_name.is_none() && new_parent.is_none() {
        return Err(CliError::Usage(
            "at least one of --name or --parent must be specified".into(),
        ));
    }
    let (client, ctx) = resolve_context_and_client(flag_project, flag_env, flag_path).await?;
    client
        .update_folder(&ctx.project, &ctx.env, path, new_name, new_parent)
        .await?;
    if !quiet {
        eprintln!("updated folder {path}");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// delete
// ---------------------------------------------------------------------------

pub async fn delete(
    flag_project: Option<&str>,
    flag_env: Option<&str>,
    flag_path: Option<&str>,
    path: &str,
    yes: bool,
    quiet: bool,
) -> Result<(), CliError> {
    // Resolve context and connect first — surface errors before prompting.
    let (client, ctx) = resolve_context_and_client(flag_project, flag_env, flag_path).await?;

    if !yes {
        if !output::is_tty() {
            return Err(CliError::Usage(
                "refusing to delete without --yes on a non-interactive terminal".into(),
            ));
        }
        eprint!("delete folder {path}? [y/N] ");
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

    client.delete_folder(&ctx.project, &ctx.env, path).await?;
    if !quiet {
        eprintln!("deleted folder {path}");
    }
    Ok(())
}
