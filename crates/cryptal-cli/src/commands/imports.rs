//! `cryptal imports` subcommands — list, create, update, delete.

use std::io;

use cryptal_connect::{
    config,
    connect::{build_client, resolve_target},
    context,
};

use crate::output::{self, CliError, print_json, print_table};

// ---------------------------------------------------------------------------
// Resolve project+env+path context and build a client.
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

pub async fn list(
    flag_project: Option<&str>,
    flag_env: Option<&str>,
    flag_path: Option<&str>,
    json: bool,
) -> Result<(), CliError> {
    let (client, ctx) = resolve_context_and_client(flag_project, flag_env, flag_path).await?;
    let resp = client
        .list_folder_imports(&ctx.project, &ctx.env, &ctx.path)
        .await?;

    if json {
        return print_json(&resp.imports);
    }

    let headers = &["ID", "SOURCE_ENV", "SOURCE_PATH", "RECURSIVE", "POSITION"];
    let rows: Vec<Vec<String>> = resp
        .imports
        .iter()
        .map(|i| {
            vec![
                i.id.clone(),
                i.source_env_slug.clone(),
                i.source_path.clone(),
                i.source_recursive.to_string(),
                i.position.to_string(),
            ]
        })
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
    source_env: &str,
    source_path: &str,
    recursive: bool,
    position: Option<i64>,
    quiet: bool,
) -> Result<(), CliError> {
    let (client, ctx) = resolve_context_and_client(flag_project, flag_env, flag_path).await?;
    let imp = client
        .create_folder_import(
            &ctx.project,
            &ctx.env,
            &ctx.path,
            source_env,
            source_path,
            recursive,
            position,
        )
        .await?;
    if !quiet {
        eprintln!("created import {}", imp.id);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// update
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
pub async fn update(
    flag_project: Option<&str>,
    flag_env: Option<&str>,
    flag_path: Option<&str>,
    import_id: &str,
    new_source_env: Option<&str>,
    new_source_path: Option<&str>,
    new_recursive: Option<bool>,
    new_position: Option<i64>,
    quiet: bool,
) -> Result<(), CliError> {
    if new_source_env.is_none()
        && new_source_path.is_none()
        && new_recursive.is_none()
        && new_position.is_none()
    {
        return Err(CliError::Usage(
            "at least one of --source-env, --source-path, --recursive, or --position must be specified".into(),
        ));
    }
    let (client, ctx) = resolve_context_and_client(flag_project, flag_env, flag_path).await?;
    client
        .update_folder_import(
            &ctx.project,
            &ctx.env,
            import_id,
            new_source_env,
            new_source_path,
            new_recursive,
            new_position,
        )
        .await?;
    if !quiet {
        eprintln!("updated import {import_id}");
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
    import_id: &str,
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
        eprint!("delete import {import_id}? [y/N] ");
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

    client
        .delete_folder_import(&ctx.project, &ctx.env, import_id)
        .await?;
    if !quiet {
        eprintln!("deleted import {import_id}");
    }
    Ok(())
}
