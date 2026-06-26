//! `cryptal environments` subcommands — list, create, get, update, delete.

use std::io;

use cryptal_connect::{
    config,
    connect::{build_client, resolve_target},
    context,
};

use crate::output::{self, CliError, print_json, print_table};

// ---------------------------------------------------------------------------
// Resolve project slug and build a client.
// ---------------------------------------------------------------------------

async fn resolve_project_and_client(
    flag_project: Option<&str>,
) -> Result<(cryptal_client::Client, String), CliError> {
    let cwd = std::env::current_dir()
        .map_err(|e| CliError::Other(anyhow::anyhow!("cannot determine cwd: {e}")))?;
    let project = context::resolve_project(flag_project, |k| std::env::var(k).ok(), &cwd)?;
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
    Ok((client, project))
}

// ---------------------------------------------------------------------------
// list
// ---------------------------------------------------------------------------

pub async fn list(flag_project: Option<&str>, json: bool) -> Result<(), CliError> {
    let (client, project) = resolve_project_and_client(flag_project).await?;
    let resp = client.list_environments(&project).await?;

    if json {
        return print_json(&resp.environments);
    }

    let headers = &["SLUG", "NAME", "POSITION"];
    let rows: Vec<Vec<String>> = resp
        .environments
        .iter()
        .map(|e| vec![e.slug.clone(), e.name.clone(), e.position.to_string()])
        .collect();
    print_table(headers, &rows);
    Ok(())
}

// ---------------------------------------------------------------------------
// create
// ---------------------------------------------------------------------------

pub async fn create(
    flag_project: Option<&str>,
    slug: &str,
    name: &str,
    position: Option<i64>,
    quiet: bool,
) -> Result<(), CliError> {
    let (client, project) = resolve_project_and_client(flag_project).await?;
    client
        .create_environment(&project, slug, name, position)
        .await?;
    if !quiet {
        eprintln!("created environment {slug}");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// get
// ---------------------------------------------------------------------------

pub async fn get(flag_project: Option<&str>, slug: &str, json: bool) -> Result<(), CliError> {
    let (client, project) = resolve_project_and_client(flag_project).await?;
    let e = client.get_environment(&project, slug).await?;

    if json {
        return print_json(&e);
    }

    let headers = &["FIELD", "VALUE"];
    let rows = vec![
        vec!["slug".to_string(), e.slug.clone()],
        vec!["name".to_string(), e.name.clone()],
        vec!["position".to_string(), e.position.to_string()],
        vec![
            "created".to_string(),
            output::fmt_timestamp(e.created_at / 1000),
        ],
        vec![
            "updated".to_string(),
            output::fmt_timestamp(e.updated_at / 1000),
        ],
    ];
    print_table(headers, &rows);
    Ok(())
}

// ---------------------------------------------------------------------------
// update
// ---------------------------------------------------------------------------

pub async fn update(
    flag_project: Option<&str>,
    slug: &str,
    name: Option<&str>,
    position: Option<i64>,
    quiet: bool,
) -> Result<(), CliError> {
    let (client, project) = resolve_project_and_client(flag_project).await?;
    client
        .update_environment(&project, slug, name, position)
        .await?;
    if !quiet {
        eprintln!("updated environment {slug}");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// delete
// ---------------------------------------------------------------------------

pub async fn delete(
    flag_project: Option<&str>,
    slug: &str,
    yes: bool,
    quiet: bool,
) -> Result<(), CliError> {
    // Resolve context and connect first — surface errors before prompting.
    let (client, project) = resolve_project_and_client(flag_project).await?;

    if !yes {
        if !output::is_tty() {
            return Err(CliError::Usage(
                "refusing to delete without --yes on a non-interactive terminal".into(),
            ));
        }
        eprint!("delete environment {slug}? [y/N] ");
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

    client.delete_environment(&project, slug).await?;
    if !quiet {
        eprintln!("deleted environment {slug}");
    }
    Ok(())
}
