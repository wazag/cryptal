//! `cryptal projects` subcommands — list, create, get, update, delete.

use std::io;

use cryptal_connect::{
    config,
    connect::{build_client, resolve_target},
};

use crate::output::{self, CliError, print_json, print_table};

// ---------------------------------------------------------------------------
// Build a client without project/env context (projects are global).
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
    let resp = client.list_projects().await?;

    if json {
        return print_json(&resp.projects);
    }

    let headers = &["SLUG", "NAME", "CREATED"];
    let rows: Vec<Vec<String>> = resp
        .projects
        .iter()
        .map(|p| {
            vec![
                p.slug.clone(),
                p.name.clone(),
                output::fmt_timestamp(p.created_at / 1000),
            ]
        })
        .collect();
    print_table(headers, &rows);
    Ok(())
}

// ---------------------------------------------------------------------------
// create
// ---------------------------------------------------------------------------

pub async fn create(slug: &str, name: &str, quiet: bool) -> Result<(), CliError> {
    let client = build_global_client().await?;
    client.create_project(slug, name).await?;
    if !quiet {
        eprintln!("created project {slug}");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// get
// ---------------------------------------------------------------------------

pub async fn get(slug: &str, json: bool) -> Result<(), CliError> {
    let client = build_global_client().await?;
    let p = client.get_project(slug).await?;

    if json {
        return print_json(&p);
    }

    let headers = &["FIELD", "VALUE"];
    let rows = vec![
        vec!["slug".to_string(), p.slug.clone()],
        vec!["name".to_string(), p.name.clone()],
        vec![
            "created".to_string(),
            output::fmt_timestamp(p.created_at / 1000),
        ],
        vec![
            "updated".to_string(),
            output::fmt_timestamp(p.updated_at / 1000),
        ],
    ];
    print_table(headers, &rows);
    Ok(())
}

// ---------------------------------------------------------------------------
// update
// ---------------------------------------------------------------------------

pub async fn update(slug: &str, name: &str, quiet: bool) -> Result<(), CliError> {
    let client = build_global_client().await?;
    client.update_project(slug, Some(name)).await?;
    if !quiet {
        eprintln!("updated project {slug}");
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
        eprint!("delete project {slug}? [y/N] ");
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

    client.delete_project(slug).await?;
    if !quiet {
        eprintln!("deleted project {slug}");
    }
    Ok(())
}
