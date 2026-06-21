//! `cryptal tags` subcommands — list, create, get, update, delete, attach, detach.

use std::io;

use cryptal_connect::{
    config,
    connect::{build_client, resolve_target},
    context,
};

use crate::output::{self, CliError, print_json, print_table};

// ---------------------------------------------------------------------------
// Resolve project slug and build a client (project-scoped operations).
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
// Resolve project+env+path context and build a client (attach/detach).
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

pub async fn list(flag_project: Option<&str>, json: bool) -> Result<(), CliError> {
    let (client, project) = resolve_project_and_client(flag_project).await?;
    let resp = client.list_tags(&project).await?;

    if json {
        return print_json(&resp.tags);
    }

    let headers = &["SLUG", "COLOR"];
    let rows: Vec<Vec<String>> = resp
        .tags
        .iter()
        .map(|t| {
            vec![
                t.slug.clone(),
                t.color.clone().unwrap_or_else(|| "-".to_string()),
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
    slug: &str,
    color: Option<&str>,
    quiet: bool,
) -> Result<(), CliError> {
    let (client, project) = resolve_project_and_client(flag_project).await?;
    client.create_tag(&project, slug, color).await?;
    if !quiet {
        eprintln!("created tag {slug}");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// get
// ---------------------------------------------------------------------------

pub async fn get(flag_project: Option<&str>, slug: &str, json: bool) -> Result<(), CliError> {
    let (client, project) = resolve_project_and_client(flag_project).await?;
    let t = client.get_tag(&project, slug).await?;

    if json {
        return print_json(&t);
    }

    let headers = &["FIELD", "VALUE"];
    let rows = vec![
        vec!["slug".to_string(), t.slug.clone()],
        vec![
            "color".to_string(),
            t.color.clone().unwrap_or_else(|| "-".to_string()),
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
    new_slug: Option<&str>,
    new_color: Option<&str>,
    quiet: bool,
) -> Result<(), CliError> {
    if new_slug.is_none() && new_color.is_none() {
        return Err(CliError::Usage(
            "at least one of --slug or --color must be specified".into(),
        ));
    }
    let (client, project) = resolve_project_and_client(flag_project).await?;
    client
        .update_tag(&project, slug, new_slug, new_color)
        .await?;
    if !quiet {
        eprintln!("updated tag {slug}");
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
        eprint!("delete tag {slug}? [y/N] ");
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

    client.delete_tag(&project, slug).await?;
    if !quiet {
        eprintln!("deleted tag {slug}");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// attach
// ---------------------------------------------------------------------------

pub async fn attach(
    flag_project: Option<&str>,
    flag_env: Option<&str>,
    flag_path: Option<&str>,
    secret_name: &str,
    tag_slug: &str,
    quiet: bool,
) -> Result<(), CliError> {
    let (client, ctx) = resolve_context_and_client(flag_project, flag_env, flag_path).await?;
    client
        .attach_tag(&ctx.project, &ctx.env, &ctx.path, secret_name, tag_slug)
        .await?;
    if !quiet {
        eprintln!("attached tag {tag_slug} to secret {secret_name}");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// detach
// ---------------------------------------------------------------------------

pub async fn detach(
    flag_project: Option<&str>,
    flag_env: Option<&str>,
    flag_path: Option<&str>,
    secret_name: &str,
    tag_slug: &str,
    quiet: bool,
) -> Result<(), CliError> {
    let (client, ctx) = resolve_context_and_client(flag_project, flag_env, flag_path).await?;
    client
        .detach_tag(&ctx.project, &ctx.env, &ctx.path, secret_name, tag_slug)
        .await?;
    if !quiet {
        eprintln!("detached tag {tag_slug} from secret {secret_name}");
    }
    Ok(())
}
