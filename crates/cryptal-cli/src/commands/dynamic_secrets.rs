//! `cryptal dynamic-secrets` subcommands.
//!
//! Manages dynamic-secret provider configurations and leases.
//! Requires `--project` (or `CRYPTAL_PROJECT` / `.cryptal`).
//!
//! Security: DSN and passwords are NEVER printed in any list/table path.
//! Passwords appear only in the `creds` response (once) and are warned about
//! on stderr.

use std::io;

use cryptal_connect::{
    config,
    connect::{build_client, resolve_target},
    context::resolve_project,
};

use crate::output::{self, CliError, fmt_timestamp, print_json, print_table};

// ---------------------------------------------------------------------------
// Connection helper
// ---------------------------------------------------------------------------

async fn build_project_client(
    project_flag: Option<&str>,
) -> Result<(cryptal_client::Client, String), CliError> {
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
    let cwd = std::env::current_dir()
        .map_err(|e| CliError::Other(anyhow::anyhow!("cannot get cwd: {e}")))?;
    let project = resolve_project(project_flag, |k| std::env::var(k).ok(), &cwd)?;
    Ok((client, project))
}

fn confirm(prompt: &str, yes: bool) -> Result<(), CliError> {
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
// provider set
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
pub async fn provider_set(
    project_flag: Option<&str>,
    name: &str,
    kind: &str,
    dsn: &str,
    ttl_secs: i64,
    creation_sql_file: Option<&str>,
    revocation_sql_file: Option<&str>,
    quiet: bool,
) -> Result<(), CliError> {
    let creation_sql = creation_sql_file
        .map(|f| {
            std::fs::read_to_string(f)
                .map_err(|e| CliError::Other(anyhow::anyhow!("reading {f}: {e}")))
        })
        .transpose()?;
    let revocation_sql = revocation_sql_file
        .map(|f| {
            std::fs::read_to_string(f)
                .map_err(|e| CliError::Other(anyhow::anyhow!("reading {f}: {e}")))
        })
        .transpose()?;

    let (client, project) = build_project_client(project_flag).await?;
    let resp = client
        .dynamic_put_provider(
            &project,
            name,
            kind,
            ttl_secs,
            dsn,
            creation_sql.as_deref(),
            revocation_sql.as_deref(),
        )
        .await?;

    if !quiet {
        eprintln!(
            "provider '{}' ({}) set for project '{}' (ttl {}s)",
            resp.name, resp.kind, project, resp.default_ttl_secs
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// provider list
// ---------------------------------------------------------------------------

pub async fn provider_list(project_flag: Option<&str>, json: bool) -> Result<(), CliError> {
    let (client, project) = build_project_client(project_flag).await?;
    let resp = client.dynamic_list_providers(&project).await?;

    if json {
        return print_json(&resp);
    }

    let headers = &["NAME", "KIND", "TTL", "CREATED"];
    let rows: Vec<Vec<String>> = resp
        .providers
        .iter()
        .map(|p| {
            vec![
                p.name.clone(),
                p.kind.clone(),
                format!("{}s", p.default_ttl_secs),
                fmt_timestamp(p.created_at / 1000),
            ]
        })
        .collect();
    print_table(headers, &rows);
    Ok(())
}

// ---------------------------------------------------------------------------
// provider delete
// ---------------------------------------------------------------------------

pub async fn provider_delete(
    project_flag: Option<&str>,
    name: &str,
    yes: bool,
    quiet: bool,
) -> Result<(), CliError> {
    confirm(
        &format!("Delete provider '{name}'? This will prevent new credential issuance. Continue?"),
        yes,
    )?;
    let (client, project) = build_project_client(project_flag).await?;
    client.dynamic_delete_provider(&project, name).await?;
    if !quiet {
        eprintln!("provider '{name}' deleted from project '{project}'");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// creds
// ---------------------------------------------------------------------------

pub async fn creds(
    project_flag: Option<&str>,
    provider_name: &str,
    ttl_secs: Option<i64>,
    json: bool,
) -> Result<(), CliError> {
    let (client, project) = build_project_client(project_flag).await?;
    let resp = client
        .dynamic_issue_creds(&project, provider_name, ttl_secs)
        .await?;

    if json {
        return print_json(&resp);
    }

    // The password is shown once to stdout. Warn on stderr.
    eprintln!("WARNING: credentials shown once — store them securely.");
    eprintln!();
    println!("username:   {}", resp.username);
    println!("password:   {}", resp.password);
    println!("expires_at: {}", fmt_timestamp(resp.expires_at / 1000));
    Ok(())
}

// ---------------------------------------------------------------------------
// leases list
// ---------------------------------------------------------------------------

pub async fn leases_list(
    project_flag: Option<&str>,
    all: bool,
    json: bool,
) -> Result<(), CliError> {
    let (client, project) = build_project_client(project_flag).await?;
    let resp = client.dynamic_list_leases(&project, all).await?;

    if json {
        return print_json(&resp);
    }

    let headers = &["ID", "USERNAME", "CREATED", "EXPIRES", "REVOKED"];
    let rows: Vec<Vec<String>> = resp
        .leases
        .iter()
        .map(|l| {
            vec![
                l.id.clone(),
                l.username.clone(),
                fmt_timestamp(l.created_at / 1000),
                fmt_timestamp(l.expires_at / 1000),
                l.revoked_at
                    .map(|t| fmt_timestamp(t / 1000))
                    .unwrap_or_else(|| "-".to_string()),
            ]
        })
        .collect();
    print_table(headers, &rows);
    Ok(())
}

// ---------------------------------------------------------------------------
// leases revoke
// ---------------------------------------------------------------------------

pub async fn leases_revoke(
    project_flag: Option<&str>,
    lease_id: &str,
    yes: bool,
    quiet: bool,
) -> Result<(), CliError> {
    confirm(
        &format!(
            "Revoke lease '{lease_id}'? This will drop the associated database role. Continue?"
        ),
        yes,
    )?;
    let (client, project) = build_project_client(project_flag).await?;
    client.dynamic_revoke_lease(&project, lease_id).await?;
    if !quiet {
        eprintln!("lease '{lease_id}' revoked");
    }
    Ok(())
}
