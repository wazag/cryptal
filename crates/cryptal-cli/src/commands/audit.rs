//! `cryptal audit` subcommands — list.

use cryptal_connect::{
    config,
    connect::{build_client, resolve_target},
};

use crate::output::{self, CliError, print_json, print_table};

// ---------------------------------------------------------------------------
// Build a client without project/env context (audit is global).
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

pub async fn list(
    flag_project: Option<&str>,
    actor: Option<&str>,
    action: Option<&str>,
    since: Option<i64>,
    until: Option<i64>,
    limit: Option<i64>,
    offset: Option<i64>,
    json: bool,
) -> Result<(), CliError> {
    let client = build_global_client().await?;
    let resp = client
        .list_audit_events(flag_project, actor, action, since, until, limit, offset)
        .await?;

    if json {
        return print_json(&resp.events);
    }

    let headers = &["TS", "ACTOR", "ACTION", "RESOURCE"];
    let rows: Vec<Vec<String>> = resp
        .events
        .iter()
        .map(|e| {
            vec![
                output::fmt_timestamp(e.ts / 1000),
                e.actor_id.clone().unwrap_or_else(|| "-".to_string()),
                e.action.clone(),
                e.resource_path.clone().unwrap_or_else(|| "-".to_string()),
            ]
        })
        .collect();
    print_table(headers, &rows);
    Ok(())
}
