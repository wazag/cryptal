//! `cryptal status` — show connection target, auth, and resolved context.

use serde::Serialize;

use cryptal_connect::{
    config,
    connect::{Target, resolve_target},
    context::{Source, find_dot_cryptal},
};

use crate::{
    Cli,
    output::{CliError, print_json, print_table},
};

// ---------------------------------------------------------------------------
// JSON shape (public so integration tests can deserialise it)
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, serde::Deserialize)]
pub struct StatusJson {
    pub target: String,
    pub token_present: bool,
    pub project: FieldStatus,
    pub env: FieldStatus,
    pub path: FieldStatus,
}

#[derive(Debug, Serialize, serde::Deserialize)]
pub struct FieldStatus {
    pub value: Option<String>,
    pub source: String,
}

// ---------------------------------------------------------------------------
// Command entry point
// ---------------------------------------------------------------------------

pub async fn run(cli: &Cli) -> Result<(), CliError> {
    // Load config (absent → default).
    let cfg = config::load()?;

    // Resolve the connection target.
    let target = resolve_target(
        cli.socket.as_deref(),
        cli.url.as_deref(),
        cli.token.as_deref(),
        cli.trust_cert.as_ref().and_then(|p| p.to_str()),
        cli.trust_fingerprint.as_deref(),
        cli.trust_system,
        |k| std::env::var(k).ok(),
        &cfg,
    )?;

    let token_present =
        matches!(&target, Target::Tcp { token, .. } if !token.is_empty()) || cfg.remote.is_some();

    let target_str = match &target {
        Target::Uds(p) => format!("local UDS {}", p.display()),
        Target::Tcp { url, .. } => format!("remote {url}"),
    };

    // Resolve context — `status` is non-fatal; missing project/env shows as
    // "<unset>" rather than a hard error.
    let cwd = std::env::current_dir()
        .map_err(|e| CliError::Other(anyhow::anyhow!("cannot determine cwd: {e}")))?;

    let dot = find_dot_cryptal(&cwd).map(|(_, dc)| dc).unwrap_or_default();

    // Stash owned env strings so the borrows live past the `pick` calls.
    let env_project = std::env::var("CRYPTAL_PROJECT").ok();
    let env_env = std::env::var("CRYPTAL_ENV").ok();
    let env_path = std::env::var("CRYPTAL_PATH").ok();

    let (proj_val, proj_src) = pick(
        cli.project.as_deref(),
        env_project.as_deref(),
        dot.project.as_deref(),
        None,
    );
    let (env_val, env_src) = pick(
        cli.env.as_deref(),
        env_env.as_deref(),
        dot.env.as_deref(),
        None,
    );
    let (path_val, path_src) = pick(
        cli.path.as_deref(),
        env_path.as_deref(),
        dot.path.as_deref(),
        Some("/"),
    );

    if cli.json {
        print_json(&StatusJson {
            target: target_str,
            token_present,
            project: FieldStatus {
                value: proj_val.map(str::to_string),
                source: proj_src.to_string(),
            },
            env: FieldStatus {
                value: env_val.map(str::to_string),
                source: env_src.to_string(),
            },
            path: FieldStatus {
                value: Some(path_val.unwrap_or("/").to_string()),
                source: path_src.to_string(),
            },
        })?;
        return Ok(());
    }

    // Human-readable output.
    println!("target:        {target_str}");
    println!("token_present: {token_present}");
    println!();

    let rows: Vec<Vec<String>> = vec![
        vec![
            "project".into(),
            proj_val.unwrap_or("<unset>").to_string(),
            proj_src.to_string(),
        ],
        vec![
            "env".into(),
            env_val.unwrap_or("<unset>").to_string(),
            env_src.to_string(),
        ],
        vec![
            "path".into(),
            path_val.unwrap_or("/").to_string(),
            path_src.to_string(),
        ],
    ];
    print_table(&["field", "value", "source"], &rows);

    Ok(())
}

// ---------------------------------------------------------------------------
// Internal helper
// ---------------------------------------------------------------------------

/// Pick the highest-precedence non-`None` value and its source.
fn pick<'a>(
    flag: Option<&'a str>,
    env_val: Option<&'a str>,
    dot_val: Option<&'a str>,
    default: Option<&'a str>,
) -> (Option<&'a str>, Source) {
    if let Some(v) = flag {
        return (Some(v), Source::Flag);
    }
    if let Some(v) = env_val {
        return (Some(v), Source::Env);
    }
    if let Some(v) = dot_val {
        return (Some(v), Source::DotFile);
    }
    (default, Source::Default)
}
