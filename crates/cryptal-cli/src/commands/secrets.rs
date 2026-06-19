//! `cryptal secrets` subcommands — get, set, list, delete.

use std::io::{self, Read};

use cryptal_proto::SecretWithValueDto;
use serde::Serialize;

use crate::{
    config,
    connect::{build_client, resolve_target},
    context,
    output::{CliError, print_json, print_table, println_value},
};

// ---------------------------------------------------------------------------
// Serialisable view of a secret (omits value unless reveal=true)
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct SecretJson<'a> {
    name: &'a str,
    path: &'a str,
    current_version: i64,
    updated_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    imported_from: Option<ImportedFromJson<'a>>,
    is_personal: bool,
}

#[derive(Serialize)]
struct ImportedFromJson<'a> {
    env: &'a str,
    path: &'a str,
}

fn to_json_view(dto: &SecretWithValueDto, reveal: bool) -> SecretJson<'_> {
    SecretJson {
        name: &dto.name,
        path: &dto.path,
        current_version: dto.current_version,
        updated_at: dto.updated_at,
        value: if reveal { Some(&dto.value) } else { None },
        imported_from: dto.imported_from.as_ref().map(|src| ImportedFromJson {
            env: &src.env,
            path: &src.path,
        }),
        is_personal: dto.is_personal,
    }
}

// ---------------------------------------------------------------------------
// Format a unix timestamp (seconds) as a compact date string.
// ---------------------------------------------------------------------------

fn fmt_timestamp(ts: i64) -> String {
    // Minimal wall-clock renderer: convert epoch-seconds to YYYY-MM-DD HH:MM
    // without pulling in chrono.  Simple arithmetic only.
    let secs = ts.max(0) as u64;
    let days_since_epoch = secs / 86400;
    let time_of_day = secs % 86400;
    let hh = time_of_day / 3600;
    let mm = (time_of_day % 3600) / 60;

    // Gregorian calendar calculation (Tomohiko Sakamoto's algorithm variant).
    let z = days_since_epoch + 719468;
    let era = z / 146097;
    let doe = z % 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };

    format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}")
}

// ---------------------------------------------------------------------------
// Shared context + client resolution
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
        None,  // socket — let env / config / default decide
        None,  // url
        None,  // token
        None,  // trust_cert
        None,  // trust_fingerprint
        false, // trust_system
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
    project: Option<&str>,
    env: Option<&str>,
    path: Option<&str>,
    recursive: bool,
    reveal: bool,
    tags: &[String],
    imports: bool,
    json: bool,
) -> Result<(), CliError> {
    let (client, ctx) = resolve_context_and_client(project, env, path).await?;

    let resp = client
        .list_secrets(
            &ctx.project,
            &ctx.env,
            &ctx.path,
            recursive,
            true, // include_tags
            tags,
            imports,
        )
        .await?;

    if json {
        let views: Vec<SecretJson<'_>> = resp
            .secrets
            .iter()
            .map(|s| to_json_view(s, reveal))
            .collect();
        return print_json(&views);
    }

    // Human table: NAME  VERSION  UPDATED              FROM  [VALUE]
    let mut headers: Vec<&str> = vec!["NAME", "VERSION", "UPDATED", "FROM"];
    if reveal {
        headers.push("VALUE");
    }

    let rows: Vec<Vec<String>> = resp
        .secrets
        .iter()
        .map(|s| {
            let from = s
                .imported_from
                .as_ref()
                .map(|src| format!("{}:{}", src.env, src.path))
                .unwrap_or_else(|| "-".to_string());
            let mut row = vec![
                s.name.clone(),
                s.current_version.to_string(),
                fmt_timestamp(s.updated_at),
                from,
            ];
            if reveal {
                row.push(s.value.clone());
            }
            row
        })
        .collect();

    print_table(&headers, &rows);
    Ok(())
}

// ---------------------------------------------------------------------------
// get
// ---------------------------------------------------------------------------

pub async fn get(
    project: Option<&str>,
    env: Option<&str>,
    path: Option<&str>,
    name: &str,
    imports: bool,
    json: bool,
) -> Result<(), CliError> {
    let (client, ctx) = resolve_context_and_client(project, env, path).await?;

    let secret = client
        .get_secret(
            &ctx.project,
            &ctx.env,
            &ctx.path,
            name,
            false, // include_tags
            imports,
        )
        .await
        .map_err(CliError::from)?;

    if json {
        return print_json(&to_json_view(&secret, true));
    }

    // Scripting-clean: value + single trailing newline.
    println_value(&secret.value);
    Ok(())
}

// ---------------------------------------------------------------------------
// set
// ---------------------------------------------------------------------------

pub async fn set(
    project: Option<&str>,
    env: Option<&str>,
    path: Option<&str>,
    name: &str,
    value: Option<&str>,
    stdin: bool,
    comment: Option<&str>,
    quiet: bool,
) -> Result<(), CliError> {
    // Validate: exactly one of positional value or --stdin.
    let resolved_value = match (value, stdin) {
        (Some(_), true) => {
            return Err(CliError::Usage(
                "provide either a positional VALUE or --stdin, not both".into(),
            ));
        }
        (None, false) => {
            return Err(CliError::Usage(
                "provide a VALUE argument or --stdin".into(),
            ));
        }
        (Some(v), false) => v.to_string(),
        (None, true) => {
            // Read all of stdin, strip exactly one trailing '\n' if present.
            // Rationale: `echo secret | cryptal secrets set KEY --stdin` adds
            // a newline that is not part of the secret value.  We strip exactly
            // one trailing '\n' so that a piped `echo` round-trips cleanly while
            // multi-line values that genuinely end in '\n' only lose that one byte.
            let mut buf = String::new();
            io::stdin()
                .read_to_string(&mut buf)
                .map_err(|e| CliError::Other(anyhow::anyhow!("reading stdin: {e}")))?;
            if buf.ends_with('\n') {
                buf.pop();
            }
            buf
        }
    };

    let (client, ctx) = resolve_context_and_client(project, env, path).await?;

    let secret = client
        .put_secret(
            &ctx.project,
            &ctx.env,
            &ctx.path,
            name,
            &resolved_value,
            comment,
        )
        .await?;

    if !quiet {
        eprintln!("set {name} (v{})", secret.current_version);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// delete
// ---------------------------------------------------------------------------

pub async fn delete(
    project: Option<&str>,
    env: Option<&str>,
    path: Option<&str>,
    name: &str,
    yes: bool,
    quiet: bool,
) -> Result<(), CliError> {
    // Confirmation handling.
    if !yes {
        // If not a tty, refuse.
        if !is_tty() {
            return Err(CliError::Usage(
                "refusing to delete without --yes on a non-interactive terminal".into(),
            ));
        }
        // Interactive prompt.
        eprint!("delete {name}? [y/N] ");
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

    let (client, ctx) = resolve_context_and_client(project, env, path).await?;

    client
        .delete_secret(&ctx.project, &ctx.env, &ctx.path, name)
        .await?;

    if !quiet {
        eprintln!("deleted {name}");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// TTY detection
// ---------------------------------------------------------------------------

fn is_tty() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: isatty() has no preconditions — safe to call with any fd.
        #[allow(unsafe_code)]
        let result = unsafe { libc::isatty(libc::STDIN_FILENO) != 0 };
        result
    }
    #[cfg(not(unix))]
    {
        false
    }
}
