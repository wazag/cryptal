//! `cryptal secrets` subcommands — get, set, list, delete.

use std::io::{self, Read};

use cryptal_proto::SecretWithValueDto;
use serde::Serialize;

use cryptal_connect::{
    config,
    connect::{build_client, resolve_target},
    context,
};

use crate::output::{self, CliError, print_json, print_table, println_value};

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
                output::fmt_timestamp(s.updated_at / 1000),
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
    resolve: bool,
    expand: bool,
    json: bool,
) -> Result<(), CliError> {
    let (client, ctx) = resolve_context_and_client(project, env, path).await?;

    let secret = if expand {
        client
            .get_secret_expanded(&ctx.project, &ctx.env, &ctx.path, name, resolve)
            .await
            .map_err(CliError::from)?
    } else if resolve && imports {
        client
            .get_secret_resolved_through_imports(&ctx.project, &ctx.env, &ctx.path, name)
            .await
            .map_err(CliError::from)?
    } else if resolve {
        client
            .get_secret_resolved(&ctx.project, &ctx.env, &ctx.path, name)
            .await
            .map_err(CliError::from)?
    } else {
        client
            .get_secret(
                &ctx.project,
                &ctx.env,
                &ctx.path,
                name,
                false, // include_tags
                imports,
            )
            .await
            .map_err(CliError::from)?
    };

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
        if !output::is_tty() {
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
