//! `cryptal login` / `cryptal logout`.

use cryptal_connect::{
    config::{self, CliConfig, RemoteConfig, TrustConfig},
    connect::{Target, build_client},
};

use crate::output::CliError;
use std::path::PathBuf;

/// Authenticate to a remote daemon and save credentials to `cli.toml`.
///
/// Exactly one trust flag must be provided.  The token is validated by calling
/// `list_projects()` — an authenticated, lightweight API call.  On success the
/// config is saved (mode 0600).
pub async fn login(
    url: &str,
    token: &str,
    trust_cert: Option<&str>,
    trust_fingerprint: Option<&str>,
    trust_system: bool,
    quiet: bool,
) -> Result<(), CliError> {
    // Validate: exactly one trust option.
    let trust_count =
        trust_cert.is_some() as u8 + trust_fingerprint.is_some() as u8 + trust_system as u8;
    let trust = match trust_count {
        0 => {
            return Err(CliError::Usage(
                "specify exactly one of --trust-cert, --trust-fingerprint, or --trust-system"
                    .into(),
            ));
        }
        1 => {
            if let Some(p) = trust_cert {
                TrustConfig::Cert(PathBuf::from(p))
            } else if let Some(fp) = trust_fingerprint {
                TrustConfig::Fingerprint(fp.to_string())
            } else {
                TrustConfig::System
            }
        }
        _ => {
            return Err(CliError::Usage(
                "specify exactly one of --trust-cert, --trust-fingerprint, or --trust-system"
                    .into(),
            ));
        }
    };

    // Build a TCP target directly from the provided credentials.
    let target = Target::Tcp {
        url: url.to_string(),
        token: token.to_string(),
        trust: trust.clone(),
    };

    // Validate the token by calling a cheap authed method.
    let client = build_client(&target).await?;
    client
        .list_projects()
        .await
        .map_err(|e| CliError::Connection(format!("login validation failed: {e}")))?;

    // Persist.
    let cfg = CliConfig {
        remote: Some(RemoteConfig {
            url: url.to_string(),
            token: token.to_string(),
            trust,
        }),
    };
    config::save(&cfg)?;

    if !quiet {
        println!("logged in to {url}");
    }
    Ok(())
}

/// Remove saved remote credentials from `cli.toml`.
///
/// Idempotent — no error if already logged out.
pub async fn logout(quiet: bool) -> Result<(), CliError> {
    let mut cfg = config::load()?;
    cfg.remote = None;
    config::save(&cfg)?;
    if !quiet {
        println!("logged out");
    }
    Ok(())
}
