//! `cryptal login` / `cryptal logout` — stubs (Task 6).

use crate::output::CliError;

pub async fn login(
    _url: &str,
    _token: &str,
    _trust_cert: Option<&str>,
    _trust_fingerprint: Option<&str>,
    _trust_system: bool,
) -> Result<(), CliError> {
    Err(CliError::Other(anyhow::anyhow!("not yet implemented")))
}

pub async fn logout() -> Result<(), CliError> {
    Err(CliError::Other(anyhow::anyhow!("not yet implemented")))
}
