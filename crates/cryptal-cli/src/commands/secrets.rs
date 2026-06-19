//! `cryptal secrets` subcommands — stubs (Task 8).

use crate::output::CliError;

pub async fn list(
    _project: &str,
    _env: &str,
    _path: &str,
    _recursive: bool,
    _reveal: bool,
    _tags: &[String],
    _imports: bool,
    _json: bool,
) -> Result<(), CliError> {
    Err(CliError::Other(anyhow::anyhow!("not yet implemented")))
}

pub async fn get(
    _project: &str,
    _env: &str,
    _path: &str,
    _name: &str,
    _imports: bool,
    _json: bool,
) -> Result<(), CliError> {
    Err(CliError::Other(anyhow::anyhow!("not yet implemented")))
}

pub async fn set(
    _project: &str,
    _env: &str,
    _path: &str,
    _name: &str,
    _value: Option<&str>,
    _stdin: bool,
    _comment: Option<&str>,
) -> Result<(), CliError> {
    Err(CliError::Other(anyhow::anyhow!("not yet implemented")))
}

pub async fn delete(
    _project: &str,
    _env: &str,
    _path: &str,
    _name: &str,
    _yes: bool,
) -> Result<(), CliError> {
    Err(CliError::Other(anyhow::anyhow!("not yet implemented")))
}
