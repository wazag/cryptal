//! `cryptal init` — stub (Task 7).

use crate::output::CliError;

pub async fn run(_project: &str, _env: &str, _path: &str, _force: bool) -> Result<(), CliError> {
    Err(CliError::Other(anyhow::anyhow!("not yet implemented")))
}
