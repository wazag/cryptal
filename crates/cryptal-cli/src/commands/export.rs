//! `cryptal export` — stub (Task 10).

use crate::output::CliError;

pub async fn run(
    _project: &str,
    _env: &str,
    _path: &str,
    _recursive: bool,
    _imports: bool,
    _format: &str,
) -> Result<(), CliError> {
    Err(CliError::Other(anyhow::anyhow!("not yet implemented")))
}
