//! `cryptal run` — stub (Task 9).

use crate::output::CliError;

pub async fn run(
    _project: &str,
    _env: &str,
    _path: &str,
    _recursive: bool,
    _imports: bool,
    _cmd: &[String],
) -> Result<(), CliError> {
    Err(CliError::Other(anyhow::anyhow!("not yet implemented")))
}
