//! `cryptal init` — write a `.cryptal` context file in the current directory.

use crate::output::CliError;

/// Write `.cryptal` in the current working directory.
///
/// Refuses to overwrite an existing file unless `--force` is given.
pub async fn run(project: &str, env: &str, path: &str, force: bool) -> Result<(), CliError> {
    let cwd = std::env::current_dir()
        .map_err(|e| CliError::Other(anyhow::anyhow!("cannot determine cwd: {e}")))?;

    let dot_cryptal = cwd.join(".cryptal");

    if dot_cryptal.exists() && !force {
        return Err(CliError::Usage(
            "refusing to overwrite .cryptal (use --force)".into(),
        ));
    }

    let contents = format!(
        "project = \"{}\"\nenv = \"{}\"\npath = \"{}\"\n",
        project, env, path
    );

    std::fs::write(&dot_cryptal, &contents)
        .map_err(|e| CliError::Other(anyhow::anyhow!("writing .cryptal: {e}")))?;

    println!("{}", dot_cryptal.display());
    Ok(())
}
