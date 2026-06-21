//! Project / environment / path context resolution.
//!
//! Precedence (per field): flag > env > `.cryptal` file > default.
//! Missing `project` or `env` (after all sources are exhausted) is a hard
//! error — the user must pass `--project`/`--env` or run `cryptal init`.

use anyhow::Context as _;
use serde::Deserialize;
use std::path::{Path, PathBuf};

use crate::ConnectError;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// Parsed contents of a `.cryptal` file.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct DotCryptal {
    pub project: Option<String>,
    pub env: Option<String>,
    pub path: Option<String>,
}

/// The fully-resolved context used by every command.
#[derive(Debug, Clone)]
pub struct Context {
    pub project: String,
    pub env: String,
    /// Secret path within the project/env (default `/`).
    pub path: String,
}

/// Where a context field's value came from (for `status` diagnostics).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Flag,
    Env,
    DotFile,
    Default,
}

impl std::fmt::Display for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Flag => write!(f, "flag"),
            Self::Env => write!(f, "env"),
            Self::DotFile => write!(f, ".cryptal"),
            Self::Default => write!(f, "default"),
        }
    }
}

// ---------------------------------------------------------------------------
// .cryptal walk
// ---------------------------------------------------------------------------

/// Walk upward from `start` until the filesystem root, looking for `.cryptal`.
/// Returns the first one found (path + parsed contents).
pub fn find_dot_cryptal(start: &Path) -> Option<(PathBuf, DotCryptal)> {
    let mut current = start.to_path_buf();
    loop {
        let candidate = current.join(".cryptal");
        if candidate.exists()
            && let Ok(dc) = std::fs::read_to_string(&candidate)
                .context("reading .cryptal")
                .and_then(|s| toml::from_str::<DotCryptal>(&s).context("parsing .cryptal"))
        {
            return Some((candidate, dc));
        }
        // Malformed .cryptal files are silently skipped; keep walking.
        match current.parent() {
            Some(p) if p != current => current = p.to_path_buf(),
            _ => return None,
        }
    }
}

// ---------------------------------------------------------------------------
// Resolution
// ---------------------------------------------------------------------------

/// Per-field name + resolution source, returned alongside the `Context`.
pub type ContextSources = [(&'static str, Source); 3];

/// Resolve project/env/path from all available sources.
///
/// # Parameters
///
/// - `flag_project`, `flag_env`, `flag_path`: values from CLI flags
///   (`--project`, `--env`, `--path`).  Pass `None` when the flag was not
///   provided.
/// - `env_lookup`: closure that returns `Option<String>` for a given env-var
///   name.  Tests inject a closure that reads a local map; production code
///   passes `|k| std::env::var(k).ok()`.
/// - `cwd`: the directory from which to start the `.cryptal` upward walk.
///
/// # Returns
///
/// The resolved `Context` plus the per-field source (Flag/Env/DotFile/Default).
pub fn resolve(
    flag_project: Option<&str>,
    flag_env: Option<&str>,
    flag_path: Option<&str>,
    env_lookup: impl Fn(&str) -> Option<String>,
    cwd: &Path,
) -> Result<(Context, ContextSources), ConnectError> {
    let dot = find_dot_cryptal(cwd).map(|(_, dc)| dc).unwrap_or_default();

    // Bind owned values so the &str borrows live long enough to be returned
    // from `pick` alongside the source tag.
    let env_project = env_lookup("CRYPTAL_PROJECT");
    let env_env = env_lookup("CRYPTAL_ENV");
    let env_path = env_lookup("CRYPTAL_PATH");

    let (project, project_src) = pick(
        flag_project,
        env_project.as_deref(),
        dot.project.as_deref(),
        None, // no default for project
    );
    let (env, env_src) = pick(
        flag_env,
        env_env.as_deref(),
        dot.env.as_deref(),
        None, // no default for env
    );
    let (path, path_src) = pick(
        flag_path,
        env_path.as_deref(),
        dot.path.as_deref(),
        Some("/"), // default path
    );

    let project = project.ok_or_else(|| {
        ConnectError::Usage("no project context — pass --project/-p or run `cryptal init`".into())
    })?;
    let env = env.ok_or_else(|| {
        ConnectError::Usage("no env context — pass --env/-e or run `cryptal init`".into())
    })?;
    let path = path.unwrap_or("/"); // guaranteed by default but keep safe

    Ok((
        Context {
            project: project.to_string(),
            env: env.to_string(),
            path: path.to_string(),
        },
        [
            ("project", project_src),
            ("env", env_src),
            ("path", path_src),
        ],
    ))
}

/// Resolve just the project slug from flags, env var, or `.cryptal`.
///
/// Does not require an environment to be set — use this for commands that
/// operate on a project but don't need a specific environment (e.g. `environments list`).
pub fn resolve_project(
    flag_project: Option<&str>,
    env_lookup: impl Fn(&str) -> Option<String>,
    cwd: &Path,
) -> Result<String, ConnectError> {
    let dot = find_dot_cryptal(cwd).map(|(_, dc)| dc).unwrap_or_default();
    let env_project = env_lookup("CRYPTAL_PROJECT");
    let (project, _) = pick(
        flag_project,
        env_project.as_deref(),
        dot.project.as_deref(),
        None,
    );
    project
        .ok_or_else(|| {
            ConnectError::Usage(
                "no project context — pass --project/-p or run `cryptal init`".into(),
            )
        })
        .map(|s| s.to_string())
}

/// Pick the highest-precedence non-None value (flag > env > dotfile > default)
/// and report the source.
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
    if let Some(v) = default {
        return (Some(v), Source::Default);
    }
    (None, Source::Default)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use tempfile::tempdir;

    fn no_env(_: &str) -> Option<String> {
        None
    }

    fn env_map<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        let map: HashMap<&str, &str> = pairs.iter().copied().collect();
        move |k: &str| map.get(k).map(|v| v.to_string())
    }

    #[test]
    fn flag_beats_env_beats_dotfile() {
        let dir = tempdir().unwrap();
        // Write a .cryptal file in the temp dir.
        std::fs::write(
            dir.path().join(".cryptal"),
            "project = \"dot_proj\"\nenv = \"dot_env\"\npath = \"/dot\"\n",
        )
        .unwrap();

        let env_fn = env_map(&[
            ("CRYPTAL_PROJECT", "env_proj"),
            ("CRYPTAL_ENV", "env_env"),
            ("CRYPTAL_PATH", "/env"),
        ]);
        // Flags override everything.
        let (ctx, srcs) = resolve(
            Some("flag_proj"),
            Some("flag_env"),
            Some("/flag"),
            env_fn,
            dir.path(),
        )
        .unwrap();
        assert_eq!(ctx.project, "flag_proj");
        assert_eq!(ctx.env, "flag_env");
        assert_eq!(ctx.path, "/flag");
        assert_eq!(srcs[0].1, Source::Flag); // project
        assert_eq!(srcs[1].1, Source::Flag); // env
        assert_eq!(srcs[2].1, Source::Flag); // path
    }

    #[test]
    fn env_beats_dotfile() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join(".cryptal"),
            "project = \"dot_proj\"\nenv = \"dot_env\"\n",
        )
        .unwrap();

        let env_fn = env_map(&[("CRYPTAL_PROJECT", "env_proj"), ("CRYPTAL_ENV", "env_env")]);
        let (ctx, srcs) = resolve(None, None, None, env_fn, dir.path()).unwrap();
        assert_eq!(ctx.project, "env_proj");
        assert_eq!(ctx.env, "env_env");
        assert_eq!(srcs[0].1, Source::Env);
        assert_eq!(srcs[1].1, Source::Env);
    }

    #[test]
    fn dotfile_used_when_no_flag_or_env() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join(".cryptal"),
            "project = \"dot_proj\"\nenv = \"dot_env\"\npath = \"/dot\"\n",
        )
        .unwrap();
        let (ctx, srcs) = resolve(None, None, None, no_env, dir.path()).unwrap();
        assert_eq!(ctx.project, "dot_proj");
        assert_eq!(ctx.env, "dot_env");
        assert_eq!(ctx.path, "/dot");
        assert_eq!(srcs[0].1, Source::DotFile);
        assert_eq!(srcs[1].1, Source::DotFile);
        assert_eq!(srcs[2].1, Source::DotFile);
    }

    #[test]
    fn path_defaults_to_slash() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join(".cryptal"),
            "project = \"p\"\nenv = \"e\"\n", // no path field
        )
        .unwrap();
        let (ctx, srcs) = resolve(None, None, None, no_env, dir.path()).unwrap();
        assert_eq!(ctx.path, "/");
        assert_eq!(srcs[2].1, Source::Default);
    }

    #[test]
    fn missing_project_errors() {
        let dir = tempdir().unwrap();
        // Only env present, no project.
        std::fs::write(dir.path().join(".cryptal"), "env = \"e\"\n").unwrap();
        let err = resolve(None, None, None, no_env, dir.path()).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("no project context"),
            "unexpected error: {msg}"
        );
    }

    #[test]
    fn missing_env_errors() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join(".cryptal"), "project = \"p\"\n").unwrap();
        let err = resolve(None, None, None, no_env, dir.path()).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("no env context"), "unexpected error: {msg}");
    }

    #[test]
    fn dotfile_found_in_parent_dir() {
        let dir = tempdir().unwrap();
        // Write .cryptal at root of tmpdir.
        std::fs::write(
            dir.path().join(".cryptal"),
            "project = \"parent_proj\"\nenv = \"parent_env\"\n",
        )
        .unwrap();
        // Create a subdir — start the walk from there.
        let subdir = dir.path().join("a").join("b");
        std::fs::create_dir_all(&subdir).unwrap();

        let (ctx, _) = resolve(None, None, None, no_env, &subdir).unwrap();
        assert_eq!(ctx.project, "parent_proj");
        assert_eq!(ctx.env, "parent_env");
    }
}
