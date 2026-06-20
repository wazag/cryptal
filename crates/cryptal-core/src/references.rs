use crate::domain::SecretWithValue;
use crate::error::CoreError;
use crate::path::FolderPath;
use crate::storage::Storage;
use std::collections::HashSet;

pub struct Reference {
    pub env: Option<String>,
    pub path: Option<String>,
    pub name: String,
}

/// Parse the inner content of `${...}`.
///
/// Formats:
///   NAME                 → env=None, path=None, name=NAME
///   /a/b/NAME            → env=None, path=Some("/a/b"), name=NAME
///   /NAME                → env=None, path=Some("/"), name=NAME
///   prod:NAME            → env=Some("prod"), path=None, name=NAME
///   prod:/a/b/NAME       → env=Some("prod"), path=Some("/a/b"), name=NAME
pub fn parse_reference(spec: &str) -> Option<Reference> {
    if spec.is_empty() {
        return None;
    }

    // Split on first ':' to find optional env prefix
    let (env_part, locator) = if let Some(colon_pos) = spec.find(':') {
        let env = &spec[..colon_pos];
        let loc = &spec[colon_pos + 1..];
        (Some(env), loc)
    } else {
        (None, spec)
    };

    // Validate env
    let env = if let Some(e) = env_part {
        // Must match [a-z0-9-]+
        if e.is_empty()
            || !e
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            return None;
        }
        Some(e.to_string())
    } else {
        None
    };

    // Parse path and name from locator
    let (path, name) = if locator.starts_with('/') {
        // Split at last '/'
        let last_slash = locator.rfind('/')?;
        let name_part = &locator[last_slash + 1..];
        let path_part = if last_slash == 0 {
            "/"
        } else {
            &locator[..last_slash]
        };
        (Some(path_part.to_string()), name_part)
    } else {
        (None, locator)
    };

    // Validate name: must match ^[A-Za-z_][A-Za-z0-9_.-]*$
    if name.is_empty() {
        return None;
    }
    let mut name_chars = name.chars();
    let first = name_chars.next()?;
    if !first.is_ascii_alphabetic() && first != '_' {
        return None;
    }
    if !name_chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-') {
        return None;
    }

    // Validate path if Some
    if let Some(ref p) = path
        && FolderPath::parse(p).is_err()
    {
        return None;
    }

    Some(Reference {
        env,
        path,
        name: name.to_string(),
    })
}

impl Storage {
    pub fn expand_value(
        &self,
        project: &str,
        env: &str,
        folder: &FolderPath,
        raw: &str,
        visited: &mut HashSet<(String, String, String)>,
        depth: usize,
    ) -> crate::Result<String> {
        let bytes = raw.as_bytes();
        let len = bytes.len();
        let mut out = String::with_capacity(raw.len());
        let mut i = 0;

        while i < len {
            // Check for escape: $${
            if i + 2 < len && bytes[i] == b'$' && bytes[i + 1] == b'$' && bytes[i + 2] == b'{' {
                out.push_str("${");
                i += 3;
                continue;
            }

            // Check for reference: ${
            if i + 1 < len && bytes[i] == b'$' && bytes[i + 1] == b'{' {
                // Find closing }
                if let Some(close_pos) = raw[i + 2..].find('}') {
                    let spec = raw[i + 2..i + 2 + close_pos].trim();
                    let spec_original = spec;

                    if let Some(r) = parse_reference(spec_original) {
                        let tenv = r.env.unwrap_or_else(|| env.to_string());
                        let tpath = if let Some(p) = r.path {
                            FolderPath::parse(&p)?
                        } else {
                            folder.clone()
                        };
                        let tname = r.name;

                        let key = (tenv.clone(), tpath.as_str().to_string(), tname.clone());
                        if visited.contains(&key) {
                            return Err(CoreError::Invalid(format!(
                                "reference cycle at ${{{spec_original}}}"
                            )));
                        }
                        if depth >= 32 {
                            return Err(CoreError::Invalid("reference depth exceeded".into()));
                        }

                        visited.insert(key.clone());

                        let target = self
                            .get_secret(project, &tenv, &tpath, &tname, false, false)
                            .map_err(|e| match e {
                                CoreError::NotFound(_) => CoreError::Invalid(format!(
                                    "unresolved reference ${{{spec_original}}}"
                                )),
                                other => other,
                            })?;

                        let expanded = self.expand_value(
                            project,
                            &tenv,
                            &tpath,
                            &target.value,
                            visited,
                            depth + 1,
                        )?;

                        visited.remove(&key);

                        out.push_str(&expanded);
                        i += 2 + close_pos + 1; // skip ${ + spec + }
                        continue;
                    } else {
                        // Invalid spec → leave literal
                        out.push_str(&raw[i..i + 2 + close_pos + 1]);
                        i += 2 + close_pos + 1;
                        continue;
                    }
                } else {
                    // No closing } → emit ${ and continue
                    out.push_str("${");
                    i += 2;
                    continue;
                }
            }

            // Regular character
            let ch = raw[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }

        Ok(out)
    }

    pub fn get_secret_expanded(
        &self,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
        resolve: bool,
        viewer: Option<&str>,
    ) -> crate::Result<SecretWithValue> {
        let folder = FolderPath::parse(path)?;
        let base = if resolve {
            self.get_secret_resolved(project, env, &folder, name, viewer, false)?
                .0
        } else {
            self.get_secret(project, env, &folder, name, false, false)?
        };
        let mut visited = HashSet::new();
        visited.insert((
            env.to_string(),
            folder.as_str().to_string(),
            name.to_string(),
        ));
        let expanded = self.expand_value(project, env, &folder, &base.value, &mut visited, 0)?;
        Ok(SecretWithValue {
            value: expanded,
            ..base
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_name_only() {
        let r = parse_reference("NAME").unwrap();
        assert!(r.env.is_none());
        assert!(r.path.is_none());
        assert_eq!(r.name, "NAME");
    }

    #[test]
    fn parse_absolute_path() {
        let r = parse_reference("/a/b/NAME").unwrap();
        assert!(r.env.is_none());
        assert_eq!(r.path.as_deref(), Some("/a/b"));
        assert_eq!(r.name, "NAME");
    }

    #[test]
    fn parse_root_path() {
        let r = parse_reference("/NAME").unwrap();
        assert!(r.env.is_none());
        assert_eq!(r.path.as_deref(), Some("/"));
        assert_eq!(r.name, "NAME");
    }

    #[test]
    fn parse_env_name() {
        let r = parse_reference("prod:NAME").unwrap();
        assert_eq!(r.env.as_deref(), Some("prod"));
        assert!(r.path.is_none());
        assert_eq!(r.name, "NAME");
    }

    #[test]
    fn parse_env_absolute_path() {
        let r = parse_reference("prod:/a/b/NAME").unwrap();
        assert_eq!(r.env.as_deref(), Some("prod"));
        assert_eq!(r.path.as_deref(), Some("/a/b"));
        assert_eq!(r.name, "NAME");
    }

    #[test]
    fn parse_empty_returns_none() {
        assert!(parse_reference("").is_none());
    }

    #[test]
    fn parse_numeric_start_returns_none() {
        assert!(parse_reference("123").is_none());
    }

    #[test]
    fn parse_bad_env_with_space_returns_none() {
        assert!(parse_reference("BAD ENV:NAME").is_none());
    }

    #[test]
    fn parse_uppercase_in_path_returns_none() {
        // "/bad/PATH/NAME" → path="/bad/PATH" which has uppercase segment "PATH" → invalid FolderPath
        assert!(parse_reference("/bad/PATH/NAME").is_none());
    }
}
