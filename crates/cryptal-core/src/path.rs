use crate::CoreError;

const MAX_SEGMENTS: usize = 16;
const MAX_LEN: usize = 256;
const MAX_NAME_LEN: usize = 64;

/// Owned, normalized, absolute folder path.
/// Invariants: starts with '/', no trailing '/' (except root), no '..',
/// no '.', no '//', segments match [a-z0-9_-]+, length 1..=MAX_NAME_LEN,
/// at most MAX_SEGMENTS segments, total length ≤ MAX_LEN chars.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FolderPath(String);

impl FolderPath {
    pub fn root() -> Self {
        Self("/".into())
    }

    pub fn parse(input: &str) -> crate::Result<Self> {
        let trimmed = input.trim();
        if trimmed.is_empty() || trimmed == "/" {
            return Ok(Self::root());
        }
        if !trimmed.starts_with('/') {
            return Err(CoreError::Invalid(format!(
                "path must start with '/': {input:?}"
            )));
        }
        if trimmed.len() > MAX_LEN {
            return Err(CoreError::Invalid(format!("path > {MAX_LEN} chars")));
        }
        if trimmed.contains("//") {
            return Err(CoreError::Invalid("path contains '//'".into()));
        }
        if trimmed.ends_with('/') {
            return Err(CoreError::Invalid("path has trailing '/'".into()));
        }
        let segments: Vec<&str> = trimmed[1..].split('/').collect();
        if segments.len() > MAX_SEGMENTS {
            return Err(CoreError::Invalid(format!(
                "path > {MAX_SEGMENTS} segments"
            )));
        }
        for seg in &segments {
            validate_segment(seg)?;
        }
        Ok(Self(trimmed.to_string()))
    }

    pub fn segments(&self) -> impl Iterator<Item = &str> {
        let s = if self.0 == "/" { "" } else { &self.0[1..] };
        s.split('/').filter(|seg| !seg.is_empty())
    }

    pub fn is_root(&self) -> bool {
        self.0 == "/"
    }

    pub fn parent(&self) -> Option<FolderPath> {
        if self.is_root() {
            return None;
        }
        let last_slash = self.0.rfind('/').expect("non-root path has slashes");
        if last_slash == 0 {
            Some(Self::root())
        } else {
            Some(Self(self.0[..last_slash].to_string()))
        }
    }

    pub fn join(&self, name: &str) -> crate::Result<Self> {
        validate_segment(name)?;
        let joined = if self.is_root() {
            format!("/{name}")
        } else {
            format!("{}/{}", self.0, name)
        };
        Self::parse(&joined)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn validate_segment(seg: &str) -> crate::Result<()> {
    if seg.is_empty() || seg.len() > MAX_NAME_LEN {
        return Err(CoreError::Invalid(format!(
            "segment must be 1..={MAX_NAME_LEN} chars: {seg:?}"
        )));
    }
    if seg == "." || seg == ".." {
        return Err(CoreError::Invalid(format!("segment forbidden: {seg:?}")));
    }
    if !seg
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
    {
        return Err(CoreError::Invalid(format!(
            "segment must match [a-z0-9_-]+: {seg:?}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_round_trips() {
        let r = FolderPath::root();
        assert!(r.is_root());
        assert_eq!(r.as_str(), "/");
        assert_eq!(r.segments().count(), 0);
        assert!(r.parent().is_none());
    }

    #[test]
    fn parse_normalizes_empty_and_slash_to_root() {
        assert!(FolderPath::parse("").unwrap().is_root());
        assert!(FolderPath::parse("/").unwrap().is_root());
        assert!(FolderPath::parse("  ").unwrap().is_root());
    }

    #[test]
    fn parse_rejects_relative_and_dotted() {
        assert!(FolderPath::parse("db").is_err());
        assert!(FolderPath::parse("/.").is_err());
        assert!(FolderPath::parse("/..").is_err());
        assert!(FolderPath::parse("/a/../b").is_err());
        assert!(FolderPath::parse("/a//b").is_err());
        assert!(FolderPath::parse("/a/").is_err());
        assert!(FolderPath::parse("/A").is_err());
        assert!(FolderPath::parse("/a b").is_err());
    }

    #[test]
    fn parse_caps_size() {
        let too_deep = format!("/{}", "a/".repeat(17).trim_end_matches('/'));
        assert!(FolderPath::parse(&too_deep).is_err());
        let too_long = "/".to_string() + &"a".repeat(300);
        assert!(FolderPath::parse(&too_long).is_err());
        let too_long_name = format!("/{}", "a".repeat(65));
        assert!(FolderPath::parse(&too_long_name).is_err());
    }

    #[test]
    fn parent_walks_up() {
        let p = FolderPath::parse("/db/postgres/prod").unwrap();
        assert_eq!(p.parent().unwrap().as_str(), "/db/postgres");
        assert_eq!(p.parent().unwrap().parent().unwrap().as_str(), "/db");
        assert_eq!(
            p.parent()
                .unwrap()
                .parent()
                .unwrap()
                .parent()
                .unwrap()
                .as_str(),
            "/"
        );
    }

    #[test]
    fn join_validates_name() {
        let r = FolderPath::root();
        assert_eq!(r.join("db").unwrap().as_str(), "/db");
        assert_eq!(
            FolderPath::parse("/a").unwrap().join("b").unwrap().as_str(),
            "/a/b"
        );
        assert!(r.join("..").is_err());
        assert!(r.join("a/b").is_err());
        assert!(r.join("").is_err());
    }

    #[test]
    fn segments_iterates() {
        let p = FolderPath::parse("/db/postgres/prod").unwrap();
        let segs: Vec<&str> = p.segments().collect();
        assert_eq!(segs, vec!["db", "postgres", "prod"]);
    }
}
