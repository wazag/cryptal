use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Project {
    pub id: String,
    pub slug: String,
    pub name: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Environment {
    pub id: String,
    pub project_id: String,
    pub slug: String,
    pub name: String,
    pub position: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Folder {
    pub id: String,
    pub environment_id: String,
    pub parent_id: Option<String>,
    pub name: String,
    pub path: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Secret {
    pub id: String,
    pub folder_id: String,
    pub path: String,
    pub name: String,
    pub current_version: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretWithValue {
    pub id: String,
    pub folder_id: String,
    pub path: String,
    pub name: String,
    pub value: String,
    pub current_version: i64,
    pub created_at: i64,
    pub updated_at: i64,
    #[serde(default)]
    pub tags: Vec<Tag>,
    #[serde(default)]
    pub imported_from: Option<ImportSource>,
}

impl fmt::Debug for SecretWithValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretWithValue")
            .field("id", &self.id)
            .field("folder_id", &self.folder_id)
            .field("path", &self.path)
            .field("name", &self.name)
            .field(
                "value",
                &format_args!("<{} bytes redacted>", self.value.len()),
            )
            .field("current_version", &self.current_version)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .field("tags", &self.tags)
            .field("imported_from", &self.imported_from)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretVersionMeta {
    pub id: String,
    pub version: i64,
    pub created_at: i64,
    pub comment: Option<String>,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretVersionWithValue {
    pub id: String,
    pub version: i64,
    pub value: String,
    pub comment: Option<String>,
    pub created_at: i64,
}

impl fmt::Debug for SecretVersionWithValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretVersionWithValue")
            .field("id", &self.id)
            .field("version", &self.version)
            .field(
                "value",
                &format_args!("<{} bytes redacted>", self.value.len()),
            )
            .field("comment", &self.comment)
            .field("created_at", &self.created_at)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Tag {
    pub id: String,
    pub project_id: String,
    pub slug: String,
    pub color: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImportSource {
    pub env: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FolderImport {
    pub id: String,
    pub folder_id: String,
    pub source_env_id: String,
    pub source_env_slug: String,
    pub source_path: String,
    pub source_recursive: bool,
    pub position: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IdentityKind {
    pub slug: String,
    pub description: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Identity {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccessTokenMeta {
    pub id: String,
    pub identity_id: String,
    pub scope: Vec<String>,
    pub expires_at: Option<i64>,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

/// `AccessTokenMint` carries the only-shown-once plaintext alongside the
/// stored meta. Manual `Debug` impl redacts the plaintext so it cannot
/// accidentally land in tracing or panic output.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccessTokenMint {
    pub token: String,
    pub meta: AccessTokenMeta,
}

impl fmt::Debug for AccessTokenMint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessTokenMint")
            .field("token", &"<redacted>")
            .field("meta", &self.meta)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Capability {
    pub domain: String,
    pub resource: String,
    pub action: String,
}

impl Capability {
    /// Parse `<domain>:<resource>:<action>`. Each segment is `[a-z0-9_*-]+`,
    /// length 1..=64. Wildcards (`*`) are allowed in any segment.
    pub fn parse(s: &str) -> crate::Result<Self> {
        let parts: Vec<&str> = s.split(':').collect();
        if parts.len() != 3 {
            return Err(crate::CoreError::Invalid(format!(
                "capability must have 3 segments separated by ':': {s}"
            )));
        }
        for seg in &parts {
            if seg.is_empty() || seg.len() > 64 {
                return Err(crate::CoreError::Invalid(format!(
                    "capability segment must be 1..=64 chars: {s}"
                )));
            }
            if !seg.chars().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_' || c == '*'
            }) {
                return Err(crate::CoreError::Invalid(format!(
                    "capability segment must match [a-z0-9_*-]: {s}"
                )));
            }
        }
        Ok(Self {
            domain: parts[0].into(),
            resource: parts[1].into(),
            action: parts[2].into(),
        })
    }

    pub fn as_string(&self) -> String {
        format!("{}:{}:{}", self.domain, self.resource, self.action)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Action {
    Read,
    Write,
    Delete,
    Admin,
}

impl Action {
    pub fn as_str(&self) -> &'static str {
        match self {
            Action::Read => "read",
            Action::Write => "write",
            Action::Delete => "delete",
            Action::Admin => "admin",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthOutcome {
    Missing,
    Malformed,
    Invalid,
    Forbidden,
    Success,
}

impl AuthOutcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            AuthOutcome::Missing => "missing",
            AuthOutcome::Malformed => "malformed",
            AuthOutcome::Invalid => "invalid",
            AuthOutcome::Forbidden => "forbidden",
            AuthOutcome::Success => "success",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEvent {
    pub id: String,
    pub ts: i64,
    pub actor_id: Option<String>,
    pub action: String,
    pub project_id: Option<String>,
    pub environment_id: Option<String>,
    pub resource_path: Option<String>,
    pub metadata_json: Option<String>,
}

/// A single role assignment: an identity holds a role, either instance-wide
/// (`project_id` is `None`) or for a specific project.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoleAssignment {
    pub id: String,
    pub identity_id: String,
    pub project_id: Option<String>,
    pub role: String,
    pub created_at: i64,
}

#[cfg(test)]
mod identity_types_tests {
    use super::*;

    #[test]
    fn access_token_mint_debug_redacts_plaintext() {
        let mint = AccessTokenMint {
            token: "cryp_super_secret_plaintext".into(),
            meta: AccessTokenMeta {
                id: "01H".into(),
                identity_id: "01I".into(),
                scope: vec!["project:*:read".into()],
                expires_at: None,
                created_at: 0,
                last_used_at: None,
            },
        };
        let dbg = format!("{mint:?}");
        assert!(
            !dbg.contains("cryp_super_secret_plaintext"),
            "Debug leaked: {dbg}"
        );
        assert!(dbg.contains("redacted"), "Debug missing marker: {dbg}");
    }

    #[test]
    fn capability_parses_three_segments() {
        let c = Capability::parse("project:myapp:read").unwrap();
        assert_eq!(c.domain, "project");
        assert_eq!(c.resource, "myapp");
        assert_eq!(c.action, "read");
    }

    #[test]
    fn capability_allows_wildcards() {
        let c = Capability::parse("project:*:read").unwrap();
        assert_eq!(c.resource, "*");
    }

    #[test]
    fn capability_rejects_bad_shape() {
        assert!(Capability::parse("nope").is_err());
        assert!(Capability::parse("a:b:c:d").is_err());
        assert!(Capability::parse("PROJECT:x:read").is_err());
        assert!(Capability::parse(":x:read").is_err());
        assert!(Capability::parse("project::read").is_err());
        assert!(Capability::parse("project:x:").is_err());
    }
}

#[cfg(test)]
mod redaction_tests {
    use super::*;

    #[test]
    fn secret_with_value_debug_redacts_value() {
        let s = SecretWithValue {
            id: "sid".into(),
            folder_id: "fid".into(),
            path: "/db".into(),
            name: "host".into(),
            value: "supersecret".into(),
            current_version: 1,
            created_at: 0,
            updated_at: 0,
            tags: Vec::new(),
            imported_from: None,
        };
        let dbg = format!("{s:?}");
        assert!(!dbg.contains("supersecret"), "Debug leaked value: {dbg}");
        assert!(
            dbg.contains("redacted"),
            "Debug missing redaction marker: {dbg}"
        );
        assert!(dbg.contains("11"), "Debug missing byte count: {dbg}");
    }

    #[test]
    fn secret_version_with_value_debug_redacts_value() {
        let v = SecretVersionWithValue {
            id: "svid".into(),
            version: 5,
            value: "supersecret".into(),
            comment: Some("rotation".into()),
            created_at: 0,
        };
        let dbg = format!("{v:?}");
        assert!(!dbg.contains("supersecret"), "Debug leaked value: {dbg}");
        assert!(
            dbg.contains("redacted"),
            "Debug missing redaction marker: {dbg}"
        );
        assert!(dbg.contains("11"), "Debug missing byte count: {dbg}");
    }
}

#[cfg(test)]
mod action_tests {
    use super::*;

    #[test]
    fn action_as_str_is_lowercase() {
        assert_eq!(Action::Read.as_str(), "read");
        assert_eq!(Action::Write.as_str(), "write");
        assert_eq!(Action::Delete.as_str(), "delete");
        assert_eq!(Action::Admin.as_str(), "admin");
    }

    #[test]
    fn auth_outcome_as_str_is_lowercase() {
        assert_eq!(AuthOutcome::Missing.as_str(), "missing");
        assert_eq!(AuthOutcome::Malformed.as_str(), "malformed");
        assert_eq!(AuthOutcome::Invalid.as_str(), "invalid");
        assert_eq!(AuthOutcome::Forbidden.as_str(), "forbidden");
        assert_eq!(AuthOutcome::Success.as_str(), "success");
    }
}
