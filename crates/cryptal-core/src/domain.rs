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
