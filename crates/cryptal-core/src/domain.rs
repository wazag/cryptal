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
            .finish()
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
        };
        let dbg = format!("{s:?}");
        assert!(!dbg.contains("supersecret"), "Debug leaked value: {dbg}");
        assert!(
            dbg.contains("redacted"),
            "Debug missing redaction marker: {dbg}"
        );
        assert!(dbg.contains("11"), "Debug missing byte count: {dbg}");
    }
}
