use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("not found: {0}")]
    NotFound(String),
    #[error("already exists: {0}")]
    AlreadyExists(String),
    #[error("invalid input: {0}")]
    Invalid(String),
    #[error("crypto failure: {0}")]
    Crypto(String),
    #[error("storage failure: {0}")]
    Storage(#[from] rusqlite::Error),
    #[error("migration failure: {0}")]
    Migration(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, CoreError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn not_found_formats() {
        let e = CoreError::NotFound("project:myapp".into());
        assert_eq!(e.to_string(), "not found: project:myapp");
    }
}
