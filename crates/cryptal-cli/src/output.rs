//! Error types, exit codes, and output rendering (human tables + JSON).
// Output helpers are consumed by command handlers added in later tasks; suppress
// dead-code lint until the full command surface lands.

use cryptal_client::ClientError;
use serde::Serialize;
use thiserror::Error;

/// CLI-level errors, each with a distinct exit code.
#[derive(Debug, Error)]
pub enum CliError {
    /// Bad flags, arguments, or configuration supplied by the user (exit 2).
    #[error("{0}")]
    Usage(String),
    /// Connection or authentication failure (exit 3).
    #[error("{0}")]
    Connection(String),
    /// Resource not found (exit 4).
    #[error("{0}")]
    NotFound(String),
    /// Conflict — e.g. duplicate env-var name on `--recursive` (exit 5).
    /// Used by `run` and `export` (added in later tasks).
    #[allow(dead_code)]
    #[error("{0}")]
    Conflict(String),
    /// Any other error (exit 1).
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

impl CliError {
    /// Canonical exit code for this error variant.
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Usage(_) => 2,
            Self::Connection(_) => 3,
            Self::NotFound(_) => 4,
            Self::Conflict(_) => 5,
            Self::Other(_) => 1,
        }
    }
}

impl From<ClientError> for CliError {
    fn from(e: ClientError) -> Self {
        match e {
            ClientError::Api {
                status: 404,
                title,
                detail,
            } => {
                let msg = match detail {
                    Some(d) => format!("{title}: {d}"),
                    None => title,
                };
                Self::NotFound(msg)
            }
            ClientError::Api {
                status: 401 | 403,
                title,
                detail,
            } => {
                let msg = match detail {
                    Some(d) => format!("{title}: {d}"),
                    None => title,
                };
                Self::Connection(msg)
            }
            ClientError::Api {
                status,
                title,
                detail,
            } => {
                let msg = match detail {
                    Some(d) => format!("API error {status} — {title}: {d}"),
                    None => format!("API error {status} — {title}"),
                };
                Self::Other(anyhow::anyhow!("{msg}"))
            }
            ClientError::Tls(msg) => Self::Connection(format!("TLS error: {msg}")),
            ClientError::Config(msg) => Self::Connection(format!("configuration error: {msg}")),
            ClientError::Io(e) => Self::Connection(format!("I/O error: {e}")),
            ClientError::Http(e) => Self::Connection(format!("HTTP error: {e}")),
            ClientError::Serde(e) => Self::Other(anyhow::anyhow!("deserialisation error: {e}")),
        }
    }
}

/// Print a plain-text aligned table to stdout.
///
/// Each column is sized to the maximum width of its header and row values.
/// If `headers` is empty, only the rows are printed (no separator).
pub fn print_table(headers: &[&str], rows: &[Vec<String>]) {
    if headers.is_empty() && rows.is_empty() {
        return;
    }

    // Compute column widths.
    let ncols = headers
        .len()
        .max(rows.iter().map(|r| r.len()).max().unwrap_or(0));
    let mut widths: Vec<usize> = headers.iter().map(|h| h.len()).collect();
    widths.resize(ncols, 0);
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if i < widths.len() {
                widths[i] = widths[i].max(cell.len());
            }
        }
    }

    // Print header row + separator only when headers are provided.
    if !headers.is_empty() {
        let header_line: Vec<String> = headers
            .iter()
            .enumerate()
            .map(|(i, h)| format!("{:width$}", h, width = widths[i]))
            .collect();
        println!("{}", header_line.join("  "));

        let sep: Vec<String> = widths.iter().map(|w| "-".repeat(*w)).collect();
        println!("{}", sep.join("  "));
    }

    for row in rows {
        let cells: Vec<String> = (0..ncols)
            .map(|i| {
                let cell = row.get(i).map(|s| s.as_str()).unwrap_or("");
                format!("{:width$}", cell, width = widths[i])
            })
            .collect();
        // Trim trailing whitespace from the last cell.
        let mut line = cells.join("  ");
        let trimmed = line.trim_end().to_string();
        line = trimmed;
        println!("{line}");
    }
}

/// Serialize `value` as pretty JSON and print it to stdout.
pub fn print_json<T: Serialize>(value: &T) -> Result<(), CliError> {
    let s = serde_json::to_string_pretty(value)
        .map_err(|e| anyhow::anyhow!("JSON serialisation failed: {e}"))?;
    println!("{s}");
    Ok(())
}

/// Print a raw secret value (no trailing newline beyond what `println!` adds).
///
/// This is the correct output for `secrets get` so that
/// `X=$(cryptal secrets get X)` captures exactly the value.
/// Used by the `secrets get` command (added in a later task).
#[allow(dead_code)]
pub fn println_value(value: &str) {
    println!("{value}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use cryptal_client::ClientError;

    #[test]
    fn client_error_404_maps_to_not_found() {
        let e = ClientError::Api {
            status: 404,
            title: "Not Found".into(),
            detail: Some("secret missing".into()),
        };
        let ce = CliError::from(e);
        assert!(matches!(ce, CliError::NotFound(_)));
        assert_eq!(ce.exit_code(), 4);
    }

    #[test]
    fn client_error_401_maps_to_connection() {
        let e = ClientError::Api {
            status: 401,
            title: "Unauthorized".into(),
            detail: None,
        };
        let ce = CliError::from(e);
        assert!(matches!(ce, CliError::Connection(_)));
        assert_eq!(ce.exit_code(), 3);
    }

    #[test]
    fn client_error_403_maps_to_connection() {
        let e = ClientError::Api {
            status: 403,
            title: "Forbidden".into(),
            detail: None,
        };
        let ce = CliError::from(e);
        assert!(matches!(ce, CliError::Connection(_)));
        assert_eq!(ce.exit_code(), 3);
    }

    #[test]
    fn client_error_500_maps_to_other() {
        let e = ClientError::Api {
            status: 500,
            title: "Internal Server Error".into(),
            detail: None,
        };
        let ce = CliError::from(e);
        assert!(matches!(ce, CliError::Other(_)));
        assert_eq!(ce.exit_code(), 1);
    }

    #[test]
    fn client_error_tls_maps_to_connection() {
        let e = ClientError::Tls("bad cert".into());
        let ce = CliError::from(e);
        assert!(matches!(ce, CliError::Connection(_)));
        assert_eq!(ce.exit_code(), 3);
    }

    #[test]
    fn client_error_io_maps_to_connection() {
        let e = ClientError::Io(std::io::Error::other("broken pipe"));
        let ce = CliError::from(e);
        assert!(matches!(ce, CliError::Connection(_)));
        assert_eq!(ce.exit_code(), 3);
    }

    #[test]
    fn exit_codes_are_correct() {
        assert_eq!(CliError::Usage("x".into()).exit_code(), 2);
        assert_eq!(CliError::Connection("x".into()).exit_code(), 3);
        assert_eq!(CliError::NotFound("x".into()).exit_code(), 4);
        assert_eq!(CliError::Conflict("x".into()).exit_code(), 5);
        assert_eq!(CliError::Other(anyhow::anyhow!("x")).exit_code(), 1);
    }
}
