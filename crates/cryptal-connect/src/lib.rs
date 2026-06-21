//! `cryptal-connect` — shared connection, config, and context resolution.
//!
//! Extracted from `cryptal-cli` so that other front-ends (TUI, etc.) can
//! resolve targets and build clients without pulling in the full CLI crate.

pub mod config;
pub mod connect;
pub mod context;

pub use config::{CliConfig, RemoteConfig, TrustConfig, config_path, load, save};
pub use connect::{Target, build_client, default_socket_path, ensure_local_daemon, resolve_target};
pub use context::{
    Context, ContextSources, DotCryptal, Source, find_dot_cryptal, resolve, resolve_project,
};

// ---------------------------------------------------------------------------
// ConnectError
// ---------------------------------------------------------------------------

/// Errors produced by connection, config, and context resolution.
#[derive(Debug, thiserror::Error)]
pub enum ConnectError {
    /// Bad flags, arguments, or configuration supplied by the user.
    #[error("{0}")]
    Usage(String),
    /// Connection or authentication failure.
    #[error("{0}")]
    Connection(String),
    /// Any other error (I/O, parse, …).
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

impl From<cryptal_client::ClientError> for ConnectError {
    fn from(e: cryptal_client::ClientError) -> Self {
        use cryptal_client::ClientError;
        match e {
            ClientError::Tls(msg) => Self::Connection(format!("TLS error: {msg}")),
            ClientError::Config(msg) => Self::Connection(format!("configuration error: {msg}")),
            ClientError::Io(e) => Self::Connection(format!("I/O error: {e}")),
            ClientError::Http(e) => Self::Connection(format!("HTTP error: {e}")),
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
            ClientError::Serde(e) => Self::Other(anyhow::anyhow!("deserialisation error: {e}")),
        }
    }
}
