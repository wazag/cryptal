//! `cli.toml` load/save — stores the remote connection target (URL, token,
//! and exactly one trust mode). The file is always written mode 0600.
// Items here are consumed by `connect.rs` and command handlers added in later
// tasks; suppress dead-code lint until the full command surface lands.
#![allow(dead_code)]

use anyhow::Context as _;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

use crate::output::CliError;

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// How the CLI trusts the remote server's TLS certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustConfig {
    /// Pin a specific CA/server certificate file (PEM).
    Cert(PathBuf),
    /// Pin the server cert by its SHA-256 fingerprint (lowercase hex string).
    Fingerprint(String),
    /// Use the operating-system trust store.
    System,
}

/// A saved remote connection target (written by `login`, consumed by `connect`).
#[derive(Debug, Clone)]
pub struct RemoteConfig {
    pub url: String,
    pub token: String,
    pub trust: TrustConfig,
}

/// Top-level in-memory representation of `cli.toml`.
#[derive(Debug, Clone, Default)]
pub struct CliConfig {
    pub remote: Option<RemoteConfig>,
}

// ---------------------------------------------------------------------------
// Serde shims — we use explicit flat structs so TOML is readable / stable.
// ---------------------------------------------------------------------------

/// Wire format for `[remote]` in `cli.toml`.
///
/// Exactly one of `trust_cert`, `trust_fingerprint`, or `trust_system` must
/// be set; validation is enforced in [`RemoteConfigWire::validate`].
#[derive(Debug, Serialize, Deserialize)]
struct RemoteConfigWire {
    url: String,
    token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    trust_cert: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trust_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trust_system: Option<bool>,
}

impl RemoteConfigWire {
    fn validate(self) -> Result<RemoteConfig, CliError> {
        let trust_count = self.trust_cert.is_some() as u8
            + self.trust_fingerprint.is_some() as u8
            + self.trust_system.map(|b| b as u8).unwrap_or(0);

        let trust = match trust_count {
            0 => {
                return Err(CliError::Usage(
                    "cli.toml [remote]: exactly one of trust_cert, trust_fingerprint, or \
                     trust_system must be set (none found)"
                        .into(),
                ));
            }
            1 => {
                if let Some(p) = self.trust_cert {
                    TrustConfig::Cert(p)
                } else if let Some(fp) = self.trust_fingerprint {
                    TrustConfig::Fingerprint(fp)
                } else {
                    TrustConfig::System
                }
            }
            _ => {
                return Err(CliError::Usage(
                    "cli.toml [remote]: exactly one of trust_cert, trust_fingerprint, or \
                     trust_system must be set (multiple found)"
                        .into(),
                ));
            }
        };

        Ok(RemoteConfig {
            url: self.url,
            token: self.token,
            trust,
        })
    }
}

impl From<&RemoteConfig> for RemoteConfigWire {
    fn from(r: &RemoteConfig) -> Self {
        let (trust_cert, trust_fingerprint, trust_system) = match &r.trust {
            TrustConfig::Cert(p) => (Some(p.clone()), None, None),
            TrustConfig::Fingerprint(fp) => (None, Some(fp.clone()), None),
            TrustConfig::System => (None, None, Some(true)),
        };
        Self {
            url: r.url.clone(),
            token: r.token.clone(),
            trust_cert,
            trust_fingerprint,
            trust_system,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Default)]
struct CliConfigWire {
    #[serde(skip_serializing_if = "Option::is_none")]
    remote: Option<RemoteConfigWire>,
}

// ---------------------------------------------------------------------------
// Path
// ---------------------------------------------------------------------------

/// Return the path to `cli.toml`.
///
/// Respects the `CRYPTAL_CONFIG` environment variable — tests inject a
/// tempdir path via this variable so they don't touch the real config.
pub fn config_path() -> PathBuf {
    if let Ok(p) = std::env::var("CRYPTAL_CONFIG") {
        return PathBuf::from(p);
    }
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from(".config"))
        .join("cryptal")
        .join("cli.toml")
}

// ---------------------------------------------------------------------------
// Load / save
// ---------------------------------------------------------------------------

/// Load `cli.toml`.  If the file does not exist, returns a default
/// `CliConfig { remote: None }` rather than an error.
pub fn load() -> Result<CliConfig, CliError> {
    load_from(&config_path())
}

pub(crate) fn load_from(path: &Path) -> Result<CliConfig, CliError> {
    if !path.exists() {
        return Ok(CliConfig::default());
    }
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading {}", path.display()))
        .map_err(CliError::Other)?;
    let wire: CliConfigWire = toml::from_str(&text)
        .with_context(|| format!("parsing {}", path.display()))
        .map_err(|e| CliError::Usage(e.to_string()))?;
    let remote = wire.remote.map(|r| r.validate()).transpose()?;
    Ok(CliConfig { remote })
}

/// Write `cli.toml`, creating parent directories as needed.  On Unix the
/// file is always set to mode **0600** — the token must not be
/// world-readable.
pub fn save(config: &CliConfig) -> Result<(), CliError> {
    save_to(config, &config_path())
}

pub(crate) fn save_to(config: &CliConfig, path: &Path) -> Result<(), CliError> {
    let wire = CliConfigWire {
        remote: config.remote.as_ref().map(RemoteConfigWire::from),
    };
    let text = toml::to_string_pretty(&wire)
        .context("serialising cli.toml")
        .map_err(CliError::Other)?;

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))
            .map_err(CliError::Other)?;
    }

    std::fs::write(path, &text)
        .with_context(|| format!("writing {}", path.display()))
        .map_err(CliError::Other)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("setting permissions on {}", path.display()))
            .map_err(CliError::Other)?;
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn with_temp_config<F: FnOnce(&Path)>(f: F) {
        let dir = tempdir().unwrap();
        let path = dir.path().join("cli.toml");
        // Inject via env is tricky in parallel tests; we call save_to/load_from directly.
        f(&path);
    }

    #[test]
    fn missing_file_returns_default() {
        with_temp_config(|path| {
            let cfg = load_from(path).unwrap();
            assert!(cfg.remote.is_none());
        });
    }

    #[test]
    fn round_trip_trust_cert() {
        with_temp_config(|path| {
            let cfg = CliConfig {
                remote: Some(RemoteConfig {
                    url: "https://host:8443".into(),
                    token: "tok".into(),
                    trust: TrustConfig::Cert(PathBuf::from("/tmp/ca.pem")),
                }),
            };
            save_to(&cfg, path).unwrap();
            let loaded = load_from(path).unwrap();
            let r = loaded.remote.unwrap();
            assert_eq!(r.url, "https://host:8443");
            assert_eq!(r.token, "tok");
            assert_eq!(r.trust, TrustConfig::Cert(PathBuf::from("/tmp/ca.pem")));
        });
    }

    #[test]
    fn round_trip_trust_fingerprint() {
        with_temp_config(|path| {
            let cfg = CliConfig {
                remote: Some(RemoteConfig {
                    url: "https://host:8443".into(),
                    token: "tok2".into(),
                    trust: TrustConfig::Fingerprint("ab12cd34".into()),
                }),
            };
            save_to(&cfg, path).unwrap();
            let loaded = load_from(path).unwrap();
            let r = loaded.remote.unwrap();
            assert_eq!(r.trust, TrustConfig::Fingerprint("ab12cd34".into()));
        });
    }

    #[test]
    fn round_trip_trust_system() {
        with_temp_config(|path| {
            let cfg = CliConfig {
                remote: Some(RemoteConfig {
                    url: "https://host:8443".into(),
                    token: "tok3".into(),
                    trust: TrustConfig::System,
                }),
            };
            save_to(&cfg, path).unwrap();
            let loaded = load_from(path).unwrap();
            let r = loaded.remote.unwrap();
            assert_eq!(r.trust, TrustConfig::System);
        });
    }

    #[test]
    fn rejects_zero_trust_options() {
        with_temp_config(|path| {
            let bad = "[remote]\nurl = \"https://x\"\ntoken = \"t\"\n";
            std::fs::write(path, bad).unwrap();
            let err = load_from(path).unwrap_err();
            let msg = err.to_string();
            assert!(
                msg.contains("exactly one"),
                "expected 'exactly one' in error, got: {msg}"
            );
        });
    }

    #[test]
    fn rejects_multiple_trust_options() {
        with_temp_config(|path| {
            let bad = "[remote]\nurl = \"https://x\"\ntoken = \"t\"\ntrust_system = true\ntrust_fingerprint = \"ab\"\n";
            std::fs::write(path, bad).unwrap();
            let err = load_from(path).unwrap_err();
            let msg = err.to_string();
            assert!(
                msg.contains("exactly one"),
                "expected 'exactly one' in error, got: {msg}"
            );
        });
    }

    #[cfg(unix)]
    #[test]
    fn saved_file_is_mode_0600() {
        use std::os::unix::fs::PermissionsExt;
        with_temp_config(|path| {
            let cfg = CliConfig {
                remote: Some(RemoteConfig {
                    url: "https://host".into(),
                    token: "tok".into(),
                    trust: TrustConfig::System,
                }),
            };
            save_to(&cfg, path).unwrap();
            let meta = std::fs::metadata(path).unwrap();
            let mode = meta.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "expected 0600, got {mode:04o}");
        });
    }
}
