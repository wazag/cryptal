//! Connection target resolution and `Client` construction.
// Items here are consumed by command handlers added in later tasks; suppress
// dead-code lint until the full command surface lands.
#![allow(dead_code)]
//!
//! Precedence: flags > env vars > `cli.toml` remote > local UDS default.
//!
//! ## Local default socket path (mirrors `cryptal_daemon::listener::default_socket_path`)
//!
//! **Unix (non-macOS and macOS):**
//! - `$CRYPTAL_SOCKET` if set (also checked before this function is reached via
//!   the `--socket` flag / `CRYPTAL_SOCKET` env, so this is a belt-and-suspenders
//!   fallback inside the default resolution arm).
//! - Otherwise `$XDG_RUNTIME_DIR/cryptal.sock` if `XDG_RUNTIME_DIR` is set.
//! - Otherwise `$TMPDIR/cryptal-<uid>.sock` (macOS sets `TMPDIR`; Linux uses
//!   `/tmp` via `std::env::temp_dir()`).
//!
//! **Windows:** `\\.\pipe\cryptal-<USERNAME>`.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use cryptal_client::Client;

use crate::config::{CliConfig, TrustConfig};
use crate::output::CliError;

// ---------------------------------------------------------------------------
// Target enum
// ---------------------------------------------------------------------------

/// Resolved connection target before a `Client` is built.
#[derive(Debug, Clone)]
pub enum Target {
    Uds(PathBuf),
    Tcp {
        url: String,
        token: String,
        trust: TrustConfig,
    },
}

// ---------------------------------------------------------------------------
// Default socket path (replicated from daemon — no crate dependency)
// ---------------------------------------------------------------------------

/// Return the default local daemon socket path for the current platform.
///
/// Rule (matches `cryptal_daemon::listener::default_socket_path`):
/// - **Unix:** `$XDG_RUNTIME_DIR/cryptal.sock`; else `$TMPDIR/cryptal-<uid>.sock`
///   (which on macOS is a per-session tmp dir, and on Linux is `/tmp`).
/// - **Windows:** `\\.\pipe\cryptal-<USERNAME>`.
pub fn default_socket_path() -> PathBuf {
    #[cfg(not(windows))]
    {
        if let Some(run) = std::env::var_os("XDG_RUNTIME_DIR") {
            return PathBuf::from(run).join("cryptal.sock");
        }
        let tmp = std::env::temp_dir();
        // SAFETY: getuid() has no preconditions and is always safe to call.
        #[allow(unsafe_code)]
        let uid = unsafe { libc::getuid() };
        tmp.join(format!("cryptal-{uid}.sock"))
    }
    #[cfg(windows)]
    {
        let user = std::env::var("USERNAME").unwrap_or_else(|_| "user".to_string());
        PathBuf::from(format!(r"\\.\pipe\cryptal-{user}"))
    }
}

// ---------------------------------------------------------------------------
// Target resolution
// ---------------------------------------------------------------------------

/// Resolve the connection target from all available sources.
///
/// Precedence: flags > env vars > `cli.toml` remote > local UDS default.
///
/// - `flag_socket`: value of `--socket`.
/// - `flag_url`: value of `--url` (implies TCP).
/// - `flag_token`: value of `--token`.
/// - `flag_trust_cert`, `flag_trust_fingerprint`, `flag_trust_system`: trust
///   mode flags (exactly one must accompany `--url`).
/// - `env_lookup`: closure that reads an environment variable by name.
/// - `config`: the loaded `CliConfig` (may contain a saved `[remote]`).
pub fn resolve_target(
    flag_socket: Option<&str>,
    flag_url: Option<&str>,
    flag_token: Option<&str>,
    flag_trust_cert: Option<&str>,
    flag_trust_fingerprint: Option<&str>,
    flag_trust_system: bool,
    env_lookup: impl Fn(&str) -> Option<String>,
    config: &CliConfig,
) -> Result<Target, CliError> {
    // --- flags: explicit --socket wins immediately ---
    if let Some(s) = flag_socket {
        return Ok(Target::Uds(PathBuf::from(s)));
    }

    // --- flags: --url --token [--trust-*] ---
    if let Some(url) = flag_url {
        let token = flag_token
            .map(|t| t.to_string())
            .or_else(|| env_lookup("CRYPTAL_TOKEN"))
            .ok_or_else(|| CliError::Usage("--url requires --token (or CRYPTAL_TOKEN)".into()))?;
        let trust =
            resolve_trust_from_flags(flag_trust_cert, flag_trust_fingerprint, flag_trust_system)?;
        return Ok(Target::Tcp {
            url: url.to_string(),
            token,
            trust,
        });
    }

    // --- env: CRYPTAL_SOCKET ---
    if let Some(s) = env_lookup("CRYPTAL_SOCKET") {
        return Ok(Target::Uds(PathBuf::from(s)));
    }

    // --- env: CRYPTAL_URL + CRYPTAL_TOKEN + trust ---
    if let Some(url) = env_lookup("CRYPTAL_URL") {
        let token = env_lookup("CRYPTAL_TOKEN").ok_or_else(|| {
            CliError::Usage("CRYPTAL_URL set but CRYPTAL_TOKEN is missing".into())
        })?;
        let trust = resolve_trust_from_env(&env_lookup)?;
        return Ok(Target::Tcp { url, token, trust });
    }

    // --- config: [remote] ---
    if let Some(remote) = &config.remote {
        return Ok(Target::Tcp {
            url: remote.url.clone(),
            token: remote.token.clone(),
            trust: remote.trust.clone(),
        });
    }

    // --- default: local UDS ---
    Ok(Target::Uds(default_socket_path()))
}

fn resolve_trust_from_flags(
    cert: Option<&str>,
    fingerprint: Option<&str>,
    system: bool,
) -> Result<TrustConfig, CliError> {
    let count = cert.is_some() as u8 + fingerprint.is_some() as u8 + system as u8;
    match count {
        0 => Err(CliError::Usage(
            "TCP target requires one of --trust-cert, --trust-fingerprint, or --trust-system"
                .into(),
        )),
        1 => {
            if let Some(p) = cert {
                Ok(TrustConfig::Cert(PathBuf::from(p)))
            } else if let Some(fp) = fingerprint {
                Ok(TrustConfig::Fingerprint(fp.to_string()))
            } else {
                Ok(TrustConfig::System)
            }
        }
        _ => Err(CliError::Usage(
            "specify at most one of --trust-cert, --trust-fingerprint, --trust-system".into(),
        )),
    }
}

fn resolve_trust_from_env(
    env_lookup: &impl Fn(&str) -> Option<String>,
) -> Result<TrustConfig, CliError> {
    let cert = env_lookup("CRYPTAL_TRUST_CERT");
    let fingerprint = env_lookup("CRYPTAL_TRUST_FINGERPRINT");
    let system = env_lookup("CRYPTAL_TRUST_SYSTEM")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let count = cert.is_some() as u8 + fingerprint.is_some() as u8 + system as u8;
    match count {
        0 => Err(CliError::Usage(
            "CRYPTAL_URL set but no trust mode found; set one of CRYPTAL_TRUST_CERT, \
             CRYPTAL_TRUST_FINGERPRINT, or CRYPTAL_TRUST_SYSTEM=true"
                .into(),
        )),
        1 => {
            if let Some(p) = cert {
                Ok(TrustConfig::Cert(PathBuf::from(p)))
            } else if let Some(fp) = fingerprint {
                Ok(TrustConfig::Fingerprint(fp))
            } else {
                Ok(TrustConfig::System)
            }
        }
        _ => Err(CliError::Usage(
            "set at most one of CRYPTAL_TRUST_CERT, CRYPTAL_TRUST_FINGERPRINT, \
             CRYPTAL_TRUST_SYSTEM"
                .into(),
        )),
    }
}

// ---------------------------------------------------------------------------
// Client construction
// ---------------------------------------------------------------------------

/// Build a `cryptal_client::Client` from the resolved target.
///
/// For UDS targets, `ensure_local_daemon` is called first so the daemon is
/// guaranteed to be running before we return the client.
pub async fn build_client(target: &Target) -> Result<Client, CliError> {
    match target {
        Target::Uds(path) => {
            ensure_local_daemon(path).await?;
            Ok(Client::unix(path))
        }
        Target::Tcp { url, token, trust } => {
            let builder = Client::tcp(url).token(token);
            let builder = match trust {
                TrustConfig::Cert(p) => builder.trust_cert_file(p).map_err(CliError::from)?,
                TrustConfig::Fingerprint(hex) => {
                    let bytes = parse_hex_fingerprint(hex)?;
                    builder.trust_fingerprint_sha256(bytes)
                }
                TrustConfig::System => builder.trust_system_roots(),
            };
            builder.build().map_err(CliError::from)
        }
    }
}

/// Parse a 64-character lowercase hex string into a 32-byte SHA-256
/// fingerprint for [`Client::trust_fingerprint_sha256`].
fn parse_hex_fingerprint(hex: &str) -> Result<[u8; 32], CliError> {
    // Strip colons (common in cert fingerprint display like "ab:cd:…")
    let cleaned: String = hex.chars().filter(|&c| c != ':').collect();
    if cleaned.len() != 64 {
        return Err(CliError::Usage(format!(
            "trust fingerprint must be 64 hex characters (got {}): {hex}",
            cleaned.len()
        )));
    }
    let mut out = [0u8; 32];
    for (i, chunk) in cleaned.as_bytes().chunks(2).enumerate() {
        let byte_str = std::str::from_utf8(chunk)
            .map_err(|_| CliError::Usage("invalid fingerprint".into()))?;
        out[i] = u8::from_str_radix(byte_str, 16)
            .map_err(|_| CliError::Usage(format!("invalid hex in fingerprint: {byte_str}")))?;
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Local daemon auto-spawn
// ---------------------------------------------------------------------------

/// Ensure the local daemon is running at `socket`.
///
/// Algorithm (mirrors `python/cryptal/auto_daemon.py`):
/// 1. Try a quick blocking `connect()` — if it succeeds, the daemon is alive.
/// 2. Otherwise locate the `cryptal-daemon` binary:
///    a. `CRYPTAL_DAEMON` env var.
///    b. A sibling of the current executable named `cryptal-daemon[.exe]`.
///    c. `cryptal-daemon` on PATH.
/// 3. Spawn it detached (`start_new_session` on Unix, `DETACHED_PROCESS |
///    CREATE_NEW_PROCESS_GROUP` on Windows) with `--socket <path>`.
/// 4. Poll the socket (100 ms intervals) for up to 3 seconds.
pub async fn ensure_local_daemon(socket: &Path) -> Result<(), CliError> {
    if socket_is_alive(socket) {
        return Ok(());
    }

    let daemon_bin = find_daemon_binary().ok_or_else(|| {
        CliError::Connection(format!(
            "daemon not running on {} and `cryptal-daemon` binary not found; \
             set CRYPTAL_DAEMON or ensure the binary is on PATH",
            socket.display()
        ))
    })?;

    spawn_detached(&daemon_bin, socket)?;

    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if socket_is_alive(socket) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            break;
        }
    }

    Err(CliError::Connection(format!(
        "cryptal daemon did not become ready on {} within 3 s",
        socket.display()
    )))
}

/// Non-async quick probe: try a blocking connect and close immediately.
fn socket_is_alive(socket: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::net::UnixStream;
        match UnixStream::connect(socket) {
            Ok(s) => {
                // Set a short timeout so the health check doesn't block.
                let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
                true
            }
            Err(_) => false,
        }
    }
    #[cfg(windows)]
    {
        // On Windows the socket_path is a named pipe.
        use std::fs::OpenOptions;
        OpenOptions::new().read(true).open(socket).is_ok()
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = socket;
        false
    }
}

/// Find the `cryptal-daemon` binary.
fn find_daemon_binary() -> Option<PathBuf> {
    // 1. CRYPTAL_DAEMON env var.
    if let Ok(p) = std::env::var("CRYPTAL_DAEMON") {
        let path = PathBuf::from(p);
        if path.exists() {
            return Some(path);
        }
    }

    let bin_name = if cfg!(windows) {
        "cryptal-daemon.exe"
    } else {
        "cryptal-daemon"
    };

    // 2. Sibling of the current executable.
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join(bin_name);
        if sibling.exists() {
            return Some(sibling);
        }
    }

    // 3. On PATH.
    which_on_path(bin_name)
}

/// Search `PATH` for `name`.  Returns the first match that exists.
fn which_on_path(name: &str) -> Option<PathBuf> {
    let path_env = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_env) {
        let candidate = dir.join(name);
        if candidate.exists() {
            return Some(candidate);
        }
    }
    None
}

/// Spawn `daemon_bin --socket <socket>` detached so it outlives this process.
fn spawn_detached(daemon_bin: &Path, socket: &Path) -> Result<(), CliError> {
    let mut cmd = std::process::Command::new(daemon_bin);
    cmd.arg("--socket")
        .arg(socket)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        cmd.process_group(0); // new session — detaches from terminal
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
    }

    cmd.spawn()
        .with_context(|| format!("spawning {}", daemon_bin.display()))
        .map_err(|e| CliError::Connection(e.to_string()))?;

    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CliConfig, RemoteConfig};
    use std::collections::HashMap;

    fn env_map<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        let map: HashMap<&str, &str> = pairs.iter().copied().collect();
        move |k: &str| map.get(k).map(|v| v.to_string())
    }

    fn no_env(_: &str) -> Option<String> {
        None
    }

    fn empty_config() -> CliConfig {
        CliConfig { remote: None }
    }

    fn remote_config() -> CliConfig {
        CliConfig {
            remote: Some(RemoteConfig {
                url: "https://cfg-host".into(),
                token: "cfg-tok".into(),
                trust: TrustConfig::System,
            }),
        }
    }

    #[test]
    fn flag_socket_wins() {
        let t = resolve_target(
            Some("/tmp/test.sock"),
            None,
            None,
            None,
            None,
            false,
            no_env,
            &empty_config(),
        )
        .unwrap();
        assert!(matches!(t, Target::Uds(ref p) if *p == *"/tmp/test.sock"));
    }

    #[test]
    fn flag_url_beats_env_socket() {
        let env = env_map(&[("CRYPTAL_SOCKET", "/tmp/env.sock")]);
        let t = resolve_target(
            None,
            Some("https://flag-host"),
            Some("flag-tok"),
            None,
            None,
            true, // --trust-system
            env,
            &empty_config(),
        )
        .unwrap();
        assert!(matches!(t, Target::Tcp { url, .. } if url == "https://flag-host"));
    }

    #[test]
    fn env_socket_beats_config() {
        let env = env_map(&[("CRYPTAL_SOCKET", "/tmp/env.sock")]);
        let t = resolve_target(None, None, None, None, None, false, env, &remote_config()).unwrap();
        assert!(matches!(t, Target::Uds(ref p) if *p == *"/tmp/env.sock"));
    }

    #[test]
    fn config_beats_default() {
        let t = resolve_target(
            None,
            None,
            None,
            None,
            None,
            false,
            no_env,
            &remote_config(),
        )
        .unwrap();
        assert!(matches!(t, Target::Tcp { url, .. } if url == "https://cfg-host"));
    }

    #[test]
    fn default_is_uds() {
        let t =
            resolve_target(None, None, None, None, None, false, no_env, &empty_config()).unwrap();
        assert!(matches!(t, Target::Uds(_)));
    }

    #[test]
    fn parse_hex_fingerprint_valid() {
        let hex = "a".repeat(64);
        let bytes = parse_hex_fingerprint(&hex).unwrap();
        assert_eq!(bytes, [0xaa; 32]);
    }

    #[test]
    fn parse_hex_fingerprint_with_colons() {
        // 32 bytes written as colon-separated pairs
        let hex = (0u8..32)
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":");
        let bytes = parse_hex_fingerprint(&hex).unwrap();
        for (i, &b) in bytes.iter().enumerate() {
            assert_eq!(b, i as u8);
        }
    }

    #[test]
    fn parse_hex_fingerprint_wrong_length() {
        let err = parse_hex_fingerprint("ab12").unwrap_err();
        assert!(matches!(err, CliError::Usage(_)));
    }

    #[test]
    fn missing_token_for_url_flag_errors() {
        let err = resolve_target(
            None,
            Some("https://host"),
            None, // no token
            None,
            None,
            true,
            no_env,
            &empty_config(),
        )
        .unwrap_err();
        assert!(matches!(err, CliError::Usage(_)));
    }

    #[test]
    fn missing_trust_for_url_flag_errors() {
        let err = resolve_target(
            None,
            Some("https://host"),
            Some("tok"),
            None,
            None,
            false, // no trust mode
            no_env,
            &empty_config(),
        )
        .unwrap_err();
        assert!(matches!(err, CliError::Usage(_)));
    }
}
