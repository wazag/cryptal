use anyhow::{Context, Result};
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::BufReader;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

pub struct TlsMaterial {
    pub cert_pem: String,
    pub key_pem: String,
    pub cert_path: Option<PathBuf>,
    pub fingerprint_sha256: [u8; 32],
}

impl TlsMaterial {
    pub fn fingerprint_hex(&self) -> String {
        self.fingerprint_sha256
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":")
    }

    pub fn rustls_config(&self) -> Result<rustls::ServerConfig> {
        let certs: Vec<CertificateDer<'static>> =
            rustls_pemfile::certs(&mut BufReader::new(self.cert_pem.as_bytes()))
                .collect::<std::result::Result<Vec<_>, _>>()
                .context("parse TLS cert PEM")?;
        let key_der: PrivateKeyDer<'static> =
            rustls_pemfile::private_key(&mut BufReader::new(self.key_pem.as_bytes()))
                .context("parse TLS key PEM")?
                .context("no private key found in PEM")?;
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key_der)
            .context("build rustls::ServerConfig")
    }
}

/// Load user-supplied PEM cert+key from explicit paths.
pub fn load_user_supplied(cert_path: &Path, key_path: &Path) -> Result<TlsMaterial> {
    let cert_pem = fs::read_to_string(cert_path)
        .with_context(|| format!("read {}", cert_path.display()))?;
    let key_pem = fs::read_to_string(key_path)
        .with_context(|| format!("read {}", key_path.display()))?;
    let fp = compute_fingerprint(&cert_pem)?;
    Ok(TlsMaterial {
        cert_pem,
        key_pem,
        cert_path: Some(cert_path.to_path_buf()),
        fingerprint_sha256: fp,
    })
}

/// Load or generate a self-signed cert at `<config_dir>/tls/`.
/// `additional_san` is the bind address when it's a real IP that isn't loopback.
pub fn load_or_generate_self_signed(
    config_dir: &Path,
    additional_san: Option<&str>,
) -> Result<TlsMaterial> {
    let tls_dir = config_dir.join("tls");
    let cert_path = tls_dir.join("server.cert.pem");
    let key_path = tls_dir.join("server.key.pem");

    match (cert_path.exists(), key_path.exists()) {
        (true, true) => {
            let cert_pem = fs::read_to_string(&cert_path)?;
            let key_pem = fs::read_to_string(&key_path)?;
            let fp = compute_fingerprint(&cert_pem)?;
            Ok(TlsMaterial {
                cert_pem,
                key_pem,
                cert_path: Some(cert_path),
                fingerprint_sha256: fp,
            })
        }
        (false, false) => {
            fs::create_dir_all(&tls_dir)?;
            let (cert_pem, key_pem) = generate_self_signed(additional_san)?;
            fs::write(&cert_path, &cert_pem)?;
            fs::write(&key_path, &key_pem)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600))?;
                fs::set_permissions(&cert_path, fs::Permissions::from_mode(0o644))?;
            }
            let fp = compute_fingerprint(&cert_pem)?;
            Ok(TlsMaterial {
                cert_pem,
                key_pem,
                cert_path: Some(cert_path),
                fingerprint_sha256: fp,
            })
        }
        _ => Err(anyhow::anyhow!(
            "TLS partial state: one of {:?} / {:?} exists but not the other",
            cert_path,
            key_path,
        )),
    }
}

fn generate_self_signed(additional_san: Option<&str>) -> Result<(String, String)> {
    let mut sans = vec![
        "127.0.0.1".to_string(),
        "::1".to_string(),
        "localhost".to_string(),
    ];
    if let Some(extra) = additional_san {
        if extra.parse::<IpAddr>().is_ok() && !sans.iter().any(|s| s == extra) {
            sans.push(extra.to_string());
        }
    }

    let mut params = CertificateParams::new(sans).context("build cert params")?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "cryptal-daemon");
    params.distinguished_name = dn;
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now;
    params.not_after = now + time::Duration::days(365 * 10);

    let key_pair = KeyPair::generate().context("generate ECDSA key")?;
    let cert = params.self_signed(&key_pair).context("self-sign cert")?;
    Ok((cert.pem(), key_pair.serialize_pem()))
}

fn compute_fingerprint(cert_pem: &str) -> Result<[u8; 32]> {
    let cert_der: CertificateDer<'static> =
        rustls_pemfile::certs(&mut BufReader::new(cert_pem.as_bytes()))
            .next()
            .context("no cert in PEM")?
            .context("parse cert PEM")?;
    let mut hasher = Sha256::new();
    hasher.update(cert_der.as_ref());
    Ok(hasher.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn generate_produces_loadable_rustls_config() {
        let (cert, key) = generate_self_signed(None).unwrap();
        let mat = TlsMaterial {
            cert_pem: cert,
            key_pem: key,
            cert_path: None,
            fingerprint_sha256: [0u8; 32],
        };
        // rustls requires a CryptoProvider installed before with_single_cert.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let cfg = mat.rustls_config();
        assert!(cfg.is_ok(), "rustls_config: {:?}", cfg.err());
    }

    #[test]
    fn load_or_generate_creates_pair_then_reuses() {
        let dir = tempdir().unwrap();
        let m1 = load_or_generate_self_signed(dir.path(), None).unwrap();
        let m2 = load_or_generate_self_signed(dir.path(), None).unwrap();
        assert_eq!(m1.fingerprint_sha256, m2.fingerprint_sha256);
        assert!(dir.path().join("tls/server.cert.pem").exists());
        assert!(dir.path().join("tls/server.key.pem").exists());
    }

    #[test]
    fn partial_state_returns_error() {
        let dir = tempdir().unwrap();
        let tls_dir = dir.path().join("tls");
        std::fs::create_dir_all(&tls_dir).unwrap();
        std::fs::write(tls_dir.join("server.cert.pem"), "fake").unwrap();
        let res = load_or_generate_self_signed(dir.path(), None);
        assert!(res.is_err());
    }

    #[test]
    fn additional_san_appears_in_pem() {
        let (cert_pem, _key) = generate_self_signed(Some("10.0.0.5")).unwrap();
        assert!(cert_pem.contains("-----BEGIN CERTIFICATE-----"));
        // Smoke test only: rcgen accepted the SAN.
    }
}
