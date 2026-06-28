use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD},
};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const KEY_LEN: usize = 32;

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Key32(pub [u8; KEY_LEN]);

impl fmt::Debug for Key32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key32([redacted])")
    }
}

impl Key32 {
    pub fn random() -> Self {
        let mut k = [0u8; KEY_LEN];
        getrandom::fill(&mut k).expect("getrandom failed");
        Self(k)
    }

    pub fn from_base64(s: &str) -> crate::Result<Self> {
        let v = STANDARD_NO_PAD
            .decode(s.trim().trim_end_matches('='))
            .map_err(|e| crate::CoreError::Crypto(format!("root key b64 decode: {e}")))?;
        if v.len() != KEY_LEN {
            return Err(crate::CoreError::Crypto(format!(
                "root key must be {KEY_LEN} bytes, got {}",
                v.len()
            )));
        }
        let mut k = [0u8; KEY_LEN];
        k.copy_from_slice(&v);
        Ok(Self(k))
    }

    pub fn to_base64(&self) -> String {
        STANDARD_NO_PAD.encode(self.0)
    }
}

pub const NONCE_LEN: usize = 12;

pub struct Aead256 {
    cipher: Aes256Gcm,
}

impl Aead256 {
    pub fn new(key: &Key32) -> Self {
        Self {
            cipher: Aes256Gcm::new_from_slice(&key.0).expect("valid AES-256 key"),
        }
    }

    /// Returns (ciphertext, nonce). `aad` is authenticated but not encrypted.
    pub fn seal(&self, plaintext: &[u8], aad: &[u8]) -> crate::Result<(Vec<u8>, [u8; NONCE_LEN])> {
        let mut nonce_bytes = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce_bytes)
            .map_err(|e| crate::CoreError::Crypto(format!("nonce rng: {e}")))?;
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ct = self
            .cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| crate::CoreError::Crypto("AEAD seal failed".into()))?;
        Ok((ct, nonce_bytes))
    }

    pub fn open(&self, ciphertext: &[u8], nonce: &[u8], aad: &[u8]) -> crate::Result<Vec<u8>> {
        if nonce.len() != NONCE_LEN {
            return Err(crate::CoreError::Crypto("nonce length mismatch".into()));
        }
        let nonce = Nonce::from_slice(nonce);
        self.cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| crate::CoreError::Crypto("AEAD open failed".into()))
    }
}

#[cfg(test)]
mod aead_tests {
    use super::*;

    #[test]
    fn roundtrip_with_aad() {
        let k = Key32::random();
        let a = Aead256::new(&k);
        let (ct, n) = a.seal(b"hello", b"secret:123|v1").unwrap();
        let pt = a.open(&ct, &n, b"secret:123|v1").unwrap();
        assert_eq!(pt, b"hello");
    }

    #[test]
    fn wrong_aad_fails() {
        let k = Key32::random();
        let a = Aead256::new(&k);
        let (ct, n) = a.seal(b"hello", b"aad1").unwrap();
        assert!(a.open(&ct, &n, b"aad2").is_err());
    }

    #[test]
    fn tampered_ct_fails() {
        let k = Key32::random();
        let a = Aead256::new(&k);
        let (mut ct, n) = a.seal(b"hello", b"aad").unwrap();
        ct[0] ^= 0x01;
        assert!(a.open(&ct, &n, b"aad").is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_roundtrips_base64() {
        let k = Key32::random();
        let s = k.to_base64();
        let k2 = Key32::from_base64(&s).unwrap();
        assert_eq!(k.0, k2.0);
    }

    #[test]
    fn rejects_wrong_length() {
        let err = Key32::from_base64("aGVsbG8").unwrap_err();
        assert!(err.to_string().contains("32 bytes"));
    }
}

/// Wraps (encrypts) one 32-byte key under another. AAD binds the wrap to a context string.
pub fn wrap_key(kek: &Key32, dek: &Key32, aad: &[u8]) -> crate::Result<Vec<u8>> {
    let aead = Aead256::new(kek);
    let (ct, nonce) = aead.seal(&dek.0, aad)?;
    // store as: nonce || ct
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn unwrap_key(kek: &Key32, wrapped: &[u8], aad: &[u8]) -> crate::Result<Key32> {
    if wrapped.len() < NONCE_LEN + 1 {
        return Err(crate::CoreError::Crypto("wrapped key too short".into()));
    }
    let (nonce, ct) = wrapped.split_at(NONCE_LEN);
    let aead = Aead256::new(kek);
    let pt = aead.open(ct, nonce, aad)?;
    if pt.len() != KEY_LEN {
        return Err(crate::CoreError::Crypto(format!(
            "unwrapped key wrong length: {}",
            pt.len()
        )));
    }
    let mut k = [0u8; KEY_LEN];
    k.copy_from_slice(&pt);
    Ok(Key32(k))
}

pub const AAD_KMS_KEY: &[u8] = b"cryptal:v1:kms-key";
pub fn aad_project_dek(project_id: &str) -> Vec<u8> {
    format!("cryptal:v1:project-dek:{project_id}").into_bytes()
}
pub fn aad_secret_value(secret_id: &str, version: u32) -> Vec<u8> {
    format!("cryptal:v1:secret:{secret_id}:v{version}").into_bytes()
}
/// AAD binding a sealed dynamic-provider connection blob to its config row.
pub fn aad_dynamic_config(config_id: &str) -> Vec<u8> {
    format!("cryptal:v1:dynamic-config:{config_id}").into_bytes()
}

const TOKEN_PREFIX: &str = "cryp_";
const TOKEN_BYTES: usize = 32;

/// Generate plaintext token: `cryp_` + base64url-no-pad(32 random bytes).
/// Total length is 48 chars; entropy is 256 bits.
pub fn random_token() -> String {
    let mut buf = [0u8; TOKEN_BYTES];
    getrandom::fill(&mut buf).expect("getrandom failed");
    format!("{}{}", TOKEN_PREFIX, URL_SAFE_NO_PAD.encode(buf))
}

/// Argon2id hash of plaintext token. Returns PHC string (e.g. `$argon2id$...`).
/// The PHC string self-describes algorithm + params + salt, so future param
/// changes won't require a schema migration.
pub fn hash_token(plaintext: &str) -> crate::Result<String> {
    use argon2::Argon2;
    use argon2::password_hash::{PasswordHasher, SaltString, rand_core::OsRng};
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(plaintext.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| crate::CoreError::Crypto(format!("argon2 hash: {e}")))
}

/// Compute an unsalted SHA-256 digest of a plaintext token.
///
/// This is safe to use as an indexed lookup key because access tokens carry
/// 256 bits of CSPRNG entropy (`cryp_` + base64url(32 random bytes)), making
/// the digest non-brute-forceable in practice — the same approach used by
/// GitHub and Stripe for API token storage.  The digest is stored in
/// `access_token.token_sha256` and looked up before running Argon2, reducing
/// verification from O(n_tokens) Argon2 ops to O(1).  Argon2id remains the
/// actual credential check (defense in depth).
pub fn token_sha256(plaintext: &str) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    Sha256::digest(plaintext.as_bytes()).to_vec()
}

/// Verify a plaintext token against its stored PHC hash.
/// Returns false on any error (malformed PHC, mismatch, etc.) — never panics.
pub fn verify_token_hash(plaintext: &str, phc_hash: &str) -> bool {
    use argon2::Argon2;
    use argon2::password_hash::{PasswordHash, PasswordVerifier};
    let Ok(parsed) = PasswordHash::new(phc_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(plaintext.as_bytes(), &parsed)
        .is_ok()
}

#[cfg(test)]
mod hierarchy_tests {
    use super::*;

    #[test]
    fn wrap_unwrap_roundtrip() {
        let rk = Key32::random();
        let kk = Key32::random();
        let w = wrap_key(&rk, &kk, AAD_KMS_KEY).unwrap();
        let kk2 = unwrap_key(&rk, &w, AAD_KMS_KEY).unwrap();
        assert_eq!(kk.0, kk2.0);
    }

    #[test]
    fn unwrap_wrong_aad_fails() {
        let rk = Key32::random();
        let kk = Key32::random();
        let w = wrap_key(&rk, &kk, AAD_KMS_KEY).unwrap();
        assert!(unwrap_key(&rk, &w, b"other").is_err());
    }

    #[test]
    fn unwrap_wrong_key_fails() {
        let rk = Key32::random();
        let other = Key32::random();
        let kk = Key32::random();
        let w = wrap_key(&rk, &kk, AAD_KMS_KEY).unwrap();
        assert!(unwrap_key(&other, &w, AAD_KMS_KEY).is_err());
    }
}

#[cfg(test)]
mod token_tests {
    use super::*;

    #[test]
    fn random_token_starts_with_prefix_and_has_correct_length() {
        let t = random_token();
        assert!(t.starts_with("cryp_"), "token: {t}");
        // "cryp_" (5) + base64url-no-pad of 32 bytes (43) = 48 chars.
        assert_eq!(t.len(), 48, "token: {t}");
    }

    #[test]
    fn random_token_is_unique() {
        let a = random_token();
        let b = random_token();
        assert_ne!(a, b);
    }

    #[test]
    fn hash_token_produces_argon2id_phc() {
        let h = hash_token("cryp_test").unwrap();
        assert!(h.starts_with("$argon2id$"), "hash: {h}");
    }

    #[test]
    fn verify_token_hash_round_trip() {
        let plaintext = random_token();
        let h = hash_token(&plaintext).unwrap();
        assert!(verify_token_hash(&plaintext, &h));
        assert!(!verify_token_hash("cryp_wrong", &h));
    }

    #[test]
    fn verify_token_hash_rejects_malformed_phc() {
        assert!(!verify_token_hash("cryp_x", "not-a-phc-string"));
    }

    #[test]
    fn token_sha256_is_deterministic_and_32_bytes() {
        let t = random_token();
        let a = token_sha256(&t);
        let b = token_sha256(&t);
        assert_eq!(a.len(), 32, "SHA-256 must be 32 bytes");
        assert_eq!(a, b, "SHA-256 must be deterministic");
    }

    #[test]
    fn token_sha256_differs_for_different_inputs() {
        let a = token_sha256("cryp_aaa");
        let b = token_sha256("cryp_bbb");
        assert_ne!(a, b);
    }
}
