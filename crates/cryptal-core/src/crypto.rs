use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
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
        getrandom::getrandom(&mut k).expect("getrandom failed");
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
        getrandom::getrandom(&mut nonce_bytes)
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
