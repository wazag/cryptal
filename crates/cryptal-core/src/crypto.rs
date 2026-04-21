use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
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
