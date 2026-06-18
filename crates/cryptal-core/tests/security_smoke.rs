//! Security smoke harness — asserts three crypto-integrity properties:
//!
//! 1. Wrong Root Key cannot decrypt (KMS key unwrap fails at open time).
//! 2. AAD tamper / ciphertext swap is detected (AEAD rejects it).
//! 3. Plaintext is NOT stored at rest in the DB.

use cryptal_core::{FolderPath, Storage, crypto::Key32};
use rusqlite::{Connection, params};
use tempfile::tempdir;

fn p(s: &str) -> FolderPath {
    FolderPath::parse(s).unwrap()
}

// ────────────────────────────────────────────────────────────────────────────
// Property 1: Wrong Root Key cannot decrypt.
// ────────────────────────────────────────────────────────────────────────────

#[test]
fn wrong_root_key_cannot_decrypt() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("cryptal.db");

    // --- Phase A: create DB with RK_A ---
    let rk_a = Key32::random();
    {
        let s = Storage::open(&db_path, rk_a).unwrap();
        s.create_project("acme", "Acme", None).unwrap();
        s.create_folder("acme", "prod", &FolderPath::root(), "db", None)
            .unwrap();
        s.put_secret(
            "acme",
            "prod",
            &p("/db"),
            "api-key",
            "super-secret-value",
            None,
            None,
        )
        .unwrap();
    } // Storage dropped; file flushed.

    // --- Phase B: attempt to open with a DIFFERENT RK_B ---
    let rk_b = Key32::random();
    let result = Storage::open(&db_path, rk_b);

    // Opening itself fails (KMS key unwrap is attempted at open time).
    assert!(
        result.is_err(),
        "Storage::open with wrong RK must fail — plaintext must NEVER be recoverable"
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Property 2: AAD tamper / ciphertext swap is detected.
// ────────────────────────────────────────────────────────────────────────────

#[test]
fn aad_tamper_detected_cross_secret_swap() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("cryptal.db");
    let rk = Key32::random();

    // Create two secrets with distinct values.
    {
        let s = Storage::open(&db_path, rk.clone()).unwrap();
        s.create_project("acme", "Acme", None).unwrap();
        s.create_folder("acme", "prod", &FolderPath::root(), "db", None)
            .unwrap();
        s.put_secret(
            "acme",
            "prod",
            &p("/db"),
            "alpha",
            "value-alpha",
            None,
            None,
        )
        .unwrap();
        s.put_secret("acme", "prod", &p("/db"), "beta", "value-beta", None, None)
            .unwrap();
    }

    // Swap the ciphertexts of alpha and beta at the raw DB level.
    {
        let conn = Connection::open(&db_path).unwrap();
        // Fetch both rows from secret_version.
        let (id_a, ct_a, nonce_a): (String, Vec<u8>, Vec<u8>) = conn
            .query_row(
                "SELECT sv.id, sv.value_ct, sv.value_nonce
                   FROM secret_version sv
                   JOIN secret s ON s.id = sv.secret_id
                  WHERE s.name = 'alpha'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        let (id_b, ct_b, nonce_b): (String, Vec<u8>, Vec<u8>) = conn
            .query_row(
                "SELECT sv.id, sv.value_ct, sv.value_nonce
                   FROM secret_version sv
                   JOIN secret s ON s.id = sv.secret_id
                  WHERE s.name = 'beta'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();

        // Swap: write alpha's ct into beta's row and vice-versa.
        conn.execute(
            "UPDATE secret_version SET value_ct = ?1, value_nonce = ?2 WHERE id = ?3",
            params![ct_b, nonce_b, id_a],
        )
        .unwrap();
        conn.execute(
            "UPDATE secret_version SET value_ct = ?1, value_nonce = ?2 WHERE id = ?3",
            params![ct_a, nonce_a, id_b],
        )
        .unwrap();
        // Also swap the live secret rows.
        conn.execute(
            "UPDATE secret SET value_ct = ?1, value_nonce = ?2 WHERE name = 'alpha'",
            params![ct_b, nonce_b],
        )
        .unwrap();
        conn.execute(
            "UPDATE secret SET value_ct = ?1, value_nonce = ?2 WHERE name = 'beta'",
            params![ct_a, nonce_a],
        )
        .unwrap();
    }

    // Reopen with the correct RK; reading should fail because AAD is bound to secret_id+version.
    let s = Storage::open(&db_path, rk).unwrap();
    let res_alpha = s.get_secret("acme", "prod", &p("/db"), "alpha", false, false);
    let res_beta = s.get_secret("acme", "prod", &p("/db"), "beta", false, false);

    assert!(
        res_alpha.is_err(),
        "swapped ciphertext for 'alpha' must fail AEAD verification — got plaintext instead!"
    );
    assert!(
        res_beta.is_err(),
        "swapped ciphertext for 'beta' must fail AEAD verification — got plaintext instead!"
    );
}

#[test]
fn aad_tamper_detected_single_byte_flip() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("cryptal.db");
    let rk = Key32::random();

    {
        let s = Storage::open(&db_path, rk.clone()).unwrap();
        s.create_project("acme", "Acme", None).unwrap();
        s.create_folder("acme", "prod", &FolderPath::root(), "db", None)
            .unwrap();
        s.put_secret("acme", "prod", &p("/db"), "pass", "hunter2", None, None)
            .unwrap();
    }

    // Flip a byte in the ciphertext of the secret_version row.
    {
        let conn = Connection::open(&db_path).unwrap();
        let (sv_id, mut ct): (String, Vec<u8>) = conn
            .query_row("SELECT id, value_ct FROM secret_version LIMIT 1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        ct[0] ^= 0xFF;
        conn.execute(
            "UPDATE secret_version SET value_ct = ?1 WHERE id = ?2",
            params![ct, sv_id],
        )
        .unwrap();
        // Also flip the live secret row.
        let (sec_id, mut live_ct): (String, Vec<u8>) = conn
            .query_row("SELECT id, value_ct FROM secret LIMIT 1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        live_ct[0] ^= 0xFF;
        conn.execute(
            "UPDATE secret SET value_ct = ?1 WHERE id = ?2",
            params![live_ct, sec_id],
        )
        .unwrap();
    }

    let s = Storage::open(&db_path, rk).unwrap();
    let result = s.get_secret("acme", "prod", &p("/db"), "pass", false, false);
    assert!(
        result.is_err(),
        "byte-flipped ciphertext must fail AEAD — must not return wrong or corrupted plaintext!"
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Property 3: Plaintext is NOT stored at rest.
// ────────────────────────────────────────────────────────────────────────────

#[test]
fn plaintext_not_present_at_rest() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("cryptal.db");
    let rk = Key32::random();
    let known_plaintext = "SUPERSECRET_CANARY_VALUE_XYZ";

    {
        let s = Storage::open(&db_path, rk).unwrap();
        s.create_project("acme", "Acme", None).unwrap();
        s.create_folder("acme", "prod", &FolderPath::root(), "db", None)
            .unwrap();
        s.put_secret(
            "acme",
            "prod",
            &p("/db"),
            "canary",
            known_plaintext,
            None,
            None,
        )
        .unwrap();
    }

    // Read the raw DB file as bytes and search for the plaintext substring.
    let raw_bytes = std::fs::read(&db_path).unwrap();
    let plaintext_bytes = known_plaintext.as_bytes();

    // Use a window search.
    let found = raw_bytes
        .windows(plaintext_bytes.len())
        .any(|w| w == plaintext_bytes);

    assert!(
        !found,
        "plaintext '{}' was found in the raw DB file — \
         THIS IS A REAL SECURITY FINDING. The value is stored in cleartext!",
        known_plaintext
    );
}
