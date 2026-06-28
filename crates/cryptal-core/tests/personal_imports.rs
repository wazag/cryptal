/// Integration tests for issue #39: personal overrides composed through the import resolver.
///
/// Precedence under test (highest to lowest):
///   local personal > local shared > imported (personal-or-shared at the source folder)
use cryptal_core::{
    CreateFolderImportOptions, FolderPath, ListSecretsOptions, PutPersonalSecretOptions, Storage,
    crypto::Key32,
};
use tempfile::tempdir;

fn fp(s: &str) -> FolderPath {
    FolderPath::parse(s).unwrap()
}

/// Stand up a project with two environments, each having a root folder.
/// Returns (dir, storage, alice_id, bob_id).
fn setup() -> (tempfile::TempDir, Storage, String, String) {
    let dir = tempdir().unwrap();
    let s = Storage::open(dir.path().join("cryptal.db"), Key32::random()).unwrap();
    // create_project auto-creates dev/staging/prod environments with a root folder.
    s.create_project("proj", "Test Project", None).unwrap();
    let alice = s.create_identity("alice", "user", None).unwrap();
    let bob = s.create_identity("bob", "user", None).unwrap();
    (dir, s, alice.id, bob.id)
}

// ── helper: shared secret at a location ─────────────────────────────────────

fn put_shared(s: &Storage, env: &str, path: &str, name: &str, value: &str) {
    s.put_secret("proj", env, &fp(path), name, value, None, None)
        .unwrap();
}

fn put_personal(s: &Storage, env: &str, path: &str, name: &str, value: &str, owner: &str) {
    s.put_personal_secret(
        "proj",
        env,
        PutPersonalSecretOptions {
            path: &fp(path),
            name,
            value,
            comment: None,
            owner_identity_id: owner,
            actor_id: None,
        },
    )
    .unwrap();
}

// ── 1. Alice personal override on an imported secret ────────────────────────
// dev/root imports from staging/root.
// staging has shared X=shared-val.
// alice has personal X=alice-val at staging (the source location).
// Expected:
//   resolve(viewer=alice, include_imports=true)  → alice-val, is_personal=true
//   resolve(viewer=bob,   include_imports=true)  → shared-val, is_personal=false
//   resolve(viewer=None,  include_imports=true)  → shared-val, is_personal=false
#[test]
fn alice_personal_shadows_imported_shared() {
    let (_dir, s, alice_id, bob_id) = setup();
    // Import dev/root ← staging/root.
    s.create_folder_import(
        "proj",
        "dev",
        CreateFolderImportOptions {
            parent_path: &fp("/"),
            source_env: "staging",
            source_path: &fp("/"),
            recursive: false,
            position: None,
            actor_id: None,
        },
    )
    .unwrap();

    put_shared(&s, "staging", "/", "X", "shared-val");
    put_personal(&s, "staging", "/", "X", "alice-val", &alice_id);

    // Alice → personal value from the source folder, carried through import.
    let (sec, is_personal) = s
        .get_secret_resolved("proj", "dev", &fp("/"), "X", Some(&alice_id), true)
        .unwrap();
    assert_eq!(
        sec.value, "alice-val",
        "alice should see her personal override"
    );
    assert!(is_personal, "is_personal must be true for alice");

    // Bob → shared value (no personal override).
    let (sec_b, is_personal_b) = s
        .get_secret_resolved("proj", "dev", &fp("/"), "X", Some(&bob_id), true)
        .unwrap();
    assert_eq!(sec_b.value, "shared-val", "bob should see the shared value");
    assert!(!is_personal_b, "is_personal must be false for bob");

    // viewer=None → shared value (unchanged behavior).
    let (sec_n, is_personal_n) = s
        .get_secret_resolved("proj", "dev", &fp("/"), "X", None, true)
        .unwrap();
    assert_eq!(
        sec_n.value, "shared-val",
        "viewer=None must see the shared value"
    );
    assert!(!is_personal_n);
}

// ── 2. viewer=None returns identical result to pre-#39 (shared-only) ────────
#[test]
fn viewer_none_unchanged_behavior() {
    let (_dir, s, _, _) = setup();
    s.create_folder_import(
        "proj",
        "dev",
        CreateFolderImportOptions {
            parent_path: &fp("/"),
            source_env: "staging",
            source_path: &fp("/"),
            recursive: false,
            position: None,
            actor_id: None,
        },
    )
    .unwrap();
    put_shared(&s, "staging", "/", "DB_URL", "postgres://staging");

    let (sec, is_personal) = s
        .get_secret_resolved("proj", "dev", &fp("/"), "DB_URL", None, true)
        .unwrap();
    assert_eq!(sec.value, "postgres://staging");
    assert!(!is_personal);
}

// ── 3. Personal override on a local secret still shadows through chain ───────
// dev has a local shared Y=local-shared.
// alice has a personal Y=local-personal at dev.
// Even when include_imports=true the local personal wins.
#[test]
fn local_personal_wins_over_local_shared_with_imports_enabled() {
    let (_dir, s, alice_id, _) = setup();
    // Add an import so the import graph is walked.
    s.create_folder_import(
        "proj",
        "dev",
        CreateFolderImportOptions {
            parent_path: &fp("/"),
            source_env: "staging",
            source_path: &fp("/"),
            recursive: false,
            position: None,
            actor_id: None,
        },
    )
    .unwrap();

    put_shared(&s, "dev", "/", "Y", "local-shared");
    put_personal(&s, "dev", "/", "Y", "local-personal", &alice_id);

    let (sec, is_personal) = s
        .get_secret_resolved("proj", "dev", &fp("/"), "Y", Some(&alice_id), true)
        .unwrap();
    assert_eq!(sec.value, "local-personal");
    assert!(is_personal);
}

// ── 4. Personal-only secret surfaces only for its owner ─────────────────────
// alice has a personal ONLY_ALICE=secret at staging (no shared counterpart).
// alice gets it via import; bob gets NotFound.
#[test]
fn personal_only_secret_surfaces_for_owner_only() {
    let (_dir, s, alice_id, bob_id) = setup();
    s.create_folder_import(
        "proj",
        "dev",
        CreateFolderImportOptions {
            parent_path: &fp("/"),
            source_env: "staging",
            source_path: &fp("/"),
            recursive: false,
            position: None,
            actor_id: None,
        },
    )
    .unwrap();

    // No shared ONLY_ALICE at staging; only alice's personal.
    put_personal(&s, "staging", "/", "ONLY_ALICE", "my-secret", &alice_id);

    // Alice sees it.
    let (sec, is_personal) = s
        .get_secret_resolved("proj", "dev", &fp("/"), "ONLY_ALICE", Some(&alice_id), true)
        .unwrap();
    assert_eq!(sec.value, "my-secret");
    assert!(is_personal);

    // Bob gets NotFound.
    let err_b = s
        .get_secret_resolved("proj", "dev", &fp("/"), "ONLY_ALICE", Some(&bob_id), true)
        .unwrap_err();
    assert!(
        matches!(err_b, cryptal_core::CoreError::NotFound(_)),
        "bob should get NotFound for personal-only secret, got {err_b:?}"
    );

    // viewer=None also gets NotFound.
    let err_n = s
        .get_secret_resolved("proj", "dev", &fp("/"), "ONLY_ALICE", None, true)
        .unwrap_err();
    assert!(matches!(err_n, cryptal_core::CoreError::NotFound(_)));
}

// ── 5. Local secret wins over same-named imported secret ────────────────────
// Existing precedence: local shared > imported shared must hold.
// Local dev/Z=local wins over imported staging/Z=remote.
#[test]
fn local_shared_wins_over_import() {
    let (_dir, s, alice_id, _) = setup();
    s.create_folder_import(
        "proj",
        "dev",
        CreateFolderImportOptions {
            parent_path: &fp("/"),
            source_env: "staging",
            source_path: &fp("/"),
            recursive: false,
            position: None,
            actor_id: None,
        },
    )
    .unwrap();

    put_shared(&s, "staging", "/", "Z", "remote");
    put_shared(&s, "dev", "/", "Z", "local");

    // No viewer — shared wins normally.
    let (sec, _) = s
        .get_secret_resolved("proj", "dev", &fp("/"), "Z", None, true)
        .unwrap();
    assert_eq!(sec.value, "local");

    // Alice with no personal → still gets local shared.
    let (sec_a, is_personal_a) = s
        .get_secret_resolved("proj", "dev", &fp("/"), "Z", Some(&alice_id), true)
        .unwrap();
    assert_eq!(sec_a.value, "local");
    assert!(!is_personal_a);
}

// ── 6. include_imports=false still works (no regression) ────────────────────
#[test]
fn include_imports_false_unchanged() {
    let (_dir, s, alice_id, _) = setup();
    put_shared(&s, "dev", "/", "LOCAL", "local-val");
    put_personal(&s, "dev", "/", "LOCAL", "alice-local", &alice_id);

    // include_imports=false, viewer=alice → personal overrides local shared.
    let (sec, is_personal) = s
        .get_secret_resolved("proj", "dev", &fp("/"), "LOCAL", Some(&alice_id), false)
        .unwrap();
    assert_eq!(sec.value, "alice-local");
    assert!(is_personal);

    // include_imports=false, viewer=None → shared only.
    let (sec_n, is_personal_n) = s
        .get_secret_resolved("proj", "dev", &fp("/"), "LOCAL", None, false)
        .unwrap();
    assert_eq!(sec_n.value, "local-val");
    assert!(!is_personal_n);
}

// ── 7. list_secrets_with_viewer composes personal + imports ─────────────────
#[test]
fn list_secrets_with_viewer_includes_personal_override() {
    let (_dir, s, alice_id, bob_id) = setup();
    s.create_folder_import(
        "proj",
        "dev",
        CreateFolderImportOptions {
            parent_path: &fp("/"),
            source_env: "staging",
            source_path: &fp("/"),
            recursive: false,
            position: None,
            actor_id: None,
        },
    )
    .unwrap();

    put_shared(&s, "staging", "/", "A", "a-shared");
    put_shared(&s, "staging", "/", "B", "b-shared");
    put_personal(&s, "staging", "/", "A", "a-alice", &alice_id);

    // Alice: A should be alice's personal, B should be shared.
    let alice_list = s
        .list_secrets_with_viewer(
            "proj",
            "dev",
            ListSecretsOptions {
                path: &fp("/"),
                recursive: false,
                include_tags: false,
                filter_tags: &[],
                include_imports: true,
                viewer: Some(&alice_id),
            },
        )
        .unwrap();
    let alice_map: std::collections::HashMap<_, _> = alice_list
        .iter()
        .map(|s| (s.name.as_str(), s.value.as_str()))
        .collect();
    assert_eq!(
        alice_map.get("A"),
        Some(&"a-alice"),
        "alice should see her personal A"
    );
    assert_eq!(
        alice_map.get("B"),
        Some(&"b-shared"),
        "alice should see shared B"
    );

    // Bob: both shared.
    let bob_list = s
        .list_secrets_with_viewer(
            "proj",
            "dev",
            ListSecretsOptions {
                path: &fp("/"),
                recursive: false,
                include_tags: false,
                filter_tags: &[],
                include_imports: true,
                viewer: Some(&bob_id),
            },
        )
        .unwrap();
    let bob_map: std::collections::HashMap<_, _> = bob_list
        .iter()
        .map(|s| (s.name.as_str(), s.value.as_str()))
        .collect();
    assert_eq!(bob_map.get("A"), Some(&"a-shared"));
    assert_eq!(bob_map.get("B"), Some(&"b-shared"));

    // viewer=None: both shared.
    let none_list = s
        .list_secrets_with_viewer(
            "proj",
            "dev",
            ListSecretsOptions {
                path: &fp("/"),
                recursive: false,
                include_tags: false,
                filter_tags: &[],
                include_imports: true,
                viewer: None,
            },
        )
        .unwrap();
    let none_map: std::collections::HashMap<_, _> = none_list
        .iter()
        .map(|s| (s.name.as_str(), s.value.as_str()))
        .collect();
    assert_eq!(none_map.get("A"), Some(&"a-shared"));
    assert_eq!(none_map.get("B"), Some(&"b-shared"));
}
