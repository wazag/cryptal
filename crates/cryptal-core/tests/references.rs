use cryptal_core::{FolderPath, Storage, crypto::Key32};
use tempfile::tempdir;

fn store() -> (tempfile::TempDir, Storage) {
    let dir = tempdir().unwrap();
    let s = Storage::open(dir.path().join("cryptal.db"), Key32::random()).unwrap();
    s.create_project("myapp", "My App", None).unwrap();
    // dev, staging, prod envs are auto-created
    // root folder is auto-created for each env
    // create /svc folder in dev
    s.create_folder("myapp", "dev", &FolderPath::root(), "svc", None)
        .unwrap();
    (dir, s)
}

fn p(s: &str) -> FolderPath {
    FolderPath::parse(s).unwrap()
}

#[test]
fn single_ref_expands() {
    let (_dir, s) = store();
    s.put_secret(
        "myapp",
        "dev",
        &FolderPath::root(),
        "HOST",
        "db.internal",
        None,
        None,
    )
    .unwrap();
    s.put_secret(
        "myapp",
        "dev",
        &FolderPath::root(),
        "URL",
        "${HOST}",
        None,
        None,
    )
    .unwrap();
    let sec = s
        .get_secret_expanded("myapp", "dev", "/", "URL", false, None)
        .unwrap();
    assert_eq!(sec.value, "db.internal");
}

#[test]
fn nested_chain() {
    let (_dir, s) = store();
    s.put_secret(
        "myapp",
        "dev",
        &FolderPath::root(),
        "C",
        "final",
        None,
        None,
    )
    .unwrap();
    s.put_secret("myapp", "dev", &FolderPath::root(), "B", "${C}", None, None)
        .unwrap();
    s.put_secret("myapp", "dev", &FolderPath::root(), "A", "${B}", None, None)
        .unwrap();
    let sec = s
        .get_secret_expanded("myapp", "dev", "/", "A", false, None)
        .unwrap();
    assert_eq!(sec.value, "final");
}

#[test]
fn cycle_ab_errors() {
    let (_dir, s) = store();
    s.put_secret("myapp", "dev", &FolderPath::root(), "A", "${B}", None, None)
        .unwrap();
    s.put_secret("myapp", "dev", &FolderPath::root(), "B", "${A}", None, None)
        .unwrap();
    let err = s
        .get_secret_expanded("myapp", "dev", "/", "A", false, None)
        .unwrap_err();
    assert!(
        err.to_string().contains("cycle"),
        "expected cycle error, got: {err}"
    );
}

#[test]
fn self_ref_errors() {
    let (_dir, s) = store();
    s.put_secret("myapp", "dev", &FolderPath::root(), "A", "${A}", None, None)
        .unwrap();
    let err = s
        .get_secret_expanded("myapp", "dev", "/", "A", false, None)
        .unwrap_err();
    assert!(
        err.to_string().contains("cycle"),
        "expected cycle error, got: {err}"
    );
}

#[test]
fn missing_target_errors() {
    let (_dir, s) = store();
    s.put_secret(
        "myapp",
        "dev",
        &FolderPath::root(),
        "URL",
        "${MISSING}",
        None,
        None,
    )
    .unwrap();
    let err = s
        .get_secret_expanded("myapp", "dev", "/", "URL", false, None)
        .unwrap_err();
    assert!(
        err.to_string().contains("unresolved reference"),
        "expected unresolved error, got: {err}"
    );
}

#[test]
fn literal_non_grammar_passthrough() {
    let (_dir, s) = store();
    // "not a ref" has a space → parse_reference returns None → leave literal
    s.put_secret(
        "myapp",
        "dev",
        &FolderPath::root(),
        "VALUE",
        "${not a ref}",
        None,
        None,
    )
    .unwrap();
    let sec = s
        .get_secret_expanded("myapp", "dev", "/", "VALUE", false, None)
        .unwrap();
    assert_eq!(sec.value, "${not a ref}");
}

#[test]
fn escape_passthrough() {
    let (_dir, s) = store();
    s.put_secret(
        "myapp",
        "dev",
        &FolderPath::root(),
        "HOST",
        "db.internal",
        None,
        None,
    )
    .unwrap();
    s.put_secret(
        "myapp",
        "dev",
        &FolderPath::root(),
        "VALUE",
        "$${HOST}",
        None,
        None,
    )
    .unwrap();
    let sec = s
        .get_secret_expanded("myapp", "dev", "/", "VALUE", false, None)
        .unwrap();
    assert_eq!(sec.value, "${HOST}");
}

#[test]
fn multiple_refs_in_one_value() {
    let (_dir, s) = store();
    s.put_secret(
        "myapp",
        "dev",
        &FolderPath::root(),
        "A",
        "hello",
        None,
        None,
    )
    .unwrap();
    s.put_secret(
        "myapp",
        "dev",
        &FolderPath::root(),
        "B",
        "world",
        None,
        None,
    )
    .unwrap();
    s.put_secret(
        "myapp",
        "dev",
        &FolderPath::root(),
        "MSG",
        "${A} ${B}",
        None,
        None,
    )
    .unwrap();
    let sec = s
        .get_secret_expanded("myapp", "dev", "/", "MSG", false, None)
        .unwrap();
    assert_eq!(sec.value, "hello world");
}

#[test]
fn cross_env_ref() {
    let (_dir, s) = store();
    // staging env is auto-created, but we need /svc folder in staging
    s.create_folder("myapp", "staging", &FolderPath::root(), "svc", None)
        .unwrap();
    s.put_secret(
        "myapp",
        "staging",
        &p("/svc"),
        "HOST",
        "stage-db",
        None,
        None,
    )
    .unwrap();
    s.put_secret(
        "myapp",
        "dev",
        &p("/svc"),
        "URL",
        "${staging:/svc/HOST}",
        None,
        None,
    )
    .unwrap();
    let sec = s
        .get_secret_expanded("myapp", "dev", "/svc", "URL", false, None)
        .unwrap();
    assert_eq!(sec.value, "stage-db");
}

#[test]
fn absolute_path_ref() {
    let (_dir, s) = store();
    s.put_secret("myapp", "dev", &p("/svc"), "HOST", "pg.host", None, None)
        .unwrap();
    s.put_secret(
        "myapp",
        "dev",
        &FolderPath::root(),
        "URL",
        "${/svc/HOST}",
        None,
        None,
    )
    .unwrap();
    let sec = s
        .get_secret_expanded("myapp", "dev", "/", "URL", false, None)
        .unwrap();
    assert_eq!(sec.value, "pg.host");
}

#[test]
fn sibling_refs_no_false_cycle() {
    let (_dir, s) = store();
    s.put_secret("myapp", "dev", &FolderPath::root(), "A", "aval", None, None)
        .unwrap();
    s.put_secret("myapp", "dev", &FolderPath::root(), "B", "bval", None, None)
        .unwrap();
    s.put_secret(
        "myapp",
        "dev",
        &FolderPath::root(),
        "MSG",
        "${A} and ${B}",
        None,
        None,
    )
    .unwrap();
    let sec = s
        .get_secret_expanded("myapp", "dev", "/", "MSG", false, None)
        .unwrap();
    assert_eq!(sec.value, "aval and bval");
}

#[test]
fn depth_cap_exceeded_errors() {
    let (_dir, s) = store();
    // A long non-cyclic chain S0 -> S1 -> ... -> S40 (all distinct, so cycle
    // detection never fires); expanding S0 must hit the depth cap (32) first.
    for i in 0..40 {
        let value = format!("${{S{}}}", i + 1);
        s.put_secret(
            "myapp",
            "dev",
            &FolderPath::root(),
            &format!("S{i}"),
            &value,
            None,
            None,
        )
        .unwrap();
    }
    s.put_secret("myapp", "dev", &FolderPath::root(), "S40", "x", None, None)
        .unwrap();
    let err = s
        .get_secret_expanded("myapp", "dev", "/", "S0", false, None)
        .unwrap_err();
    assert!(
        err.to_string().contains("depth"),
        "expected depth-cap error, got: {err}"
    );
}

#[test]
fn bare_env_ref_resolves_in_other_env_same_folder() {
    let (_dir, s) = store();
    // Bare `${env:NAME}` form: different env, the referrer's folder (root here).
    s.put_secret(
        "myapp",
        "staging",
        &FolderPath::root(),
        "TOKEN",
        "stg-secret",
        None,
        None,
    )
    .unwrap();
    s.put_secret(
        "myapp",
        "dev",
        &FolderPath::root(),
        "REF",
        "${staging:TOKEN}",
        None,
        None,
    )
    .unwrap();
    let sec = s
        .get_secret_expanded("myapp", "dev", "/", "REF", false, None)
        .unwrap();
    assert_eq!(sec.value, "stg-secret");
}
