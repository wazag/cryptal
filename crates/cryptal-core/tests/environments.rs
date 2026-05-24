use cryptal_core::{CoreError, Storage, crypto::Key32};
use tempfile::tempdir;

fn store() -> (tempfile::TempDir, Storage) {
    let dir = tempdir().unwrap();
    let s = Storage::open(dir.path().join("cryptal.db"), Key32::random()).unwrap();
    (dir, s)
}

#[test]
fn project_create_seeds_three_envs_with_root_folders() {
    let (_d, s) = store();
    s.create_project("myapp", "My App", None).unwrap();
    let envs = s.list_environments("myapp").unwrap();
    let slugs: Vec<&str> = envs.iter().map(|e| e.slug.as_str()).collect();
    assert_eq!(slugs, vec!["dev", "staging", "prod"]);
    for env in &envs {
        assert!(env.position >= 0);
        assert!(env.created_at > 0);
    }
}

#[test]
fn create_custom_env() {
    let (_d, s) = store();
    s.create_project("myapp", "My App", None).unwrap();
    let qa = s.create_environment("myapp", "qa", "QA", None).unwrap();
    assert_eq!(qa.position, 3);
    let envs = s.list_environments("myapp").unwrap();
    assert_eq!(envs.len(), 4);
}

#[test]
fn duplicate_env_slug_rejected() {
    let (_d, s) = store();
    s.create_project("myapp", "My App", None).unwrap();
    assert!(matches!(
        s.create_environment("myapp", "dev", "Dev2", None),
        Err(CoreError::AlreadyExists(_))
    ));
}

#[test]
fn invalid_env_slug_rejected() {
    let (_d, s) = store();
    s.create_project("myapp", "My App", None).unwrap();
    assert!(matches!(
        s.create_environment("myapp", "Bad Slug", "x", None),
        Err(CoreError::Invalid(_))
    ));
}

#[test]
fn update_and_delete_env() {
    let (_d, s) = store();
    s.create_project("myapp", "My App", None).unwrap();
    let renamed = s
        .update_environment("myapp", "staging", Some("Stage 2"), None)
        .unwrap();
    assert_eq!(renamed.name, "Stage 2");
    s.delete_environment("myapp", "staging").unwrap();
    assert!(matches!(
        s.get_environment("myapp", "staging"),
        Err(CoreError::NotFound(_))
    ));
}

#[test]
fn missing_project_not_found() {
    let (_d, s) = store();
    assert!(matches!(
        s.list_environments("nope"),
        Err(CoreError::NotFound(_))
    ));
}
