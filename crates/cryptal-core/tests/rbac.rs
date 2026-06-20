//! Integration tests for Phase 2.C.1 RBAC core.
//!
//! Test coverage:
//! - Role::parse / as_str round-trip and rejection of unknowns.
//! - role_capabilities exhaustive assertions per role.
//! - fresh identity has empty effective_capabilities (deny by default).
//! - assign owner → effective_capabilities = [*:*:*].
//! - assign member on project A → correct caps on A, empty on B (isolation).
//! - instance owner → effective on any project = [*:*:*].
//! - viewer is read-only; removal clears caps.
//! - duplicate assign → CoreError::Invalid.
//! - audit rows recorded for assign and revoke.

use cryptal_core::crypto::Key32;
use cryptal_core::{CoreError, Role, Storage, role_capabilities};
use tempfile::tempdir;

// ── Helpers ──────────────────────────────────────────────────────────────────

fn new_store() -> (tempfile::TempDir, Storage) {
    let dir = tempdir().unwrap();
    let s = Storage::open(dir.path().join("cryptal.db"), Key32::random()).unwrap();
    (dir, s)
}

/// Create an identity with the `user` kind (seeded by V004).
fn make_identity(s: &Storage, name: &str) -> String {
    s.create_identity(name, "user", None).unwrap().id
}

/// Create a project and return its slug.
fn make_project(s: &Storage, slug: &str) -> String {
    s.create_project(slug, slug, None).unwrap().slug
}

// ── Role enum ────────────────────────────────────────────────────────────────

#[test]
fn role_parse_and_as_str_round_trip() {
    for (s, role) in [
        ("owner", Role::Owner),
        ("admin", Role::Admin),
        ("member", Role::Member),
        ("viewer", Role::Viewer),
    ] {
        assert_eq!(Role::parse(s).unwrap(), role, "parse '{s}'");
        assert_eq!(role.as_str(), s, "as_str for {role:?}");
    }
}

#[test]
fn role_parse_rejects_unknown() {
    assert!(matches!(
        Role::parse("superuser"),
        Err(CoreError::Invalid(_))
    ));
    assert!(matches!(Role::parse(""), Err(CoreError::Invalid(_))));
    assert!(matches!(Role::parse("Owner"), Err(CoreError::Invalid(_))));
}

// ── role_capabilities (exhaustive) ───────────────────────────────────────────

fn cap_strings(role: Role) -> Vec<String> {
    role_capabilities(role)
        .into_iter()
        .map(|c| c.as_string())
        .collect()
}

#[test]
fn owner_capabilities_are_wildcard() {
    assert_eq!(cap_strings(Role::Owner), vec!["*:*:*"]);
}

#[test]
fn admin_capabilities_exact() {
    let caps = cap_strings(Role::Admin);
    // Content domains: full CRUD.
    for domain in &["secrets", "environments", "folders", "tags", "imports"] {
        for action in &["read", "write", "delete"] {
            let cap = format!("{domain}:*:{action}");
            assert!(caps.contains(&cap), "admin missing {cap}: {caps:?}");
        }
    }
    // Audit: read only.
    assert!(caps.contains(&"audit:*:read".to_string()));
    assert!(!caps.contains(&"audit:*:write".to_string()));
    // Members management (wildcard action).
    assert!(caps.contains(&"members:*:*".to_string()));
    // No identity/token management.
    assert!(!caps.iter().any(|c| c.starts_with("identities:")));
    assert!(!caps.iter().any(|c| c.starts_with("tokens:")));
    // Not a wildcard.
    assert!(!caps.contains(&"*:*:*".to_string()));
}

#[test]
fn member_capabilities_exact() {
    let caps = cap_strings(Role::Member);
    // Secrets: full CRUD.
    assert!(caps.contains(&"secrets:*:read".to_string()));
    assert!(caps.contains(&"secrets:*:write".to_string()));
    assert!(caps.contains(&"secrets:*:delete".to_string()));
    // Structural: read only.
    for domain in &["environments", "folders", "tags"] {
        let cap = format!("{domain}:*:read");
        assert!(caps.contains(&cap), "member missing {cap}: {caps:?}");
        assert!(
            !caps.contains(&format!("{domain}:*:write")),
            "member must not write {domain}"
        );
    }
    // No members management, no audit.
    assert!(!caps.contains(&"members:*:admin".to_string()));
    assert!(!caps.iter().any(|c| c.starts_with("audit:")));
}

#[test]
fn viewer_capabilities_read_only() {
    let caps = cap_strings(Role::Viewer);
    // Every cap must be read.
    for c in &caps {
        assert!(c.ends_with(":read"), "viewer got non-read cap: {c}");
    }
    // Coverage: secrets, environments, folders, tags, imports, audit.
    for domain in &[
        "secrets",
        "environments",
        "folders",
        "tags",
        "imports",
        "audit",
    ] {
        let cap = format!("{domain}:*:read");
        assert!(caps.contains(&cap), "viewer missing {cap}: {caps:?}");
    }
    // No management.
    assert!(!caps.contains(&"members:*:admin".to_string()));
}

// ── Fresh identity: deny by default ──────────────────────────────────────────

#[test]
fn fresh_identity_has_empty_effective_capabilities() {
    // A new identity created after V007 has NO role assignments (bootstrap only
    // covers identities that existed AT migration time; in a fresh test DB
    // there are none at migration time, so the bootstrap INSERT is a no-op).
    let (_d, s) = new_store();
    let id = make_identity(&s, "alice");

    let caps = s.effective_capabilities(&id, None).unwrap();
    assert!(
        caps.is_empty(),
        "fresh identity must have no capabilities: {caps:?}"
    );
}

#[test]
fn fresh_identity_has_empty_caps_in_project_scope() {
    let (_d, s) = new_store();
    let id = make_identity(&s, "alice");
    let proj = make_project(&s, "proj-a");

    let caps = s.effective_capabilities(&id, Some(&proj)).unwrap();
    assert!(caps.is_empty(), "fresh identity must have no project caps");
}

// ── Assign owner: full wildcard caps ─────────────────────────────────────────

#[test]
fn assign_owner_gives_wildcard_caps() {
    let (_d, s) = new_store();
    let id = make_identity(&s, "alice");

    s.assign_role(&id, None, Role::Owner, None).unwrap();

    let caps = s.effective_capabilities(&id, None).unwrap();
    assert_eq!(
        caps.iter().map(|c| c.as_string()).collect::<Vec<_>>(),
        vec!["*:*:*"],
        "owner must yield *:*:*"
    );
}

// ── Instance owner effective on any project ───────────────────────────────────

#[test]
fn instance_owner_is_effective_on_any_project() {
    let (_d, s) = new_store();
    let id = make_identity(&s, "alice");
    let proj = make_project(&s, "proj-a");

    s.assign_role(&id, None, Role::Owner, None).unwrap();

    // Instance scope applies even when querying a specific project.
    let caps = s.effective_capabilities(&id, Some(&proj)).unwrap();
    assert_eq!(
        caps.iter().map(|c| c.as_string()).collect::<Vec<_>>(),
        vec!["*:*:*"]
    );
}

// ── Cross-project isolation ────────────────────────────────────────────────────

#[test]
fn member_on_project_a_has_no_caps_on_project_b() {
    let (_d, s) = new_store();
    let id = make_identity(&s, "alice");
    let proj_a = make_project(&s, "proj-a");
    let proj_b = make_project(&s, "proj-b");

    s.assign_role(&id, Some(&proj_a), Role::Member, None)
        .unwrap();

    // Has caps on project A.
    let caps_a = s.effective_capabilities(&id, Some(&proj_a)).unwrap();
    assert!(
        caps_a.iter().any(|c| c.as_string() == "secrets:*:write"),
        "member on proj-a must be able to write secrets: {caps_a:?}"
    );

    // Zero caps on project B — cross-project isolation.
    let caps_b = s.effective_capabilities(&id, Some(&proj_b)).unwrap();
    assert!(
        caps_b.is_empty(),
        "member on proj-a must have no caps on proj-b: {caps_b:?}"
    );
}

#[test]
fn member_has_no_members_admin_cap() {
    let (_d, s) = new_store();
    let id = make_identity(&s, "alice");
    let proj = make_project(&s, "proj-a");

    s.assign_role(&id, Some(&proj), Role::Member, None).unwrap();

    let caps = s.effective_capabilities(&id, Some(&proj)).unwrap();
    assert!(
        !caps.iter().any(|c| c.as_string() == "members:*:admin"),
        "member must not have members:*:admin: {caps:?}"
    );
}

// ── Viewer ────────────────────────────────────────────────────────────────────

#[test]
fn viewer_has_only_read_caps() {
    let (_d, s) = new_store();
    let id = make_identity(&s, "alice");
    let proj = make_project(&s, "proj-a");

    s.assign_role(&id, Some(&proj), Role::Viewer, None).unwrap();

    let caps = s.effective_capabilities(&id, Some(&proj)).unwrap();
    assert!(!caps.is_empty(), "viewer must have some caps");
    for c in &caps {
        assert!(
            c.as_string().ends_with(":read"),
            "viewer got non-read cap: {}",
            c.as_string()
        );
    }
}

// ── remove_role clears caps ───────────────────────────────────────────────────

#[test]
fn remove_role_clears_effective_capabilities() {
    let (_d, s) = new_store();
    let id = make_identity(&s, "alice");

    s.assign_role(&id, None, Role::Owner, None).unwrap();
    assert!(!s.effective_capabilities(&id, None).unwrap().is_empty());

    let removed = s.remove_role(&id, None, Some(Role::Owner), None).unwrap();
    assert_eq!(removed, 1, "should have removed exactly one row");

    let caps = s.effective_capabilities(&id, None).unwrap();
    assert!(
        caps.is_empty(),
        "caps must be empty after removal: {caps:?}"
    );
}

#[test]
fn remove_role_none_role_removes_all_in_scope() {
    let (_d, s) = new_store();
    let id = make_identity(&s, "alice");
    let proj = make_project(&s, "proj-a");

    // Assign two different roles in the same project scope.
    s.assign_role(&id, Some(&proj), Role::Admin, None).unwrap();
    s.assign_role(&id, Some(&proj), Role::Viewer, None).unwrap();

    let removed = s.remove_role(&id, Some(&proj), None, None).unwrap();
    assert_eq!(removed, 2, "both project-scope rows must be removed");

    assert!(
        s.effective_capabilities(&id, Some(&proj))
            .unwrap()
            .is_empty()
    );
}

// ── Duplicate assign → Invalid ────────────────────────────────────────────────

#[test]
fn assign_duplicate_role_returns_invalid() {
    let (_d, s) = new_store();
    let id = make_identity(&s, "alice");

    s.assign_role(&id, None, Role::Member, None).unwrap();
    let err = s.assign_role(&id, None, Role::Member, None).unwrap_err();
    assert!(
        matches!(err, CoreError::Invalid(_)),
        "duplicate assign must be Invalid, got: {err:?}"
    );
}

// ── list_role_assignments ─────────────────────────────────────────────────────

#[test]
fn list_role_assignments_by_identity() {
    let (_d, s) = new_store();
    let alice = make_identity(&s, "alice");
    let bob = make_identity(&s, "bob");
    let proj = make_project(&s, "proj-a");

    s.assign_role(&alice, None, Role::Owner, None).unwrap();
    s.assign_role(&alice, Some(&proj), Role::Admin, None)
        .unwrap();
    s.assign_role(&bob, None, Role::Viewer, None).unwrap();

    let alice_assigns = s.list_role_assignments(Some(&alice), None).unwrap();
    assert_eq!(alice_assigns.len(), 2, "alice should have 2 assignments");
    assert!(alice_assigns.iter().all(|a| a.identity_id == alice));

    let bob_assigns = s.list_role_assignments(Some(&bob), None).unwrap();
    assert_eq!(bob_assigns.len(), 1);
}

#[test]
fn list_role_assignments_by_project() {
    let (_d, s) = new_store();
    let alice = make_identity(&s, "alice");
    let bob = make_identity(&s, "bob");
    let proj = make_project(&s, "proj-a");

    s.assign_role(&alice, Some(&proj), Role::Admin, None)
        .unwrap();
    s.assign_role(&bob, Some(&proj), Role::Viewer, None)
        .unwrap();
    s.assign_role(&alice, None, Role::Owner, None).unwrap(); // instance scope — not this proj

    let proj_assigns = s.list_role_assignments(None, Some(&proj)).unwrap();
    assert_eq!(
        proj_assigns.len(),
        2,
        "should be 2 project-scoped assignments"
    );
}

// ── Audit events ─────────────────────────────────────────────────────────────

fn last_audit_action(_s: &Storage, dir: &std::path::Path) -> String {
    use rusqlite::Connection;
    Connection::open(dir.join("cryptal.db"))
        .unwrap()
        .query_row(
            "SELECT action FROM audit_log ORDER BY rowid DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap()
}

#[test]
fn assign_role_records_audit_event() {
    let (dir, s) = new_store();
    let id = make_identity(&s, "alice");

    s.assign_role(&id, None, Role::Admin, Some("actor-1"))
        .unwrap();

    assert_eq!(
        last_audit_action(&s, dir.path()),
        "role:assign",
        "must audit role:assign"
    );
}

#[test]
fn remove_role_records_audit_event() {
    let (dir, s) = new_store();
    let id = make_identity(&s, "alice");

    s.assign_role(&id, None, Role::Admin, None).unwrap();
    s.remove_role(&id, None, Some(Role::Admin), Some("actor-2"))
        .unwrap();

    assert_eq!(
        last_audit_action(&s, dir.path()),
        "role:revoke",
        "must audit role:revoke"
    );
}

// ── Instance + project scope union ───────────────────────────────────────────

#[test]
fn instance_and_project_roles_union() {
    let (_d, s) = new_store();
    let id = make_identity(&s, "alice");
    let proj = make_project(&s, "proj-a");

    // Viewer at instance scope + Admin at project scope.
    s.assign_role(&id, None, Role::Viewer, None).unwrap();
    s.assign_role(&id, Some(&proj), Role::Admin, None).unwrap();

    let caps = s.effective_capabilities(&id, Some(&proj)).unwrap();
    let cap_strings: Vec<String> = caps.iter().map(|c| c.as_string()).collect();

    // From Viewer (instance): audit:*:read (etc.) AND from Admin (project): members:*:*
    assert!(
        cap_strings.contains(&"members:*:*".to_string()),
        "admin role's members:*:* missing: {cap_strings:?}"
    );
    assert!(
        cap_strings.contains(&"secrets:*:read".to_string()),
        "viewer's secrets:*:read missing: {cap_strings:?}"
    );
    // Deduplication: no duplicates.
    let mut sorted = cap_strings.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(
        sorted.len(),
        cap_strings.len(),
        "effective_capabilities must not contain duplicates: {cap_strings:?}"
    );
}

// ── V007 bootstrap: fresh DB has no pre-existing identities ──────────────────

#[test]
fn v007_bootstrap_does_not_assign_roles_to_post_migration_identities() {
    // In a fresh test DB, migrations run on an empty `identity` table, so the
    // bootstrap INSERT produces zero rows. Any identity created afterwards has
    // no assignment and starts with empty effective_capabilities.
    let (_d, s) = new_store();
    let id = make_identity(&s, "post-migration-user");

    let assignments = s.list_role_assignments(Some(&id), None).unwrap();
    assert!(
        assignments.is_empty(),
        "post-migration identity must have no bootstrap assignments: {assignments:?}"
    );

    let caps = s.effective_capabilities(&id, None).unwrap();
    assert!(
        caps.is_empty(),
        "post-migration identity must have no capabilities: {caps:?}"
    );
}
