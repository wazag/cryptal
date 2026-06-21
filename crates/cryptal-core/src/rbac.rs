//! Role-based access control: role definitions and capability derivation.
//!
//! `role_capabilities` is the **single source of truth** for every role's
//! permission set. No business logic elsewhere should re-derive or hardcode
//! capability lists; always call this function.

use crate::domain::Capability;
use crate::error::CoreError;

/// The four predefined roles. Custom roles are out of scope for this cut.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    Owner,
    Admin,
    Member,
    Viewer,
}

impl Role {
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Owner => "owner",
            Role::Admin => "admin",
            Role::Member => "member",
            Role::Viewer => "viewer",
        }
    }

    pub fn parse(s: &str) -> crate::Result<Self> {
        match s {
            "owner" => Ok(Role::Owner),
            "admin" => Ok(Role::Admin),
            "member" => Ok(Role::Member),
            "viewer" => Ok(Role::Viewer),
            other => Err(CoreError::Invalid(format!(
                "unknown role '{other}': must be one of owner, admin, member, viewer"
            ))),
        }
    }
}

/// The **single source of truth** for role → capability derivation.
///
/// Domains used:
/// - `secrets`, `environments`, `folders`, `tags`, `imports`, `audit` — the
///   core resource domains (matching the daemon's `required_cap_for` mapping).
/// - `members` — project membership management (maps to the `/members` routes
///   in chunk 2.C.2).
///
/// Resource is always `*` (project-scoping is enforced by the assignment scope,
/// not by narrowing resource names here).
///
/// Owner is represented as a single wildcard `*:*:*` capability, which is the
/// widest possible grant and matches the existing `token_scope_allows` wildcard
/// semantics (domain `*`, action `*`).
pub fn role_capabilities(role: Role) -> Vec<Capability> {
    match role {
        // Owner: full access — represented as a single wildcard capability.
        Role::Owner => vec![cap("*:*:*")],

        // Admin: full CRUD on content domains + member management + audit read.
        // Does NOT include instance-level identity/token management (owner only).
        Role::Admin => vec![
            cap("secrets:*:read"),
            cap("secrets:*:write"),
            cap("secrets:*:delete"),
            cap("environments:*:read"),
            cap("environments:*:write"),
            cap("environments:*:delete"),
            cap("folders:*:read"),
            cap("folders:*:write"),
            cap("folders:*:delete"),
            cap("tags:*:read"),
            cap("tags:*:write"),
            cap("tags:*:delete"),
            cap("imports:*:read"),
            cap("imports:*:write"),
            cap("imports:*:delete"),
            cap("audit:*:read"),
            // Full membership management. A wildcard action (not just `admin`)
            // so the member routes are permitted whether the daemon resolves
            // them to the explicit `members:admin` capability or, via the
            // HTTP-verb fallback, to `members:{read,write,delete}`.
            cap("members:*:*"),
            cap("dynamic-secrets:*:*"),
        ],

        // Member: read/write/delete secrets + read structural resources.
        // No member management, no imports writes, no audit.
        Role::Member => vec![
            cap("secrets:*:read"),
            cap("secrets:*:write"),
            cap("secrets:*:delete"),
            cap("environments:*:read"),
            cap("folders:*:read"),
            cap("tags:*:read"),
            cap("dynamic-secrets:*:read"),
        ],

        // Viewer: read-only on all content domains.
        Role::Viewer => vec![
            cap("secrets:*:read"),
            cap("environments:*:read"),
            cap("folders:*:read"),
            cap("tags:*:read"),
            cap("imports:*:read"),
            cap("audit:*:read"),
            cap("dynamic-secrets:*:read"),
        ],
    }
}

/// Internal helper: parse a statically-known capability string.
/// Panics at startup (during tests) if the string is malformed — these are
/// compile-time constants and any typo must be caught immediately.
fn cap(s: &str) -> Capability {
    Capability::parse(s).unwrap_or_else(|e| panic!("BUG: invalid built-in capability '{s}': {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caps(role: Role) -> Vec<String> {
        role_capabilities(role)
            .into_iter()
            .map(|c| c.as_string())
            .collect()
    }

    fn has(role: Role, cap_str: &str) -> bool {
        caps(role).contains(&cap_str.to_string())
    }

    // ── Owner ────────────────────────────────────────────────────────────────

    #[test]
    fn owner_has_wildcard_capability() {
        let cs = caps(Role::Owner);
        assert_eq!(cs, vec!["*:*:*"], "owner must be exactly *:*:*");
    }

    // ── Admin ────────────────────────────────────────────────────────────────

    #[test]
    fn admin_has_members_management() {
        // Wildcard action so admin can manage members whether the route resolves
        // to `members:admin` or to the HTTP-verb default `members:{read,write,delete}`.
        assert!(has(Role::Admin, "members:*:*"), "admin must manage members");
    }

    #[test]
    fn admin_has_full_secrets_crud() {
        assert!(has(Role::Admin, "secrets:*:read"));
        assert!(has(Role::Admin, "secrets:*:write"));
        assert!(has(Role::Admin, "secrets:*:delete"));
    }

    #[test]
    fn admin_has_audit_read() {
        assert!(has(Role::Admin, "audit:*:read"));
    }

    #[test]
    fn admin_has_no_identity_or_token_caps() {
        // Instance-level identity/token management is owner-only.
        let cs = caps(Role::Admin);
        assert!(
            !cs.iter().any(|c| c.starts_with("identities:")),
            "admin must not have identities caps: {cs:?}"
        );
        assert!(
            !cs.iter().any(|c| c.starts_with("tokens:")),
            "admin must not have token caps: {cs:?}"
        );
        // Wildcard not present either.
        assert!(
            !cs.contains(&"*:*:*".to_string()),
            "admin must not be wildcard: {cs:?}"
        );
    }

    // ── Member ───────────────────────────────────────────────────────────────

    #[test]
    fn member_can_write_secrets() {
        assert!(has(Role::Member, "secrets:*:read"));
        assert!(has(Role::Member, "secrets:*:write"));
        assert!(has(Role::Member, "secrets:*:delete"));
    }

    #[test]
    fn member_cannot_manage_members() {
        assert!(
            !has(Role::Member, "members:*:admin"),
            "member must not manage members"
        );
    }

    #[test]
    fn member_cannot_write_environments_or_tags() {
        assert!(!has(Role::Member, "environments:*:write"));
        assert!(!has(Role::Member, "tags:*:write"));
    }

    #[test]
    fn member_has_no_audit_access() {
        let cs = caps(Role::Member);
        assert!(
            !cs.iter().any(|c| c.starts_with("audit:")),
            "member must not see audit: {cs:?}"
        );
    }

    // ── Viewer ───────────────────────────────────────────────────────────────

    #[test]
    fn viewer_is_read_only() {
        let cs = caps(Role::Viewer);
        for c in &cs {
            assert!(
                c.ends_with(":read"),
                "viewer must only have read caps, got: {c}"
            );
        }
    }

    #[test]
    fn viewer_cannot_manage_members() {
        assert!(!has(Role::Viewer, "members:*:admin"));
    }

    // ── Role::parse / as_str ─────────────────────────────────────────────────

    #[test]
    fn role_roundtrip() {
        for role in [Role::Owner, Role::Admin, Role::Member, Role::Viewer] {
            assert_eq!(Role::parse(role.as_str()).unwrap(), role);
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

    // ── Hierarchy sanity ─────────────────────────────────────────────────────

    #[test]
    fn owner_superset_of_admin() {
        // Owner is *:*:* so it trivially covers everything; just check admin
        // caps are non-empty (the actual superset check is enforced by
        // effective_capabilities in storage).
        assert!(
            !caps(Role::Admin).is_empty(),
            "admin caps must be non-empty"
        );
        // Owner is exactly *:*:*
        assert_eq!(caps(Role::Owner), vec!["*:*:*"]);
    }
}
