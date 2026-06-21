use axum::{Router, http::Method};
use cryptal_core::{Action, Capability};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

/// Inner map type for `RouteCapabilityTable`.
type RouteMap = Arc<RwLock<HashMap<(Method, String), (Domain, Action)>>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Domain {
    Projects,
    Environments,
    Folders,
    Secrets,
    Tags,
    Imports,
    IdentityKinds,
    Identities,
    Tokens,
    Audit,
    Members,
    Admin,
    DynamicSecrets,
}

impl Domain {
    pub fn as_str(&self) -> &'static str {
        match self {
            Domain::Projects => "projects",
            Domain::Environments => "environments",
            Domain::Folders => "folders",
            Domain::Secrets => "secrets",
            Domain::Tags => "tags",
            Domain::Imports => "imports",
            Domain::IdentityKinds => "identity-kinds",
            Domain::Identities => "identities",
            Domain::Tokens => "tokens",
            Domain::Audit => "audit",
            Domain::Members => "members",
            Domain::Admin => "admin",
            Domain::DynamicSecrets => "dynamic-secrets",
        }
    }
}

/// Map HTTP method to default action for routes lacking explicit annotation.
/// Returns `None` for methods (e.g. OPTIONS) that the gate treats as
/// "no capability required" — they pass through without scope check.
pub fn default_action_for_method(method: &Method) -> Option<Action> {
    match *method {
        Method::GET | Method::HEAD => Some(Action::Read),
        Method::POST | Method::PUT | Method::PATCH => Some(Action::Write),
        Method::DELETE => Some(Action::Delete),
        _ => None,
    }
}

/// Map a request path to a Domain via longest-prefix match.
/// Returns `None` only for paths the daemon does not serve at all
/// (e.g. /v1/health).
pub fn infer_domain(path: &str) -> Option<Domain> {
    if path.starts_with("/v1/admin") {
        return Some(Domain::Admin);
    }
    if path.contains("/folders/imports") {
        return Some(Domain::Imports);
    }
    // personal-secrets: must be checked before /environments because
    // `/environments/{env}/personal-secrets` matches `/environments` first.
    if path.contains("/personal-secrets") {
        return Some(Domain::Secrets);
    }
    if path.contains("/secrets") {
        return Some(Domain::Secrets);
    }
    if path.contains("/folders") {
        return Some(Domain::Folders);
    }
    if path.contains("/environments") {
        return Some(Domain::Environments);
    }
    if path.contains("/tags") {
        return Some(Domain::Tags);
    }
    if path.starts_with("/v1/events") {
        return Some(Domain::Secrets);
    }
    if path.contains("/dynamic-secrets") {
        return Some(Domain::DynamicSecrets);
    }
    if path.contains("/members") {
        return Some(Domain::Members);
    }
    if path.starts_with("/v1/projects") {
        return Some(Domain::Projects);
    }
    if path.starts_with("/v1/identity-kinds") {
        return Some(Domain::IdentityKinds);
    }
    // Check tokens before identities: /v1/identities/:id/tokens is a tokens route.
    if path.starts_with("/v1/tokens") || path.contains("/tokens") {
        return Some(Domain::Tokens);
    }
    if path.starts_with("/v1/identities") {
        return Some(Domain::Identities);
    }
    if path.starts_with("/v1/audit") {
        return Some(Domain::Audit);
    }
    None
}

/// Returns true if the token's scope list grants the requested
/// (domain, action). Resource segment of each capability is ignored
/// in coarse enforcement.
pub fn token_scope_allows(
    scopes: &[Capability],
    required_domain: Domain,
    required_action: Action,
) -> bool {
    let required_domain_str = required_domain.as_str();
    let required_action_str = required_action.as_str();
    for cap in scopes {
        if cap.domain != "*" && cap.domain != required_domain_str {
            continue;
        }
        if cap.action == "*" || cap.action == required_action_str {
            return true;
        }
    }
    false
}

/// Side table keyed by (method, path-template) holding explicit
/// `(Domain, Action)` annotations for routes that deviate from the
/// HTTP-verb default.
#[derive(Default, Debug, Clone)]
pub struct RouteCapabilityTable {
    inner: RouteMap,
}

impl RouteCapabilityTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(&self, method: Method, path: impl Into<String>, dom: Domain, act: Action) {
        let mut g = self.inner.write().expect("cap table lock poisoned");
        g.insert((method, path.into()), (dom, act));
    }

    pub fn lookup(&self, method: &Method, path: &str) -> Option<(Domain, Action)> {
        let g = self.inner.read().expect("cap table lock poisoned");
        g.get(&(method.clone(), path.to_string())).copied()
    }
}

/// Resolve `(domain, action)` for a request: explicit annotation wins,
/// otherwise fall back to `infer_domain(path)` + `default_action_for_method`.
/// Returns `None` if the path has no domain (e.g. /v1/health public).
pub fn required_cap_for(
    table: &RouteCapabilityTable,
    method: &Method,
    path: &str,
) -> Option<(Domain, Action)> {
    if let Some(explicit) = table.lookup(method, path) {
        return Some(explicit);
    }
    let domain = infer_domain(path)?;
    let action = default_action_for_method(method)?;
    Some((domain, action))
}

/// Extension trait that route modules use to register an annotation.
/// Mutates a `RouteCapabilityTable` passed in by reference; returns
/// the router unchanged (so it stays usable in builder chains).
pub trait RouterCapExt {
    fn require_cap(
        self,
        table: &RouteCapabilityTable,
        method: Method,
        path: &str,
        dom: Domain,
        act: Action,
    ) -> Self;
}

impl<S: Clone + Send + Sync + 'static> RouterCapExt for Router<S> {
    fn require_cap(
        self,
        table: &RouteCapabilityTable,
        method: Method,
        path: &str,
        dom: Domain,
        act: Action,
    ) -> Self {
        table.record(method, path, dom, act);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cap(s: &str) -> Capability {
        Capability::parse(s).unwrap()
    }

    #[test]
    fn default_action_mapping() {
        assert_eq!(default_action_for_method(&Method::GET), Some(Action::Read));
        assert_eq!(default_action_for_method(&Method::HEAD), Some(Action::Read));
        assert_eq!(
            default_action_for_method(&Method::POST),
            Some(Action::Write)
        );
        assert_eq!(default_action_for_method(&Method::PUT), Some(Action::Write));
        assert_eq!(
            default_action_for_method(&Method::PATCH),
            Some(Action::Write)
        );
        assert_eq!(
            default_action_for_method(&Method::DELETE),
            Some(Action::Delete)
        );
        assert_eq!(default_action_for_method(&Method::OPTIONS), None);
    }

    #[test]
    fn domain_inference_imports_wins_over_folders() {
        assert_eq!(
            infer_domain("/v1/projects/p/environments/e/folders/imports"),
            Some(Domain::Imports),
        );
    }

    #[test]
    fn domain_inference_secrets_wins_over_folders() {
        assert_eq!(
            infer_domain("/v1/projects/p/environments/e/secrets/foo"),
            Some(Domain::Secrets),
        );
    }

    #[test]
    fn domain_inference_per_resource() {
        assert_eq!(infer_domain("/v1/projects"), Some(Domain::Projects));
        assert_eq!(infer_domain("/v1/projects/p"), Some(Domain::Projects));
        assert_eq!(
            infer_domain("/v1/projects/p/environments"),
            Some(Domain::Environments),
        );
        assert_eq!(
            infer_domain("/v1/projects/p/environments/e/folders/foo"),
            Some(Domain::Folders),
        );
        assert_eq!(infer_domain("/v1/projects/p/tags"), Some(Domain::Tags),);
        assert_eq!(
            infer_domain("/v1/identity-kinds"),
            Some(Domain::IdentityKinds)
        );
        assert_eq!(infer_domain("/v1/identities"), Some(Domain::Identities));
        assert_eq!(
            infer_domain("/v1/identities/01H/tokens"),
            Some(Domain::Tokens)
        );
        assert_eq!(infer_domain("/v1/tokens/01H"), Some(Domain::Tokens));
        assert_eq!(infer_domain("/v1/audit/foo"), Some(Domain::Audit));
        assert_eq!(infer_domain("/v1/health"), None);
        assert_eq!(
            infer_domain("/v1/events"),
            Some(Domain::Secrets),
            "/v1/events maps to Secrets domain"
        );
    }

    #[test]
    fn events_endpoint_requires_secrets_read() {
        let t = RouteCapabilityTable::new();
        let resolved = required_cap_for(&t, &Method::GET, "/v1/events").unwrap();
        assert_eq!(resolved, (Domain::Secrets, Action::Read));
    }

    #[test]
    fn matcher_root_wildcard_allows_all() {
        let s = vec![cap("*:*:*")];
        assert!(token_scope_allows(&s, Domain::Projects, Action::Read));
        assert!(token_scope_allows(&s, Domain::Secrets, Action::Delete));
        assert!(token_scope_allows(&s, Domain::Tokens, Action::Admin));
    }

    #[test]
    fn matcher_domain_wildcard_scoped_to_domain() {
        let s = vec![cap("secrets:*:*")];
        assert!(token_scope_allows(&s, Domain::Secrets, Action::Read));
        assert!(token_scope_allows(&s, Domain::Secrets, Action::Admin));
        assert!(!token_scope_allows(&s, Domain::Projects, Action::Read));
    }

    #[test]
    fn matcher_action_wildcard_across_domains() {
        let s = vec![cap("*:*:read")];
        assert!(token_scope_allows(&s, Domain::Projects, Action::Read));
        assert!(token_scope_allows(&s, Domain::Secrets, Action::Read));
        assert!(!token_scope_allows(&s, Domain::Projects, Action::Write));
    }

    #[test]
    fn matcher_specific_action_only() {
        let s = vec![cap("secrets:*:write")];
        assert!(token_scope_allows(&s, Domain::Secrets, Action::Write));
        assert!(!token_scope_allows(&s, Domain::Secrets, Action::Delete));
        assert!(!token_scope_allows(&s, Domain::Secrets, Action::Admin));
        assert!(!token_scope_allows(&s, Domain::Secrets, Action::Read));
    }

    #[test]
    fn matcher_resource_segment_ignored() {
        let s = vec![cap("secrets:app1:read")];
        // Even though the token names app1, coarse matcher allows
        // the same domain/action for any resource.
        assert!(token_scope_allows(&s, Domain::Secrets, Action::Read));
    }

    #[test]
    fn matcher_empty_scope_refuses_all() {
        let s: Vec<Capability> = vec![];
        assert!(!token_scope_allows(&s, Domain::Projects, Action::Read));
    }

    #[test]
    fn cap_table_explicit_overrides_inference() {
        let t = RouteCapabilityTable::new();
        t.record(
            Method::POST,
            "/v1/identities",
            Domain::Identities,
            Action::Admin,
        );
        let resolved = required_cap_for(&t, &Method::POST, "/v1/identities").unwrap();
        assert_eq!(resolved, (Domain::Identities, Action::Admin));
    }

    #[test]
    fn cap_table_falls_through_to_inference() {
        let t = RouteCapabilityTable::new();
        let resolved = required_cap_for(&t, &Method::GET, "/v1/projects").unwrap();
        assert_eq!(resolved, (Domain::Projects, Action::Read));
    }

    #[test]
    fn cap_table_returns_none_for_public_path() {
        let t = RouteCapabilityTable::new();
        assert_eq!(required_cap_for(&t, &Method::GET, "/v1/health"), None);
    }

    #[test]
    fn personal_secrets_maps_to_secrets_domain() {
        assert_eq!(
            infer_domain("/v1/projects/p/environments/dev/personal-secrets"),
            Some(Domain::Secrets),
        );
        assert_eq!(
            infer_domain("/v1/projects/p/environments/dev/personal-secrets/host"),
            Some(Domain::Secrets),
        );
    }

    #[test]
    fn members_domain_project_scoped() {
        assert_eq!(
            infer_domain("/v1/projects/myapp/members"),
            Some(Domain::Members),
        );
    }

    #[test]
    fn members_domain_instance_scoped() {
        assert_eq!(infer_domain("/v1/members"), Some(Domain::Members));
    }

    #[test]
    fn members_domain_wins_over_projects_prefix() {
        // The /members arm must be placed before the /v1/projects prefix check.
        assert_eq!(
            infer_domain("/v1/projects/p/members"),
            Some(Domain::Members),
        );
    }

    #[test]
    fn admin_domain_inferred_from_v1_admin_path() {
        assert_eq!(
            infer_domain("/v1/admin/rotate-kms-key"),
            Some(Domain::Admin),
        );
        assert_eq!(
            infer_domain("/v1/admin/rotate-root-key"),
            Some(Domain::Admin),
        );
    }

    #[test]
    fn admin_domain_action_post_is_write() {
        let t = RouteCapabilityTable::new();
        let resolved = required_cap_for(&t, &Method::POST, "/v1/admin/rotate-kms-key").unwrap();
        assert_eq!(resolved, (Domain::Admin, Action::Write));
    }

    #[test]
    fn admin_scope_allows_owner_only() {
        // owner has *:*:* → allows admin:*:write
        let owner_scopes = vec![cap("*:*:*")];
        assert!(token_scope_allows(
            &owner_scopes,
            Domain::Admin,
            Action::Write
        ));

        // admin role has explicit domains but NOT admin:*
        let admin_scopes = vec![cap("secrets:*:read"), cap("members:*:*")];
        assert!(!token_scope_allows(
            &admin_scopes,
            Domain::Admin,
            Action::Write
        ));

        // member/viewer: also denied
        let member_scopes = vec![cap("secrets:*:read"), cap("secrets:*:write")];
        assert!(!token_scope_allows(
            &member_scopes,
            Domain::Admin,
            Action::Write
        ));
    }
}
