use axum::http::Method;
use cryptal_core::{Action, Capability};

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
    if path.contains("/folders/imports") {
        return Some(Domain::Imports);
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
        assert_eq!(default_action_for_method(&Method::POST), Some(Action::Write));
        assert_eq!(default_action_for_method(&Method::PUT), Some(Action::Write));
        assert_eq!(default_action_for_method(&Method::PATCH), Some(Action::Write));
        assert_eq!(default_action_for_method(&Method::DELETE), Some(Action::Delete));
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
        assert_eq!(
            infer_domain("/v1/projects/p/tags"),
            Some(Domain::Tags),
        );
        assert_eq!(infer_domain("/v1/identity-kinds"), Some(Domain::IdentityKinds));
        assert_eq!(infer_domain("/v1/identities"), Some(Domain::Identities));
        assert_eq!(infer_domain("/v1/identities/01H/tokens"), Some(Domain::Tokens));
        assert_eq!(infer_domain("/v1/tokens/01H"), Some(Domain::Tokens));
        assert_eq!(infer_domain("/v1/audit/foo"), Some(Domain::Audit));
        assert_eq!(infer_domain("/v1/health"), None);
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
}
