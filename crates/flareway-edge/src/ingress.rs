//! Path-based routing of eyeball requests to services, so one public hostname can carry SSH and HTTP.

use http::StatusCode;

use crate::service::Service;

/// A path prefix matched on whole segments: `/a/b` matches `/a/b` and `/a/b/c`, never `/a/bc`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathPrefix(String);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("path prefix {0:?} must start with '/' and must not end with '/' (except the root \"/\")")]
pub struct InvalidPathPrefix(String);

impl PathPrefix {
    pub fn new(prefix: &str) -> Result<Self, InvalidPathPrefix> {
        let valid = prefix.starts_with('/') && (prefix == "/" || !prefix.ends_with('/'));
        if !valid {
            return Err(InvalidPathPrefix(prefix.to_owned()));
        }
        Ok(Self(prefix.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn matches(&self, path: &str) -> bool {
        if self.0 == "/" {
            return true;
        }
        path.strip_prefix(self.0.as_str()).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    }
}

#[derive(Debug, Clone)]
struct Rule {
    prefix: PathPrefix,
    service: Service,
}

#[derive(Debug, Clone)]
pub struct Ingress {
    rules: Vec<Rule>,
    fallback: Service,
}

impl Default for Ingress {
    fn default() -> Self {
        Self { rules: Vec::new(), fallback: Service::Status(StatusCode::NOT_FOUND) }
    }
}

impl Ingress {
    /// Adds a rule; the most specific (longest) prefix wins regardless of insertion order.
    #[must_use]
    pub fn route(mut self, prefix: PathPrefix, service: Service) -> Self {
        self.rules.push(Rule { prefix, service });
        self.rules.sort_by(|a, b| b.prefix.0.len().cmp(&a.prefix.0.len()).then_with(|| a.prefix.0.cmp(&b.prefix.0)));
        self
    }

    #[must_use]
    pub fn fallback(mut self, service: Service) -> Self {
        self.fallback = service;
        self
    }

    #[must_use]
    pub fn resolve(&self, path: &str) -> &Service {
        self.rules.iter().find(|r| r.prefix.matches(path)).map_or(&self.fallback, |r| &r.service)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(code: u16) -> Service {
        Service::Status(StatusCode::from_u16(code).expect("valid status"))
    }

    fn code_of(service: &Service) -> u16 {
        match service {
            Service::Status(s) => s.as_u16(),
            _ => unreachable!("tests only route to status services"),
        }
    }

    #[test]
    fn matches_on_segment_boundaries() {
        let ingress = Ingress::default().route(PathPrefix::new("/ssh").expect("valid"), status(201));
        assert_eq!(code_of(ingress.resolve("/ssh")), 201);
        assert_eq!(code_of(ingress.resolve("/ssh/x")), 201);
        assert_eq!(code_of(ingress.resolve("/sshx")), 404);
        assert_eq!(code_of(ingress.resolve("/")), 404);
    }

    #[test]
    fn most_specific_prefix_wins() {
        let ingress = Ingress::default()
            .route(PathPrefix::new("/").expect("valid"), status(200))
            .route(PathPrefix::new("/a/b").expect("valid"), status(202))
            .route(PathPrefix::new("/a").expect("valid"), status(201));
        assert_eq!(code_of(ingress.resolve("/a/b/c")), 202);
        assert_eq!(code_of(ingress.resolve("/a/z")), 201);
        assert_eq!(code_of(ingress.resolve("/other")), 200);
    }

    #[test]
    fn rejects_malformed_prefixes() {
        assert!(PathPrefix::new("ssh").is_err());
        assert!(PathPrefix::new("/ssh/").is_err());
        assert!(PathPrefix::new("").is_err());
        assert!(PathPrefix::new("/").is_ok());
    }
}
