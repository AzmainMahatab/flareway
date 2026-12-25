//! Who may use a relay tunnel: mail rules, passwords, shared secrets and access policies, enforced by the Worker and the connector.

use std::sync::Arc;

use flareway_auth::broker::Broker;
use flareway_auth::carrier::{AccessPolicy, CarrierPublicKey, CarrierSigningKey, effective_policy};
use flareway_auth::flow::LoginLifetime;
use flareway_auth::{MailRule, Secret};
use flareway_edge::ingress::Ingress;
use flareway_edge::quick::AuthMode;
use flareway_edge::service::{
    CarrierGuardConfig, EmailOtp, Front, GuardedIngress, PasskeyStore, PasswordOptions, PublicOrigin, Service,
    SessionRegistry, SignIn, SignInOptions,
};
use flareway_relay::worker::RelaySettings;
use http::Uri;
use tracing::warn;

use super::backend::RelayBackend;
use super::relay::RelayCheckpoint;
use crate::error::{Error, Result};
use crate::origin::RouteSet;

// Why: matches the broker's limit on rules in one recipient policy.
const MAX_MAIL_RULES: usize = 100;

/// Protections of a relay tunnel. The default protects nothing.
#[derive(Debug, Clone, Default)]
pub struct RelayAuth {
    /// Email OTP rules (`user@example.com` or `*@example.com`) for HTTP, and for SSH and TCP routes unless
    /// `allow_tcp_email` overrides them there.
    pub allow_email: Vec<MailRule>,
    /// Email OTP rules for SSH and TCP routes only; on their own they leave HTTP routes public.
    pub allow_tcp_email: Vec<MailRule>,
    /// Accounts that may sign in with a password, on every route and beside any mail rules.
    pub password: Option<PasswordOptions>,
    /// People who may sign in with a passkey, on every route and beside the other methods.
    pub passkeys: Option<Arc<dyn PasskeyStore>>,
    /// How long a login lasts; four hours by default.
    pub login_lifetime: LoginLifetime,
    /// Shared secret for SSH and TCP routes.
    pub tcp_secret: Option<Secret>,
    /// Shared secret for the SSH route only, overriding `tcp_secret` there.
    pub ssh_secret: Option<Secret>,
    /// Issuers, client keys and revocations for SSH and TCP routes; the only part that can change while serving.
    pub access_policy: Option<AccessPolicy>,
}

impl RelayAuth {
    /// Whether people sign in on the tunnel's own page, which opens every kind of route.
    #[must_use]
    pub const fn has_accounts(&self) -> bool {
        self.password.is_some() || self.passkeys.is_some()
    }

    /// Checks that every protection applies to a route in `routes` and fits Cloudflare's limits, without network access.
    pub fn validate(&self, routes: &RouteSet) -> Result<()> {
        self.clone().resolve(routes).map(drop)
    }

    pub(super) fn warn_about_gaps(&self, routes: &RouteSet) {
        if !self.allow_email.is_empty() && !self.allow_tcp_email.is_empty() && !routes.has_http() {
            warn!("allow_tcp_email overrides allow_email for every route because no HTTP route is exposed");
        }
        if self.ssh_secret.is_some() && self.tcp_secret.is_none() && !routes.tcp.is_empty() {
            warn!("ssh_secret protects the SSH route only; set tcp_secret to also protect TCP routes");
        }
    }

    pub(super) fn resolve(self, routes: &RouteSet) -> Result<ResolvedAuth> {
        if self.allow_email.len() > MAX_MAIL_RULES || self.allow_tcp_email.len() > MAX_MAIL_RULES {
            return Err(Error::InvalidConfig(format!("at most {MAX_MAIL_RULES} allowed-mail rules may be supplied")));
        }
        for (supplied, setting) in [
            (!self.allow_tcp_email.is_empty(), "allow_tcp_email"),
            (self.tcp_secret.is_some(), "tcp_secret"),
            (self.access_policy.is_some(), "access_policy"),
        ] {
            if supplied && !routes.has_carrier() {
                return Err(Error::InvalidConfig(format!("{setting} requires at least one SSH or TCP route")));
            }
        }
        if self.ssh_secret.is_some() && routes.ssh.is_none() {
            return Err(Error::InvalidConfig("ssh_secret requires an SSH route".into()));
        }

        let has_accounts = self.has_accounts();
        let http_rules = if routes.has_http() { self.allow_email.clone() } else { Vec::new() };
        let carrier_rules = if !routes.has_carrier() {
            Vec::new()
        } else if self.allow_tcp_email.is_empty() {
            self.allow_email
        } else {
            self.allow_tcp_email
        };
        let carrier_login = !carrier_rules.is_empty() || (has_accounts && routes.has_carrier());
        let token_issuer = carrier_login.then(CarrierSigningKey::generate).transpose()?.map(Arc::new);
        let issuer_pubkey = token_issuer.as_deref().map(CarrierSigningKey::public_key);
        let policy = effective_policy(self.access_policy.as_ref(), issuer_pubkey.as_ref())?;
        let email = if http_rules.is_empty() && carrier_rules.is_empty() {
            None
        } else {
            Some(EmailRules { http_rules, carrier_rules, broker: Arc::new(Broker::new()?) })
        };
        if email.is_none() && !has_accounts && self.login_lifetime != LoginLifetime::default() {
            return Err(Error::InvalidConfig("login_lifetime requires password, passkey or email login".into()));
        }
        Ok(ResolvedAuth {
            email,
            password: self.password,
            passkeys: self.passkeys,
            login_lifetime: self.login_lifetime,
            token_issuer,
            issuer_pubkey,
            tcp_secret: self.tcp_secret,
            ssh_secret: self.ssh_secret,
            policy,
        })
    }
}

struct EmailRules {
    http_rules: Vec<MailRule>,
    carrier_rules: Vec<MailRule>,
    broker: Arc<Broker>,
}

/// Validated protections, with the keys and clients they need while serving.
pub(super) struct ResolvedAuth {
    email: Option<EmailRules>,
    password: Option<PasswordOptions>,
    passkeys: Option<Arc<dyn PasskeyStore>>,
    login_lifetime: LoginLifetime,
    /// Signs the tokens handed out after a carrier login; lives only as long as this tunnel.
    token_issuer: Option<Arc<CarrierSigningKey>>,
    pub(super) issuer_pubkey: Option<CarrierPublicKey>,
    tcp_secret: Option<Secret>,
    ssh_secret: Option<Secret>,
    /// The policy in force at start, including the login token issuer.
    pub(super) policy: Option<AccessPolicy>,
}

impl ResolvedAuth {
    /// The broker mode the quick tunnel must be provisioned with.
    pub(super) const fn mode(&self) -> AuthMode {
        if self.email.is_some() { AuthMode::Otp } else { AuthMode::Public }
    }

    const fn is_protected(&self) -> bool {
        self.email.is_some()
            || self.password.is_some()
            || self.passkeys.is_some()
            || self.tcp_secret.is_some()
            || self.ssh_secret.is_some()
            || self.policy.is_some()
    }

    /// Refuses what the Durable Object relay cannot carry yet.
    pub(super) fn check_backend(&self, routes: &RouteSet, backend: &RelayBackend) -> Result<()> {
        let needs_pages = routes.has_http() || self.password.is_some() || self.passkeys.is_some();
        if *backend == RelayBackend::DurableObject && needs_pages {
            return Err(Error::InvalidConfig(
                "the do-relay backend carries SSH and TCP only so far: remove HTTP routes and password or passkey \
                 accounts, and protect it with a secret or an access policy"
                    .into(),
            ));
        }
        Ok(())
    }

    /// Gives a tunnel behind a Worker its relay secret if it needs one and removes it otherwise; returns whether it
    /// changed.
    pub(super) fn prepare(&self, checkpoint: &mut RelayCheckpoint, backend: &RelayBackend) -> Result<bool> {
        let needs_proof = match backend {
            RelayBackend::Zone(_) => false,
            // Why always: the secret is also what lets this connector in.
            RelayBackend::DurableObject => true,
            RelayBackend::Auto | RelayBackend::Vpc | RelayBackend::Relay => self.is_protected(),
        };
        match (needs_proof, checkpoint.relay_secret.is_some()) {
            (true, false) => checkpoint.relay_secret = Some(Secret::random()?),
            (false, true) => checkpoint.relay_secret = None,
            (true, true) | (false, false) => return Ok(false),
        }
        Ok(true)
    }

    pub(super) fn relay_settings(
        &self,
        checkpoint: &RelayCheckpoint,
        policy: Option<&AccessPolicy>,
    ) -> Result<RelaySettings> {
        Ok(RelaySettings {
            target: checkpoint.tunnel.target(),
            relay_secret: checkpoint.relay_secret.clone(),
            tcp_secret: self.tcp_secret.clone(),
            ssh_secret: self.ssh_secret.clone(),
            access_policy: policy.map(AccessPolicy::to_worker_binding_json).transpose()?,
        })
    }

    /// Puts `inner` behind sign-in and carrier checks, and the relay proof if there is a Worker, when the tunnel is
    /// protected.
    pub(super) fn guard(
        &self,
        inner: Ingress,
        checkpoint: &RelayCheckpoint,
        backend: &RelayBackend,
        public: &Uri,
        sessions: &SessionRegistry,
    ) -> Result<Ingress> {
        if !self.is_protected() {
            return Ok(inner);
        }
        let front = match (backend, &checkpoint.relay_secret) {
            (RelayBackend::Zone(_) | RelayBackend::DurableObject, _) => Front::Edge,
            (_, Some(proof)) => Front::Relay(proof.clone()),
            (_, None) => return Err(Error::InvalidConfig("a protected relay needs a relay secret".into())),
        };
        let email = self
            .email
            .as_ref()
            .map(|email| {
                let host = checkpoint.tunnel.login_host().ok_or_else(|| {
                    Error::InvalidConfig("email login needs a quick tunnel, which this checkpoint does not hold".into())
                })?;
                Ok::<_, Error>(EmailOtp::new(
                    host.to_owned(),
                    email.http_rules.clone(),
                    email.carrier_rules.clone(),
                    Arc::clone(&email.broker),
                )?)
            })
            .transpose()?;
        let carrier = CarrierGuardConfig {
            sessions: Some(sessions.clone()),
            ssh_secret: self.ssh_secret.clone(),
            tcp_secret: self.tcp_secret.clone(),
        };
        let origin = PublicOrigin::new(public)?;
        let sign_in = if email.is_none() && self.password.is_none() && self.passkeys.is_none() {
            None
        } else {
            let options = SignInOptions {
                email,
                password: self.password.clone(),
                passkeys: self.passkeys.clone(),
                token_issuer: self.token_issuer.clone(),
                lifetime: self.login_lifetime,
            };
            Some(SignIn::new(origin.clone(), options)?)
        };
        let guard = GuardedIngress::new(inner, front, origin, sign_in, carrier);
        Ok(Ingress::default().fallback(Service::Guarded(guard)))
    }
}

#[cfg(test)]
mod tests {
    use flareway_edge::credentials::TunnelCredentials;
    use flareway_edge::quick::QuickTunnel;

    use super::*;
    use crate::tunnel::backend::BackendTunnel;

    fn routes(http: bool, ssh: bool, tcp: bool) -> RouteSet {
        RouteSet {
            http: if http { vec!["8080".parse().expect("http")] } else { Vec::new() },
            ssh: ssh.then(|| "22".parse().expect("ssh")),
            tcp: if tcp { vec!["pg=5432".parse().expect("tcp")] } else { Vec::new() },
        }
    }

    fn rules(rules: &[&str]) -> Vec<MailRule> {
        rules.iter().map(|rule| rule.parse().expect("rule")).collect()
    }

    fn secret(value: &str) -> Secret {
        value.parse().expect("secret")
    }

    fn checkpoint() -> RelayCheckpoint {
        RelayCheckpoint::new(BackendTunnel::Quick(QuickTunnel {
            hostname: "x.trycloudflare.com".into(),
            auth_mode: AuthMode::Public,
            credentials: TunnelCredentials {
                account_tag: "acct".into(),
                tunnel_id: "00000000-0000-0000-0000-000000000001".parse().expect("id"),
                secret: vec![1],
            },
        }))
    }

    #[test]
    fn protections_without_a_matching_route_are_refused() {
        let http_only = routes(true, false, false);
        let tcp_only = routes(false, false, true);
        let policy = RelayAuth { access_policy: Some(AccessPolicy::empty()), ..RelayAuth::default() };
        let tcp_mail = RelayAuth { allow_tcp_email: rules(&["ops@example.com"]), ..RelayAuth::default() };
        let tcp_secret =
            RelayAuth { tcp_secret: Some(secret("tcp-secret-value-at-least-32-bytes")), ..RelayAuth::default() };
        let ssh_secret =
            RelayAuth { ssh_secret: Some(secret("ssh-secret-value-at-least-32-bytes")), ..RelayAuth::default() };
        for auth in [&policy, &tcp_mail, &tcp_secret] {
            assert!(matches!(auth.validate(&http_only), Err(Error::InvalidConfig(_))));
            auth.validate(&tcp_only).expect("a TCP route accepts it");
        }
        assert!(matches!(ssh_secret.validate(&tcp_only), Err(Error::InvalidConfig(_))));
        ssh_secret.validate(&routes(false, true, false)).expect("an SSH route accepts it");
    }

    #[test]
    fn at_most_one_hundred_mail_rules_are_accepted() {
        let routes = routes(true, true, false);
        let many = |count| vec!["*@example.com".parse::<MailRule>().expect("rule"); count];
        RelayAuth { allow_email: many(100), ..RelayAuth::default() }.validate(&routes).expect("the limit");
        assert!(RelayAuth { allow_email: many(101), ..RelayAuth::default() }.validate(&routes).is_err());
        assert!(RelayAuth { allow_tcp_email: many(101), ..RelayAuth::default() }.validate(&routes).is_err());
    }

    #[test]
    fn mail_rules_protect_http_and_carriers_as_documented() {
        let everyone = RelayAuth { allow_email: rules(&["*@example.com"]), ..RelayAuth::default() };
        let split = RelayAuth {
            allow_email: rules(&["*@example.com"]),
            allow_tcp_email: rules(&["ops@example.com"]),
            ..RelayAuth::default()
        };
        let carriers_only = RelayAuth { allow_tcp_email: rules(&["ops@example.com"]), ..RelayAuth::default() };
        for (auth, routes, http, carriers) in [
            (&everyone, routes(false, true, false), vec![], rules(&["*@example.com"])),
            (&everyone, routes(true, false, false), rules(&["*@example.com"]), vec![]),
            (&everyone, routes(true, true, false), rules(&["*@example.com"]), rules(&["*@example.com"])),
            (&split, routes(true, true, false), rules(&["*@example.com"]), rules(&["ops@example.com"])),
            (&carriers_only, routes(true, false, true), vec![], rules(&["ops@example.com"])),
        ] {
            let resolved = auth.clone().resolve(&routes).expect("resolve");
            assert_eq!(resolved.mode(), AuthMode::Otp);
            // A carrier login needs exactly one issuer key in the policy the Worker verifies tokens with.
            let issuers = resolved.policy.as_ref().map_or(0, |policy| policy.issuers.len());
            assert_eq!(issuers, usize::from(!carriers.is_empty()));
            let email = resolved.email.expect("email login");
            assert_eq!((email.http_rules, email.carrier_rules), (http, carriers));
        }
        let open = RelayAuth::default().resolve(&routes(true, true, true)).expect("resolve");
        assert_eq!(open.mode(), AuthMode::Public);
    }

    #[test]
    fn a_password_protects_every_route_without_needing_a_quick_tunnel() {
        let hash = "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc";
        let accounts = format!("alice:{hash}").parse().expect("accounts");
        let auth = RelayAuth { password: Some(PasswordOptions { accounts, basic: false }), ..RelayAuth::default() };
        for (routes, issuers) in [(routes(true, false, false), 0), (routes(true, true, false), 1)] {
            let resolved = auth.clone().resolve(&routes).expect("resolve");
            assert_eq!(resolved.mode(), AuthMode::Public, "only the email broker needs a quick tunnel");
            assert_eq!(resolved.policy.as_ref().map_or(0, |policy| policy.issuers.len()), issuers);
            let mut checkpoint = checkpoint();
            assert!(resolved.prepare(&mut checkpoint, &RelayBackend::Relay).expect("prepare"));
            assert!(checkpoint.relay_secret.is_some(), "the relay must not be bypassed");
        }

        let week = LoginLifetime::new(std::time::Duration::from_hours(7 * 24)).expect("lifetime");
        let pointless = RelayAuth { login_lifetime: week, ..RelayAuth::default() };
        assert!(matches!(pointless.validate(&routes(true, false, false)), Err(Error::InvalidConfig(_))));
    }

    #[test]
    fn worker_settings_carry_every_configured_secret_and_the_relay_proof() {
        let auth = RelayAuth {
            tcp_secret: Some(secret("tcp-secret-value-at-least-32-bytes")),
            ssh_secret: Some(secret("ssh-secret-value-at-least-32-bytes")),
            access_policy: Some(AccessPolicy::empty()),
            ..RelayAuth::default()
        };
        let resolved = auth.resolve(&routes(false, true, true)).expect("resolve");
        let mut checkpoint = checkpoint();
        assert!(resolved.prepare(&mut checkpoint, &RelayBackend::Relay).expect("prepare"));
        assert!(!resolved.prepare(&mut checkpoint, &RelayBackend::Relay).expect("already prepared"));
        let settings = resolved.relay_settings(&checkpoint, resolved.policy.as_ref()).expect("settings");
        assert!(settings.relay_secret.is_some());
        assert!(settings.tcp_secret.is_some_and(|s| s.matches("tcp-secret-value-at-least-32-bytes")));
        assert!(settings.ssh_secret.is_some_and(|s| s.matches("ssh-secret-value-at-least-32-bytes")));
        assert!(settings.access_policy.is_some());

        let open = RelayAuth::default().resolve(&routes(true, false, false)).expect("resolve");
        assert!(open.prepare(&mut checkpoint, &RelayBackend::Relay).expect("prepare"));
        assert!(checkpoint.relay_secret.is_none(), "an unprotected tunnel must not keep requiring the relay proof");
    }
}
