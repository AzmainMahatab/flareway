//! Terminal side of browser login, and the carrier credentials it yields for `proxy` and `forward`.

use anyhow::Context;
use flareway::{BrowserLogin, TokenSource};
use flareway_auth::carrier::{CarrierRoute, CarrierToken, normalize_host_port};
use flareway_edge::carrier::{CarrierAuth, CarrierClient, CarrierSocket};
use http::Uri;
use tokio_util::sync::CancellationToken;
use tracing::warn;
use url::Url;

use crate::auth_options::ClientAuthMode;
use crate::platform;
use crate::token_cache::TokenCache;

/// Browser login that prints its URL and, if `open_browser` is set, also opens it.
pub fn browser_login(relay_origin: &Url, open_browser: bool) -> anyhow::Result<BrowserLogin> {
    Ok(BrowserLogin::new(relay_origin, move |url| {
        // Why: interactive sign-in prompt must reach the terminal at any log level while keeping SSH stdout clean.
        eprintln!("Open this URL to sign in with Cloudflare Email OTP:\n  {url}");
        if open_browser && let Err(err) = open::that_detached(url.as_str()) {
            warn!(%err, "could not open a web browser automatically");
        }
    })?)
}

/// Resolves and renews carrier credentials across static secrets/keys, cached tokens and interactive OTP login.
#[derive(Clone)]
pub struct CarrierAuthProvider {
    mode: ClientAuthMode,
    route: Option<CarrierRoute>,
    tokens: TokenSource,
}

impl CarrierAuthProvider {
    pub fn from_state_dir(target: &Uri, mode: ClientAuthMode, open_browser: bool) -> anyhow::Result<Self> {
        anyhow::ensure!(target.scheme_str() == Some("https"), "carrier URL {target} must use https://");
        let authority = target.authority().context("carrier URL has no host")?;
        let host = normalize_host_port(authority.host(), authority.port_u16())?;
        let relay_origin = Url::parse(&format!("https://{host}/")).context("constructing relay origin URL")?;
        let cache = TokenCache::open(&platform::state_root()?);
        let tokens = TokenSource::new(browser_login(&relay_origin, open_browser)?, cache);
        Ok(Self { mode, route: CarrierRoute::from_path(target.path()), tokens })
    }

    pub async fn initial_auth(&self, shutdown: CancellationToken) -> anyhow::Result<CarrierAuth> {
        let route = self.route.as_ref();
        Ok(match &self.mode {
            ClientAuthMode::Static(auth) => auth.clone(),
            ClientAuthMode::CachedOrAnonymous => {
                self.tokens.saved(route)?.map_or(CarrierAuth::None, CarrierAuth::Token)
            }
            ClientAuthMode::InteractiveLogin => CarrierAuth::Token(self.tokens.token(route, shutdown).await?),
        })
    }

    /// Re-authenticates once via browser login when an interactive `--login` token is rejected by the relay.
    async fn refresh_after_rejection(
        &self,
        failed: &CarrierToken,
        shutdown: CancellationToken,
    ) -> anyhow::Result<Option<CarrierAuth>> {
        match self.mode {
            ClientAuthMode::Static(_) | ClientAuthMode::CachedOrAnonymous => Ok(None),
            ClientAuthMode::InteractiveLogin => {
                let renewed = self.tokens.renew(self.route.as_ref(), failed, shutdown).await?;
                Ok(Some(CarrierAuth::Token(renewed)))
            }
        }
    }

    /// Connects a carrier socket using the resolved credential, retrying once if an interactive `--login` token is rejected.
    pub async fn connect_carrier(
        &self,
        client: &CarrierClient,
        url: &Uri,
        shutdown: CancellationToken,
    ) -> anyhow::Result<CarrierSocket> {
        self.connect_carrier_with_subprotocol(client, url, None, shutdown).await
    }

    /// Connects a carrier socket with an optional WebSocket subprotocol and single-flight `--login` retry.
    pub async fn connect_carrier_with_subprotocol(
        &self,
        client: &CarrierClient,
        url: &Uri,
        subprotocol: Option<&str>,
        shutdown: CancellationToken,
    ) -> anyhow::Result<CarrierSocket> {
        let auth = self.initial_auth(shutdown.clone()).await?;
        match client.connect_with_auth_and_subprotocol(url, &auth, subprotocol).await {
            Ok(socket) => Ok(socket),
            Err(err) if err.is_auth_rejected() => {
                if let CarrierAuth::Token(failed) = &auth
                    && let Some(refreshed) = self.refresh_after_rejection(failed, shutdown).await?
                {
                    return client
                        .connect_with_auth_and_subprotocol(url, &refreshed, subprotocol)
                        .await
                        .with_context(|| format!("connecting to {url}"));
                }
                Err(err).with_context(|| format!("connecting to {url}"))
            }
            Err(err) => Err(err).with_context(|| format!("connecting to {url}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use flareway::LoginToken;
    use flareway_auth::carrier::CarrierScope;

    use super::*;

    const HOST: &str = "box.example.workers.dev";
    // 2100-01-01, so the cached token is unexpired whenever the test runs.
    const FAR_EXPIRY: u64 = 4_102_444_800;

    fn cached_token(token: &str) -> LoginToken {
        LoginToken {
            host: HOST.into(),
            sub: "alice@example.com".parse().expect("sub"),
            exp: FAR_EXPIRY,
            scopes: vec![CarrierScope::Tcp("pg".into())],
            token: token.parse().expect("token"),
        }
    }

    /// A provider whose browser never signs in: opening it counts and cancels `shutdown`.
    fn provider(
        cache: &TokenCache,
        mode: ClientAuthMode,
        route: CarrierRoute,
        launches: &Arc<AtomicUsize>,
        shutdown: &CancellationToken,
    ) -> CarrierAuthProvider {
        let (launches, shutdown) = (Arc::clone(launches), shutdown.clone());
        let login = BrowserLogin::new(&format!("https://{HOST}/").parse().expect("URL"), move |_| {
            launches.fetch_add(1, Ordering::SeqCst);
            shutdown.cancel();
        });
        let tokens = TokenSource::new(login.expect("login"), cache.clone());
        CarrierAuthProvider { mode, route: Some(route), tokens }
    }

    fn token(auth: &CarrierAuth) -> Option<&str> {
        match auth {
            CarrierAuth::Token(token) => Some(token.expose()),
            _ => None,
        }
    }

    #[tokio::test]
    async fn only_the_interactive_mode_opens_a_browser() {
        let dir = tempfile::tempdir().expect("dir");
        let cache = TokenCache::open(dir.path());
        cache.save(&cached_token("cached.payload.signature")).expect("save");
        let launches = Arc::new(AtomicUsize::new(0));
        let shutdown = CancellationToken::new();
        let pg = || CarrierRoute::Tcp("pg".into());
        let provider = |mode, route| provider(&cache, mode, route, &launches, &shutdown);
        let rejected = "cached.payload.signature".parse().expect("token");

        let cached = provider(ClientAuthMode::CachedOrAnonymous, pg());
        let auth = cached.initial_auth(shutdown.clone()).await.expect("cached");
        assert_eq!(token(&auth), Some("cached.payload.signature"));
        assert!(cached.refresh_after_rejection(&rejected, shutdown.clone()).await.expect("no retry").is_none());
        let other_route = provider(ClientAuthMode::CachedOrAnonymous, CarrierRoute::Ssh);
        assert!(matches!(other_route.initial_auth(shutdown.clone()).await, Ok(CarrierAuth::None)));

        let fixed =
            provider(ClientAuthMode::Static(CarrierAuth::Token("own.payload.signature".parse().expect("t"))), pg());
        assert_eq!(token(&fixed.initial_auth(shutdown.clone()).await.expect("static")), Some("own.payload.signature"));
        assert!(fixed.refresh_after_rejection(&rejected, shutdown.clone()).await.expect("no retry").is_none());

        let interactive = provider(ClientAuthMode::InteractiveLogin, pg());
        let auth = interactive.initial_auth(shutdown.clone()).await.expect("cached");
        assert_eq!(token(&auth), Some("cached.payload.signature"));
        cache.save(&cached_token("newer.payload.signature")).expect("save");
        let renewed =
            interactive.refresh_after_rejection(&rejected, shutdown.clone()).await.expect("renewed by another");
        assert_eq!(renewed.as_ref().and_then(token), Some("newer.payload.signature"));
        assert_eq!(launches.load(Ordering::SeqCst), 0);

        let newer = "newer.payload.signature".parse().expect("token");
        assert!(interactive.refresh_after_rejection(&newer, shutdown.clone()).await.is_err(), "login was cancelled");
        assert_eq!(launches.load(Ordering::SeqCst), 1);
    }
}
