//! The permanent Cloudflare tunnel that a relay Worker reaches through a Workers VPC network binding.
//!
//! The tunnel is named after the Worker, so it can be found again without local state.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use reqwest::Method;
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::api::ApiError;
use crate::worker::{Relay, WorkerName};

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CreatedTunnel {
    pub id: Uuid,
    pub account_tag: String,
}

#[derive(Serialize)]
struct NewTunnel<'a> {
    name: &'a str,
    tunnel_secret: &'a str,
    // Why: the connector brings its own routes instead of waiting for some from Cloudflare's dashboard.
    config_src: &'a str,
}

#[derive(Deserialize)]
struct ListedTunnel {
    id: Uuid,
    name: String,
}

/// The name of the tunnel behind the Worker `name`; its prefix is what marks a tunnel as flareway's.
#[must_use]
pub fn tunnel_name(name: &WorkerName) -> String {
    format!("flareway-{name}")
}

impl Relay {
    /// Fails when the account token cannot see Workers VPC at all, before anything is created with it.
    pub async fn check_vpc_access(&self) -> Result<(), ApiError> {
        let request = self.api().account_request(Method::GET, "connectivity/directory/services?per_page=1");
        let _: IgnoredAny = self.api().send("check access to Workers VPC", request).await?;
        Ok(())
    }

    /// The tunnel behind the Worker `name`, if the account has one.
    pub async fn find_tunnel(&self, name: &WorkerName) -> Result<Option<Uuid>, ApiError> {
        let expected = tunnel_name(name);
        let request = self.api().account_request(Method::GET, &format!("cfd_tunnel?name={expected}&is_deleted=false"));
        let found: Vec<ListedTunnel> = self.api().send("look up the tunnel", request).await?;
        Ok(found.into_iter().find(|tunnel| tunnel.name == expected).map(|tunnel| tunnel.id))
    }

    /// Creates the tunnel behind the Worker `name`, which a connector then serves with `secret`.
    pub async fn create_tunnel(&self, name: &WorkerName, secret: &[u8]) -> Result<CreatedTunnel, ApiError> {
        let tunnel =
            NewTunnel { name: &tunnel_name(name), tunnel_secret: &STANDARD.encode(secret), config_src: "local" };
        let request = self.api().account_request(Method::POST, "cfd_tunnel").json(&tunnel);
        self.api().send("create the tunnel", request).await
    }

    /// Deletes a tunnel and disconnects any connector still serving it.
    pub async fn delete_tunnel(&self, id: Uuid) -> Result<(), ApiError> {
        let request = self.api().account_request(Method::DELETE, &format!("cfd_tunnel/{id}?cascade=true"));
        self.api().send_unit("delete the tunnel", request).await
    }
}
