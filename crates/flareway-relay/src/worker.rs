//! Deploying the relay Worker that gives a tunnel its fixed `workers.dev` URL.

use std::collections::BTreeSet;
use std::str::FromStr;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use flareway_auth::Secret;
use flareway_auth::carrier::WorkerPolicyJson;
use reqwest::multipart::{Form, Part};
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::api::{ApiError, CloudflareApi, Page};
use crate::zone::ZoneDns;

pub const RELAY_SCRIPT: &str = include_str!("relay.js");
const MAIN_MODULE: &str = "relay.js";
/// The Worker's binding to its tunnel; only a relay that uses Workers VPC has it.
const TUNNEL_BINDING: &str = "TUNNEL";
// Why: pins the Workers runtime behaviour the relay was verified against (live tests, 2026-09).
const COMPATIBILITY_DATE: &str = "2026-09-01";
/// Tag on every Worker flareway uploads, so cleanup never touches anything else in the account.
pub const WORKER_TAG: &str = "flareway";
// Why: Cloudflare caps GET /workers/workers per_page at 100 (verified live 2026-12-25).
const LIST_PAGE_SIZE: usize = 100;
// Why: bounds pagination at 100,000 Workers so a malformed server cannot loop forever.
const MAX_LIST_PAGES: usize = 1000;
// Why: Cloudflare's error code for a missing Worker on GET /workers/workers/{name} (HTTP 404).
const WORKER_NOT_FOUND_CODE: i64 = 10007;

// Why: the connector answers a Workers VPC stream whatever address it names. An IP address needs no DNS lookup, which
// Cloudflare documents as failing on HTTP/2 connectors.
const VPC_TARGET: &str = "http://127.0.0.1";

/// Where the relay Worker forwards requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayTarget {
    /// The public URL of a quick tunnel, without a trailing slash.
    Url(String),
    /// The tunnel with this ID, through a Workers VPC network binding.
    Vpc(Uuid),
}

#[derive(Debug, Clone, Serialize)]
pub struct RelaySettings {
    pub target: RelayTarget,
    pub relay_secret: Option<Secret>,
    pub tcp_secret: Option<Secret>,
    pub ssh_secret: Option<Secret>,
    pub access_policy: Option<WorkerPolicyJson>,
}

impl RelaySettings {
    /// Covers everything a deployment uploads, so that any change to it is noticed.
    ///
    /// # Panics
    /// Only if serialization of the plain settings fields fails.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        let mut hash = Sha256::new();
        hash.update(RELAY_SCRIPT);
        hash.update(COMPATIBILITY_DATE);
        hash.update(serde_json::to_vec(self).expect("invariant: relay settings contain serializable secrets"));
        URL_SAFE_NO_PAD.encode(hash.finalize())
    }
}
// Why: Workers script names are DNS labels on workers.dev, limited to 63 characters.
const MAX_WORKER_NAME: usize = 63;

/// A Workers script name, which also becomes the first label of the `workers.dev` hostname.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerName(String);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0:?} is not a valid Worker name: use 1-63 lowercase letters, digits and inner hyphens")]
pub struct InvalidWorkerName(String);

impl FromStr for WorkerName {
    type Err = InvalidWorkerName;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let allowed = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
        let valid = !input.is_empty()
            && input.len() <= MAX_WORKER_NAME
            && input.chars().all(allowed)
            && !input.starts_with('-')
            && !input.ends_with('-');
        if !valid {
            return Err(InvalidWorkerName(input.to_owned()));
        }
        Ok(Self(input.to_owned()))
    }
}

impl WorkerName {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for WorkerName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Serialize)]
struct Metadata<'a> {
    main_module: &'a str,
    compatibility_date: &'a str,
    bindings: Vec<Binding<'a>>,
    // Why: version uploads replace the full binding set; omitted secrets must disappear when protection is disabled.
    keep_bindings: [&'a str; 0],
    tags: [&'a str; 1],
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Binding<'a> {
    PlainText { name: &'a str, text: &'a str },
    SecretText { name: &'a str, text: &'a str },
    VpcNetwork { name: &'a str, tunnel_id: Uuid },
}

impl RelaySettings {
    fn bindings(&self) -> Vec<Binding<'_>> {
        let mut bindings = match &self.target {
            RelayTarget::Url(url) => vec![Binding::PlainText { name: "TARGET", text: url }],
            RelayTarget::Vpc(tunnel_id) => vec![
                Binding::PlainText { name: "TARGET", text: VPC_TARGET },
                Binding::VpcNetwork { name: TUNNEL_BINDING, tunnel_id: *tunnel_id },
            ],
        };
        let secrets = [
            ("RELAY_SECRET", self.relay_secret.as_ref().map(Secret::expose)),
            ("TCP_SECRET", self.tcp_secret.as_ref().map(Secret::expose)),
            ("SSH_SECRET", self.ssh_secret.as_ref().map(Secret::expose)),
            ("ACCESS_POLICY", self.access_policy.as_ref().map(WorkerPolicyJson::as_str)),
        ];
        bindings
            .extend(secrets.into_iter().filter_map(|(name, text)| text.map(|text| Binding::SecretText { name, text })));
        bindings
    }
}

#[derive(Deserialize)]
struct WorkerSettings {
    #[serde(default)]
    bindings: Vec<BoundName>,
}

#[derive(Deserialize)]
struct BoundName {
    name: String,
}

#[derive(Serialize)]
struct SubdomainToggle {
    enabled: bool,
    previews_enabled: bool,
}

#[derive(Deserialize)]
struct AccountSubdomain {
    subdomain: String,
}

#[derive(Deserialize)]
struct WorkerRecord {
    name: String,
    #[serde(default)]
    tags: Option<Vec<String>>,
    created_on: Option<String>,
    updated_on: Option<String>,
}

impl WorkerRecord {
    fn is_tagged(&self) -> bool {
        self.tags.as_ref().is_some_and(|tags| tags.iter().any(|tag| tag == WORKER_TAG))
    }
}

/// A flareway-tagged Worker found in the account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeployedWorker {
    pub name: WorkerName,
    /// RFC 3339 creation time, as Cloudflare reported it.
    pub created_on: Option<String>,
    /// RFC 3339 time of the last modification, as Cloudflare reported it.
    pub modified_on: Option<String>,
}

/// Whether deleting a Worker requires the tag that marks it as deployed by flareway.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnershipCheck {
    /// Refuse a Worker without the tag.
    RequireTag,
    /// Delete the named Worker whoever deployed it. Nothing restores a deleted Worker.
    IgnoreTag,
}

/// A Worker that was present and passed its [`OwnershipCheck`]; the only way to send a deletion.
#[derive(Debug)]
pub struct DeletableWorker<'a> {
    api: &'a CloudflareApi,
    name: &'a WorkerName,
}

impl DeletableWorker<'_> {
    /// Deletes the Worker. Cloudflare still refuses while other Workers reference it.
    pub async fn delete(self) -> Result<(), ApiError> {
        let request = self.api.account_request(Method::DELETE, &format!("workers/scripts/{}", self.name));
        self.api.send_unit("delete the relay Worker", request).await
    }
}

#[derive(Deserialize)]
struct UploadedVersion {
    id: Uuid,
}

#[derive(Serialize)]
struct Deployment {
    strategy: &'static str,
    versions: [DeploymentVersion; 1],
}

#[derive(Serialize)]
struct DeploymentVersion {
    version_id: Uuid,
    percentage: u8,
}

fn verify_owner(worker: Option<&WorkerRecord>, name: &WorkerName, check: OwnershipCheck) -> Result<bool, ApiError> {
    let Some(worker) = worker else { return Ok(false) };
    if check == OwnershipCheck::RequireTag && !worker.is_tagged() {
        return Err(ApiError::UnmanagedWorker(name.to_string()));
    }
    Ok(true)
}

#[derive(Debug, Clone)]
pub struct Relay {
    api: CloudflareApi,
}

impl Relay {
    #[must_use]
    pub const fn new(api: CloudflareApi) -> Self {
        Self { api }
    }

    pub(crate) const fn api(&self) -> &CloudflareApi {
        &self.api
    }

    /// The DNS records of the same account.
    #[must_use]
    pub fn dns(&self) -> ZoneDns {
        ZoneDns::new(self.api.clone())
    }

    /// The account's `<subdomain>.workers.dev`; an account gets one when Workers is first opened in the dashboard.
    pub async fn account_subdomain(&self) -> Result<String, ApiError> {
        let request = self.api.account_request(Method::GET, "workers/subdomain");
        let found: AccountSubdomain = self.api.send("read the workers.dev subdomain", request).await?;
        Ok(found.subdomain)
    }

    /// Uploads (or replaces) the relay Worker, and serves it on `workers.dev`.
    ///
    /// # Panics
    ///
    /// Never in practice: the only `expect` serializes a struct of plain strings to JSON.
    pub async fn deploy(&self, name: &WorkerName, settings: &RelaySettings) -> Result<(), ApiError> {
        let existing = self.worker("check relay ownership", name).await?;
        let exists = verify_owner(existing.as_ref(), name, OwnershipCheck::RequireTag)?;
        let metadata = Metadata {
            main_module: MAIN_MODULE,
            compatibility_date: COMPATIBILITY_DATE,
            bindings: settings.bindings(),
            keep_bindings: [],
            tags: [WORKER_TAG],
        };
        let metadata = serde_json::to_string(&metadata).expect("invariant: metadata is plain serializable data");
        let form = Form::new().part("metadata", Part::text(metadata).mime_str("application/json")?).part(
            MAIN_MODULE,
            Part::text(RELAY_SCRIPT).file_name(MAIN_MODULE).mime_str("application/javascript+module")?,
        );
        if exists {
            let upload =
                self.api.account_request(Method::POST, &format!("workers/scripts/{name}/versions")).multipart(form);
            let version: UploadedVersion = self.api.send("upload the relay version", upload).await?;
            let deployment = Deployment {
                strategy: "percentage",
                versions: [DeploymentVersion { version_id: version.id, percentage: 100 }],
            };
            let deploy = self
                .api
                .account_request(Method::POST, &format!("workers/scripts/{name}/deployments"))
                .json(&deployment);
            self.api.send_unit("deploy the relay version", deploy).await?;
        } else {
            // Why: Cloudflare's version API requires an existing Worker; its initial upload creates and deploys it.
            let upload = self.api.account_request(Method::PUT, &format!("workers/scripts/{name}")).multipart(form);
            self.api.send_unit("create the relay Worker", upload).await?;
        }

        let toggle = SubdomainToggle { enabled: true, previews_enabled: false };
        let enable = self.api.account_request(Method::POST, &format!("workers/scripts/{name}/subdomain")).json(&toggle);
        self.api.send_unit("enable the workers.dev route", enable).await
    }

    /// The account's flareway-tagged Workers, in Cloudflare's order. A tagged Worker whose name is not a valid
    /// [`WorkerName`] cannot have been deployed by flareway and is left out.
    pub async fn list(&self) -> Result<Vec<DeployedWorker>, ApiError> {
        let mut workers = Vec::new();
        let mut seen = BTreeSet::new();
        let mut page = 1usize;
        loop {
            let path = format!("workers/workers?page={page}&per_page={LIST_PAGE_SIZE}");
            let reply: Page<WorkerRecord> =
                self.api.send_page("list relay Workers", self.api.account_request(Method::GET, &path)).await?;
            let count = reply.items.len();
            for record in reply.items {
                if !record.is_tagged() || !seen.insert(record.name.clone()) {
                    continue;
                }
                let Ok(name) = record.name.parse() else { continue };
                workers.push(DeployedWorker { name, created_on: record.created_on, modified_on: record.updated_on });
            }
            let done = match reply.info {
                Some(info) if info.per_page > 0 => {
                    count == 0 || info.page.saturating_mul(info.per_page) >= info.total_count
                }
                _ => count < LIST_PAGE_SIZE,
            };
            if done {
                return Ok(workers);
            }
            if page >= MAX_LIST_PAGES {
                return Err(ApiError::UnexpectedBody {
                    operation: "list relay Workers".to_owned(),
                    status: StatusCode::OK,
                    excerpt: format!("pagination exceeded {MAX_LIST_PAGES} pages"),
                });
            }
            page += 1;
        }
    }

    /// Finds the exactly named Worker and applies `check` to it; `None` when the account has no such Worker.
    pub async fn find_deletable<'a>(
        &'a self,
        name: &'a WorkerName,
        check: OwnershipCheck,
    ) -> Result<Option<DeletableWorker<'a>>, ApiError> {
        let existing = self.worker("check relay ownership", name).await?;
        Ok(verify_owner(existing.as_ref(), name, check)?.then_some(DeletableWorker { api: &self.api, name }))
    }

    /// Whether the existing Worker `name` forwards through a Workers VPC tunnel binding.
    pub async fn uses_tunnel_binding(&self, name: &WorkerName) -> Result<bool, ApiError> {
        let request = self.api.account_request(Method::GET, &format!("workers/scripts/{name}/settings"));
        let settings: WorkerSettings = self.api.send("read the relay Worker's bindings", request).await?;
        Ok(settings.bindings.iter().any(|binding| binding.name == TUNNEL_BINDING))
    }

    async fn worker(&self, operation: &str, name: &WorkerName) -> Result<Option<WorkerRecord>, ApiError> {
        self.api
            .send_optional(
                operation,
                self.api.account_request(Method::GET, &format!("workers/workers/{name}")),
                WORKER_NOT_FOUND_CODE,
            )
            .await
    }
}

/// `https://<name>.<subdomain>.workers.dev`.
#[must_use]
pub fn relay_url(name: &WorkerName, account_subdomain: &str) -> String {
    format!("https://{name}.{account_subdomain}.workers.dev")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_changes_invalidate_the_deployment_checkpoint() {
        let public = RelaySettings {
            target: RelayTarget::Url("https://x.trycloudflare.com".into()),
            relay_secret: None,
            tcp_secret: None,
            ssh_secret: None,
            access_policy: None,
        };
        let moved = RelaySettings { target: RelayTarget::Vpc(Uuid::from_u128(1)), ..public.clone() };
        assert_ne!(public.fingerprint(), moved.fingerprint());
        let protected = RelaySettings { relay_secret: Some(Secret::random().expect("proof")), ..public.clone() };
        assert_ne!(public.fingerprint(), protected.fingerprint());
        let mut with_tcp = protected.clone();
        with_tcp.tcp_secret = Some(Secret::random().expect("TCP key"));
        assert_ne!(protected.fingerprint(), with_tcp.fingerprint());
        let mut with_ssh = with_tcp.clone();
        with_ssh.ssh_secret = Some(Secret::random().expect("SSH key"));
        assert_ne!(with_tcp.fingerprint(), with_ssh.fingerprint());
        let mut with_policy = with_ssh.clone();
        with_policy.access_policy =
            Some(flareway_auth::carrier::AccessPolicy::empty().to_worker_binding_json().expect("policy json"));
        assert_ne!(with_ssh.fingerprint(), with_policy.fingerprint());
        assert_eq!(with_policy.fingerprint(), with_policy.fingerprint());
        assert!(!format!("{with_policy:?}").contains(with_policy.tcp_secret.as_ref().expect("tcp secret").expose()));
        assert!(!format!("{with_policy:?}").contains(with_policy.ssh_secret.as_ref().expect("ssh secret").expose()));
        assert!(!format!("{with_policy:?}").contains("\"rs\""));
    }

    #[test]
    fn cleanup_requires_an_exact_name_and_ownership_tag() {
        let name = "box".parse().expect("name");
        let record = |tags| WorkerRecord { name: "box".into(), tags, created_on: None, updated_on: None };
        let verify = |worker: Option<&WorkerRecord>| verify_owner(worker, &name, OwnershipCheck::RequireTag);
        assert!(!verify(None).expect("absent"));
        for tags in [None, Some(vec![]), Some(vec!["flareway-other".into()])] {
            assert!(matches!(verify(Some(&record(tags))), Err(ApiError::UnmanagedWorker(_))));
        }
        assert!(verify(Some(&record(Some(vec![WORKER_TAG.into()])))).expect("owned"));
    }

    #[test]
    fn validates_worker_names() {
        assert!("box-1".parse::<WorkerName>().is_ok());
        assert!("a".parse::<WorkerName>().is_ok());
        for bad in ["", "-box", "box-", "Box", "my_box", "b.x", &"a".repeat(64)] {
            assert!(bad.parse::<WorkerName>().is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn builds_the_workers_dev_url() {
        let name: WorkerName = "box".parse().expect("valid");
        assert_eq!(relay_url(&name, "alice"), "https://box.alice.workers.dev");
    }

    #[test]
    fn metadata_matches_the_upload_format() {
        let secret = Secret::random().expect("secret");
        let mut settings = RelaySettings {
            target: RelayTarget::Url("https://x.trycloudflare.com".into()),
            relay_secret: Some(secret.clone()),
            tcp_secret: None,
            ssh_secret: None,
            access_policy: None,
        };
        let upload = |settings: &RelaySettings| -> serde_json::Value {
            let metadata = Metadata {
                main_module: MAIN_MODULE,
                compatibility_date: COMPATIBILITY_DATE,
                bindings: settings.bindings(),
                keep_bindings: [],
                tags: [WORKER_TAG],
            };
            serde_json::to_value(&metadata).expect("serializable")
        };
        let json = upload(&settings);
        assert_eq!(json["main_module"], "relay.js");
        assert_eq!(
            json["bindings"],
            serde_json::json!([
                {"type": "plain_text", "name": "TARGET", "text": "https://x.trycloudflare.com"},
                {"type": "secret_text", "name": "RELAY_SECRET", "text": secret.expose()},
            ])
        );
        assert_eq!(json["tags"][0], "flareway");
        assert_eq!(json["keep_bindings"], serde_json::json!([]));

        settings.target = RelayTarget::Vpc(Uuid::from_u128(7));
        assert_eq!(
            upload(&settings)["bindings"][1],
            serde_json::json!({"type": "vpc_network", "name": "TUNNEL", "tunnel_id": Uuid::from_u128(7)})
        );
    }
}
