//! The DNS record that gives a permanent tunnel an address in a zone of the account.
//!
//! A record carries a comment that names its tunnel. Only a record with that comment is ever changed or deleted.

use std::fmt;
use std::str::FromStr;

use reqwest::Method;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::api::{ApiError, CloudflareApi};
use crate::worker::WorkerName;

const MAX_HOSTNAME: usize = 253;
const MAX_LABEL: usize = 63;
/// Names that Cloudflare hands out itself, which no account has as a zone.
const SHARED_DOMAINS: [&str; 3] = ["workers.dev", "trycloudflare.com", "cfargotunnel.com"];

/// A lowercase DNS name with at least two labels, such as `app.example.com`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ZoneHostname(String);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0:?} is not a hostname in a domain of your own, such as app.example.com")]
pub struct InvalidHostname(String);

impl FromStr for ZoneHostname {
    type Err = InvalidHostname;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let name = input.to_ascii_lowercase();
        let is_label = |label: &str| {
            !label.is_empty()
                && label.len() <= MAX_LABEL
                && label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        };
        let is_shared = |domain: &&str| name == **domain || name.ends_with(&format!(".{domain}"));
        // Why: an all-digit last label is an IPv4 address.
        let is_address = name.rsplit('.').next().is_some_and(|label| label.bytes().all(|byte| byte.is_ascii_digit()));
        if name.len() > MAX_HOSTNAME
            || !name.contains('.')
            || !name.split('.').all(is_label)
            || is_address
            || SHARED_DOMAINS.iter().any(is_shared)
        {
            return Err(InvalidHostname(input.to_owned()));
        }
        Ok(Self(name))
    }
}

impl TryFrom<String> for ZoneHostname {
    type Error = InvalidHostname;

    fn try_from(input: String) -> Result<Self, Self::Error> {
        input.parse()
    }
}

impl From<ZoneHostname> for String {
    fn from(hostname: ZoneHostname) -> Self {
        hostname.0
    }
}

impl fmt::Display for ZoneHostname {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl ZoneHostname {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The domains that could hold this name, the longest first.
    fn candidates(&self) -> impl Iterator<Item = &str> {
        std::iter::successors(Some(self.as_str()), |name| name.split_once('.').map(|(_, parent)| parent))
            .filter(|name| name.contains('.'))
    }
}

#[derive(Debug, Clone, Deserialize)]
struct Zone {
    id: String,
    name: String,
}

#[derive(Debug, Clone, Deserialize)]
struct Record {
    id: String,
    #[serde(rename = "type")]
    kind: String,
    content: String,
    #[serde(default)]
    proxied: bool,
    #[serde(default)]
    comment: Option<String>,
}

#[derive(Serialize)]
struct NewRecord<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
    name: &'a str,
    content: &'a str,
    proxied: bool,
    // Why: 1 means automatic, the only value Cloudflare accepts for proxied records.
    ttl: u32,
    comment: &'a str,
}

/// Points names in the account's zones at its tunnels.
#[derive(Debug, Clone)]
pub struct ZoneDns {
    api: CloudflareApi,
}

impl ZoneDns {
    #[must_use]
    pub const fn new(api: CloudflareApi) -> Self {
        Self { api }
    }

    /// Makes `hostname` lead to `tunnel`. Refuses if it has a record that is not from the tunnel `name`.
    pub async fn point(&self, hostname: &ZoneHostname, name: &WorkerName, tunnel: Uuid) -> Result<(), ApiError> {
        let zone = self.zone_of(hostname).await?;
        let target = format!("{tunnel}.cfargotunnel.com");
        let comment = ownership_comment(name);
        let record = NewRecord {
            kind: "CNAME",
            name: hostname.as_str(),
            content: &target,
            proxied: true,
            ttl: 1,
            comment: &comment,
        };
        let records = format!("zones/{}/dns_records", zone.id);
        let current = self.address_records(&zone, hostname).await?;
        if current.iter().any(|record| !record.belongs_to(name)) {
            return Err(ApiError::UnmanagedRecord(hostname.to_string()));
        }
        // Why the first is enough: a name can have only one CNAME record.
        let request = match current.first() {
            Some(current) if current.content == target && current.proxied => return Ok(()),
            Some(current) => self.api.request(Method::PATCH, &format!("{records}/{}", current.id)),
            None => self.api.request(Method::POST, &records),
        };
        self.api.send_unit("save the DNS record", request.json(&record)).await
    }

    /// Deletes the record that [`Self::point`] made, and tells whether there was one. Leaves any other record alone.
    pub async fn remove(&self, hostname: &ZoneHostname, name: &WorkerName) -> Result<bool, ApiError> {
        let zone = self.zone_of(hostname).await?;
        let records = self.address_records(&zone, hostname).await?;
        let Some(record) = records.iter().find(|record| record.belongs_to(name)) else { return Ok(false) };
        let request = self.api.request(Method::DELETE, &format!("zones/{}/dns_records/{}", zone.id, record.id));
        self.api.send_unit("delete the DNS record", request).await?;
        Ok(true)
    }

    async fn zone_of(&self, hostname: &ZoneHostname) -> Result<Zone, ApiError> {
        for candidate in hostname.candidates() {
            let request = self.api.request(Method::GET, "zones").query(&[
                ("name", candidate),
                ("account.id", self.api.account_id()),
                ("status", "active"),
            ]);
            let zones: Vec<Zone> = self.api.send("look up the zone", request).await?;
            if let Some(zone) = zones.into_iter().find(|zone| zone.name == candidate) {
                return Ok(zone);
            }
        }
        Err(ApiError::NoZone(hostname.to_string()))
    }

    /// The records at `hostname` that decide where a browser goes; mail and text records can stay beside the tunnel.
    async fn address_records(&self, zone: &Zone, hostname: &ZoneHostname) -> Result<Vec<Record>, ApiError> {
        let request = self
            .api
            .request(Method::GET, &format!("zones/{}/dns_records", zone.id))
            .query(&[("name", hostname.as_str())]);
        let mut records: Vec<Record> = self.api.send("look up the DNS records", request).await?;
        records.retain(|record| ["A", "AAAA", "CNAME"].contains(&record.kind.as_str()));
        Ok(records)
    }
}

impl Record {
    fn belongs_to(&self, name: &WorkerName) -> bool {
        self.kind == "CNAME" && self.comment.as_deref() == Some(ownership_comment(name).as_str())
    }
}

/// Marks a record as the one of the tunnel `name`. Fits the 100 characters that the free plan allows.
fn ownership_comment(name: &WorkerName) -> String {
    format!("Managed by flareway ({name})")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hostname_belongs_to_a_domain_the_account_can_own() {
        let name: ZoneHostname = "App.Example.co.uk".parse().expect("valid");
        assert_eq!(name.candidates().collect::<Vec<_>>(), ["app.example.co.uk", "example.co.uk", "co.uk"]);
        let too_long = format!("{}.example.com", "a".repeat(64));
        for refused in [
            "",
            "localhost",
            "a..com",
            "-a.com",
            "a_b.com",
            "https://a.com",
            "a.com.",
            "*.a.com",
            "10.0.0.1",
            &too_long,
        ] {
            assert!(refused.parse::<ZoneHostname>().is_err(), "{refused:?}");
        }
        for shared in ["box.me.workers.dev", "x.trycloudflare.com", "x.cfargotunnel.com"] {
            assert!(shared.parse::<ZoneHostname>().is_err(), "{shared}");
        }
    }

    #[test]
    fn the_longest_worker_name_fits_the_free_plans_comment() {
        assert!(ownership_comment(&"a".repeat(63).parse().expect("name")).len() <= 100);
    }
}
