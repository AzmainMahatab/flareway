//! Listing and deleting the relay Workers deployed to a Cloudflare account.

use std::sync::atomic::{AtomicBool, Ordering};

use flareway_relay::api::{ApiError, CloudflareApi, Credentials};
use flareway_relay::worker::Relay;
pub use flareway_relay::worker::{DeployedWorker, OwnershipCheck, WorkerName};
pub use flareway_relay::zone::ZoneHostname;

use tracing::debug;
use uuid::Uuid;

use crate::error::Result;
use crate::retry;

/// What [`cleanup_worker`] or [`cleanup_zone`] found and did. Either way the account no longer has what it deletes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cleanup {
    /// The Worker, DNS record or tunnel existed and is now gone.
    Deleted,
    /// The account had none of them.
    AlreadyAbsent,
}

/// Lists the account's flareway-tagged Workers, retrying transient Cloudflare failures.
///
/// `http` should carry a request timeout; [`crate::default_http_client`] has one.
pub async fn list_workers(http: reqwest::Client, credentials: Credentials) -> Result<Vec<DeployedWorker>> {
    list(&Relay::new(CloudflareApi::new(http, credentials))).await
}

/// Deletes the exactly named Worker and the permanent tunnel flareway created for it, retrying transient Cloudflare
/// failures. Repeating a cleanup succeeds.
///
/// With [`OwnershipCheck::RequireTag`], a Worker flareway did not tag is refused with
/// [`ApiError::UnmanagedWorker`] and left untouched. Cloudflare refuses to delete a Worker that other Workers
/// reference, whichever check is chosen.
///
/// Stop a connector still serving the Worker first, or its next deployment recreates the Worker, and discard its saved
/// credentials only once this returns `Ok`.
///
/// `http` should carry a request timeout; [`crate::default_http_client`] has one.
pub async fn cleanup_worker(
    http: reqwest::Client,
    credentials: Credentials,
    name: &WorkerName,
    check: OwnershipCheck,
) -> Result<Cleanup> {
    cleanup(&Relay::new(CloudflareApi::new(http, credentials)), name, check).await
}

/// Deletes the DNS record that flareway created at `hostname` for the tunnel `name`, and that tunnel, retrying
/// transient Cloudflare failures. Repeating a cleanup succeeds.
///
/// A record that flareway did not create for this tunnel is left alone. Stop a connector still serving the tunnel first.
///
/// `http` should carry a request timeout; [`crate::default_http_client`] has one.
pub async fn cleanup_zone(
    http: reqwest::Client,
    credentials: Credentials,
    name: &WorkerName,
    hostname: &ZoneHostname,
) -> Result<Cleanup> {
    remove_zone(&Relay::new(CloudflareApi::new(http, credentials)), name, hostname).await
}

async fn remove_zone(relay: &Relay, name: &WorkerName, hostname: &ZoneHostname) -> Result<Cleanup> {
    // Why remembered across attempts: see `cleanup`.
    let found = AtomicBool::new(false);
    let dns = relay.dns();
    retry::transient("deleting the DNS record and tunnel", ApiError::is_transient, || async {
        found.fetch_or(dns.remove(hostname, name).await?, Ordering::Relaxed);
        let Some(tunnel) = relay.find_tunnel(name).await? else { return Ok(()) };
        found.store(true, Ordering::Relaxed);
        relay.delete_tunnel(tunnel).await
    })
    .await?;
    Ok(if found.into_inner() { Cleanup::Deleted } else { Cleanup::AlreadyAbsent })
}

async fn list(relay: &Relay) -> Result<Vec<DeployedWorker>> {
    Ok(retry::transient("listing the relay Workers", ApiError::is_transient, || relay.list()).await?)
}

async fn cleanup(relay: &Relay, name: &WorkerName, check: OwnershipCheck) -> Result<Cleanup> {
    // Why: each attempt looks first, so a retry after an unanswered delete sees the absence and succeeds; remembering
    // that something was there keeps that retry from reporting that nothing was deleted.
    let found = AtomicBool::new(false);
    retry::transient("deleting the relay Worker", ApiError::is_transient, || async {
        let worker = relay.find_deletable(name, check).await?;
        let tunnel = find_tunnel(relay, name, worker.is_some()).await?;
        found.fetch_or(worker.is_some() || tunnel.is_some(), Ordering::Relaxed);
        // Why this order: the tunnel can still be found by its name once the Worker is gone.
        if let Some(worker) = worker {
            worker.delete().await?;
        }
        match tunnel {
            Some(id) => relay.delete_tunnel(id).await,
            None => Ok(()),
        }
    })
    .await?;
    Ok(if found.into_inner() { Cleanup::Deleted } else { Cleanup::AlreadyAbsent })
}

/// Finds the Worker's permanent tunnel. A token without access to tunnels is refused only if the Worker uses one.
async fn find_tunnel(relay: &Relay, name: &WorkerName, worker_exists: bool) -> Result<Option<Uuid>, ApiError> {
    match relay.find_tunnel(name).await {
        Err(err) if err.is_permission_denied() => {
            if worker_exists && relay.uses_tunnel_binding(name).await? {
                return Err(err);
            }
            debug!(%err, "the account token cannot see tunnels");
            Ok(None)
        }
        found => found,
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::task::JoinHandle;

    use super::*;
    use crate::Error;

    const LIST_P1: &str = "GET /client/v4/accounts/acct/workers/workers?page=1&per_page=100 HTTP/1.1";
    const LIST_P2: &str = "GET /client/v4/accounts/acct/workers/workers?page=2&per_page=100 HTTP/1.1";
    const GET_BOX: &str = "GET /client/v4/accounts/acct/workers/workers/box HTTP/1.1";
    const DELETE_BOX: &str = "DELETE /client/v4/accounts/acct/workers/scripts/box HTTP/1.1";
    const FIND_TUNNEL: &str = "GET /client/v4/accounts/acct/cfd_tunnel?name=flareway-box&is_deleted=false HTTP/1.1";
    const DELETE_TUNNEL: &str =
        "DELETE /client/v4/accounts/acct/cfd_tunnel/00000000-0000-0000-0000-000000000007?cascade=true HTTP/1.1";
    const GET_SETTINGS: &str = "GET /client/v4/accounts/acct/workers/scripts/box/settings HTTP/1.1";
    const NO_TUNNEL: &str = r#"{"success":true,"errors":[],"messages":[],"result":[]}"#;
    const TUNNEL: &str = r#"{"success":true,"errors":[],"messages":[],"result":[
        {"id":"00000000-0000-0000-0000-000000000008","name":"flareway-box-2"},
        {"id":"00000000-0000-0000-0000-000000000007","name":"flareway-box"}]}"#;
    const FORBIDDEN: &str =
        r#"{"success":false,"errors":[{"code":10000,"message":"Authentication error"}],"result":null}"#;
    const DELETED: &str = r#"{"success":true,"errors":[],"messages":[],"result":null}"#;
    const ABSENT_BOX: &str = r#"{"success":false,"errors":[{"code":10007,"message":"This Worker does not exist on your account."}],"messages":[],"result":null}"#;
    const TAGGED_BOX: &str = r#"{"success":true,"errors":[],"messages":[],"result":{"id":"00000000000000000000000000000001","name":"box","tags":["flareway"]}}"#;
    const UNTAGGED_BOX: &str = r#"{"success":true,"errors":[],"messages":[],"result":{"id":"00000000000000000000000000000001","name":"box","tags":["mine"]}}"#;

    enum Reply {
        Json(u16, &'static str),
        HangUp,
    }

    /// Answers one request per scripted reply, then stops listening, so an unexpected further request fails.
    struct FakeCloudflare {
        relay: Relay,
        requests: JoinHandle<Vec<String>>,
    }

    impl FakeCloudflare {
        async fn start(replies: Vec<Reply>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let base = format!("http://{}/client/v4", listener.local_addr().expect("address"));
            let http = flareway_auth::http_client_builder().expect("TLS backend").no_proxy().build().expect("client");
            let credentials = Credentials { account_id: "acct".into(), api_token: "test-token".into() };
            let api = CloudflareApi::with_base(http, credentials, &base.parse().expect("base URL"));
            Self { relay: Relay::new(api), requests: tokio::spawn(serve(listener, replies)) }
        }

        /// The request lines received; waits until every scripted reply was used.
        async fn requests(self) -> Vec<String> {
            self.requests.await.expect("server")
        }
    }

    async fn serve(listener: TcpListener, replies: Vec<Reply>) -> Vec<String> {
        let mut lines = Vec::new();
        for reply in replies {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(stream.read_u8().await.expect("request head"));
            }
            let head = String::from_utf8(head).expect("ASCII request head");
            assert!(head.contains("authorization: Bearer test-token\r\n"), "unauthenticated request");
            lines.push(head.lines().next().expect("request line").to_owned());
            if let Reply::Json(status, body) = reply {
                let response = format!(
                    "HTTP/1.1 {status} Reply\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).await.expect("reply");
                // Why: the side that closes first blocks its port pair for a while. Windows may give the client's next
                // connection the same port, and that connection then hangs.
                let _ = stream.read(&mut [0]).await;
            }
        }
        lines
    }

    fn box_name() -> WorkerName {
        "box".parse().expect("name")
    }

    #[tokio::test]
    async fn lists_only_tagged_workers_across_pages() {
        let page1 = r#"{"success":true,"errors":null,"messages":[],"result_info":{"page":1,"per_page":2,"count":2,"total_count":3},"result":[
            {"id":"id-1","name":"box","tags":["team","flareway"],"created_on":"2026-01-02T03:04:05Z","updated_on":"2026-02-03T04:05:06Z"},
            {"id":"id-2","name":"null-tags","tags":null}]}"#;
        let page2 = r#"{"success":true,"errors":null,"messages":[],"result_info":{"page":2,"per_page":2,"count":3,"total_count":3},"result":[
            {"id":"id-1","name":"box","tags":["flareway"],"created_on":"2026-01-02T03:04:05Z","updated_on":"2026-02-03T04:05:06Z"},
            {"id":"id-3","name":"no-tags"},
            {"id":"id-4","name":"similar-tag","tags":["flareway-other"]},
            {"id":"id-5","name":"bare","tags":["flareway"]}]}"#;
        let cloudflare = FakeCloudflare::start(vec![Reply::Json(200, page1), Reply::Json(200, page2)]).await;
        let workers = list(&cloudflare.relay).await.expect("listed");
        assert_eq!(
            workers,
            [
                DeployedWorker {
                    name: box_name(),
                    created_on: Some("2026-01-02T03:04:05Z".into()),
                    modified_on: Some("2026-02-03T04:05:06Z".into()),
                },
                DeployedWorker { name: "bare".parse().expect("name"), created_on: None, modified_on: None },
            ]
        );
        assert_eq!(cloudflare.requests().await, [LIST_P1, LIST_P2]);
    }

    #[tokio::test]
    async fn cleanup_deletes_a_tagged_worker_and_a_forced_untagged_one() {
        for (worker, check) in [(TAGGED_BOX, OwnershipCheck::RequireTag), (UNTAGGED_BOX, OwnershipCheck::IgnoreTag)] {
            let replies = vec![Reply::Json(200, worker), Reply::Json(200, NO_TUNNEL), Reply::Json(200, DELETED)];
            let cloudflare = FakeCloudflare::start(replies).await;
            let outcome = cleanup(&cloudflare.relay, &box_name(), check).await.expect("deleted");
            assert_eq!(outcome, Cleanup::Deleted);
            assert_eq!(cloudflare.requests().await, [GET_BOX, FIND_TUNNEL, DELETE_BOX]);
        }
    }

    #[tokio::test]
    async fn cleanup_deletes_only_the_tunnel_named_after_the_worker_even_when_the_worker_is_gone() {
        let deleted = || Reply::Json(200, DELETED);
        for (worker, expected) in [
            (vec![Reply::Json(200, TAGGED_BOX)], vec![GET_BOX, FIND_TUNNEL, DELETE_BOX, DELETE_TUNNEL]),
            (vec![Reply::Json(404, ABSENT_BOX)], vec![GET_BOX, FIND_TUNNEL, DELETE_TUNNEL]),
        ] {
            let mut replies = worker;
            replies.push(Reply::Json(200, TUNNEL));
            replies.extend((replies.len()..expected.len()).map(|_| deleted()));
            let cloudflare = FakeCloudflare::start(replies).await;
            let outcome = cleanup(&cloudflare.relay, &box_name(), OwnershipCheck::RequireTag).await.expect("deleted");
            assert_eq!(outcome, Cleanup::Deleted);
            assert_eq!(cloudflare.requests().await, expected);
        }
    }

    #[tokio::test]
    async fn a_token_without_tunnel_access_cleans_up_only_workers_that_use_no_tunnel_of_the_account() {
        let quick = r#"{"success":true,"errors":[],"result":{"bindings":[{"type":"plain_text","name":"TARGET"}]}}"#;
        let bound = r#"{"success":true,"errors":[],"result":{"bindings":[{"type":"vpc_network","name":"TUNNEL"}]}}"#;
        let replies =
            |settings| vec![Reply::Json(200, TAGGED_BOX), Reply::Json(403, FORBIDDEN), Reply::Json(200, settings)];
        let cloudflare = FakeCloudflare::start(replies(bound)).await;
        let refused = cleanup(&cloudflare.relay, &box_name(), OwnershipCheck::RequireTag).await;
        assert!(matches!(refused, Err(Error::Relay(err)) if err.is_permission_denied()));
        assert_eq!(cloudflare.requests().await, [GET_BOX, FIND_TUNNEL, GET_SETTINGS]);

        let mut allowed = replies(quick);
        allowed.push(Reply::Json(200, DELETED));
        let cloudflare = FakeCloudflare::start(allowed).await;
        cleanup(&cloudflare.relay, &box_name(), OwnershipCheck::RequireTag).await.expect("deleted");
        assert_eq!(cloudflare.requests().await, [GET_BOX, FIND_TUNNEL, GET_SETTINGS, DELETE_BOX]);
    }

    #[tokio::test]
    async fn cleanup_refuses_an_untagged_worker_without_a_delete_request() {
        let cloudflare = FakeCloudflare::start(vec![Reply::Json(200, UNTAGGED_BOX)]).await;
        let refused = cleanup(&cloudflare.relay, &box_name(), OwnershipCheck::RequireTag).await;
        assert!(matches!(refused, Err(Error::Relay(ApiError::UnmanagedWorker(name))) if name == "box"));
        assert_eq!(cloudflare.requests().await, [GET_BOX]);
    }

    #[tokio::test]
    async fn cleanup_of_an_absent_worker_succeeds_without_a_delete_request() {
        let cloudflare = FakeCloudflare::start(vec![Reply::Json(404, ABSENT_BOX), Reply::Json(200, NO_TUNNEL)]).await;
        let relay = cloudflare.relay.clone();
        // Spawned, because embedders run cleanups in tasks of their own.
        let outcome = tokio::spawn(async move { cleanup(&relay, &box_name(), OwnershipCheck::RequireTag).await });
        assert_eq!(outcome.await.expect("task").expect("absent"), Cleanup::AlreadyAbsent);
        assert_eq!(cloudflare.requests().await, [GET_BOX, FIND_TUNNEL]);
    }

    #[tokio::test]
    async fn cleanup_surfaces_unrelated_not_found_without_reporting_absent() {
        let wrong_route = r#"{"success":false,"errors":[{"code":7003,"message":"Could not route"}],"result":null}"#;
        let cloudflare = FakeCloudflare::start(vec![Reply::Json(404, wrong_route)]).await;
        let err = cleanup(&cloudflare.relay, &box_name(), OwnershipCheck::RequireTag).await.expect_err("refused");
        assert!(err.to_string().contains("7003"), "{err}");
        assert_eq!(cloudflare.requests().await, [GET_BOX]);
    }

    #[tokio::test]
    async fn cleanup_surfaces_a_refused_deletion_without_retrying() {
        let refusal = r#"{"success":false,"errors":[{"code":10064,"message":"still referenced"}],"result":null}"#;
        let replies = vec![Reply::Json(200, TAGGED_BOX), Reply::Json(200, NO_TUNNEL), Reply::Json(400, refusal)];
        let cloudflare = FakeCloudflare::start(replies).await;
        let error = cleanup(&cloudflare.relay, &box_name(), OwnershipCheck::RequireTag).await.expect_err("refused");
        let text = error.to_string();
        assert!(text.contains("HTTP 400") && text.contains("still referenced (10064)"), "{text}");
        assert_eq!(cloudflare.requests().await, [GET_BOX, FIND_TUNNEL, DELETE_BOX]);
    }

    #[tokio::test]
    async fn zone_cleanup_deletes_the_tunnel_and_only_the_record_made_for_it() {
        const ZONES: &str = "GET /client/v4/zones?name=example.com&account.id=acct&status=active HTTP/1.1";
        const RECORDS: &str = "GET /client/v4/zones/z1/dns_records?name=example.com HTTP/1.1";
        const DELETE_RECORD: &str = "DELETE /client/v4/zones/z1/dns_records/r1 HTTP/1.1";
        let zone = r#"{"success":true,"errors":[],"result":[{"id":"z1","name":"example.com"}]}"#;
        let ours = r#"{"success":true,"errors":[],"result":[
            {"id":"t1","type":"TXT","content":"note","comment":null},
            {"id":"r1","type":"CNAME","content":"x.cfargotunnel.com","proxied":true,"comment":"Managed by flareway (box)"}]}"#;
        let foreign = r#"{"success":true,"errors":[],"result":[
            {"id":"r1","type":"CNAME","content":"x.cfargotunnel.com","proxied":true,"comment":"Managed by flareway (other)"}]}"#;
        let ok = |body| Reply::Json(200, body);
        for (records, replies, expected) in [
            (ours, vec![ok(DELETED), ok(TUNNEL), ok(DELETED)], vec![DELETE_RECORD, FIND_TUNNEL, DELETE_TUNNEL]),
            (foreign, vec![ok(TUNNEL), ok(DELETED)], vec![FIND_TUNNEL, DELETE_TUNNEL]),
        ] {
            let script = [ok(zone), ok(records)].into_iter().chain(replies).collect();
            let cloudflare = FakeCloudflare::start(script).await;
            let hostname = "example.com".parse().expect("hostname");
            let outcome = remove_zone(&cloudflare.relay, &box_name(), &hostname).await.expect("deleted");
            assert_eq!(outcome, Cleanup::Deleted);
            assert_eq!(cloudflare.requests().await, [vec![ZONES, RECORDS], expected].concat());
        }
    }

    // The paused clock skips the retry delays.
    #[tokio::test(start_paused = true)]
    async fn cleanup_reports_a_deletion_whose_answer_was_lost() {
        let replies = vec![
            Reply::Json(200, TAGGED_BOX),
            Reply::Json(200, NO_TUNNEL),
            Reply::HangUp,
            Reply::Json(404, ABSENT_BOX),
            Reply::Json(200, NO_TUNNEL),
        ];
        let cloudflare = FakeCloudflare::start(replies).await;
        let outcome = cleanup(&cloudflare.relay, &box_name(), OwnershipCheck::RequireTag).await.expect("gone");
        assert_eq!(outcome, Cleanup::Deleted);
        assert_eq!(cloudflare.requests().await, [GET_BOX, FIND_TUNNEL, DELETE_BOX, GET_BOX, FIND_TUNNEL]);
    }
}
