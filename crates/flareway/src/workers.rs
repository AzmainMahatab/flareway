//! Listing and deleting the relay Workers deployed to a Cloudflare account.

use std::sync::atomic::{AtomicBool, Ordering};

use flareway_relay::api::{ApiError, CloudflareApi, Credentials};
use flareway_relay::worker::Relay;
pub use flareway_relay::worker::{DeployedWorker, OwnershipCheck, WorkerName};

use crate::error::Result;
use crate::retry;

/// What [`cleanup_worker`] found and did. Either way the account no longer has the Worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cleanup {
    /// The Worker existed and is now gone.
    Deleted,
    /// The account had no Worker of that name.
    AlreadyAbsent,
}

/// Lists the account's flareway-tagged Workers, retrying transient Cloudflare failures.
///
/// `http` should carry a request timeout; [`crate::default_http_client`] has one.
pub async fn list_workers(http: reqwest::Client, credentials: Credentials) -> Result<Vec<DeployedWorker>> {
    list(&Relay::new(CloudflareApi::new(http, credentials))).await
}

/// Deletes the exactly named Worker, retrying transient Cloudflare failures. Repeating a cleanup succeeds.
///
/// With [`OwnershipCheck::RequireTag`], a Worker flareway did not tag is refused with
/// [`ApiError::UnmanagedWorker`] and left untouched. Cloudflare refuses to delete a Worker that other Workers
/// reference, whichever check is chosen.
///
/// This only removes the Worker: stop a tunnel still serving it first, or its next deployment recreates the Worker,
/// and discard its saved credentials only once this returns `Ok`.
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

async fn list(relay: &Relay) -> Result<Vec<DeployedWorker>> {
    Ok(retry::transient("listing the relay Workers", ApiError::is_transient, || relay.list()).await?)
}

async fn cleanup(relay: &Relay, name: &WorkerName, check: OwnershipCheck) -> Result<Cleanup> {
    // Why: each attempt checks the Worker first, so a retry after an unanswered delete sees the absence and succeeds;
    // remembering that the Worker was there keeps that retry from reporting that nothing was deleted.
    let found = AtomicBool::new(false);
    retry::transient("deleting the relay Worker", ApiError::is_transient, || async {
        let Some(worker) = relay.find_deletable(name, check).await? else { return Ok(()) };
        found.store(true, Ordering::Relaxed);
        worker.delete().await
    })
    .await?;
    Ok(if found.into_inner() { Cleanup::Deleted } else { Cleanup::AlreadyAbsent })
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
            let cloudflare = FakeCloudflare::start(vec![Reply::Json(200, worker), Reply::Json(200, DELETED)]).await;
            let outcome = cleanup(&cloudflare.relay, &box_name(), check).await.expect("deleted");
            assert_eq!(outcome, Cleanup::Deleted);
            assert_eq!(cloudflare.requests().await, [GET_BOX, DELETE_BOX]);
        }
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
        let cloudflare = FakeCloudflare::start(vec![Reply::Json(404, ABSENT_BOX)]).await;
        let relay = cloudflare.relay.clone();
        // Spawned, because embedders run cleanups in tasks of their own.
        let outcome = tokio::spawn(async move { cleanup(&relay, &box_name(), OwnershipCheck::RequireTag).await });
        assert_eq!(outcome.await.expect("task").expect("absent"), Cleanup::AlreadyAbsent);
        assert_eq!(cloudflare.requests().await, [GET_BOX]);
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
        let cloudflare = FakeCloudflare::start(vec![Reply::Json(200, TAGGED_BOX), Reply::Json(400, refusal)]).await;
        let error = cleanup(&cloudflare.relay, &box_name(), OwnershipCheck::RequireTag).await.expect_err("refused");
        let text = error.to_string();
        assert!(text.contains("HTTP 400") && text.contains("still referenced (10064)"), "{text}");
        assert_eq!(cloudflare.requests().await, [GET_BOX, DELETE_BOX]);
    }

    // The paused clock skips the retry delays.
    #[tokio::test(start_paused = true)]
    async fn cleanup_reports_a_deletion_whose_answer_was_lost() {
        let replies = vec![Reply::Json(200, TAGGED_BOX), Reply::HangUp, Reply::Json(404, ABSENT_BOX)];
        let cloudflare = FakeCloudflare::start(replies).await;
        let outcome = cleanup(&cloudflare.relay, &box_name(), OwnershipCheck::RequireTag).await.expect("gone");
        assert_eq!(outcome, Cleanup::Deleted);
        assert_eq!(cloudflare.requests().await, [GET_BOX, DELETE_BOX, GET_BOX]);
    }
}
