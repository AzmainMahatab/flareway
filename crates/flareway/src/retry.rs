//! Bounded retries for Cloudflare API operations whose failure may be transient.
//!
//! Callers retry whole operations: every relay operation re-reads the account's Worker list before writing, so a
//! repeated deploy or delete converges even when an earlier attempt's outcome was unknown.

use std::fmt::Display;
use std::time::Duration;

use backon::{ExponentialBuilder, Retryable};
use tracing::warn;

// Why: API and edge blips observed while building lasted seconds; four retries with jittered 1-8 s delays span about
// 15 s, riding those out while a genuine outage or refusal still surfaces within half a minute.
const RETRIES: usize = 4;
const FIRST_DELAY: Duration = Duration::from_secs(1);
const MAX_DELAY: Duration = Duration::from_secs(8);

/// Runs `work` until it succeeds, fails with an error `is_transient` rejects, or the retries are spent.
pub async fn transient<T, E, F, Fut>(operation: &str, is_transient: impl FnMut(&E) -> bool, work: F) -> Result<T, E>
where
    E: Display,
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, E>>,
{
    let policy = ExponentialBuilder::default()
        .with_min_delay(FIRST_DELAY)
        .with_max_delay(MAX_DELAY)
        .with_max_times(RETRIES)
        .with_jitter();
    work.retry(policy)
        .when(is_transient)
        .notify(|err, delay| warn!(operation, %err, ?delay, "transient Cloudflare failure; retrying"))
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[derive(Debug, PartialEq)]
    enum Failure {
        Transient,
        Final,
    }

    impl Display for Failure {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "{self:?}")
        }
    }

    async fn attempts_until(outcomes: &[Result<(), Failure>]) -> (Result<(), Failure>, usize) {
        let calls = Cell::new(0);
        let result = transient(
            "test",
            |err| *err == Failure::Transient,
            || {
                let index = calls.get();
                calls.set(index + 1);
                let outcome = match outcomes.get(index) {
                    Some(Ok(())) => Ok(()),
                    Some(Err(Failure::Transient)) => Err(Failure::Transient),
                    Some(Err(Failure::Final)) | None => Err(Failure::Final),
                };
                std::future::ready(outcome)
            },
        )
        .await;
        (result, calls.get())
    }

    #[tokio::test(start_paused = true)]
    async fn transient_failures_are_retried_until_success() {
        let (result, calls) = attempts_until(&[Err(Failure::Transient), Err(Failure::Transient), Ok(())]).await;
        assert_eq!(result, Ok(()));
        assert_eq!(calls, 3);
    }

    #[tokio::test(start_paused = true)]
    async fn final_failures_stop_immediately() {
        let (result, calls) = attempts_until(&[Err(Failure::Transient), Err(Failure::Final), Ok(())]).await;
        assert_eq!(result, Err(Failure::Final));
        assert_eq!(calls, 2);
    }

    #[tokio::test(start_paused = true)]
    async fn persistent_transient_failures_surface_after_five_attempts() {
        let (result, calls) = attempts_until(&[const { Err(Failure::Transient) }; 10]).await;
        assert_eq!(result, Err(Failure::Transient));
        assert_eq!(calls, 5);
    }
}
