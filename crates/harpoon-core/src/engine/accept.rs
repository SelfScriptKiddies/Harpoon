use std::future::Future;
use std::io;
use std::sync::atomic::Ordering;
use std::sync::OnceLock;

use tokio::sync::{Semaphore, SemaphorePermit};
use tokio::time::{sleep, Duration, Instant};

use crate::types::stats::RuleStats;

#[derive(Default)]
struct WarningLimit(Option<Instant>);

impl WarningLimit {
    fn allow(&mut self) -> bool {
        if self
            .0
            .is_some_and(|t| t.elapsed() < Duration::from_secs(60))
        {
            return false;
        }
        self.0 = Some(Instant::now());
        true
    }
}

#[derive(Default)]
pub struct AcceptBackoff<'a> {
    pipeline: Option<(&'a str, &'a RuleStats)>,
    warnings: WarningLimit,
}

impl<'a> AcceptBackoff<'a> {
    pub fn tcp(name: &'a str, stats: &'a RuleStats) -> Self {
        Self {
            pipeline: Some((name, stats)),
            ..Self::default()
        }
    }

    pub async fn accept<T, F: Future<Output = io::Result<T>>>(
        &mut self,
        mut accept: impl FnMut() -> F,
        mut warn: impl FnMut(&io::Error),
    ) -> T {
        let mut delay = Duration::from_millis(10);
        let mut errors = 0u64;
        let mut warned = false;
        loop {
            match accept().await {
                Ok(client) => {
                    if warned {
                        let listener = self.pipeline.map_or("control", |(name, _)| name);
                        tracing::info!(listener, errors, "accept recovered");
                    }
                    return client;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    errors += 1;
                    if let Some((_, stats)) = self.pipeline {
                        stats.tcp_accept_errors.fetch_add(1, Ordering::Relaxed);
                    }
                    if self.warnings.allow() {
                        warned = true;
                        warn(&error);
                    }
                    sleep(delay).await;
                    delay = (delay * 2).min(Duration::from_secs(1));
                }
            }
        }
    }
}

fn nofile() -> io::Result<usize> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(usize::try_from(limit.rlim_cur).unwrap_or(usize::MAX))
}

fn open_fds() -> Option<u64> {
    // At EMFILE we cannot open the directory to enumerate it.
    std::fs::metadata("/proc/self/fd")
        .ok()
        .map(|m| m.len())
        .filter(|&n| n > 0)
}

pub(super) fn warn_tcp(name: &str, stats: &RuleStats, error: &io::Error, message: &str) {
    tracing::warn!(
        pipeline = name, %error,
        active_tcp_connections = stats.active_tcp_connections.load(Ordering::Relaxed),
        open_fds = open_fds(), nofile = nofile().ok(), "{message}"
    );
}

pub(super) struct TcpAdmission {
    budget: &'static Semaphore,
    cost: u32,
    warnings: WarningLimit,
}

impl TcpAdmission {
    pub fn new(duplicate: bool) -> io::Result<Self> {
        // Listeners and draining connections share one process descriptor table.
        static BUDGET: OnceLock<Semaphore> = OnceLock::new();
        let limit = nofile()?;
        let budget = BUDGET.get_or_init(|| {
            let free = limit.saturating_sub(open_fds().unwrap_or(0) as usize);
            let reserve = (limit / 8).max(16).min(free / 2);
            let available = (free - reserve).min(Semaphore::MAX_PERMITS);
            tracing::info!(
                nofile = limit,
                tcp_fd_budget = available,
                "TCP descriptor budget"
            );
            Semaphore::new(available)
        });
        Ok(Self {
            budget,
            cost: if duplicate { 3 } else { 2 },
            warnings: WarningLimit::default(),
        })
    }

    pub fn admit(&mut self, name: &str, stats: &RuleStats) -> Option<SemaphorePermit<'static>> {
        let active = stats.active_tcp_connections.load(Ordering::Relaxed);
        if active < 10_000 {
            if let Ok(permit) = self.budget.try_acquire_many(self.cost) {
                return Some(permit);
            }
        }
        let rejected = stats.tcp_rejected.fetch_add(1, Ordering::Relaxed) + 1;
        if self.warnings.allow() {
            tracing::warn!(
                pipeline = name,
                active,
                rejected,
                "max connections reached, rejecting"
            );
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::ready;
    use tokio::time::advance;

    fn exhausted() -> io::Result<()> {
        Err(io::Error::from_raw_os_error(libc::EMFILE))
    }

    #[test]
    fn listeners_share_fd_budget_and_release_it_on_close() {
        let mut plain = TcpAdmission::new(false).unwrap();
        let mut duplicate = TcpAdmission::new(true).unwrap();
        let remaining = plain.budget.available_permits() - 4;
        let _busy = plain
            .budget
            .try_acquire_many(remaining.try_into().unwrap())
            .unwrap();
        let stats = RuleStats::default();
        let permit = duplicate.admit("duplicate", &stats).unwrap();
        assert!(plain.admit("plain", &stats).is_none());
        assert_eq!(stats.snapshot("plain".into()).tcp_rejected, 1);
        drop(permit);
        let _first = plain.admit("plain", &stats).unwrap();
        let _second = plain.admit("plain", &stats).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn repeated_errors_back_off_until_accept_succeeds() {
        let mut retry = AcceptBackoff::default();
        for failures in [8, 1, 0] {
            let mut last = Instant::now();
            let mut delays = Vec::new();
            retry
                .accept(
                    || {
                        delays.push(last.elapsed().as_millis());
                        last = Instant::now();
                        ready(if delays.len() > failures {
                            Ok(())
                        } else {
                            exhausted()
                        })
                    },
                    |_| {},
                )
                .await;
            let expected = [0, 10, 20, 40, 80, 160, 320, 640, 1000];
            assert_eq!(delays, expected[..=failures]);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn interrupted_accept_retries_immediately() {
        let start = Instant::now();
        let mut results = [Err(io::ErrorKind::Interrupted.into()), Ok(())].into_iter();
        AcceptBackoff::default()
            .accept(
                || ready(results.next().unwrap()),
                |_| panic!("unexpected warning"),
            )
            .await;
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn intermittent_success_does_not_reset_warning_limit() {
        let mut retry = AcceptBackoff::default();
        let mut warnings = 0;
        for (wait, expected) in [(0, 1), (59, 1), (1, 2)] {
            advance(Duration::from_secs(wait)).await;
            let mut results = [exhausted(), exhausted(), Ok(())].into_iter();
            retry
                .accept(|| ready(results.next().unwrap()), |_| warnings += 1)
                .await;
            assert_eq!(warnings, expected);
        }
    }
}
