use std::time::Duration;

use harpoon_core::engine::accept::AcceptBackoff;
use harpoon_core::types::stats::RuleStats;
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{timeout, Instant};

// Keep this test in its own binary: RLIMIT_NOFILE affects every thread.
#[tokio::test]
async fn emfile_preserves_the_queued_connection_and_limits_warnings() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let stats = RuleStats::default();
    let mut retry = AcceptBackoff::tcp("test", &stats);
    let mut warnings = Vec::new();
    let mut attempts = Vec::new();

    let mut original = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut original) },
        0
    );
    let exhausted = libc::rlimit {
        rlim_cur: 0,
        ..original
    };
    assert_eq!(
        unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &exhausted) },
        0
    );
    let accept = retry.accept(
        || {
            attempts.push(Instant::now());
            if attempts.len() == 4 {
                assert_eq!(
                    unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &original) },
                    0
                );
            }
            listener.accept()
        },
        |error| warnings.push(error.raw_os_error()),
    );
    let (_, peer) = timeout(Duration::from_secs(3), accept).await.unwrap();
    assert_eq!(peer, client.local_addr().unwrap());
    assert_eq!(warnings, [Some(libc::EMFILE)]);
    assert_eq!(stats.snapshot("test".into()).tcp_accept_errors, 3);
    for (pair, ms) in attempts.windows(2).zip([10, 20, 40]) {
        assert!(pair[1] - pair[0] >= Duration::from_millis(ms));
    }
}
