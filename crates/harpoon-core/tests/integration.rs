use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

#[cfg(feature = "http2")]
use bytes::Bytes;

use harpoon_core::config::CoreConfig;
use harpoon_core::types::endpoint::Endpoint;
use harpoon_core::types::filter::{Direction, Filter, FilterAction, FilterKind};
use harpoon_core::types::rule::Rule;

#[tokio::test]
async fn test_tcp_proxy_basic() {
    // Start echo server
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let (mut stream, _) = echo_listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    let n = stream.read(&mut buf).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    stream.write_all(&buf[..n]).await.unwrap();
                }
            });
        }
    });

    let listen_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    // Bind to get a free port
    let tmp = TcpListener::bind(listen_addr).await.unwrap();
    let proxy_addr = tmp.local_addr().unwrap();
    drop(tmp);

    let config = CoreConfig {
        rules: vec![Rule {
            name: "tcp-test".into(),
            listen: Endpoint::tcp(proxy_addr),
            target: Endpoint::tcp(echo_addr),
            filters: vec![],
            duplicate: None,
            exporter: None,
            tls: None,
            udp_source_mode: harpoon_core::types::rule::UdpSourceMode::Proxy,
            http2: false,
            idle_timeout_secs: 30,
        }],
        ..CoreConfig::default()
    };

    let handle = harpoon_core::run(config).await.unwrap();

    // Give the proxy time to bind
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Connect through proxy
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    client.write_all(b"hello harpoon").await.unwrap();

    let mut buf = [0u8; 64];
    let n = client.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"hello harpoon");

    handle.stop();
    handle.shutdown().await;
}

#[tokio::test]
async fn test_tcp_proxy_with_drop_filter() {
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let (mut stream, _) = echo_listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    let n = stream.read(&mut buf).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    stream.write_all(&buf[..n]).await.unwrap();
                }
            });
        }
    });

    let tmp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = tmp.local_addr().unwrap();
    drop(tmp);

    let config = CoreConfig {
        rules: vec![Rule {
            name: "tcp-filter-test".into(),
            listen: Endpoint::tcp(proxy_addr),
            target: Endpoint::tcp(echo_addr),
            filters: vec![Filter {
                kind: FilterKind::Substr("blocked".into()),
                direction: Direction::ClientToServer,
                action_on_match: FilterAction::Drop,
            }],
            duplicate: None,
            exporter: None,
            tls: None,
            udp_source_mode: harpoon_core::types::rule::UdpSourceMode::Proxy,
            http2: false,
            idle_timeout_secs: 30,
        }],
        ..CoreConfig::default()
    };

    let handle = harpoon_core::run(config).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();

    // Send blocked content — should be dropped
    client.write_all(b"this is blocked data").await.unwrap();
    // Wait for the proxy to process this chunk separately
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Send allowed content
    client.write_all(b"hello world").await.unwrap();

    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
        .await
        .expect("timeout reading from proxy")
        .unwrap();
    assert_eq!(&buf[..n], b"hello world");

    // Check stats
    let stats = handle.stats_snapshot();
    assert_eq!(stats[0].dropped_packets, 1);
    assert_eq!(stats[0].filter_matches, 1);

    handle.stop();
    handle.shutdown().await;
}

#[tokio::test]
async fn test_udp_relay_basic() {
    // Start UDP echo server
    let echo_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_sock.local_addr().unwrap();

    tokio::spawn(async move {
        let mut buf = [0u8; 65507];
        loop {
            let (n, addr) = echo_sock.recv_from(&mut buf).await.unwrap();
            echo_sock.send_to(&buf[..n], addr).await.unwrap();
        }
    });

    let tmp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = tmp.local_addr().unwrap();
    drop(tmp);

    let config = CoreConfig {
        rules: vec![Rule {
            name: "udp-test".into(),
            listen: Endpoint::udp(proxy_addr),
            target: Endpoint::udp(echo_addr),
            filters: vec![],
            duplicate: None,
            exporter: None,
            tls: None,
            udp_source_mode: harpoon_core::types::rule::UdpSourceMode::Proxy,
            http2: false,
            idle_timeout_secs: 30,
        }],
        ..CoreConfig::default()
    };

    let handle = harpoon_core::run(config).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.send_to(b"hello udp", proxy_addr).await.unwrap();

    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(2), client.recv(&mut buf))
        .await
        .expect("timeout waiting for UDP response")
        .unwrap();

    assert_eq!(&buf[..n], b"hello udp");

    // Check stats
    let stats = handle.stats_snapshot();
    assert_eq!(stats[0].packets_client_to_server, 1);
    assert_eq!(stats[0].packets_server_to_client, 1);

    handle.stop();
    handle.shutdown().await;
}

#[tokio::test]
async fn test_udp_session_multiple_clients() {
    let echo_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_sock.local_addr().unwrap();

    tokio::spawn(async move {
        let mut buf = [0u8; 65507];
        loop {
            let (n, addr) = echo_sock.recv_from(&mut buf).await.unwrap();
            echo_sock.send_to(&buf[..n], addr).await.unwrap();
        }
    });

    let tmp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = tmp.local_addr().unwrap();
    drop(tmp);

    let config = CoreConfig {
        rules: vec![Rule {
            name: "udp-multi".into(),
            listen: Endpoint::udp(proxy_addr),
            target: Endpoint::udp(echo_addr),
            filters: vec![],
            duplicate: None,
            exporter: None,
            tls: None,
            udp_source_mode: harpoon_core::types::rule::UdpSourceMode::Proxy,
            http2: false,
            idle_timeout_secs: 30,
        }],
        ..CoreConfig::default()
    };

    let handle = harpoon_core::run(config).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Two separate clients
    let client1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    client1.send_to(b"client1", proxy_addr).await.unwrap();
    client2.send_to(b"client2", proxy_addr).await.unwrap();

    let mut buf1 = [0u8; 64];
    let mut buf2 = [0u8; 64];

    let n1 = tokio::time::timeout(Duration::from_secs(2), client1.recv(&mut buf1))
        .await
        .expect("timeout client1")
        .unwrap();
    let n2 = tokio::time::timeout(Duration::from_secs(2), client2.recv(&mut buf2))
        .await
        .expect("timeout client2")
        .unwrap();

    assert_eq!(&buf1[..n1], b"client1");
    assert_eq!(&buf2[..n2], b"client2");

    let stats = handle.stats_snapshot();
    assert_eq!(stats[0].active_udp_sessions, 2);

    handle.stop();
    handle.shutdown().await;
}

#[tokio::test]
async fn test_tcp_proxy_stats() {
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let (mut stream, _) = echo_listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    let n = stream.read(&mut buf).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    stream.write_all(&buf[..n]).await.unwrap();
                }
            });
        }
    });

    let tmp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = tmp.local_addr().unwrap();
    drop(tmp);

    let config = CoreConfig {
        rules: vec![Rule {
            name: "stats-test".into(),
            listen: Endpoint::tcp(proxy_addr),
            target: Endpoint::tcp(echo_addr),
            filters: vec![],
            duplicate: None,
            exporter: None,
            tls: None,
            udp_source_mode: harpoon_core::types::rule::UdpSourceMode::Proxy,
            http2: false,
            idle_timeout_secs: 30,
        }],
        ..CoreConfig::default()
    };

    let handle = harpoon_core::run(config).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    {
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client.write_all(b"test data 123").await.unwrap();

        let mut buf = [0u8; 64];
        let n = client.read(&mut buf).await.unwrap();
        assert_eq!(n, 13);
        // Drop client to close connection — fast-path updates stats on close
    }

    tokio::time::sleep(Duration::from_millis(100)).await;

    let stats = handle.stats_snapshot();
    assert_eq!(stats[0].bytes_client_to_server, 13);
    assert_eq!(stats[0].bytes_server_to_client, 13);

    handle.stop();
    handle.shutdown().await;
}

// ── Pipeline-native tests ──

use harpoon_core::types::pipeline::*;
use harpoon_core::types::rule::UdpSourceMode;

#[tokio::test]
async fn test_pipeline_fast_forward_tcp() {
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let (mut stream, _) = echo_listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    let n = stream.read(&mut buf).await.unwrap();
                    if n == 0 { break; }
                    stream.write_all(&buf[..n]).await.unwrap();
                }
            });
        }
    });

    let tmp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = tmp.local_addr().unwrap();
    drop(tmp);

    let pipeline = Pipeline {
        id: "pipe-ff".into(),
        name: "pipe-ff".into(),
        nodes: vec![
            Node {
                id: 1,
                label: "source".into(),
                kind: NodeKind::Source(SourceConfig {
                    endpoint: Endpoint::tcp(proxy_addr),
                    udp_source_mode: UdpSourceMode::Proxy,
                    idle_timeout_secs: 30,
                }),
            },
            Node {
                id: 2,
                label: "forward".into(),
                kind: NodeKind::Forward(ForwardConfig {
                    endpoint: Endpoint::tcp(echo_addr),
                    tcp_nodelay: true,
                }),
            },
        ],
        edges: vec![Edge { id: 1, from_node: 1, to_node: 2, from_port: None }],
    };

    let config = CoreConfig {
        pipelines: vec![pipeline],
        ..CoreConfig::default()
    };

    let handle = harpoon_core::run(config).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    {
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client.write_all(b"pipeline test").await.unwrap();
        let mut buf = [0u8; 64];
        let n = client.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"pipeline test");
    }

    tokio::time::sleep(Duration::from_millis(50)).await;
    let stats = handle.stats_snapshot();
    assert_eq!(stats[0].bytes_client_to_server, 13);

    handle.stop();
    handle.shutdown().await;
}

#[tokio::test]
async fn test_pipeline_linear_with_filter() {
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let (mut stream, _) = echo_listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    let n = stream.read(&mut buf).await.unwrap();
                    if n == 0 { break; }
                    stream.write_all(&buf[..n]).await.unwrap();
                }
            });
        }
    });

    let tmp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = tmp.local_addr().unwrap();
    drop(tmp);

    let pipeline = Pipeline {
        id: "pipe-lin".into(),
        name: "pipe-lin".into(),
        nodes: vec![
            Node {
                id: 1,
                label: "source".into(),
                kind: NodeKind::Source(SourceConfig {
                    endpoint: Endpoint::tcp(proxy_addr),
                    udp_source_mode: UdpSourceMode::Proxy,
                    idle_timeout_secs: 30,
                }),
            },
            Node {
                id: 2,
                label: "filter".into(),
                kind: NodeKind::Filter(FilterNodeConfig {
                    filters: vec![Filter {
                        kind: FilterKind::Substr("blocked".into()),
                        direction: Direction::ClientToServer,
                        action_on_match: FilterAction::Drop,
                    }],
                }),
            },
            Node {
                id: 3,
                label: "forward".into(),
                kind: NodeKind::Forward(ForwardConfig {
                    endpoint: Endpoint::tcp(echo_addr),
                    tcp_nodelay: true,
                }),
            },
        ],
        edges: vec![
            Edge { id: 1, from_node: 1, to_node: 2, from_port: None },
            Edge { id: 2, from_node: 2, to_node: 3, from_port: None },
        ],
    };

    let config = CoreConfig {
        pipelines: vec![pipeline],
        ..CoreConfig::default()
    };

    let handle = harpoon_core::run(config).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    client.write_all(b"this is blocked data").await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    client.write_all(b"hello pipe").await.unwrap();

    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
        .await.expect("timeout").unwrap();
    assert_eq!(&buf[..n], b"hello pipe");

    let stats = handle.stats_snapshot();
    assert_eq!(stats[0].dropped_packets, 1);

    handle.stop();
    handle.shutdown().await;
}

/// Regression test for the h2-autodetect peek stall (audit: "every TCP
/// connection waits an extra 500ms"). A server-first upstream (SMTP/FTP/SSH
/// style — greeting sent immediately on connect) is proxied through a rule in
/// the h2-autodetect path: `peek_is_h2` must time out quickly and start plain
/// forwarding, instead of stalling the full 500ms before the client ever sees
/// the server's greeting. The old 500ms peek alone blew the 400ms bound below;
/// with the short `H2_PEEK_TIMEOUT` the roundtrip passes with a wide margin.
#[cfg(feature = "http2")]
#[tokio::test]
async fn test_tcp_server_first_roundtrip_fast() {
    // Server-first upstream: greeting immediately on accept, then echo
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let (mut stream, _) = upstream_listener.accept().await.unwrap();
            tokio::spawn(async move {
                if stream.write_all(b"GREETING hello-from-server\n").await.is_err() {
                    return;
                }
                let mut buf = [0u8; 1024];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });

    let tmp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = tmp.local_addr().unwrap();
    drop(tmp);

    let config = CoreConfig {
        rules: vec![Rule {
            name: "tcp-server-first".into(),
            listen: Endpoint::tcp(proxy_addr),
            target: Endpoint::tcp(upstream_addr),
            filters: vec![],
            duplicate: None,
            exporter: None,
            tls: None,
            udp_source_mode: harpoon_core::types::rule::UdpSourceMode::Proxy,
            http2: true, // rule goes through the h2-autodetect peek
            idle_timeout_secs: 30,
        }],
        ..CoreConfig::default()
    };

    let handle = harpoon_core::run(config).await.unwrap();

    // Give the proxy time to bind
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Full roundtrip: connect → read server greeting → echo back → read echo.
    let roundtrip = async {
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();

        let mut buf = [0u8; 64];
        let n = client.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"GREETING hello-from-server\n", "server-first greeting");

        client.write_all(b"ping").await.unwrap();
        let n = client.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ping", "echo roundtrip");
    };

    tokio::time::timeout(Duration::from_millis(400), roundtrip)
        .await
        .expect("TIMEOUT: server-first roundtrip took >400ms — h2 autodetect peek stall (H2_PEEK_TIMEOUT too large?)");

    handle.stop();
    handle.shutdown().await;
}

/// Low-level test: send H2 preface over raw TCP and verify server SETTINGS arrives.
/// This simulates what grpcio (C core) does and catches SETTINGS flush issues.
#[cfg(feature = "http2")]
#[tokio::test]
async fn test_http2_settings_arrives_raw() {
    // Upstream H2 server
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();

    tokio::spawn(async move {
        let (stream, _) = upstream_listener.accept().await.unwrap();
        let mut conn = h2::server::handshake(stream).await.expect("upstream handshake");
        while let Some(_) = conn.accept().await {}
    });

    // Harpoon proxy
    let tmp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = tmp.local_addr().unwrap();
    drop(tmp);

    let config = CoreConfig {
        rules: vec![Rule {
            name: "h2-raw".into(),
            listen: Endpoint::tcp(proxy_addr),
            target: Endpoint::tcp(upstream_addr),
            filters: vec![],
            duplicate: None,
            exporter: None,
            tls: None,
            udp_source_mode: harpoon_core::types::rule::UdpSourceMode::Proxy,
            http2: true,
            idle_timeout_secs: 30,
        }],
        ..CoreConfig::default()
    };

    let handle = harpoon_core::run(config).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Raw TCP client: send preface manually, then read server SETTINGS
    let mut tcp = TcpStream::connect(proxy_addr).await.unwrap();

    // Send client preface (what grpcio sends first)
    tcp.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").await.unwrap();

    // Send a minimal SETTINGS frame (empty SETTINGS = 9 bytes frame header)
    // Frame header: length(3) = 0x000000, type(1) = 0x04 (SETTINGS), flags(1) = 0x00, stream_id(4) = 0x00000000
    tcp.write_all(&[0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00]).await.unwrap();

    // Read server response — should contain SETTINGS frame within 2 seconds
    let mut buf = [0u8; 256];
    let n = tokio::time::timeout(Duration::from_secs(2), tcp.read(&mut buf))
        .await
        .expect("TIMEOUT: server did not send SETTINGS frame!")
        .expect("read error");

    // Server SETTINGS frame should be at least 9 bytes (frame header)
    assert!(n >= 9, "expected at least 9 bytes (SETTINGS frame header), got {n}");

    // Check it's a SETTINGS frame: type byte at offset 3 should be 0x04
    assert_eq!(buf[3], 0x04, "expected SETTINGS frame type (0x04), got 0x{:02x}", buf[3]);

    handle.stop();
    handle.shutdown().await;
}

/// Test HTTP/2 proxying through harpoon (reproduces gRPC SETTINGS timeout).
///
/// Setup: H2 client → Harpoon proxy (peek_is_h2 → http2_proxy) → H2 echo server
#[cfg(feature = "http2")]
#[tokio::test]
async fn test_http2_proxy_basic() {
    // 1. Upstream H2 server: accepts H2, echoes request path in response body
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();

    tokio::spawn(async move {
        let (stream, _) = upstream_listener.accept().await.unwrap();
        let mut conn = h2::server::handshake(stream).await.expect("upstream h2 handshake");
        while let Some(result) = conn.accept().await {
            let (req, mut respond) = result.expect("upstream accept");
            let path = req.uri().path().to_string();
            let response = http::Response::builder().status(200).body(()).unwrap();
            let mut send = respond.send_response(response, false).unwrap();
            send.send_data(Bytes::from(format!("echo: {path}")), true).unwrap();
        }
    });

    // 2. Harpoon proxy: simple TCP rule, HTTP/2 autodetect will kick in
    let tmp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = tmp.local_addr().unwrap();
    drop(tmp);

    let config = CoreConfig {
        rules: vec![Rule {
            name: "h2-test".into(),
            listen: Endpoint::tcp(proxy_addr),
            target: Endpoint::tcp(upstream_addr),
            filters: vec![],
            duplicate: None,
            exporter: None,
            tls: None,
            udp_source_mode: harpoon_core::types::rule::UdpSourceMode::Proxy,
            http2: true,
            idle_timeout_secs: 30,
        }],
        ..CoreConfig::default()
    };

    let handle = harpoon_core::run(config).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 3. H2 client: connect through proxy, send request
    let tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let (h2_client, h2_conn) = tokio::time::timeout(
        Duration::from_secs(5),
        h2::client::handshake(tcp),
    )
    .await
    .expect("H2 client handshake timed out (SETTINGS not received?)")
    .expect("H2 client handshake failed");

    tokio::spawn(async move {
        if let Err(e) = h2_conn.await {
            eprintln!("H2 client connection error: {e}");
        }
    });

    let mut h2_client = h2_client.ready().await.unwrap();

    let request = http::Request::builder()
        .method("POST")
        .uri("http://localhost/test-grpc")
        .body(())
        .unwrap();

    let (response_future, mut send_stream) = h2_client.send_request(request, false).unwrap();
    send_stream.send_data(Bytes::from_static(b"request body"), true).unwrap();

    let response = tokio::time::timeout(Duration::from_secs(5), response_future)
        .await
        .expect("response timed out")
        .expect("response error");

    assert_eq!(response.status(), http::StatusCode::OK);

    // Read response body
    let mut body = response.into_body();
    let mut response_data = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        body.flow_control().release_capacity(chunk.len()).unwrap();
        response_data.extend_from_slice(&chunk);
    }

    assert_eq!(String::from_utf8(response_data).unwrap(), "echo: /test-grpc");

    handle.stop();
    handle.shutdown().await;
}

// ── HTTP/2 large-body regression tests ──
//
// The h2 server-side Connection is the only driver of client socket reads and
// flow-control WINDOW_UPDATEs. These tests push 200KB bodies (far beyond the
// ~64KB initial HTTP/2 flow-control window) in both directions; they deadlock
// if the proxy stops driving the Connection while streaming a body.

/// 200KB request body roundtrip: client → proxy → upstream, upstream reads the
/// FULL body then echoes its length. Deadlocks if the server-side Connection
/// isn't driven while the proxy streams the request body (client exhausts its
/// flow-control window and the response HEADERS never arrive).
#[cfg(feature = "http2")]
#[tokio::test]
async fn test_http2_proxy_large_request_body() {
    const BODY: usize = 200 * 1024;

    // Upstream H2 server: per-stream handlers are spawned (like hyper does),
    // so the upstream connection driver never blocks on a stream.
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();

    tokio::spawn(async move {
        let (stream, _) = upstream_listener.accept().await.unwrap();
        let mut conn = h2::server::handshake(stream).await.expect("upstream h2 handshake");
        while let Some(result) = conn.accept().await {
            let (req, mut respond) = result.expect("upstream accept");
            tokio::spawn(async move {
                // Read FULL request body, then respond with its length
                let mut total = 0usize;
                let mut body = req.into_body();
                while let Some(chunk) = body.data().await {
                    let chunk = chunk.expect("upstream request chunk");
                    let _ = body.flow_control().release_capacity(chunk.len());
                    total += chunk.len();
                }
                let response = http::Response::builder().status(200).body(()).unwrap();
                let mut send = respond.send_response(response, false).unwrap();
                send.send_data(Bytes::from(format!("len: {total}")), true).unwrap();
            });
        }
    });

    let tmp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = tmp.local_addr().unwrap();
    drop(tmp);

    let config = CoreConfig {
        rules: vec![Rule {
            name: "h2-big-req".into(),
            listen: Endpoint::tcp(proxy_addr),
            target: Endpoint::tcp(upstream_addr),
            filters: vec![],
            duplicate: None,
            exporter: None,
            tls: None,
            udp_source_mode: harpoon_core::types::rule::UdpSourceMode::Proxy,
            http2: true,
            idle_timeout_secs: 30,
        }],
        ..CoreConfig::default()
    };

    let handle = harpoon_core::run(config).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    // H2 client: send a 200KB request body in 16KB chunks (realistic framing)
    let tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let (mut h2_client, h2_conn) = tokio::time::timeout(
        Duration::from_secs(5),
        h2::client::handshake(tcp),
    )
    .await
    .expect("H2 client handshake timed out")
    .expect("H2 client handshake failed");

    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    let mut h2_client = h2_client.ready().await.unwrap();

    let request = http::Request::builder()
        .method("POST")
        .uri("http://localhost/big-request")
        .body(())
        .unwrap();

    let (response_future, mut send_stream) = h2_client.send_request(request, false).unwrap();

    let payload = vec![b'x'; BODY];
    for chunk in payload.chunks(16 * 1024) {
        send_stream.send_data(Bytes::copy_from_slice(chunk), false).unwrap();
    }
    send_stream.send_data(Bytes::new(), true).unwrap();

    let response = tokio::time::timeout(Duration::from_secs(10), response_future)
        .await
        .expect("response HEADERS timed out: request body deadlocked on flow control")
        .expect("response error");

    assert_eq!(response.status(), http::StatusCode::OK);

    let mut body = response.into_body();
    let mut response_data = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        body.flow_control().release_capacity(chunk.len()).unwrap();
        response_data.extend_from_slice(&chunk);
    }

    assert_eq!(String::from_utf8(response_data).unwrap(), format!("len: {BODY}"));

    handle.stop();
    handle.shutdown().await;
}

/// 200KB response body roundtrip: upstream sends the response FIRST, then
/// drains the request. Asserts the client receives all 204800 body bytes.
#[cfg(feature = "http2")]
#[tokio::test]
async fn test_http2_proxy_large_response_body() {
    const BODY: usize = 200 * 1024;

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();

    tokio::spawn(async move {
        let (stream, _) = upstream_listener.accept().await.unwrap();
        let mut conn = h2::server::handshake(stream).await.expect("upstream h2 handshake");
        while let Some(result) = conn.accept().await {
            let (req, mut respond) = result.expect("upstream accept");
            tokio::spawn(async move {
                // Send the 200KB response first, then drain the request body
                let response = http::Response::builder().status(200).body(()).unwrap();
                let mut send = respond.send_response(response, false).unwrap();
                let payload = vec![b'y'; BODY];
                for chunk in payload.chunks(16 * 1024) {
                    send.send_data(Bytes::copy_from_slice(chunk), false).unwrap();
                }
                send.send_data(Bytes::new(), true).unwrap();

                let mut body = req.into_body();
                while let Some(chunk) = body.data().await {
                    let chunk = chunk.expect("upstream request chunk");
                    let _ = body.flow_control().release_capacity(chunk.len());
                }
            });
        }
    });

    let tmp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = tmp.local_addr().unwrap();
    drop(tmp);

    let config = CoreConfig {
        rules: vec![Rule {
            name: "h2-big-resp".into(),
            listen: Endpoint::tcp(proxy_addr),
            target: Endpoint::tcp(upstream_addr),
            filters: vec![],
            duplicate: None,
            exporter: None,
            tls: None,
            udp_source_mode: harpoon_core::types::rule::UdpSourceMode::Proxy,
            http2: true,
            idle_timeout_secs: 30,
        }],
        ..CoreConfig::default()
    };

    let handle = harpoon_core::run(config).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let (mut h2_client, h2_conn) = tokio::time::timeout(
        Duration::from_secs(5),
        h2::client::handshake(tcp),
    )
    .await
    .expect("H2 client handshake timed out")
    .expect("H2 client handshake failed");

    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    let mut h2_client = h2_client.ready().await.unwrap();

    let request = http::Request::builder()
        .method("POST")
        .uri("http://localhost/big-response")
        .body(())
        .unwrap();

    let (response_future, mut send_stream) = h2_client.send_request(request, false).unwrap();

    let payload = vec![b'x'; BODY];
    for chunk in payload.chunks(16 * 1024) {
        send_stream.send_data(Bytes::copy_from_slice(chunk), false).unwrap();
    }
    send_stream.send_data(Bytes::new(), true).unwrap();

    let response = tokio::time::timeout(Duration::from_secs(10), response_future)
        .await
        .expect("response HEADERS timed out")
        .expect("response error");

    assert_eq!(response.status(), http::StatusCode::OK);

    // Read the full 200KB response body
    let mut body = response.into_body();
    let mut total = 0usize;
    let read_all = tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(chunk) = body.data().await {
            let chunk = chunk.expect("client response chunk");
            if !chunk.is_empty() {
                assert_eq!(chunk[0], b'y');
            }
            body.flow_control().release_capacity(chunk.len()).unwrap();
            total += chunk.len();
        }
    })
    .await;
    assert!(read_all.is_ok(), "response body read timed out at {total} bytes");
    assert_eq!(total, BODY, "client must receive all {BODY} response body bytes");

    handle.stop();
    handle.shutdown().await;
}

/// Upstream responds immediately from headers and NEVER reads the request
/// body. The client (still sending its 200KB body) must still receive the
/// response — exercises the stream-reset / release flow-control paths when
/// the proxy's body-forward loop is interrupted mid-stream.
#[cfg(feature = "http2")]
#[tokio::test]
async fn test_http2_proxy_upstream_never_reads_body() {
    const BODY: usize = 200 * 1024;

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();

    tokio::spawn(async move {
        let (stream, _) = upstream_listener.accept().await.unwrap();
        let mut conn = h2::server::handshake(stream).await.expect("upstream h2 handshake");
        while let Some(result) = conn.accept().await {
            let (req, mut respond) = result.expect("upstream accept");
            tokio::spawn(async move {
                // Respond without ever reading the request body; `req` is
                // dropped (resetting the stream) when this task ends
                let response = http::Response::builder().status(200).body(()).unwrap();
                let mut send = respond.send_response(response, false).unwrap();
                send.send_data(Bytes::from_static(b"ok-no-read"), true).unwrap();
                drop(req);
            });
        }
    });

    let tmp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = tmp.local_addr().unwrap();
    drop(tmp);

    let config = CoreConfig {
        rules: vec![Rule {
            name: "h2-no-read".into(),
            listen: Endpoint::tcp(proxy_addr),
            target: Endpoint::tcp(upstream_addr),
            filters: vec![],
            duplicate: None,
            exporter: None,
            tls: None,
            udp_source_mode: harpoon_core::types::rule::UdpSourceMode::Proxy,
            http2: true,
            idle_timeout_secs: 30,
        }],
        ..CoreConfig::default()
    };

    let handle = harpoon_core::run(config).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let (mut h2_client, h2_conn) = tokio::time::timeout(
        Duration::from_secs(5),
        h2::client::handshake(tcp),
    )
    .await
    .expect("H2 client handshake timed out")
    .expect("H2 client handshake failed");

    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    let mut h2_client = h2_client.ready().await.unwrap();

    let request = http::Request::builder()
        .method("POST")
        .uri("http://localhost/never-read")
        .body(())
        .unwrap();

    let (response_future, mut send_stream) = h2_client.send_request(request, false).unwrap();

    let payload = vec![b'x'; BODY];
    for chunk in payload.chunks(16 * 1024) {
        send_stream.send_data(Bytes::copy_from_slice(chunk), false).unwrap();
    }
    send_stream.send_data(Bytes::new(), true).unwrap();

    let response = tokio::time::timeout(Duration::from_secs(10), response_future)
        .await
        .expect("response timed out: upstream reset should abort body forwarding, not hang")
        .expect("response error");

    assert_eq!(response.status(), http::StatusCode::OK);

    let mut body = response.into_body();
    let mut response_data = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        body.flow_control().release_capacity(chunk.len()).unwrap();
        response_data.extend_from_slice(&chunk);
    }

    assert_eq!(String::from_utf8(response_data).unwrap(), "ok-no-read");

    handle.stop();
    handle.shutdown().await;
}

/// Live proof of the hot-swap seam: a rule wired to a `SharedFilterSet`
/// swaps its filter set at runtime WITHOUT an engine restart.
///
/// Documented granularity: each chunk is evaluated against the set current at
/// evaluation time. A restart (the old behavior) would kill connection A the
/// moment the filter set changes; here A must survive the swap untouched and
/// only die when IT sends blocked content.
#[tokio::test]
async fn test_shared_filter_set_hot_swap_tcp() {
    // Echo server
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = echo_listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    let n = stream.read(&mut buf).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    stream.write_all(&buf[..n]).await.unwrap();
                }
            });
        }
    });

    let tmp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = tmp.local_addr().unwrap();
    drop(tmp);

    use harpoon_core::engine::filter::{CompiledFilter, SharedFilterSet};

    // Shared set starts empty: the proxy passes everything.
    let shared = SharedFilterSet::empty();

    let config = CoreConfig {
        rules: vec![Rule {
            name: "hot-swap-tcp".into(),
            listen: Endpoint::tcp(proxy_addr),
            target: Endpoint::tcp(echo_addr),
            // Own filters empty on purpose: with a shared set configured the
            // shared set is the rule's filter source.
            filters: vec![],
            duplicate: None,
            exporter: None,
            tls: None,
            udp_source_mode: harpoon_core::types::rule::UdpSourceMode::Proxy,
            http2: false,
            idle_timeout_secs: 30,
        }],
        shared_filter_set: Some(shared.clone()),
        ..CoreConfig::default()
    };

    let handle = harpoon_core::run(config).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Connection A: opened BEFORE the swap; its exchange completes under the
    // old (empty) set.
    let mut a = TcpStream::connect(proxy_addr).await.unwrap();
    a.write_all(b"ping-a").await.unwrap();
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(2), a.read(&mut buf))
        .await
        .expect("conn A echo timeout")
        .unwrap();
    assert_eq!(&buf[..n], b"ping-a");

    // HOT SWAP: block "BLOCK" content, killing the connection, without
    // touching the engine.
    shared.store(vec![CompiledFilter::new(Filter {
        kind: FilterKind::Substr("BLOCK".into()),
        direction: Direction::Both,
        action_on_match: FilterAction::DropConnection,
    })
    .unwrap()]);

    // Connection A must survive the swap (an engine restart would have killed
    // it) and keep passing non-matching traffic.
    a.write_all(b"still-ok").await.unwrap();
    let n = tokio::time::timeout(Duration::from_secs(2), a.read(&mut buf))
        .await
        .expect("conn A echo after swap timeout — swap killed existing connection?")
        .unwrap();
    assert_eq!(&buf[..n], b"still-ok");

    // New connection B (after swap) sending blocked content is dropped.
    let mut b = TcpStream::connect(proxy_addr).await.unwrap();
    b.write_all(b"BLOCK-me").await.unwrap();
    let res = tokio::time::timeout(Duration::from_secs(2), b.read(&mut buf)).await;
    match res {
        Ok(Ok(0)) | Ok(Err(_)) => {} // closed / reset
        Ok(Ok(n)) => panic!("conn B unexpectedly received {} bytes", n),
        Err(_) => panic!("conn B not closed after blocked content"),
    }

    // Per-chunk granularity: even the pre-swap connection A is cut when IT
    // sends blocked content.
    a.write_all(b"BLOCK-a").await.unwrap();
    let res = tokio::time::timeout(Duration::from_secs(2), a.read(&mut buf)).await;
    match res {
        Ok(Ok(0)) | Ok(Err(_)) => {}
        Ok(Ok(n)) => panic!("conn A unexpectedly received {} bytes", n),
        Err(_) => panic!("conn A not closed after blocked content"),
    }

    // Swap back to no filters: new connection C passes blocked content.
    shared.store(vec![]);
    let mut c = TcpStream::connect(proxy_addr).await.unwrap();
    c.write_all(b"BLOCK-c fine now").await.unwrap();
    let n = tokio::time::timeout(Duration::from_secs(2), c.read(&mut buf))
        .await
        .expect("conn C echo timeout")
        .unwrap();
    assert_eq!(&buf[..n], b"BLOCK-c fine now");

    // The same engine handle served the whole sequence: drops were counted
    // continuously, proving no restart happened in between.
    let stats = handle.stats_snapshot();
    assert_eq!(stats.len(), 1);
    assert_eq!(stats[0].dropped_packets, 2, "B and A blocked chunks");
    assert_eq!(stats[0].filter_matches, 2);

    handle.stop();
    handle.shutdown().await;
}

#[tokio::test]
async fn test_shared_filter_set_hot_swap_udp() {
    // UDP echo server
    let echo_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 65507];
        loop {
            let (n, addr) = echo_sock.recv_from(&mut buf).await.unwrap();
            echo_sock.send_to(&buf[..n], addr).await.unwrap();
        }
    });

    let tmp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = tmp.local_addr().unwrap();
    drop(tmp);

    use harpoon_core::engine::filter::{CompiledFilter, SharedFilterSet};

    let shared = SharedFilterSet::empty();
    let config = CoreConfig {
        rules: vec![Rule {
            name: "hot-swap-udp".into(),
            listen: Endpoint::udp(proxy_addr),
            target: Endpoint::udp(echo_addr),
            filters: vec![],
            duplicate: None,
            exporter: None,
            tls: None,
            udp_source_mode: harpoon_core::types::rule::UdpSourceMode::Proxy,
            http2: false,
            idle_timeout_secs: 30,
        }],
        shared_filter_set: Some(shared.clone()),
        ..CoreConfig::default()
    };

    let handle = harpoon_core::run(config).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buf = [0u8; 1024];

    // Before swap: passes.
    client.send_to(b"ping", proxy_addr).await.unwrap();
    let n = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
        .await
        .expect("udp echo timeout before swap")
        .unwrap()
        .0;
    assert_eq!(&buf[..n], b"ping");

    // Hot swap: drop datagrams containing "BLOCK".
    shared.store(vec![CompiledFilter::new(Filter {
        kind: FilterKind::Substr("BLOCK".into()),
        direction: Direction::Both,
        action_on_match: FilterAction::Drop,
    })
    .unwrap()]);

    // Blocked datagram: silently dropped, no echo.
    client.send_to(b"BLOCK-pkt", proxy_addr).await.unwrap();
    let res = tokio::time::timeout(Duration::from_millis(300), client.recv_from(&mut buf)).await;
    assert!(res.is_err(), "blocked udp datagram was not dropped");

    // Same client/session still works for allowed datagrams.
    client.send_to(b"ping2", proxy_addr).await.unwrap();
    let n = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
        .await
        .expect("udp echo timeout after swap")
        .unwrap()
        .0;
    assert_eq!(&buf[..n], b"ping2");

    // Swap back: blocked content passes again.
    shared.store(vec![]);
    client.send_to(b"BLOCK-again", proxy_addr).await.unwrap();
    let n = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
        .await
        .expect("udp echo timeout after swap-back")
        .unwrap()
        .0;
    assert_eq!(&buf[..n], b"BLOCK-again");

    handle.stop();
    handle.shutdown().await;
}

// -- Concurrent HTTP/2 executor --

#[cfg(feature = "http2")]
async fn start_h2_proxy(
    name: &str,
    upstream: SocketAddr,
    filters: Vec<Filter>,
    capture: Option<std::sync::Arc<harpoon_core::capture::CaptureManager>>,
) -> (SocketAddr, harpoon_core::EngineHandle) {
    let tmp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = tmp.local_addr().unwrap();
    drop(tmp);

    let config = CoreConfig {
        rules: vec![Rule {
            name: name.into(),
            listen: Endpoint::tcp(proxy_addr),
            target: Endpoint::tcp(upstream),
            filters,
            duplicate: None,
            exporter: None,
            tls: None,
            udp_source_mode: harpoon_core::types::rule::UdpSourceMode::Proxy,
            http2: true,
            idle_timeout_secs: 30,
        }],
        ..CoreConfig::default()
    };

    let handle = match capture {
        Some(capture) => {
            harpoon_core::engine::run_with_capture(config, capture).await.unwrap()
        }
        None => harpoon_core::run(config).await.unwrap(),
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    (proxy_addr, handle)
}

#[cfg(feature = "http2")]
async fn connect_h2(proxy_addr: SocketAddr) -> h2::client::SendRequest<Bytes> {
    let tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let (client, conn) = tokio::time::timeout(
        Duration::from_secs(5),
        h2::client::handshake(tcp),
    )
    .await
    .expect("H2 client handshake timed out")
    .expect("H2 client handshake failed");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    client.ready().await.unwrap()
}

#[cfg(feature = "http2")]
async fn collect_h2_body(mut body: h2::RecvStream) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        body.flow_control().release_capacity(chunk.len()).unwrap();
        out.extend_from_slice(&chunk);
    }
    out
}

#[cfg(feature = "http2")]
fn captured(capture: &harpoon_core::capture::CaptureManager, direction: harpoon_core::capture::PacketDirection) -> Vec<u8> {
    let mut out = Vec::new();
    for packet in capture.get_packets("h2-capture", 0, 1000) {
        if packet.direction == direction {
            out.extend_from_slice(&packet.payload);
        }
    }
    out
}

#[cfg(feature = "http2")]
#[tokio::test]
async fn test_http2_streams_run_in_parallel() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();

    tokio::spawn(async move {
        let (stream, _) = upstream_listener.accept().await.unwrap();
        let mut conn = h2::server::handshake(stream).await.expect("upstream h2 handshake");
        while let Some(result) = conn.accept().await {
            let (req, mut respond) = result.expect("upstream accept");
            tokio::spawn(async move {
                let path = req.uri().path().to_string();
                if path == "/slow" {
                    tokio::time::sleep(Duration::from_millis(800)).await;
                }
                let response = http::Response::builder().status(200).body(()).unwrap();
                let mut send = respond.send_response(response, false).unwrap();
                let _ = send.send_data(Bytes::from(path), true);
            });
        }
    });

    let (proxy_addr, handle) = start_h2_proxy("h2-parallel", upstream_addr, vec![], None).await;
    let mut client = connect_h2(proxy_addr).await;

    let slow = http::Request::builder()
        .method("GET")
        .uri("http://localhost/slow")
        .body(())
        .unwrap();
    let (slow_future, _slow_send) = client.send_request(slow, true).unwrap();

    let fast = http::Request::builder()
        .method("GET")
        .uri("http://localhost/fast")
        .body(())
        .unwrap();
    let started = std::time::Instant::now();
    let (fast_future, _fast_send) = client.send_request(fast, true).unwrap();

    let fast_response = tokio::time::timeout(Duration::from_millis(400), fast_future)
        .await
        .expect("fast response waited behind the slow stream")
        .expect("fast response error");
    let fast_elapsed = started.elapsed();
    assert!(
        fast_elapsed < Duration::from_millis(400),
        "fast response took {fast_elapsed:?}"
    );
    assert_eq!(collect_h2_body(fast_response.into_body()).await, b"/fast");

    let slow_response = tokio::time::timeout(Duration::from_secs(3), slow_future)
        .await
        .expect("slow response timed out")
        .expect("slow response error");
    assert_eq!(collect_h2_body(slow_response.into_body()).await, b"/slow");

    handle.stop();
    handle.shutdown().await;
}

#[cfg(feature = "http2")]
#[tokio::test]
async fn test_http2_response_body_is_captured_in_full() {
    const BODY: usize = 200 * 1024;

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();

    tokio::spawn(async move {
        let (stream, _) = upstream_listener.accept().await.unwrap();
        let mut conn = h2::server::handshake(stream).await.expect("upstream h2 handshake");
        while let Some(result) = conn.accept().await {
            let (req, mut respond) = result.expect("upstream accept");
            tokio::spawn(async move {
                let mut body = req.into_body();
                while let Some(chunk) = body.data().await {
                    let chunk = chunk.unwrap();
                    let _ = body.flow_control().release_capacity(chunk.len());
                }
                let response = http::Response::builder().status(200).body(()).unwrap();
                let mut send = respond.send_response(response, false).unwrap();
                let _ = send.send_data(Bytes::from(vec![b'y'; BODY]), true);
            });
        }
    });

    let capture = harpoon_core::capture::CaptureManager::new();
    let (proxy_addr, handle) =
        start_h2_proxy("h2-capture", upstream_addr, vec![], Some(capture.clone())).await;
    capture.start("h2-capture".into(), 1000, 65535, 60).unwrap();

    let mut client = connect_h2(proxy_addr).await;
    let request = http::Request::builder()
        .method("POST")
        .uri("http://localhost/full-response")
        .body(())
        .unwrap();
    let (response_future, mut send) = client.send_request(request, false).unwrap();
    send.send_data(Bytes::from_static(b"request-payload"), true).unwrap();

    let response = tokio::time::timeout(Duration::from_secs(10), response_future)
        .await
        .expect("response timed out")
        .expect("response error");
    assert_eq!(response.status(), http::StatusCode::OK);
    let body = collect_h2_body(response.into_body()).await;
    assert_eq!(body.len(), BODY);

    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut expected = b"HTTP/2 200\r\n\r\n".to_vec();
    expected.extend_from_slice(&body);
    assert_eq!(
        captured(&capture, harpoon_core::capture::PacketDirection::ServerToClient),
        expected
    );
    let c2s = captured(&capture, harpoon_core::capture::PacketDirection::ClientToServer);
    assert!(
        c2s.windows(b"request-payload".len()).any(|w| w == b"request-payload"),
        "request body missing from capture"
    );

    handle.stop();
    handle.shutdown().await;
}

#[cfg(feature = "http2")]
#[tokio::test]
async fn test_http2_request_body_is_captured_in_full() {
    const BODY: usize = 200 * 1024;

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();

    tokio::spawn(async move {
        let (stream, _) = upstream_listener.accept().await.unwrap();
        let mut conn = h2::server::handshake(stream).await.expect("upstream h2 handshake");
        while let Some(result) = conn.accept().await {
            let (req, mut respond) = result.expect("upstream accept");
            tokio::spawn(async move {
                let mut body = req.into_body();
                let mut total = 0usize;
                while let Some(chunk) = body.data().await {
                    let chunk = chunk.unwrap();
                    let _ = body.flow_control().release_capacity(chunk.len());
                    total += chunk.len();
                }
                let response = http::Response::builder().status(200).body(()).unwrap();
                let mut send = respond.send_response(response, false).unwrap();
                let _ = send.send_data(Bytes::from(format!("len: {total}")), true);
            });
        }
    });

    let capture = harpoon_core::capture::CaptureManager::new();
    let (proxy_addr, handle) =
        start_h2_proxy("h2-capture", upstream_addr, vec![], Some(capture.clone())).await;
    capture.start("h2-capture".into(), 1000, 65535, 60).unwrap();

    let mut client = connect_h2(proxy_addr).await;
    let request = http::Request::builder()
        .method("POST")
        .uri("http://localhost/full-request")
        .body(())
        .unwrap();
    let (response_future, mut send) = client.send_request(request, false).unwrap();
    let payload = vec![b'x'; BODY];
    for chunk in payload.chunks(16 * 1024) {
        send.send_data(Bytes::copy_from_slice(chunk), false).unwrap();
    }
    send.send_data(Bytes::new(), true).unwrap();

    let response = tokio::time::timeout(Duration::from_secs(10), response_future)
        .await
        .expect("response timed out")
        .expect("response error");
    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(
        collect_h2_body(response.into_body()).await,
        format!("len: {BODY}").into_bytes()
    );

    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut expected = b"POST /full-request HTTP/2\r\n\r\n".to_vec();
    expected.extend_from_slice(&payload);
    assert_eq!(
        captured(&capture, harpoon_core::capture::PacketDirection::ClientToServer),
        expected
    );

    handle.stop();
    handle.shutdown().await;
}

#[cfg(feature = "http2")]
#[tokio::test]
async fn test_http2_capture_is_whole_at_the_default_limit() {
    const BODY: usize = 200 * 1024;

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();

    tokio::spawn(async move {
        let (stream, _) = upstream_listener.accept().await.unwrap();
        let mut conn = h2::server::handshake(stream).await.expect("upstream h2 handshake");
        while let Some(result) = conn.accept().await {
            let (req, mut respond) = result.expect("upstream accept");
            tokio::spawn(async move {
                let mut body = req.into_body();
                while let Some(chunk) = body.data().await {
                    let chunk = chunk.unwrap();
                    let _ = body.flow_control().release_capacity(chunk.len());
                }
                let response = http::Response::builder().status(200).body(()).unwrap();
                let mut send = respond.send_response(response, false).unwrap();
                let _ = send.send_data(Bytes::from(vec![b'y'; BODY]), true);
            });
        }
    });

    let capture = harpoon_core::capture::CaptureManager::new();
    let (proxy_addr, handle) =
        start_h2_proxy("h2-capture", upstream_addr, vec![], Some(capture.clone())).await;
    capture.start("h2-capture".into(), 1000, 4096, 60).unwrap();

    let mut client = connect_h2(proxy_addr).await;
    let request = http::Request::builder()
        .method("GET")
        .uri("http://localhost/default-limit")
        .body(())
        .unwrap();
    let (response_future, _send) = client.send_request(request, true).unwrap();
    let response = tokio::time::timeout(Duration::from_secs(10), response_future)
        .await
        .expect("response timed out")
        .expect("response error");
    assert_eq!(response.status(), http::StatusCode::OK);
    let body = collect_h2_body(response.into_body()).await;
    assert_eq!(body.len(), BODY);

    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut expected = b"HTTP/2 200\r\n\r\n".to_vec();
    expected.extend_from_slice(&body);
    let got = captured(&capture, harpoon_core::capture::PacketDirection::ServerToClient);
    assert_eq!(got.len(), expected.len(), "captured s2c byte count");
    assert!(
        got == expected,
        "the s2c records must concatenate to the header text plus the body"
    );

    handle.stop();
    handle.shutdown().await;
}

#[cfg(feature = "http2")]
#[tokio::test]
async fn test_http2_capture_stays_silent_without_a_session() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();

    tokio::spawn(async move {
        let (stream, _) = upstream_listener.accept().await.unwrap();
        let mut conn = h2::server::handshake(stream).await.expect("upstream h2 handshake");
        while let Some(result) = conn.accept().await {
            let (req, mut respond) = result.expect("upstream accept");
            tokio::spawn(async move {
                let response = http::Response::builder().status(200).body(()).unwrap();
                let mut send = respond.send_response(response, false).unwrap();
                let _ = send.send_data(Bytes::from_static(b"ok"), true);
                drop(req);
            });
        }
    });

    let capture = harpoon_core::capture::CaptureManager::new();
    let (proxy_addr, handle) =
        start_h2_proxy("h2-capture", upstream_addr, vec![], Some(capture.clone())).await;

    let mut client = connect_h2(proxy_addr).await;
    let request = http::Request::builder()
        .method("GET")
        .uri("http://localhost/silent")
        .body(())
        .unwrap();
    let (response_future, _send) = client.send_request(request, true).unwrap();
    let response = tokio::time::timeout(Duration::from_secs(5), response_future)
        .await
        .expect("response timed out")
        .expect("response error");
    assert_eq!(collect_h2_body(response.into_body()).await, b"ok");

    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(capture.get_packets("h2-capture", 0, 1000).is_empty());

    handle.stop();
    handle.shutdown().await;
}

#[cfg(feature = "http2")]
#[tokio::test]
async fn test_http2_response_arrives_before_the_request_body_ends() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();

    tokio::spawn(async move {
        let (stream, _) = upstream_listener.accept().await.unwrap();
        let mut conn = h2::server::handshake(stream).await.expect("upstream h2 handshake");
        while let Some(result) = conn.accept().await {
            let (req, mut respond) = result.expect("upstream accept");
            tokio::spawn(async move {
                let response = http::Response::builder().status(200).body(()).unwrap();
                let mut send = respond.send_response(response, false).unwrap();
                let _ = send.send_data(Bytes::from_static(b"early"), true);
                drop(req);
            });
        }
    });

    let (proxy_addr, handle) = start_h2_proxy("h2-early", upstream_addr, vec![], None).await;
    let mut client = connect_h2(proxy_addr).await;

    let request = http::Request::builder()
        .method("POST")
        .uri("http://localhost/early")
        .body(())
        .unwrap();
    let (response_future, mut send) = client.send_request(request, false).unwrap();
    let sender = tokio::spawn(async move {
        for _ in 0..10 {
            if send.send_data(Bytes::from(vec![b'x'; 1024]), false).is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let _ = send.send_data(Bytes::new(), true);
    });

    let response = tokio::time::timeout(Duration::from_millis(400), response_future)
        .await
        .expect("response did not arrive while the request body was still sending")
        .expect("response error");
    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(collect_h2_body(response.into_body()).await, b"early");

    sender.abort();

    handle.stop();
    handle.shutdown().await;
}

#[cfg(feature = "http2")]
#[tokio::test]
async fn test_http2_drop_connection_closes_the_client_connection() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();

    tokio::spawn(async move {
        let (stream, _) = upstream_listener.accept().await.unwrap();
        let mut conn = h2::server::handshake(stream).await.expect("upstream h2 handshake");
        while let Some(result) = conn.accept().await {
            let (req, mut respond) = result.expect("upstream accept");
            tokio::spawn(async move {
                let response = http::Response::builder().status(200).body(()).unwrap();
                let mut send = respond.send_response(response, false).unwrap();
                let _ = send.send_data(Bytes::from_static(b"ok"), true);
                drop(req);
            });
        }
    });

    let filter = Filter {
        kind: FilterKind::Substr("blocked".into()),
        direction: Direction::ClientToServer,
        action_on_match: FilterAction::DropConnection,
    };
    let (proxy_addr, handle) =
        start_h2_proxy("h2-drop-conn", upstream_addr, vec![filter], None).await;
    let mut client = connect_h2(proxy_addr).await;

    let blocked = http::Request::builder()
        .method("GET")
        .uri("http://localhost/blocked")
        .body(())
        .unwrap();
    let (_blocked_future, _blocked_send) = client.send_request(blocked, true).unwrap();

    tokio::time::sleep(Duration::from_millis(200)).await;

    let second_works = match client.ready().await {
        Ok(mut ready) => {
            let request = http::Request::builder()
                .method("GET")
                .uri("http://localhost/second")
                .body(())
                .unwrap();
            match ready.send_request(request, true) {
                Ok((future, _send)) => {
                    tokio::time::timeout(Duration::from_secs(1), future)
                        .await
                        .map(|result| result.is_ok())
                        .unwrap_or(false)
                }
                Err(_) => false,
            }
        }
        Err(_) => false,
    };
    assert!(
        !second_works,
        "a second stream succeeded after DropConnection should have closed the connection"
    );

    handle.stop();
    handle.shutdown().await;
}

#[cfg(feature = "http2")]
#[tokio::test]
async fn test_http2_dropped_response_is_answered_with_403() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();

    tokio::spawn(async move {
        let (stream, _) = upstream_listener.accept().await.unwrap();
        let mut conn = h2::server::handshake(stream).await.expect("upstream h2 handshake");
        while let Some(result) = conn.accept().await {
            let (req, mut respond) = result.expect("upstream accept");
            tokio::spawn(async move {
                let path = req.uri().path().to_string();
                let response = http::Response::builder()
                    .status(200)
                    .header("x-echo-path", path)
                    .body(())
                    .unwrap();
                let mut send = respond.send_response(response, false).unwrap();
                let _ = send.send_data(Bytes::from_static(b"SECRET"), true);
                drop(req);
            });
        }
    });

    let filter = Filter {
        kind: FilterKind::Substr("/drop-response".into()),
        direction: Direction::ServerToClient,
        action_on_match: FilterAction::Drop,
    };
    let (proxy_addr, handle) =
        start_h2_proxy("h2-drop-resp", upstream_addr, vec![filter], None).await;

    let mut client = connect_h2(proxy_addr).await;
    let request = http::Request::builder()
        .method("GET")
        .uri("http://localhost/drop-response")
        .body(())
        .unwrap();
    let (response_future, _send) = client.send_request(request, true).unwrap();
    let response = tokio::time::timeout(Duration::from_secs(5), response_future)
        .await
        .expect("response timed out")
        .expect("response error");

    assert_eq!(response.status(), http::StatusCode::FORBIDDEN);
    let body = collect_h2_body(response.into_body()).await;
    assert_eq!(body, b"Blocked by filter");
    assert_ne!(body, b"SECRET");

    handle.stop();
    handle.shutdown().await;
}

// -- HTTP/2 stream lifetime regressions --

#[cfg(feature = "http2")]
use std::pin::Pin;
#[cfg(feature = "http2")]
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(feature = "http2")]
use std::sync::Arc;
#[cfg(feature = "http2")]
use std::task::{Context, Poll};
#[cfg(feature = "http2")]
use tokio::io::{AsyncRead, AsyncWrite};

#[cfg(feature = "http2")]
type H2Handler = Arc<
    dyn Fn(
            http::Request<h2::RecvStream>,
            h2::server::SendResponse<Bytes>,
        ) -> futures_util::future::BoxFuture<'static, ()>
        + Send
        + Sync,
>;

#[cfg(feature = "http2")]
fn h2_handler<F>(f: F) -> H2Handler
where
    F: Fn(
            http::Request<h2::RecvStream>,
            h2::server::SendResponse<Bytes>,
        ) -> futures_util::future::BoxFuture<'static, ()>
        + Send
        + Sync
        + 'static,
{
    Arc::new(f)
}

#[cfg(feature = "http2")]
async fn spawn_h2_upstream(handler: H2Handler) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(stream) => stream,
                Err(_) => break,
            };
            let handler = handler.clone();
            tokio::spawn(async move {
                let mut conn = match h2::server::handshake(stream).await {
                    Ok(conn) => conn,
                    Err(_) => return,
                };
                while let Some(result) = conn.accept().await {
                    match result {
                        Ok((request, respond)) => {
                            tokio::spawn(handler(request, respond));
                        }
                        Err(_) => break,
                    }
                }
            });
        }
    });
    addr
}

/// Connect and report when the client connection future finishes.
#[cfg(feature = "http2")]
async fn connect_h2_watched(
    proxy_addr: SocketAddr,
) -> (h2::client::SendRequest<Bytes>, Arc<AtomicBool>) {
    let tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let (client, conn) = tokio::time::timeout(Duration::from_secs(5), h2::client::handshake(tcp))
        .await
        .expect("H2 client handshake timed out")
        .expect("H2 client handshake failed");
    let open = Arc::new(AtomicBool::new(true));
    let flag = open.clone();
    tokio::spawn(async move {
        let _ = conn.await;
        flag.store(false, Ordering::SeqCst);
    });
    (client.ready().await.unwrap(), open)
}

#[cfg(feature = "http2")]
async fn wait_for_conn_close(open: &AtomicBool, limit: Duration) -> bool {
    let started = std::time::Instant::now();
    while open.load(Ordering::SeqCst) && started.elapsed() < limit {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    !open.load(Ordering::SeqCst)
}

#[cfg(feature = "http2")]
fn ok_upstream_response() -> http::Response<()> {
    http::Response::builder().status(200).body(()).unwrap()
}

#[cfg(feature = "http2")]
fn h2_get(path: &str) -> http::Request<()> {
    http::Request::builder()
        .method("GET")
        .uri(format!("http://localhost{path}"))
        .body(())
        .unwrap()
}

#[cfg(feature = "http2")]
fn h2_post(path: &str) -> http::Request<()> {
    http::Request::builder()
        .method("POST")
        .uri(format!("http://localhost{path}"))
        .body(())
        .unwrap()
}

#[cfg(feature = "http2")]
#[tokio::test]
async fn test_http2_a_reset_stream_does_not_wedge_the_connection() {
    let big = vec![b'b'; 2 * 1024 * 1024];
    let upstream = spawn_h2_upstream(h2_handler(move |req, mut respond| {
        let big = big.clone();
        Box::pin(async move {
            let path = req.uri().path().to_string();
            let mut send = respond.send_response(ok_upstream_response(), false).unwrap();
            if path == "/big" {
                for chunk in big.chunks(16 * 1024) {
                    if send.send_data(Bytes::copy_from_slice(chunk), false).is_err() {
                        return;
                    }
                }
                let _ = send.send_data(Bytes::new(), true);
            } else {
                let _ = send.send_data(Bytes::from_static(b"ok-small"), true);
            }
        })
    }))
    .await;

    let (proxy_addr, handle) = start_h2_proxy("h2-reset", upstream, vec![], None).await;
    let (mut client, _open) = connect_h2_watched(proxy_addr).await;

    let (future, _) = client.send_request(h2_get("/big"), true).unwrap();
    let response = tokio::time::timeout(Duration::from_secs(5), future)
        .await
        .expect("big response timed out")
        .expect("big response error");
    let mut body = response.into_body();
    let first = tokio::time::timeout(Duration::from_secs(5), body.data())
        .await
        .expect("first body chunk timed out")
        .expect("first body chunk missing")
        .expect("first body chunk error");
    assert_eq!(first.len(), 16 * 1024);
    drop(body);
    tokio::time::sleep(Duration::from_millis(500)).await;

    let (future, _send) = client.send_request(h2_get("/small"), true).unwrap();
    let response = tokio::time::timeout(Duration::from_secs(1), future)
        .await
        .expect("small response did not answer within 1 s after the reset")
        .expect("small response error");
    let small = tokio::time::timeout(
        Duration::from_secs(1),
        collect_h2_body(response.into_body()),
    )
    .await
    .expect("small response body did not arrive within 1 s after the reset");
    assert_eq!(small, b"ok-small", "small response body");

    handle.stop();
    handle.shutdown().await;
}

#[cfg(feature = "http2")]
#[tokio::test]
async fn test_http2_an_early_answer_does_not_block_the_next_stream() {
    const BODY: usize = 204800;
    let upstream = spawn_h2_upstream(h2_handler(|req, mut respond| {
        Box::pin(async move {
            let path = req.uri().path().to_string();
            if path == "/early" {
                let mut send = respond.send_response(ok_upstream_response(), false).unwrap();
                let _ = send.send_data(Bytes::from_static(b"ok-no-read"), true);
                drop(req);
            } else {
                let mut total = 0usize;
                let mut body = req.into_body();
                while let Some(chunk) = body.data().await {
                    if let Ok(chunk) = chunk {
                        let _ = body.flow_control().release_capacity(chunk.len());
                        total += chunk.len();
                    }
                }
                let mut send = respond.send_response(ok_upstream_response(), false).unwrap();
                let _ = send.send_data(Bytes::from(format!("len: {total}")), true);
            }
        })
    }))
    .await;

    let (proxy_addr, handle) = start_h2_proxy("h2-early-next", upstream, vec![], None).await;
    let (mut client, _open) = connect_h2_watched(proxy_addr).await;

    let (future, mut send) = client.send_request(h2_post("/early"), false).unwrap();
    let payload = vec![b'x'; BODY];
    // The pause keeps the body mid-flight while the upstream reset lands, so
    // the upload cannot drain before the stream wedges.
    send.send_data(Bytes::copy_from_slice(&payload[..16 * 1024]), false)
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    for chunk in payload[16 * 1024..].chunks(16 * 1024) {
        if send.send_data(Bytes::copy_from_slice(chunk), false).is_err() {
            break;
        }
    }
    let _ = send.send_data(Bytes::new(), true);
    let response = tokio::time::timeout(Duration::from_secs(5), future)
        .await
        .expect("early response timed out")
        .expect("early response error");
    assert_eq!(
        collect_h2_body(response.into_body()).await,
        b"ok-no-read",
        "early response body"
    );
    tokio::time::sleep(Duration::from_millis(300)).await;

    let (future, mut send) = client.send_request(h2_post("/echo"), false).unwrap();
    send.send_data(Bytes::from_static(b"ping"), true).unwrap();
    let response = tokio::time::timeout(Duration::from_secs(1), future)
        .await
        .expect("the next POST did not answer within 1 s")
        .expect("the next POST response error");
    assert_eq!(
        collect_h2_body(response.into_body()).await,
        b"len: 4",
        "the next POST body"
    );

    handle.stop();
    handle.shutdown().await;
}

#[cfg(feature = "http2")]
#[tokio::test]
async fn test_http2_a_finished_response_ends_a_stalled_upload() {
    let upstream = spawn_h2_upstream(h2_handler(|req, mut respond| {
        Box::pin(async move {
            let path = req.uri().path().to_string();
            if path == "/first" {
                let mut send = respond.send_response(ok_upstream_response(), false).unwrap();
                let _ = send.send_data(Bytes::from_static(b"first-ok"), true);
                tokio::spawn(async move {
                    let _req = req;
                    std::future::pending::<()>().await;
                });
            } else {
                let mut total = 0usize;
                let mut body = req.into_body();
                while let Some(chunk) = body.data().await {
                    if let Ok(chunk) = chunk {
                        let _ = body.flow_control().release_capacity(chunk.len());
                        total += chunk.len();
                    }
                }
                let mut send = respond.send_response(ok_upstream_response(), false).unwrap();
                let _ = send.send_data(Bytes::from(format!("len: {total}")), true);
            }
        })
    }))
    .await;

    let (proxy_addr, handle) = start_h2_proxy("h2-stall-end", upstream, vec![], None).await;
    let (mut client, _open) = connect_h2_watched(proxy_addr).await;

    const BODY: usize = 128 * 1024;
    let payload = vec![b'u'; BODY];
    let (future, mut send) = client.send_request(h2_post("/first"), false).unwrap();
    send.send_data(Bytes::copy_from_slice(&payload[..16 * 1024]), false)
        .unwrap();
    // The pause keeps the body mid-flight while the response wins the select,
    // so the stalled half has consumed only part of the upstream window.
    tokio::time::sleep(Duration::from_millis(200)).await;
    for chunk in payload[16 * 1024..].chunks(16 * 1024) {
        if send.send_data(Bytes::copy_from_slice(chunk), false).is_err() {
            break;
        }
    }
    let _ = send.send_data(Bytes::new(), true);
    let response = tokio::time::timeout(Duration::from_secs(5), future)
        .await
        .expect("first response timed out")
        .expect("first response error");
    assert_eq!(
        collect_h2_body(response.into_body()).await,
        b"first-ok",
        "first response body"
    );
    tokio::time::sleep(Duration::from_millis(300)).await;

    let (future, mut send) = client.send_request(h2_post("/second"), false).unwrap();
    send.send_data(Bytes::from_static(b"ping"), true).unwrap();
    let response = tokio::time::timeout(Duration::from_secs(1), future)
        .await
        .expect("the second POST did not answer within 1 s")
        .expect("the second POST response error");
    assert_eq!(
        collect_h2_body(response.into_body()).await,
        b"len: 4",
        "the second POST body"
    );

    handle.stop();
    handle.shutdown().await;
}

#[cfg(feature = "http2")]
#[tokio::test]
async fn test_http2_drop_connection_ends_the_connection_during_an_upload() {
    let upstream = spawn_h2_upstream(h2_handler(|req, mut respond| {
        Box::pin(async move {
            let response = http::Response::builder()
                .status(200)
                .header("x-kill", "yes")
                .body(())
                .unwrap();
            let mut send = respond.send_response(response, false).unwrap();
            let _ = send.send_data(Bytes::from_static(b"leaked"), true);
            drop(req);
        })
    }))
    .await;

    let filter = Filter {
        kind: FilterKind::Substr("x-kill: yes".into()),
        direction: Direction::ServerToClient,
        action_on_match: FilterAction::DropConnection,
    };
    let (proxy_addr, handle) =
        start_h2_proxy("h2-kill-upload", upstream, vec![filter], None).await;
    let (mut client, open) = connect_h2_watched(proxy_addr).await;

    let (future, mut send) = client.send_request(h2_post("/upload"), false).unwrap();
    tokio::spawn(async move {
        for _ in 0..20 {
            if send
                .send_data(Bytes::from(vec![b'u'; 16 * 1024]), false)
                .is_err()
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let _ = send.send_data(Bytes::new(), true);
    });

    let closed = wait_for_conn_close(&open, Duration::from_secs(1)).await;
    assert!(
        closed,
        "the client connection stayed open after DropConnection on the response headers"
    );
    drop(future);

    handle.stop();
    handle.shutdown().await;
}

#[cfg(feature = "http2")]
#[tokio::test]
async fn test_http2_drop_connection_on_request_headers_closes_the_connection() {
    let upstream = spawn_h2_upstream(h2_handler(|req, mut respond| {
        Box::pin(async move {
            let mut send = respond.send_response(ok_upstream_response(), false).unwrap();
            let _ = send.send_data(Bytes::from_static(b"ok"), true);
            drop(req);
        })
    }))
    .await;

    let filter = Filter {
        kind: FilterKind::Substr("blocked".into()),
        direction: Direction::ClientToServer,
        action_on_match: FilterAction::DropConnection,
    };
    let (proxy_addr, handle) =
        start_h2_proxy("h2-kill-request", upstream, vec![filter], None).await;
    let (mut client, open) = connect_h2_watched(proxy_addr).await;

    let (_future, _send) = client.send_request(h2_get("/blocked"), true).unwrap();
    let closed = wait_for_conn_close(&open, Duration::from_secs(1)).await;
    assert!(
        closed,
        "the client connection stayed open after DropConnection on the request headers"
    );

    handle.stop();
    handle.shutdown().await;
}

#[cfg(feature = "http2")]
#[tokio::test]
async fn test_http2_an_upstream_disconnect_closes_the_client_connection() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (stream, _) = upstream_listener.accept().await.unwrap();
        let mut conn = h2::server::handshake(stream).await.unwrap();
        if let Some(Ok((_req, mut respond))) = conn.accept().await {
            let mut send = respond.send_response(ok_upstream_response(), false).unwrap();
            let _ = send.send_data(Bytes::from_static(b"first"), true);
        }
        let _ = tokio::time::timeout(Duration::from_millis(800), conn.accept()).await;
        drop(conn);
    });

    let (proxy_addr, handle) =
        start_h2_proxy("h2-upstream-gone", upstream_addr, vec![], None).await;
    let (mut client, open) = connect_h2_watched(proxy_addr).await;

    let (future, _send) = client.send_request(h2_get("/first"), true).unwrap();
    let response = tokio::time::timeout(Duration::from_secs(5), future)
        .await
        .expect("first response timed out")
        .expect("first response error");
    assert_eq!(
        collect_h2_body(response.into_body()).await,
        b"first",
        "first response body"
    );

    let closed = wait_for_conn_close(&open, Duration::from_secs(1)).await;
    assert!(
        closed,
        "the client connection stayed open after the upstream connection died"
    );

    handle.stop();
    handle.shutdown().await;
}

#[cfg(feature = "http2")]
#[tokio::test]
async fn test_http2_a_failed_upstream_handshake_closes_the_client_connection() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (stream, _) = upstream_listener.accept().await.unwrap();
        drop(stream);
    });

    let (proxy_addr, handle) =
        start_h2_proxy("h2-bad-upstream", upstream_addr, vec![], None).await;

    let tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let handshake =
        tokio::time::timeout(Duration::from_secs(2), h2::client::handshake(tcp)).await;
    if let Ok(Ok((_client, conn))) = handshake {
        let closed = tokio::time::timeout(Duration::from_secs(1), conn).await;
        assert!(
            closed.is_ok(),
            "the client connection stayed open after the upstream handshake failed"
        );
    }

    handle.stop();
    handle.shutdown().await;
}

#[cfg(feature = "http2")]
struct CountingStream {
    inner: TcpStream,
    received: Arc<AtomicU64>,
}

#[cfg(feature = "http2")]
impl AsyncRead for CountingStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &result {
            let read = buf.filled().len() - before;
            this.received.fetch_add(read as u64, Ordering::SeqCst);
        }
        result
    }
}

#[cfg(feature = "http2")]
impl AsyncWrite for CountingStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Resident memory of this process in MiB, from /proc: the proxy runs inside
/// the test process.
#[cfg(feature = "http2")]
fn rss_mib() -> usize {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find(|line| line.starts_with("VmRSS:"))
                .and_then(|line| {
                    line.split_whitespace()
                        .next()
                        .and_then(|value| value.parse::<usize>().ok())
                })
        })
        .unwrap_or(0)
        / 1024
}

#[cfg(feature = "http2")]
#[tokio::test]
async fn test_http2_outbound_data_waits_for_the_peer_window() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = listener.local_addr().unwrap();
    let received = Arc::new(AtomicU64::new(0));
    let counter = received.clone();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let counting = CountingStream {
            inner: stream,
            received: counter,
        };
        let mut conn = h2::server::handshake(counting).await.unwrap();
        while let Some(result) = conn.accept().await {
            let (request, respond) = match result {
                Ok(pair) => pair,
                Err(_) => break,
            };
            tokio::spawn(async move {
                let _held = (request, respond);
                tokio::time::sleep(Duration::from_secs(30)).await;
            });
        }
    });

    let (proxy_addr, handle) =
        start_h2_proxy("h2-window", upstream_addr, vec![], None).await;
    let (mut client, _open) = connect_h2_watched(proxy_addr).await;

    let (future, mut send) = client.send_request(h2_post("/sink"), false).unwrap();
    let rss_before = rss_mib();
    let chunk = Bytes::from(vec![b'x'; 16 * 1024]);
    for _ in 0..16 * 1024 * 1024 / (16 * 1024) {
        send.send_data(chunk.clone(), false).unwrap();
    }
    send.send_data(Bytes::new(), true).unwrap();

    // Absorption shows up as RSS growth long before the half completes and
    // counts the body; watch both signals for a bounded time.
    let mut counted = 0u64;
    let mut peak_growth = 0;
    for _ in 0..75 {
        tokio::time::sleep(Duration::from_millis(200)).await;
        counted = handle.stats_snapshot().remove(0).bytes_client_to_server;
        peak_growth = peak_growth.max(rss_mib().saturating_sub(rss_before));
        if counted > 128 * 1024 || peak_growth >= 8 {
            break;
        }
    }
    let forwarded = received.load(Ordering::SeqCst);
    assert!(
        forwarded <= 128 * 1024,
        "the proxy put {forwarded} bytes on the wire while the peer window is 64 KiB"
    );
    assert!(
        counted <= 128 * 1024,
        "the proxy counted {counted} forwarded body bytes while the peer window is 64 KiB"
    );
    assert!(
        peak_growth < 8,
        "the proxy absorbed the upload in memory: RSS grew by {peak_growth} MiB with 16 MiB queued"
    );

    let mut future = Box::pin(future);
    let still_open = tokio::time::timeout(Duration::from_millis(100), &mut future)
        .await
        .is_err();
    assert!(still_open, "the stream ended while the upstream still held it");

    drop(future);
    handle.stop();
    handle.shutdown().await;
}

#[cfg(feature = "http2")]
#[tokio::test]
async fn test_http2_stops_at_max_concurrent_streams() {
    let upstream = spawn_h2_upstream(h2_handler(|request, respond| {
        Box::pin(async move {
            let _held = (request, respond);
            tokio::time::sleep(Duration::from_secs(30)).await;
        })
    }))
    .await;

    let (proxy_addr, handle) =
        start_h2_proxy("h2-max-streams", upstream, vec![], None).await;
    let (mut client, _open) = connect_h2_watched(proxy_addr).await;

    let mut futures = Vec::new();
    for _ in 0..200 {
        tokio::task::yield_now().await;
        let (future, _send) = client.send_request(h2_get("/hold"), true).unwrap();
        futures.push(future);
    }
    let extra = client.send_request(h2_get("/hold"), true);
    let cannot_open = match extra {
        Err(_) => true,
        Ok(_) => tokio::time::timeout(Duration::from_millis(300), client.ready())
            .await
            .is_err(),
    };
    assert!(
        cannot_open,
        "the client could open a 201st stream past the limit"
    );

    let pending = futures_util::future::join_all(futures.into_iter().map(|future| async move {
        tokio::time::timeout(Duration::from_millis(100), future)
            .await
            .is_err()
    }))
    .await;
    assert!(
        pending.iter().all(|&still_pending| still_pending),
        "a held stream answered instead of staying pending"
    );

    handle.stop();
    handle.shutdown().await;
}

#[cfg(feature = "http2")]
#[tokio::test]
async fn test_http2_capture_rows_carry_the_filter_flags() {
    let upstream = spawn_h2_upstream(h2_handler(|req, mut respond| {
        Box::pin(async move {
            let mut body = req.into_body();
            while let Some(chunk) = body.data().await {
                if let Ok(chunk) = chunk {
                    let _ = body.flow_control().release_capacity(chunk.len());
                }
            }
            let response = http::Response::builder()
                .status(200)
                .header("x-echo", "yes")
                .body(())
                .unwrap();
            let mut send = respond.send_response(response, false).unwrap();
            let _ = send.send_data(Bytes::from_static(b"SECRET"), true);
        })
    }))
    .await;

    let request_filter = Filter {
        kind: FilterKind::Substr("/drop".into()),
        direction: Direction::ClientToServer,
        action_on_match: FilterAction::Drop,
    };
    let capture = harpoon_core::capture::CaptureManager::new();
    let (proxy_addr, handle) = start_h2_proxy(
        "h2-row-request",
        upstream,
        vec![request_filter],
        Some(capture.clone()),
    )
    .await;
    capture
        .start("h2-row-request".into(), 1000, 65535, 60)
        .unwrap();

    let (mut client, _open) = connect_h2_watched(proxy_addr).await;
    let (future, mut send) = client.send_request(h2_post("/drop"), false).unwrap();
    for chunk in vec![b'x'; 64 * 1024].chunks(16 * 1024) {
        send.send_data(Bytes::copy_from_slice(chunk), false).unwrap();
    }
    send.send_data(Bytes::new(), true).unwrap();
    let response = tokio::time::timeout(Duration::from_secs(5), future)
        .await
        .expect("dropped request timed out")
        .expect("dropped request error");
    assert_eq!(response.status(), http::StatusCode::FORBIDDEN);
    tokio::time::sleep(Duration::from_millis(200)).await;

    let rows = capture.get_packets("h2-row-request", 0, 100);
    assert!(
        rows.iter().any(|packet| packet.direction
            == harpoon_core::capture::PacketDirection::ClientToServer
            && packet.was_dropped
            && packet.filter_matched.as_deref() == Some("filter#0")),
        "a dropped request row must carry the filter flags: {rows:?}"
    );

    handle.stop();
    handle.shutdown().await;

    let response_filter = Filter {
        kind: FilterKind::Substr("x-echo: yes".into()),
        direction: Direction::ServerToClient,
        action_on_match: FilterAction::Drop,
    };
    let upstream = spawn_h2_upstream(h2_handler(|req, mut respond| {
        Box::pin(async move {
            let mut body = req.into_body();
            while let Some(chunk) = body.data().await {
                if let Ok(chunk) = chunk {
                    let _ = body.flow_control().release_capacity(chunk.len());
                }
            }
            let response = http::Response::builder()
                .status(200)
                .header("x-echo", "yes")
                .body(())
                .unwrap();
            let mut send = respond.send_response(response, false).unwrap();
            let _ = send.send_data(Bytes::from_static(b"SECRET"), true);
        })
    }))
    .await;
    let capture = harpoon_core::capture::CaptureManager::new();
    let (proxy_addr, handle) = start_h2_proxy(
        "h2-row-response",
        upstream,
        vec![response_filter],
        Some(capture.clone()),
    )
    .await;
    capture
        .start("h2-row-response".into(), 1000, 65535, 60)
        .unwrap();

    let (mut client, _open) = connect_h2_watched(proxy_addr).await;
    let (future, _send) = client.send_request(h2_get("/x"), true).unwrap();
    let response = tokio::time::timeout(Duration::from_secs(5), future)
        .await
        .expect("dropped response timed out")
        .expect("dropped response error");
    assert_eq!(response.status(), http::StatusCode::FORBIDDEN);
    tokio::time::sleep(Duration::from_millis(200)).await;

    let rows = capture.get_packets("h2-row-response", 0, 100);
    assert!(
        rows.iter().any(|packet| packet.direction
            == harpoon_core::capture::PacketDirection::ServerToClient
            && packet.was_dropped
            && packet.filter_matched.as_deref() == Some("filter#0")),
        "a dropped response row must carry the filter flags: {rows:?}"
    );

    handle.stop();
    handle.shutdown().await;
}

#[cfg(feature = "http2")]
#[tokio::test]
async fn test_http2_response_filters_are_counted_and_reported() {
    let upstream = spawn_h2_upstream(h2_handler(|req, mut respond| {
        Box::pin(async move {
            let mut body = req.into_body();
            while let Some(chunk) = body.data().await {
                if let Ok(chunk) = chunk {
                    let _ = body.flow_control().release_capacity(chunk.len());
                }
            }
            let response = http::Response::builder()
                .status(200)
                .header("x-echo", "yes")
                .body(())
                .unwrap();
            let mut send = respond.send_response(response, false).unwrap();
            let _ = send.send_data(Bytes::from_static(b"body"), true);
        })
    }))
    .await;

    for action in [FilterAction::TapOnly, FilterAction::Drop] {
        let filter = Filter {
            kind: FilterKind::Substr("x-echo: yes".into()),
            direction: Direction::ServerToClient,
            action_on_match: action.clone(),
        };
        let (proxy_addr, handle) =
            start_h2_proxy("h2-resp-filter", upstream, vec![filter], None).await;
        let mut events = handle.subscribe_events();
        let (mut client, _open) = connect_h2_watched(proxy_addr).await;

        let (future, _send) = client.send_request(h2_get("/x"), true).unwrap();
        let response = tokio::time::timeout(Duration::from_secs(5), future)
            .await
            .expect("response timed out")
            .expect("response error");
        let expected_status = if action == FilterAction::Drop {
            http::StatusCode::FORBIDDEN
        } else {
            http::StatusCode::OK
        };
        assert_eq!(response.status(), expected_status);
        let _ = collect_h2_body(response.into_body()).await;
        tokio::time::sleep(Duration::from_millis(200)).await;

        let stats = handle.stats_snapshot().remove(0);
        assert_eq!(
            stats.filter_matches, 1,
            "a response filter match must be counted for {action:?}"
        );
        let expected_dropped = if action == FilterAction::Drop { 1 } else { 0 };
        assert_eq!(
            stats.dropped_packets, expected_dropped,
            "a dropped response must count dropped_packets for {action:?}"
        );

        let mut match_events = 0;
        let mut drop_events = 0;
        while let Ok(event) = events.try_recv() {
            match event.kind {
                harpoon_core::types::event::EventKind::FilterMatch { .. } => match_events += 1,
                harpoon_core::types::event::EventKind::FilterDrop { .. } => drop_events += 1,
                _ => {}
            }
        }
        if action == FilterAction::Drop {
            assert_eq!(drop_events, 1, "a dropped response must send FilterDrop");
            assert_eq!(match_events, 0);
        } else {
            assert_eq!(match_events, 1, "a tapped response must send FilterMatch");
            assert_eq!(drop_events, 0);
        }

        handle.stop();
        handle.shutdown().await;
    }
}
