#![cfg(feature = "tls")]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use harpoon_core::capture::{CaptureManager, PacketDirection};
use harpoon_core::config::CoreConfig;
use harpoon_core::engine::run_with_capture;
use harpoon_core::types::endpoint::Endpoint;
use harpoon_core::types::rule::{Rule, TlsConfig, TlsMode, UdpSourceMode, UpstreamTrust};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, RootCertStore, ServerConfig, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const HOST: &str = "archive.local";
const RULE: &str = "mitm-test";

type Identity = (
    CertificateDer<'static>,
    PrivateKeyDer<'static>,
    Vec<CertificateDer<'static>>,
);

/// Self-signed service identity: CN=archive.local, O=Archive Team.
fn self_signed_identity() -> Identity {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params =
        rcgen::CertificateParams::new(vec![HOST.to_string(), "127.0.0.1".to_string()]).unwrap();
    let mut dn = rcgen::DistinguishedName::new();
    dn.push(rcgen::DnType::OrganizationName, "Archive Team");
    dn.push(rcgen::DnType::CommonName, HOST);
    params.distinguished_name = dn;
    let cert = params.self_signed(&key).unwrap();
    (
        cert.der().clone(),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        vec![cert.der().clone()],
    )
}

fn server_config(identity: &Identity) -> ServerConfig {
    ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(identity.2.clone(), identity.1.clone_key())
        .unwrap()
}

async fn free_port() -> SocketAddr {
    let tmp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tmp.local_addr().unwrap();
    drop(tmp);
    addr
}

/// HTTPS service that answers every request with 200 and the body PONG.
async fn spawn_https_server(identity: Identity) -> SocketAddr {
    spawn_https_server_with_alpn(identity, &[]).await.0
}

/// Like `spawn_https_server`, but reports how many TCP connections it has
/// accepted so far.
async fn spawn_https_server_with_alpn(
    identity: Identity,
    alpn: &[&[u8]],
) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut config = server_config(&identity);
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let connections = Arc::new(AtomicUsize::new(0));
    let counted = connections.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            counted.fetch_add(1, Ordering::Relaxed);
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut buf = [0u8; 4096];
                if tls.read(&mut buf).await.is_err() {
                    return;
                }
                let _ = tls
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nPONG",
                    )
                    .await;
            });
        }
    });
    (addr, connections)
}

/// Plaintext HTTP service that answers every request with 200 and PONG.
async fn spawn_http_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                if tcp.read(&mut buf).await.is_err() {
                    return;
                }
                let _ = tcp
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nPONG",
                    )
                    .await;
            });
        }
    });
    addr
}

/// HTTP/2 service that answers every stream with 200 and the body H2PONG.
#[cfg(feature = "http2")]
async fn spawn_h2_server(identity: Identity, alpn: &[&[u8]]) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut config = server_config(&identity);
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let Ok(mut conn) = h2::server::handshake(tls).await else {
                    return;
                };
                loop {
                    match conn.accept().await {
                        Some(Ok((_request, mut respond))) => {
                            let response = http::Response::builder().status(200).body(()).unwrap();
                            if let Ok(mut stream) = respond.send_response(response, false) {
                                let _ =
                                    stream.send_data(bytes::Bytes::from_static(b"H2PONG"), true);
                            }
                        }
                        Some(Err(_)) => {}
                        None => break,
                    }
                }
            });
        }
    });
    addr
}

fn rule_with_tls(
    proxy: SocketAddr,
    upstream: SocketAddr,
    ca_dir: &std::path::Path,
    tls: TlsConfig,
) -> Rule {
    Rule {
        name: RULE.into(),
        listen: Endpoint::tcp(proxy),
        target: Endpoint::tcp(upstream),
        filters: vec![],
        duplicate: None,
        exporter: None,
        tls: Some(tls),
        udp_source_mode: UdpSourceMode::Proxy,
        http2: false,
        idle_timeout_secs: 30,
    }
}

fn tls_config(ca_dir: &std::path::Path, mode: TlsMode, trust: UpstreamTrust) -> TlsConfig {
    TlsConfig {
        mode,
        ca_cert_path: ca_dir.join("ca.pem"),
        ca_key_path: ca_dir.join("ca-key.pem"),
        upstream_trust: trust,
    }
}

fn mitm_rule(
    proxy: SocketAddr,
    upstream: SocketAddr,
    ca_dir: &std::path::Path,
    trust: UpstreamTrust,
) -> Rule {
    rule_with_tls(
        proxy,
        upstream,
        ca_dir,
        tls_config(ca_dir, TlsMode::Mitm, trust),
    )
}

fn terminate_rule(proxy: SocketAddr, upstream: SocketAddr, ca_dir: &std::path::Path) -> Rule {
    rule_with_tls(
        proxy,
        upstream,
        ca_dir,
        tls_config(ca_dir, TlsMode::Terminate, UpstreamTrust::SystemRoots),
    )
}

fn proxy_ca() -> std::path::PathBuf {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let seq = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("harpoon-mitm-test-{}-{seq}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::default();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Test Proxy CA");
    let cert = params.self_signed(&key).unwrap();
    std::fs::write(dir.join("ca.pem"), cert.pem()).unwrap();
    std::fs::write(dir.join("ca-key.pem"), key.serialize_pem()).unwrap();
    dir
}

/// The engine builds its server config through the process default provider.
fn install_crypto_provider() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// A client with certificate verification switched off.
#[derive(Debug)]
struct NoVerification;

impl ServerCertVerifier for NoVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::CryptoProvider::get_default()
            .unwrap()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn client_config(verifier: Arc<dyn ServerCertVerifier>, alpn: &[&[u8]]) -> ClientConfig {
    let mut config = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    config
}

fn clone_identity(identity: &Identity) -> Identity {
    (
        identity.0.clone(),
        identity.1.clone_key(),
        identity.2.clone(),
    )
}

// The engine binds its listener inside a spawned task: under load the bind
// can land after the fixed start-up wait of a test.
async fn open(proxy: SocketAddr) -> TcpStream {
    for _ in 0..200 {
        match TcpStream::connect(proxy).await {
            Ok(tcp) => return tcp,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(e) => panic!("connect to {proxy}: {e}"),
        }
    }
    panic!("proxy at {proxy} did not start listening in time");
}

async fn connect(
    proxy: SocketAddr,
    verifier: Arc<dyn ServerCertVerifier>,
    alpn: &[&[u8]],
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, std::io::Error> {
    let connector = TlsConnector::from(Arc::new(client_config(verifier, alpn)));
    let tcp = open(proxy).await;
    let name = ServerName::try_from(HOST.to_string()).unwrap();
    connector.connect(name, tcp).await
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

async fn wait_until(mut pred: impl FnMut() -> bool) {
    for _ in 0..200 {
        if pred() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("condition not met in time");
}

#[cfg(feature = "http2")]
async fn exchange(
    client: &mut h2::client::SendRequest<bytes::Bytes>,
    request: http::Request<()>,
) -> Vec<u8> {
    let (response, _request_body) = client.send_request(request, true).unwrap();
    let response = tokio::time::timeout(Duration::from_secs(3), response)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), 200);
    let mut body = response.into_parts().1;
    let mut received = Vec::new();
    while let Some(chunk) = body.data().await {
        received.extend_from_slice(&chunk.unwrap());
    }
    received
}

fn packets(capture: &CaptureManager, direction: PacketDirection) -> Vec<Vec<u8>> {
    capture
        .get_packets(RULE, 0, 1000)
        .into_iter()
        .filter(|p| p.direction == direction)
        .map(|p| p.payload.to_vec())
        .collect()
}

#[tokio::test]
async fn mitm_accepts_a_self_signed_upstream_and_records_the_decrypted_traffic() {
    install_crypto_provider();
    let identity = self_signed_identity();
    let upstream = spawn_https_server(clone_identity(&identity)).await;
    let ca_dir = proxy_ca();
    let proxy = free_port().await;
    let capture = CaptureManager::new();
    let config = CoreConfig {
        rules: vec![mitm_rule(
            proxy,
            upstream,
            &ca_dir,
            UpstreamTrust::AnyCertificate,
        )],
        ..CoreConfig::default()
    };
    let handle = run_with_capture(config, capture.clone()).await.unwrap();
    capture.start(RULE.into(), 1000, 65535, 60).unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut tls = connect(proxy, Arc::new(NoVerification), &[]).await.unwrap();
    tls.write_all(format!("GET /flag?id=7 HTTP/1.1\r\nHost: {HOST}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    // The service answers and closes: the client must see the body and EOF.
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), tls.read_to_end(&mut response))
        .await
        .expect("no EOF after the response: the service close was not forwarded")
        .expect("read error");
    assert!(
        response.starts_with(b"HTTP/1.1 200 OK"),
        "{:?}",
        String::from_utf8_lossy(&response)
    );
    assert!(response.ends_with(b"PONG"));

    // The client sees the upstream subject and names, signed by the proxy CA.
    let presented = tls.get_ref().1.peer_certificates().unwrap();
    let leaf = x509_parser::parse_x509_certificate(&presented[0])
        .unwrap()
        .1;
    assert!(leaf.subject().to_string().contains("CN=archive.local"));
    assert!(leaf.subject().to_string().contains("O=Archive Team"));
    let sans = leaf.subject_alternative_name().unwrap().unwrap();
    let dns: Vec<_> = sans
        .value
        .general_names
        .iter()
        .filter_map(|n| match n {
            x509_parser::extensions::GeneralName::DNSName(d) => Some(*d),
            _ => None,
        })
        .collect();
    assert!(dns.contains(&"archive.local"), "{dns:?}");
    assert!(leaf.issuer().to_string().contains("CN=Harpoon CA"));
    assert_ne!(leaf.issuer().to_string(), leaf.subject().to_string());

    // Decrypted traffic is recorded in both directions.
    wait_until(|| {
        let c2s = packets(&capture, PacketDirection::ClientToServer);
        c2s.iter().any(|p| contains(p, b"GET /flag?id=7"))
    })
    .await;
    wait_until(|| {
        let s2c = packets(&capture, PacketDirection::ServerToClient);
        let found = |needle: &[u8]| s2c.iter().any(|p| contains(p, needle));
        found(b"HTTP/1.1 200 OK") && found(b"PONG")
    })
    .await;

    // A client that trusts only the service certificate is rejected.
    let mut roots = RootCertStore::empty();
    roots.add(identity.0.clone()).unwrap();
    let pinning: Arc<dyn ServerCertVerifier> =
        rustls::client::WebPkiServerVerifier::builder(Arc::new(roots))
            .build()
            .unwrap();
    let error = connect(proxy, pinning, &[])
        .await
        .err()
        .expect("pinning client must fail");
    assert!(
        error.to_string().contains("invalid peer certificate"),
        "unexpected error: {error}"
    );

    handle.stop();
    handle.shutdown().await;
    let _ = std::fs::remove_dir_all(&ca_dir);
}

/// With webpki roots the self-signed upstream is refused: the default stays strict.
#[tokio::test]
async fn mitm_still_rejects_a_self_signed_upstream_without_opt_in() {
    install_crypto_provider();
    let (upstream, upstream_connections) =
        spawn_https_server_with_alpn(self_signed_identity(), &[]).await;
    let ca_dir = proxy_ca();
    let proxy = free_port().await;
    let capture = CaptureManager::new();
    let config = CoreConfig {
        rules: vec![mitm_rule(
            proxy,
            upstream,
            &ca_dir,
            UpstreamTrust::SystemRoots,
        )],
        ..CoreConfig::default()
    };
    let handle = run_with_capture(config, capture.clone()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    // The client leg may fail during the handshake or right after it:
    // either way the service never answers.
    let served = match connect(proxy, Arc::new(NoVerification), &[]).await {
        Err(_) => false,
        Ok(mut tls) => {
            tls.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
            let mut buf = Vec::new();
            let read =
                tokio::time::timeout(Duration::from_secs(3), tls.read_to_end(&mut buf)).await;
            let answered = matches!(read, Ok(Ok(_)));
            answered && buf.starts_with(b"HTTP/1.1 200")
        }
    };
    assert!(
        !served,
        "the request reached a self-signed upstream through the proxy"
    );

    // A certificate error is not the alert, so there is no second attempt.
    wait_until(|| upstream_connections.load(Ordering::Relaxed) == 1).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        upstream_connections.load(Ordering::Relaxed),
        1,
        "the upstream saw a retry after a non-alert handshake error"
    );

    handle.stop();
    handle.shutdown().await;
    let _ = std::fs::remove_dir_all(&ca_dir);
}

/// HTTP/2 negotiated through ALPN is proxied by the HTTP/2 executor on both
/// TLS legs and captured as request and response headers.
#[cfg(feature = "http2")]
#[tokio::test]
async fn mitm_proxies_http2_over_tls_and_records_headers() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("harpoon_core=debug")
        .with_test_writer()
        .try_init();
    install_crypto_provider();
    let identity = self_signed_identity();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap();
    let mut upstream_config = server_config(&identity);
    upstream_config.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(upstream_config));
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let tls = match acceptor.accept(tcp).await {
                    Ok(tls) => tls,
                    Err(e) => {
                        eprintln!("upstream TLS accept error: {e:?}");
                        return;
                    }
                };
                let mut conn = match h2::server::handshake(tls).await {
                    Ok(conn) => conn,
                    Err(e) => {
                        eprintln!("upstream h2 handshake error: {e:?}");
                        return;
                    }
                };
                loop {
                    match conn.accept().await {
                        Some(Ok((_request, mut respond))) => {
                            let response = http::Response::builder().status(200).body(()).unwrap();
                            match respond.send_response(response, false) {
                                Ok(mut stream) => {
                                    let _ = stream
                                        .send_data(bytes::Bytes::from_static(b"H2PONG"), true);
                                }
                                Err(e) => eprintln!("upstream send_response error: {e:?}"),
                            }
                        }
                        Some(Err(e)) => eprintln!("upstream accept error: {e:?}"),
                        None => break,
                    }
                }
            });
        }
    });

    let ca_dir = proxy_ca();
    let proxy = free_port().await;
    let capture = CaptureManager::new();
    let config = CoreConfig {
        rules: vec![mitm_rule(
            proxy,
            upstream,
            &ca_dir,
            UpstreamTrust::AnyCertificate,
        )],
        ..CoreConfig::default()
    };
    let handle = run_with_capture(config, capture.clone()).await.unwrap();
    capture.start(RULE.into(), 1000, 65535, 60).unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let tls = connect(proxy, Arc::new(NoVerification), &[b"h2"])
        .await
        .unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
    let (mut client, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    // A gRPC-style call: pseudo headers, no body.
    let request = http::Request::builder()
        .uri(format!("https://{HOST}/grpc.test.Svc/Ping"))
        .header("content-type", "application/grpc")
        .body(())
        .unwrap();
    assert_eq!(exchange(&mut client, request).await, b"H2PONG");

    // A second call on the same connection with only a path and a Host header.
    client = client.ready().await.unwrap();
    let request = http::Request::builder()
        .uri("/second")
        .header("host", HOST)
        .body(())
        .unwrap();
    assert_eq!(exchange(&mut client, request).await, b"H2PONG");

    wait_until(|| {
        let c2s = packets(&capture, PacketDirection::ClientToServer);
        let found = |needle: &[u8]| c2s.iter().any(|p| contains(p, needle));
        found(b"/grpc.test.Svc/Ping")
            && found(b"content-type: application/grpc")
            && found(b"/second")
    })
    .await;
    wait_until(|| {
        let s2c = packets(&capture, PacketDirection::ServerToClient);
        s2c.iter().any(|p| contains(p, b"HTTP/2 200")) && s2c.iter().any(|p| contains(p, b"H2PONG"))
    })
    .await;

    handle.stop();
    handle.shutdown().await;
    let _ = std::fs::remove_dir_all(&ca_dir);
}

/// A service that prefers h2 must still serve an HTTP/1.1-only client.
#[cfg(feature = "http2")]
#[tokio::test]
async fn mitm_serves_an_http1_only_client_when_the_upstream_prefers_h2() {
    install_crypto_provider();
    let identity = self_signed_identity();
    let upstream = spawn_https_server_with_alpn(clone_identity(&identity), &[b"h2", b"http/1.1"])
        .await
        .0;
    let ca_dir = proxy_ca();
    let proxy = free_port().await;
    let capture = CaptureManager::new();
    let config = CoreConfig {
        rules: vec![mitm_rule(
            proxy,
            upstream,
            &ca_dir,
            UpstreamTrust::AnyCertificate,
        )],
        ..CoreConfig::default()
    };
    let handle = run_with_capture(config, capture.clone()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut tls = connect(proxy, Arc::new(NoVerification), &[b"http/1.1"])
        .await
        .unwrap();
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(b"http/1.1".as_slice())
    );
    tls.write_all(format!("GET /only-http1 HTTP/1.1\r\nHost: {HOST}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), tls.read_to_end(&mut response))
        .await
        .expect("no EOF after the response")
        .expect("read error");
    assert!(
        response.ends_with(b"PONG"),
        "{:?}",
        String::from_utf8_lossy(&response)
    );

    handle.stop();
    handle.shutdown().await;
    let _ = std::fs::remove_dir_all(&ca_dir);
}

/// A browser-like client offers both; HTTP/1.1 goes upstream and is captured.
#[cfg(feature = "http2")]
#[tokio::test]
async fn mitm_offers_http1_to_a_client_that_also_speaks_h2() {
    install_crypto_provider();
    let identity = self_signed_identity();
    let upstream = spawn_https_server_with_alpn(clone_identity(&identity), &[b"h2", b"http/1.1"])
        .await
        .0;
    let ca_dir = proxy_ca();
    let proxy = free_port().await;
    let capture = CaptureManager::new();
    let config = CoreConfig {
        rules: vec![mitm_rule(
            proxy,
            upstream,
            &ca_dir,
            UpstreamTrust::AnyCertificate,
        )],
        ..CoreConfig::default()
    };
    let handle = run_with_capture(config, capture.clone()).await.unwrap();
    capture.start(RULE.into(), 1000, 65535, 60).unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut tls = connect(proxy, Arc::new(NoVerification), &[b"h2", b"http/1.1"])
        .await
        .unwrap();
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(b"http/1.1".as_slice())
    );
    tls.write_all(format!("GET /browser HTTP/1.1\r\nHost: {HOST}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), tls.read_to_end(&mut response))
        .await
        .expect("no EOF after the response")
        .expect("read error");
    assert!(
        response.ends_with(b"PONG"),
        "{:?}",
        String::from_utf8_lossy(&response)
    );

    wait_until(|| {
        let c2s = packets(&capture, PacketDirection::ClientToServer);
        c2s.iter().any(|p| contains(p, b"GET /browser"))
    })
    .await;
    wait_until(|| {
        let s2c = packets(&capture, PacketDirection::ServerToClient);
        s2c.iter().any(|p| contains(p, b"PONG"))
    })
    .await;

    handle.stop();
    handle.shutdown().await;
    let _ = std::fs::remove_dir_all(&ca_dir);
}

/// A service that speaks only h2 gets a second attempt after the alert.
#[cfg(feature = "http2")]
#[tokio::test]
async fn mitm_falls_back_to_h2_against_an_h2_only_upstream() {
    install_crypto_provider();
    let identity = self_signed_identity();
    let upstream = spawn_h2_server(clone_identity(&identity), &[b"h2"]).await;
    let ca_dir = proxy_ca();
    let proxy = free_port().await;
    let capture = CaptureManager::new();
    let config = CoreConfig {
        rules: vec![mitm_rule(
            proxy,
            upstream,
            &ca_dir,
            UpstreamTrust::AnyCertificate,
        )],
        ..CoreConfig::default()
    };
    let handle = run_with_capture(config, capture.clone()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let tls = connect(proxy, Arc::new(NoVerification), &[b"h2", b"http/1.1"])
        .await
        .unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
    let (mut client, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let request = http::Request::builder()
        .uri(format!("https://{HOST}/fallback"))
        .body(())
        .unwrap();
    assert_eq!(exchange(&mut client, request).await, b"H2PONG");

    handle.stop();
    handle.shutdown().await;
    let _ = std::fs::remove_dir_all(&ca_dir);
}

/// A protocol neither side ends up using must not break the handshake.
#[tokio::test]
async fn mitm_passes_a_client_that_offers_an_unknown_protocol() {
    install_crypto_provider();
    let identity = self_signed_identity();
    let upstream = spawn_https_server_with_alpn(clone_identity(&identity), &[b"h2", b"http/1.1"])
        .await
        .0;
    let ca_dir = proxy_ca();
    let proxy = free_port().await;
    let capture = CaptureManager::new();
    let config = CoreConfig {
        rules: vec![mitm_rule(
            proxy,
            upstream,
            &ca_dir,
            UpstreamTrust::AnyCertificate,
        )],
        ..CoreConfig::default()
    };
    let handle = run_with_capture(config, capture.clone()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut tls = connect(proxy, Arc::new(NoVerification), &[b"spdy/3"])
        .await
        .unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), None);
    tls.write_all(format!("GET /spdy HTTP/1.1\r\nHost: {HOST}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), tls.read_to_end(&mut response))
        .await
        .expect("no EOF after the response")
        .expect("read error");
    assert!(
        response.ends_with(b"PONG"),
        "{:?}",
        String::from_utf8_lossy(&response)
    );

    handle.stop();
    handle.shutdown().await;
    let _ = std::fs::remove_dir_all(&ca_dir);
}

/// Terminate mode presents the client a certificate for the SNI of the
/// peeked hello and forwards plaintext to the upstream.
#[tokio::test]
async fn terminate_presents_a_certificate_for_the_peeked_sni() {
    install_crypto_provider();
    let upstream = spawn_http_server().await;
    let ca_dir = proxy_ca();
    let proxy = free_port().await;
    let config = CoreConfig {
        rules: vec![terminate_rule(proxy, upstream, &ca_dir)],
        ..CoreConfig::default()
    };
    let handle = run_with_capture(config, CaptureManager::new())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut tls = connect(proxy, Arc::new(NoVerification), &[]).await.unwrap();
    tls.write_all(format!("GET /plain HTTP/1.1\r\nHost: {HOST}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), tls.read_to_end(&mut response))
        .await
        .expect("no EOF after the response")
        .expect("read error");
    assert!(
        response.ends_with(b"PONG"),
        "{:?}",
        String::from_utf8_lossy(&response)
    );

    // The presented leaf is named after the SNI the client sent.
    let presented = tls.get_ref().1.peer_certificates().unwrap();
    let leaf = x509_parser::parse_x509_certificate(&presented[0])
        .unwrap()
        .1;
    assert!(
        leaf.subject().to_string().contains("CN=archive.local"),
        "unexpected subject: {}",
        leaf.subject()
    );
    let sans = leaf.subject_alternative_name().unwrap().unwrap();
    let dns: Vec<_> = sans
        .value
        .general_names
        .iter()
        .filter_map(|n| match n {
            x509_parser::extensions::GeneralName::DNSName(d) => Some(*d),
            _ => None,
        })
        .collect();
    assert!(dns.contains(&"archive.local"), "{dns:?}");

    handle.stop();
    handle.shutdown().await;
    let _ = std::fs::remove_dir_all(&ca_dir);
}
