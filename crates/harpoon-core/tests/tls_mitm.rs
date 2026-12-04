#![cfg(feature = "tls")]

use std::net::SocketAddr;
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
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_config(&identity)));
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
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
    addr
}

fn mitm_rule(
    proxy: SocketAddr,
    upstream: SocketAddr,
    ca_dir: &std::path::Path,
    trust: UpstreamTrust,
) -> Rule {
    Rule {
        name: RULE.into(),
        listen: Endpoint::tcp(proxy),
        target: Endpoint::tcp(upstream),
        filters: vec![],
        duplicate: None,
        exporter: None,
        tls: Some(TlsConfig {
            mode: TlsMode::Mitm,
            ca_cert_path: ca_dir.join("ca.pem"),
            ca_key_path: ca_dir.join("ca-key.pem"),
            upstream_trust: trust,
        }),
        udp_source_mode: UdpSourceMode::Proxy,
        http2: false,
        idle_timeout_secs: 30,
    }
}

fn proxy_ca() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("harpoon-mitm-test-{}", std::process::id()));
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

fn client_config(verifier: Arc<dyn ServerCertVerifier>, alpn: Option<&[u8]>) -> ClientConfig {
    let mut config = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = alpn.map(|p| vec![p.to_vec()]).unwrap_or_default();
    config
}

fn clone_identity(identity: &Identity) -> Identity {
    (
        identity.0.clone(),
        identity.1.clone_key(),
        identity.2.clone(),
    )
}

async fn connect(
    proxy: SocketAddr,
    verifier: Arc<dyn ServerCertVerifier>,
    alpn: Option<&[u8]>,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, std::io::Error> {
    let connector = TlsConnector::from(Arc::new(client_config(verifier, alpn)));
    let tcp = TcpStream::connect(proxy).await.unwrap();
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
    let _ = rustls::crypto::ring::default_provider().install_default();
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

    let mut tls = connect(proxy, Arc::new(NoVerification), None)
        .await
        .unwrap();
    tls.write_all(format!("GET /flag?id=7 HTTP/1.1\r\nHost: {HOST}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut response = Vec::new();
    let mut chunk = [0u8; 1024];
    while !response.ends_with(b"PONG") {
        let n = tokio::time::timeout(Duration::from_secs(3), tls.read(&mut chunk))
            .await
            .expect("no HTTPS response through the proxy")
            .expect("read error");
        assert!(
            n > 0,
            "connection closed before the response body: {response:?}"
        );
        response.extend_from_slice(&chunk[..n]);
    }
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
    let error = connect(proxy, pinning, None)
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
    let _ = rustls::crypto::ring::default_provider().install_default();
    let upstream = spawn_https_server(self_signed_identity()).await;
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
    let served = match connect(proxy, Arc::new(NoVerification), None).await {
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
    let _ = rustls::crypto::ring::default_provider().install_default();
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

    let tls = connect(proxy, Arc::new(NoVerification), Some(b"h2"))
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
