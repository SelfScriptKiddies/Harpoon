use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, RootCertStore, SignatureScheme};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{broadcast, mpsc};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::capture::{CaptureManager, PacketDirection};
use crate::engine::filter::{apply_filters, FilterView};
use crate::error::HarpoonError;
use crate::tls::cert::{CertAuthority, UpstreamSeen};
use crate::types::event::{Event, EventKind};
use crate::types::filter::{Direction, FilterAction};
use crate::types::rule::TlsMode;
use crate::types::stats::RuleStats;

/// Longest a decrypted connection may stay idle before it is closed.
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Handle a TLS connection based on the configured TLS mode.
/// Returns after the connection is fully proxied or an error occurs.
///
/// `filters` is consulted per chunk (a `Shared` set may be hot-swapped at any
/// time; the set current at evaluation time applies).
#[allow(clippy::too_many_arguments)]
pub async fn handle_tls_connection(
    client_stream: TcpStream,
    client_addr: std::net::SocketAddr,
    target_addr: std::net::SocketAddr,
    tls_mode: &TlsMode,
    ca: &Arc<CertAuthority>,
    trust_upstream: bool,
    filters: &FilterView,
    stats: &RuleStats,
    event_tx: &broadcast::Sender<Event>,
    export_tx: &Option<mpsc::Sender<Event>>,
    cancel: &tokio_util::sync::CancellationToken,
    buffer_size: usize,
    rule_name: &str,
    capture: &Arc<CaptureManager>,
) -> Result<(), HarpoonError> {
    match tls_mode {
        TlsMode::Passthrough => {
            // No TLS processing — just forward raw bytes (handled by normal TCP path)
            unreachable!("passthrough should not reach TLS handler");
        }

        TlsMode::Terminate => {
            // Peek at ClientHello to extract SNI
            let sni = peek_sni(&client_stream).await.unwrap_or_default();
            let server_name = if sni.is_empty() {
                target_addr.ip().to_string()
            } else {
                sni
            };

            let server_config = ca.get_or_create_server_config(&server_name)?;
            let acceptor = TlsAcceptor::from(server_config);

            let tls_client = acceptor
                .accept(client_stream)
                .await
                .map_err(|e| HarpoonError::Config(format!("TLS accept failed: {e}")))?;

            tracing::debug!(rule = rule_name, sni = %server_name, "TLS terminated");
            emit_event(
                event_tx,
                export_tx,
                EventKind::TcpConnectionOpened {
                    rule: rule_name.into(),
                    client: client_addr,
                },
            )
            .await;

            // Connect to upstream in plaintext
            let upstream = tokio::net::TcpStream::connect(target_addr)
                .await
                .map_err(|e| HarpoonError::UpstreamConnect {
                    addr: target_addr,
                    source: e,
                })?;

            proxy_bidirectional(
                tls_client,
                upstream,
                filters,
                stats,
                event_tx,
                export_tx,
                cancel,
                buffer_size,
                rule_name,
                client_addr,
                target_addr,
                capture,
            )
            .await
        }

        TlsMode::Mitm => {
            let sni = peek_sni(&client_stream).await.unwrap_or_default();
            let server_name = if sni.is_empty() {
                target_addr.ip().to_string()
            } else {
                sni
            };

            // Upstream leg first: the client-facing leaf mirrors the upstream
            // certificate, and a dead upstream fails before the client ends.
            let upstream_tcp = tokio::net::TcpStream::connect(target_addr)
                .await
                .map_err(|e| HarpoonError::UpstreamConnect {
                    addr: target_addr,
                    source: e,
                })?;

            let client_config = upstream_client_config(trust_upstream)?;
            let connector = TlsConnector::from(Arc::new(client_config));

            let dns_name = ServerName::try_from(server_name.clone()).map_err(|e| {
                HarpoonError::Config(format!("invalid server name '{server_name}': {e}"))
            })?;

            let tls_upstream = connector
                .connect(dns_name, upstream_tcp)
                .await
                .map_err(|e| HarpoonError::Config(format!("TLS upstream connect failed: {e}")))?;

            let (_, upstream_state) = tls_upstream.get_ref();
            let upstream_leaf = upstream_state
                .peer_certificates()
                .and_then(|certs| certs.first())
                .cloned();
            let alpn = upstream_state.alpn_protocol().map(<[u8]>::to_vec);

            let leaf = ca.get_or_create_mitm_server_config(
                &server_name,
                upstream_leaf.as_ref(),
                alpn.as_deref(),
            )?;
            if !matches!(leaf.seen, UpstreamSeen::Unchanged) {
                tracing::info!(
                    rule = rule_name,
                    server = %server_name,
                    upstream = %target_addr,
                    verification = if trust_upstream {
                        "none: upstream certificate trusted as presented"
                    } else {
                        "webpki roots"
                    },
                    changed = matches!(leaf.seen, UpstreamSeen::Changed),
                    certificate = %leaf.upstream,
                    "TLS MITM upstream certificate"
                );
            }

            let acceptor = TlsAcceptor::from(leaf.config);
            let tls_client = acceptor
                .accept(client_stream)
                .await
                .map_err(|e| HarpoonError::Config(format!("TLS accept failed: {e}")))?;

            tracing::debug!(rule = rule_name, sni = %server_name, "TLS MITM: client side terminated");

            #[cfg(feature = "http2")]
            if alpn.as_deref() == Some(b"h2") {
                tracing::debug!(
                    rule = rule_name,
                    "HTTP/2 over TLS, switching to HTTP/2 executor"
                );
                let upstream = tls_upstream;
                return crate::engine::http2::http2_proxy_with(
                    tls_client,
                    client_addr,
                    target_addr,
                    filters,
                    stats,
                    event_tx,
                    export_tx,
                    cancel,
                    rule_name,
                    capture,
                    move |_| std::future::ready(Ok(upstream)),
                    "https",
                )
                .await;
            }

            proxy_bidirectional(
                tls_client,
                tls_upstream,
                filters,
                stats,
                event_tx,
                export_tx,
                cancel,
                buffer_size,
                rule_name,
                client_addr,
                target_addr,
                capture,
            )
            .await
        }
    }
}

/// Upstream TLS client configuration. `trust_upstream` skips chain and name
/// validation but keeps handshake signature checks; ALPN offers h2 and http/1.1.
fn upstream_client_config(trust_upstream: bool) -> Result<ClientConfig, HarpoonError> {
    let mut client_config = if trust_upstream {
        let verifier = accept_any_verifier()?;
        ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    } else {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth()
    };

    #[cfg(feature = "http2")]
    {
        client_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    }

    Ok(client_config)
}

/// Accepts every upstream certificate. Handshake signatures are still
/// checked, so the server must hold the private key of what it presents.
#[derive(Debug)]
struct AcceptAnyServerCert {
    signatures: Arc<WebPkiServerVerifier>,
}

static ACCEPT_ANY: OnceLock<Result<Arc<AcceptAnyServerCert>, String>> = OnceLock::new();

fn accept_any_verifier() -> Result<Arc<AcceptAnyServerCert>, HarpoonError> {
    ACCEPT_ANY
        .get_or_init(|| {
            AcceptAnyServerCert::new()
                .map(Arc::new)
                .map_err(|e| e.to_string())
        })
        .clone()
        .map_err(HarpoonError::Config)
}

impl AcceptAnyServerCert {
    fn new() -> Result<Self, HarpoonError> {
        // The signature verifier needs a non-empty trust store. Its anchors
        // are never consulted here: chain validation is overridden entirely.
        let key = rcgen::KeyPair::generate()
            .map_err(|e| HarpoonError::Config(format!("generating verifier anchor key: {e}")))?;
        let params = rcgen::CertificateParams::new(vec!["harpoon-signature-check".to_string()])
            .map_err(|e| HarpoonError::Config(format!("creating verifier anchor params: {e}")))?;
        let anchor = params
            .self_signed(&key)
            .map_err(|e| HarpoonError::Config(format!("signing verifier anchor: {e}")))?;
        let mut roots = RootCertStore::empty();
        roots
            .add(anchor.der().clone())
            .map_err(|e| HarpoonError::Config(format!("storing verifier anchor: {e}")))?;
        let signatures = WebPkiServerVerifier::builder(Arc::new(roots))
            .build()
            .map_err(|e| HarpoonError::Config(format!("building signature verifier: {e}")))?;
        Ok(Self { signatures })
    }
}

impl ServerCertVerifier for AcceptAnyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.signatures.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.signatures.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.signatures.supported_verify_schemes()
    }
}

/// Copy one direction, filter per chunk and record every chunk to capture.
#[allow(clippy::too_many_arguments)]
async fn pump<R, W>(
    reader: &mut R,
    writer: &mut W,
    direction: PacketDirection,
    filter_direction: Direction,
    src: SocketAddr,
    dst: SocketAddr,
    filters: &FilterView,
    stats: &RuleStats,
    event_tx: &broadcast::Sender<Event>,
    export_tx: &Option<mpsc::Sender<Event>>,
    cancel: &tokio_util::sync::CancellationToken,
    buffer_size: usize,
    rule_name: &str,
    capture: &CaptureManager,
) -> Result<(), std::io::Error>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    // The peer must learn that this direction ended, on EOF and on error
    // alike: a service that closes after its answer leaves the client waiting.
    let copied = async {
        let mut buf = vec![0u8; buffer_size];
        loop {
            tokio::select! {
                result = tokio::time::timeout(IDLE_TIMEOUT, reader.read(&mut buf)) => {
                    let result = match result {
                        Ok(r) => r,
                        Err(_) => break,
                    };
                    let n = result?;
                    if n == 0 {
                        break;
                    }
                    let data = &buf[..n];

                    // Snapshot the current set per chunk: a hot-swapped
                    // SharedFilterSet applies from this chunk on.
                    let current = filters.current();
                    let (action, filter_idx) = apply_filters(&current, data, &filter_direction);
                    if let Some(idx) = filter_idx {
                        stats.filter_matches.fetch_add(1, Ordering::Relaxed);
                        let kind = if action == FilterAction::Drop
                            || action == FilterAction::DropConnection
                        {
                            EventKind::FilterDrop {
                                rule: rule_name.to_string(),
                                filter_index: idx,
                            }
                        } else {
                            EventKind::FilterMatch {
                                rule: rule_name.to_string(),
                                filter_index: idx,
                            }
                        };
                        emit_event(event_tx, export_tx, kind).await;
                    }
                    let filter_name = filter_idx.map(|i| format!("filter#{i}"));

                    match action {
                        FilterAction::Drop => {
                            stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                            capture.record_with_filter(
                                rule_name, direction, src, dst, data, filter_name, true,
                            );
                            continue;
                        }
                        FilterAction::DropConnection => {
                            stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                            capture.record_with_filter(
                                rule_name, direction, src, dst, data, filter_name, true,
                            );
                            break;
                        }
                        FilterAction::TapOnly => continue,
                        FilterAction::Pass => {}
                    }

                    writer.write_all(data).await?;
                    match direction {
                        PacketDirection::ClientToServer => {
                            stats.bytes_client_to_server.fetch_add(n as u64, Ordering::Relaxed);
                            stats.packets_client_to_server.fetch_add(1, Ordering::Relaxed);
                        }
                        PacketDirection::ServerToClient => {
                            stats.bytes_server_to_client.fetch_add(n as u64, Ordering::Relaxed);
                            stats.packets_server_to_client.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    capture.record_with_filter(
                        rule_name, direction, src, dst, data, filter_name, false,
                    );
                }
                _ = cancel.cancelled() => break,
            }
        }
        Ok(())
    }
    .await;
    let _ = writer.shutdown().await;
    copied
}

async fn proxy_bidirectional<C, U>(
    client: C,
    upstream: U,
    filters: &FilterView,
    stats: &RuleStats,
    event_tx: &broadcast::Sender<Event>,
    export_tx: &Option<mpsc::Sender<Event>>,
    cancel: &tokio_util::sync::CancellationToken,
    buffer_size: usize,
    rule_name: &str,
    client_addr: std::net::SocketAddr,
    target_addr: std::net::SocketAddr,
    capture: &Arc<CaptureManager>,
) -> Result<(), HarpoonError>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut upstream_read, mut upstream_write) = tokio::io::split(upstream);

    let c2s = pump(
        &mut client_read,
        &mut upstream_write,
        PacketDirection::ClientToServer,
        Direction::ClientToServer,
        client_addr,
        target_addr,
        filters,
        stats,
        event_tx,
        export_tx,
        cancel,
        buffer_size,
        rule_name,
        capture,
    );
    let s2c = pump(
        &mut upstream_read,
        &mut client_write,
        PacketDirection::ServerToClient,
        Direction::ServerToClient,
        target_addr,
        client_addr,
        filters,
        stats,
        event_tx,
        export_tx,
        cancel,
        buffer_size,
        rule_name,
        capture,
    );

    let (r1, r2) = tokio::join!(c2s, s2c);
    r1.map_err(HarpoonError::Io)?;
    r2.map_err(HarpoonError::Io)?;
    Ok(())
}

/// Peek at the TLS ClientHello to extract SNI without consuming the stream.
/// Uses tokio's peek() on the TCP stream.
async fn peek_sni(stream: &tokio::net::TcpStream) -> Option<String> {
    let mut buf = [0u8; 1024];
    let n = stream.peek(&mut buf).await.ok()?;
    if n < 5 {
        return None;
    }

    // TLS record: type=0x16 (handshake), version, length
    if buf[0] != 0x16 {
        return None;
    }

    let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let total = 5 + record_len.min(n - 5);
    let handshake = &buf[5..total];

    if handshake.is_empty() || handshake[0] != 0x01 {
        return None; // Not ClientHello
    }

    // Skip handshake header (4 bytes), client version (2), random (32)
    let mut pos = 4 + 2 + 32;
    if pos >= handshake.len() {
        return None;
    }

    // Session ID
    let session_len = handshake[pos] as usize;
    pos += 1 + session_len;
    if pos + 2 > handshake.len() {
        return None;
    }

    // Cipher suites
    let cipher_len = u16::from_be_bytes([handshake[pos], handshake[pos + 1]]) as usize;
    pos += 2 + cipher_len;
    if pos + 1 > handshake.len() {
        return None;
    }

    // Compression methods
    let comp_len = handshake[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > handshake.len() {
        return None;
    }

    // Extensions length
    let ext_len = u16::from_be_bytes([handshake[pos], handshake[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_len).min(handshake.len());

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([handshake[pos], handshake[pos + 1]]);
        let ext_data_len = u16::from_be_bytes([handshake[pos + 2], handshake[pos + 3]]) as usize;
        pos += 4;

        if ext_type == 0x0000 {
            // SNI extension
            if pos + 2 > ext_end {
                return None;
            }
            let _sni_list_len = u16::from_be_bytes([handshake[pos], handshake[pos + 1]]);
            pos += 2;
            if pos + 3 > ext_end {
                return None;
            }
            let _name_type = handshake[pos];
            let name_len = u16::from_be_bytes([handshake[pos + 1], handshake[pos + 2]]) as usize;
            pos += 3;
            if pos + name_len > ext_end {
                return None;
            }
            return std::str::from_utf8(&handshake[pos..pos + name_len])
                .ok()
                .map(|s| s.to_string());
        }

        pos += ext_data_len;
    }

    None
}

async fn emit_event(
    event_tx: &broadcast::Sender<Event>,
    export_tx: &Option<mpsc::Sender<Event>>,
    kind: EventKind,
) {
    let event = Event::new(kind);
    let _ = event_tx.send(event.clone());
    if let Some(tx) = export_tx {
        let _ = tx.try_send(event);
    }
}
