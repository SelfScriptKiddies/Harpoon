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
            let client_hello = peek_client_hello(&client_stream).await.unwrap_or_default();
            let server_name = client_hello
                .server_name
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| target_addr.ip().to_string());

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
            let client_hello = peek_client_hello(&client_stream).await.unwrap_or_default();
            let server_name = client_hello
                .server_name
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| target_addr.ip().to_string());

            let dns_name = ServerName::try_from(server_name.clone()).map_err(|e| {
                HarpoonError::Config(format!("invalid server name '{server_name}': {e}"))
            })?;

            // An alert ends the connection, so every attempt reconnects.
            let offer = upstream_alpn(client_hello.alpn.as_deref());
            let attempts = offer.attempts();
            let mut connected = None;
            for (index, protocols) in attempts.iter().enumerate() {
                let upstream_tcp =
                    tokio::net::TcpStream::connect(target_addr)
                        .await
                        .map_err(|e| HarpoonError::UpstreamConnect {
                            addr: target_addr,
                            source: e,
                        })?;

                let client_config = upstream_client_config(trust_upstream, protocols)?;
                let connector = TlsConnector::from(Arc::new(client_config));

                match connector.connect(dns_name.clone(), upstream_tcp).await {
                    Ok(tls) => {
                        connected = Some(tls);
                        break;
                    }
                    Err(e) => {
                        let retry = is_no_application_protocol(&e) && index + 1 < attempts.len();
                        if !retry {
                            return Err(HarpoonError::Config(format!(
                                "TLS upstream connect failed: {e}"
                            )));
                        }
                    }
                }
            }
            let tls_upstream = connected.ok_or_else(|| {
                HarpoonError::Config("no upstream ALPN attempt succeeded".to_string())
            })?;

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
/// validation but keeps handshake signature checks.
fn upstream_client_config(
    trust_upstream: bool,
    alpn: &[&[u8]],
) -> Result<ClientConfig, HarpoonError> {
    let client_config = if trust_upstream {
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
    let client_config = {
        let mut with_alpn = client_config;
        with_alpn.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        with_alpn
    };

    #[cfg(not(feature = "http2"))]
    let _ = alpn;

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

#[allow(clippy::too_many_arguments)]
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

/// SNI and ALPN of a peeked ClientHello.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct ClientHello {
    pub server_name: Option<String>,
    /// None when the list could not be read (not parseable or cut off).
    pub alpn: Option<Vec<Vec<u8>>>,
}

/// Upstream protocols to offer, chosen from what the client asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AlpnOffer {
    None,
    Http1,
    Http1ThenH2,
    H2,
}

const HTTP1: &[u8] = b"http/1.1";
const H2: &[u8] = b"h2";
const EMPTY: &[&[u8]] = &[];
const HTTP1_ONLY: &[&[u8]] = &[HTTP1];
const H2_ONLY: &[&[u8]] = &[H2];
const HTTP1_THEN_H2: &[&[&[u8]]] = &[HTTP1_ONLY, H2_ONLY];
const EMPTY_ONLY: &[&[&[u8]]] = &[EMPTY];

impl AlpnOffer {
    /// Protocol lists to try in order; an alert ends an attempt's connection.
    fn attempts(self) -> &'static [&'static [&'static [u8]]] {
        match self {
            AlpnOffer::None => EMPTY_ONLY,
            AlpnOffer::Http1 => &[HTTP1_ONLY],
            AlpnOffer::Http1ThenH2 => HTTP1_THEN_H2,
            AlpnOffer::H2 => &[H2_ONLY],
        }
    }
}

fn upstream_alpn(client_alpn: Option<&[Vec<u8>]>) -> AlpnOffer {
    let Some(protocols) = client_alpn else {
        return AlpnOffer::Http1;
    };
    let http1 = protocols.iter().any(|p| p.as_slice() == HTTP1);
    let h2 = protocols.iter().any(|p| p.as_slice() == H2);
    match (http1, h2) {
        (true, true) => AlpnOffer::Http1ThenH2,
        (true, false) => AlpnOffer::Http1,
        (false, true) => AlpnOffer::H2,
        (false, false) => AlpnOffer::None,
    }
}

fn is_no_application_protocol(error: &std::io::Error) -> bool {
    matches!(
        error
            .get_ref()
            .and_then(|e| e.downcast_ref::<rustls::Error>()),
        Some(rustls::Error::AlertReceived(
            rustls::AlertDescription::NoApplicationProtocol
        ))
    )
}

/// Largest ClientHello the peek reads: current browsers send 1700 to 1900
/// bytes and put ALPN near the end.
const CLIENT_HELLO_MAX: usize = 8192;

/// How long to wait for the rest of the record after the first bytes.
const CLIENT_HELLO_WAIT: Duration = Duration::from_millis(1000);

/// Peek at the TLS ClientHello without consuming the stream.
async fn peek_client_hello(stream: &tokio::net::TcpStream) -> Option<ClientHello> {
    let mut buf = [0u8; CLIENT_HELLO_MAX];
    fill_client_hello(&mut buf, &mut SocketPeek { stream }).await
}

/// A peek operation: report what the peer has buffered, consuming nothing.
trait Peek {
    fn peek(&mut self, buf: &mut [u8])
        -> impl std::future::Future<Output = std::io::Result<usize>>;
}

struct SocketPeek<'a> {
    stream: &'a tokio::net::TcpStream,
}

impl Peek for SocketPeek<'_> {
    fn peek(
        &mut self,
        buf: &mut [u8],
    ) -> impl std::future::Future<Output = std::io::Result<usize>> {
        self.stream.peek(buf)
    }
}

/// Fill `buf` with the ClientHello the peer has buffered so far, waiting up
/// to CLIENT_HELLO_WAIT for the bytes the record header announces. Cut off
/// means `alpn: None`.
async fn fill_client_hello(buf: &mut [u8], peek: &mut impl Peek) -> Option<ClientHello> {
    let started = tokio::time::Instant::now();
    // The five header bytes must be whole before anything parses.
    let mut n = 0;
    while n < 5 {
        n = peek.peek(&mut buf[..5]).await.ok()?;
        if n >= 5 {
            break;
        }
        if started.elapsed() >= CLIENT_HELLO_WAIT {
            return parse_client_hello(&buf[..n]);
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let wanted = (5 + record_len).min(buf.len());
    loop {
        let n = peek.peek(&mut buf[..wanted]).await.ok()?;
        if n >= wanted || started.elapsed() >= CLIENT_HELLO_WAIT {
            return parse_client_hello(&buf[..n]);
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Parse a TLS record that starts with a ClientHello. A cut-off hello yields
/// what was read so far with `alpn: None`.
fn parse_client_hello(record: &[u8]) -> Option<ClientHello> {
    if record.len() < 5 || record[0] != 0x16 {
        return None;
    }

    let record_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    let end = (5 + record_len).min(record.len());
    let hs = &record[5..end];
    if hs.len() < 4 || hs[0] != 0x01 {
        return None;
    }

    let mut out = ClientHello::default();
    // Handshake header (4), client version (2), random (32)
    let mut pos = 4 + 2 + 32;
    let Some(session_len) = hs.get(pos).map(|b| *b as usize) else {
        return Some(out);
    };
    pos += 1 + session_len;
    let Some(cipher_len) = read_u16(hs, pos) else {
        return Some(out);
    };
    pos += 2 + cipher_len as usize;
    let Some(&comp_len) = hs.get(pos) else {
        return Some(out);
    };
    pos += 1 + comp_len as usize;
    let Some(ext_len) = read_u16(hs, pos) else {
        return Some(out);
    };
    pos += 2;
    let ext_end = (pos + ext_len as usize).min(hs.len());
    let truncated = pos + ext_len as usize > hs.len();

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let data_len = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
        pos += 4;
        let data_end = pos + data_len;
        if data_end > ext_end {
            if ext_type == 0x0000 {
                out.server_name = parse_sni(&hs[pos..ext_end]);
            }
            return Some(out);
        }

        match ext_type {
            0x0000 => out.server_name = parse_sni(&hs[pos..data_end]),
            0x0010 => out.alpn = parse_alpn(&hs[pos..data_end]),
            _ => {}
        }
        pos = data_end;
    }

    if out.alpn.is_none() && !truncated {
        out.alpn = Some(Vec::new());
    }
    Some(out)
}

fn read_u16(bytes: &[u8], pos: usize) -> Option<u16> {
    let slice = bytes.get(pos..pos + 2)?;
    Some(u16::from_be_bytes([slice[0], slice[1]]))
}

fn parse_sni(data: &[u8]) -> Option<String> {
    let name_len = read_u16(data, 3)? as usize;
    let name = data.get(5..5 + name_len)?;
    std::str::from_utf8(name).ok().map(|s| s.to_string())
}

fn parse_alpn(data: &[u8]) -> Option<Vec<Vec<u8>>> {
    let list_len = read_u16(data, 0)? as usize;
    let list = data.get(2..2 + list_len)?;
    let mut protocols = Vec::new();
    let mut pos = 0;
    while pos < list.len() {
        let len = *list.get(pos)? as usize;
        pos += 1;
        let protocol = list.get(pos..pos + len)?;
        protocols.push(protocol.to_vec());
        pos += len;
    }
    Some(protocols)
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A scripted peek: after every call the buffer has grown to the next
    /// length, then it stalls. Each read costs `tick` of virtual time so the
    /// budget shows under paused time.
    struct ScriptedPeek {
        hello: Vec<u8>,
        lengths: Vec<usize>,
        buffered: usize,
        next: usize,
        tick: Duration,
    }

    impl Peek for ScriptedPeek {
        async fn peek(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            tokio::time::sleep(self.tick).await;
            if let Some(&len) = self.lengths.get(self.next) {
                self.buffered = len;
                self.next += 1;
            }
            let n = self.buffered.min(buf.len());
            buf[..n].copy_from_slice(&self.hello[..n]);
            Ok(n)
        }
    }

    fn script(hello: &[u8], lengths: Vec<usize>) -> ScriptedPeek {
        ScriptedPeek {
            hello: hello.to_vec(),
            lengths,
            buffered: 0,
            next: 0,
            tick: Duration::from_millis(5),
        }
    }

    /// Build one TLS record holding a ClientHello. Extensions before ALPN are
    /// fixed; padding goes in before ALPN so it can stay the last extension.
    fn client_hello(sni: Option<&str>, alpn: Option<&[&[u8]]>, padding: usize) -> Vec<u8> {
        let mut ext = Vec::new();

        if let Some(name) = sni {
            let name = name.as_bytes();
            let mut data = Vec::new();
            data.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
            data.push(0);
            data.extend_from_slice(&(name.len() as u16).to_be_bytes());
            data.extend_from_slice(name);
            ext.extend_from_slice(&0u16.to_be_bytes());
            ext.extend_from_slice(&(data.len() as u16).to_be_bytes());
            ext.extend_from_slice(&data);
        }

        if padding > 0 {
            ext.extend_from_slice(&0x0015u16.to_be_bytes());
            ext.extend_from_slice(&(padding as u16).to_be_bytes());
            ext.extend(std::iter::repeat_n(0u8, padding));
        }

        if let Some(protocols) = alpn {
            let mut list = Vec::new();
            for protocol in protocols {
                list.push(protocol.len() as u8);
                list.extend_from_slice(protocol);
            }
            let mut data = Vec::new();
            data.extend_from_slice(&(list.len() as u16).to_be_bytes());
            data.extend_from_slice(&list);
            ext.extend_from_slice(&0x0010u16.to_be_bytes());
            ext.extend_from_slice(&(data.len() as u16).to_be_bytes());
            ext.extend_from_slice(&data);
        }

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0u8; 32]);
        body.push(0);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&0x1301u16.to_be_bytes());
        body.push(1);
        body.push(0);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);

        let mut handshake = Vec::new();
        handshake.push(0x01);
        handshake.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        handshake.extend_from_slice(&body);

        let mut record = Vec::new();
        record.push(0x16);
        record.extend_from_slice(&[0x03, 0x01]);
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn parses_sni_and_alpn() {
        let record = client_hello(Some("archive.local"), Some(&[b"h2", b"http/1.1"]), 0);
        assert_eq!(
            parse_client_hello(&record),
            Some(ClientHello {
                server_name: Some("archive.local".to_string()),
                alpn: Some(vec![b"h2".to_vec(), b"http/1.1".to_vec()]),
            })
        );
    }

    #[test]
    fn parses_alpn_past_1024_bytes() {
        let record = client_hello(Some("archive.local"), Some(&[b"h2"]), 1100);
        assert!(record.len() > 1024);
        assert_eq!(
            parse_client_hello(&record).and_then(|h| h.alpn),
            Some(vec![b"h2".to_vec()])
        );
    }

    #[test]
    fn missing_alpn_extension_is_an_empty_list() {
        let record = client_hello(Some("archive.local"), None, 0);
        assert_eq!(
            parse_client_hello(&record),
            Some(ClientHello {
                server_name: Some("archive.local".to_string()),
                alpn: Some(Vec::new()),
            })
        );
    }

    #[test]
    fn truncated_alpn_keeps_sni() {
        let record = client_hello(Some("archive.local"), Some(&[b"h2", b"http/1.1"]), 0);
        let cut = &record[..record.len() - 1];
        assert_eq!(
            parse_client_hello(cut),
            Some(ClientHello {
                server_name: Some("archive.local".to_string()),
                alpn: None,
            })
        );
    }

    #[test]
    fn every_truncation_is_safe() {
        let record = client_hello(Some("archive.local"), Some(&[b"h2", b"http/1.1"]), 0);
        for len in 0..record.len() {
            let _ = parse_client_hello(&record[..len]);
        }
    }

    #[test]
    fn upstream_alpn_follows_the_client() {
        assert_eq!(upstream_alpn(None), AlpnOffer::Http1);
        assert_eq!(upstream_alpn(Some(&[])), AlpnOffer::None);
        assert_eq!(
            upstream_alpn(Some(&[b"http/1.1".to_vec()])),
            AlpnOffer::Http1
        );
        assert_eq!(upstream_alpn(Some(&[b"h2".to_vec()])), AlpnOffer::H2);
        assert_eq!(
            upstream_alpn(Some(&[b"h2".to_vec(), b"http/1.1".to_vec()])),
            AlpnOffer::Http1ThenH2
        );
        assert_eq!(upstream_alpn(Some(&[b"spdy/3".to_vec()])), AlpnOffer::None);
    }

    #[test]
    fn offers_http1_before_h2_only_when_the_client_has_both() {
        assert_eq!(AlpnOffer::Http1ThenH2.attempts().len(), 2);
        assert_eq!(AlpnOffer::Http1ThenH2.attempts()[0], &[HTTP1]);
        assert_eq!(AlpnOffer::Http1ThenH2.attempts()[1], &[H2]);
        assert_eq!(AlpnOffer::Http1.attempts(), &[HTTP1_ONLY]);
        assert_eq!(AlpnOffer::H2.attempts(), &[H2_ONLY]);
        assert_eq!(AlpnOffer::None.attempts(), &[EMPTY]);
    }

    #[tokio::test]
    async fn a_three_byte_first_piece_does_not_lose_the_hello() {
        tokio::time::pause();
        let hello = client_hello(Some("archive.local"), Some(&[b"h2", b"http/1.1"]), 0);
        let mut peek = script(&hello, vec![3, hello.len()]);
        let mut buf = [0u8; CLIENT_HELLO_MAX];
        let parsed = fill_client_hello(&mut buf, &mut peek).await;
        assert_eq!(
            parsed,
            Some(ClientHello {
                server_name: Some("archive.local".to_string()),
                alpn: Some(vec![b"h2".to_vec(), b"http/1.1".to_vec()]),
            })
        );
    }

    #[tokio::test]
    async fn a_hello_that_never_completes_returns_within_the_budget() {
        tokio::time::pause();
        let hello = client_hello(Some("archive.local"), Some(&[b"h2", b"http/1.1"]), 0);
        let mut peek = script(&hello, vec![3, hello.len() - 1]);
        let mut buf = [0u8; CLIENT_HELLO_MAX];
        let started = tokio::time::Instant::now();
        let parsed = fill_client_hello(&mut buf, &mut peek).await;
        assert_eq!(
            parsed,
            Some(ClientHello {
                server_name: Some("archive.local".to_string()),
                alpn: None,
            })
        );
        assert!(started.elapsed() >= CLIENT_HELLO_WAIT);
        assert!(
            started.elapsed() < CLIENT_HELLO_WAIT * 2,
            "the wait ran past the budget: {:?}",
            started.elapsed()
        );
    }
}
