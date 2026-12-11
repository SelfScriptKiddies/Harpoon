//! HTTP/2 proxy executor. Streams of one connection run in parallel under the
//! flow-control windows of both legs, and no stream outlives its response.

use std::future::Future;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use bytes::Bytes;
use futures_util::future::{select, Either};
use futures_util::stream::{FuturesUnordered, StreamExt};
use futures_util::FutureExt;
use h2::server;
use h2::client;
use http::Request;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::{broadcast, mpsc};
use tokio_util::sync::CancellationToken;

use crate::capture::{CaptureManager, PacketDirection};
use crate::engine::filter::{apply_filters, FilterView};
use crate::error::HarpoonError;
use crate::types::event::{Event, EventKind};
use crate::types::filter::{Direction, FilterAction};
use crate::types::stats::RuleStats;

/// HTTP/2 connection preface (24 bytes).
pub const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// How long `peek_is_h2` waits for the client's first bytes before falling
/// back to plain-TCP proxying.
///
/// Why a timeout at all: the peek must not block forever on a client that
/// never speaks — plain TCP server-first protocols (SMTP/FTP/SSH-style, the
/// client connects and waits for the server's greeting) would deadlock before
/// the upstream connect ever happens.
///
/// Why this short (25ms): RFC 9113 requires an h2 client to send the 24-byte
/// preface immediately after connection establishment, so a real h2 client's
/// bytes are already in flight by the time we accept the connection. If
/// nothing arrives within tens of milliseconds, the client is essentially
/// never h2 — and every server-first connection pays this timeout in full as
/// added time-to-first-byte, so a long wait is a latency tax on exactly the
/// traffic that is not h2.
///
/// On misdetection (a genuine h2 client slower than the timeout, or a peek
/// that returns fewer than 24 bytes): the connection is transparently proxied
/// as opaque bytes — it still works, just without h2-aware filtering/capture.
/// Degradation, not breakage, per the stability-first principles of this stack.
pub const H2_PEEK_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(25);

/// Concurrent streams one connection may carry. Bounds the futures a single
/// client can keep alive; h2 would otherwise accept any number.
const MAX_CONCURRENT_STREAMS: u32 = 200;

/// Smallest capture record: a small operator limit must not split a large
/// body into thousands of records.
const MIN_CAPTURE_RECORD: usize = 4096;

/// Accumulates one half of a stream and emits capture records of at most
/// `record_size` bytes, so large bodies reach capture whole.
struct StreamCapture<'a> {
    capture: &'a CaptureManager,
    rule_name: &'a str,
    direction: PacketDirection,
    src: std::net::SocketAddr,
    dst: std::net::SocketAddr,
    filter_name: Option<String>,
    dropped: bool,
    buf: Vec<u8>,
    record_size: usize,
    active: bool,
}

impl<'a> StreamCapture<'a> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        capture: &'a CaptureManager,
        rule_name: &'a str,
        direction: PacketDirection,
        src: std::net::SocketAddr,
        dst: std::net::SocketAddr,
        filter_name: Option<String>,
        dropped: bool,
        header: &[u8],
    ) -> Self {
        let limit = capture.record_limit(rule_name);
        let active = limit.is_some();
        let record_size = limit
            .map(|limit| limit.max(MIN_CAPTURE_RECORD))
            .unwrap_or(MIN_CAPTURE_RECORD);
        let mut buf = Vec::new();
        if active {
            buf.extend_from_slice(header);
        }
        Self {
            capture,
            rule_name,
            direction,
            src,
            dst,
            filter_name,
            dropped,
            buf,
            record_size,
            active,
        }
    }

    fn push(&mut self, data: &[u8]) {
        if !self.active {
            return;
        }
        self.buf.extend_from_slice(data);
        while self.buf.len() >= self.record_size {
            let rest = self.buf.split_off(self.record_size);
            let record = std::mem::replace(&mut self.buf, rest);
            self.emit(&record);
        }
    }

    fn finish(&mut self) {
        if !self.active || self.buf.is_empty() {
            return;
        }
        let record = std::mem::take(&mut self.buf);
        self.emit(&record);
    }

    fn emit(&self, payload: &[u8]) {
        self.capture.record_with_filter(
            self.rule_name,
            self.direction,
            self.src,
            self.dst,
            payload,
            self.filter_name.clone(),
            self.dropped,
        );
    }
}

/// How one half of a stream ended. An abort or a connection drop ends the
/// whole stream at once; the other half is dropped and h2 resets its leg.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HalfOutcome {
    Finished,
    Aborted,
    DropConnection,
}

/// How one stream ends inside the connection future.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamOutcome {
    Done,
    DropConnection,
}

/// Writes `chunk` in pieces no larger than the capacity the peer grants, so
/// nothing is queued beyond its flow-control window. `Err`: the stream is gone.
async fn send_with_window(send: &mut h2::SendStream<Bytes>, mut chunk: Bytes) -> Result<(), ()> {
    while !chunk.is_empty() {
        send.reserve_capacity(chunk.len());
        let granted = match std::future::poll_fn(|cx| send.poll_capacity(cx)).await {
            Some(Ok(size)) if size > 0 => size,
            _ => return Err(()),
        };
        let part = chunk.split_to(granted.min(chunk.len()));
        if send.send_data(part, false).is_err() {
            return Err(());
        }
    }
    Ok(())
}

/// Check if the first bytes look like an HTTP/2 preface.
/// Waits at most [`H2_PEEK_TIMEOUT`] for the client to speak — see that
/// constant's docs for why the timeout exists and why it is short.
pub async fn peek_is_h2(stream: &TcpStream) -> bool {
    let mut buf = [0u8; 24];
    let peek_result = tokio::time::timeout(H2_PEEK_TIMEOUT, stream.peek(&mut buf)).await;

    match peek_result {
        Ok(Ok(n)) if n >= 24 => {
            let is_h2 = &buf[..24] == H2_PREFACE;
            tracing::debug!(peeked = n, is_h2, "HTTP/2 preface check");
            is_h2
        }
        Ok(Ok(n)) => {
            tracing::debug!(peeked = n, "HTTP/2 preface check: insufficient bytes");
            false
        }
        Ok(Err(e)) => {
            tracing::debug!(error = %e, "HTTP/2 preface peek failed");
            false
        }
        Err(_) => {
            tracing::debug!("HTTP/2 preface peek timed out, assuming plain TCP");
            false
        }
    }
}

/// The h2 client refuses a request without scheme and authority: fill them
/// in from the Host header or the target, as an origin server would read it.
fn complete_request_uri(
    head: &mut http::request::Parts,
    target_addr: std::net::SocketAddr,
    scheme: &'static str,
) {
    if head.uri.scheme().is_some() {
        return;
    }
    let authority = head
        .headers
        .get(http::header::HOST)
        .and_then(|h| h.to_str().ok())
        .map(str::to_owned)
        .unwrap_or_else(|| target_addr.to_string());
    let path = head
        .uri
        .path_and_query()
        .map(|pq| pq.to_string())
        .unwrap_or_else(|| "/".to_string());
    if let Ok(uri) = http::Uri::builder()
        .scheme(scheme)
        .authority(authority)
        .path_and_query(path)
        .build()
    {
        head.uri = uri;
    }
}

/// Proxy an HTTP/2 connection: accept from client, connect to upstream.
/// Handles each stream independently, applies filters, records to capture.
#[allow(clippy::too_many_arguments)]
pub async fn http2_proxy(
    client_stream: TcpStream,
    client_addr: std::net::SocketAddr,
    target_addr: std::net::SocketAddr,
    filters: &FilterView,
    stats: &RuleStats,
    event_tx: &broadcast::Sender<Event>,
    export_tx: &Option<mpsc::Sender<Event>>,
    cancel: &CancellationToken,
    rule_name: &str,
    capture: &Arc<CaptureManager>,
) -> Result<(), HarpoonError> {
    let _ = client_stream.set_nodelay(true);
    http2_proxy_with(
        client_stream, client_addr, target_addr,
        filters, stats, event_tx, export_tx, cancel,
        rule_name, capture,
        |addr| async move {
            let upstream = TcpStream::connect(addr).await?;
            let _ = upstream.set_nodelay(true);
            Ok::<_, std::io::Error>(upstream)
        },
        "http",
    )
    .await
}

/// Proxy HTTP/2 over two byte streams. `connect` yields the upstream leg
/// (TCP or the TLS leg of a MITM); `scheme` completes requests without one.
#[allow(clippy::too_many_arguments)]
pub async fn http2_proxy_with<C, U, F, Fut>(
    client_stream: C,
    client_addr: std::net::SocketAddr,
    target_addr: std::net::SocketAddr,
    filters: &FilterView,
    stats: &RuleStats,
    event_tx: &broadcast::Sender<Event>,
    _export_tx: &Option<mpsc::Sender<Event>>,
    cancel: &CancellationToken,
    rule_name: &str,
    capture: &Arc<CaptureManager>,
    connect: F,
    scheme: &'static str,
) -> Result<(), HarpoonError>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: FnOnce(std::net::SocketAddr) -> Fut,
    Fut: Future<Output = Result<U, std::io::Error>>,
{
    tracing::debug!(rule = rule_name, client = %client_addr, "HTTP/2 server handshake starting");
    let h2_server = server::Builder::new()
        .max_concurrent_streams(MAX_CONCURRENT_STREAMS)
        .handshake(client_stream)
        .await
        .map_err(|e| HarpoonError::Config(format!("HTTP/2 server handshake failed: {e}")))?;
    tracing::debug!(rule = rule_name, "HTTP/2 server handshake complete, SETTINGS sent");

    // The h2 server Connection is the only reader of the client socket and
    // its only source of WINDOW_UPDATEs: it must be polled for the whole life.
    let (stream_tx, mut stream_rx) = mpsc::channel::<(
        http::Request<h2::RecvStream>,
        h2::server::SendResponse<Bytes>,
    )>(64);
    let accept_cancel = cancel.child_token();
    let accept_stop = accept_cancel.clone();
    tokio::spawn(async move {
        let mut h2_server = h2_server;
        loop {
            tokio::select! {
                result = h2_server.accept() => {
                    match result {
                        Some(Ok(pair)) => {
                            if stream_tx.send(pair).await.is_err() { break; }
                        }
                        Some(Err(e)) => {
                            tracing::debug!(error = %e, "HTTP/2 accept stream error");
                            break;
                        }
                        None => break,
                    }
                }
                _ = accept_stop.cancelled() => break,
            }
        }
    });

    tracing::debug!(rule = rule_name, target = %target_addr, "connecting to upstream");
    let upstream = match connect(target_addr).await {
        Ok(upstream) => upstream,
        Err(e) => {
            accept_cancel.cancel();
            return Err(HarpoonError::UpstreamConnect { addr: target_addr, source: e });
        }
    };

    tracing::debug!(rule = rule_name, "upstream H2 handshake starting");
    let (h2_client, h2_conn) = match client::handshake(upstream).await {
        Ok(pair) => pair,
        Err(e) => {
            accept_cancel.cancel();
            return Err(HarpoonError::Config(format!("HTTP/2 client handshake failed: {e}")));
        }
    };
    tracing::debug!(rule = rule_name, "upstream H2 handshake complete");

    // The connection loop watches this task: when it finishes, the upstream
    // is gone and the client connection ends.
    let conn_cancel = cancel.child_token();
    let conn_stop = conn_cancel.clone();
    let mut upstream_task = tokio::spawn(async move {
        tokio::select! {
            result = h2_conn => {
                if let Err(e) = result {
                    tracing::debug!(error = %e, "HTTP/2 upstream connection closed");
                }
            }
            _ = conn_stop.cancelled() => {}
        }
    });

    let mut streams: FuturesUnordered<futures_util::future::BoxFuture<'_, StreamOutcome>> =
        FuturesUnordered::new();

    loop {
        tokio::select! {
            pair = stream_rx.recv() => {
                match pair {
                    Some((request, respond)) => {
                        let client = h2_client.clone();
                        streams.push(
                            handle_stream(
                                request,
                                respond,
                                client,
                                client_addr,
                                target_addr,
                                filters,
                                stats,
                                event_tx,
                                rule_name,
                                capture,
                                scheme,
                            )
                            .boxed(),
                        );
                    }
                    None => break,
                }
            }
            Some(outcome) = streams.next(), if !streams.is_empty() => {
                if outcome == StreamOutcome::DropConnection {
                    break;
                }
            }
            _ = &mut upstream_task => break,
            _ = cancel.cancelled() => break,
        }
    }

    accept_cancel.cancel();
    conn_cancel.cancel();
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_stream(
    request: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    client: h2::client::SendRequest<Bytes>,
    client_addr: std::net::SocketAddr,
    target_addr: std::net::SocketAddr,
    filters: &FilterView,
    stats: &RuleStats,
    event_tx: &broadcast::Sender<Event>,
    rule_name: &str,
    capture: &Arc<CaptureManager>,
    scheme: &'static str,
) -> StreamOutcome {
    let (mut head, body) = request.into_parts();

    let method = head.method.to_string();
    let path = head.uri.path_and_query().map(|pq| pq.to_string()).unwrap_or_else(|| "/".into());
    let mut header_text = format!("{method} {path} HTTP/2\r\n");
    for (name, value) in &head.headers {
        if let Ok(v) = value.to_str() {
            header_text.push_str(&format!("{}: {v}\r\n", name.as_str()));
        }
    }
    header_text.push_str("\r\n");
    let header_bytes = header_text.into_bytes();

    // Filters see headers only; body is forwarded untouched.
    let current = filters.current();
    let (action, filter_idx) = apply_filters(&current, &header_bytes, &Direction::ClientToServer);
    if let Some(idx) = filter_idx {
        stats.filter_matches.fetch_add(1, Ordering::Relaxed);
        let kind = if action == FilterAction::Drop || action == FilterAction::DropConnection {
            EventKind::FilterDrop { rule: rule_name.into(), filter_index: idx }
        } else {
            EventKind::FilterMatch { rule: rule_name.into(), filter_index: idx }
        };
        let _ = event_tx.send(Event::new(kind));
    }

    let filter_name = filter_idx.map(|i| format!("filter#{i}"));

    if action == FilterAction::Drop || action == FilterAction::DropConnection {
        stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
        let mut half = StreamCapture::new(
            capture.as_ref(),
            rule_name,
            PacketDirection::ClientToServer,
            client_addr,
            target_addr,
            filter_name,
            true,
            &header_bytes,
        );
        half.finish();
        if action == FilterAction::DropConnection {
            return StreamOutcome::DropConnection;
        }
        let blocked = match http::Response::builder().status(403).body(()) {
            Ok(response) => response,
            Err(e) => {
                tracing::debug!(error = %e, "HTTP/2 build 403");
                return StreamOutcome::Done;
            }
        };
        match respond.send_response(blocked, false) {
            Ok(mut send) => {
                let _ = send.send_data(Bytes::from_static(b"Blocked by filter"), true);
            }
            Err(e) => tracing::debug!(error = %e, "HTTP/2 send 403 error"),
        }
        return StreamOutcome::Done;
    }

    let mut client = match client.ready().await {
        Ok(client) => client,
        Err(e) => {
            tracing::debug!(error = %e, "HTTP/2 upstream not ready");
            return StreamOutcome::Done;
        }
    };

    complete_request_uri(&mut head, target_addr, scheme);
    let upstream_request = Request::from_parts(head, ());
    let (resp_future, upstream_send) = match client.send_request(upstream_request, false) {
        Ok(pair) => pair,
        Err(e) => {
            tracing::debug!(error = %e, "HTTP/2 upstream send error");
            return StreamOutcome::Done;
        }
    };

    let request_half = async move {
        let mut half = StreamCapture::new(
            capture.as_ref(),
            rule_name,
            PacketDirection::ClientToServer,
            client_addr,
            target_addr,
            filter_name,
            false,
            &header_bytes,
        );
        let mut body = body;
        let mut upstream_send = upstream_send;
        let mut body_bytes: u64 = 0;
        loop {
            let chunk = match body.data().await {
                Some(Ok(data)) => data,
                Some(Err(e)) => {
                    tracing::debug!(error = %e, "HTTP/2 request body error");
                    half.finish();
                    stats.bytes_client_to_server.fetch_add(
                        header_bytes.len() as u64 + body_bytes,
                        Ordering::Relaxed,
                    );
                    return HalfOutcome::Aborted;
                }
                None => break,
            };
            let len = chunk.len();
            let _ = body.flow_control().release_capacity(len);
            half.push(&chunk);
            if send_with_window(&mut upstream_send, chunk).await.is_err() {
                tracing::debug!("HTTP/2 upstream refused the request body");
                half.finish();
                stats.bytes_client_to_server.fetch_add(
                    header_bytes.len() as u64 + body_bytes,
                    Ordering::Relaxed,
                );
                return HalfOutcome::Aborted;
            }
            body_bytes += len as u64;
        }
        let trailers = body.trailers().await.unwrap_or(None);
        if let Some(trailers) = trailers {
            let _ = upstream_send.send_trailers(trailers);
        } else {
            let _ = upstream_send.send_data(Bytes::new(), true);
        }
        half.finish();
        stats.bytes_client_to_server.fetch_add(
            header_bytes.len() as u64 + body_bytes,
            Ordering::Relaxed,
        );
        stats.packets_client_to_server.fetch_add(1, Ordering::Relaxed);
        HalfOutcome::Finished
    };

    let response_half = async move {
        let (response, mut upstream_body) = match resp_future.await {
            Ok(resp) => resp.into_parts(),
            Err(e) => {
                tracing::debug!(error = %e, "HTTP/2 upstream response error");
                return HalfOutcome::Aborted;
            }
        };

        let status = response.status;
        let mut resp_header_text = format!("HTTP/2 {}\r\n", status.as_u16());
        for (name, value) in &response.headers {
            if let Ok(v) = value.to_str() {
                resp_header_text.push_str(&format!("{}: {v}\r\n", name.as_str()));
            }
        }
        resp_header_text.push_str("\r\n");
        let resp_header_bytes = resp_header_text.into_bytes();

        let current = filters.current();
        let (resp_action, resp_filter_idx) =
            apply_filters(&current, &resp_header_bytes, &Direction::ServerToClient);
        let resp_filter_name = resp_filter_idx.map(|i| format!("filter#{i}"));
        if let Some(idx) = resp_filter_idx {
            stats.filter_matches.fetch_add(1, Ordering::Relaxed);
            let kind = if resp_action == FilterAction::Drop
                || resp_action == FilterAction::DropConnection
            {
                EventKind::FilterDrop { rule: rule_name.into(), filter_index: idx }
            } else {
                EventKind::FilterMatch { rule: rule_name.into(), filter_index: idx }
            };
            let _ = event_tx.send(Event::new(kind));
        }

        if resp_action == FilterAction::DropConnection {
            stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
            let mut half = StreamCapture::new(
                capture.as_ref(),
                rule_name,
                PacketDirection::ServerToClient,
                target_addr,
                client_addr,
                resp_filter_name,
                true,
                &resp_header_bytes,
            );
            half.finish();
            return HalfOutcome::DropConnection;
        }

        if resp_action == FilterAction::Drop {
            stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
            let mut half = StreamCapture::new(
                capture.as_ref(),
                rule_name,
                PacketDirection::ServerToClient,
                target_addr,
                client_addr,
                resp_filter_name,
                true,
                &resp_header_bytes,
            );
            half.finish();
            let blocked = match http::Response::builder().status(403).body(()) {
                Ok(response) => response,
                Err(e) => {
                    tracing::debug!(error = %e, "HTTP/2 build 403");
                    return HalfOutcome::Finished;
                }
            };
            match respond.send_response(blocked, false) {
                Ok(mut send) => {
                    let _ = send.send_data(Bytes::from_static(b"Blocked by filter"), true);
                }
                Err(e) => tracing::debug!(error = %e, "HTTP/2 send 403 error"),
            }
            return HalfOutcome::Finished;
        }

        let mut builder = http::Response::builder().status(status);
        for (name, value) in &response.headers {
            builder = builder.header(name, value);
        }
        let client_response = match builder.body(()) {
            Ok(response) => response,
            Err(e) => {
                tracing::debug!(error = %e, "HTTP/2 build response error");
                return HalfOutcome::Aborted;
            }
        };

        let mut client_send = match respond.send_response(client_response, false) {
            Ok(send) => send,
            Err(e) => {
                tracing::debug!(error = %e, "HTTP/2 send response headers error");
                return HalfOutcome::Aborted;
            }
        };

        let mut half = StreamCapture::new(
            capture.as_ref(),
            rule_name,
            PacketDirection::ServerToClient,
            target_addr,
            client_addr,
            resp_filter_name,
            false,
            &resp_header_bytes,
        );
        let mut body_bytes: u64 = 0;
        loop {
            let chunk = match upstream_body.data().await {
                Some(Ok(data)) => data,
                Some(Err(e)) => {
                    tracing::debug!(error = %e, "HTTP/2 response body error");
                    half.finish();
                    stats.bytes_server_to_client.fetch_add(
                        resp_header_bytes.len() as u64 + body_bytes,
                        Ordering::Relaxed,
                    );
                    return HalfOutcome::Aborted;
                }
                None => break,
            };
            let len = chunk.len();
            let _ = upstream_body.flow_control().release_capacity(len);
            half.push(&chunk);
            if send_with_window(&mut client_send, chunk).await.is_err() {
                tracing::debug!("HTTP/2 client refused the response body");
                half.finish();
                stats.bytes_server_to_client.fetch_add(
                    resp_header_bytes.len() as u64 + body_bytes,
                    Ordering::Relaxed,
                );
                return HalfOutcome::Aborted;
            }
            body_bytes += len as u64;
        }
        let trailers = upstream_body.trailers().await.unwrap_or(None);
        if let Some(trailers) = trailers {
            let _ = client_send.send_trailers(trailers);
        } else {
            let _ = client_send.send_data(Bytes::new(), true);
        }
        half.finish();
        stats.bytes_server_to_client.fetch_add(
            resp_header_bytes.len() as u64 + body_bytes,
            Ordering::Relaxed,
        );
        stats.packets_server_to_client.fetch_add(1, Ordering::Relaxed);
        HalfOutcome::Finished
    };

    tokio::pin!(request_half);
    tokio::pin!(response_half);
    // A stream never outlives its response: the request half is dropped here
    // even when stalled, which resets both legs of the stream.
    match select(request_half, response_half).await {
        Either::Left((HalfOutcome::DropConnection, _)) => StreamOutcome::DropConnection,
        Either::Left((_, response_half)) => match response_half.await {
            HalfOutcome::DropConnection => StreamOutcome::DropConnection,
            _ => StreamOutcome::Done,
        },
        Either::Right((HalfOutcome::DropConnection, _)) => StreamOutcome::DropConnection,
        Either::Right(_) => StreamOutcome::Done,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    fn addr() -> SocketAddr {
        "127.0.0.1:1".parse().unwrap()
    }

    fn started_capture(limit: usize) -> Arc<CaptureManager> {
        let capture = CaptureManager::new();
        capture.start("rule".into(), 1000, limit, 60).unwrap();
        capture
    }

    fn new_capture<'a>(
        capture: &'a Arc<CaptureManager>,
        header: &[u8],
    ) -> StreamCapture<'a> {
        StreamCapture::new(
            capture,
            "rule",
            PacketDirection::ServerToClient,
            addr(),
            addr(),
            None,
            false,
            header,
        )
    }

    #[test]
    fn inactive_without_a_session() {
        let capture = CaptureManager::new();
        let mut half = new_capture(&capture, b"header");
        half.push(b"body");
        half.finish();
        assert!(capture.get_packets("rule", 0, 100).is_empty());
    }

    #[test]
    fn emits_a_header_only_record_on_finish() {
        let capture = started_capture(65535);
        let header = b"GET / HTTP/2\r\n\r\n";
        let mut half = new_capture(&capture, header);
        half.finish();
        let packets = capture.get_packets("rule", 0, 100);
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].payload.as_ref(), header);
    }

    #[test]
    fn splits_a_body_at_the_record_size() {
        let capture = started_capture(65535);
        let record_size = 65535;
        let body = vec![b'x'; 2 * record_size + 100];
        let mut half = new_capture(&capture, b"");
        half.push(&body);
        assert_eq!(capture.get_packets("rule", 0, 100).len(), 2);
        half.finish();
        let packets = capture.get_packets("rule", 0, 100);
        let lengths: Vec<usize> = packets.iter().map(|p| p.payload_len).collect();
        assert_eq!(lengths, vec![record_size, record_size, 100]);
    }

    #[test]
    fn holds_bytes_back_until_finish() {
        let capture = started_capture(65535);
        let record_size = 65535;
        let mut half = new_capture(&capture, b"");
        half.push(&vec![b'x'; record_size - 1]);
        assert!(capture.get_packets("rule", 0, 100).is_empty());
        half.finish();
        assert_eq!(capture.get_packets("rule", 0, 100).len(), 1);
    }

    #[test]
    fn a_small_limit_still_uses_a_4_kib_record() {
        let capture = started_capture(100);
        let half = new_capture(&capture, b"");
        assert_eq!(half.record_size, 4096);
    }
}
