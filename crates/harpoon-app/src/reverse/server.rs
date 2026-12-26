mod listener;

use std::collections::HashMap;
use std::future::poll_fn;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use bytes::{BufMut, Bytes};
use h2::{server::SendResponse, RecvStream};
use harpoon_core::engine::accept::AcceptBackoff;
use http::{header::AUTHORIZATION, HeaderValue, Method, Request, Response, StatusCode};
use serde::Deserialize;
use subtle::ConstantTimeEq;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, Semaphore};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::rustls::{
    crypto::aws_lc_rs,
    pki_types::{pem::PemObject, PrivateKeyDer},
    ServerConfig,
};
use tokio_rustls::TlsAcceptor;

use super::{
    auth, certs, heartbeat, load, relay, Lease, FLOW, HANDSHAKE, MAX_FLOWS, MAX_REQUEST, REGISTER,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    listen: SocketAddr,
    bind_ip: IpAddr,
    pool_start: u16,
    pool_end: u16,
    cert_file: PathBuf,
    key_file: PathBuf,
    token_file: PathBuf,
}

struct Server {
    cfg: Config,
    tls: TlsAcceptor,
    token: HeaderValue,
}

pub async fn run(path: &Path) -> Result<()> {
    let cfg: Config = load(path)?;
    ensure!(
        cfg.pool_start > 0 && cfg.pool_start <= cfg.pool_end,
        "invalid port pool"
    );
    let mut tls = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(
            certs(&cfg.cert_file)?,
            PrivateKeyDer::from_pem_file(&cfg.key_file)?,
        )?;
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let token = auth(&cfg.token_file)?;
    let listener = TcpListener::bind(cfg.listen).await?;
    tracing::info!(address = %listener.local_addr()?, "reverse server listening");
    let server = Arc::new(Server {
        token,
        tls: TlsAcceptor::from(Arc::new(tls)),
        cfg,
    });
    let slots = Arc::new(Semaphore::new(128));
    let mut retry = AcceptBackoff::default();
    loop {
        let permit = slots.clone().acquire_owned().await?;
        let (socket, peer) = retry
            .accept(
                || listener.accept(),
                |error| tracing::warn!(%error, "reverse server accept failed"),
            )
            .await;
        let server = server.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(error) = server.handle(socket).await {
                tracing::debug!(%peer, %error, "reverse session closed");
            }
        });
    }
}

type Incoming = (Request<RecvStream>, SendResponse<Bytes>);
type Open = (u16, oneshot::Sender<relay::Stream>);

impl Server {
    async fn handle(&self, socket: TcpStream) -> Result<()> {
        socket.set_nodelay(true)?;
        let mut connection = timeout(HANDSHAKE, async {
            let tls = self.tls.accept(socket).await?;
            ensure!(
                tls.get_ref().1.alpn_protocol() == Some(b"h2"),
                "expected HTTP/2"
            );
            anyhow::Ok(
                h2::server::Builder::new()
                    .max_concurrent_streams(MAX_FLOWS as u32 + 1)
                    .initial_connection_window_size(4 << 20)
                    .handshake(tls)
                    .await?,
            )
        })
        .await??;
        let ping = connection
            .ping_pong()
            .context("missing HTTP/2 ping handle")?;
        let (tx, mut requests) = mpsc::channel(MAX_FLOWS);
        let result = tokio::select! {
            result = async {
                while let Some(request) = connection.accept().await {
                    ensure!(tx.try_send(request?).is_ok(), "request queue full");
                }
                Ok(())
            } => return result,
            result = heartbeat(ping) => return result,
            result = self.session(&mut requests) => result,
        };
        connection.graceful_shutdown();
        let _ = timeout(
            Duration::from_secs(1),
            poll_fn(|cx| connection.poll_closed(cx)),
        )
        .await;
        result
    }

    async fn session(&self, requests: &mut mpsc::Receiver<Incoming>) -> Result<()> {
        let (mut control, listeners) = timeout(HANDSHAKE, self.register(requests)).await??;
        let (tx, mut opens) = mpsc::channel::<Open>(MAX_FLOWS);
        let slots = Arc::new(Semaphore::new(MAX_FLOWS));
        let mut tasks = JoinSet::new();
        for (index, listener) in listeners.into_iter().enumerate() {
            tasks.spawn(listener.run(index as u16, tx.clone(), slots.clone()));
        }
        let mut id = 0u64;
        let mut pending = HashMap::new();
        loop {
            tokio::select! {
                _ = poll_fn(|cx| control.poll_reset(cx)) => bail!("control stream closed"),
                Some(task) = tasks.join_next() => {
                    task??;
                    bail!("listener stopped");
                }
                Some((index, reply)) = opens.recv() => {
                    id += 1;
                    let mut notice = Vec::with_capacity(10);
                    notice.put_u64(id);
                    notice.put_u16(index);
                    pending.insert(id, reply);
                    pending.retain(|_, reply| !reply.is_closed());
                    timeout(HANDSHAKE, relay::message(&mut control, &notice)).await??;
                }
                Some((req, mut respond)) = requests.recv() => {
                    let reply = req.uri().path().strip_prefix(FLOW)
                        .and_then(|s| s.parse::<u64>().ok())
                        .filter(|_| req.method() == Method::POST)
                        .and_then(|id| pending.remove(&id));
                    if let Some(reply) = reply {
                        if let Ok(send) = respond.send_response(Response::new(()), false) {
                            let _ = reply.send(relay::Stream { send, recv: req.into_body() });
                        }
                    } else {
                        reject(respond, StatusCode::NOT_FOUND)?;
                    }
                }
            }
        }
    }

    async fn register(
        &self,
        requests: &mut mpsc::Receiver<Incoming>,
    ) -> Result<(h2::SendStream<Bytes>, Vec<listener::Listener>)> {
        let (req, mut respond) = requests.recv().await.context("missing registration")?;
        if req.method() != Method::POST
            || req.uri().path() != REGISTER
            || !req
                .headers()
                .get(AUTHORIZATION)
                .is_some_and(|v| bool::from(v.as_bytes().ct_eq(self.token.as_bytes())))
        {
            reject(respond, StatusCode::UNAUTHORIZED)?;
            bail!("unauthorized");
        }
        let mut body = req.into_body();
        let mut payload = Vec::new();
        while let Some(data) = relay::read(&mut body).await? {
            ensure!(
                payload.len() + data.len() <= MAX_REQUEST,
                "registration too large"
            );
            payload.extend_from_slice(&data);
        }
        let leases: Vec<Lease> = serde_json::from_slice(&payload)?;
        if leases.is_empty()
            || leases
                .iter()
                .any(|lease| !(self.cfg.pool_start..=self.cfg.pool_end).contains(&lease.port))
        {
            reject(respond, StatusCode::FORBIDDEN)?;
            bail!("outside port pool");
        }
        let mut listeners = Vec::new();
        for lease in leases {
            match listener::Listener::bind(self.cfg.bind_ip, lease).await {
                Ok(listener) => listeners.push(listener),
                Err(error) => {
                    reject(respond, StatusCode::CONFLICT)?;
                    return Err(error);
                }
            }
        }
        tracing::info!(forwards = listeners.len(), "reverse ports leased");
        Ok((respond.send_response(Response::new(()), false)?, listeners))
    }
}

fn reject(mut respond: SendResponse<Bytes>, status: StatusCode) -> Result<()> {
    respond.send_response(Response::builder().status(status).body(())?, true)?;
    Ok(())
}
