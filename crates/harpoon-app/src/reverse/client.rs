use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use bytes::{Buf, Bytes};
use h2::client::SendRequest;
use http::{header::AUTHORIZATION, uri::Authority, HeaderValue, Request, StatusCode};
use serde::Deserialize;
use tokio::net::{TcpStream, UdpSocket};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tokio_rustls::rustls::{crypto::aws_lc_rs, pki_types::ServerName, ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

use super::{
    auth, certs, heartbeat, load, relay, Lease, Protocol, FLOW, HANDSHAKE, MAX_FLOWS, MAX_REQUEST,
    REGISTER,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    server: String,
    token_file: PathBuf,
    ca_file: Option<PathBuf>,
    forwards: Vec<Forward>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Forward {
    protocol: Protocol,
    port: u16,
    target: SocketAddr,
    allow: Option<Vec<String>>,
}

struct Client {
    server: Authority,
    name: ServerName<'static>,
    connector: TlsConnector,
    token: HeaderValue,
    registration: Bytes,
    targets: Vec<(Protocol, SocketAddr)>,
}

pub async fn run(path: &Path) -> Result<()> {
    let cfg: Config = load(path)?;
    let server = cfg.server.parse::<Authority>()?;
    ensure!(
        !server.as_str().contains('@') && server.port_u16().unwrap_or_default() != 0,
        "expected server host:port"
    );
    let name = ServerName::try_from(server.host().trim_matches(['[', ']']).to_owned())?;
    let mut roots = RootCertStore::empty();
    if let Some(path) = cfg.ca_file {
        for cert in certs(&path)? {
            roots.add(cert)?;
        }
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    let mut tls = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let mut ports = HashSet::new();
    let mut leases = Vec::new();
    let mut targets = Vec::new();
    ensure!(!cfg.forwards.is_empty(), "no forwards");
    for forward in cfg.forwards {
        ensure!(
            ports.insert((forward.protocol, forward.port)),
            "duplicate protocol and port"
        );
        ensure!(forward.target.port() != 0, "invalid target port");
        let lease = Lease {
            protocol: forward.protocol,
            port: forward.port,
            allow: forward.allow,
        };
        lease.networks()?;
        targets.push((lease.protocol, forward.target));
        leases.push(lease);
    }
    let registration = serde_json::to_vec(&leases)?;
    ensure!(
        registration.len() <= MAX_REQUEST,
        "too many forwards or allow entries"
    );
    let client = Client {
        server,
        name,
        connector: TlsConnector::from(Arc::new(tls)),
        token: auth(&cfg.token_file)?,
        registration: registration.into(),
        targets,
    };
    loop {
        match client.session().await {
            Ok(status) => bail!("reverse registration rejected: {status}"),
            Err(error) => tracing::warn!(%error, "reverse connection lost, retrying in 3 seconds"),
        }
        sleep(Duration::from_secs(3)).await;
    }
}

impl Client {
    async fn session(&self) -> Result<StatusCode> {
        let (mut requests, mut connection) = timeout(HANDSHAKE, async {
            let socket = TcpStream::connect(self.server.as_str()).await?;
            socket.set_nodelay(true)?;
            let tls = self.connector.connect(self.name.clone(), socket).await?;
            ensure!(
                tls.get_ref().1.alpn_protocol() == Some(b"h2"),
                "expected HTTP/2"
            );
            anyhow::Ok(
                h2::client::Builder::new()
                    .enable_push(false)
                    .initial_connection_window_size(4 << 20)
                    .handshake(tls)
                    .await?,
            )
        })
        .await??;
        let ping = connection
            .ping_pong()
            .context("missing HTTP/2 ping handle")?;
        let req = Request::post(format!("https://{}{REGISTER}", self.server))
            .header(AUTHORIZATION, self.token.clone())
            .header("content-type", "application/json")
            .body(())?;
        let (response, mut body) = requests.send_request(req, false)?;
        body.send_data(self.registration.clone(), true)?;
        let mut driver = JoinSet::new();
        driver.spawn(connection);
        let response = timeout(HANDSHAKE, response).await??;
        let status = response.status();
        if status != StatusCode::OK {
            ensure!(status != StatusCode::CONFLICT, "public port in use");
            return Ok(status);
        }
        tracing::info!(server = %self.server, forwards = self.targets.len(), "reverse ports leased");
        let mut control = relay::Messages::new(response.into_body());
        let mut flows = JoinSet::new();
        let heartbeat = heartbeat(ping);
        tokio::pin!(heartbeat);
        loop {
            tokio::select! {
                result = &mut heartbeat => { result?; bail!("heartbeat ended") }
                msg = control.next() => {
                    let mut msg = msg?;
                    ensure!(msg.len() == 10, "invalid flow notice");
                    let id = msg.get_u64();
                    let index = msg.get_u16() as usize;
                    let (protocol, target) = *self.targets.get(index).context("invalid forward index")?;
                    ensure!(flows.len() < MAX_FLOWS * 2, "too many pending streams");
                    let request = Request::post(format!("https://{}{FLOW}{id}", self.server)).body(())?;
                    let sender = requests.clone();
                    flows.spawn(async move {
                        if let Err(error) = connect(sender, request, protocol, target).await {
                            tracing::debug!(%error, %target, "reverse flow closed");
                        }
                    });
                }
                Some(done) = flows.join_next() => done?,
            }
        }
    }
}

async fn connect(
    sender: SendRequest<Bytes>,
    request: Request<()>,
    protocol: Protocol,
    target: SocketAddr,
) -> Result<()> {
    let stream = timeout(HANDSHAKE, async {
        let (response, send) = sender.ready().await?.send_request(request, false)?;
        let response = response.await?;
        ensure!(response.status() == StatusCode::OK, "flow expired");
        anyhow::Ok(relay::Stream {
            send,
            recv: response.into_body(),
        })
    })
    .await??;
    match protocol {
        Protocol::Tcp => {
            let socket = timeout(HANDSHAKE, TcpStream::connect(target)).await??;
            relay::tcp(socket, stream).await
        }
        Protocol::Udp => {
            let socket = UdpSocket::bind(if target.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            })
            .await?;
            socket.connect(target).await?;
            relay::udp(&socket, target, None, stream).await
        }
    }
}
