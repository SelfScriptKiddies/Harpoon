use std::collections::{hash_map::Entry, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use anyhow::Result;
use harpoon_core::engine::accept::AcceptBackoff;
use ipnet::IpNet;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot, Semaphore};
use tokio::task::JoinSet;
use tokio::time::timeout;

use super::super::{relay, Lease, Protocol, HANDSHAKE};
use super::Open;

enum Socket {
    Tcp(TcpListener),
    Udp(UdpSocket),
}

pub struct Listener {
    socket: Socket,
    allow: Vec<IpNet>,
}

impl Listener {
    pub async fn bind(ip: IpAddr, lease: Lease) -> Result<Self> {
        let allow = lease.networks()?;
        let addr = (ip, lease.port);
        let socket = match lease.protocol {
            Protocol::Tcp => Socket::Tcp(TcpListener::bind(addr).await?),
            Protocol::Udp => Socket::Udp(UdpSocket::bind(addr).await?),
        };
        Ok(Self { socket, allow })
    }

    pub async fn run(
        self,
        index: u16,
        tx: mpsc::Sender<Open>,
        slots: Arc<Semaphore>,
    ) -> Result<()> {
        let allowed = |peer: SocketAddr| {
            self.allow.is_empty()
                || self
                    .allow
                    .iter()
                    .any(|net| net.contains(&peer.ip().to_canonical()))
        };
        let mut tasks = JoinSet::new();
        let mut retry = AcceptBackoff::default();
        let start = |tasks: &mut JoinSet<SocketAddr>, peer, flow| {
            let Ok(slot) = slots.clone().try_acquire_owned() else {
                return false;
            };
            let tx = tx.clone();
            tasks.spawn(async move {
                let _slot = slot;
                if let Err(error) = serve(flow, peer, tx, index).await {
                    tracing::debug!(%peer, %error, "reverse flow closed");
                }
                peer
            });
            true
        };
        match self.socket {
            Socket::Tcp(listener) => loop {
                tokio::select! {
                    Some(result) = tasks.join_next() => { result?; }
                    (socket, peer) = retry.accept(
                        || listener.accept(),
                        |error| tracing::warn!(%error, "public TCP accept failed"),
                    ) => {
                        if allowed(peer) {
                            start(&mut tasks, peer, Flow::Tcp(socket));
                        }
                    }
                }
            },
            Socket::Udp(socket) => {
                let socket = Arc::new(socket);
                let mut buf = vec![0; 65535];
                let mut peers = HashMap::new();
                loop {
                    tokio::select! {
                        Some(result) = tasks.join_next() => { peers.remove(&result?); }
                        incoming = socket.recv_from(&mut buf) => {
                            let (n, peer) = incoming?;
                            if !allowed(peer) { continue; }
                            let out = match peers.entry(peer) {
                                Entry::Occupied(entry) => entry.into_mut(),
                                Entry::Vacant(entry) => {
                                    let (out, queue) = relay::UdpQueue::new();
                                    if !start(&mut tasks, peer, Flow::Udp(socket.clone(), queue)) {
                                        continue;
                                    }
                                    entry.insert(out)
                                }
                            };
                            out.push(&buf[..n]);
                        }
                    }
                }
            }
        }
    }
}

enum Flow {
    Tcp(TcpStream),
    Udp(Arc<UdpSocket>, relay::UdpReceiver),
}

async fn serve(flow: Flow, peer: SocketAddr, tx: mpsc::Sender<Open>, index: u16) -> Result<()> {
    let (reply, stream) = oneshot::channel();
    tx.try_send((index, reply))?;
    let stream = timeout(HANDSHAKE, stream).await??;
    match flow {
        Flow::Tcp(socket) => relay::tcp(socket, stream).await,
        Flow::Udp(socket, queue) => relay::udp(&socket, peer, Some(queue), stream).await,
    }
}
