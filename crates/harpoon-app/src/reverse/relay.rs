use std::future::poll_fn;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use bytes::{Buf, Bytes, BytesMut};
use h2::{RecvStream, SendStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use tokio::time::{sleep, timeout};

const UDP_IDLE: Duration = Duration::from_secs(60);

pub struct Stream {
    pub send: SendStream<Bytes>,
    pub recv: RecvStream,
}

pub async fn read(recv: &mut RecvStream) -> Result<Option<Bytes>> {
    let chunk = recv.data().await.transpose()?;
    if let Some(data) = &chunk {
        recv.flow_control().release_capacity(data.len())?;
    }
    Ok(chunk)
}

pub async fn write(send: &mut SendStream<Bytes>, mut data: Bytes) -> Result<()> {
    while !data.is_empty() {
        send.reserve_capacity(data.len());
        let n = poll_fn(|cx| send.poll_capacity(cx))
            .await
            .context("stream closed")??;
        send.send_data(data.split_to(n.min(data.len())), false)?;
    }
    Ok(())
}

pub async fn tcp(mut socket: TcpStream, stream: Stream) -> Result<()> {
    let (mut reader, mut writer) = socket.split();
    let Stream { mut send, mut recv } = stream;
    let upload = async {
        let mut buf = vec![0; 16384];
        loop {
            let n = reader.read(&mut buf).await?;
            if n == 0 {
                send.send_data(Bytes::new(), true)?;
                return anyhow::Ok(());
            }
            write(&mut send, Bytes::copy_from_slice(&buf[..n])).await?;
        }
    };
    let download = async {
        while let Some(data) = read(&mut recv).await? {
            writer.write_all(&data).await?;
        }
        writer.shutdown().await?;
        anyhow::Ok(())
    };
    tokio::try_join!(upload, download)?;
    Ok(())
}

pub struct Messages {
    recv: RecvStream,
    buffered: BytesMut,
}

impl Messages {
    pub fn new(recv: RecvStream) -> Self {
        Self {
            recv,
            buffered: BytesMut::new(),
        }
    }

    pub async fn next(&mut self) -> Result<Bytes> {
        loop {
            if self.buffered.len() >= 2 {
                let n = (&self.buffered[..]).get_u16() as usize;
                if self.buffered.len() >= n + 2 {
                    self.buffered.advance(2);
                    return Ok(self.buffered.split_to(n).freeze());
                }
            }
            let chunk = read(&mut self.recv).await?.context("stream ended")?;
            self.buffered.extend_from_slice(&chunk);
        }
    }
}

pub async fn message(send: &mut SendStream<Bytes>, payload: &[u8]) -> Result<()> {
    let mut frame = Vec::with_capacity(payload.len() + 2);
    frame.extend_from_slice(&u16::try_from(payload.len())?.to_be_bytes());
    frame.extend_from_slice(payload);
    write(send, frame.into()).await
}

type Datagram = (Bytes, OwnedSemaphorePermit);
pub type UdpReceiver = mpsc::Receiver<Datagram>;

pub struct UdpQueue {
    sender: mpsc::Sender<Datagram>,
    bytes: Arc<Semaphore>,
}

impl UdpQueue {
    pub fn new() -> (Self, UdpReceiver) {
        let (sender, receiver) = mpsc::channel(128);
        let bytes = Arc::new(Semaphore::new(16 * 65535));
        (Self { sender, bytes }, receiver)
    }

    pub fn push(&self, data: &[u8]) {
        let Ok(slot) = self.sender.try_reserve() else {
            return;
        };
        let Ok(budget) = self.bytes.clone().try_acquire_many_owned(data.len() as u32) else {
            return;
        };
        slot.send((Bytes::copy_from_slice(data), budget));
    }
}

pub async fn udp(
    socket: &UdpSocket,
    peer: SocketAddr,
    mut queue: Option<UdpReceiver>,
    stream: Stream,
) -> Result<()> {
    let mut send = stream.send;
    let mut messages = Messages::new(stream.recv);
    let mut buf = if queue.is_none() {
        vec![0; 65535]
    } else {
        Vec::new()
    };
    loop {
        tokio::select! {
            packet = messages.next() => {
                socket.send_to(&packet?, peer).await?;
            }
            packet = async {
                if let Some(rx) = &mut queue {
                    let (packet, _) = rx.recv().await.context("UDP listener closed")?;
                    anyhow::Ok(packet)
                } else {
                    let n = socket.recv(&mut buf).await?;
                    Ok(Bytes::copy_from_slice(&buf[..n]))
                }
            } => {
                timeout(UDP_IDLE, message(&mut send, &packet?)).await??;
            }
            _ = sleep(UDP_IDLE) => return Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_queue_limits_bytes_and_releases_capacity_on_receive() {
        let (queue, mut rx) = UdpQueue::new();
        for _ in 0..16 {
            queue.push(&[1; 65507]);
        }
        queue.push(&[2; 65507]);
        assert_eq!(rx.len(), 16);
        drop(rx.try_recv().unwrap());
        queue.push(&[3; 65507]);
        assert_eq!(rx.len(), 16);
        for _ in 0..15 {
            assert_eq!(rx.try_recv().unwrap().0[0], 1);
        }
        assert_eq!(rx.try_recv().unwrap().0[0], 3);
    }

    #[test]
    fn empty_datagrams_cannot_bypass_queue_limit() {
        let (queue, rx) = UdpQueue::new();
        for _ in 0..512 {
            queue.push(&[]);
        }
        assert_eq!(rx.len(), 128);
    }
}
