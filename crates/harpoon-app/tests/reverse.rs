#![cfg(feature = "reverse")]

use std::fs;
use std::net::SocketAddr;
use std::process::Stdio;
use std::time::Duration;

use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::process::{Child, Command};
use tokio::time::{sleep, timeout};

const LOCAL: &str = "127.0.0.1:0";

struct Setup {
    dir: TempDir,
    server: Child,
    public: SocketAddr,
    control: SocketAddr,
}

fn spawn(dir: &TempDir, role: &str) -> Child {
    Command::new(env!("CARGO_BIN_EXE_harpoon"))
        .current_dir(dir)
        .args([role, "-c", role])
        .env("TOKIO_WORKER_THREADS", "2")
        .env("RUST_LOG", "info")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap()
}

async fn wait_for_port(addr: SocketAddr, child: &mut Child) -> TcpStream {
    timeout(Duration::from_secs(5), async {
        loop {
            assert_eq!(child.try_wait().unwrap(), None);
            if let Ok(stream) = TcpStream::connect(addr).await {
                return stream;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap()
}

impl Setup {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let write = |name, data| fs::write(dir.path().join(name), data).unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        write("cert", cert.cert.pem());
        write("key", cert.key_pair.serialize_pem());
        write("token", "a".repeat(64));
        write("wrong", "b".repeat(64));
        let control = TcpListener::bind(LOCAL).await.unwrap();
        let addr = control.local_addr().unwrap();
        let public = loop {
            let socket = TcpListener::bind("127.0.0.2:0").await.unwrap();
            let addr = socket.local_addr().unwrap();
            if UdpSocket::bind(addr).await.is_ok() {
                break addr;
            }
        };
        let port = public.port();
        write(
            "reverse-server",
            format!(
                r#"
listen = "{addr}"
bind_ip = "127.0.0.2"
pool_start = {port}
pool_end = {port}
cert_file = "cert"
key_file = "key"
token_file = "token"
"#
            ),
        );
        drop(control);
        let mut server = spawn(&dir, "reverse-server");
        wait_for_port(addr, &mut server).await;
        Self {
            dir,
            server,
            public,
            control: addr,
        }
    }

    fn client(&self, token: &str, rules: &str) -> Child {
        let base = format!("server = \"{}\"\nca_file = \"cert\"\n", self.control);
        fs::write(
            self.dir.path().join("reverse-client"),
            format!("{base}token_file = \"{token}\"\n{rules}"),
        )
        .unwrap();
        spawn(&self.dir, "reverse-client")
    }
}

#[tokio::test]
async fn multiplex_tcp_half_close_and_distinct_udp_peers_then_release() {
    timeout(Duration::from_secs(12), async {
        let mut setup = Setup::new().await;
        let tcp = TcpListener::bind(LOCAL).await.unwrap();
        let udp = UdpSocket::bind(LOCAL).await.unwrap();
        let port = setup.public.port();
        let rules = format!(
            r#"
[[forwards]]
protocol = "tcp"
port = {port}
target = "{}"
allow = ["127.0.0.0/8"]
[[forwards]]
protocol = "udp"
port = {port}
target = "{}"
allow = ["127.0.0.1"]
"#,
            tcp.local_addr().unwrap(),
            udp.local_addr().unwrap()
        );
        let mut client = setup.client("token", &rules);
        let mut external = wait_for_port(setup.public, &mut client).await;
        let (mut local, _) = tcp.accept().await.unwrap();
        let a = UdpSocket::bind(LOCAL).await.unwrap();
        let b = UdpSocket::bind(LOCAL).await.unwrap();
        let mut data = vec![0; 65535];
        a.send_to(b"", setup.public).await.unwrap();
        let (n, first) = udp.recv_from(&mut data).await.unwrap();
        assert_eq!(n, 0);
        let large = vec![42; 60000];
        b.send_to(&large, setup.public).await.unwrap();
        let (n, second) = udp.recv_from(&mut data).await.unwrap();
        assert_eq!(&data[..n], large);
        assert_ne!(first, second);
        udp.send_to(b"B", second).await.unwrap();
        udp.send_to(b"A", first).await.unwrap();
        for (socket, byte) in [(a, b'A'), (b, b'B')] {
            assert_eq!(socket.recv(&mut data).await.unwrap(), 1);
            assert_eq!(data[0], byte);
        }
        let payload = vec![7; 512 * 1024];
        let mut received = Vec::new();
        tokio::try_join!(
            async {
                external.write_all(&payload).await?;
                external.shutdown().await
            },
            local.read_to_end(&mut received)
        )
        .unwrap();
        assert_eq!(received, payload);
        local.write_all(b"reply").await.unwrap();
        local.shutdown().await.unwrap();
        let mut reply = Vec::new();
        external.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"reply");
        client.kill().await.unwrap();
        loop {
            if let (Ok(_), Ok(_)) = (
                TcpListener::bind(setup.public).await,
                UdpSocket::bind(setup.public).await,
            ) {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
        setup.server.kill().await.unwrap();
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn denies_unauthorized_and_out_of_pool_requests_and_filters_peers() {
    let mut setup = Setup::new().await;
    let target = TcpListener::bind(LOCAL).await.unwrap();
    let port = setup.public.port();
    let rules = |p| {
        format!(
            r#"
[[forwards]]
protocol = "tcp"
port = {p}
target = "{}"
allow = ["192.0.2.0/24"]
"#,
            target.local_addr().unwrap()
        )
    };
    for (token, p, status) in [("wrong", port, "401"), ("token", port - 1, "403")] {
        let rejected = setup.client(token, &rules(p));
        let output = timeout(Duration::from_secs(4), rejected.wait_with_output())
            .await
            .unwrap()
            .unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains(status));
        TcpListener::bind(setup.public).await.unwrap();
    }
    let udp = UdpSocket::bind(LOCAL).await.unwrap();
    let filtered = format!(
        r#"
[[forwards]]
protocol = "udp"
port = {port}
target = "{}"
allow = ["192.0.2.1"]
"#,
        udp.local_addr().unwrap()
    );
    let mut client = setup.client("token", &(rules(port) + &filtered));
    let mut peer = wait_for_port(setup.public, &mut client).await;
    assert_eq!(
        timeout(Duration::from_secs(2), peer.read_u8())
            .await
            .unwrap()
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::UnexpectedEof
    );
    UdpSocket::bind(LOCAL)
        .await
        .unwrap()
        .send_to(b"denied", setup.public)
        .await
        .unwrap();
    assert!(timeout(Duration::from_millis(200), udp.recv(&mut [0]))
        .await
        .is_err());
    assert!(timeout(Duration::from_millis(200), target.accept())
        .await
        .is_err());
    client.kill().await.unwrap();
    setup.server.kill().await.unwrap();
}

#[tokio::test]
async fn rejects_duplicate_forwards_and_invalid_allow_lists_locally() {
    let mut setup = Setup::new().await;
    let rule = format!(
        r#"
[[forwards]]
protocol = "tcp"
port = {}
target = "127.0.0.1:8080"
"#,
        setup.public.port()
    );
    for invalid in [
        rule.repeat(2),
        format!("{rule}allow = []"),
        format!("{rule}allow = [\"bad-ip\"]"),
    ] {
        let mut client = setup.client("token", &invalid);
        assert!(!timeout(Duration::from_secs(2), client.wait())
            .await
            .unwrap()
            .unwrap()
            .success());
    }
    setup.server.kill().await.unwrap();
}

#[tokio::test]
async fn conflict_rolls_back_other_ports_and_client_recovers_after_restart() {
    timeout(Duration::from_secs(14), async {
        let mut setup = Setup::new().await;
        let target = TcpListener::bind(LOCAL).await.unwrap();
        let port = setup.public.port();
        let tcp = format!(
            r#"
[[forwards]]
protocol = "tcp"
port = {port}
target = "{}"
"#,
            target.local_addr().unwrap()
        );
        let datagrams = UdpSocket::bind(LOCAL).await.unwrap();
        let udp = format!(
            r#"
[[forwards]]
protocol = "udp"
port = {port}
target = "{}"
"#,
            datagrams.local_addr().unwrap()
        );
        let mut owner = setup.client("token", &tcp);
        wait_for_port(setup.public, &mut owner).await;
        target.accept().await.unwrap();

        let mut contender = setup.client("token", &(udp + &tcp));
        contender.stdout.as_mut().unwrap().read_u8().await.unwrap();
        UdpSocket::bind(setup.public).await.unwrap();
        let mut remote = TcpStream::connect(setup.public).await.unwrap();
        let (mut local, _) = target.accept().await.unwrap();
        remote.write_all(b"first").await.unwrap();
        let mut data = [0; 5];
        local.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"first");

        owner.kill().await.unwrap();
        let probe = UdpSocket::bind(LOCAL).await.unwrap();
        loop {
            probe.send_to(b"next", setup.public).await.unwrap();
            if let Ok(packet) = timeout(Duration::from_millis(100), datagrams.recv(&mut data)).await
            {
                assert_eq!(&data[..packet.unwrap()], b"next");
                break;
            }
        }
        setup.server.kill().await.unwrap();
        setup.server = spawn(&setup.dir, "reverse-server");
        wait_for_port(setup.control, &mut setup.server).await;
        let mut remote = wait_for_port(setup.public, &mut contender).await;
        let (mut local, _) = target.accept().await.unwrap();
        local.write_all(b"after").await.unwrap();
        remote.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"after");
        contender.kill().await.unwrap();
        setup.server.kill().await.unwrap();
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn untrusted_certificate_prevents_registration() {
    let mut setup = Setup::new().await;
    let unrelated = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    fs::write(setup.dir.path().join("cert"), unrelated.cert.pem()).unwrap();
    let mut client = setup.client(
        "token",
        &format!(
            r#"
[[forwards]]
protocol = "tcp"
port = {}
target = "127.0.0.1:8080"
"#,
            setup.public.port()
        ),
    );
    timeout(
        Duration::from_secs(3),
        client.stdout.as_mut().unwrap().read_u8(),
    )
    .await
    .unwrap()
    .unwrap();
    TcpListener::bind(setup.public).await.unwrap();
    client.kill().await.unwrap();
    setup.server.kill().await.unwrap();
}

#[tokio::test]
async fn queues_initial_udp_burst_while_opening_stream() {
    let mut setup = Setup::new().await;
    let target = UdpSocket::bind(LOCAL).await.unwrap();
    let mut client = setup.client(
        "token",
        &format!(
            r#"
[[forwards]]
protocol = "udp"
port = {}
target = "{}"
"#,
            setup.public.port(),
            target.local_addr().unwrap()
        ),
    );
    timeout(
        Duration::from_secs(5),
        client.stdout.as_mut().unwrap().read_u8(),
    )
    .await
    .unwrap()
    .unwrap();
    let peer = UdpSocket::bind(LOCAL).await.unwrap();
    for seq in 0..64 {
        peer.send_to(&[seq; 512], setup.public).await.unwrap();
    }
    let mut buf = [0; 513];
    for seq in 0..64 {
        let n = timeout(Duration::from_secs(2), target.recv(&mut buf))
            .await
            .unwrap_or_else(|_| panic!("only received {seq} of 64 datagrams"))
            .unwrap();
        assert_eq!(n, 512);
        assert_eq!(&buf[..n], &[seq; 512]);
    }
    client.kill().await.unwrap();
    setup.server.kill().await.unwrap();
}
