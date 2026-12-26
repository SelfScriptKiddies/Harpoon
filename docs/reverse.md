# Reverse forwarding

Publish TCP and UDP services behind NAT with one outbound HTTPS connection.
The client chooses each target, public port and source IP restriction.
The server owns the public address and the pool of available ports.

| Connection | Server | Client |
| --- | --- | --- |
| Tunnel | Listens on TCP 8443 | Connects to `relay.example.org:8443` |
| TCP service | Accepts TCP 20080 | Connects to `127.0.0.1:8080` |
| UDP service | Receives UDP 20081 | Sends to `127.0.0.1:9000` |

For a private test on one Linux machine, follow the
[loopback instructions](#try-it-on-loopback) before starting the server.
For a public deployment, replace `relay.example.org` with the server's DNS
name and `203.0.113.42` with the public IP of the host testing the services.

## Get the binary

Use v1.2.0 or later on both hosts. On x86-64, follow
[Download and verify](../README.md#download-and-verify) to get
`harpoon-full-static` as `./harpoon`. The standard and minimal release
binaries omit reverse forwarding.

On arm64, run the following in an empty directory. Continue only if
the checksum reports `harpoon-linux-arm64.tar.gz: OK`.

```bash
repo=https://github.com/SelfScriptKiddies/Harpoon
tag=$repo/releases/download/v1.2.0
curl -fsSLO "$tag/harpoon-linux-arm64.tar.gz" &&
  curl -fsSLO "$tag/SHA256SUMS" &&
  sha256sum -c --ignore-missing SHA256SUMS &&
  tar -xzf harpoon-linux-arm64.tar.gz harpoon-full &&
  mv harpoon-full harpoon
```

Alternatively, build from the repository root with stable Rust, a C
toolchain and CMake. Copy `target/release/harpoon` to an empty working
directory on each host with the same architecture as the build machine.

```bash
cargo build --release --features reverse
```

Run the following checks from each working directory. Both must print
usage information. All relative paths below start in that directory.

```bash
./harpoon reverse-server --help
./harpoon reverse-client --help
```

## Server

Use a certificate chain and matching private key in PEM format for the
server name. Place them in `fullchain.pem` and `privkey.pem`. Keep the key
on the server. Generate a shared token once in the server directory.

```bash
(umask 077 && openssl rand -hex 32 > reverse.token)
```

Copy `reverse.token` securely to the client directory. Restrict access to
the key and token to the accounts running Harpoon. Each token holder can
claim any free port in the pool. The token must contain 32 to 256 printable
ASCII characters without spaces.

Save as `server.toml`. The pool includes both endpoints. Permit TCP 8443
from clients and TCP 20080 and UDP 20081 from the intended visitors in
the server firewall. Harpoon leaves firewall rules unchanged.

```toml
listen = "0.0.0.0:8443"
bind_ip = "0.0.0.0"
pool_start = 20000
pool_end = 20100
cert_file = "fullchain.pem"
key_file = "privkey.pem"
token_file = "reverse.token"
```

`listen` accepts the client connection. `bind_ip` selects the local IP
for leased ports. Use a specific interface address to limit exposure.
Start the server and wait for `reverse server listening`.

```bash
./harpoon reverse-server -c server.toml
```

## Client

Save as `client.toml`. The server address includes a port and no URL
scheme. For a private CA, add `ca_file = "ca.pem"` before the first
`[[forwards]]` block. This replaces the built-in public trust roots.
The certificate must still match the server name or IP.

```toml
server = "relay.example.org:8443"
token_file = "reverse.token"

[[forwards]]
protocol = "tcp"
port = 20080
target = "127.0.0.1:8080"
allow = ["203.0.113.42"]

[[forwards]]
protocol = "udp"
port = 20081
target = "127.0.0.1:9000"
allow = ["203.0.113.42"]
```

Use numeric IP addresses for `target`, including brackets for IPv6 with
a port. For a LAN service, change the UDP target to an address such as
`192.168.1.20:9000`. Only the client stores the targets. The service sees
the client's address.

The server checks `allow` against the visitor's source IP before opening
a stream. You can mix addresses and CIDRs, for example
`allow = ["203.0.113.42", "198.51.100.0/24"]`. An empty list or malformed
entry fails validation. Omitting `allow` opens that rule to all sources.
Use application authentication and encryption for exposed services.
TLS on the tunnel protects only the link between Harpoon processes.

Start the client in a separate terminal. Wait for `reverse ports leased`
with `forwards=2` before testing. This confirms that the public sockets
are bound. Harpoon connects to a target when traffic arrives.

```bash
./harpoon reverse-client -c client.toml
```

## Try it on loopback

Use one empty working directory with `./harpoon`, Bash, OpenSSL 1.1.1
or later, Python 3.7 or later and curl. Keep all terminals in that directory.
Leave TCP ports 8443, 8080 and 20080 and UDP ports 9000 and 20081 free.

1. Create a one-day test certificate with the command below.
2. Follow [Server](#server) to generate the token and save `server.toml`.
   Replace both occurrences of `0.0.0.0` with `127.0.0.1`. Start the server.
3. Follow [Client](#client) in a second terminal. Use
   `server = "127.0.0.1:8443"` and add `ca_file = "fullchain.pem"` above
   the first rule. Set both lists to `allow = ["127.0.0.1"]`. The two
   processes share the same token file. Start the client.
4. Run the [service checks](#check-both-services) on this machine with
   `relay=127.0.0.1`. No DNS or firewall changes are needed.

```bash
(umask 077 && openssl req -x509 -newkey ec \
  -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
  -subj '/CN=127.0.0.1' -addext 'subjectAltName=IP:127.0.0.1' \
  -addext 'basicConstraints=critical,CA:FALSE' \
  -keyout privkey.pem -out fullchain.pem)
```

## Check both services

For a test with unused target ports, run these commands on the client
in a third terminal. Serve only the test directory so the token and
private key stay outside the HTTP document root.

```bash
mkdir www
printf 'ok\n' > www/health
python3 -m http.server 8080 --bind 127.0.0.1 --directory www &
web_pid=$!
python3 - <<'PY' &
import socket
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind(("127.0.0.1", 9000))
    while True:
        data, peer = sock.recvfrom(65535)
        sock.sendto(data, peer)
PY
udp_pid=$!
```

From an allowed host, set `relay` to the server's IPv4 address or DNS
name. For the local test, use `127.0.0.1`. Expect `ok` followed by
`UDP echo OK`.

```bash
relay=relay.example.org
curl --noproxy '*' -fsS --max-time 5 "http://$relay:20080/health"
python3 - "$relay" <<'PY'
import socket, sys
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.settimeout(5)
    sock.connect((sys.argv[1], 20081))
    sock.send(b"harpoon")
    if sock.recv(1024) != b"harpoon":
        raise SystemExit("unexpected UDP response")
    print("UDP echo OK")
PY
```

Stop the test services in the shell that started them.

```bash
kill "$web_pid" "$udp_pid"
```

Press Ctrl+C in the client terminal to release the ports, then Ctrl+C
in the server terminal. Both commands run independently of the daemon,
dashboard and control socket. Restart the relevant command to apply
configuration changes. The TOML files, token and certificate persist.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| `unrecognized subcommand` | Check both help commands. Use the full release binary or build with `--features reverse`. |
| Certificate validation fails | Check the server name, certificate chain and client trust file. Use the IP in the test certificate for loopback. |
| `401 Unauthorized` | Confirm both processes use the same token file contents and restart the client. |
| `403 Forbidden` | Choose public ports inside the server pool and restart the client. |
| `public port in use` | Inspect `ss -lntu` on the server. A conflict releases all ports from the failed request. The client retries after three seconds. |
| Ports are leased but a check times out | Check the service directly on the client, the server firewall and the source IP in `allow`. Retry the same check. |

## Connection limits

- TCP and UDP may share a port number. A protocol and port pair belongs
  to one connection at a time.
- Both ends send HTTP/2 PING every 15 seconds and wait up to 10 seconds
  for a reply. A lost session ends existing flows and releases its ports.
  The client retries after three seconds. Another client can claim the
  ports in between.
- Connect directly to the HTTPS listener. A proxy that buffers or
  redistributes HTTP/2 streams can break their connection association.
- Each TCP connection or UDP source address and port gets a separate
  stream. A session supports 256 concurrent flows. UDP mappings expire
  after 60 idle seconds. Each UDP peer can queue up to 128 datagrams
  and 1,048,560 payload bytes. Reaching either limit drops new datagrams.
  Packet loss on the outer TCP connection can delay all streams.
- The transport uses TLS with HTTP/2 negotiated by ALPN. Encrypted data
  remains high entropy. Networks can still identify or block the traffic.
