# Reverse forwarding

Use a public server to publish services reachable from a client behind
NAT. The client makes one outbound HTTPS connection to the server.
Each client chooses its public ports, local targets and source IP
restrictions. The server controls the public bind address and port range.

Build both ends from the same checkout with a C toolchain and CMake.

```bash
cargo build --release --features reverse
```

The two commands run in the foreground with separate TOML files. They
work independently of the proxy daemon, dashboard and control socket.
Restart the relevant command to change settings.

## Server

Use a DNS name that points to the server and a matching TLS certificate
chain and private key in PEM format. Generate one secret, then copy it
securely to each trusted client. Keep the token and private key readable
only by their service accounts. All holders of the token can claim any
free port in the pool.

```bash
(umask 077 && openssl rand -hex 32 > reverse.token)
```

Save the following as `server.toml`. File paths are relative to the
working directory. Use an unprivileged control port such as 8443 if the
process cannot bind TCP 443. Match the client port to this setting.

```toml
listen = "0.0.0.0:443"
bind_ip = "0.0.0.0"
pool_start = 20000
pool_end = 20100
cert_file = "fullchain.pem"
key_file = "privkey.pem"
token_file = "reverse.token"
```

```bash
./target/release/harpoon reverse-server -c server.toml
```

The firewall must permit the control connection and the intended public
ports for each protocol. Harpoon leaves firewall rules unchanged.

## Client

Save as `client.toml`. Replace the server name, target addresses and
example source network. For a private CA, set `ca_file = "ca.pem"` at
the top level to use that trust store in place of the public roots.

```toml
server = "relay.example.org:443"
token_file = "reverse.token"

[[forwards]]
protocol = "tcp"
port = 20080
target = "127.0.0.1:8080"

[[forwards]]
protocol = "udp"
port = 20081
target = "192.168.1.20:9000"
allow = ["203.0.113.0/24", "2001:db8::1"]
```

```bash
./target/release/harpoon reverse-client -c client.toml
```

An external TCP connection to `relay.example.org:20080` reaches port
8080 on the client. UDP packets on port 20081 reach the LAN service
only from allowed IPs. Use numeric IP addresses for targets and square
brackets for IPv6 with a port. The target sees traffic from the client.
Only the client stores the target addresses.

Omitting `allow` opens that rule to all sources. An empty list or a
malformed IP or CIDR fails validation. The server checks the source
before requesting a stream. Use application authentication for exposed
services. TLS protects the client-to-server link only.

## Connection and lease behavior

- The pool includes both endpoints. TCP and UDP can share a port number.
  A conflict releases all ports from the failed request. The client
  retries after three seconds. A bad token or out-of-range port stops it.
- Leases end when the connection closes or a heartbeat times out.
  Both sides send HTTP/2 PING after 15 seconds and wait up to 10 seconds
  for a reply. After a disconnect the client requests its ports again.
  Existing flows end and another client can claim the ports in between.
- Connect directly to the HTTPS listener. The registration request and
  all data streams belong to one HTTP/2 connection. Proxies that pool,
  buffer or redistribute requests can break this association.
- Each TCP connection and UDP source address and port gets a separate
  stream. A session supports 256 concurrent flows. UDP mappings expire
  after 60 idle seconds. Each UDP peer can queue up to 128 datagrams
  and 1,048,560 payload bytes. Reaching either limit drops new datagrams.
  Packet loss on the outer TCP connection can delay all streams.
- The transport uses TLS with HTTP/2 negotiated by ALPN. Encrypted data
  remains high entropy. Networks can still identify or block the traffic.
