# Harpoon

Harpoon is a TCP and UDP proxy for Linux. Forward traffic to a service,
filter payloads and check per-rule counters in the CLI or web dashboard.

[Quick start](#quick-start) | [Reverse forwarding](#reverse-forwarding) | [Configuration](#configuration) | [Build](#build-from-source) | [systemd](docs/install.md)

In this demo, Harpoon forwards `GET /health` from port 18770 to 18771.
The client gets `ok`. The dashboard shows one filter hit and zero drops.

![Harpoon Overview showing the demo TCP rule, 85 bytes in, 202 bytes out, one filter hit and no drops](docs/assets/harpoon-overview.png)

## Quick start

Start in an empty directory on x86-64 Linux. Use one Bash session with
`curl`, `sha256sum` and Python 3.7 or later. Ports 18770 to 18772 must
be free on loopback. You can run the demo without root or firewall changes.

### Download and verify

The [v1.2.0 release](https://github.com/SelfScriptKiddies/Harpoon/releases/tag/v1.2.0)
includes a static binary with the dashboard and reverse forwarding.
Check the binary against the release's SHA-256 manifest before running it.

```bash
host=https://github.com
repo=$host/SelfScriptKiddies/Harpoon
tag=$repo/releases/download/v1.2.0
curl -fsSLO "$tag/harpoon-full-static" &&
  curl -fsSLO "$tag/SHA256SUMS" &&
  sha256sum -c --ignore-missing SHA256SUMS &&
  mv harpoon-full-static harpoon &&
  chmod +x harpoon
```

Continue only if the checksum reports `harpoon-full-static: OK`.

### Configure a local rule

Save this as `demo.toml`. Harpoon listens on port 18770 and forwards to
a local HTTP server on 18771. The filter counts matching client data
and lets it through.

```toml
[global]
web_bind = "127.0.0.1:18772"

[[rules]]
name = "demo"
protocol = "tcp"
listen = "127.0.0.1:18770"
target = "127.0.0.1:18771"

[[rules.filters]]
kind = "substr"
pattern = "GET /health"
direction = "c2s"
action = "pass"
```

### Start both processes

```bash
mkdir www
printf 'ok\n' > www/health
python3 -m http.server 18771 \
  --bind 127.0.0.1 --directory www &
upstream=$!
./harpoon run -c demo.toml \
  --socket demo.sock \
  --pid-file demo.pid &
proxy=$!
```

Wait for `control socket listening`. Keep this terminal open for the
generated dashboard password and the commands below. Once the Python
server is listening, send the request through the proxy.

### Send a request

```bash
curl --noproxy '*' -fsS \
  http://127.0.0.1:18770/health
./harpoon --socket demo.sock stats
```

Expect `ok` followed by counters like these. Byte and packet counts
vary with the HTTP client and server.

```text
--- demo ---
  bytes  c->s: 85
  bytes  s->c: 202
  pkts   c->s: 1
  pkts   s->c: 2
  tcp conns:   0
  accept errs: 0
  rejected:    0
  udp sess:    0
  dropped:     0
  filter hits: 1
```

### Web UI

Open [the local dashboard](http://127.0.0.1:18772/) and sign in as
`admin` with the password Harpoon printed to standard error. In
**Overview**, find `demo` under **Rules**. Repeat the request and
watch **Filter Hits** increase to 2 on the next refresh. **View Events**
shows the matching `filter_match` event.

To see the same events from the CLI, run
`./harpoon --socket demo.sock events --count 6`. For scripts,
[authenticate with the API](docs/config.md#authentication) and use
the bearer token with `GET /api/stats`.

## Configuration

Harpoon loads `config.toml` from the working directory unless you pass
`run -c PATH`. Each `[[rules]]` entry needs a unique `name`, a
`protocol` (`tcp` or `udp`), and numeric `listen` and `target` addresses
with ports. Omit `web_bind` to leave the dashboard off.

### Try a different port (optional)

While the demo runs, change `listen` to `"127.0.0.1:18773"` in
`demo.toml` if that port is free. Reloading replaces the engine and
can interrupt active connections. Changes to the dashboard address
or password require a restart.

```bash
./harpoon --socket demo.sock reload
```

After `config reloaded successfully`, check the new address and repeat
the request.

```bash
./harpoon --socket demo.sock rules
curl --noproxy '*' -fsS \
  http://127.0.0.1:18773/health
```

### Stop the demo

```bash
./harpoon --socket demo.sock stop
kill "$upstream"
```

## Reverse forwarding

Use a public Linux server to reach a service behind NAT. The client
initiates one HTTPS connection. It can publish multiple TCP and UDP
ports without an inbound firewall rule on the client.

1. [Install the full binary](docs/reverse.md#get-the-binary) on both hosts as `./harpoon`, or build
   with `cargo build --release --features reverse`. Check that
   `./harpoon reverse-client --help` prints usage information.
2. On the public host, follow [Server setup](docs/reverse.md#server) to
   prepare a TLS certificate, a shared token and a port pool. Run
   `./harpoon reverse-server -c server.toml`.
3. On the host behind NAT, copy the token securely and use the
   [client rules](docs/reverse.md#client) to map TCP 20080 to
   `127.0.0.1:8080` and UDP 20081 to `127.0.0.1:9000`. Set `allow`
   to the visitor's IP or CIDR. Omitting it allows all sources.
   Run `./harpoon reverse-client -c client.toml`.
4. Wait for `reverse ports leased`, then [test TCP and UDP](docs/reverse.md#check-both-services)
   from an allowed host. Stop the client with Ctrl+C to release the ports.

To try both roles on one machine without exposing a service, use the
[loopback walkthrough](docs/reverse.md#try-it-on-loopback).

## Features

| Task | Setting or guide |
| --- | --- |
| Publish TCP and UDP services behind NAT | Set up [reverse forwarding](docs/reverse.md) over HTTPS. |
| Relay UDP datagrams | Set `protocol = "udp"` and tune `idle_timeout_secs` for inactive sessions. |
| Mirror client traffic | Set `duplicate` to a second endpoint in the rule. |
| Match text or binary data | Use [filters](docs/config.md#filters) with `substr`, `bsubstr` or `regex`. |
| Export rule events | Configure a [Unix socket or framed TCP exporter](docs/config.md#exporter). |
| Inspect TLS in a test environment | Follow the [TLS configuration](docs/config.md#tls-mitm) for clients you control. |
| Route traffic with Linux firewall rules | See [nftables integration](docs/nftables.md) for privileges and routing. |

Ordinary TCP filters run on chunks of bytes. A match can span two
reads and go undetected. UDP filters see individual datagrams.

## Troubleshooting

- If the CLI cannot connect, run `./harpoon --socket demo.sock status`
  from the demo directory. Without `--socket` the CLI looks for
  `/tmp/harpoon.sock`.
- If the request fails, try the [upstream health check](http://127.0.0.1:18771/health)
  directly. If it returns `ok`, check the proxy port with
  `./harpoon --socket demo.sock rules` and check startup logs for a
  bind error. Choose a free `listen` port and retry through Harpoon.
- If the dashboard is unavailable, check for `web UI listening` in the
  startup log. Use a build with `web` enabled, set `web_bind` under
  `[global]` and restart.
- Repeated `os error 24` messages mean the process has exhausted its file
  descriptors. If the control socket cannot accept `stop`, use
  `kill -INT "$proxy"` in the same shell while the demo is running.
  Check the file limit and open sockets before restarting.

## Build from source

From the repository root on Linux, use stable Rust and Cargo. The
default build includes the CLI, TCP and UDP forwarding, and basic
filters.

```bash
cargo build --release
./target/release/harpoon --help
```

### Optional features

For a fresh dashboard build, use Node.js 22 and npm to build the Svelte
assets before compiling the binary. The build script replaces the
embedded web assets in the checkout.

```bash
(cd crates/harpoon-web && npm ci)
./scripts/build-web-local.sh
cargo build --release --features web
```

Combine Cargo features with commas, or use `--all-features` for the
full source build. Have a C toolchain and CMake available for the
native TLS dependencies.

| Feature | Adds |
| --- | --- |
| `web` | Embedded dashboard and HTTP API |
| `tls` | TLS termination and re-encryption |
| `http2` | HTTP/2 stream processing |
| `reverse` | Reverse TCP and UDP forwarding over HTTP/2 with TLS |
| `regex-filter` | Regular expression filters |
| `transparent-udp` | UDP source address preservation with `CAP_NET_ADMIN` and matching routes |

### Testing

```bash
cargo test
cargo clippy -- -D warnings
cargo test --workspace --all-features
```

## Architecture

[harpoon-app](crates/harpoon-app) reads TOML, runs the daemon and
handles CLI commands over a Unix socket. [harpoon-core](crates/harpoon-core)
runs the forwarding engine and can be embedded in a Rust application.
[harpoon-web](crates/harpoon-web) is the Svelte dashboard.

## Documentation

- [Configuration reference](docs/config.md) and [example TOML](docs/example-config.toml)
- [Reverse forwarding, TLS setup and troubleshooting](docs/reverse.md)
- [Installation with systemd and nginx](docs/install.md)
- [Engine and control plane](docs/architecture.md)
- [Report an issue](https://github.com/SelfScriptKiddies/Harpoon/issues)

## License

MIT
