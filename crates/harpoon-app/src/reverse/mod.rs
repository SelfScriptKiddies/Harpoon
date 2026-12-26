pub mod client;
mod relay;
pub mod server;

use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

use anyhow::{ensure, Context, Result};
use http::HeaderValue;
use ipnet::IpNet;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use tokio::time::{sleep, timeout};
use tokio_rustls::rustls::pki_types::{pem::PemObject, CertificateDer};

const HANDSHAKE: Duration = Duration::from_secs(10);
const MAX_FLOWS: usize = 256;
const REGISTER: &str = "/v1/forwards";
const FLOW: &str = "/v1/flows/";
const MAX_REQUEST: usize = 65535;

#[derive(Clone, Copy, Deserialize, Serialize, Hash, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Protocol {
    Tcp,
    Udp,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Lease {
    protocol: Protocol,
    port: u16,
    allow: Option<Vec<String>>,
}

impl Lease {
    fn networks(&self) -> Result<Vec<IpNet>> {
        ensure!(self.port != 0, "invalid public port");
        let Some(list) = &self.allow else {
            return Ok(vec![]);
        };
        ensure!(!list.is_empty(), "empty allow list");
        list.iter()
            .map(|s| {
                s.parse::<IpNet>()
                    .or_else(|_| s.parse::<IpAddr>().map(IpNet::from))
                    .context("invalid IP or CIDR in allow")
            })
            .collect()
    }
}

fn load<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let data =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    toml::from_str(&data).with_context(|| format!("parsing {}", path.display()))
}

fn auth(path: &Path) -> Result<HeaderValue> {
    let token = std::fs::read_to_string(path).context("reading token file")?;
    let token = token.trim();
    ensure!(
        (32..=256).contains(&token.len()) && token.bytes().all(|c| c.is_ascii_graphic()),
        "expected 32 to 256 printable non-space ASCII bytes in token file"
    );
    let mut value = HeaderValue::from_str(&format!("Bearer {token}"))?;
    value.set_sensitive(true);
    Ok(value)
}

fn certs(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let chain = CertificateDer::pem_file_iter(path)?.collect::<Result<Vec<_>, _>>()?;
    ensure!(!chain.is_empty(), "empty certificate file");
    Ok(chain)
}

async fn heartbeat(mut ping: h2::PingPong) -> Result<()> {
    loop {
        sleep(Duration::from_secs(15)).await;
        timeout(HANDSHAKE, ping.ping(h2::Ping::opaque())).await??;
    }
}
