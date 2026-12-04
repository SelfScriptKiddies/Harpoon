use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex};

use rcgen::{CertificateParams, DistinguishedName, DnType, DnValue, Ia5String, KeyPair, SanType};
use ring::digest::{digest, SHA256};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::GeneralName;
use x509_parser::x509::X509Name;

use crate::error::HarpoonError;

pub struct CertAuthority {
    ca_key: KeyPair,
    ca_cert_der: CertificateDer<'static>,
    ca_cert: rcgen::Certificate,
    cache: Mutex<HashMap<String, Arc<ServerConfig>>>,
    /// Client-facing MITM leaves keyed by server name and ALPN protocol.
    mitm_cache: Mutex<HashMap<String, MitmEntry>>,
}

struct MitmEntry {
    /// Fingerprint of the upstream leaf the cached leaf was built from.
    upstream_fingerprint: String,
    config: Arc<ServerConfig>,
}

/// A client-facing leaf for one MITM connection and the upstream it mirrors.
pub struct MitmLeaf {
    pub config: Arc<ServerConfig>,
    pub upstream: UpstreamCertificate,
    pub seen: UpstreamSeen,
}

/// Whether the upstream leaf of a MITM connection is new to this process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamSeen {
    First,
    Unchanged,
    /// The service replaced its certificate since the previous connection.
    Changed,
}

/// What the upstream service presented, for the log.
pub struct UpstreamCertificate {
    pub subject: String,
    pub issuer: String,
    pub sans: Vec<String>,
    pub valid_from: String,
    pub valid_until: String,
    pub self_signed: bool,
    /// Lower case hex SHA-256 of the DER leaf, "none" without a certificate.
    pub fingerprint: String,
}

impl fmt::Display for UpstreamCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "subject='{}' issuer='{}' san=[{}] valid {} until {} self_signed={} sha256={}",
            self.subject,
            self.issuer,
            self.sans.join(","),
            self.valid_from,
            self.valid_until,
            self.self_signed,
            self.fingerprint
        )
    }
}

/// Lower case hex SHA-256 of a DER certificate.
pub fn sha256_hex(der: Option<&[u8]>) -> String {
    let Some(der) = der else {
        return "none".to_string();
    };
    digest(&SHA256, der)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Describe an upstream leaf. `None` means the server sent no certificate.
pub fn describe_certificate(leaf: Option<&CertificateDer<'_>>) -> UpstreamCertificate {
    let Some(cert) = leaf.and_then(parse_certificate) else {
        return UpstreamCertificate {
            subject: String::new(),
            issuer: String::new(),
            sans: Vec::new(),
            valid_from: String::new(),
            valid_until: String::new(),
            self_signed: false,
            fingerprint: sha256_hex(leaf.map(|d| d.as_ref())),
        };
    };
    let validity = cert.validity();
    UpstreamCertificate {
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        sans: san_strings(&cert),
        valid_from: validity.not_before.to_string(),
        valid_until: validity.not_after.to_string(),
        self_signed: cert.subject().as_raw() == cert.issuer().as_raw(),
        fingerprint: sha256_hex(leaf.map(|d| d.as_ref())),
    }
}

fn parse_certificate<'a>(der: &'a CertificateDer<'a>) -> Option<X509Certificate<'a>> {
    x509_parser::parse_x509_certificate(der)
        .ok()
        .map(|(_, cert)| cert)
}

fn san_strings(cert: &X509Certificate<'_>) -> Vec<String> {
    let sans = cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|ext| &ext.value.general_names);
    let Some(sans) = sans else {
        return Vec::new();
    };
    sans.iter()
        .filter_map(|name| match name {
            GeneralName::DNSName(d) => Some(format!("DNS:{d}")),
            GeneralName::IPAddress(bytes) => match bytes.len() {
                4 => Some(format!(
                    "IP:{}",
                    std::net::Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3])
                )),
                16 => Some(format!(
                    "IP:{}",
                    std::net::Ipv6Addr::from(<[u8; 16]>::try_from(*bytes).ok()?)
                )),
                _ => None,
            },
            GeneralName::RFC822Name(m) => Some(format!("email:{m}")),
            GeneralName::URI(u) => Some(format!("URI:{u}")),
            _ => None,
        })
        .collect()
}

/// Subject of the client-facing leaf: the upstream subject, one attribute
/// per RDN, falling back to `CN=server_name` when it cannot be read.
fn clone_subject(name: &X509Name<'_>, server_name: &str) -> DistinguishedName {
    use x509_parser::der_parser::asn1_rs::Tag;

    let mut dn = DistinguishedName::new();
    for rdn in name.iter() {
        let Some(attr) = rdn.iter().next() else {
            continue;
        };
        let Some(arcs) = attr.attr_type().iter() else {
            continue;
        };
        let arcs: Vec<u64> = arcs.collect();
        let ty = match arcs.as_slice() {
            [2, 5, 4, 3] => DnType::CommonName,
            [2, 5, 4, 6] => DnType::CountryName,
            [2, 5, 4, 7] => DnType::LocalityName,
            [2, 5, 4, 8] => DnType::StateOrProvinceName,
            [2, 5, 4, 10] => DnType::OrganizationName,
            [2, 5, 4, 11] => DnType::OrganizationalUnitName,
            _ => DnType::CustomDnType(arcs.clone()),
        };
        let value = attr.attr_value();
        let text = String::from_utf8_lossy(value.data).to_string();
        // The string type is kept where the target encoding requires it
        // (countryName must stay a PrintableString), else it becomes UTF-8.
        let value = match value.header.tag() {
            Tag::PrintableString => rcgen::PrintableString::try_from(text)
                .map(DnValue::PrintableString)
                .ok(),
            Tag::Ia5String => Ia5String::try_from(text).map(DnValue::Ia5String).ok(),
            Tag::Utf8String | Tag::T61String | Tag::NumericString => {
                Some(DnValue::Utf8String(text))
            }
            _ => None,
        };
        if let Some(value) = value {
            dn.push(ty, value);
        }
    }
    if dn.iter().next().is_none() {
        dn.push(DnType::CommonName, server_name);
    }
    dn
}

/// DNS and IP entries of the upstream SAN extension.
fn clone_sans(cert: &X509Certificate<'_>) -> Vec<SanType> {
    let sans = cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|ext| &ext.value.general_names);
    let Some(sans) = sans else {
        return Vec::new();
    };
    sans.iter()
        .filter_map(|name| match name {
            GeneralName::DNSName(d) => Some(SanType::DnsName(Ia5String::try_from(*d).ok()?)),
            GeneralName::IPAddress(bytes) => match bytes.len() {
                4 => Some(SanType::IpAddress(
                    std::net::Ipv4Addr::from(<[u8; 4]>::try_from(*bytes).ok()?).into(),
                )),
                16 => Some(SanType::IpAddress(
                    std::net::Ipv6Addr::from(<[u8; 16]>::try_from(*bytes).ok()?).into(),
                )),
                _ => None,
            },
            _ => None,
        })
        .collect()
}

impl CertAuthority {
    pub fn from_pem_files(cert_path: &Path, key_path: &Path) -> Result<Self, HarpoonError> {
        let cert_pem = std::fs::read_to_string(cert_path)
            .map_err(|e| HarpoonError::Config(format!("reading CA cert: {e}")))?;
        let key_pem = std::fs::read_to_string(key_path)
            .map_err(|e| HarpoonError::Config(format!("reading CA key: {e}")))?;

        let ca_key = KeyPair::from_pem(&key_pem)
            .map_err(|e| HarpoonError::Config(format!("parsing CA key: {e}")))?;

        // Parse DER from PEM for rustls
        let mut cert_reader = std::io::BufReader::new(cert_pem.as_bytes());
        let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| HarpoonError::Config(format!("parsing CA cert DER: {e}")))?;

        let ca_cert_der = certs
            .into_iter()
            .next()
            .ok_or_else(|| HarpoonError::Config("no certificate found in PEM".into()))?;

        // Create a self-signed CA params for signing leaf certs
        let mut ca_params = CertificateParams::new(vec![])
            .map_err(|e| HarpoonError::Config(format!("creating CA params: {e}")))?;
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let mut dn = DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, "Harpoon CA");
        ca_params.distinguished_name = dn;

        let ca_cert = ca_params
            .self_signed(&ca_key)
            .map_err(|e| HarpoonError::Config(format!("self-signing CA: {e}")))?;

        Ok(Self {
            ca_key,
            ca_cert_der,
            ca_cert,
            cache: Mutex::new(HashMap::new()),
            mitm_cache: Mutex::new(HashMap::new()),
        })
    }

    pub fn get_or_create_server_config(
        &self,
        server_name: &str,
    ) -> Result<Arc<ServerConfig>, HarpoonError> {
        {
            let cache = self.cache.lock().unwrap();
            if let Some(config) = cache.get(server_name) {
                return Ok(config.clone());
            }
        }

        let config = self.generate_server_config(server_name)?;
        let config = Arc::new(config);

        {
            let mut cache = self.cache.lock().unwrap();
            cache.insert(server_name.to_string(), config.clone());
        }

        Ok(config)
    }

    /// Client-facing leaf for MITM. Subject and SANs mirror the upstream
    /// leaf, so a client that does not validate the chain sees the names it
    /// expects; a client that trusts the original certificate fails on the
    /// different issuer.
    pub fn get_or_create_mitm_server_config(
        &self,
        server_name: &str,
        upstream_leaf: Option<&CertificateDer<'_>>,
        alpn: Option<&[u8]>,
    ) -> Result<MitmLeaf, HarpoonError> {
        let fingerprint = sha256_hex(upstream_leaf.map(|d| d.as_ref()));
        let key = format!(
            "{}|{}",
            server_name,
            alpn.map(|p| String::from_utf8_lossy(p).to_string()).unwrap_or_default()
        );
        {
            let cache = self.mitm_cache.lock().unwrap();
            if let Some(entry) = cache.get(&key) {
                if entry.upstream_fingerprint == fingerprint {
                    return Ok(MitmLeaf {
                        config: entry.config.clone(),
                        upstream: describe_certificate(upstream_leaf),
                        seen: UpstreamSeen::Unchanged,
                    });
                }
            }
        }

        let rebuilt = Arc::new(self.generate_mitm_server_config(server_name, upstream_leaf, alpn)?);

        let mut cache = self.mitm_cache.lock().unwrap();
        let (config, seen) = match cache.get(&key) {
            // A concurrent connection already rebuilt this leaf.
            Some(entry) if entry.upstream_fingerprint == fingerprint => {
                (entry.config.clone(), UpstreamSeen::Unchanged)
            }
            Some(_) => {
                cache.insert(
                    key,
                    MitmEntry {
                        upstream_fingerprint: fingerprint,
                        config: rebuilt.clone(),
                    },
                );
                (rebuilt, UpstreamSeen::Changed)
            }
            None => {
                cache.insert(
                    key,
                    MitmEntry {
                        upstream_fingerprint: fingerprint,
                        config: rebuilt.clone(),
                    },
                );
                (rebuilt, UpstreamSeen::First)
            }
        };
        drop(cache);

        Ok(MitmLeaf {
            config,
            upstream: describe_certificate(upstream_leaf),
            seen,
        })
    }

    fn generate_server_config(
        &self,
        server_name: &str,
    ) -> Result<ServerConfig, HarpoonError> {
        let leaf_key = KeyPair::generate()
            .map_err(|e| HarpoonError::Config(format!("generating leaf key: {e}")))?;

        let mut params = CertificateParams::new(vec![server_name.to_string()])
            .map_err(|e| HarpoonError::Config(format!("creating cert params: {e}")))?;

        let mut dn = DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, server_name);
        params.distinguished_name = dn;

        let leaf_cert = params
            .signed_by(&leaf_key, &self.ca_cert, &self.ca_key)
            .map_err(|e| HarpoonError::Config(format!("signing leaf cert: {e}")))?;

        let leaf_cert_der = CertificateDer::from(leaf_cert.der().to_vec());
        let leaf_key_der =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

        let config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf_cert_der, self.ca_cert_der.clone()],
                leaf_key_der,
            )
            .map_err(|e| HarpoonError::Config(format!("building server config: {e}")))?;

        Ok(config)
    }

    fn generate_mitm_server_config(
        &self,
        server_name: &str,
        upstream_leaf: Option<&CertificateDer<'_>>,
        alpn: Option<&[u8]>,
    ) -> Result<ServerConfig, HarpoonError> {
        let leaf_key = KeyPair::generate()
            .map_err(|e| HarpoonError::Config(format!("generating leaf key: {e}")))?;

        let mut params = CertificateParams::new(vec![server_name.to_string()])
            .map_err(|e| HarpoonError::Config(format!("creating cert params: {e}")))?;
        if let Some(upstream) = upstream_leaf.and_then(parse_certificate) {
            params.distinguished_name = clone_subject(upstream.subject(), server_name);
            for san in clone_sans(&upstream) {
                if !params.subject_alt_names.contains(&san) {
                    params.subject_alt_names.push(san);
                }
            }
        } else {
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, server_name);
            params.distinguished_name = dn;
        }
        params.use_authority_key_identifier_extension = true;

        let leaf_cert = params
            .signed_by(&leaf_key, &self.ca_cert, &self.ca_key)
            .map_err(|e| HarpoonError::Config(format!("signing leaf cert: {e}")))?;

        let leaf_cert_der = CertificateDer::from(leaf_cert.der().to_vec());
        let leaf_key_der =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

        let mut config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf_cert_der, self.ca_cert_der.clone()],
                leaf_key_der,
            )
            .map_err(|e| HarpoonError::Config(format!("building server config: {e}")))?;

        // Only the protocol the upstream picked is offered: the two TLS legs
        // must speak the same application protocol.
        config.alpn_protocols = alpn
            .filter(|p| !p.is_empty())
            .map(|p| vec![p.to_vec()])
            .unwrap_or_default();

        Ok(config)
    }
}

impl std::fmt::Debug for CertAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertAuthority")
            .field("cache_size", &self.cache.lock().unwrap().len())
            .finish()
    }
}
