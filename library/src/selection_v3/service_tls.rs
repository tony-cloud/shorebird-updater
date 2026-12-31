//! Transport authority authenticated by the installed build manifest.
use super::{secure_url, spki_pins, Error, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::Value;
use std::{collections::HashSet, sync::Arc};
use ureq::tls::{Certificate, RootCerts, TlsConfig};
use url::{Host, Url};
use x509_parser::{
    asn1_rs::{Header, Length, ToDer},
    certificate::X509Certificate,
    der_parser::der::parse_der_recursive,
    extensions::ParsedExtension,
    prelude::FromDer,
    validate::{Validator, VecLogger, X509StructureValidator},
    x509::X509Version,
};
use yaml_rust2::parser::{Event, Parser};

const CA_KEY: &str = "update_service_ca_der";
const CA_PREFIX: &str = "update_service_ca_der: ";
const MAX_CERTIFICATE_BYTES: usize = 8192;
const MAX_CERTIFICATE_BASE64_BYTES: usize = 10924;
const MAX_COMPILED_YAML_BYTES: usize = 80 * 1024;
const INVALID: Error = Error("invalid_update_service_ca");

#[derive(Debug)]
pub(crate) struct ServiceTrust {
    base: Url,
    private: Option<PrivateRoot>,
    spki_pins: Option<spki_pins::SpkiPinPolicy>,
    pinned_client_config: Option<Arc<rustls::ClientConfig>>,
}

#[derive(Debug)]
struct PrivateRoot {
    der: Vec<u8>,
    tls: TlsConfig,
    not_before: i64,
    not_after: i64,
}

impl ServiceTrust {
    /// Only call with the exact bytes authenticated by the P3 build manifest.
    pub(super) fn admitted(text: &str, base: &str, development: bool) -> Result<Self> {
        super::ensure(text.len() <= MAX_COMPILED_YAML_BYTES, Error::Malformed)?;
        let certificate = ca_scalar(text)?;
        let has_spki_pins = spki_pins::has_spki_pins_declaration(text)?;
        let base_url = parse_base(base, certificate.is_some() || has_spki_pins)?;
        let private = match certificate {
            Some(encoded) => {
                super::ensure(
                    !development
                        && text
                            .lines()
                            .any(|line| line == "security_development_exceptions: false"),
                    INVALID,
                )?;
                Some(PrivateRoot::from_base64(encoded)?)
            }
            None => None,
        };
        let origin = base_url.origin().ascii_serialization();
        let spki_pins = spki_pins::SpkiPinPolicy::admitted_for_origin(text, &origin, development)?;
        let pinned_client_config = match &spki_pins {
            Some(policy) => Some(
                policy.build_pinned_client_config(private.as_ref().map(|r| r.der.as_slice()))?,
            ),
            None => None,
        };
        Ok(Self {
            base: base_url,
            private,
            spki_pins,
            pinned_client_config,
        })
    }

    #[cfg(test)]
    pub(crate) fn admitted_for_test(text: &str, base: &str, development: bool) -> Result<Self> {
        Self::admitted(text, base, development)
    }

    pub(crate) fn control_endpoint(&self, operation: &str) -> String {
        format!(
            "{}/api/v1/patches/{operation}",
            self.base.as_str().trim_end_matches('/'),
        )
    }

    pub(crate) fn origin(&self) -> String {
        self.base.origin().ascii_serialization()
    }

    /// Keep the presign query intact and require raw path equality. URL
    /// normalization would otherwise hide dot segments and escaped traversal.
    pub(crate) fn authorizes_private_delivery(
        &self,
        url: &str,
        native: bool,
        sha256: &str,
    ) -> bool {
        if self.private.is_none() {
            return false;
        }
        let kind = if native { "deliveries" } else { "transports" };
        let prefix = self.base.path().trim_end_matches('/');
        let expected = format!(
            "{}{prefix}/storage/dl/releases/immutable-v3/{kind}/{sha256}",
            self.origin(),
        );
        let path = url.split_once('?').map_or(url, |(path, _)| path);
        path == expected
            && secure_url(&Value::String(url.to_owned()))
                .is_ok_and(|target| target.origin() == self.base.origin())
    }

    pub(crate) fn continues_private_delivery(
        &self,
        location: &str,
        target: &Url,
        native: bool,
        sha256: &str,
    ) -> bool {
        // Prefer the original spelling for absolute destinations. A relative
        // location may supply a new query or a path with ordinary segments.
        let path = location.split_once('?').map_or(location, |(path, _)| path);
        let raw_path_ok = if location.starts_with("https://") {
            self.authorizes_private_delivery(location, native, sha256)
        } else if location.starts_with('?') {
            true
        } else {
            path.strip_prefix('/')
                .unwrap_or(path)
                .split('/')
                .all(unreserved_segment)
        };
        raw_path_ok && self.authorizes_private_delivery(target.as_str(), native, sha256)
    }

    /// Rustls handles the peer chain and identity. The validity interval of
    /// the installed root is checked explicitly before dispatching a request.
    pub(crate) fn private_tls(&self) -> Result<Option<TlsConfig>> {
        self.check_private_time()?;
        Ok(self.private.as_ref().map(|root| root.tls.clone()))
    }

    /// Returns the SPKI-pinned Rustls `ClientConfig` when operator SPKI pins
    /// are declared. Only trusts `update_service_ca_der` when `allow_private_ca`
    /// is true (preserving P4's strict private-CA path authorization boundary);
    /// otherwise verifies against standard WebPKI roots plus the SPKI pin set.
    pub(crate) fn spki_pinned_client_config(
        &self,
        allow_private_ca: bool,
    ) -> Result<Option<Arc<rustls::ClientConfig>>> {
        let Some(policy) = &self.spki_pins else {
            return Ok(None);
        };
        if allow_private_ca {
            self.check_private_time()?;
            return Ok(self.pinned_client_config.clone());
        }
        if self.private.is_none() {
            return Ok(self.pinned_client_config.clone());
        }
        Ok(Some(policy.build_pinned_client_config(None)?))
    }

    /// True only when operator SPKI pins are declared AND `target_url` matches
    /// the authenticated first-party origin. Public/external origins keep
    /// ordinary WebPKI CA trust.
    pub(crate) fn applies_spki_pins(&self, target_url: &str) -> bool {
        self.spki_pins
            .as_ref()
            .is_some_and(|policy| policy.applies_to_url(target_url))
    }

    #[cfg(test)]
    pub(crate) fn spki_pins(&self) -> Option<&spki_pins::SpkiPinPolicy> {
        self.spki_pins.as_ref()
    }

    pub(crate) fn check_private_time(&self) -> Result<()> {
        let Some(root) = &self.private else {
            return Ok(());
        };
        let now = i64::try_from(crate::time::unix_timestamp()).map_err(|_| INVALID)?;
        super::ensure(root.valid_at(now), Error("update_service_ca_expired"))
    }
}

fn parse_base(input: &str, canonical: bool) -> Result<Url> {
    let url = secure_url(&Value::String(input.to_owned()))?;
    super::ensure(url.query().is_none(), INVALID)?;
    if !canonical {
        return Ok(url);
    }
    let origin = url.origin().ascii_serialization();
    let suffix = input.strip_prefix(&origin).ok_or(INVALID)?;
    super::ensure(url.port() != Some(0), INVALID)?;
    if !suffix.is_empty() {
        let path = suffix.strip_prefix('/').ok_or(INVALID)?;
        let path = path.strip_suffix('/').unwrap_or(path);
        super::ensure(
            (path.is_empty() && suffix == "/")
                || (!path.is_empty() && path.split('/').all(unreserved_segment)),
            INVALID,
        )?;
    }
    if let Some(Host::Domain(host)) = url.host() {
        super::ensure(
            host.len() <= 253
                && host.split('.').all(|label| {
                    let label = label.as_bytes();
                    (1..=63).contains(&label.len())
                        && label[0].is_ascii_alphanumeric()
                        && label[label.len() - 1].is_ascii_alphanumeric()
                        && label
                            .iter()
                            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
                }),
            INVALID,
        )?;
    }
    Ok(url)
}

fn unreserved_segment(segment: &str) -> bool {
    !matches!(segment, "" | "." | "..")
        && segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

fn check_der_headers(mut bytes: &[u8], depth: usize) -> Result<()> {
    super::ensure(depth < 16, INVALID)?;
    while !bytes.is_empty() {
        let (data, header) = Header::from_der(bytes).map_err(|_| INVALID)?;
        let canonical = Header::new(
            header.class(),
            header.constructed(),
            header.tag(),
            header.length(),
        )
        .to_der_vec()
        .map_err(|_| INVALID)?;
        // The ASN.1 parser accepts some non-minimal lengths. Compare the
        // original header with the maintained encoder's canonical spelling.
        super::ensure(
            bytes.get(..bytes.len() - data.len()) == Some(canonical.as_slice()),
            INVALID,
        )?;
        let Length::Definite(length) = header.length() else {
            return Err(INVALID);
        };
        let (value, rest) = data.split_at_checked(length).ok_or(INVALID)?;
        if header.constructed() {
            check_der_headers(value, depth + 1)?;
        }
        bytes = rest;
    }
    Ok(())
}

impl PrivateRoot {
    fn valid_at(&self, now: i64) -> bool {
        self.not_before <= now && now < self.not_after
    }

    fn from_base64(encoded: &str) -> Result<Self> {
        super::ensure(
            !encoded.is_empty() && encoded.len() <= MAX_CERTIFICATE_BASE64_BYTES,
            INVALID,
        )?;
        let der = STANDARD.decode(encoded).map_err(|_| INVALID)?;
        super::ensure(
            !der.is_empty()
                && der.len() <= MAX_CERTIFICATE_BYTES
                && STANDARD.encode(&der) == encoded,
            INVALID,
        )?;
        check_der_headers(&der, 0)?;
        let (rest, certificate) = X509Certificate::from_der(&der).map_err(|_| INVALID)?;
        super::ensure(
            rest.is_empty()
                && certificate.version() == X509Version::V3
                && certificate.issuer() == certificate.subject()
                && certificate.tbs_certificate.signature == certificate.signature_algorithm
                && certificate.signature_value.unused_bits == 0,
            INVALID,
        )?;
        certificate.extensions_map().map_err(|_| INVALID)?;
        super::ensure(
            X509StructureValidator.validate(&certificate, &mut VecLogger::default())
                && certificate.extensions().iter().all(|extension| {
                    // A trust anchor cannot safely retain these restrictions
                    // after a TLS library converts the certificate to an anchor.
                    let allowed = match extension.parsed_extension() {
                        ParsedExtension::BasicConstraints(_) | ParsedExtension::KeyUsage(_) => true,
                        ParsedExtension::NameConstraints(_)
                        | ParsedExtension::ExtendedKeyUsage(_)
                        | ParsedExtension::PolicyConstraints(_)
                        | ParsedExtension::PolicyMappings(_)
                        | ParsedExtension::InhibitAnyPolicy(_) => false,
                        _ => !extension.critical,
                    };
                    allowed
                        && check_der_headers(extension.value, 0).is_ok()
                        && parse_der_recursive(extension.value, 16)
                            .is_ok_and(|(rest, _)| rest.is_empty())
                }),
            INVALID,
        )?;
        let constraints = certificate.basic_constraints().map_err(|_| INVALID)?;
        let usage = certificate.key_usage().map_err(|_| INVALID)?;
        super::ensure(
            constraints.is_some_and(|extension| {
                extension.value.ca && extension.value.path_len_constraint.is_none()
            }) && usage.is_none_or(|extension| extension.value.key_cert_sign()),
            INVALID,
        )?;
        certificate.verify_signature(None).map_err(|_| INVALID)?;
        let not_before = certificate.validity().not_before.timestamp();
        let not_after = certificate.validity().not_after.timestamp();
        super::ensure(not_before < not_after, INVALID)?;
        let trust_anchor = Certificate::from_der(&der).to_owned();
        let tls = TlsConfig::builder()
            .root_certs(RootCerts::new_with_certs(&[trust_anchor]))
            .build();
        Ok(Self {
            der,
            tls,
            not_before,
            not_after,
        })
    }
}

#[derive(Clone, Copy)]
enum Frame {
    Sequence,
    Mapping { key: bool },
}

fn next_is_key(frames: &mut [Frame]) -> bool {
    match frames.last_mut() {
        Some(Frame::Mapping { key }) => {
            let previous = *key;
            *key = !previous;
            previous
        }
        _ => false,
    }
}

/// Decode keys without constructing a YAML graph or expanding aliases. A CA
/// declaration must agree with the compiler's exact physical line.
fn ca_scalar(text: &str) -> Result<Option<&str>> {
    let mut raw_lines = text.lines().filter_map(|line| line.strip_prefix(CA_PREFIX));
    let raw = raw_lines.next();
    super::ensure(raw_lines.next().is_none(), INVALID)?;
    let mut parser = Parser::new_from_str(text);
    let mut frames = Vec::new();
    let mut anchors = HashSet::new();
    let mut ca_key_seen = false;
    let mut ca_value_seen = false;
    let mut documents = 0;
    let mut alias_or_tag = false;
    loop {
        let (event, marker) = parser.next_token().map_err(|_| Error::Malformed)?;
        if ca_key_seen && !ca_value_seen {
            let Event::Scalar(value, _, 0, None) = &event else {
                return Err(INVALID);
            };
            super::ensure(Some(value.as_str()) == raw, INVALID)?;
            ca_value_seen = true;
        }
        let mapping_start = matches!(&event, Event::MappingStart(..));
        match event {
            Event::StreamEnd => break,
            Event::DocumentStart => documents += 1,
            Event::MappingStart(anchor, tag) | Event::SequenceStart(anchor, tag) => {
                next_is_key(&mut frames);
                alias_or_tag |= anchor != 0 || tag.is_some();
                frames.push(if mapping_start {
                    Frame::Mapping { key: true }
                } else {
                    Frame::Sequence
                });
                super::ensure(frames.len() <= 16, Error::Malformed)?;
            }
            Event::MappingEnd | Event::SequenceEnd => {
                frames.pop();
            }
            Event::Scalar(value, _, anchor, tag) => {
                let is_key = next_is_key(&mut frames);
                alias_or_tag |= anchor != 0 || tag.is_some();
                if value.eq_ignore_ascii_case(CA_KEY) {
                    if anchor != 0 {
                        anchors.insert(anchor);
                    }
                    if is_key {
                        super::ensure(
                            !ca_key_seen
                                && frames.len() == 1
                                && value == CA_KEY
                                && marker.col() == 0
                                && marker
                                    .line()
                                    .checked_sub(1)
                                    .and_then(|n| text.lines().nth(n))
                                    .and_then(|line| line.strip_prefix(CA_PREFIX))
                                    .is_some(),
                            INVALID,
                        )?;
                        ca_key_seen = true;
                    }
                }
            }
            Event::Alias(anchor) => {
                let is_key = next_is_key(&mut frames);
                alias_or_tag = true;
                super::ensure(!is_key || !anchors.contains(&anchor), INVALID)?;
            }
            _ => (),
        }
    }
    if ca_key_seen || raw.is_some() {
        super::ensure(ca_value_seen && documents == 1 && !alias_or_tag, INVALID)?;
    }
    Ok(raw)
}

/// Legacy packages cannot declare a v3 transport anchor. Keep the legacy
/// reader's historical behavior for unrelated configuration syntax.
pub(crate) fn reject_other_protocol_ca(text: &str) -> Result<()> {
    match ca_scalar(text) {
        Ok(None) => Ok(()),
        Err(Error::Malformed) if !text.to_ascii_lowercase().contains(CA_KEY) => Ok(()),
        _ => Err(INVALID),
    }
}

#[cfg(test)]
pub(super) mod tests;
