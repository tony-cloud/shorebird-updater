//! Operator-configured first-party SPKI pinning policy for selection protocol 3 (P5).
//!
//! SPKI pinning is strictly additive on top of normal X.509 chain and hostname
//! validation and is scoped exclusively to the authenticated first-party
//! `base_url` origin. Public dependency origins keep ordinary WebPKI CA trust.

use super::{ensure, Error, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use rustls::{
    client::{
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        WebPkiServerVerifier,
    },
    CertificateError, ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore,
    SignatureScheme,
};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};
use std::{collections::HashSet, sync::Arc};
use url::Url;
use x509_parser::{certificate::X509Certificate, prelude::FromDer};
use yaml_rust2::parser::{Event, Parser};

pub(crate) const SPKI_PINS_KEY: &str = "update_service_spki_pins";
const SPKI_PINS_PREFIX: &str = "update_service_spki_pins: ";
const PIN_PREFIX: &str = "sha256/";
const MIN_PINS: usize = 2;
const MAX_PINS: usize = 8;
const MAX_PINS_SCALAR_BYTES: usize = 512;
const INVALID_PINS: Error = Error("invalid_update_service_spki_pins");
pub(crate) const PIN_MISMATCH: Error = Error("update_service_spki_pin_mismatch");

/// Authenticated first-party SPKI pin set bound to one canonical HTTPS origin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SpkiPinPolicy {
    origin: String,
    pins: Vec<[u8; 32]>,
}

impl SpkiPinPolicy {
    /// Parse and validate an optional `update_service_spki_pins` declaration
    /// from the exact YAML prefix authenticated by the P3 build manifest.
    #[cfg(test)]
    pub(crate) fn admitted(text: &str, base: &str, development: bool) -> Result<Option<Self>> {
        let trust = super::service_tls::ServiceTrust::admitted(text, base, development)?;
        Ok(trust.spki_pins().cloned())
    }

    /// Parse and validate an optional `update_service_spki_pins` declaration
    /// for an already-validated canonical HTTPS origin.
    pub(crate) fn admitted_for_origin(
        text: &str,
        origin: &str,
        development: bool,
    ) -> Result<Option<Self>> {
        let Some(raw) = pins_scalar(text)? else {
            return Ok(None);
        };
        ensure(
            !development
                && text
                    .lines()
                    .any(|line| line == "security_development_exceptions: false"),
            INVALID_PINS,
        )?;
        let pins = parse_pins(raw)?;
        Ok(Some(Self {
            origin: origin.to_owned(),
            pins,
        }))
    }

    /// Build a Rustls `ClientConfig` that enforces standard X.509 chain +
    /// hostname validation FIRST (against `private_ca_der` if provided, or
    /// WebPKI roots otherwise) and then requires the leaf or a verified
    /// intermediate to match a configured SPKI SHA-256 pin.
    pub(crate) fn build_pinned_client_config(
        &self,
        private_ca_der: Option<&[u8]>,
    ) -> Result<Arc<ClientConfig>> {
        let roots = match private_ca_der {
            Some(der) => {
                let mut store = RootCertStore::empty();
                store
                    .add(CertificateDer::from(der.to_vec()))
                    .map_err(|_| INVALID_PINS)?;
                store
            }
            None => RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            },
        };
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let roots = Arc::new(roots);
        let webpki = WebPkiServerVerifier::builder_with_provider(roots.clone(), provider.clone())
            .build()
            .map_err(|_| INVALID_PINS)?;
        let verifier = Arc::new(PinnedServerCertVerifier {
            inner: webpki,
            roots,
            algorithms: provider.signature_verification_algorithms,
            policy: self.clone(),
        });
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| INVALID_PINS)?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        Ok(Arc::new(config))
    }

    /// Construct a policy directly for a validated HTTPS origin and pin set
    /// (requires at least current + backup pin).
    #[cfg(test)]
    pub(crate) fn from_pins(origin: &str, raw_pins: &str) -> Result<Self> {
        let url = Url::parse(origin).map_err(|_| INVALID_PINS)?;
        ensure(url.scheme() == "https" && url.host().is_some(), INVALID_PINS)?;
        Ok(Self {
            origin: url.origin().ascii_serialization(),
            pins: parse_pins(raw_pins)?,
        })
    }

    /// SPKI pins apply ONLY to the configured first-party update/key origin.
    /// Public dependency services and external storage origins keep ordinary CA trust.
    pub(crate) fn applies_to_url(&self, target: &str) -> bool {
        Url::parse(target)
            .ok()
            .is_some_and(|u| u.scheme() == "https" && u.origin().ascii_serialization() == self.origin)
    }

    pub(crate) fn pins(&self) -> &[[u8; 32]] {
        &self.pins
    }
}

/// Compute SHA-256 of the DER-encoded SubjectPublicKeyInfo of an X.509 certificate.
pub(crate) fn spki_sha256(cert_der: &[u8]) -> Result<[u8; 32]> {
    let (rest, cert) = X509Certificate::from_der(cert_der).map_err(|_| INVALID_PINS)?;
    ensure(rest.is_empty(), INVALID_PINS)?;
    let spki_der = cert.public_key().raw;
    ensure(!spki_der.is_empty(), INVALID_PINS)?;
    let digest = Sha256::digest(spki_der);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

/// Format an SPKI SHA-256 digest in canonical `sha256/<base64>` notation.
#[cfg(test)]
pub(crate) fn format_pin(digest: &[u8; 32]) -> String {
    format!("{PIN_PREFIX}{}", STANDARD.encode(digest))
}

fn parse_pins(raw: &str) -> Result<Vec<[u8; 32]>> {
    ensure(
        !raw.is_empty() && raw.len() <= MAX_PINS_SCALAR_BYTES && raw.is_ascii(),
        INVALID_PINS,
    )?;
    let mut pins = Vec::new();
    let mut seen = HashSet::new();
    for part in raw.split(',') {
        let b64 = part.strip_prefix(PIN_PREFIX).ok_or(INVALID_PINS)?;
        ensure(b64.len() == 44, INVALID_PINS)?;
        let decoded = STANDARD.decode(b64).map_err(|_| INVALID_PINS)?;
        ensure(
            decoded.len() == 32 && STANDARD.encode(&decoded) == b64,
            INVALID_PINS,
        )?;
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&decoded);
        ensure(seen.insert(digest), INVALID_PINS)?;
        pins.push(digest);
    }
    ensure(
        (MIN_PINS..=MAX_PINS).contains(&pins.len()),
        INVALID_PINS,
    )?;
    Ok(pins)
}

#[derive(Clone, Copy)]
enum Frame {
    Sequence,
    Mapping { key: bool },
}

fn next_is_key(frames: &mut [Frame]) -> bool {
    match frames.last_mut() {
        Some(Frame::Mapping { key }) => {
            let prev = *key;
            *key = !prev;
            prev
        }
        _ => false,
    }
}

fn pins_scalar(text: &str) -> Result<Option<&str>> {
    let mut raw_lines = text
        .lines()
        .filter_map(|line| line.strip_prefix(SPKI_PINS_PREFIX));
    let raw = raw_lines.next();
    ensure(raw_lines.next().is_none(), INVALID_PINS)?;
    let mut parser = Parser::new_from_str(text);
    let mut frames = Vec::new();
    let mut anchors = HashSet::new();
    let mut key_seen = false;
    let mut value_seen = false;
    let mut documents = 0;
    let mut alias_or_tag = false;
    loop {
        let (event, marker) = parser.next_token().map_err(|_| Error::Malformed)?;
        if key_seen && !value_seen {
            let Event::Scalar(value, _, 0, None) = &event else {
                return Err(INVALID_PINS);
            };
            ensure(Some(value.as_str()) == raw, INVALID_PINS)?;
            value_seen = true;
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
                ensure(frames.len() <= 16, Error::Malformed)?;
            }
            Event::MappingEnd | Event::SequenceEnd => {
                frames.pop();
            }
            Event::Scalar(value, _, anchor, tag) => {
                let is_key = next_is_key(&mut frames);
                alias_or_tag |= anchor != 0 || tag.is_some();
                if value.eq_ignore_ascii_case(SPKI_PINS_KEY) {
                    if anchor != 0 {
                        anchors.insert(anchor);
                    }
                    if is_key {
                        ensure(
                            !key_seen
                                && frames.len() == 1
                                && value == SPKI_PINS_KEY
                                && marker.col() == 0
                                && marker
                                    .line()
                                    .checked_sub(1)
                                    .and_then(|n| text.lines().nth(n))
                                    .and_then(|line| line.strip_prefix(SPKI_PINS_PREFIX))
                                    .is_some(),
                            INVALID_PINS,
                        )?;
                        key_seen = true;
                    }
                }
            }
            Event::Alias(anchor) => {
                let is_key = next_is_key(&mut frames);
                alias_or_tag = true;
                ensure(!is_key || !anchors.contains(&anchor), INVALID_PINS)?;
            }
            _ => (),
        }
    }
    if key_seen || raw.is_some() {
        ensure(value_seen && documents == 1 && !alias_or_tag, INVALID_PINS)?;
    }
    Ok(raw)
}

/// Returns true if the YAML contains a valid top-level `update_service_spki_pins`
/// declaration (or propagates an error if malformed).
pub(crate) fn has_spki_pins_declaration(text: &str) -> Result<bool> {
    Ok(pins_scalar(text)?.is_some())
}

/// Legacy and non-protocol-3 packages cannot declare `update_service_spki_pins`.
pub(crate) fn reject_other_protocol_spki_pins(text: &str) -> Result<()> {
    match pins_scalar(text) {
        Ok(None) => Ok(()),
        Err(Error::Malformed) if !text.to_ascii_lowercase().contains(SPKI_PINS_KEY) => Ok(()),
        _ => Err(INVALID_PINS),
    }
}

/// Rustls `ServerCertVerifier` enforcing standard WebPKI/CA chain + hostname
/// verification BEFORE checking the operator-configured SPKI SHA-256 pin set.
#[derive(Debug)]
struct PinnedServerCertVerifier {
    inner: Arc<WebPkiServerVerifier>,
    roots: Arc<RootCertStore>,
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
    policy: SpkiPinPolicy,
}

impl PinnedServerCertVerifier {
    fn verify_pins(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<()> {
        if self.policy.pins().contains(&spki_sha256(end_entity)?) {
            return Ok(());
        }
        if intermediates.is_empty() {
            return Err(PIN_MISMATCH);
        }

        // Rustls discards WebPKI's chosen path. Rebuild it with the same inputs
        // only on a leaf miss. A peer may send extra certificates, including roots.
        let leaf = webpki::EndEntityCert::try_from(end_entity).map_err(|_| INVALID_PINS)?;
        let path = leaf
            .verify_for_usage(
                self.algorithms.all,
                &self.roots.roots,
                intermediates,
                now,
                webpki::KeyUsage::server_auth(),
                None,
                None,
            )
            .map_err(|_| INVALID_PINS)?;
        for cert in path.intermediate_certificates() {
            if self.policy.pins().contains(&spki_sha256(&cert.der())?) {
                return Ok(());
            }
        }
        Err(PIN_MISMATCH)
    }
}

impl ServerCertVerifier for PinnedServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        self.verify_pins(end_entity, intermediates, now)
            .map_err(|err| {
                TlsError::InvalidCertificate(CertificateError::Other(rustls::OtherError(
                    Arc::new(err),
                )))
            })?;
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::selection_v3::service_tls;
    use rustls::{
        pki_types::{pem::PemObject, PrivateKeyDer},
        time_provider::TimeProvider,
        ClientConnection, ServerConfig, ServerConnection,
    };
    use std::{fs, io::Cursor, time::Duration};

    // Valid point inside the testdata/first-party-tls certificate validity windows.
    const TEST_NOW: u64 = 1_796_256_000; // 2026-12-03T00:00:00Z

    #[derive(Debug)]
    struct FrozenClock(u64);
    impl TimeProvider for FrozenClock {
        fn current_time(&self) -> Option<UnixTime> {
            Some(UnixTime::since_unix_epoch(Duration::from_secs(self.0)))
        }
    }

    fn cert_bytes(name: &str) -> Vec<u8> {
        fs::read(
            crate::test_manifest_dir()
                .join("testdata/first-party-tls/certificates")
                .join(name),
        )
        .unwrap()
    }

    fn handshake(
        ca_der: &[u8],
        leaf_pem: &[u8],
        key_pem: &[u8],
        server_name: &str,
        policy: Option<SpkiPinPolicy>,
    ) -> std::result::Result<(), TlsError> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut client_cfg = match policy {
            Some(policy) => policy.build_pinned_client_config(Some(ca_der)).unwrap(),
            None => {
                let mut roots = RootCertStore::empty();
                roots.add(CertificateDer::from(ca_der.to_vec())).unwrap();
                Arc::new(
                    ClientConfig::builder_with_provider(provider.clone())
                        .with_safe_default_protocol_versions()
                        .unwrap()
                        .with_root_certificates(roots)
                        .with_no_client_auth(),
                )
            }
        };
        Arc::get_mut(&mut client_cfg).unwrap().time_provider = Arc::new(FrozenClock(TEST_NOW));
        let server_cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                CertificateDer::pem_slice_iter(leaf_pem)
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .unwrap(),
                PrivateKeyDer::from_pem_slice(key_pem).unwrap(),
            )
            .unwrap();
        let mut client = ClientConnection::new(
            client_cfg,
            ServerName::try_from(server_name.to_owned()).unwrap(),
        )
        .unwrap();
        let mut server = ServerConnection::new(Arc::new(server_cfg)).unwrap();
        for _ in 0..16 {
            let mut to_server = Vec::new();
            client.write_tls(&mut to_server).unwrap();
            if !to_server.is_empty() {
                server.read_tls(&mut Cursor::new(to_server)).unwrap();
                server.process_new_packets()?;
            }
            let mut to_client = Vec::new();
            server.write_tls(&mut to_client).unwrap();
            if !to_client.is_empty() {
                client.read_tls(&mut Cursor::new(to_client)).unwrap();
                client.process_new_packets()?;
            }
            if !(server.is_handshaking() || client.is_handshaking()) {
                return Ok(());
            }
        }
        panic!("TLS handshake did not complete");
    }

    #[test]
    fn spki_pin_policy_requires_current_and_backup_pins_and_hardened_yaml() {
        let pin1 = format_pin(&spki_sha256(&cert_bytes("dns-leaf.der")).unwrap());
        let pin2 = format_pin(&spki_sha256(&cert_bytes("dns-ip-leaf.der")).unwrap());
        let base = "https://p4-update.example.test";

        // Absent is valid (ordinary CA trust).
        let no_pins = format!("base_url: {base}\nsecurity_development_exceptions: false\n");
        assert_eq!(SpkiPinPolicy::admitted(&no_pins, base, false).unwrap(), None);

        // Two distinct pins (current + backup) admitted.
        let valid_yaml = format!(
            "base_url: {base}\nsecurity_development_exceptions: false\n{SPKI_PINS_PREFIX}{pin1},{pin2}\n"
        );
        let policy = SpkiPinPolicy::admitted(&valid_yaml, base, false)
            .unwrap()
            .expect("expected admitted SPKI pin policy");
        assert_eq!(policy.pins().len(), 2);
        assert!(policy.applies_to_url("https://p4-update.example.test/api/v1/patches/check"));
        assert!(!policy.applies_to_url("https://storage.googleapis.com/flutter/artifact.zip"));
        assert!(!policy.applies_to_url("http://p4-update.example.test/api/v1/patches/check"));

        // Single pin refused (must have backup pin).
        let single_yaml = format!(
            "base_url: {base}\nsecurity_development_exceptions: false\n{SPKI_PINS_PREFIX}{pin1}\n"
        );
        assert_eq!(
            SpkiPinPolicy::admitted(&single_yaml, base, false),
            Err(INVALID_PINS)
        );

        // Duplicate pins refused.
        let dup_yaml = format!(
            "base_url: {base}\nsecurity_development_exceptions: false\n{SPKI_PINS_PREFIX}{pin1},{pin1}\n"
        );
        assert_eq!(
            SpkiPinPolicy::admitted(&dup_yaml, base, false),
            Err(INVALID_PINS)
        );

        // Development exceptions refused.
        assert_eq!(
            SpkiPinPolicy::admitted(&valid_yaml, base, true),
            Err(INVALID_PINS)
        );

        // Malformed prefix refused.
        let bad_prefix = format!(
            "base_url: {base}\nsecurity_development_exceptions: false\n{SPKI_PINS_PREFIX}sha1/AAAA,{pin2}\n"
        );
        assert_eq!(
            SpkiPinPolicy::admitted(&bad_prefix, base, false),
            Err(INVALID_PINS)
        );
    }

    #[test]
    fn spki_pinning_accepts_only_the_leaf_or_a_verified_intermediate() {
        let root = cert_bytes("update-ca.der");
        let leaf = cert_bytes("ip-leaf.pem");
        let key = cert_bytes("ip-leaf-key.pem");
        // This cross-signed P4 test certificate uses the public fixture parameters
        // certificate("provider-ca", issuer="update-ca", ca=True, path_length=0).
        let intermediate = include_bytes!("../../testdata/provider-intermediate.pem");
        let intermediate_der = CertificateDer::from_pem_slice(intermediate).unwrap();
        let pin = |cert: &[u8]| format_pin(&spki_sha256(cert).unwrap());
        let policy = |current: &str, backup: &str| {
            SpkiPinPolicy::from_pins("https://127.0.0.1", &format!("{current},{backup}")).unwrap()
        };
        let intermediate_pin = pin(&intermediate_der);
        let backup = pin(&cert_bytes("dns-leaf.der"));
        let leaf_pin = pin(&cert_bytes("ip-leaf.der"));
        let overlap = policy(&intermediate_pin, &leaf_pin);
        let host = "127.0.0.1";

        // The same intermediate is necessary for the provider leaf and unused for the IP leaf.
        let provider_chain = [cert_bytes("provider-ip-leaf.pem"), intermediate.to_vec()].concat();
        handshake(
            &root,
            &provider_chain,
            &cert_bytes("provider-ip-leaf-key.pem"),
            host,
            Some(overlap.clone()),
        )
        .expect("a verified intermediate may satisfy the pin");

        let direct_chain = [leaf, intermediate.to_vec(), cert_bytes("update-ca.pem")].concat();
        for unused in [intermediate_pin, pin(&root)] {
            let error = handshake(
                &root,
                &direct_chain,
                &key,
                host,
                Some(policy(&unused, &backup)),
            )
            .expect_err("neither an unused certificate nor a root may satisfy the pin");
            assert!(error.to_string().contains(PIN_MISMATCH.0), "{error}");
        }
        handshake(&root, &direct_chain, &key, host, Some(overlap))
            .expect("a backup leaf pin still matches when the peer sends extra certificates");
    }

    #[test]
    fn spki_pinning_enforces_chain_hostname_overlap_retirement_and_recovery() {
        let update_ca = cert_bytes("update-ca.der");
        let dns_leaf_pem = cert_bytes("dns-leaf.pem");
        let dns_leaf_key = cert_bytes("dns-leaf-key.pem");
        let ip_leaf_pem = cert_bytes("ip-leaf.pem");
        let ip_leaf_key = cert_bytes("ip-leaf-key.pem");
        let foreign_leaf_pem = cert_bytes("foreign-leaf.pem");
        let foreign_leaf_key = cert_bytes("foreign-leaf-key.pem");
        let wrong_ca_leaf_pem = cert_bytes("wrong-ca-leaf.pem");
        let wrong_ca_leaf_key = cert_bytes("wrong-ca-leaf-key.pem");

        let pin_current = format_pin(&spki_sha256(&cert_bytes("dns-leaf.der")).unwrap());
        let pin_backup = format_pin(&spki_sha256(&cert_bytes("ip-leaf.der")).unwrap());
        let pin_next = format_pin(&spki_sha256(&cert_bytes("foreign-leaf.der")).unwrap());
        let pin_wrong_ca = format_pin(&spki_sha256(&cert_bytes("wrong-ca-leaf.der")).unwrap());

        // Matching the leaf pin cannot override a wrong issuer or hostname.
        let wrong_ca_policy = SpkiPinPolicy::from_pins(
            "https://127.0.0.1",
            &format!("{pin_wrong_ca},{pin_backup}"),
        )
        .unwrap();
        let wrong_ca = handshake(
            &update_ca,
            &wrong_ca_leaf_pem,
            &wrong_ca_leaf_key,
            "127.0.0.1",
            Some(wrong_ca_policy),
        );
        assert!(matches!(
            wrong_ca,
            Err(TlsError::InvalidCertificate(CertificateError::UnknownIssuer))
        ));

        let wrong_host_policy = SpkiPinPolicy::from_pins(
            "https://p4-update.example.test",
            &format!("{pin_next},{pin_backup}"),
        )
        .unwrap();
        let wrong_host = handshake(
            &update_ca,
            &foreign_leaf_pem,
            &foreign_leaf_key,
            "p4-update.example.test",
            Some(wrong_host_policy),
        );
        assert!(matches!(
            wrong_host,
            Err(TlsError::InvalidCertificate(
                CertificateError::NotValidForNameContext { .. }
            ))
        ));

        // 2. Active current + backup policy accepts current key.
        let active_policy = SpkiPinPolicy::from_pins(
            "https://p4-update.example.test",
            &format!("{pin_current},{pin_backup}"),
        )
        .unwrap();
        handshake(
            &update_ca,
            &dns_leaf_pem,
            &dns_leaf_key,
            "p4-update.example.test",
            Some(active_policy.clone()),
        )
        .expect("current pinned key must succeed");

        // 3. Overlap window: server rotates to backup key while both pins are active.
        handshake(
            &update_ca,
            &ip_leaf_pem,
            &ip_leaf_key,
            "127.0.0.1",
            Some(active_policy.clone()),
        )
        .expect("backup pinned key must succeed during overlap");

        // 4. Failure on unpinned key (valid CA + matching hostname, but unpinned SPKI).
        let mismatch_err = handshake(
            &update_ca,
            &foreign_leaf_pem,
            &foreign_leaf_key,
            "p4-foreign.example.test",
            Some(active_policy.clone()),
        )
        .expect_err("valid CA cert with unpinned SPKI must be rejected");
        assert!(
            mismatch_err.to_string().contains("update_service_spki_pin_mismatch"),
            "unexpected error: {mismatch_err}"
        );

        // 5. Recovery: switching server back to pinned key succeeds immediately.
        handshake(
            &update_ca,
            &dns_leaf_pem,
            &dns_leaf_key,
            "p4-update.example.test",
            Some(active_policy),
        )
        .expect("switching back to pinned key must recover");

        // 6. Retirement: old current pin removed, backup promoted + new backup added.
        let retired_policy = SpkiPinPolicy::from_pins(
            "https://p4-update.example.test",
            &format!("{pin_backup},{pin_next}"),
        )
        .unwrap();
        assert!(
            handshake(
                &update_ca,
                &dns_leaf_pem,
                &dns_leaf_key,
                "p4-update.example.test",
                Some(retired_policy.clone()),
            )
            .is_err(),
            "retired pin must be rejected even with valid CA and hostname"
        );
        handshake(
            &update_ca,
            &ip_leaf_pem,
            &ip_leaf_key,
            "127.0.0.1",
            Some(retired_policy),
        )
        .expect("promoted backup pin must remain accepted after retirement");

        // 7. Public/external origins keep ordinary CA trust (no first-party SPKI pins).
        handshake(
            &update_ca,
            &foreign_leaf_pem,
            &foreign_leaf_key,
            "p4-foreign.example.test",
            None,
        )
        .expect("ordinary CA trust must accept valid non-first-party server");
    }

    #[test]
    #[serial_test::serial]
    fn live_ureq_pinned_connector_enforces_spki_and_private_ca_boundary() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let previous = crate::time::unix_timestamp();
        mock_instant::global::MockClock::set_system_time(Duration::from_secs(1893456000));

        let update_ca = cert_bytes("update-ca.der");
        let ip_leaf_pem = cert_bytes("ip-leaf.pem");
        let ip_leaf_key = cert_bytes("ip-leaf-key.pem");
        let foreign_leaf_pem = cert_bytes("foreign-leaf.pem");
        let foreign_leaf_key = cert_bytes("foreign-leaf-key.pem");

        let ip_der = CertificateDer::from_pem_slice(&ip_leaf_pem).unwrap();
        let foreign_der = CertificateDer::from_pem_slice(&foreign_leaf_pem).unwrap();
        let pin_ip = format_pin(&spki_sha256(ip_der.as_ref()).unwrap());
        let pin_foreign = format_pin(&spki_sha256(foreign_der.as_ref()).unwrap());
        let pin_backup = format_pin(&[0x42u8; 32]);

        let spawn_https_once = |leaf_pem: Vec<u8>, key_pem: Vec<u8>| -> (u16, std::thread::JoinHandle<()>) {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let server_cfg = Arc::new(
                ServerConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(
                        CertificateDer::pem_slice_iter(&leaf_pem)
                            .collect::<std::result::Result<Vec<_>, _>>()
                            .unwrap(),
                        PrivateKeyDer::from_pem_slice(&key_pem).unwrap(),
                    )
                    .unwrap(),
            );
            let handle = std::thread::spawn(move || {
                if let Ok((mut stream, _)) = listener.accept() {
                    let conn = ServerConnection::new(server_cfg).unwrap();
                    let mut tls = rustls::StreamOwned::new(conn, &mut stream);
                    let mut buf = [0u8; 1024];
                    if tls.read(&mut buf).is_ok() {
                        let _ = tls.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        );
                        let _ = tls.flush();
                    }
                }
            });
            (port, handle)
        };

        // 1. Live ureq HTTPS request with matching IP leaf SPKI pin + private CA succeeds.
        let (port_ok, h_ok) = spawn_https_once(ip_leaf_pem.clone(), ip_leaf_key.clone());
        let base_ok = format!("https://127.0.0.1:{port_ok}");
        let yaml_ok = format!(
            "app_id: app\nbase_url: {base_ok}\nselection_protocol: 3\nsecurity_development_exceptions: false\nupdate_service_ca_der: {}\nupdate_service_spki_pins: {pin_ip},{pin_backup}\n",
            STANDARD.encode(&update_ca)
        );
        let trust_ok = service_tls::ServiceTrust::admitted(&yaml_ok, &base_ok, false).unwrap();
        assert!(trust_ok.applies_spki_pins(&format!("{base_ok}/api/v1/patches/check")));
        assert!(!trust_ok.applies_spki_pins("https://storage.googleapis.com/download.flutter.io"));
        let agent_ok = crate::network::bounded_agent_with_service_tls(
            crate::security::TransportRule::HttpsOnly,
            Duration::from_secs(5),
            trust_ok.private_tls().unwrap(),
            trust_ok.spki_pinned_client_config(true).unwrap(),
        );
        let body = agent_ok
            .get(&format!("{base_ok}/health"))
            .call()
            .expect("matching live SPKI pin + private CA must succeed")
            .into_body()
            .read_to_string()
            .unwrap();
        assert_eq!(body, "ok");
        h_ok.join().unwrap();

        // 2. Live ureq HTTPS request with valid CA + valid IP SAN but UNPINNED SPKI fails closed.
        let (port_bad, h_bad) = spawn_https_once(ip_leaf_pem.clone(), ip_leaf_key.clone());
        let base_bad = format!("https://127.0.0.1:{port_bad}");
        let yaml_bad = format!(
            "app_id: app\nbase_url: {base_bad}\nselection_protocol: 3\nsecurity_development_exceptions: false\nupdate_service_ca_der: {}\nupdate_service_spki_pins: {pin_foreign},{pin_backup}\n",
            STANDARD.encode(&update_ca)
        );
        let trust_bad = service_tls::ServiceTrust::admitted(&yaml_bad, &base_bad, false).unwrap();
        let agent_bad = crate::network::bounded_agent_with_service_tls(
            crate::security::TransportRule::HttpsOnly,
            Duration::from_secs(5),
            trust_bad.private_tls().unwrap(),
            trust_bad.spki_pinned_client_config(true).unwrap(),
        );
        assert!(
            agent_bad.get(&format!("{base_bad}/health")).call().is_err(),
            "unpinned SPKI over live TCP TLS must be rejected"
        );
        h_bad.join().unwrap();

        // 3. Unauthorized path with allow_private_ca=false must NOT trust the private CA.
        let (port_no_ca, h_no_ca) = spawn_https_once(ip_leaf_pem, ip_leaf_key);
        let base_no_ca = format!("https://127.0.0.1:{port_no_ca}");
        let agent_no_ca = crate::network::bounded_agent_with_service_tls(
            crate::security::TransportRule::HttpsOnly,
            Duration::from_secs(5),
            None,
            trust_ok.spki_pinned_client_config(false).unwrap(),
        );
        assert!(
            agent_no_ca.get(&format!("{base_no_ca}/other")).call().is_err(),
            "allow_private_ca=false must refuse private CA even when SPKI pin matches"
        );
        h_no_ca.join().unwrap();

        // 4. Reject update_service_spki_pins on non-protocol-3 configs.
        assert!(reject_other_protocol_spki_pins(&yaml_ok).is_err());
        assert!(reject_other_protocol_spki_pins("app_id: app\n").is_ok());

        // 5. Redirect scope checks: external CDN origin drops both private CA and SPKI pins;
        //    unauthorized first-party path drops private CA while retaining SPKI pin scope.
        let sha = "a".repeat(64);
        let authorized_delivery = format!("{base_ok}/storage/dl/releases/immutable-v3/deliveries/{sha}");
        let unauthorized_same_origin = format!("{base_ok}/other/path");
        let external_cdn = format!("https://cdn.example.net/releases/{sha}");
        assert!(trust_ok.authorizes_private_delivery(&authorized_delivery, true, &sha));
        assert!(trust_ok.applies_spki_pins(&authorized_delivery));
        assert!(
            !trust_ok.continues_private_delivery(
                &unauthorized_same_origin,
                &url::Url::parse(&unauthorized_same_origin).unwrap(),
                true,
                &sha,
            ),
            "redirect to non-delivery path on same origin must drop private CA authority"
        );
        assert!(trust_ok.applies_spki_pins(&unauthorized_same_origin));
        assert!(
            !trust_ok.continues_private_delivery(
                &external_cdn,
                &url::Url::parse(&external_cdn).unwrap(),
                true,
                &sha,
            ),
            "redirect to external CDN must drop private CA authority"
        );
        assert!(
            !trust_ok.applies_spki_pins(&external_cdn),
            "external CDN origin must not inherit first-party SPKI pins"
        );

        // Prevent unused warning on foreign key bytes in fixture.
        assert!(!foreign_leaf_key.is_empty());
        mock_instant::global::MockClock::set_system_time(Duration::from_secs(previous));
    }
}
