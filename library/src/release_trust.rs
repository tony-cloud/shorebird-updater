//! Release root of trust (hardening contract v2, stage P4;
//! `docs/HARDENING_CONTRACTS.md` §10 in the workspace).
//!
//! A hardened engine compiles one version of the operator's offline release
//! root: the exact canonical payload bytes of a `release-root` document
//! (GN `shorebird_release_root`) and a floor on the delegations version
//! (GN `shorebird_release_min_delegations_version`). The bundled build
//! manifest carries a `release-trust` bundle:
//!
//! * `root_chain`: root versions, oldest first. An optional entry at
//!   the compiled version must be its exact, self-signed first entry. Each later entry must be the next version
//!   and be signed by thresholds of both the previous and its own keys.
//! * `delegations`: signed by a threshold of the final root, naming the keys
//!   of each signing role and every revoked key.
//!
//! Every envelope is `{"payload": base64(bytes), "signatures": [...]}` and a
//! signature covers `<domain><hex SHA-256 of the payload bytes>` with one
//! domain per document type. Expiry and key validity windows are enforced by
//! the signing tools, never here: a startup must not depend on the device
//! clock. Revocation and rotation reach a device through the compiled
//! delegations floor of a newer native release.
use crate::integrity::IntegrityFailure;
use crate::security_inputs::{is_sha256_id, DEVELOPMENT_ROOT_PUBLIC_KEYS};
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const ROOT_SCHEMA: &str = "open-shorebird.release-root";
pub const DELEGATIONS_SCHEMA: &str = "open-shorebird.release-delegations";
pub const TRUST_SCHEMA: &str = "open-shorebird.release-trust";
pub const CONTRACT_VERSION: u32 = 2;
pub const ROOT_SIGNATURE_DOMAIN: &str = "open-shorebird.release-root-signature.v2:";
pub const DELEGATIONS_SIGNATURE_DOMAIN: &str = "open-shorebird.release-delegations-signature.v2:";
const MAX_ROOT_CHAIN: usize = 16;
const MAX_KEYS: usize = 32;
pub const MAX_BUNDLE_BYTES: usize = 32 * 1024;

/// The signing roles a delegations document names. A key belongs to one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    BuildManifest,
    ArtifactCatalog,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    payload: String,
    signatures: Vec<EnvelopeSignature>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnvelopeSignature {
    key_id: String,
    signature: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct KeyEntry {
    key_id: String,
    public_key: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RootDocument {
    contract_version: u32,
    expires_at: String,
    keys: Vec<KeyEntry>,
    schema: String,
    threshold: usize,
    version: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DelegatedKey {
    key_id: String,
    not_after: String,
    not_before: String,
    public_key: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Roles {
    #[serde(rename = "artifact-catalog")]
    artifact_catalog: Vec<DelegatedKey>,
    #[serde(rename = "build-manifest")]
    build_manifest: Vec<DelegatedKey>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DelegationsDocument {
    contract_version: u32,
    expires_at: String,
    issued_at: String,
    revoked_key_ids: Vec<String>,
    roles: Roles,
    root_version: u64,
    schema: String,
    version: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustBundle {
    schema: String,
    contract_version: u32,
    root_chain: Vec<Envelope>,
    delegations: Envelope,
}

/// A public key whose ID was recomputed from its bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Key {
    pub id: String,
    pub raw: Vec<u8>,
}

#[derive(Debug)]
pub(crate) struct Root {
    pub version: u64,
    pub threshold: usize,
    pub keys: Vec<Key>,
    pub expires_at: String,
}

/// The outcome of [`verify_bundle`]: the delegations in force, authorized by
/// the compiled root through the bundle's root chain.
#[derive(Debug)]
pub struct VerifiedTrust {
    pub root_version: u64,
    pub root: Root,
    pub root_history: Vec<(u64, [u8; 32])>,
    pub issued_at: String,
    pub expires_at: String,
    pub delegations_version: u64,
    /// SHA-256 of the delegations payload bytes; the build manifest binds it.
    pub delegations_sha256: [u8; 32],
    pub root_key_ids: Vec<String>,
    pub build_manifest: Vec<Key>,
    pub artifact_catalog: Vec<Key>,
    pub revoked_key_ids: Vec<String>,
}

fn malformed(why: &str) -> IntegrityFailure {
    IntegrityFailure::TrustMalformed(why.to_string())
}

/// `sha256:` over a raw 32-byte Ed25519 public key.
pub fn key_id(raw: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(raw)))
}

/// The wire protocol admits canonical, nonidentity points in the prime-order subgroup.
pub(crate) fn valid_point(bytes: &[u8]) -> bool {
    use curve25519_dalek::{edwards::CompressedEdwardsY, traits::IsIdentity};
    let Ok(encoded) = <[u8; 32]>::try_from(bytes) else {
        return false;
    };
    let compressed = CompressedEdwardsY(encoded);
    compressed.decompress().is_some_and(|point| {
        point.compress() == compressed && !point.is_identity() && point.is_torsion_free()
    })
}

pub(crate) fn verify_ed25519(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    valid_point(public)
        && signature.len() == 64
        && valid_point(&signature[..32])
        && ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, public)
            .verify(message, signature)
            .is_ok()
}

/// Standard padded base64, canonical encodings only.
fn decode_b64(value: &str, what: &str) -> Result<Vec<u8>, IntegrityFailure> {
    let engine = base64::engine::general_purpose::STANDARD;
    let raw = engine.decode(value).map_err(|_| malformed(what))?;
    if engine.encode(&raw) != value {
        return Err(malformed(what));
    }
    Ok(raw)
}

fn parse_keys<'a>(
    entries: impl Iterator<Item = (&'a str, &'a str)>,
    what: &str,
) -> Result<Vec<Key>, IntegrityFailure> {
    let mut keys: Vec<Key> = Vec::new();
    for (id, public) in entries {
        if keys.len() >= MAX_KEYS {
            return Err(malformed(what));
        }
        let raw = decode_b64(public, what)?;
        if !valid_point(&raw) || !is_sha256_id(id) || key_id(&raw) != id {
            return Err(malformed(what));
        }
        if keys.iter().any(|k| k.id == id) {
            return Err(malformed(what));
        }
        keys.push(Key {
            id: id.to_string(),
            raw,
        });
    }
    Ok(keys)
}

fn parse_root(payload: &[u8]) -> Result<Root, IntegrityFailure> {
    let document: RootDocument =
        serde_json::from_slice(payload).map_err(|_| malformed("release root"))?;
    if serde_json::to_vec(&document).ok().as_deref() != Some(payload) {
        return Err(malformed("release root canonical JSON"));
    }
    if document.schema != ROOT_SCHEMA || document.contract_version != CONTRACT_VERSION {
        return Err(malformed("release root schema"));
    }
    let keys = parse_keys(
        document
            .keys
            .iter()
            .map(|k| (k.key_id.as_str(), k.public_key.as_str())),
        "release root keys",
    )?;
    if document.version == 0
        || keys.is_empty()
        || document.threshold == 0
        || document.threshold > keys.len()
    {
        return Err(malformed("release root threshold"));
    }
    Ok(Root {
        version: document.version,
        threshold: document.threshold,
        keys,
        expires_at: document.expires_at,
    })
}

/// `(key ID, signature)` pairs of an envelope.
type Signatures = Vec<(String, Vec<u8>)>;

/// (payload bytes, signatures) after shape checks.
fn open(envelope: &Envelope, what: &str) -> Result<(Vec<u8>, Signatures), IntegrityFailure> {
    let payload = decode_b64(&envelope.payload, what)?;
    if envelope.signatures.is_empty() || envelope.signatures.len() > 2 * MAX_KEYS {
        return Err(malformed(what));
    }
    let mut signatures: Signatures = Vec::new();
    for entry in &envelope.signatures {
        let signature = decode_b64(&entry.signature, what)?;
        if signature.len() != 64
            || !is_sha256_id(&entry.key_id)
            || signatures.iter().any(|(id, _)| id == &entry.key_id)
        {
            return Err(malformed(what));
        }
        signatures.push((entry.key_id.clone(), signature));
    }
    Ok((payload, signatures))
}

fn message(domain: &str, payload: &[u8]) -> Vec<u8> {
    format!("{domain}{}", hex::encode(Sha256::digest(payload))).into_bytes()
}

/// Distinct authorized keys whose signature verifies. Signatures by other
/// keys are ignored, so a rotation document can carry old and new keys.
fn count_valid(
    domain: &str,
    payload: &[u8],
    signatures: &[(String, Vec<u8>)],
    keys: &[Key],
) -> usize {
    let message = message(domain, payload);
    signatures
        .iter()
        .filter(|(id, signature)| {
            keys.iter()
                .find(|k| &k.id == id)
                .is_some_and(|key| verify_ed25519(&key.raw, &message, signature))
        })
        .count()
}

/// Verifies `bundle` against the compiled root payload and delegations floor.
pub fn verify_bundle(
    pinned_root: &[u8],
    min_delegations_version: u64,
    bundle: &[u8],
    allow_development: bool,
) -> Result<VerifiedTrust, IntegrityFailure> {
    verify_bundle_history(
        pinned_root,
        min_delegations_version,
        bundle,
        allow_development,
        false,
    )
}

pub(crate) fn verify_bundle_history(
    pinned_root: &[u8],
    min_delegations_version: u64,
    bundle: &[u8],
    allow_development: bool,
    strict_history: bool,
) -> Result<VerifiedTrust, IntegrityFailure> {
    let mut root = parse_root(pinned_root).map_err(|_| malformed("compiled release root"))?;
    if bundle.len() > MAX_BUNDLE_BYTES {
        return Err(malformed("release trust size"));
    }
    let bundle: TrustBundle =
        serde_json::from_slice(bundle).map_err(|_| malformed("release trust"))?;
    if bundle.schema != TRUST_SCHEMA || bundle.contract_version != CONTRACT_VERSION {
        return Err(malformed("release trust schema"));
    }
    if bundle.root_chain.len() > MAX_ROOT_CHAIN {
        return Err(malformed("root chain length"));
    }
    let check_root = |root: &Root| -> Result<(), IntegrityFailure> {
        if !allow_development
            && root.keys.iter().any(|key| {
                DEVELOPMENT_ROOT_PUBLIC_KEYS.contains(
                    &base64::engine::general_purpose::STANDARD
                        .encode(&key.raw)
                        .as_str(),
                )
            })
        {
            return Err(IntegrityFailure::TrustDevelopment);
        }
        Ok(())
    };
    check_root(&root)?;
    let mut root_key_ids: Vec<String> = root.keys.iter().map(|key| key.id.clone()).collect();
    let mut root_history = vec![(root.version, Sha256::digest(pinned_root).into())];
    let pinned_version = root.version;
    let mut seen_anchor = false;
    let mut last_pre_pin_version: u64 = 0;
    for (index, envelope) in bundle.root_chain.iter().enumerate() {
        let (payload, signatures) = open(envelope, "root chain")?;
        let next = parse_root(&payload)?;
        check_root(&next)?;

        if !strict_history {
            if root.version == pinned_version && !seen_anchor && next.version < pinned_version {
                if next.version <= last_pre_pin_version {
                    return Err(IntegrityFailure::TrustUnverified("root chain gap"));
                }
                last_pre_pin_version = next.version;
                continue;
            }
            if root.version == pinned_version && !seen_anchor && next.version == pinned_version {
                if payload != pinned_root {
                    return Err(IntegrityFailure::TrustUnverified("root chain fork"));
                }
                if count_valid(ROOT_SIGNATURE_DOMAIN, &payload, &signatures, &root.keys)
                    < root.threshold
                {
                    return Err(IntegrityFailure::TrustUnverified("root anchor signature"));
                }
                seen_anchor = true;
                continue;
            }
        } else if index == 0 && payload == pinned_root {
            if count_valid(ROOT_SIGNATURE_DOMAIN, &payload, &signatures, &root.keys)
                < root.threshold
            {
                return Err(IntegrityFailure::TrustUnverified("root anchor signature"));
            }
            continue;
        }
        if root.version.checked_add(1) != Some(next.version) {
            return Err(IntegrityFailure::TrustUnverified("root chain gap"));
        }
        if count_valid(ROOT_SIGNATURE_DOMAIN, &payload, &signatures, &root.keys) < root.threshold
            || count_valid(ROOT_SIGNATURE_DOMAIN, &payload, &signatures, &next.keys)
                < next.threshold
        {
            return Err(IntegrityFailure::TrustUnverified("root rotation"));
        }
        for key in &next.keys {
            if !root_key_ids.contains(&key.id) {
                root_key_ids.push(key.id.clone());
            }
        }
        root_history.push((next.version, Sha256::digest(&payload).into()));
        root = next;
    }

    let (payload, signatures) = open(&bundle.delegations, "delegations")?;
    let delegations: DelegationsDocument =
        serde_json::from_slice(&payload).map_err(|_| malformed("delegations"))?;
    if serde_json::to_vec(&delegations).ok().as_deref() != Some(payload.as_slice()) {
        return Err(malformed("delegations canonical JSON"));
    }
    if delegations.schema != DELEGATIONS_SCHEMA
        || delegations.contract_version != CONTRACT_VERSION
        || delegations.version == 0
    {
        return Err(malformed("delegations schema"));
    }
    if delegations.root_version != root.version {
        return Err(IntegrityFailure::TrustUnverified(
            "delegations root version",
        ));
    }
    if count_valid(
        DELEGATIONS_SIGNATURE_DOMAIN,
        &payload,
        &signatures,
        &root.keys,
    ) < root.threshold
    {
        return Err(IntegrityFailure::TrustUnverified("delegations signature"));
    }
    if delegations.version < min_delegations_version {
        return Err(IntegrityFailure::TrustRollback);
    }

    let role_keys = |entries: &[DelegatedKey]| {
        parse_keys(
            entries
                .iter()
                .map(|k| (k.key_id.as_str(), k.public_key.as_str())),
            "delegated keys",
        )
    };
    let build_manifest = role_keys(&delegations.roles.build_manifest)?;
    let artifact_catalog = role_keys(&delegations.roles.artifact_catalog)?;
    if build_manifest.len() + artifact_catalog.len() > MAX_KEYS {
        return Err(malformed("delegated keys"));
    }
    // Role separation: no key in two roles, no root key in a role, no
    // revoked key delegated. The signing tools refuse to produce such a
    // document; a device refuses to rely on one.
    if !strict_history {
        root_key_ids = root.keys.iter().map(|key| key.id.clone()).collect();
    }
    for key in build_manifest.iter().chain(&artifact_catalog) {
        if root_key_ids.contains(&key.id) || delegations.revoked_key_ids.contains(&key.id) {
            return Err(malformed("role separation"));
        }
    }
    if build_manifest
        .iter()
        .any(|k| artifact_catalog.iter().any(|o| o.id == k.id))
    {
        return Err(malformed("role separation"));
    }
    let mut seen_revoked = std::collections::BTreeSet::new();
    if !delegations
        .revoked_key_ids
        .iter()
        .all(|id| is_sha256_id(id) && seen_revoked.insert(id.as_str()))
    {
        return Err(malformed("revoked key IDs"));
    }
    Ok(VerifiedTrust {
        root_version: root.version,
        root,
        root_history,
        issued_at: delegations.issued_at,
        expires_at: delegations.expires_at,
        delegations_version: delegations.version,
        delegations_sha256: Sha256::digest(&payload).into(),
        root_key_ids,
        build_manifest,
        artifact_catalog,
        revoked_key_ids: delegations.revoked_key_ids,
    })
}

impl VerifiedTrust {
    /// The raw public key `key_id` may use for `role`, or the typed reason
    /// it may not: revoked, delegated for another role (or a root key), or
    /// not delegated at all.
    pub fn role_key(&self, role: Role, key_id: &str) -> Result<&[u8], IntegrityFailure> {
        if self.revoked_key_ids.iter().any(|id| id == key_id) {
            return Err(IntegrityFailure::SignerRevoked);
        }
        let (own, other) = match role {
            Role::BuildManifest => (&self.build_manifest, &self.artifact_catalog),
            Role::ArtifactCatalog => (&self.artifact_catalog, &self.build_manifest),
        };
        if let Some(key) = own.iter().find(|k| k.id == key_id) {
            return Ok(&key.raw);
        }
        if other.iter().any(|k| k.id == key_id) || self.root_key_ids.iter().any(|id| id == key_id) {
            return Err(IntegrityFailure::SignerRole);
        }
        Err(IntegrityFailure::UntrustedSigner)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    pub const ROOT_SEED: [u8; 32] = [10; 32];
    pub const NEXT_ROOT_SEED: [u8; 32] = [2; 32];
    pub const MANIFEST_SEED: [u8; 32] = [7; 32];
    pub const NEXT_MANIFEST_SEED: [u8; 32] = [8; 32];
    pub const CATALOG_SEED: [u8; 32] = [3; 32];
    pub const STRANGER_SEED: [u8; 32] = [9; 32];

    pub fn public(seed: &[u8; 32]) -> Vec<u8> {
        Ed25519KeyPair::from_seed_unchecked(seed)
            .unwrap()
            .public_key()
            .as_ref()
            .to_vec()
    }

    pub fn id(seed: &[u8; 32]) -> String {
        key_id(&public(seed))
    }

    fn b64(bytes: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    fn key_json(seed: &[u8; 32]) -> String {
        format!(
            "{{\"key_id\":\"{}\",\"public_key\":\"{}\"}}",
            id(seed),
            b64(&public(seed))
        )
    }

    fn delegated_json(seed: &[u8; 32]) -> String {
        format!(
            "{{\"key_id\":\"{}\",\"not_after\":\"2036-11-01T00:00:00Z\",\
             \"not_before\":\"2026-11-01T00:00:00Z\",\"public_key\":\"{}\"}}",
            id(seed),
            b64(&public(seed))
        )
    }

    /// Canonical root payload (sorted keys, as the Python tool writes it).
    pub fn root_payload(version: u64, threshold: usize, seeds: &[[u8; 32]]) -> String {
        let keys: Vec<String> = seeds.iter().map(key_json).collect();
        format!(
            "{{\"contract_version\":2,\"expires_at\":\"2036-11-09T00:00:00Z\",\"keys\":[{}],\
             \"schema\":\"{ROOT_SCHEMA}\",\"threshold\":{threshold},\"version\":{version}}}",
            keys.join(",")
        )
    }

    pub fn delegations_payload(
        version: u64,
        root_version: u64,
        manifest: &[[u8; 32]],
        catalog: &[[u8; 32]],
        revoked: &[String],
    ) -> String {
        let list = |seeds: &[[u8; 32]]| {
            seeds
                .iter()
                .map(delegated_json)
                .collect::<Vec<_>>()
                .join(",")
        };
        let revoked: Vec<String> = revoked.iter().map(|id| format!("\"{id}\"")).collect();
        format!(
            "{{\"contract_version\":2,\"expires_at\":\"2036-11-01T00:00:00Z\",\
             \"issued_at\":\"2026-11-01T00:00:00Z\",\"revoked_key_ids\":[{}],\
             \"roles\":{{\"artifact-catalog\":[{}],\"build-manifest\":[{}]}},\
             \"root_version\":{root_version},\"schema\":\"{DELEGATIONS_SCHEMA}\",\"version\":{version}}}",
            revoked.join(","),
            list(catalog),
            list(manifest)
        )
    }

    pub fn envelope(domain: &str, payload: &str, signers: &[[u8; 32]]) -> String {
        let signatures: Vec<String> = signers
            .iter()
            .map(|seed| {
                let pair = Ed25519KeyPair::from_seed_unchecked(seed).unwrap();
                format!(
                    "{{\"key_id\":\"{}\",\"signature\":\"{}\"}}",
                    id(seed),
                    b64(pair.sign(&message(domain, payload.as_bytes())).as_ref())
                )
            })
            .collect();
        format!(
            "{{\"payload\":\"{}\",\"signatures\":[{}]}}",
            b64(payload.as_bytes()),
            signatures.join(",")
        )
    }

    pub fn trust_bundle(root_chain: &[String], delegations: &str) -> String {
        format!(
            "{{\"contract_version\":2,\"delegations\":{delegations},\"root_chain\":[{}],\
             \"schema\":\"{TRUST_SCHEMA}\"}}",
            root_chain.join(",")
        )
    }

    /// The default test trust: root v1 ([1;32]) delegating the manifest key
    /// [7;32] and the catalog key [3;32].
    pub fn default_root() -> String {
        root_payload(1, 1, &[ROOT_SEED])
    }

    pub fn default_delegations() -> String {
        delegations_payload(1, 1, &[MANIFEST_SEED], &[CATALOG_SEED], &[])
    }

    pub fn default_bundle() -> String {
        trust_bundle(
            &[envelope(
                ROOT_SIGNATURE_DOMAIN,
                &default_root(),
                &[ROOT_SEED],
            )],
            &envelope(
                DELEGATIONS_SIGNATURE_DOMAIN,
                &default_delegations(),
                &[ROOT_SEED],
            ),
        )
    }

    fn verify(bundle: &str) -> Result<VerifiedTrust, IntegrityFailure> {
        verify_bundle(default_root().as_bytes(), 1, bundle.as_bytes(), false)
    }

    #[test]
    fn verifies_a_bundle_under_the_compiled_root() {
        let trust = verify(&default_bundle()).unwrap();
        assert_eq!(trust.root_version, 1);
        assert_eq!(trust.delegations_version, 1);
        assert_eq!(
            trust.delegations_sha256,
            <[u8; 32]>::from(Sha256::digest(default_delegations().as_bytes()))
        );
        assert_eq!(
            trust.role_key(Role::BuildManifest, &id(&MANIFEST_SEED)),
            Ok(public(&MANIFEST_SEED).as_slice())
        );
        assert_eq!(
            trust.role_key(Role::ArtifactCatalog, &id(&CATALOG_SEED)),
            Ok(public(&CATALOG_SEED).as_slice())
        );
    }

    #[test]
    fn signer_role_confusion_and_unknown_keys_are_refused() {
        let trust = verify(&default_bundle()).unwrap();
        // A catalog key, or the root key itself, never signs a manifest.
        assert_eq!(
            trust.role_key(Role::BuildManifest, &id(&CATALOG_SEED)),
            Err(IntegrityFailure::SignerRole)
        );
        assert_eq!(
            trust.role_key(Role::BuildManifest, &id(&ROOT_SEED)),
            Err(IntegrityFailure::SignerRole)
        );
        assert_eq!(
            trust.role_key(Role::ArtifactCatalog, &id(&MANIFEST_SEED)),
            Err(IntegrityFailure::SignerRole)
        );
        // A key the delegations never name (wrong key ID).
        assert_eq!(
            trust.role_key(Role::BuildManifest, &id(&STRANGER_SEED)),
            Err(IntegrityFailure::UntrustedSigner)
        );
    }

    #[test]
    fn revoked_and_rotated_out_keys_are_refused() {
        // Version 2 rotates the manifest key and revokes the old one.
        let rotated = delegations_payload(
            2,
            1,
            &[NEXT_MANIFEST_SEED],
            &[CATALOG_SEED],
            &[id(&MANIFEST_SEED)],
        );
        let bundle = trust_bundle(
            &[],
            &envelope(DELEGATIONS_SIGNATURE_DOMAIN, &rotated, &[ROOT_SEED]),
        );
        let trust = verify_bundle(default_root().as_bytes(), 2, bundle.as_bytes(), false).unwrap();
        assert_eq!(
            trust.role_key(Role::BuildManifest, &id(&MANIFEST_SEED)),
            Err(IntegrityFailure::SignerRevoked)
        );
        assert!(trust
            .role_key(Role::BuildManifest, &id(&NEXT_MANIFEST_SEED))
            .is_ok());
        // Rotated out without a revocation: simply no longer delegated.
        let dropped = delegations_payload(2, 1, &[NEXT_MANIFEST_SEED], &[CATALOG_SEED], &[]);
        let bundle = trust_bundle(
            &[],
            &envelope(DELEGATIONS_SIGNATURE_DOMAIN, &dropped, &[ROOT_SEED]),
        );
        let trust = verify_bundle(default_root().as_bytes(), 2, bundle.as_bytes(), false).unwrap();
        assert_eq!(
            trust.role_key(Role::BuildManifest, &id(&MANIFEST_SEED)),
            Err(IntegrityFailure::UntrustedSigner)
        );
        // Replaying the old delegations (which still list the old key) is a
        // rollback once the engine compiles the version 2 floor.
        assert_eq!(
            verify_bundle(
                default_root().as_bytes(),
                2,
                default_bundle().as_bytes(),
                false
            )
            .unwrap_err(),
            IntegrityFailure::TrustRollback
        );
    }

    #[test]
    fn delegations_must_be_signed_by_the_root() {
        for signers in [vec![MANIFEST_SEED], vec![STRANGER_SEED], vec![CATALOG_SEED]] {
            let bundle = trust_bundle(
                &[],
                &envelope(
                    DELEGATIONS_SIGNATURE_DOMAIN,
                    &default_delegations(),
                    &signers,
                ),
            );
            assert_eq!(
                verify(&bundle).unwrap_err(),
                IntegrityFailure::TrustUnverified("delegations signature")
            );
        }
        // A root signature (other domain) over the same bytes is not a
        // delegations signature.
        let bundle = trust_bundle(
            &[],
            &envelope(ROOT_SIGNATURE_DOMAIN, &default_delegations(), &[ROOT_SEED]),
        );
        assert_eq!(
            verify(&bundle).unwrap_err(),
            IntegrityFailure::TrustUnverified("delegations signature")
        );
        // A changed payload under the original signature.
        let original = envelope(
            DELEGATIONS_SIGNATURE_DOMAIN,
            &default_delegations(),
            &[ROOT_SEED],
        );
        let forged = default_delegations().replace(&id(&MANIFEST_SEED), &id(&STRANGER_SEED));
        let swapped = original.replace(
            &b64(default_delegations().as_bytes()),
            &b64(forged.as_bytes()),
        );
        assert!(verify(&trust_bundle(&[], &swapped)).is_err());
    }

    #[test]
    fn root_rotation_requires_both_thresholds() {
        let next = root_payload(2, 1, &[NEXT_ROOT_SEED]);
        let delegations = delegations_payload(1, 2, &[MANIFEST_SEED], &[], &[]);
        let signed_delegations = envelope(
            DELEGATIONS_SIGNATURE_DOMAIN,
            &delegations,
            &[NEXT_ROOT_SEED],
        );
        // Cross-signed by the old and the new root: accepted.
        let chain = envelope(ROOT_SIGNATURE_DOMAIN, &next, &[ROOT_SEED, NEXT_ROOT_SEED]);
        let trust = verify(&trust_bundle(
            &[
                envelope(ROOT_SIGNATURE_DOMAIN, &default_root(), &[ROOT_SEED]),
                chain,
            ],
            &signed_delegations,
        ))
        .unwrap();
        assert_eq!(trust.root_version, 2);
        // The new root key is now the root, so it can never be a role key.
        assert_eq!(
            trust.role_key(Role::BuildManifest, &id(&NEXT_ROOT_SEED)),
            Err(IntegrityFailure::SignerRole)
        );
        // Only the new key (an attacker's self-made root), or only the old.
        for signers in [[NEXT_ROOT_SEED], [ROOT_SEED]] {
            let chain = envelope(ROOT_SIGNATURE_DOMAIN, &next, &signers);
            assert_eq!(
                verify(&trust_bundle(&[chain], &signed_delegations)).unwrap_err(),
                IntegrityFailure::TrustUnverified("root rotation")
            );
        }
        // Skipping a version.
        let v3 = root_payload(3, 1, &[NEXT_ROOT_SEED]);
        let chain = envelope(ROOT_SIGNATURE_DOMAIN, &v3, &[ROOT_SEED, NEXT_ROOT_SEED]);
        assert_eq!(
            verify(&trust_bundle(&[chain], &signed_delegations)).unwrap_err(),
            IntegrityFailure::TrustUnverified("root chain gap")
        );
        // Delegations signed by the old root after the chain moved on.
        let stale = envelope(
            DELEGATIONS_SIGNATURE_DOMAIN,
            &default_delegations(),
            &[ROOT_SEED],
        );
        let chain = envelope(ROOT_SIGNATURE_DOMAIN, &next, &[ROOT_SEED, NEXT_ROOT_SEED]);
        assert_eq!(
            verify(&trust_bundle(&[chain], &stale)).unwrap_err(),
            IntegrityFailure::TrustUnverified("delegations root version")
        );
    }

    #[test]
    fn threshold_counts_distinct_valid_root_keys() {
        let root = root_payload(1, 2, &[ROOT_SEED, NEXT_ROOT_SEED]);
        let both = envelope(
            DELEGATIONS_SIGNATURE_DOMAIN,
            &default_delegations(),
            &[ROOT_SEED, NEXT_ROOT_SEED],
        );
        assert!(verify_bundle(
            root.as_bytes(),
            1,
            trust_bundle(&[], &both).as_bytes(),
            false
        )
        .is_ok());
        let one = envelope(
            DELEGATIONS_SIGNATURE_DOMAIN,
            &default_delegations(),
            &[ROOT_SEED, STRANGER_SEED],
        );
        assert_eq!(
            verify_bundle(
                root.as_bytes(),
                1,
                trust_bundle(&[], &one).as_bytes(),
                false
            )
            .unwrap_err(),
            IntegrityFailure::TrustUnverified("delegations signature")
        );
        // The same key twice is malformed, not two signatures.
        let twice = envelope(
            DELEGATIONS_SIGNATURE_DOMAIN,
            &default_delegations(),
            &[ROOT_SEED, ROOT_SEED],
        );
        assert!(matches!(
            verify_bundle(
                root.as_bytes(),
                1,
                trust_bundle(&[], &twice).as_bytes(),
                false
            ),
            Err(IntegrityFailure::TrustMalformed(_))
        ));
    }

    #[test]
    fn role_separation_is_enforced_on_device() {
        for delegations in [
            // One key in two roles.
            delegations_payload(1, 1, &[MANIFEST_SEED], &[MANIFEST_SEED], &[]),
            // The root key delegated as a role key.
            delegations_payload(1, 1, &[ROOT_SEED], &[], &[]),
            // A revoked key still delegated.
            delegations_payload(1, 1, &[MANIFEST_SEED], &[], &[id(&MANIFEST_SEED)]),
        ] {
            let bundle = trust_bundle(
                &[],
                &envelope(DELEGATIONS_SIGNATURE_DOMAIN, &delegations, &[ROOT_SEED]),
            );
            assert_eq!(
                verify(&bundle).unwrap_err(),
                IntegrityFailure::TrustMalformed("role separation".into()),
                "{delegations}"
            );
        }
    }

    #[test]
    fn malformed_documents_and_pins_are_refused() {
        let good = default_bundle();
        for bad in [
            String::new(),
            "{}".to_string(),
            good.replace(
                "\"contract_version\":2,\"delegations\"",
                "\"contract_version\":1,\"delegations\"",
            ),
            good.replace(
                "{\"contract_version\":2,\"delegations\"",
                "{\"x\":1,\"contract_version\":2,\"delegations\"",
            ),
            good.replace(
                "\"schema\":\"open-shorebird.release-trust\"",
                "\"schema\":\"other\"",
            ),
            // Duplicate field.
            good.replace(
                "{\"contract_version\":2,\"delegations\"",
                "{\"contract_version\":2,\"contract_version\":2,\"delegations\"",
            ),
            "x".repeat(MAX_BUNDLE_BYTES + 1),
        ] {
            assert!(
                matches!(verify(&bad), Err(IntegrityFailure::TrustMalformed(_))),
                "{bad}"
            );
        }
        // A bad compiled pin trusts nothing.
        for pin in [
            "",
            "{}",
            &default_root().replace("\"threshold\":1", "\"threshold\":2"),
        ] {
            assert_eq!(
                verify_bundle(pin.as_bytes(), 1, good.as_bytes(), false).unwrap_err(),
                IntegrityFailure::TrustMalformed("compiled release root".into())
            );
        }
        // Under another root, the bundle does not verify: a conflicting
        // root_chain anchor fails immediately as a same-version fork, and a
        // bundle with an empty root_chain fails on the delegations signature.
        let other = root_payload(1, 1, &[STRANGER_SEED]);
        assert_eq!(
            verify_bundle(other.as_bytes(), 1, good.as_bytes(), false).unwrap_err(),
            IntegrityFailure::TrustUnverified("root chain fork")
        );
        let no_chain = trust_bundle(
            &[],
            &envelope(
                DELEGATIONS_SIGNATURE_DOMAIN,
                &default_delegations(),
                &[ROOT_SEED],
            ),
        );
        assert_eq!(
            verify_bundle(other.as_bytes(), 1, no_chain.as_bytes(), false).unwrap_err(),
            IntegrityFailure::TrustUnverified("delegations signature")
        );
    }

    /// The DEVELOPMENT-ONLY bundle `scripts/release_trust.py` produced
    /// (`scripts/testdata/release-trust/release-trust.DEVELOPMENT-ONLY.json`,
    /// compacted) verifies here under its pinned root: the Python and Rust
    /// implementations agree on envelopes, domains and key IDs.
    pub const PYTHON_ROOT_PIN: &str = "eyJjb250cmFjdF92ZXJzaW9uIjoyLCJleHBpcmVzX2F0IjoiMjAzNi0xMS0wOVQwMDowMDowMFoiLCJrZXlzIjpbeyJrZXlfaWQiOiJzaGEyNTY6MzQ3NTBmOThiZDU5ZmNmYzk0NmRhNDVhYWFiZTkzM2JlMTU0YTRiNTA5NGUxYzRhYmY0Mjg2NjUwNWYzYzk3ZSIsInB1YmxpY19rZXkiOiJpb2pqM1hRSjhaWDlVdHN0UExwZGNzcG5DYjhkbEJJYjgzU0lBYlFQYjF3PSJ9XSwic2NoZW1hIjoib3Blbi1zaG9yZWJpcmQucmVsZWFzZS1yb290IiwidGhyZXNob2xkIjoxLCJ2ZXJzaW9uIjoxfQ==";

    #[test]
    fn python_reference_bundle_verifies() {
        let pin = base64::engine::general_purpose::STANDARD
            .decode(PYTHON_ROOT_PIN)
            .unwrap();
        assert_eq!(
            String::from_utf8(pin.clone()).unwrap(),
            root_payload(1, 1, &[[1; 32]])
        );
        assert_eq!(
            verify_bundle(&pin, 1, PYTHON_BUNDLE.as_bytes(), false).unwrap_err(),
            IntegrityFailure::TrustDevelopment
        );
        let trust = verify_bundle(&pin, 1, PYTHON_BUNDLE.as_bytes(), true).unwrap();
        assert!(trust
            .role_key(Role::BuildManifest, &id(&MANIFEST_SEED))
            .is_ok());
        assert_eq!(
            hex::encode(trust.delegations_sha256),
            PYTHON_DELEGATIONS_SHA256
        );
    }

    pub const PYTHON_DELEGATIONS_SHA256: &str =
        "79a604ff91d68aadcbd12c4fa4a3e42c5dce2b4d9ce71a1ef22dc3977cb994df";
    pub const PYTHON_BUNDLE: &str = include_str!("../testdata/release-trust.DEVELOPMENT-ONLY.json");

    /// Deterministic SplitMix64 PRNG for reproducible boundary fuzzing.
    struct SplitMix64(u64);

    impl SplitMix64 {
        fn new(seed: u64) -> Self {
            Self(seed)
        }

        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        fn next_usize(&mut self, bound: usize) -> usize {
            (self.next_u64() as usize) % bound
        }

        fn random_bytes(&mut self, max_len: usize) -> Vec<u8> {
            let len = self.next_usize(max_len + 1);
            (0..len).map(|_| (self.next_u64() & 0xff) as u8).collect()
        }
    }

    fn distinct_seed(n: u8) -> [u8; 32] {
        let mut s = [0x42; 32];
        s[0] = n;
        s[31] = n.wrapping_mul(7).wrapping_add(3);
        s
    }

    #[test]
    fn boundary_size_chain_key_limits_and_duplicates_are_refused() {
        let pin = default_root();

        // 1. Oversized (>32 KiB) bundle, both raw and syntactically valid JSON.
        let valid_base = default_bundle();
        let padded = format!("{}{}", " ".repeat(MAX_BUNDLE_BYTES + 1 - valid_base.len()), valid_base);
        assert!(padded.len() > MAX_BUNDLE_BYTES);
        for oversized in [vec![b'{'; MAX_BUNDLE_BYTES + 1], padded.into_bytes()] {
            assert_eq!(
                verify_bundle(pin.as_bytes(), 1, &oversized, false).unwrap_err(),
                IntegrityFailure::TrustMalformed("release trust size".into())
            );
            assert_eq!(
                verify_bundle_history(pin.as_bytes(), 1, &oversized, false, true).unwrap_err(),
                IntegrityFailure::TrustMalformed("release trust size".into())
            );
        }

        // 2. >16 chain entries (17 entries).
        let anchor_env = envelope(ROOT_SIGNATURE_DOMAIN, &pin, &[ROOT_SEED]);
        let long_chain: Vec<String> = (0..=MAX_ROOT_CHAIN).map(|_| anchor_env.clone()).collect();
        let over_chain_bundle = trust_bundle(
            &long_chain,
            &envelope(DELEGATIONS_SIGNATURE_DOMAIN, &default_delegations(), &[ROOT_SEED]),
        );
        assert!(over_chain_bundle.len() <= MAX_BUNDLE_BYTES);
        for strict in [false, true] {
            assert_eq!(
                verify_bundle_history(pin.as_bytes(), 1, over_chain_bundle.as_bytes(), false, strict)
                    .unwrap_err(),
                IntegrityFailure::TrustMalformed("root chain length".into())
            );
        }

        // 3. >32 keys in a root document (33 keys).
        let seeds_33: Vec<[u8; 32]> = (0..33u8).map(distinct_seed).collect();
        let big_root = root_payload(1, 1, &seeds_33);
        assert_eq!(
            verify_bundle(big_root.as_bytes(), 1, default_bundle().as_bytes(), false).unwrap_err(),
            IntegrityFailure::TrustMalformed("compiled release root".into())
        );
        let big_v2 = root_payload(2, 1, &seeds_33);
        let big_v2_bundle = trust_bundle(
            &[envelope(ROOT_SIGNATURE_DOMAIN, &big_v2, &[ROOT_SEED, seeds_33[0]])],
            &envelope(
                DELEGATIONS_SIGNATURE_DOMAIN,
                &delegations_payload(1, 2, &[MANIFEST_SEED], &[], &[]),
                &[seeds_33[0]],
            ),
        );
        assert_eq!(
            verify(&big_v2_bundle).unwrap_err(),
            IntegrityFailure::TrustMalformed("release root keys".into())
        );

        // 4. >32 delegated keys in one role (33 keys) AND >32 combined across both roles (17 + 16).
        let over_single_role = delegations_payload(1, 1, &seeds_33, &[], &[]);
        let over_combined_roles =
            delegations_payload(1, 1, &seeds_33[..17], &seeds_33[17..33], &[]);
        for del in [over_single_role, over_combined_roles] {
            let bundle = trust_bundle(
                &[],
                &envelope(DELEGATIONS_SIGNATURE_DOMAIN, &del, &[ROOT_SEED]),
            );
            assert!(bundle.len() <= MAX_BUNDLE_BYTES);
            assert_eq!(
                verify(&bundle).unwrap_err(),
                IntegrityFailure::TrustMalformed("delegated keys".into())
            );
        }

        // 5. Duplicate JSON keys inside root payload, delegations payload, envelope, and bundle.
        let dup_root = pin.replace("\"version\":1", "\"version\":1,\"version\":1");
        let dup_del = default_delegations().replace("\"version\":1", "\"version\":1,\"version\":1");
        let dup_roles = default_delegations().replace(
            "\"roles\":{",
            "\"roles\":{\"artifact-catalog\":[],",
        );
        let dup_env = envelope(DELEGATIONS_SIGNATURE_DOMAIN, &default_delegations(), &[ROOT_SEED])
            .replace("\"payload\":", "\"payload\":\"\",\"payload\":");
        for bad_bundle in [
            trust_bundle(
                &[envelope(ROOT_SIGNATURE_DOMAIN, &dup_root, &[ROOT_SEED])],
                &envelope(DELEGATIONS_SIGNATURE_DOMAIN, &default_delegations(), &[ROOT_SEED]),
            ),
            trust_bundle(
                &[],
                &envelope(DELEGATIONS_SIGNATURE_DOMAIN, &dup_del, &[ROOT_SEED]),
            ),
            trust_bundle(
                &[],
                &envelope(DELEGATIONS_SIGNATURE_DOMAIN, &dup_roles, &[ROOT_SEED]),
            ),
            trust_bundle(&[], &dup_env),
        ] {
            assert!(
                matches!(verify(&bad_bundle), Err(IntegrityFailure::TrustMalformed(_))),
                "expected TrustMalformed for duplicate key bundle"
            );
        }

        // 6. Duplicate revoked_key_ids rejected.
        let dup_revoked = delegations_payload(
            1,
            1,
            &[MANIFEST_SEED],
            &[CATALOG_SEED],
            &[id(&STRANGER_SEED), id(&STRANGER_SEED)],
        );
        let dup_revoked_bundle = trust_bundle(
            &[],
            &envelope(DELEGATIONS_SIGNATURE_DOMAIN, &dup_revoked, &[ROOT_SEED]),
        );
        assert_eq!(
            verify(&dup_revoked_bundle).unwrap_err(),
            IntegrityFailure::TrustMalformed("revoked key IDs".into())
        );
    }

    #[test]
    fn non_canonical_base64_and_json_are_refused() {
        // Non-canonical base64: stripped padding, non-zero trailing pad bits, whitespace, url-safe.
        let good_del_env =
            envelope(DELEGATIONS_SIGNATURE_DOMAIN, &default_delegations(), &[ROOT_SEED]);
        let good_b64 = b64(default_delegations().as_bytes());
        let unpadded = good_b64.trim_end_matches('=').to_string();
        assert_ne!(unpadded, good_b64, "fixture base64 should have padding");
        // Flip an unused trailing bit in a 1-byte padded base64 ("AA==" vs "AB==").
        let non_canonical_pad_bits = good_del_env.replace(&good_b64, "AB==");
        let with_whitespace = good_del_env.replace(&good_b64, &format!(" {good_b64}"));
        let with_unpadded = good_del_env.replace(&good_b64, &unpadded);
        let url_safe = good_del_env.replace('+', "-").replace('/', "_");
        for bad_env in [non_canonical_pad_bits, with_whitespace, with_unpadded] {
            let bundle = trust_bundle(&[], &bad_env);
            assert!(
                matches!(verify(&bundle), Err(IntegrityFailure::TrustMalformed(_))),
                "expected TrustMalformed for non-canonical base64"
            );
        }
        if url_safe != good_del_env {
            let bundle = trust_bundle(&[], &url_safe);
            assert!(matches!(
                verify(&bundle),
                Err(IntegrityFailure::TrustMalformed(_))
            ));
        }

        // Non-canonical JSON inside signed payloads: extra whitespace or unsorted keys.
        let ws_del = default_delegations().replace(":", ": ");
        let unsorted_del = format!(
            "{{\"version\":1,\"schema\":\"{DELEGATIONS_SCHEMA}\",\"root_version\":1,\
             \"roles\":{{\"build-manifest\":[{}],\"artifact-catalog\":[]}},\
             \"revoked_key_ids\":[],\"issued_at\":\"2026-11-01T00:00:00Z\",\
             \"expires_at\":\"2036-11-01T00:00:00Z\",\"contract_version\":2}}",
            delegated_json(&MANIFEST_SEED)
        );
        for non_canon_del in [ws_del, unsorted_del] {
            let bundle = trust_bundle(
                &[],
                &envelope(DELEGATIONS_SIGNATURE_DOMAIN, &non_canon_del, &[ROOT_SEED]),
            );
            assert_eq!(
                verify(&bundle).unwrap_err(),
                IntegrityFailure::TrustMalformed("delegations canonical JSON".into())
            );
        }

        // Non-canonical JSON in pinned root and rotated root payload.
        let ws_root = default_root().replace(":", ": ");
        assert_eq!(
            verify_bundle(ws_root.as_bytes(), 1, default_bundle().as_bytes(), false).unwrap_err(),
            IntegrityFailure::TrustMalformed("compiled release root".into())
        );
        let ws_v2 = root_payload(2, 1, &[NEXT_ROOT_SEED]).replace(":", ": ");
        let ws_v2_bundle = trust_bundle(
            &[envelope(ROOT_SIGNATURE_DOMAIN, &ws_v2, &[ROOT_SEED, NEXT_ROOT_SEED])],
            &envelope(
                DELEGATIONS_SIGNATURE_DOMAIN,
                &delegations_payload(1, 2, &[MANIFEST_SEED], &[], &[]),
                &[NEXT_ROOT_SEED],
            ),
        );
        assert_eq!(
            verify(&ws_v2_bundle).unwrap_err(),
            IntegrityFailure::TrustMalformed("release root canonical JSON".into())
        );
    }

    #[test]
    fn version_gaps_same_version_forks_role_overlap_and_dev_key_injection_are_refused() {
        let pin_v1 = default_root();
        let v2_valid = root_payload(2, 1, &[NEXT_ROOT_SEED]);
        let v2_fork = root_payload(2, 1, &[STRANGER_SEED]);
        let v1_fork = root_payload(1, 1, &[STRANGER_SEED]);
        let del_v1 = envelope(DELEGATIONS_SIGNATURE_DOMAIN, &default_delegations(), &[ROOT_SEED]);
        let del_v2 = envelope(
            DELEGATIONS_SIGNATURE_DOMAIN,
            &delegations_payload(1, 2, &[MANIFEST_SEED], &[CATALOG_SEED], &[]),
            &[NEXT_ROOT_SEED],
        );

        // Same-version fork at pinned version v1, repeated anchor, unsigned anchor,
        // same-version fork after advancing to v2, and out-of-order chain after v2.
        let v1_anchor_ok = envelope(ROOT_SIGNATURE_DOMAIN, &pin_v1, &[ROOT_SEED]);
        let v1_anchor_bad_sig = envelope(ROOT_SIGNATURE_DOMAIN, &pin_v1, &[STRANGER_SEED]);
        let v1_fork_env = envelope(ROOT_SIGNATURE_DOMAIN, &v1_fork, &[STRANGER_SEED]);
        let v2_valid_env = envelope(
            ROOT_SIGNATURE_DOMAIN,
            &v2_valid,
            &[ROOT_SEED, NEXT_ROOT_SEED],
        );
        let v2_fork_env = envelope(
            ROOT_SIGNATURE_DOMAIN,
            &v2_fork,
            &[ROOT_SEED, STRANGER_SEED],
        );

        for (label, bundle) in [
            ("fork at pinned v1", trust_bundle(&[v1_fork_env], &del_v1)),
            ("bad anchor sig at v1", trust_bundle(&[v1_anchor_bad_sig], &del_v1)),
            (
                "repeated v1 anchor",
                trust_bundle(&[v1_anchor_ok.clone(), v1_anchor_ok.clone()], &del_v1),
            ),
            (
                "same-version fork at v2",
                trust_bundle(&[v2_valid_env.clone(), v2_fork_env], &del_v2),
            ),
            (
                "out-of-order v2 then v1",
                trust_bundle(&[v2_valid_env.clone(), v1_anchor_ok.clone()], &del_v2),
            ),
            (
                "version gap v1 -> v3",
                trust_bundle(
                    &[envelope(
                        ROOT_SIGNATURE_DOMAIN,
                        &root_payload(3, 1, &[NEXT_ROOT_SEED]),
                        &[ROOT_SEED, NEXT_ROOT_SEED],
                    )],
                    &envelope(
                        DELEGATIONS_SIGNATURE_DOMAIN,
                        &delegations_payload(1, 3, &[MANIFEST_SEED], &[], &[]),
                        &[NEXT_ROOT_SEED],
                    ),
                ),
            ),
        ] {
            for strict in [false, true] {
                assert!(
                    matches!(
                        verify_bundle_history(pin_v1.as_bytes(), 1, bundle.as_bytes(), false, strict),
                        Err(IntegrityFailure::TrustUnverified(_))
                    ),
                    "expected TrustUnverified for {label} (strict={strict})"
                );
            }
        }

        // Pre-pin fork under pin v2 ([v1_a, v1_b, v2_pin]) must also be refused.
        let v1_other = root_payload(1, 1, &[distinct_seed(55)]);
        let pre_pin_fork = trust_bundle(
            &[
                v1_anchor_ok,
                envelope(ROOT_SIGNATURE_DOMAIN, &v1_other, &[distinct_seed(55)]),
                v2_valid_env,
            ],
            &del_v2,
        );
        for strict in [false, true] {
            assert!(
                verify_bundle_history(v2_valid.as_bytes(), 1, pre_pin_fork.as_bytes(), false, strict)
                    .is_err(),
                "expected pre-pin fork rejection (strict={strict})"
            );
        }

        // Version overflow at u64::MAX must never panic and must fail closed.
        let max_pin = root_payload(u64::MAX, 1, &[ROOT_SEED]);
        let max_bundle = trust_bundle(
            &[envelope(
                ROOT_SIGNATURE_DOMAIN,
                &root_payload(u64::MAX, 1, &[NEXT_ROOT_SEED]),
                &[ROOT_SEED, NEXT_ROOT_SEED],
            )],
            &envelope(
                DELEGATIONS_SIGNATURE_DOMAIN,
                &delegations_payload(1, u64::MAX, &[MANIFEST_SEED], &[], &[]),
                &[ROOT_SEED],
            ),
        );
        for strict in [false, true] {
            assert!(verify_bundle_history(
                max_pin.as_bytes(),
                1,
                max_bundle.as_bytes(),
                false,
                strict
            )
            .is_err());
        }

        // Historical root key reused as a delegated role key under strict_history = true.
        let hist_overlap_del = delegations_payload(1, 2, &[ROOT_SEED], &[CATALOG_SEED], &[]);
        let hist_overlap_bundle = trust_bundle(
            &[envelope(
                ROOT_SIGNATURE_DOMAIN,
                &v2_valid,
                &[ROOT_SEED, NEXT_ROOT_SEED],
            )],
            &envelope(DELEGATIONS_SIGNATURE_DOMAIN, &hist_overlap_del, &[NEXT_ROOT_SEED]),
        );
        assert_eq!(
            verify_bundle_history(pin_v1.as_bytes(), 1, hist_overlap_bundle.as_bytes(), false, true)
                .unwrap_err(),
            IntegrityFailure::TrustMalformed("role separation".into())
        );

        // Intermediate development-root key injection: prod v1 -> dev v2 -> prod v3.
        let dev_seed: [u8; 32] = [1; 32];
        assert!(DEVELOPMENT_ROOT_PUBLIC_KEYS.contains(&b64(&public(&dev_seed)).as_str()));
        let v2_dev = root_payload(2, 1, &[dev_seed]);
        let v3_prod = root_payload(3, 1, &[NEXT_ROOT_SEED]);
        let dev_chain = vec![
            envelope(ROOT_SIGNATURE_DOMAIN, &v2_dev, &[ROOT_SEED, dev_seed]),
            envelope(ROOT_SIGNATURE_DOMAIN, &v3_prod, &[dev_seed, NEXT_ROOT_SEED]),
        ];
        let del_v3 = envelope(
            DELEGATIONS_SIGNATURE_DOMAIN,
            &delegations_payload(1, 3, &[MANIFEST_SEED], &[CATALOG_SEED], &[]),
            &[NEXT_ROOT_SEED],
        );
        let dev_injected_bundle = trust_bundle(&dev_chain, &del_v3);
        for strict in [false, true] {
            assert_eq!(
                verify_bundle_history(
                    pin_v1.as_bytes(),
                    1,
                    dev_injected_bundle.as_bytes(),
                    false,
                    strict
                )
                .unwrap_err(),
                IntegrityFailure::TrustDevelopment,
                "intermediate dev root key must be rejected in production (strict={strict})"
            );
            // Sanity check: the chain itself is cryptographically valid when allow_development=true.
            assert!(verify_bundle_history(
                pin_v1.as_bytes(),
                1,
                dev_injected_bundle.as_bytes(),
                true,
                strict
            )
            .is_ok());
        }

        // Pre-pin dev key injection (dev v1 skipped under prod pin v2) must also be rejected.
        let pre_pin_dev_bundle = trust_bundle(
            &[envelope(
                ROOT_SIGNATURE_DOMAIN,
                &root_payload(1, 1, &[dev_seed]),
                &[dev_seed],
            )],
            &del_v2,
        );
        assert_eq!(
            verify_bundle(v2_valid.as_bytes(), 1, pre_pin_dev_bundle.as_bytes(), false)
                .unwrap_err(),
            IntegrityFailure::TrustDevelopment
        );
    }

    #[test]
    fn splitmix64_fuzz_release_trust_bundles_fail_closed_without_panicking() {
        let mut rng = SplitMix64::new(0x5B04_EB1D_F022_0001);
        let pin = default_root();
        let valid_bundle = default_bundle().into_bytes();
        let valid_python = PYTHON_BUNDLE.as_bytes();
        let valid_rotated = trust_bundle(
            &[
                envelope(ROOT_SIGNATURE_DOMAIN, &pin, &[ROOT_SEED]),
                envelope(
                    ROOT_SIGNATURE_DOMAIN,
                    &root_payload(2, 1, &[NEXT_ROOT_SEED]),
                    &[ROOT_SEED, NEXT_ROOT_SEED],
                ),
            ],
            &envelope(
                DELEGATIONS_SIGNATURE_DOMAIN,
                &delegations_payload(2, 2, &[MANIFEST_SEED], &[CATALOG_SEED], &[id(&STRANGER_SEED)]),
                &[NEXT_ROOT_SEED],
            ),
        )
        .into_bytes();
        let corpus: [&[u8]; 3] = [&valid_bundle, valid_python, &valid_rotated];

        // 600 deterministic adversarial cases: truncations, bit-flips, splices,
        // byte insertions/deletions, random JSON-like slices, and raw random bytes.
        let mut tested = 0usize;
        for i in 0..600usize {
            let base = corpus[i % corpus.len()];
            let mutated: Vec<u8> = match i % 6 {
                0 => {
                    // Truncation at a non-full offset.
                    let cut = rng.next_usize(base.len());
                    base[..cut].to_vec()
                }
                1 => {
                    // Single or multi-byte bit flip inside the bundle.
                    let mut buf = base.to_vec();
                    let flips = 1 + rng.next_usize(4);
                    for _ in 0..flips {
                        let pos = rng.next_usize(buf.len());
                        let mask = 1u8 << rng.next_usize(8);
                        buf[pos] ^= mask;
                    }
                    // Guarantee mutation changed bytes.
                    if buf == base {
                        buf[0] ^= 0x01;
                    }
                    buf
                }
                2 => {
                    // Random splice / delete a slice out of the valid bundle.
                    let start = rng.next_usize(base.len());
                    let max_del = (base.len() - start).min(64).max(1);
                    let del = 1 + rng.next_usize(max_del);
                    let mut buf = Vec::with_capacity(base.len());
                    buf.extend_from_slice(&base[..start]);
                    if start + del < base.len() {
                        buf.extend_from_slice(&base[start + del..]);
                    }
                    buf
                }
                3 => {
                    // Inject random/control/non-UTF8 bytes into the bundle.
                    let pos = rng.next_usize(base.len() + 1);
                    let extra = rng.random_bytes(32);
                    let mut buf = Vec::with_capacity(base.len() + extra.len() + 1);
                    buf.extend_from_slice(&base[..pos]);
                    if extra.is_empty() {
                        buf.push(0xff);
                    } else {
                        buf.extend_from_slice(&extra);
                    }
                    buf.extend_from_slice(&base[pos..]);
                    buf
                }
                4 => {
                    // Pure random byte inputs (0..1024 bytes).
                    rng.random_bytes(1024)
                }
                _ => {
                    // Random JSON-ish byte stream.
                    let alphabet = b"{\"schema\":\"open-shorebird.release-trust\",\"contract_version\":2,\
                        \"root_chain\":[],\"delegations\":{\"payload\":\"\",\"signatures\":[]},\
                        \"key_id\":\"sha256:0\",\"signature\":\"==\"} \n\t\x00\xff";
                    let len = rng.next_usize(512);
                    (0..len)
                        .map(|_| alphabet[rng.next_usize(alphabet.len())])
                        .collect()
                }
            };

            // Every adversarial input must fail closed without panicking under both modes.
            assert!(
                verify_bundle(pin.as_bytes(), 1, &mutated, false).is_err(),
                "fuzz iteration {i} unexpectedly succeeded in verify_bundle"
            );
            assert!(
                verify_bundle_history(pin.as_bytes(), 1, &mutated, false, true).is_err(),
                "fuzz iteration {i} unexpectedly succeeded in verify_bundle_history"
            );

            // Also fuzz the pinned_root parser itself on every 4th iteration.
            if i % 4 == 0 {
                let bad_pin = if i % 8 == 0 {
                    rng.random_bytes(512)
                } else {
                    let mut p = pin.as_bytes().to_vec();
                    let pos = rng.next_usize(p.len());
                    p[pos] ^= 0xff;
                    p
                };
                assert!(
                    verify_bundle(&bad_pin, 1, &valid_bundle, false).is_err(),
                    "fuzz iteration {i} unexpectedly accepted corrupted pin"
                );
            }
            tested += 1;
        }
        assert!(tested >= 500);
    }
}
