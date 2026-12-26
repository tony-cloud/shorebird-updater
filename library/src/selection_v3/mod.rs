//! Independent publisher approval and online assignment for installed releases.
mod challenge;
pub(crate) mod installed;
mod journal;
pub(crate) mod provisioning;
pub(crate) mod runtime;
pub(crate) mod service_tls;
#[allow(dead_code)]
pub(crate) mod spki_pins;
#[cfg(test)]
mod fuzz_tests;
#[cfg(test)]
mod journal_recovery_tests;
mod wire;

use crate::{integrity::IntegrityFailure, release_trust as trust};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fmt};
use wire::{encode, number, parse, shape, unb64};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Error(&'static str);

#[allow(non_upper_case_globals)]
impl Error {
    const Malformed: Self = Self("malformed");
    const Trust: Self = Self("trust_unverified");
    const Expired: Self = Self("trust_expired");
    const Scope: Self = Self("scope_mismatch");
    const Conflict: Self = Self("authority_conflict");
    const Rollback: Self = Self("authority_rollback");
    const Role: Self = Self("signer_role");
    const Revoked: Self = Self("signer_revoked");
    const Artifact: Self = Self("artifact_unapproved");
    const Selection: Self = Self("selection_conflict");
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for Error {}
type Result<T> = std::result::Result<T, Error>;
fn ensure(ok: bool, error: Error) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(error)
    }
}

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
fn array(v: &Value) -> Result<&[Value]> {
    v.as_array().map(Vec::as_slice).ok_or(Error::Malformed)
}
fn string(v: &Value) -> Result<&str> {
    v.as_str().ok_or(Error::Malformed)
}
fn ordered<T: PartialOrd>(items: &[T]) -> Result<()> {
    ensure(
        items.windows(2).all(|pair| pair[0] < pair[1]),
        Error::Malformed,
    )
}
fn same(a: &Value, b: &Value, fields: &[&str]) -> bool {
    fields
        .iter()
        .all(|&f| a.get(f).is_some() && a.get(f) == b.get(f))
}
const RELEASE: &[&str] = &[
    "app_id",
    "release_version",
    "security_profile",
    "toolchain_id",
    "diversification_profile_id",
];
const TARGET: &[&str] = &[
    "platform",
    "arch",
    "runtime_profile",
    "base_artifact_hash",
    "host_abi_hash",
];
pub(crate) const IOS_AOT_LINK: &str = "ios-aot-link";

pub(crate) fn uses_native_transport(profile: &str) -> bool {
    matches!(profile, "native-aot" | IOS_AOT_LINK)
}

const PACKAGE_LIMIT: u64 = 2 << 30;
const PATCH_LIMIT: u64 = 128 << 20;

#[derive(Debug)]
pub(crate) struct Signed {
    pub payload: Value,
    pub digest: String,
    pub raw: Vec<u8>,
    message: Vec<u8>,
    signatures: Vec<(String, Vec<u8>)>,
}

impl Signed {
    fn open(kind: &str, envelope: &Value) -> Result<Self> {
        shape(&format!("{kind}-envelope"), envelope)?;
        let raw = unb64(
            &envelope["payload"],
            if kind == "patch-artifact" {
                8192
            } else {
                32768
            },
            false,
        )?;
        let payload = parse(&raw, raw.len(), true)?;
        shape(kind, &payload)?;
        let mut signatures = Vec::new();
        for signature in array(&envelope["signatures"])? {
            let bytes = unb64(&signature["signature"], 64, false)?;
            ensure(bytes.len() == 64, Error::Malformed)?;
            signatures.push((string(&signature["key_id"])?.to_owned(), bytes));
        }
        ensure(
            signatures.windows(2).all(|p| p[0].0 < p[1].0),
            Error::Malformed,
        )?;
        if kind != "update-delegation" {
            ensure(
                signatures.len() == 1 && payload["signer_key_id"] == signatures[0].0,
                Error::Role,
            )?;
        }
        let digest = digest(&raw);
        let message = format!("open-shorebird.{kind}-signature.v3:{digest}").into_bytes();
        Ok(Self {
            payload,
            raw,
            digest,
            message,
            signatures,
        })
    }
}

fn timestamp(s: &str) -> Result<i64> {
    use time::{Date, Month};
    let b = s.as_bytes();
    ensure(
        b.len() == 20
            && b[4] == b'-'
            && b[7] == b'-'
            && b[10] == b'T'
            && b[13] == b':'
            && b[16] == b':'
            && b[19] == b'Z',
        Error::Malformed,
    )?;
    let component = |start: usize, end: usize| -> Result<u32> {
        let digits = &b[start..end];
        ensure(digits.iter().all(u8::is_ascii_digit), Error::Malformed)?;
        Ok(digits.iter().fold(0, |v, d| v * 10 + u32::from(d - b'0')))
    };
    ensure(component(0, 4)? != 0, Error::Malformed)?;
    let month = Month::try_from(component(5, 7)? as u8).map_err(|_| Error::Malformed)?;
    let date = Date::from_calendar_date(component(0, 4)? as i32, month, component(8, 10)? as u8)
        .map_err(|_| Error::Malformed)?;
    let moment = date
        .with_hms(
            component(11, 13)? as u8,
            component(14, 16)? as u8,
            component(17, 19)? as u8,
        )
        .map_err(|_| Error::Malformed)?;
    Ok(moment.assume_utc().unix_timestamp())
}

fn verify_trust(
    pin: &[u8],
    floor: u64,
    bundle: &Value,
    development: bool,
) -> Result<trust::VerifiedTrust> {
    shape("release-trust", bundle)?;
    let root = parse(pin, 32768, true)?;
    let legacy = Error("trust_malformed");
    timestamp(string(&root["expires_at"]).map_err(|_| legacy)?).map_err(|_| legacy)?;
    for certificate in array(&bundle["root_chain"])? {
        let raw = unb64(&certificate["payload"], 32768, false)?;
        let root = parse(&raw, 32768, true)?;
        timestamp(string(&root["expires_at"]).map_err(|_| legacy)?).map_err(|_| legacy)?;
    }
    let raw = unb64(&bundle["delegations"]["payload"], 32768, false)?;
    let d = parse(&raw, 32768, true)?;
    let date = |v: &Value| timestamp(string(v).map_err(|_| legacy)?).map_err(|_| legacy);
    ensure(date(&d["issued_at"])? < date(&d["expires_at"])?, legacy)?;
    let build = array(&d["roles"]["build-manifest"]).map_err(|_| legacy)?;
    let catalog = array(&d["roles"]["artifact-catalog"]).map_err(|_| legacy)?;
    ensure(
        !build.is_empty() && build.len() + catalog.len() <= 32,
        legacy,
    )?;
    for key in build.iter().chain(catalog) {
        ensure(date(&key["not_before"])? < date(&key["not_after"])?, legacy)?;
    }
    let revoked = array(&d["revoked_key_ids"]).map_err(|_| legacy)?;
    let mut unique = std::collections::BTreeSet::new();
    for v in revoked {
        ensure(unique.insert(string(v).map_err(|_| legacy)?), legacy)?;
    }
    trust::verify_bundle_history(pin, floor, &encode(bundle)?, development, true).map_err(|e| {
        match e {
            IntegrityFailure::TrustDevelopment => Error("trust_development"),
            IntegrityFailure::TrustMalformed(_) => Error("trust_malformed"),
            IntegrityFailure::TrustRollback => Error::Rollback,
            _ => Error::Trust,
        }
    })
}

fn check_prefix(old: &trust::VerifiedTrust, new: &trust::VerifiedTrust) -> Result<()> {
    ensure(
        new.root_history.len() >= old.root_history.len(),
        Error::Rollback,
    )?;
    ensure(
        new.root_history.starts_with(&old.root_history),
        Error::Conflict,
    )?;
    ensure(
        new.delegations_version >= old.delegations_version,
        Error::Rollback,
    )?;
    ensure(
        new.delegations_version != old.delegations_version
            || new.delegations_sha256 == old.delegations_sha256,
        Error::Conflict,
    )
}

pub(crate) struct Authority {
    pub signed: Signed,
    trust: trust::VerifiedTrust,
    pub generation: u64,
    pub targets: BTreeMap<String, Value>,
}

fn profile(release: &Value) -> Result<()> {
    ensure(
        (release["security_profile"] == "hardened-diversified")
            == !release["diversification_profile_id"].is_null(),
        Error::Scope,
    )
}
fn target_profile(release: &Value, target: &Value) -> Result<()> {
    ensure(
        (target["runtime_profile"] == "interpreter-full") == !target["host_abi_hash"].is_null(),
        Error::Scope,
    )?;
    ensure(
        !uses_native_transport(string(&target["runtime_profile"])?)
            || release["security_profile"] == "hardened",
        Error::Scope,
    )?;
    ensure(
        target["runtime_profile"] != IOS_AOT_LINK
            || (target["platform"] == "ios" && target["arch"] == "aarch64"),
        Error::Scope,
    )
}

impl Authority {
    pub(crate) fn verify(
        envelope: &Value,
        bundle: &Value,
        pin: &[u8],
        floor: u64,
        development: bool,
        now: u64,
        previous: Option<&Authority>,
        observed: &[trust::VerifiedTrust],
        release: Option<&Value>,
        live: bool,
    ) -> Result<Self> {
        let signed = Signed::open("update-delegation", envelope)?;
        let p = &signed.payload;
        profile(&p["release"])?;
        let issued = number(&p["issued_at"])?;
        let expires = number(&p["expires_at"])?;
        ensure(issued < expires, Error::Malformed)?;
        let mut targets = BTreeMap::new();
        let mut platform_arch = Vec::new();
        for target in array(&p["targets"])? {
            target_profile(&p["release"], target)?;
            ensure(
                target["runtime_profile"] != IOS_AOT_LINK || !target["supplement"].is_null(),
                Error::Scope,
            )?;
            for blob in [&target["primary"], &target["supplement"]]
                .into_iter()
                .filter(|v| !v.is_null())
            {
                ensure(number(&blob["size"])? <= PACKAGE_LIMIT, Error::Malformed)?;
            }
            platform_arch.push((string(&target["platform"])?, string(&target["arch"])?));
            let tid = digest(&encode(&json!({"target":target,"release":p["release"]}))?);
            targets.insert(tid, target.clone());
        }
        ordered(&platform_arch)?;
        let entries = array(&p["role_history"])?;
        let role_ids = entries
            .iter()
            .map(|e| string(&e["key_id"]))
            .collect::<Result<Vec<_>>>()?;
        ordered(&role_ids)?;
        let mut history = BTreeMap::new();
        for item in entries {
            history.insert(string(&item["key_id"])?, string(&item["role"])?);
        }
        let revoked = array(&p["revoked_key_ids"])?
            .iter()
            .map(string)
            .collect::<Result<Vec<_>>>()?;
        ordered(&revoked)?;
        ensure(
            revoked.iter().all(|id| history.contains_key(id)),
            Error::Role,
        )?;
        let mut role_count = 0;
        for role in ["patch-artifact", "online-selection"] {
            let entries = array(&p["roles"][role])?;
            role_count += entries.len();
            ordered(
                &entries
                    .iter()
                    .map(|e| string(&e["key_id"]))
                    .collect::<Result<Vec<_>>>()?,
            )?;
            for entry in entries {
                ensure(
                    number(&entry["not_before"])? < number(&entry["not_after"])?,
                    Error::Malformed,
                )?;
                let key = unb64(&entry["public_key"], 32, false)?;
                let id = string(&entry["key_id"])?;
                ensure(
                    trust::valid_point(&key)
                        && trust::key_id(&key) == id
                        && history.get(id) == Some(&role),
                    Error::Role,
                )?;
                ensure(!revoked.contains(&id), Error::Revoked)?;
            }
        }
        ensure(role_count <= 32, Error::Malformed)?;
        let trust = verify_trust(pin, floor, bundle, development)?;
        let root_hash = trust.root_history.last().ok_or(Error::Trust)?.1;
        ensure(
            p["root_version"] == trust.root_version.to_string()
                && p["root_sha256"] == hex::encode(root_hash)
                && p["build_delegations_version"] == trust.delegations_version.to_string()
                && p["build_delegations_sha256"] == hex::encode(trust.delegations_sha256),
            Error::Trust,
        )?;
        ensure(
            signed.signatures.len() >= trust.root.threshold
                && signed.signatures.iter().all(|(id, sig)| {
                    trust
                        .root
                        .keys
                        .iter()
                        .find(|key| key.id == *id)
                        .is_some_and(|key| trust::verify_ed25519(&key.raw, &signed.message, sig))
                }),
            Error::Trust,
        )?;
        ensure(issued <= now, Error::Expired)?;
        check_time(&trust, issued)?;
        if live {
            check_time(&trust, now)?;
            ensure(now < expires, Error::Expired)?;
        }
        ensure(release.is_none_or(|r| r == &p["release"]), Error::Scope)?;
        for old in observed {
            check_prefix(old, &trust)?;
        }
        for bundle in observed.iter().chain(std::iter::once(&trust)) {
            ensure(
                bundle
                    .revoked_key_ids
                    .iter()
                    .all(|id| revoked.contains(&id.as_str())),
                Error::Revoked,
            )?;
            for id in &bundle.root_key_ids {
                ensure(history.get(id.as_str()) == Some(&"root"), Error::Role)?;
            }
            for (role, keys) in [
                ("build-manifest", &bundle.build_manifest),
                ("artifact-catalog", &bundle.artifact_catalog),
            ] {
                for key in keys {
                    ensure(history.get(key.id.as_str()) == Some(&role), Error::Role)?;
                }
            }
        }
        ensure(
            !trust
                .build_manifest
                .iter()
                .chain(&trust.artifact_catalog)
                .any(|key| revoked.contains(&key.id.as_str())),
            Error::Revoked,
        )?;
        let generation = number(&p["generation"])?;
        if let Some(old) = previous {
            ensure(p["release"] == old.signed.payload["release"], Error::Scope)?;
            ensure(generation >= old.generation, Error::Rollback)?;
            ensure(
                generation != old.generation || signed.raw == old.signed.raw,
                Error::Conflict,
            )?;
            check_prefix(&old.trust, &trust)?;
            ensure(
                old.targets.iter().all(|(k, v)| targets.get(k) == Some(v)),
                Error::Scope,
            )?;
            for item in array(&old.signed.payload["role_history"])? {
                ensure(
                    history.get(string(&item["key_id"])?).copied() == item["role"].as_str(),
                    Error::Role,
                )?;
            }
            ensure(
                array(&old.signed.payload["revoked_key_ids"])?
                    .iter()
                    .all(|id| {
                        p["revoked_key_ids"]
                            .as_array()
                            .is_some_and(|list| list.contains(id))
                    }),
                Error::Revoked,
            )?;
        }
        Ok(Self {
            signed,
            trust,
            generation,
            targets,
        })
    }
    fn active_at(&self, now: u64) -> Result<()> {
        check_time(&self.trust, now)?;
        let p = &self.signed.payload;
        ensure(
            number(&p["issued_at"])? <= now && now < number(&p["expires_at"])?,
            Error::Expired,
        )
    }
    fn verify_role(&self, doc: &Signed, role: &str, at: &[u64]) -> Result<()> {
        let (kid, signature) = &doc.signatures[0];
        let p = &self.signed.payload;
        ensure(
            !array(&p["revoked_key_ids"])?.iter().any(|id| id == kid),
            Error::Revoked,
        )?;
        let entry = array(&p["roles"][role])?
            .iter()
            .find(|e| e["key_id"] == *kid)
            .ok_or(Error::Role)?;
        let start = number(&entry["not_before"])?;
        let end = number(&entry["not_after"])?;
        ensure(
            at.iter().all(|t| start <= *t && *t < end),
            Error("signer_outside_window"),
        )?;
        ensure(
            trust::verify_ed25519(
                &unb64(&entry["public_key"], 32, false)?,
                &doc.message,
                signature,
            ),
            if role == "patch-artifact" {
                Error::Artifact
            } else {
                Error::Trust
            },
        )
    }
}
fn check_time(trust: &trust::VerifiedTrust, now: u64) -> Result<()> {
    let now = i64::try_from(now).map_err(|_| Error::Expired)?;
    ensure(
        now < timestamp(&trust.root.expires_at)?
            && timestamp(&trust.issued_at)? <= now
            && now < timestamp(&trust.expires_at)?,
        Error::Expired,
    )
}

pub(crate) fn verify_statement(
    envelope: &Value,
    authority: &Authority,
    now: u64,
    native_limit: u64,
    live: bool,
) -> Result<Signed> {
    let doc = Signed::open("patch-artifact", envelope)?;
    let p = &doc.payload;
    profile(&p["release"])?;
    target_profile(&p["release"], p)?;
    let runtime = string(&p["runtime_profile"])?;
    let native = uses_native_transport(runtime);
    let (format, encryption) = match runtime {
        IOS_AOT_LINK => ("ios-aot-link-vmcode-v1", "transport-aes-256-gcm"),
        "native-aot" => ("native-aot-image-v1", "transport-aes-256-gcm"),
        _ => ("open-aot-vmcode-encrypted-v1", "artifact-aes-256-gcm"),
    };
    ensure(
        p["format"] == format
            && p["encryption"] == encryption
            && p["artifact_key_id"].is_null() == native,
        Error::Scope,
    )?;
    ensure(
        number(&p["transport"]["size"])? <= PATCH_LIMIT
            && number(&p["artifact"]["size"])? <= if native { native_limit } else { PATCH_LIMIT },
        Error::Malformed,
    )?;
    let target = authority
        .targets
        .get(string(&p["target_id"])?)
        .ok_or(Error::Scope)?;
    ensure(
        p["release"] == authority.signed.payload["release"] && same(p, target, TARGET),
        Error::Scope,
    )?;
    let issued = number(&p["issued_at"])?;
    ensure(issued <= now, Error::Expired)?;
    if live {
        authority.active_at(now)?;
    }
    let times = [issued, now];
    authority.verify_role(&doc, "patch-artifact", &times[..if live { 2 } else { 1 }])?;
    Ok(doc)
}

fn validate_prior(prior: &Value) -> Result<()> {
    ensure(
        (prior["generation"] == "0") == prior["delegation_sha256"].is_null()
            && (prior["epoch"] == "0") == prior["grant_sha256"].is_null()
            && (prior["generation"] != "0" || prior["epoch"] == "0"),
        Error::Malformed,
    )
}
pub(crate) fn validate_q(q: &Value) -> Result<()> {
    shape("q", q)?;
    profile(q)?;
    target_profile(q, q)?;
    validate_prior(&q["prior"])
}
fn domain_bytes(domain: &str, v: &Value) -> Result<Vec<u8>> {
    let mut bytes = domain.as_bytes().to_vec();
    bytes.extend_from_slice(&encode(v)?);
    Ok(bytes)
}
pub(crate) fn stable_digest(grant: &Value) -> Result<String> {
    Ok(digest(&domain_bytes(
        "open-shorebird.selection-grant.v3:",
        grant,
    )?))
}
fn delivery_aad(grant: &Value, statement: &Value, nonce: &Value) -> Result<Vec<u8>> {
    domain_bytes(
        "open-shorebird.native-delivery.v3:",
        &json!({
            "target_id":grant["target_id"],"installation_key_id":grant["installation_key_id"],
            "generation":grant["generation"],"statement_sha256":grant["statement_sha256"],
            "client_id_hash":grant["descriptor"]["scope"]["client_id_hash"],"epoch":grant["descriptor"]["epoch"],
            "grant_sha256":stable_digest(grant)?,"transport_sha256":statement["transport"]["sha256"],
            "delivery_nonce":nonce
        }),
    )
}
pub(crate) fn compare_grant(grant: &Value, prior: &Value) -> Result<()> {
    validate_prior(prior)?;
    let generation = number(&grant["generation"])?;
    let previous = number(&prior["generation"])?;
    ensure(generation >= previous, Error::Rollback)?;
    if generation == previous {
        ensure(
            grant["delegation_sha256"] == prior["delegation_sha256"],
            Error::Conflict,
        )?;
        let epoch = number(&grant["descriptor"]["epoch"])?;
        let old = number(&prior["epoch"])?;
        ensure(
            epoch > old || (epoch == old && prior["grant_sha256"] == stable_digest(grant)?),
            Error::Selection,
        )?;
    }
    Ok(())
}
pub(crate) fn secure_url(v: &Value) -> Result<url::Url> {
    let s = string(v)?;
    let uri = url::Url::parse(s).map_err(|_| Error::Malformed)?;
    let authority = s
        .strip_prefix("https://")
        .and_then(|t| t.split(['/', '?', '#']).next())
        .ok_or(Error::Malformed)?;
    ensure(
        !authority.is_empty()
            && !authority.contains('@')
            && uri.host().is_some()
            && uri.port() != Some(0)
            && uri.fragment().is_none()
            && !s.contains('\\')
            && !s.chars().any(char::is_whitespace),
        Error::Malformed,
    )?;
    Ok(uri)
}

pub(crate) struct Selection {
    pub online: Signed,
    pub statement: Option<Signed>,
}
impl Selection {
    pub(crate) fn status(&self, now: u64) -> Result<&'static str> {
        let d = &self.online.payload["grant"]["descriptor"];
        for bound in [
            Some(&d["offline_valid_until"]),
            self.statement
                .as_ref()
                .map(|s| &s.payload["offline_expires_at"]),
        ]
        .into_iter()
        .flatten()
        {
            if !bound.is_null() && now >= number(bound)? {
                return Ok("grant_expired");
            }
        }
        if now < number(&d["not_before"])? {
            return Ok("future");
        }
        Ok(if self.statement.is_some() {
            "patch"
        } else {
            "base"
        })
    }
    pub(crate) fn verify(
        envelope: &Value,
        statement: &Value,
        authority: &Authority,
        request: &Value,
        now: u64,
        native_limit: u64,
        online: bool,
    ) -> Result<Self> {
        validate_q(request)?;
        let signed = Signed::open("online-selection", envelope)?;
        let p = &signed.payload;
        let grant = &p["grant"];
        let d = &grant["descriptor"];
        let descriptor: crate::selection_v2::Descriptor =
            serde_json::from_value(d.clone()).map_err(|_| Error::Malformed)?;
        descriptor
            .validate_for_protocol(3)
            .map_err(|_| Error::Scope)?;
        let base = d["target"]["kind"] == "base";
        ensure(
            base == grant["installation_key_id"].is_null()
                && base == grant["statement_sha256"].is_null(),
            Error::Scope,
        )?;
        ensure(p["grant_sha256"] == stable_digest(grant)?, Error::Selection)?;
        ensure(base == p["delivery"].is_null(), Error::Artifact)?;
        if !base {
            let delivery = &p["delivery"];
            secure_url(&delivery["download_url"])?;
            ensure(
                number(&delivery["wire"]["size"])? <= PATCH_LIMIT + 16,
                Error::Malformed,
            )?;
            let enc = &delivery["encryption"];
            if !enc.is_null() {
                for (name, len) in [("key_id", 12), ("nonce", 12), ("delivery_nonce", 16)] {
                    ensure(unb64(&enc[name], len, true)?.len() == len, Error::Malformed)?;
                }
                unb64(&enc["aad"], 1536, true)?;
            }
        }
        let issued = number(&p["issued_at"])?;
        if online {
            ensure(now.abs_diff(issued) <= 300, Error::Expired)?;
            authority.active_at(now)?;
        }
        authority.active_at(issued)?;
        let times = [issued, now];
        authority.verify_role(
            &signed,
            "online-selection",
            &times[..if online { 2 } else { 1 }],
        )?;
        ensure(
            &p["request"] == request
                && same(request, &authority.signed.payload["release"], RELEASE),
            Error::Scope,
        )?;
        let target = authority
            .targets
            .get(string(&grant["target_id"])?)
            .ok_or(Error::Scope)?;
        ensure(
            same(request, target, TARGET)
                && request["manifest_sha256"] == target["manifest_sha256"]
                && same(request, &d["scope"], TARGET)
                && same(
                    request,
                    &d["scope"],
                    &["app_id", "release_version", "client_id_hash"],
                )
                && request["channel"] == d["channel"],
            Error::Scope,
        )?;
        ensure(
            grant["generation"] == authority.generation.to_string()
                && grant["delegation_sha256"] == authority.signed.digest,
            Error::Conflict,
        )?;
        compare_grant(grant, &request["prior"])?;
        ensure(base == statement.is_null(), Error::Artifact)?;
        let statement = if base {
            None
        } else {
            let approval = verify_statement(statement, authority, issued, native_limit, true)?;
            if online {
                ensure(
                    number(&approval.payload["issued_at"])? <= now,
                    Error::Expired,
                )?;
                authority.verify_role(&approval, "patch-artifact", &[now])?;
            }
            let a = &approval.payload;
            ensure(
                grant["statement_sha256"] == approval.digest
                    && grant["target_id"] == a["target_id"]
                    && same(
                        &d["target"],
                        a,
                        &["patch_number", "encryption", "artifact_key_id"],
                    )
                    && d["target"]["artifact_hash"] == a["artifact"]["sha256"]
                    && same(d, a, &["variant_id", "license_type"]),
                Error::Artifact,
            )?;
            if !a["offline_expires_at"].is_null() {
                ensure(
                    !d["offline_valid_until"].is_null()
                        && number(&d["offline_valid_until"])? <= number(&a["offline_expires_at"])?,
                    Error("grant_expired"),
                )?;
            }
            let delivery = &p["delivery"];
            if uses_native_transport(string(&a["runtime_profile"])?) {
                let enc = &delivery["encryption"];
                ensure(
                    !enc.is_null()
                        && number(&delivery["wire"]["size"])?
                            == number(&a["transport"]["size"])? + 16
                        && unb64(&enc["aad"], 1536, true)?
                            == delivery_aad(grant, a, &enc["delivery_nonce"])?,
                    Error::Artifact,
                )?;
            } else {
                ensure(
                    delivery["encryption"].is_null() && delivery["wire"] == a["transport"],
                    Error::Artifact,
                )?;
            }
            Some(approval)
        };
        Ok(Self {
            online: signed,
            statement,
        })
    }
}

#[cfg(test)]
mod tests;

/// Only the signed flat P3 configuration carries product settings. Rust and
/// the platform routing code must see the same literal protocol marker.
pub(crate) fn verify_installed_policy(
    yaml: &crate::yaml::YamlConfig,
    text: &str,
) -> Result<String> {
    let marker = text
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(k, _)| k.trim() == "selection_protocol")
        .map(|(_, v)| v.trim());
    ensure(
        marker == Some("3") && !yaml.embedded_content_key,
        Error::Scope,
    )?;
    secure_url(&Value::String(yaml.base_url.clone().ok_or(Error::Scope)?))?;
    let raw = yaml.app_build_id.as_deref().ok_or(Error::Scope)?;
    let build = if raw.starts_with('"') {
        serde_json::from_str::<String>(raw).map_err(|_| Error::Malformed)?
    } else if raw.starts_with('\'') {
        raw.strip_prefix('\'')
            .and_then(|s| s.strip_suffix('\''))
            .ok_or(Error::Malformed)?
            .replace("''", "'")
    } else {
        raw.to_owned()
    };
    ensure(
        !build.is_empty()
            && build.len() <= 256
            && !build.chars().any(|c| c <= '\u{1f}' || c == '\u{7f}'),
        Error::Scope,
    )?;
    Ok(build)
}

pub(crate) fn device_body(kind: &str, bytes: &[u8]) -> Result<Value> {
    let cap = match kind {
        "check-response" | "authority-response" => wire::CONTROL,
        "authority-request"
        | "check-request"
        | "challenge-request"
        | "challenge-response"
        | "redemption-request"
        | "enrollment-response"
        | "key-response" => wire::DEVICE,
        _ => return Err(Error::Malformed),
    };
    let mut v = parse(bytes, cap, false)?;
    if let Err(err) = shape(kind, &v) {
        if kind == "key-response" {
            if let Value::String(secret) = v["key"].take() {
                let mut raw = secret.into_bytes();
                crate::encrypted_patch::wipe(&mut raw);
            }
        }
        return Err(err);
    }
    match kind {
        "check-request" => validate_q(&v["request"])?,
        "challenge-request" => challenge::validate_challenge(&v, false)?,
        "challenge-response" | "redemption-request" => {
            challenge::validate_challenge(&v["challenge"], true)?;
            if kind == "redemption-request" {
                ensure(unb64(&v["proof"], 64, false)?.len() == 64, Error::Malformed)?;
            }
        }
        _ => (),
    }
    Ok(v)
}
