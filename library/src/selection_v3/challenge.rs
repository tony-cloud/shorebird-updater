use super::wire::{number, shape, unb64};
use super::{domain_bytes, ensure, same, secure_url, string, Error, Result};
use serde_json::Value;
use sha2::{Digest, Sha256};

const INVALID: Error = Error("challenge_invalid");

pub(crate) fn installation_key_id(point: &[u8]) -> Result<String> {
    ensure(point.len() == 65 && point[0] == 4, INVALID)?;
    p256::PublicKey::from_sec1_bytes(point).map_err(|_| INVALID)?;
    Ok(format!(
        "p256-sha256:{}",
        hex::encode(Sha256::digest(point))
    ))
}
pub(super) fn validate_challenge(c: &Value, issued: bool) -> Result<()> {
    let enroll = c["action"] == "enroll";
    ensure(
        (c["epoch"] == "0") == c["grant_sha256"].is_null() && (c["epoch"] == "0") == enroll,
        Error::Malformed,
    )?;
    if enroll {
        ensure(c["requested_key_id"] == c["installation_key_id"], INVALID)?;
    } else if c["action"] == "native-key" {
        ensure(
            unb64(&c["requested_key_id"], 12, true)?.len() == 12,
            Error::Malformed,
        )?;
    }
    if issued {
        let origin = secure_url(&c["audience"])?;
        ensure(
            origin.origin().ascii_serialization() == string(&c["audience"])?
                && origin.host_str().is_some_and(str::is_ascii),
            Error::Malformed,
        )?;
        ensure(unb64(&c["nonce"], 32, false)?.len() == 32, Error::Malformed)?;
    }
    Ok(())
}
fn time_ok(c: &Value, now: u64) -> Result<()> {
    let expiry = number(&c["expires_at"])?;
    ensure(expiry > now && expiry - now <= 60, INVALID)
}
pub(crate) fn verify_challenge<'a>(
    response: &'a Value,
    request: &Value,
    origin: &str,
    revision: &str,
    now: u64,
) -> Result<&'a Value> {
    shape("challenge-request", request)?;
    validate_challenge(request, false)?;
    shape("challenge-response", response)?;
    let c = &response["challenge"];
    validate_challenge(c, true)?;
    for (key, value) in request.as_object().ok_or(Error::Malformed)? {
        ensure(key == "version" || c.get(key) == Some(value), INVALID)?;
    }
    ensure(
        c["audience"] == origin && c["binding_revision"] == revision,
        INVALID,
    )?;
    time_ok(c, now)?;
    Ok(c)
}
pub(crate) fn proof_message(c: &Value) -> Result<Vec<u8>> {
    domain_bytes("open-shorebird.install-proof.v3:", c)
}

/// Check a platform-generated raw signature before redeeming the challenge.
pub(crate) fn verify_proof(
    redemption: &Value,
    issued: &Value,
    point: &[u8],
    now: u64,
) -> Result<()> {
    shape("redemption-request", redemption)?;
    let c = &redemption["challenge"];
    validate_challenge(c, true)?;
    ensure(
        c == issued && c["installation_key_id"] == installation_key_id(point)?,
        INVALID,
    )?;
    time_ok(c, now)?;
    let proof = unb64(&redemption["proof"], 64, false)?;
    ensure(proof.len() == 64, Error::Malformed)?;
    // Half the NIST P-256 group order in big endian. ring checks both
    // scalars and the ECDSA signature; the wire also requires low S.
    const HALF_N: [u8; 32] = [
        0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31,
        0x92, 0xa8,
    ];
    ensure(&proof[32..] <= HALF_N.as_slice(), INVALID)?;
    ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_FIXED, point)
        .verify(&proof_message(c)?, &proof)
        .map_err(|_| INVALID)
}
pub(crate) fn verify_redemption(
    response: &Value,
    challenge: &Value,
    statement: &Value,
) -> Result<()> {
    if challenge["action"] == "enroll" {
        shape("enrollment-response", response)?;
        ensure(
            same(
                response,
                challenge,
                &["binding_revision", "installation_key_id"],
            ),
            INVALID,
        )
    } else {
        shape("key-response", response)?;
        let mut key = unb64(&response["key"], 32, false)?;
        let length = key.len();
        crate::encrypted_patch::wipe(&mut key);
        ensure(length == 32, Error::Malformed)?;
        ensure(
            &response["statement_sha256"] == statement
                && same(
                    response,
                    challenge,
                    &[
                        "installation_key_id",
                        "generation",
                        "epoch",
                        "grant_sha256",
                        "requested_key_id",
                    ],
                ),
            INVALID,
        )
    }
}
