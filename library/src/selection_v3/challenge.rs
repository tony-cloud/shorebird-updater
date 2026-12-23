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
/// Verifies that `v` is a canonical standard base64 encoding of a 32-byte key,
/// wiping every decoded and re-encoded temporary buffer before returning.
fn verify_canonical_secret_key_b64(v: &Value) -> Result<()> {
    use base64::{engine::general_purpose::STANDARD, Engine};

    let text = v.as_str().ok_or(Error::Malformed)?;
    ensure(text.len() == 44, Error::Malformed)?;
    let mut raw = [0u8; 36];
    let decoded = STANDARD.decode_slice(text.as_bytes(), &mut raw);
    let result = match decoded {
        Ok(32) => {
            let mut reencoded = [0u8; 44];
            let matches = STANDARD
                .encode_slice(&raw[..32], &mut reencoded)
                .is_ok_and(|len| len == 44 && reencoded.as_slice() == text.as_bytes());
            crate::encrypted_patch::wipe(&mut reencoded);
            ensure(matches, Error::Malformed)
        }
        _ => Err(Error::Malformed),
    };
    crate::encrypted_patch::wipe(&mut raw);
    result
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
        verify_canonical_secret_key_b64(&response["key"])?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn verify_canonical_secret_key_b64_accepts_32_byte_canonical_and_rejects_bad_inputs() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let valid = STANDARD.encode([0x42u8; 32]);
        assert!(verify_canonical_secret_key_b64(&json!(valid)).is_ok());

        // Non-canonical trailing bits in last base64 character (32 bytes = 256 bits,
        // 44 base64 chars with "==" padding has 4 spare bits in char index 41).
        let mut non_canonical = valid.into_bytes();
        non_canonical[42] = b'B'; // corrupt padding
        assert!(
            verify_canonical_secret_key_b64(&json!(String::from_utf8(non_canonical).unwrap()))
                .is_err()
        );
        // Wrong length (31 bytes, 33 bytes, empty)
        assert!(verify_canonical_secret_key_b64(&json!(STANDARD.encode([1u8; 31]))).is_err());
        assert!(verify_canonical_secret_key_b64(&json!(STANDARD.encode([1u8; 33]))).is_err());
        assert!(verify_canonical_secret_key_b64(&json!("")).is_err());
        assert!(verify_canonical_secret_key_b64(&json!(123)).is_err());
    }
}
