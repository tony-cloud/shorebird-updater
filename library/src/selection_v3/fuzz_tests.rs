//! Deterministic boundary fuzzing tests for P4/P5 parser surfaces.
//!
//! Exercises bounded wire JSON (`wire::parse`, `device_body`), SPKI pinning
//! (`SpkiPinPolicy::admitted_for_origin`, `SpkiPinPolicy::from_pins`), first-party
//! TLS YAML (`ServiceTrust::admitted`), and `YamlConfig::from_yaml` against
//! thousands of deterministic PRNG-generated corruptions, truncations,
//! control characters, deep nesting, duplicate keys, and non-UTF8 byte slices.

use super::{
    device_body,
    service_tls::ServiceTrust,
    spki_pins::{spki_sha256, SpkiPinPolicy},
    wire::{encode, parse, CONTROL, DEVICE},
};
use crate::yaml::YamlConfig;

/// Simple deterministic xorshift64* PRNG so fuzz suites are 100% reproducible.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }

    fn random_bytes(&mut self, max_len: usize) -> Vec<u8> {
        let len = self.next_usize(max_len + 1);
        (0..len).map(|_| (self.next_u64() & 0xff) as u8).collect()
    }

    fn random_ascii(&mut self, max_len: usize, alphabet: &[u8]) -> String {
        let len = self.next_usize(max_len + 1);
        let bytes: Vec<u8> = (0..len)
            .map(|_| alphabet[self.next_usize(alphabet.len())])
            .collect();
        String::from_utf8(bytes).expect("ascii alphabet")
    }
}

#[test]
fn fuzz_wire_parse_and_device_body_never_panic_and_enforce_canonical_roundtrip() {
    let mut rng = Rng::new(0x5B04_EB1D_0000_0001);
    let json_alphabet = b"{\"a\":1,\"b\":[true,false,null,-0,99999999999999999999],\\u0000}\n\r\t ";
    let kinds = [
        "check-response",
        "authority-response",
        "authority-request",
        "check-request",
        "challenge-request",
        "challenge-response",
        "redemption-request",
        "enrollment-response",
        "key-response",
        "unknown-kind",
    ];

    // Explicit adversarial edge cases: deep nesting, duplicate keys, control chars, oversized.
    let deep_arrays = format!("{}{}", "[".repeat(32), "]".repeat(32));
    assert!(parse(deep_arrays.as_bytes(), CONTROL, false).is_err());
    assert!(parse(br#"{"a":1,"a":2}"#, CONTROL, false).is_err());
    assert!(parse(b"{\"a\":\"\x01\"}", CONTROL, false).is_err());
    assert!(parse(&vec![b' '; DEVICE + 1], DEVICE, false).is_err());
    assert!(parse(br#"{"b":1,"a":2}"#, CONTROL, true).is_err());

    for i in 0..800 {
        let payload = if i % 2 == 0 {
            rng.random_bytes(256)
        } else {
            rng.random_ascii(256, json_alphabet).into_bytes()
        };

        // Non-canonical parse: if accepted, canonical re-encode MUST re-parse canonically.
        if let Ok(val) = parse(&payload, CONTROL, false) {
            let canonical = encode(&val).expect("accepted value must canonicalize");
            let reparsed = parse(&canonical, CONTROL, true)
                .expect("canonical bytes must re-parse in canonical mode");
            assert_eq!(val, reparsed);
        }

        // Canonical parse: if accepted, bytes must equal canonical encoding.
        if let Ok(val) = parse(&payload, CONTROL, true) {
            assert_eq!(encode(&val).unwrap(), payload);
        }

        let kind = kinds[i % kinds.len()];
        let _ = device_body(kind, &payload);
    }
}

#[test]
fn fuzz_spki_pins_and_service_tls_never_panic_and_enforce_invariants() {
    let mut rng = Rng::new(0x5B04_EB1D_0000_0002);
    let pin_alphabet = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=,: \t\n\r\x00\"'#";
    let origins = [
        "https://updates.example.com",
        "https://updates.example.com:8443",
        "http://updates.example.com",
        "https://user:pass@updates.example.com",
        "not-a-url",
    ];

    let valid_pin_a = "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let valid_pin_b = "sha256/AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
    let valid_pair = format!("{valid_pin_a},{valid_pin_b}");

    // Baseline positive sanity check.
    assert!(SpkiPinPolicy::from_pins("https://updates.example.com", &valid_pair).is_ok());

    for i in 0..800 {
        let raw_pins = if i % 4 == 0 {
            // Mutate a valid pin pair by 1 character.
            let mut bytes = valid_pair.as_bytes().to_vec();
            let pos = rng.next_usize(bytes.len());
            bytes[pos] = pin_alphabet[rng.next_usize(pin_alphabet.len())];
            String::from_utf8_lossy(&bytes).into_owned()
        } else {
            rng.random_ascii(600, pin_alphabet)
        };
        let origin = origins[i % origins.len()];

        if let Ok(policy) = SpkiPinPolicy::from_pins(origin, &raw_pins) {
            assert!(origin.starts_with("https://"), "non-https origin admitted");
            assert!((2..=8).contains(&policy.pins().len()));
            assert!(policy.applies_to_url(origin));
            assert!(!policy.applies_to_url("https://storage.googleapis.com/artifact"));
        }
        // Arbitrary DER bytes must never panic spki_sha256.
        let random_der = rng.random_bytes(128);
        let _ = spki_sha256(&random_der);

        let yaml = format!(
            "app_id: 11111111-1111-4111-8111-111111111111\n\
             base_url: {origin}\n\
             security_development_exceptions: false\n\
             update_service_spki_pins: {raw_pins}\n"
        );
        let dev_flag = i % 3 == 0;
        if let Ok(Some(_)) = SpkiPinPolicy::admitted_for_origin(&yaml, origin, dev_flag) {
            assert!(!dev_flag, "SPKI pins must never be admitted when development=true");
        }
        let _ = ServiceTrust::admitted(&yaml, origin, dev_flag);
    }
}

#[test]
fn fuzz_yaml_config_parser_never_panics_on_arbitrary_input() {
    let mut rng = Rng::new(0x5B04_EB1D_0000_0003);
    let yaml_alphabet = b"abcdefghijklmnopqrstuvwxyz_0123456789:-/. \"'#\n\r\t\\[]{}&*\x00";

    for _ in 0..800 {
        let doc = rng.random_ascii(512, yaml_alphabet);
        let _ = YamlConfig::from_yaml(&doc);
    }

    // Duplicate-key detection must always fire when a key is repeated.
    let dup = "app_id: a\nbase_url: https://a.example\nbase_url: https://b.example\n";
    let parsed = YamlConfig::from_yaml(dup).expect("legacy yaml parses with duplicate tracking");
    assert!(parsed.duplicate_keys.iter().any(|k| k == "base_url"));
}
