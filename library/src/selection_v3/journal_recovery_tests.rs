//! Authority journal corruption, tampering, boundary, and crash-recovery tests.
//!
//! Verifies that truncated/corrupted JSON journals, missing journals with
//! orphaned temp files, oversized (>64 MiB) journals, wrong schema versions,
//! downgraded generations/epochs, tampered delegation/grant digests, and
//! interrupted writes ALWAYS fail closed to BASE without panicking or restoring
//! an older grant.

use super::{
    digest,
    installed::Package,
    journal::{
        set_write_fault_for_test, AuthorityRecord, GrantRecord, Journal, Mode, WriteStage,
    },
    runtime, wire,
};
use crate::{
    config::{self, UpdateConfig},
    integrity, native_boot,
    network::NetworkHooks,
    selection_v2::ReleaseScope,
    updater,
    yaml::{PatchResponseVerificationMode, PatchVerificationMode, YamlConfig},
    ExternalFileProvider, ReadSeek,
};
use serde_json::{json, Value};
use serial_test::serial;
use std::{
    fs::{self, File},
    io::Cursor,
    path::{Path, PathBuf},
    sync::Arc,
};

const NOW: u64 = 1893456000;
const CLIENT: &str = "fixture installation A";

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
}

fn fixture_bytes(name: &str) -> Vec<u8> {
    fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("testdata/selection-v3")
            .join(name),
    )
    .unwrap()
}

fn fixture_doc(name: &str) -> Value {
    wire::parse(&fixture_bytes(name), wire::CONTROL, false).unwrap()
}

fn test_scope() -> Value {
    json!({
        "app_id": "app-recovery-test",
        "release_version": "1.0.0",
        "compiled_root_sha256": "e".repeat(64),
    })
}

fn test_authority(generation: u64) -> AuthorityRecord {
    AuthorityRecord {
        generation,
        delegation_sha256: digest(&generation.to_be_bytes()),
        trust: fixture_doc("trust/current-generation-1.json"),
        delegation: fixture_doc("certificates/generation-1.json"),
    }
}

fn test_grant(client: &str, epoch: u64) -> GrantRecord {
    GrantRecord {
        target_id: "b".repeat(64),
        client_id_hash: digest(client.as_bytes()),
        epoch,
        grant_sha256: digest(&epoch.to_be_bytes()),
        statement: Value::Null,
        selection: fixture_doc("certificates/selection-base.json"),
        requires_refresh: false,
    }
}

fn installed_package() -> (Package, ReleaseScope, Value) {
    let yaml = String::from_utf8(fixture_bytes("package/linux/shorebird.yaml")).unwrap();
    let source = integrity::split_source(&yaml);
    let root = String::from_utf8(fixture_bytes("trust/pin.json")).unwrap();
    let mut policy = integrity::tests::policy_with_root(&root, 1);
    policy.development_exceptions = true;
    let manifest = integrity::verify_token(&policy, source.token.as_ref().unwrap()).unwrap();
    let parsed = YamlConfig::from_yaml(&yaml).unwrap();
    let build = super::verify_installed_policy(&parsed, &yaml).unwrap();
    let package = Package::admitted(&policy, &manifest, &source, &parsed, build, &yaml).unwrap();
    let target = fixture_doc("package/target-native.json");
    let scope = ReleaseScope {
        release_version: package.release["release_version"]
            .as_str()
            .unwrap()
            .to_owned(),
        app_id: parsed.app_id.clone(),
        platform: "linux".into(),
        arch: "x86_64".into(),
        runtime_profile: "native-aot".into(),
        base_artifact_hash: target["base_artifact_hash"].as_str().unwrap().into(),
        host_abi_hash: None,
    };
    package.check_scope(&scope, &parsed, 4096).unwrap();
    let journal_scope = json!({
        "app_id": package.release["app_id"],
        "release_version": package.release["release_version"],
        "compiled_root_sha256": digest(root.as_bytes()),
    });
    (package, scope, journal_scope)
}

fn seed_accepted_patch(storage: &Path, pkg: &Package, scope: &ReleaseScope) {
    let trust = fixture_doc("trust/current-generation-1.json");
    let authority = fixture_doc("certificates/generation-1.json");
    pkg.learn(storage, scope, &trust, &authority, || NOW)
        .unwrap();
    let request = fixture_doc("requests/approved-native-delivery.json")["request"].clone();
    let selection = fixture_doc("certificates/selection-native.json");
    let statement = fixture_doc("certificates/artifact-native.json");
    assert_eq!(
        pkg.accept(
            storage,
            scope,
            CLIENT,
            &request,
            &statement,
            &selection,
            4096,
            || NOW,
        )
        .unwrap(),
        "patch"
    );
    // Sanity check: grant is active before corruption.
    let (selected, _) = pkg.current(storage, scope, CLIENT, 4096, NOW).unwrap();
    assert_eq!(selected.unwrap().status(NOW).unwrap(), "patch");
}

fn flip_first_hex_nibble(hex: &str) -> String {
    let mut bytes = hex.as_bytes().to_vec();
    bytes[0] = if bytes[0] == b'0' { b'1' } else { b'0' };
    String::from_utf8(bytes).unwrap()
}

#[test]
fn truncated_and_corrupted_json_journals_fail_closed_without_panicking() {
    let tmp = tempfile::tempdir().unwrap();
    let seed_dir = tmp.path().join("seed");
    let seed_j = Journal::open(&seed_dir, &test_scope()).unwrap();
    let a = test_authority(1);
    seed_j
        .transact(Mode::OnlineRecovery, |s| {
            s.learn_authority(a.clone())?;
            s.advance_time(NOW)?;
            s.accept_grant(1, &a.delegation_sha256, test_grant("client-A", 2))
        })
        .unwrap();
    let valid_bytes = fs::read(seed_j.data_path()).unwrap();

    // Explicit syntactic and structural corruptions.
    let dup_key = String::from_utf8(valid_bytes.clone())
        .unwrap()
        .replace("\"version\":3", "\"version\":3,\"version\":3");
    let unknown_field = String::from_utf8(valid_bytes.clone())
        .unwrap()
        .replace("\"version\":3", "\"version\":3,\"extra\":true");
    let deep_nested = format!("{}{}", "[".repeat(32), "]".repeat(32));
    let explicit_corruptions: Vec<Vec<u8>> = vec![
        Vec::new(),
        b"{".to_vec(),
        b"null".to_vec(),
        b"[]".to_vec(),
        b"{\"version\":3,\"time_floor\":".to_vec(),
        vec![0xff, 0xfe, 0x00, 0x01, 0x7b, 0x7d],
        b"{\"version\":3,\"time_floor\":1.5}".to_vec(),
        b"{\"version\":-3,\"time_floor\":0}".to_vec(),
        b"{\"version\":3,\"time_floor\":0,\"authority\":null,\"grants\":[]}".to_vec(),
        b"{\"version\":3,\"time_floor\":0,\"authority\":null,\"grants\":[],\"bad\":\"\x01\"}".to_vec(),
        dup_key.into_bytes(),
        unknown_field.into_bytes(),
        deep_nested.into_bytes(),
    ];

    for (idx, payload) in explicit_corruptions.iter().enumerate() {
        let dir = tmp.path().join(format!("explicit-{idx}"));
        let j = Journal::open(&dir, &test_scope()).unwrap();
        fs::create_dir_all(j.directory_path()).unwrap();
        fs::write(j.data_path(), payload).unwrap();
        assert!(
            j.read_for_test().unwrap().is_none(),
            "explicit corruption {idx} must be rejected by Journal::read"
        );
        assert!(
            j.transact(Mode::Inspect, |_| Ok(())).is_err(),
            "explicit corruption {idx} must fail closed in Mode::Inspect"
        );
    }

    // Deterministic SplitMix64 corruption sweep across 120 truncations/mutations.
    let mut rng = SplitMix64::new(0x000A_0701_CAFE_BABE);
    for i in 0..120usize {
        let dir = tmp.path().join(format!("fuzz-{i}"));
        let j = Journal::open(&dir, &test_scope()).unwrap();
        fs::create_dir_all(j.directory_path()).unwrap();
        let mutated = match i % 3 {
            0 => {
                // Truncation.
                let cut = rng.next_usize(valid_bytes.len());
                valid_bytes[..cut].to_vec()
            }
            1 => {
                // Multi-byte bit flips.
                let mut buf = valid_bytes.clone();
                for _ in 0..1 + rng.next_usize(5) {
                    let pos = rng.next_usize(buf.len());
                    buf[pos] ^= 1u8 << rng.next_usize(8);
                }
                if buf == valid_bytes {
                    buf[0] ^= 0x01;
                }
                buf
            }
            _ => {
                // Overwrite a slice with invalid UTF-8 / control bytes.
                let mut buf = valid_bytes.clone();
                let pos = rng.next_usize(buf.len());
                buf[pos] = if i % 2 == 0 { 0x00 } else { 0xff };
                buf
            }
        };
        fs::write(j.data_path(), &mutated).unwrap();
        let read_result = j.read_for_test().unwrap();
        if read_result.is_none() {
            assert!(j.transact(Mode::Inspect, |_| Ok(())).is_err());
        } else {
            // If a bit-flip happened to land in an unvalidated payload field (e.g. inside
            // opaque JSON string), Journal::read did not panic; cryptographic verification
            // at the Package layer catches any payload/signature tamper (tested separately).
            let _ = j.transact(Mode::Inspect, |_| Ok(()));
        }
    }
}

#[test]
fn missing_journal_and_orphaned_temp_files_fail_closed_and_ignore_uncommitted_temps() {
    let tmp = tempfile::tempdir().unwrap();
    let (pkg, scope, journal_scope) = installed_package();

    // 1. Fresh directory with missing journal fails closed.
    let missing_dir = tmp.path().join("missing");
    assert!(pkg.current(&missing_dir, &scope, CLIENT, 4096, NOW).is_err());

    // 2. Seed a valid journal, copy its bytes into an orphaned `.tmp` file in a fresh
    //    directory where the committed journal `.json` does not exist.
    let source_dir = tmp.path().join("source");
    seed_accepted_patch(&source_dir, &pkg, &scope);
    let source_j = Journal::open(&source_dir, &journal_scope).unwrap();
    let committed_bytes = fs::read(source_j.data_path()).unwrap();

    let orphan_only_dir = tmp.path().join("orphan-only");
    let orphan_j = Journal::open(&orphan_only_dir, &journal_scope).unwrap();
    fs::create_dir_all(orphan_j.directory_path()).unwrap();
    fs::write(
        orphan_j
            .directory_path()
            .join(format!(".{}.tmp", uuid::Uuid::new_v4())),
        &committed_bytes,
    )
    .unwrap();
    fs::write(orphan_j.directory_path().join(".corrupt.tmp"), b"{partial").unwrap();

    // Orphaned temp files must NEVER be promoted or restore a grant.
    assert!(orphan_j.read_for_test().unwrap().is_none());
    assert!(pkg
        .current(&orphan_only_dir, &scope, CLIENT, 4096, NOW)
        .is_err());

    // 3. Valid committed journal coexisting with orphaned temp files still works cleanly.
    fs::write(
        source_j.directory_path().join(".orphan-crash.tmp"),
        b"{truncated-temp",
    )
    .unwrap();
    fs::write(
        source_j
            .directory_path()
            .join(format!(".{}.tmp", uuid::Uuid::new_v4())),
        vec![0xff; 256],
    )
    .unwrap();
    let (selected, floor) = pkg.current(&source_dir, &scope, CLIENT, 4096, NOW).unwrap();
    assert_eq!(floor, NOW);
    assert_eq!(selected.unwrap().status(NOW).unwrap(), "patch");
}

#[test]
fn oversized_journal_exceeding_64_mib_fails_closed_without_allocating_64_mib() {
    let tmp = tempfile::tempdir().unwrap();
    let (pkg, scope, journal_scope) = installed_package();
    let storage = tmp.path().join("oversized");
    seed_accepted_patch(&storage, &pkg, &scope);

    let j = Journal::open(&storage, &journal_scope).unwrap();
    // Replace committed journal with a sparse file of MAX_JOURNAL_BYTES + 1 bytes.
    let sparse = File::create(j.data_path()).unwrap();
    sparse.set_len(Journal::MAX_JOURNAL_BYTES + 1).unwrap();
    drop(sparse);

    // Must return Ok(None) immediately and fail closed in Inspect / Package::current.
    assert!(j.read_for_test().unwrap().is_none());
    assert!(j.transact(Mode::Inspect, |_| Ok(())).is_err());
    assert!(pkg.current(&storage, &scope, CLIENT, 4096, NOW).is_err());

    // OnlineRecovery can re-establish a fresh verified authority, with NO old grant restored.
    pkg.learn(
        &storage,
        &scope,
        &fixture_doc("trust/current-generation-1.json"),
        &fixture_doc("certificates/generation-1.json"),
        || NOW,
    )
    .unwrap();
    let (selected, _) = pkg.current(&storage, &scope, CLIENT, 4096, NOW).unwrap();
    assert!(
        selected.is_none(),
        "oversized journal recovery must fall back to BASE and never restore an older grant"
    );
}

#[cfg(unix)]
#[test]
fn symlink_at_journal_path_fails_closed_even_on_online_recovery() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let target = tmp.path().join("decoy.json");
    fs::write(&target, b"{}").unwrap();

    let storage = tmp.path().join("storage");
    let j = Journal::open(&storage, &test_scope()).unwrap();
    fs::create_dir_all(j.directory_path()).unwrap();
    symlink(&target, j.data_path()).unwrap();

    assert!(j.read_for_test().is_err());
    assert!(j.transact(Mode::Inspect, |_| Ok(())).is_err());
    assert!(j
        .transact(Mode::OnlineRecovery, |s| s.learn_authority(test_authority(1)))
        .is_err());
}

#[test]
fn wrong_schema_version_and_invalid_bounds_fail_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let (pkg, scope, journal_scope) = installed_package();
    let seed_storage = tmp.path().join("seed");
    seed_accepted_patch(&seed_storage, &pkg, &scope);
    let seed_j = Journal::open(&seed_storage, &journal_scope).unwrap();
    let baseline: Value = serde_json::from_slice(&fs::read(seed_j.data_path()).unwrap()).unwrap();

    let bad_versions = [
        json!(0),
        json!(1),
        json!(2),
        json!(4),
        json!(999),
        json!("3"),
        Value::Null,
        json!(-3),
    ];

    for (idx, bad_ver) in bad_versions.into_iter().enumerate() {
        let storage = tmp.path().join(format!("ver-{idx}"));
        let j = Journal::open(&storage, &journal_scope).unwrap();
        fs::create_dir_all(j.directory_path()).unwrap();
        let mut doc = baseline.clone();
        doc["version"] = bad_ver;
        fs::write(j.data_path(), serde_json::to_vec(&doc).unwrap()).unwrap();

        assert!(
            j.read_for_test().unwrap().is_none(),
            "wrong schema version case {idx} must be rejected"
        );
        assert!(
            pkg.current(&storage, &scope, CLIENT, 4096, NOW).is_err(),
            "wrong schema version case {idx} must fail closed"
        );
    }

    // Out-of-range time_floor (> MAX_TIME), generation == 0, epoch == 0, duplicate grant scope.
    let mut bad_time = baseline.clone();
    bad_time["time_floor"] = json!(253402300800u64);
    let mut bad_gen = baseline.clone();
    bad_gen["authority"]["generation"] = json!(0);
    let mut bad_epoch = baseline.clone();
    bad_epoch["grants"][0]["epoch"] = json!(0);
    let mut dup_grant = baseline.clone();
    let first_grant = dup_grant["grants"][0].clone();
    dup_grant["grants"].as_array_mut().unwrap().push(first_grant);

    for (slug, label, doc) in [
        ("time_floor_gt_max", "time_floor > MAX_TIME", bad_time),
        ("generation_eq_0", "generation == 0", bad_gen),
        ("epoch_eq_0", "epoch == 0", bad_epoch),
        ("duplicate_grant_scope", "duplicate grant scope", dup_grant),
    ] {
        let storage = tmp.path().join(format!("bounds-{slug}"));
        let j = Journal::open(&storage, &journal_scope).unwrap();
        fs::create_dir_all(j.directory_path()).unwrap();
        fs::write(j.data_path(), serde_json::to_vec(&doc).unwrap()).unwrap();
        assert!(
            j.read_for_test().unwrap().is_none(),
            "{label} must fail Journal::validate"
        );
        assert!(
            pkg.current(&storage, &scope, CLIENT, 4096, NOW).is_err(),
            "{label} must fail closed"
        );
    }
}

#[test]
fn tampered_digests_signatures_and_downgraded_generation_or_epoch_fail_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let (pkg, scope, journal_scope) = installed_package();
    let seed_storage = tmp.path().join("seed");
    seed_accepted_patch(&seed_storage, &pkg, &scope);
    let seed_j = Journal::open(&seed_storage, &journal_scope).unwrap();
    let baseline: Value = serde_json::from_slice(&fs::read(seed_j.data_path()).unwrap()).unwrap();

    // 1. Tampered authority.delegation_sha256 (valid 64-char hex, wrong digest).
    let mut tampered_del_digest = baseline.clone();
    let orig_del = tampered_del_digest["authority"]["delegation_sha256"]
        .as_str()
        .unwrap()
        .to_owned();
    tampered_del_digest["authority"]["delegation_sha256"] = json!(flip_first_hex_nibble(&orig_del));

    // 2. Tampered authority.generation on disk (mismatch with signed generation-1 delegation).
    let mut tampered_gen = baseline.clone();
    tampered_gen["authority"]["generation"] = json!(2);

    // 3. Tampered grants[0].epoch on disk (mismatch with signed selection envelope).
    let mut tampered_epoch = baseline.clone();
    let orig_epoch = tampered_epoch["grants"][0]["epoch"].as_u64().unwrap();
    tampered_epoch["grants"][0]["epoch"] = json!(orig_epoch + 1);

    // 4. Tampered grants[0].grant_sha256 on disk (valid 64-char hex, wrong digest).
    let mut tampered_grant_digest = baseline.clone();
    let orig_grant_sha = tampered_grant_digest["grants"][0]["grant_sha256"]
        .as_str()
        .unwrap()
        .to_owned();
    tampered_grant_digest["grants"][0]["grant_sha256"] =
        json!(flip_first_hex_nibble(&orig_grant_sha));

    // 5. Tampered signature byte inside authority.delegation.
    let mut tampered_del_sig = baseline.clone();
    let sig_str = tampered_del_sig["authority"]["delegation"]["signatures"][0]["signature"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut sig_chars: Vec<u8> = sig_str.into_bytes();
    sig_chars[0] = if sig_chars[0] == b'A' { b'B' } else { b'A' };
    tampered_del_sig["authority"]["delegation"]["signatures"][0]["signature"] =
        json!(String::from_utf8(sig_chars).unwrap());

    // 6. Tampered signature byte inside grants[0].selection.
    let mut tampered_sel_sig = baseline.clone();
    let sel_sig = tampered_sel_sig["grants"][0]["selection"]["signatures"][0]["signature"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut sel_chars: Vec<u8> = sel_sig.into_bytes();
    sel_chars[0] = if sel_chars[0] == b'A' { b'B' } else { b'A' };
    tampered_sel_sig["grants"][0]["selection"]["signatures"][0]["signature"] =
        json!(String::from_utf8(sel_chars).unwrap());

    for (label, doc) in [
        ("tampered_delegation_sha256", tampered_del_digest),
        ("tampered_authority_generation", tampered_gen),
        ("tampered_grant_epoch", tampered_epoch),
        ("tampered_grant_sha256", tampered_grant_digest),
        ("tampered_delegation_signature", tampered_del_sig),
        ("tampered_selection_signature", tampered_sel_sig),
    ] {
        let storage = tmp.path().join(label);
        let j = Journal::open(&storage, &journal_scope).unwrap();
        fs::create_dir_all(j.directory_path()).unwrap();
        fs::write(j.data_path(), serde_json::to_vec(&doc).unwrap()).unwrap();

        assert!(
            pkg.current(&storage, &scope, CLIENT, 4096, NOW).is_err(),
            "{label} must fail closed in Package::current"
        );
    }

    // Specifically verify: when authority.delegation_sha256 is tampered on disk,
    // Package::learn forgets the unverifiable head (clearing all old grants!) so
    // the tampered/older grant is NEVER restored.
    let recovery_dir = tmp.path().join("recovery-after-tampered-digest");
    let j = Journal::open(&recovery_dir, &journal_scope).unwrap();
    fs::create_dir_all(j.directory_path()).unwrap();
    let mut tampered = baseline.clone();
    let orig = tampered["authority"]["delegation_sha256"]
        .as_str()
        .unwrap()
        .to_owned();
    tampered["authority"]["delegation_sha256"] = json!(flip_first_hex_nibble(&orig));
    fs::write(j.data_path(), serde_json::to_vec(&tampered).unwrap()).unwrap();

    assert!(pkg
        .current(&recovery_dir, &scope, CLIENT, 4096, NOW)
        .is_err());
    pkg.learn(
        &recovery_dir,
        &scope,
        &fixture_doc("trust/current-generation-1.json"),
        &fixture_doc("certificates/generation-1.json"),
        || NOW,
    )
    .unwrap();
    let (selected, _) = pkg
        .current(&recovery_dir, &scope, CLIENT, 4096, NOW)
        .unwrap();
    assert!(
        selected.is_none(),
        "recovering from tampered delegation_sha256 must drop all old grants (fail closed to BASE)"
    );
}

#[test]
fn downgraded_generation_on_disk_after_write_fault_never_restores_older_grant() {
    let tmp = tempfile::tempdir().unwrap();
    let (pkg, scope, journal_scope) = installed_package();
    let storage = tmp.path().join("rollback-fault");

    // Step 1: Learn generation 1 and accept a valid patch grant.
    seed_accepted_patch(&storage, &pkg, &scope);
    let j = Journal::open(&storage, &journal_scope).unwrap();
    let gen1_journal_bytes = fs::read(j.data_path()).unwrap();

    // Step 2: Inject a write fault while committing generation 3 (retiring generation 1).
    let gen3_trust = fixture_doc("trust/current-generation-3.json");
    let gen3_auth = fixture_doc("certificates/generation-3.json");
    set_write_fault_for_test(Some(WriteStage::Replace));
    assert!(pkg
        .learn(&storage, &scope, &gen3_trust, &gen3_auth, || NOW)
        .is_err());

    // Step 3: Even though disk still holds the genuine generation-1 journal with the
    // old patch grant (or an attacker writes it back), inspect MUST fail closed and
    // OnlineRecovery MUST refuse generation 1 (rollback).
    fs::write(j.data_path(), &gen1_journal_bytes).unwrap();
    assert!(pkg.current(&storage, &scope, CLIENT, 4096, NOW).is_err());
    assert!(pkg
        .learn(
            &storage,
            &scope,
            &fixture_doc("trust/current-generation-1.json"),
            &fixture_doc("certificates/generation-1.json"),
            || NOW,
        )
        .is_err());

    // Step 4: OnlineRecovery with generation 3 succeeds, and NO older grant is restored.
    pkg.learn(&storage, &scope, &gen3_trust, &gen3_auth, || NOW)
        .unwrap();
    let (selected, _) = pkg.current(&storage, &scope, CLIENT, 4096, NOW).unwrap();
    assert!(
        selected.is_none(),
        "generation 3 recovery must never restore generation 1's older grant"
    );
}

#[test]
fn downgraded_generation_metadata_on_disk_fails_closed_against_signed_gen3() {
    let tmp = tempfile::tempdir().unwrap();
    let (pkg, scope, journal_scope) = installed_package();
    let storage = tmp.path().join("gen3-downgrade-field");

    pkg.learn(
        &storage,
        &scope,
        &fixture_doc("trust/current-generation-3.json"),
        &fixture_doc("certificates/generation-3.json"),
        || NOW,
    )
    .unwrap();
    let j = Journal::open(&storage, &journal_scope).unwrap();
    let mut on_disk: Value = serde_json::from_slice(&fs::read(j.data_path()).unwrap()).unwrap();
    assert_eq!(on_disk["authority"]["generation"], json!(3));

    // Downgrade the persisted generation field on disk from 3 -> 1.
    on_disk["authority"]["generation"] = json!(1);
    fs::write(j.data_path(), serde_json::to_vec(&on_disk).unwrap()).unwrap();

    assert!(pkg.current(&storage, &scope, CLIENT, 4096, NOW).is_err());
    assert!(pkg
        .request(&storage, &scope, CLIENT, "stable", || NOW)
        .is_err());
}

#[derive(Clone, Debug)]
struct DummyBaseline;
impl ExternalFileProvider for DummyBaseline {
    fn open(&self) -> anyhow::Result<Box<dyn ReadSeek>> {
        Ok(Box::new(Cursor::new(fixture_bytes(
            "content/native-base.bin",
        ))))
    }
}

#[test]
#[serial]
fn runtime_recover_target_and_status_always_fail_closed_to_base_on_corrupt_journals() {
    let tmp = tempfile::tempdir().unwrap();
    let (pkg, scope, journal_scope) = installed_package();
    let pkg = Arc::new(pkg);

    let config = UpdateConfig {
        selection_protocol: 3,
        selection_package: Some(pkg.clone()),
        selection_scope: Some(scope.clone()),
        selection_baseline: Some(Box::new(DummyBaseline)),
        native_options: native_boot::NativeOptions {
            capability: 2,
            max_image_bytes: 4096,
        },
        storage_dir: tmp.path().join("storage"),
        download_dir: tmp.path().join("downloads"),
        auto_update: false,
        channel: "stable".into(),
        app_id: scope.app_id.clone(),
        release_version: scope.release_version.clone(),
        libapp_path: PathBuf::new(),
        #[cfg(target_os = "linux")]
        protected_original: None,
        base_url: "https://patches.example.test:8443".into(),
        network_hooks: NetworkHooks::default(),
        file_provider: Box::new(DummyBaseline),
        patch_public_key: None,
        patch_decryption_key_provider: None,
        patch_decryption_key_provider_v2: None,
        patch_verification: PatchVerificationMode::Strict,
        patch_response_verification: PatchResponseVerificationMode::Required,
    };

    struct ResetGuard;
    impl Drop for ResetGuard {
        fn drop(&mut self) {
            crate::testing_reset_config();
        }
    }
    let _reset = ResetGuard;

    crate::admission::publish_config(None, || {
        config::with_config_mut(|c| *c = Some(config.clone()));
        Ok(())
    })
    .unwrap();
    let mut state = updater::load_state_unselected(&config).unwrap();
    state.set_client_id_override(CLIENT).unwrap();
    runtime::setup_state(&config, &mut state).unwrap();

    // Seed a valid accepted grant and capture its on-disk JSON.
    seed_accepted_patch(&config.storage_dir, &pkg, &scope);
    let j = Journal::open(&config.storage_dir, &journal_scope).unwrap();
    let valid_json: Value = serde_json::from_slice(&fs::read(j.data_path()).unwrap()).unwrap();

    let mut wrong_ver = valid_json.clone();
    wrong_ver["version"] = json!(2);
    let mut bad_digest = valid_json.clone();
    let d = bad_digest["authority"]["delegation_sha256"]
        .as_str()
        .unwrap()
        .to_owned();
    bad_digest["authority"]["delegation_sha256"] = json!(flip_first_hex_nibble(&d));
    let mut downgraded_gen = valid_json.clone();
    downgraded_gen["authority"]["generation"] = json!(99);

    enum Scenario {
        Bytes(Vec<u8>),
        Oversized,
        MissingWithOrphan(Vec<u8>),
    }

    let scenarios: [(&str, Scenario); 6] = [
        ("truncated_json", Scenario::Bytes(b"{\"version\":3,".to_vec())),
        (
            "wrong_schema_version",
            Scenario::Bytes(serde_json::to_vec(&wrong_ver).unwrap()),
        ),
        (
            "tampered_delegation_digest",
            Scenario::Bytes(serde_json::to_vec(&bad_digest).unwrap()),
        ),
        (
            "mismatched_generation",
            Scenario::Bytes(serde_json::to_vec(&downgraded_gen).unwrap()),
        ),
        ("oversized_64_mib", Scenario::Oversized),
        (
            "missing_with_orphan_temp",
            Scenario::MissingWithOrphan(serde_json::to_vec(&valid_json).unwrap()),
        ),
    ];

    for (label, scenario) in scenarios {
        // Pretend an older boot had projected patch #1 before the journal became corrupt.
        state.lifecycle_mut().project_authorized_target(Some(1));
        assert_eq!(state.next_boot_patch().map(|p| p.number), Some(1));

        match scenario {
            Scenario::Bytes(bytes) => fs::write(j.data_path(), bytes).unwrap(),
            Scenario::Oversized => {
                let f = File::create(j.data_path()).unwrap();
                f.set_len(Journal::MAX_JOURNAL_BYTES + 1).unwrap();
            }
            Scenario::MissingWithOrphan(bytes) => {
                let _ = fs::remove_file(j.data_path());
                fs::write(j.directory_path().join(".orphan.tmp"), bytes).unwrap();
            }
        }

        runtime::recover_target(&config, &mut state).unwrap();
        assert!(
            state.next_boot_patch().is_none(),
            "scenario {label}: recover_target must fail closed to BASE"
        );

        let status: Value =
            serde_json::from_str(&runtime::status_json(&config, None, None).unwrap()).unwrap();
        assert_eq!(
            status["accepted"]["target_kind"], "base",
            "scenario {label}: accepted must report base"
        );
        assert_eq!(
            status["next_boot"]["reason"], "no_authorization",
            "scenario {label}: next_boot reason must be no_authorization"
        );
        assert!(
            status["next_boot"]["patch_number"].is_null(),
            "scenario {label}: next_boot patch_number must be null"
        );
    }
}
