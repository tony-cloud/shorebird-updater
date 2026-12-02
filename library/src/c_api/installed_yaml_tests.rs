use super::admission::*;
use super::engine::*;
use crate::integrity::tests::{hardened_with_key, signed_yaml};
use crate::security::tests::hardened_yaml_text;
use serial_test::serial;
use sha2::{Digest, Sha256};
use std::ffi::{c_char, CStr, CString};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

const APP: &str = "79da0d4a-0081-46ad-92df-55b718a0d7bf";
static BASE_OPENS: AtomicUsize = AtomicUsize::new(0);
static KEYS: AtomicUsize = AtomicUsize::new(0);

#[cfg(target_os = "macos")]
thread_local! {
    static PACKAGE: std::cell::RefCell<Option<(tempfile::TempDir, crate::admission::MacPolicyResource)>> = const { std::cell::RefCell::new(None) };
}

fn reset() {
    #[cfg(target_os = "macos")]
    PACKAGE.with(|p| p.borrow_mut().take());
    crate::testing_reset_config();
    crate::security::testing_set_compiled_policy(Some(hardened_with_key()));
    BASE_OPENS.store(0, Ordering::SeqCst);
    KEYS.store(0, Ordering::SeqCst);
}

fn yaml(v2: bool) -> CString {
    policy_yaml(v2, false)
}

fn policy_yaml(v2: bool, full: bool) -> CString {
    let mut text = hardened_yaml_text()
        .replace("app_id: app", &format!("app_id: {APP}"))
        .replace("AQID", &crate::test_utils::response_test_public_key());
    if v2 {
        text.push_str("\nselection_protocol: 2");
    }
    if full {
        text.push_str(&format!("\naot_patch_full_replacement: true\naot_patch_runtime_mode: dart-bytecode-interpreter\naot_patch_host_abi: {}\naot_patch_base_snapshot_hash: {}", "a".repeat(64), hex::encode(Sha256::digest([]))));
    }
    CString::new(signed_yaml(&text)).unwrap()
}

fn scope() -> CString {
    let native = cfg!(target_os = "linux");
    CString::new(serde_json::json!({
        "app_id": APP, "release_version": "1", "platform": crate::config::current_platform(),
        "arch": crate::config::current_arch(), "runtime_profile": if native { "native-aot" } else { "interpreter-body" },
        "base_artifact_hash": hex::encode(Sha256::digest(if native { &b"base"[..] } else { &[] })),
        "host_abi_hash": null,
    }).to_string()).unwrap()
}

fn status() -> &'static str {
    unsafe { CStr::from_ptr(shorebird_last_admission_status()) }
        .to_str()
        .unwrap()
}

extern "C" fn open() -> *mut libc::c_void {
    BASE_OPENS.fetch_add(1, Ordering::SeqCst);
    std::ptr::dangling_mut::<u8>().cast()
}

unsafe extern "C" fn count_key(
    _: *const c_char,
    _: *const c_char,
    _: *mut u8,
    _: usize,
    _: *mut usize,
) -> bool {
    KEYS.fetch_add(1, Ordering::SeqCst);
    false
}

#[cfg(target_os = "linux")]
unsafe extern "C" fn count_key_v2(
    _: *const c_char,
    _: *const c_char,
    _: *const c_char,
    _: *mut u8,
    _: usize,
    _: *mut usize,
) -> bool {
    KEYS.fetch_add(1, Ordering::SeqCst);
    false
}

fn init(directory: &Path, route: usize, raw: *const c_char, scope: *const c_char) -> bool {
    init_host(directory, route, raw, scope, None)
}

fn init_admitted(
    directory: &Path,
    route: usize,
    raw: *const c_char,
    compiled_scope: *const c_char,
) -> bool {
    if cfg!(any(target_os = "macos", target_os = "ios")) {
        init_host(
            directory,
            route,
            raw,
            compiled_scope,
            Some(&|| Some([1; 32])),
        )
    } else {
        init(directory, route, raw, compiled_scope)
    }
}

fn with_test_locator<T>(
    raw: *const c_char,
    f: impl FnOnce(*const ShorebirdMacOSResourceLocator) -> T,
) -> T {
    #[cfg(target_os = "macos")]
    {
        let raw = unsafe { CStr::from_ptr(raw) }.to_bytes();
        let locator = PACKAGE.with(|package| {
            let mut package = package.borrow_mut();
            let (_, locator) = package.get_or_insert_with(|| {
                let dir = tempfile::tempdir().unwrap();
                let locator = crate::admission::packaged_fixture(dir.path(), raw);
                let scoped = if std::str::from_utf8(raw)
                    .unwrap()
                    .contains("aot_patch_full_replacement: true")
                {
                    full_scope()
                } else {
                    scope()
                };
                std::fs::write(
                    locator.yaml_path.with_file_name(format!(
                        "shorebird_release_scope_macos_{}.json",
                        crate::config::current_arch()
                    )),
                    scoped.to_bytes(),
                )
                .unwrap();
                (dir, locator)
            });
            locator.clone()
        });
        let span = |path: &Path| {
            let bytes = path.as_os_str().as_encoded_bytes();
            ShorebirdPathBytes {
                bytes: bytes.as_ptr(),
                length: bytes.len(),
            }
        };
        f(&ShorebirdMacOSResourceLocator {
            owner_bundle: span(&locator.owner_bundle),
            selected_executable: span(&locator.selected_executable),
            yaml_path: span(&locator.yaml_path),
        })
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = raw;
        f(std::ptr::null())
    }
}

type TestProbe<'a> = &'a dyn Fn() -> Option<[u8; 32]>;
fn init_host(
    directory: &Path,
    route: usize,
    raw: *const c_char,
    scope: *const c_char,
    probe: Option<TestProbe<'_>>,
) -> bool {
    match probe {
        Some(probe) => init_host_result(directory, route, raw, scope, Some(&|| probe().ok_or(0))),
        None => init_host_result(directory, route, raw, scope, None),
    }
}

type TestHostResult<'a> = &'a dyn Fn() -> Result<[u8; 32], i32>;
fn init_host_result(
    directory: &Path,
    route: usize,
    raw: *const c_char,
    scope: *const c_char,
    probe: Option<TestHostResult<'_>>,
) -> bool {
    let dir = CString::new(directory.to_str().unwrap()).unwrap();
    let lib = CString::new(directory.join("lib/arch/libapp.so").to_str().unwrap()).unwrap();
    let paths = [lib.as_ptr()];
    let params = AppParameters {
        release_version: c"1".as_ptr(),
        app_storage_dir: dir.as_ptr(),
        code_cache_dir: dir.as_ptr(),
        original_libapp_paths: paths.as_ptr(),
        original_libapp_paths_size: 1,
    };
    let files = FileCallbacks {
        open,
        ..FileCallbacks::new()
    };
    let options = ShorebirdEngineOptions {
        struct_size: size_of::<ShorebirdEngineOptions>(),
        native_source_capability: if route == 3 && cfg!(target_os = "windows") {
            2
        } else if route == 3 && cfg!(any(target_os = "android", target_os = "linux"))
            || matches!(route, 2 | 4) && cfg!(target_os = "linux")
        {
            1
        } else {
            0
        },
        max_native_image_bytes: if matches!(route, 2 | 3 | 4) {
            1024 * 1024
        } else {
            0
        },
    };
    if let Some(probe) = probe {
        unsafe extern "C" fn invoke(context: *mut libc::c_void, out: *mut u8) -> i32 {
            let f = unsafe { &*context.cast::<TestHostResult<'_>>() };
            let hash = match f() {
                Ok(hash) => hash,
                Err(code) => return code,
            };
            unsafe { std::ptr::copy_nonoverlapping(hash.as_ptr(), out, 32) };
            1
        }
        return with_test_locator(raw, |locator| unsafe {
            let initialize = if route == 4 {
                shorebird_init_selection_v3_with_host
            } else {
                shorebird_init_with_host
            };
            initialize(
                &params,
                files,
                raw,
                &options,
                scope,
                files,
                Some(invoke),
                std::ptr::from_ref(&probe).cast_mut().cast(),
                locator,
            )
        });
    }
    match route {
        0 => shorebird_init(&params, files, raw),
        1 | 3 => unsafe { shorebird_init_with_options(&params, files, raw, &options) },
        2 => unsafe { shorebird_init_selection_v2(&params, files, raw, &options, scope, files) },
        4 => unsafe { shorebird_init_selection_v3(&params, files, raw, &options, scope, files) },
        _ => unreachable!(),
    }
}

const NATIVE_LEASE_PLATFORM: bool = cfg!(any(
    target_os = "linux",
    target_os = "android",
    target_os = "windows"
));
const PATCH: &[u8] = b"authenticated installed application bytes";

fn sign_test_delivery(
    config: &crate::config::UpdateConfig,
    client_id: &str,
    candidate: crate::network::Patch,
) -> anyhow::Result<()> {
    use crate::network::{PatchCheckRequest, PatchCheckResponse};
    let request = PatchCheckRequest::new(config, client_id, None);
    let number = candidate.number;
    let mut response = PatchCheckResponse {
        authentication: None,
        patch_available: true,
        patch: Some(candidate),
        rolled_back_patch_numbers: None,
    };
    crate::response_auth::authenticate_test_response(&request, &mut response);
    crate::response_auth::persist_patch_authentication(
        config,
        number,
        response.authentication.as_ref(),
    )
}

fn stage_patch() -> std::path::PathBuf {
    use crate::network::Patch;
    let hash = hex::encode(Sha256::digest(PATCH));
    let signature = crate::test_utils::sign_test_message(hash.as_bytes());
    let candidate = Patch {
        number: 1,
        download_url: "https://updates.example.com/1".into(),
        hash: hash.clone(),
        hash_signature: Some(signature.clone()),
        encryption: None,
    };
    crate::config::with_config(|config| {
        let mut state = crate::updater::load_state(config)?;
        let client_id = state.client_id();
        let lifecycle = state.lifecycle_mut();
        lifecycle.record_download_started(1, "test", &hash, Some(&signature))?;
        lifecycle.record_download_complete(1, PATCH.len() as u64)?;
        let path = lifecycle.installed_artifact_path(1);
        std::fs::write(&path, PATCH)?;
        sign_test_delivery(config, &client_id, candidate)?;
        lifecycle.record_install_complete(1, PATCH.len() as u64)?;
        lifecycle.promote_to_next_boot(1)?;
        Ok(path)
    })
    .unwrap()
}

#[test]
#[serial]
fn signed_v2_refuses_each_weaker_first_initializer_and_allows_corrected_checked_init() {
    let dir = tempfile::tempdir().unwrap();
    let raw = yaml(true);
    for first in 0..=2 {
        reset();
        #[cfg(target_os = "linux")]
        {
            assert!(shorebird_set_patch_decryption_key_provider_v2(Some(
                count_key_v2
            )));
            crate::test_utils::write_fake_apk(
                dir.path().join("base.apk").to_str().unwrap(),
                b"base",
            );
        }
        assert!(!init(dir.path(), first, raw.as_ptr(), std::ptr::null()));
        assert_eq!(status(), "configuration_refused");
        assert!(shorebird_admission_open());
        assert!(!shorebird_dynamic_operation_allowed());
        assert_eq!(BASE_OPENS.load(Ordering::SeqCst), 0);
        assert_eq!(KEYS.load(Ordering::SeqCst), 0);
        assert!(crate::config::with_config(|_| Ok(())).is_err());
        assert!(!init(dir.path(), 0, raw.as_ptr(), std::ptr::null()));
        assert!(init_admitted(dir.path(), 2, raw.as_ptr(), scope().as_ptr()));
        let selected = crate::native_boot::prepare().unwrap().id;
        assert!(init_admitted(dir.path(), 2, raw.as_ptr(), scope().as_ptr()));
        assert_eq!(crate::native_boot::prepare().unwrap().id, selected);
        assert!(!init(dir.path(), 1, raw.as_ptr(), std::ptr::null()));
    }
    crate::testing_reset_config();
}

#[cfg(target_os = "macos")]
mod persisted_v2_boot {
    use super::*;
    use crate::cache::lifecycle::{PatchState, ReleasePointers};
    use crate::selection_v2::{
        verify_response, Activation, Delivery, Descriptor, Fallback, RequestContext,
        SelectionJournal, Target,
    };
    use base64::{prelude::BASE64_STANDARD, Engine};
    use serde_json::{json, Value};
    use std::{
        fs,
        time::{Duration, Instant},
    };

    const CHILD_ROOT: &str = "SHOREBIRD_TEST_PERSISTED_V2_BOOT_ROOT";
    const CHILD_EXPECTED: &str = "SHOREBIRD_TEST_PERSISTED_V2_BOOT_EXPECTED";
    const APP_DATA: &[u8] = b"retained application data";

    fn stage_signed_selection() -> String {
        crate::config::with_config(|config| {
            let mut state = crate::updater::load_state(config)?;
            let scope = config
                .selection_scope
                .as_ref()
                .unwrap()
                .for_client(&state.client_id());
            let request = RequestContext::new(&scope, None, 0, None)?;
            let hash = hex::encode(Sha256::digest(PATCH));
            let delivery = Delivery {
                number: "1".into(),
                hash: hash.clone(),
                download_url: "https://updates.example.com/1".into(),
                hash_signature: crate::test_utils::sign_test_message(hash.as_bytes()),
                encryption: None,
            };
            let selection = Descriptor {
                epoch: "1".into(),
                scope: scope.clone(),
                channel: request.channel.clone(),
                variant_id: "pro".into(),
                license_type: "pro".into(),
                entitlement_revision: "boot-fixture".into(),
                target: Target {
                    kind: "patch".into(),
                    patch_number: Some(delivery.number.clone()),
                    artifact_hash: Some(hash),
                    encryption: "artifact-aes-256-gcm".into(),
                    artifact_key_id: Some("test-key".into()),
                },
                not_before: "0".into(),
                offline_valid_until: None,
                fallback: Fallback {
                    kind: "base".into(),
                    variant_id: "free".into(),
                    license_type: "free".into(),
                },
            };
            let digest = selection.digest()?;
            let payload = serde_json::to_vec(&json!({
                "version": 2, "request": request, "selection": selection,
                "selection_digest": digest, "delivery": delivery,
            }))?;
            let response = serde_json::to_vec(&json!({
                "version": 2, "selection": selection, "selection_digest": digest,
                "delivery": delivery, "authentication": {
                    "signature": crate::test_utils::sign_test_message(&payload),
                    "payload": BASE64_STANDARD.encode(&payload),
                },
            }))?;
            let key = config.patch_public_key.as_deref().unwrap();
            let grant = verify_response(&response, &request, &scope, key)?;

            let cache = state.lifecycle_mut();
            let path = cache.installed_artifact_path(1);
            fs::create_dir_all(path.parent().unwrap())?;
            fs::write(path, PATCH)?;
            cache.write_state(
                1,
                &PatchState::Installed {
                    size: PATCH.len() as u64,
                    signature: Some(delivery.hash_signature),
                },
            )?;
            let (_, activation) = SelectionJournal::new(&config.storage_dir, &scope)?.accept(
                &grant,
                &scope,
                key,
                crate::time::unix_timestamp(),
            )?;
            assert_eq!(activation, Activation::Patch);
            Ok(digest)
        })
        .unwrap()
    }

    fn empty_source() -> ShorebirdBootSource {
        ShorebirdBootSource {
            struct_size: size_of::<ShorebirdBootSource>(),
            kind: 0,
            selection_id: 0,
            patch_number: 0,
            image_size: 0,
            fd: -1,
            path: std::ptr::null_mut(),
        }
    }

    fn selected_patch(digest: &str) -> u64 {
        let mut source = empty_source();
        assert!(unsafe { shorebird_prepare_boot_source(&mut source) });
        assert_eq!(source.patch_number, 1);
        assert!(!source.path.is_null());
        let path = unsafe { CStr::from_ptr(source.path) }.to_str().unwrap();
        assert_eq!(fs::read(path).unwrap(), PATCH);
        let id = source.selection_id;
        unsafe { shorebird_release_boot_source(&mut source) };

        let context = shorebird_boot_selection_context_json(id);
        assert!(!context.is_null());
        let value = serde_json::from_slice::<Value>(unsafe { CStr::from_ptr(context) }.to_bytes());
        unsafe { shorebird_free_string(context) };
        assert_eq!(value.unwrap()["selection_digest"], digest);
        id
    }

    fn commit_patch(digest: &str) -> u64 {
        let id = selected_patch(digest);
        assert!(shorebird_begin_boot_source(id));
        let identity: Vec<_> = [b'S']
            .into_iter()
            .chain(id.to_be_bytes())
            .chain(Sha256::digest(PATCH))
            .collect();
        assert!(unsafe {
            shorebird_commit_load_source(false, identity.as_ptr(), identity.len(), false)
        });
        id
    }

    fn boot_record(root: &Path) -> ReleasePointers {
        serde_json::from_slice(&fs::read(root.join("pointers.json")).unwrap()).unwrap()
    }

    fn assert_successful_boot(root: &Path) {
        let boot = boot_record(root);
        assert_eq!(boot.last_booted_patch, Some(1));
        assert_eq!(boot.currently_booting_patch, None);
        assert_eq!(boot.boot_started_at, None);
    }

    fn assert_scope_refusal(root: &Path, raw: &CStr, compiled_scope: &CStr) {
        let mut wrong: Value = serde_json::from_slice(compiled_scope.to_bytes()).unwrap();
        wrong["release_version"] = json!("other-release");
        let wrong = CString::new(wrong.to_string()).unwrap();
        let probed = std::cell::Cell::new(false);
        assert!(!init_host(
            root,
            2,
            raw.as_ptr(),
            wrong.as_ptr(),
            Some(&|| {
                probed.set(true);
                None
            })
        ));
        assert!(!probed.get());
        assert_eq!(status(), "configuration_refused");
        assert!(shorebird_admission_open());
    }

    #[test]
    #[serial]
    fn ordinary_scope_refusal_preserves_committed_v2_boot_across_processes() {
        if let Some(root) = std::env::var_os(CHILD_ROOT) {
            let root = Path::new(&root);
            let expected = std::env::var(CHILD_EXPECTED).unwrap();
            let (installation, digest) = expected.split_once('/').unwrap();
            crate::security::testing_set_compiled_policy(Some(hardened_with_key()));
            assert!(!shorebird_dynamic_operation_allowed());
            assert_successful_boot(root);
            assert!(init_admitted(
                root,
                2,
                yaml(true).as_ptr(),
                scope().as_ptr()
            ));
            assert_eq!(crate::installation_id().unwrap(), installation);
            assert_eq!(fs::read(root.join("app.data")).unwrap(), APP_DATA);
            assert_successful_boot(root);
            crate::updater::with_state(|state| {
                assert!(!state.is_known_bad_patch(1));
                assert!(matches!(
                    state.lifecycle().read_state(1),
                    Some(PatchState::Installed { .. })
                ));
                Ok(())
            })
            .unwrap();
            selected_patch(digest);
            println!(
                "Cold process {} reopened successful PATCH 1",
                std::process::id()
            );
            return;
        }

        reset();
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let raw = yaml(true);
        let compiled_scope = scope();
        assert_scope_refusal(root, &raw, &compiled_scope);
        assert!(!shorebird_dynamic_operation_allowed());
        assert!(!unsafe { shorebird_prepare_boot_source(&mut empty_source()) });

        assert!(init_admitted(
            root,
            2,
            raw.as_ptr(),
            compiled_scope.as_ptr()
        ));
        crate::network::testing_set_network_hooks(
            |_, _| panic!("boot success must not check for updates"),
            crate::network::UNEXPECTED_DOWNLOAD,
            |_, event| {
                assert_eq!(
                    event.event.identifier,
                    crate::events::EventType::PatchInstallSuccess
                );
                Ok(())
            },
        );
        let installation = crate::installation_id().unwrap();
        fs::write(root.join("app.data"), APP_DATA).unwrap();
        let digest = stage_signed_selection();
        let id = commit_patch(&digest);
        let in_progress = boot_record(root);
        assert_eq!(in_progress.currently_booting_patch, Some(1));
        assert_eq!(in_progress.last_booted_patch, None);

        assert_scope_refusal(root, &raw, &compiled_scope);
        assert_eq!(boot_record(root), in_progress);
        assert_eq!(selected_patch(&digest), id);
        assert_eq!(crate::installation_id().unwrap(), installation);
        shorebird_report_launch_success();
        assert_successful_boot(root);

        let selector = concat!(
            module_path!(),
            "::ordinary_scope_refusal_preserves_committed_v2_boot_across_processes"
        );
        let (_, selector) = selector.split_once("::").unwrap();
        let log = root.join("cold-boot.log");
        let output = fs::File::create(&log).unwrap();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", selector, "--nocapture"])
            .env(CHILD_ROOT, root)
            .env(CHILD_EXPECTED, format!("{installation}/{digest}"))
            .stdout(output.try_clone().unwrap())
            .stderr(output)
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        let exit = loop {
            if let Some(exit) = child.try_wait().unwrap() {
                break exit;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                child.wait().unwrap();
                panic!(
                    "cold process timed out: {}",
                    fs::read_to_string(&log).unwrap()
                );
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let output = fs::read_to_string(log).unwrap();
        assert!(exit.success(), "cold process failed: {output}");
        assert!(
            output.contains(&format!(
                "Cold process {} reopened successful PATCH 1",
                child.id()
            )),
            "{output}"
        );
        print!("{output}");
        crate::testing_reset_config();
    }

    #[test]
    #[serial]
    fn sticky_integrity_refusal_vetoes_committed_v2_boot_reporting() {
        reset();
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let raw = yaml(true);
        let compiled_scope = scope();
        assert!(init_admitted(
            root,
            2,
            raw.as_ptr(),
            compiled_scope.as_ptr()
        ));
        let id = commit_patch(&stage_signed_selection());
        let in_progress = boot_record(root);
        assert_eq!(in_progress.currently_booting_patch, Some(1));

        let bad = b"app_id: app\0unexpected";
        unsafe {
            shorebird_admit_installed_yaml(
                bad.as_ptr(),
                bad.len(),
                c"hardened".as_ptr(),
                std::ptr::null(),
            );
        }
        assert_eq!(status(), "invalid_yaml");
        assert!(!init_admitted(
            root,
            2,
            raw.as_ptr(),
            compiled_scope.as_ptr()
        ));
        assert_eq!(status(), "invalid_yaml");
        assert!(!shorebird_dynamic_operation_allowed());
        assert!(!shorebird_should_auto_update());
        assert!(!shorebird_begin_boot_source(id));
        assert!(!unsafe { shorebird_prepare_boot_source(&mut empty_source()) });
        shorebird_report_launch_success();
        shorebird_report_launch_failure();
        assert_eq!(boot_record(root), in_progress);
        crate::testing_reset_config();
    }
}

#[test]
#[serial]
fn all_initializers_check_raw_bytes_before_bad_options_or_scope_and_before_repeats() {
    let dir = tempfile::tempdir().unwrap();
    let original = yaml(false);
    let signed_v2 = policy_yaml(true, true);
    let invalid_utf8 = [0xffu8, 0];
    let removed = CString::new(
        signed_v2
            .to_str()
            .unwrap()
            .replace("selection_protocol: 2\n", ""),
    )
    .unwrap();
    let v2_text = signed_v2.to_str().unwrap();
    let no_replacement =
        CString::new(v2_text.replace("aot_patch_full_replacement: true\n", "")).unwrap();
    let false_replacement = CString::new(v2_text.replace(
        "aot_patch_full_replacement: true",
        "aot_patch_full_replacement: false",
    ))
    .unwrap();
    let bom = CString::new(format!("\u{feff}{v2_text}")).unwrap();
    let over_limit = CString::new(vec![b'a'; crate::admission::MAX_YAML_BYTES + 1]).unwrap();
    for route in 0..=2 {
        for previous in [false, true] {
            for (raw, expected) in [
                (removed.as_ptr(), "config_digest_mismatch"),
                (no_replacement.as_ptr(), "config_digest_mismatch"),
                (false_replacement.as_ptr(), "config_digest_mismatch"),
                (bom.as_ptr(), "invalid_yaml"),
                (over_limit.as_ptr(), "invalid_yaml"),
                (std::ptr::null(), "manifest_missing"),
                (invalid_utf8.as_ptr().cast(), "invalid_yaml"),
            ] {
                reset();
                if previous {
                    assert!(init_admitted(
                        dir.path(),
                        0,
                        original.as_ptr(),
                        std::ptr::null()
                    ));
                    assert!(init_admitted(
                        dir.path(),
                        1,
                        original.as_ptr(),
                        std::ptr::null()
                    ));
                }
                let files = FileCallbacks::new();
                let ok = match route {
                    0 => shorebird_init(std::ptr::null(), files, raw),
                    1 => unsafe {
                        shorebird_init_with_options(std::ptr::null(), files, raw, std::ptr::null())
                    },
                    _ => unsafe {
                        shorebird_init_selection_v2(
                            std::ptr::null(),
                            files,
                            raw,
                            std::ptr::null(),
                            std::ptr::null(),
                            files,
                        )
                    },
                };
                assert!(!ok);
                assert_eq!(status(), expected);
                assert!(!init(dir.path(), 0, original.as_ptr(), std::ptr::null()));
                assert_eq!(status(), expected);
                assert!(!shorebird_dynamic_operation_allowed());
                assert!(!shorebird_should_auto_update());
                assert!(shorebird_next_boot_patch_path().is_null());
            }
        }
    }
    crate::testing_reset_config();
}

#[test]
#[serial]
fn refused_install_hides_prepared_source_and_preserves_installation_through_repair() {
    reset();
    let dir = tempfile::tempdir().unwrap();
    let raw = yaml(false);
    let route = if NATIVE_LEASE_PLATFORM { 3 } else { 0 };
    if !NATIVE_LEASE_PLATFORM {
        assert!(shorebird_set_patch_decryption_key_provider(Some(count_key)));
    }
    assert!(init_admitted(
        dir.path(),
        route,
        raw.as_ptr(),
        std::ptr::null()
    ));
    let installation = crate::installation_id().unwrap();
    let cached_patch = stage_patch();
    let prepared = crate::native_boot::prepare().unwrap();
    assert_eq!(prepared.patch, Some(1));
    assert!(shorebird_begin_boot_source(prepared.id));
    shorebird_report_launch_start();
    assert!(crate::updater::with_state(|s| Ok(s.currently_booting_patch().is_none())).unwrap());
    crate::network::testing_set_network_hooks(
        |_, _| panic!("Refused patch check reached network"),
        crate::network::UNEXPECTED_DOWNLOAD,
        crate::network::UNEXPECTED_REPORT,
    );
    let stale = crate::config::with_config(|c| Ok(c.clone())).unwrap();
    let sentinel = dir.path().join("app.data");
    std::fs::write(&sentinel, b"application state").unwrap();
    let wrong = tempfile::tempdir().unwrap();
    assert!(!init(wrong.path(), route, raw.as_ptr(), std::ptr::null()));
    assert_eq!(status(), "incompatible_init");
    assert!(init_admitted(
        dir.path(),
        route,
        raw.as_ptr(),
        std::ptr::null()
    ));
    assert_eq!(status(), "ok");
    let bad = b"app_id: app\0unexpected";
    unsafe {
        shorebird_admit_installed_yaml(
            bad.as_ptr(),
            bad.len(),
            c"hardened".as_ptr(),
            std::ptr::null(),
        );
    }
    assert_eq!(status(), "invalid_yaml");
    assert!(!shorebird_begin_boot_source(prepared.id));
    assert!(shorebird_next_boot_patch_path().is_null());
    assert!(!crate::admission::commit_source(
        false,
        &[b'S']
            .into_iter()
            .chain(prepared.id.to_be_bytes())
            .chain(Sha256::digest(PATCH))
            .collect::<Vec<_>>(),
        false
    ));
    assert!(shorebird_boot_selection_context_json(prepared.id).is_null());
    assert!(crate::native_boot::prepare().is_err());
    shorebird_start_update_thread();
    let download = dir.path().join("refused").join("artifact");
    assert!(crate::network::download_to_path(
        &stale.network_hooks,
        "https://updates.example.com/1",
        &download,
        0,
        1024
    )
    .is_err());
    assert!(!download.parent().unwrap().exists());
    assert!(crate::network::send_patch_event(
        crate::events::PatchEvent::new(
            &stale,
            crate::events::EventType::PatchInstallFailure,
            1,
            installation.clone(),
            None
        ),
        &stale,
    )
    .is_err());
    assert_eq!(KEYS.load(Ordering::SeqCst), 0);
    reset();
    assert!(init_admitted(
        dir.path(),
        route,
        raw.as_ptr(),
        std::ptr::null()
    ));
    assert_eq!(crate::installation_id().unwrap(), installation);
    assert_eq!(std::fs::read(sentinel).unwrap(), b"application state");
    assert_eq!(std::fs::read(cached_patch).unwrap(), PATCH);
    assert_eq!(crate::native_boot::prepare().unwrap().patch, Some(1));
    crate::testing_reset_config();
}

#[cfg(target_os = "macos")]
#[test]
#[serial]
fn sticky_refusal_and_actual_source_commit_share_one_decision() {
    let original = b"Bindependent image 1";
    let alternate = b"Bindependent image 2";
    let dir = tempfile::tempdir().unwrap();
    let raw = yaml(false);
    let patch_identity: Vec<_> = [b'P'].into_iter().chain(Sha256::digest(PATCH)).collect();
    for patch in [false, true] {
        reset();
        assert!(init_admitted(dir.path(), 0, raw.as_ptr(), std::ptr::null()));
        assert!(crate::admission::bind_base(original));
        if patch {
            let cache = stage_patch();
            assert!(!crate::admission::commit_source(false, &[b'P'; 33], false));
            assert!(crate::admission::commit_source(
                false,
                &patch_identity,
                false
            ));
            // A later update may replace the next-boot candidate on disk.
            // Repeated engines still own the committed bytes in memory.
            std::fs::remove_file(cache).unwrap();
            crate::updater::with_mut_state(|s| s.record_boot_failure_for_patch(1)).unwrap();
            assert!(unsafe {
                shorebird_validate_patch_source(patch_identity.as_ptr(), patch_identity.len())
            });
            assert!(!unsafe {
                shorebird_reject_staged_patch(patch_identity.as_ptr(), patch_identity.len())
            });
        } else {
            assert!(crate::admission::commit_source(true, original, true));
        }
        crate::admission::refuse("module_mismatch");
        assert!(!crate::admission::commit_source(
            false,
            &patch_identity,
            false
        ));
        assert!(!crate::admission::bind_base(alternate));
        assert!(!crate::admission::commit_source(true, alternate, true));
        assert!(!crate::admission::commit_source(true, original, false));
        assert_eq!(
            crate::admission::commit_source(true, original, true),
            !patch
        );
    }
    crate::testing_reset_config();
}

#[cfg(not(target_os = "linux"))]
#[test]
#[serial]
fn refusal_from_a_concurrent_initializer_wins_over_pending_baseline_validation() {
    use std::sync::{Barrier, LazyLock};
    static OPENED: LazyLock<Barrier> = LazyLock::new(|| Barrier::new(2));
    static RESUME: LazyLock<Barrier> = LazyLock::new(|| Barrier::new(2));
    extern "C" fn paused_open() -> *mut libc::c_void {
        OPENED.wait();
        RESUME.wait();
        std::ptr::dangling_mut::<u8>().cast()
    }
    reset();
    let dir = tempfile::tempdir().unwrap();
    let raw = yaml(true);
    let worker = std::thread::spawn(move || {
        crate::security::testing_set_compiled_policy(Some(hardened_with_key()));
        let dir = CString::new(dir.path().to_str().unwrap()).unwrap();
        let paths = [c"/example/lib/arch/libapp.so".as_ptr()];
        let params = AppParameters {
            release_version: c"1".as_ptr(),
            app_storage_dir: dir.as_ptr(),
            code_cache_dir: dir.as_ptr(),
            original_libapp_paths: paths.as_ptr(),
            original_libapp_paths_size: 1,
        };
        let options = ShorebirdEngineOptions {
            struct_size: size_of::<ShorebirdEngineOptions>(),
            native_source_capability: 0,
            max_native_image_bytes: 0,
        };
        let baseline = FileCallbacks {
            open: paused_open,
            ..FileCallbacks::new()
        };
        unsafe extern "C" fn unused_probe(_: *mut libc::c_void, _: *mut u8) -> i32 {
            0
        }
        let result = with_test_locator(raw.as_ptr(), |locator| unsafe {
            shorebird_init_with_host(
                &params,
                FileCallbacks::new(),
                raw.as_ptr(),
                &options,
                scope().as_ptr(),
                baseline,
                Some(unused_probe),
                std::ptr::null_mut(),
                locator,
            )
        });
        (result, status())
    });
    OPENED.wait();
    assert!(!shorebird_init(
        std::ptr::null(),
        FileCallbacks::new(),
        std::ptr::null()
    ));
    RESUME.wait();
    assert_eq!(worker.join().unwrap(), (false, "manifest_missing"));
    assert!(crate::config::with_config_mut(|c| c.is_none()));
    crate::testing_reset_config();
}

#[test]
#[serial]
fn every_release_root_refusal_survives_the_actual_c_boundary() {
    use crate::integrity::{
        tests::{manifest_json_for, token_with_trust, NO_IDENTITY},
        MANIFEST_KEY,
    };
    use crate::release_trust::{tests as trust, DELEGATIONS_SIGNATURE_DOMAIN};
    let text = "app_id: app\n";
    let default = trust::default_delegations();
    let revoked = trust::delegations_payload(
        2,
        1,
        &[trust::NEXT_MANIFEST_SEED],
        &[trust::CATALOG_SEED],
        &[trust::id(&trust::MANIFEST_SEED)],
    );
    let bundle = |delegations: &str, root| {
        trust::trust_bundle(
            &[],
            &trust::envelope(DELEGATIONS_SIGNATURE_DOMAIN, delegations, &[root]),
        )
    };
    let yaml = |signer: &[u8; 32], delegations: &str, bundle: &str| {
        let manifest = manifest_json_for(signer, delegations, text, "", NO_IDENTITY);
        CString::new(format!(
            "{text}{MANIFEST_KEY}: {}\n",
            token_with_trust(signer, &manifest, bundle)
        ))
        .unwrap()
    };
    let normal = yaml(&trust::MANIFEST_SEED, &default, &trust::default_bundle());
    let mut no_root = hardened_with_key();
    no_root.release_root = None;
    let mut malformed = hardened_with_key();
    malformed.release_root = Some("!".into());
    let mut rollback = hardened_with_key();
    rollback.min_delegations_version = 2;
    for (policy, bytes, reason) in [
        (no_root, normal.clone(), "trust_root_missing"),
        (malformed, normal.clone(), "trust_malformed"),
        (rollback, normal, "trust_rollback"),
        (
            hardened_with_key(),
            yaml(
                &trust::MANIFEST_SEED,
                &default,
                &bundle(&default, trust::STRANGER_SEED),
            ),
            "trust_unverified",
        ),
        (
            hardened_with_key(),
            yaml(&trust::CATALOG_SEED, &default, &trust::default_bundle()),
            "manifest_signer_role",
        ),
        (
            hardened_with_key(),
            yaml(&trust::STRANGER_SEED, &default, &trust::default_bundle()),
            "manifest_untrusted_signer",
        ),
        (
            hardened_with_key(),
            yaml(
                &trust::MANIFEST_SEED,
                &revoked,
                &bundle(&revoked, trust::ROOT_SEED),
            ),
            "manifest_signer_revoked",
        ),
    ] {
        crate::testing_reset_config();
        crate::security::testing_set_compiled_policy(Some(policy));
        assert!(!shorebird_init(
            std::ptr::null(),
            FileCallbacks::new(),
            bytes.as_ptr()
        ));
        assert_eq!(status(), reason);
        assert_eq!(
            unsafe { CStr::from_ptr(shorebird_integrity_status()) }
                .to_str()
                .unwrap(),
            reason
        );
    }
    crate::testing_reset_config();
}

#[test]
#[serial]
fn conflicting_os_evidence_immediately_blocks_grants_and_authenticates_the_next_raw_input_first() {
    let dir = tempfile::tempdir().unwrap();
    let raw = yaml(false);
    for compromised_yaml in [true, false] {
        reset();
        assert!(init_admitted(dir.path(), 0, raw.as_ptr(), std::ptr::null()));
        assert!(!crate::admission::bind_observation(
            || false,
            "deployment_enrollment_invalid"
        ));
        assert!(!shorebird_dynamic_operation_allowed());
        let next_yaml = if compromised_yaml {
            std::ptr::null()
        } else {
            raw.as_ptr()
        };
        assert!(!init(dir.path(), 0, next_yaml, std::ptr::null()));
        assert_eq!(
            status(),
            if compromised_yaml {
                "manifest_missing"
            } else {
                "deployment_enrollment_invalid"
            }
        );
        assert!(!init(dir.path(), 0, raw.as_ptr(), std::ptr::null()));
    }
    crate::testing_reset_config();
}

#[cfg(target_os = "linux")]
#[test]
#[serial]
fn patch_base_keeps_the_admitted_file_after_path_replacement() {
    use std::io::{Read, Seek, SeekFrom};
    reset();
    let directory = tempfile::tempdir().unwrap();
    assert!(init_admitted(
        directory.path(),
        0,
        yaml(false).as_ptr(),
        std::ptr::null()
    ));
    let mut config = crate::config::with_config(|c| Ok(c.clone())).unwrap();
    let path = directory.path().join("original.aot");
    std::fs::write(&path, b"admitted original").unwrap();
    config.libapp_path = path.clone();
    config.protected_original = Some(std::sync::Arc::new(std::fs::File::open(&path).unwrap()));
    std::fs::rename(&path, directory.path().join("retired.aot")).unwrap();
    std::fs::write(&path, b"replacement").unwrap();
    let mut first = crate::updater::patch_base(&config).unwrap();
    first.seek(SeekFrom::End(0)).unwrap();
    let mut second = crate::updater::patch_base(&config).unwrap();
    let mut bytes = Vec::new();
    second.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, b"admitted original");
    crate::testing_reset_config();
}

#[cfg(target_os = "macos")]
#[test]
#[serial]
fn provisional_begin_cannot_commit_replaced_or_incorrect_prepared_bytes() {
    reset();
    let dir = tempfile::tempdir().unwrap();
    assert!(init_admitted(
        dir.path(),
        0,
        yaml(false).as_ptr(),
        std::ptr::null()
    ));
    let file = stage_patch();
    let prepared = crate::native_boot::prepare().unwrap();
    assert_eq!(prepared.patch, Some(1));
    assert!(shorebird_begin_boot_source(prepared.id));
    let identity = |payload: &[u8]| -> Vec<u8> {
        [b'S']
            .into_iter()
            .chain(prepared.id.to_be_bytes())
            .chain(Sha256::digest(payload))
            .collect()
    };
    let original = identity(PATCH);
    std::fs::write(&file, b"replacement").unwrap();
    assert!(!crate::admission::commit_source(
        false,
        &identity(b"replacement"),
        false
    ));
    assert!(crate::updater::with_state(|s| Ok(s.currently_booting_patch().is_none())).unwrap());
    std::fs::write(&file, PATCH).unwrap();
    assert!(crate::admission::commit_source(false, &original, false));
    assert!(crate::admission::commit_source(false, &original, false));
    assert_eq!(
        crate::updater::with_state(|s| Ok(s.currently_booting_patch().map(|p| p.number))).unwrap(),
        Some(1)
    );
    crate::testing_reset_config();
}

#[cfg(target_os = "macos")]
#[test]
#[serial]
fn staged_interpreter_proof_requires_signed_owned_bytes_before_key_or_rejection() {
    let identity =
        |bytes: &[u8]| -> Vec<u8> { [b'P'].into_iter().chain(Sha256::digest(bytes)).collect() };
    let original = identity(PATCH);
    let swapped = identity(b"swapped after selection");
    for refuse in [true, false] {
        reset();
        let dir = tempfile::tempdir().unwrap();
        assert!(init_admitted(
            dir.path(),
            0,
            yaml(false).as_ptr(),
            std::ptr::null()
        ));
        let file = stage_patch();
        assert!(unsafe { shorebird_validate_patch_source(original.as_ptr(), original.len()) });
        assert!(!unsafe { shorebird_validate_patch_source(swapped.as_ptr(), swapped.len()) });
        assert!(!unsafe { shorebird_reject_staged_patch(swapped.as_ptr(), swapped.len()) });
        assert!(crate::updater::with_state(|s| Ok(s.currently_booting_patch().is_none())).unwrap());
        if refuse {
            crate::admission::refuse("module_mismatch");
        }
        assert_eq!(
            unsafe { shorebird_reject_staged_patch(original.as_ptr(), original.len()) },
            !refuse
        );
        assert_eq!(file.exists(), refuse);
        assert!(!unsafe { shorebird_validate_patch_source(original.as_ptr(), original.len()) });
    }
    crate::testing_reset_config();
}

#[cfg(target_os = "macos")]
fn full_scope() -> CString {
    let mut value: serde_json::Value = serde_json::from_slice(scope().to_bytes()).unwrap();
    value["runtime_profile"] = "interpreter-full".into();
    value["host_abi_hash"] = "a".repeat(64).into();
    CString::new(serde_json::to_vec(&value).unwrap()).unwrap()
}

#[cfg(target_os = "macos")]
#[test]
#[serial]
fn full_replacement_probes_the_actual_host_before_publication_and_rechecks_repeats() {
    use std::cell::Cell;
    for v2 in [true, false] {
        reset();
        let dir = tempfile::tempdir().unwrap();
        let sentinel = dir.path().join("app.data");
        std::fs::write(&sentinel, b"existing").unwrap();
        let raw = policy_yaml(v2, true);
        let full = full_scope();
        let scope_ptr = if v2 { full.as_ptr() } else { std::ptr::null() };
        let route = if v2 { 2 } else { 0 };
        let count = Cell::new(0);
        let fingerprint = Cell::new(None);
        let closure = || {
            count.set(count.get() + 1);
            fingerprint.get()
        };
        let host_init = |scope| init_host(dir.path(), route, raw.as_ptr(), scope, Some(&closure));
        assert!(!init(dir.path(), route, raw.as_ptr(), scope_ptr));
        if v2 {
            assert!(!host_init(scope().as_ptr()));
            assert_eq!(count.get(), 0);
        }
        assert!(!host_init(scope_ptr));
        assert_eq!(status(), "configuration_refused");
        assert_eq!(count.get(), 1);
        assert!(!shorebird_dynamic_operation_allowed());
        assert!(crate::config::with_config(|_| Ok(())).is_err());
        assert!(shorebird_next_boot_patch_path().is_null());
        assert!(crate::native_boot::prepare().is_err());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        fingerprint.set(Some([1; 32]));
        assert!(host_init(scope_ptr));
        let token = crate::native_boot::prepare().unwrap().id;
        assert!(host_init(scope_ptr));
        assert_eq!(crate::native_boot::prepare().unwrap().id, token);
        fingerprint.set(Some([2; 32]));
        assert!(!host_init(scope_ptr));
        assert_eq!(status(), "incompatible_init");
        assert_eq!(count.get(), 4);
        assert_eq!(std::fs::read(sentinel).unwrap(), b"existing");
    }
    crate::testing_reset_config();
}

#[cfg(target_os = "macos")]
#[test]
#[serial]
fn refusal_during_packaged_host_probe_prevents_publication_and_reentrant_public_init() {
    use std::sync::{Arc, Barrier};
    reset();
    let dir = tempfile::tempdir().unwrap();
    let directory = dir.path().to_owned();
    let opened = Arc::new(Barrier::new(2));
    let resume = Arc::new(Barrier::new(2));
    let events = (opened.clone(), resume.clone());
    let worker = std::thread::spawn(move || {
        crate::security::testing_set_compiled_policy(Some(hardened_with_key()));
        let raw = policy_yaml(true, true);
        let scope = full_scope();
        let callback = || {
            assert!(!shorebird_dynamic_operation_allowed());
            assert!(!init(&directory, 2, raw.as_ptr(), scope.as_ptr()));
            events.0.wait();
            events.1.wait();
            Some([1; 32])
        };
        let result = init_host(&directory, 2, raw.as_ptr(), scope.as_ptr(), Some(&callback));
        (result, status())
    });
    opened.wait();
    assert!(!shorebird_init(
        std::ptr::null(),
        FileCallbacks::new(),
        std::ptr::null()
    ));
    resume.wait();
    assert_eq!(worker.join().unwrap(), (false, "manifest_missing"));
    assert!(crate::config::with_config_mut(|config| config.is_none()));
    assert!(!shorebird_dynamic_operation_allowed());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    crate::testing_reset_config();
}

#[test]
#[serial]
fn hardened_plaintext_native_lease_uses_the_signed_copy_after_cache_replacement() {
    reset();
    let dir = tempfile::tempdir().unwrap();
    let raw = yaml(false);
    let route = if NATIVE_LEASE_PLATFORM { 3 } else { 0 };
    assert!(init_admitted(
        dir.path(),
        route,
        raw.as_ptr(),
        std::ptr::null()
    ));
    if !NATIVE_LEASE_PLATFORM {
        // Exercise the shared anonymous memory lease on the macOS test host.
        // Only Windows advertises this capability in production.
        crate::config::with_config_mut(|c| {
            c.as_mut().unwrap().native_options = crate::native_boot::NativeOptions {
                capability: 2,
                max_image_bytes: 1024,
            }
        });
    }
    let file = stage_patch();
    assert!(shorebird_next_boot_patch_path().is_null());
    let mut source = ShorebirdBootSource {
        struct_size: size_of::<ShorebirdBootSource>(),
        kind: 0,
        selection_id: 0,
        patch_number: 0,
        image_size: 0,
        fd: -1,
        path: std::ptr::null_mut(),
    };
    assert!(unsafe { shorebird_prepare_boot_source(&mut source) });
    assert_eq!(source.patch_number, 1);
    assert_eq!(source.image_size, PATCH.len() as u64);
    assert!(source.path.is_null());
    let id = source.selection_id;
    std::fs::write(&file, vec![0; PATCH.len()]).unwrap();
    assert!(shorebird_begin_boot_source(id));
    let identity: Vec<_> = [b'S'].into_iter().chain(id.to_be_bytes()).collect();
    let original = crate::config::with_config(|config| {
        let original = crate::response_auth::load_authenticated_boot_patch(config, 1)?;
        let mut changed = original.clone();
        changed.download_url.push_str("?rotated=1");
        let state = crate::updater::load_state(config)?;
        sign_test_delivery(config, &state.client_id(), changed)?;
        Ok(original)
    })
    .unwrap();
    assert!(!unsafe {
        shorebird_commit_load_source(false, identity.as_ptr(), identity.len(), false)
    });
    assert!(crate::updater::with_state(|s| Ok(s.currently_booting_patch().is_none())).unwrap());
    crate::config::with_config(|config| {
        let state = crate::updater::load_state(config)?;
        sign_test_delivery(config, &state.client_id(), original)
    })
    .unwrap();
    assert!(unsafe {
        shorebird_commit_load_source(false, identity.as_ptr(), identity.len(), false)
    });
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::io::Read;
        use std::os::fd::FromRawFd;
        assert_eq!(source.kind, 2);
        let mut fd = unsafe { std::fs::File::from_raw_fd(std::mem::replace(&mut source.fd, -1)) };
        let mut bytes = Vec::new();
        fd.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, PATCH);
        assert!(std::io::Write::write_all(&mut fd, b"x").is_err());
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        assert_eq!(source.kind, 3);
        let mut lease = ShorebirdBootMemory {
            struct_size: size_of::<ShorebirdBootMemory>(),
            data: std::ptr::null(),
            length: 0,
            private_owner: std::ptr::null_mut(),
        };
        assert!(unsafe { shorebird_acquire_boot_source_memory(id, &mut lease) });
        assert_eq!(
            unsafe { std::slice::from_raw_parts(lease.data, lease.length as usize) },
            PATCH
        );
        unsafe { shorebird_release_boot_source_memory(&mut lease) };
    }
    unsafe { shorebird_release_boot_source(&mut source) };
    assert_eq!(KEYS.load(Ordering::SeqCst), 0);
    crate::testing_reset_config();
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "windows"))]
#[test]
#[serial]
fn missing_native_capability_returns_base_without_exposing_or_retiring_plaintext() {
    reset();
    let dir = tempfile::tempdir().unwrap();
    assert!(init_admitted(
        dir.path(),
        0,
        yaml(false).as_ptr(),
        std::ptr::null()
    ));
    let path = stage_patch();
    assert!(shorebird_next_boot_patch_path().is_null());
    let p: Vec<_> = [b'P'].into_iter().chain(Sha256::digest(PATCH)).collect();
    assert!(!crate::admission::commit_source(false, &p, false));
    let source = crate::native_boot::prepare().unwrap();
    assert!(
        source.patch.is_none()
            && source.path.is_none()
            && source.memory.is_none()
            && source.file.is_none()
    );
    assert_eq!(std::fs::read(path).unwrap(), PATCH);
    assert!(crate::updater::with_state(|state| Ok(!state.is_known_bad_patch(1))).unwrap());
    crate::testing_reset_config();
}

#[cfg(target_os = "macos")]
#[test]
#[serial]
fn mac_raw_authority_precedes_route_and_only_published_owner_can_serve_public_calls() {
    let directory = tempfile::tempdir().unwrap();
    let authentic = yaml(false);
    let alternate = yaml(true);
    for prior in [false, true] {
        reset();
        let observe = |raw: &CString| {
            with_test_locator(authentic.as_ptr(), |locator| unsafe {
                shorebird_admit_installed_yaml(
                    raw.as_bytes().as_ptr(),
                    raw.as_bytes().len(),
                    c"hardened".as_ptr(),
                    locator,
                )
            })
        };
        observe(&authentic);
        assert_eq!(status(), "ok");
        // A successful private preflight alone cannot identify a public caller's installation.
        assert!(!init(
            directory.path(),
            0,
            authentic.as_ptr(),
            std::ptr::null()
        ));
        assert_eq!(status(), "configuration_refused");
        assert!(!shorebird_dynamic_operation_allowed());
        if prior {
            assert!(init_admitted(
                directory.path(),
                0,
                authentic.as_ptr(),
                std::ptr::null()
            ));
            // The public ABI lacks its own packaged-host readiness even for an exact repeat.
            assert!(!init(
                directory.path(),
                0,
                authentic.as_ptr(),
                std::ptr::null()
            ));
            assert_eq!(status(), "configuration_refused");
            assert!(shorebird_dynamic_operation_allowed());
            // A valid publisher signature for a different raw policy cannot pass this installation.
            assert!(!init(
                directory.path(),
                2,
                alternate.as_ptr(),
                c"broken scope".as_ptr()
            ));
        } else {
            observe(&alternate);
        }
        assert_eq!(status(), "package_identity_mismatch");
        assert!(!shorebird_dynamic_operation_allowed());
        assert!(!init_admitted(
            directory.path(),
            0,
            authentic.as_ptr(),
            std::ptr::null()
        ));
    }
    crate::testing_reset_config();
}

#[cfg(target_os = "macos")]
#[test]
#[serial]
fn mac_late_proof_distinguishes_unusable_host_from_signed_package_violation() {
    let directory = tempfile::tempdir().unwrap();
    let raw = yaml(false);
    for (code, reason) in [
        (-1, "package_identity_mismatch"),
        (-2, "package_identity_unavailable"),
    ] {
        reset();
        let attempt = |code| {
            init_host_result(
                directory.path(),
                0,
                raw.as_ptr(),
                std::ptr::null(),
                Some(&|| Err(code)),
            )
        };
        assert!(!attempt(0));
        assert_eq!(status(), "configuration_refused");
        assert!(init_admitted(
            directory.path(),
            0,
            raw.as_ptr(),
            std::ptr::null()
        ));
        assert!(!attempt(code));
        assert_eq!(status(), reason);
        assert!(!shorebird_dynamic_operation_allowed());
    }
    crate::testing_reset_config();
}

#[cfg(target_os = "macos")]
#[test]
#[serial]
fn mac_different_verified_owner_cannot_replace_the_published_locator() {
    reset();
    let directory = tempfile::tempdir().unwrap();
    let raw = yaml(false);
    assert!(init_admitted(
        directory.path(),
        0,
        raw.as_ptr(),
        std::ptr::null()
    ));
    let first = PACKAGE.with(|p| p.borrow_mut().take());
    assert!(!init_admitted(
        directory.path(),
        0,
        raw.as_ptr(),
        std::ptr::null()
    ));
    assert_eq!(status(), "incompatible_init");
    assert!(shorebird_dynamic_operation_allowed());
    PACKAGE.with(|p| {
        *p.borrow_mut() = first;
    });
    assert!(init_admitted(
        directory.path(),
        0,
        raw.as_ptr(),
        std::ptr::null()
    ));
    crate::testing_reset_config();
}

#[test]
#[serial]
fn signed_v3_raw_policy_precedes_scope_and_lower_routes() {
    let dir = tempfile::tempdir().unwrap();
    let good = v3_yaml();
    let bad = CString::new(
        good.to_str()
            .unwrap()
            .replace("selection_protocol: 3", "selection_protocol: 1"),
    )
    .unwrap();
    for route in [0, 1, 2, 4] {
        reset();
        assert!(!init(dir.path(), route, good.as_ptr(), std::ptr::null()));
        assert_eq!(status(), "configuration_refused");
        assert!(shorebird_admission_open());
        assert!(!shorebird_dynamic_operation_allowed());
        assert_eq!(BASE_OPENS.load(Ordering::SeqCst), 0);
        assert_eq!(KEYS.load(Ordering::SeqCst), 0);
        assert!(!init(dir.path(), route, bad.as_ptr(), std::ptr::null()));
        assert_eq!(status(), "config_digest_mismatch");
        assert!(!init(dir.path(), 4, good.as_ptr(), scope().as_ptr()));
        assert_eq!(status(), "config_digest_mismatch");
    }
    crate::testing_reset_config();
}

fn v3_yaml() -> CString {
    v3_yaml_for_service("https://updates.example.com", None)
}

fn v3_yaml_for_service(base_url: &str, service_ca: Option<&str>) -> CString {
    use crate::integrity::{
        tests::{token, SEED},
        MANIFEST_KEY,
    };
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let mut config = hardened_yaml_text()
        .replace("app_id: app", &format!("app_id: {APP}"))
        .replace("patch_public_key: AQID\n", "")
        .replace("https://updates.example.com", base_url);
    if let Some(service_ca) = service_ca {
        config.push_str("\nsecurity_development_exceptions: false\n");
        config.push_str(&format!("update_service_ca_der: {service_ca}"));
    }
    if !cfg!(target_os = "linux") {
        config.push_str(&format!(
            "\naot_patch_runtime_mode: dart-bytecode-interpreter\naot_patch_base_snapshot_hash: {}",
            hex::encode(Sha256::digest([]))
        ));
    }
    let signed = signed_yaml(&format!(
        "{config}\nselection_protocol: 3\naot_patch_app_build_id: \"1\""
    ));
    let (prefix, raw) = signed.split_once(MANIFEST_KEY).unwrap();
    let original = raw.trim().strip_prefix(": ").unwrap();
    let b64 = original.split('.').nth(1).unwrap();
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(b64).unwrap()).unwrap();
    manifest.sort_all_objects();
    CString::new(format!(
        "{prefix}{MANIFEST_KEY}: {}\n",
        token(&SEED, &manifest.to_string())
    ))
    .unwrap()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
#[serial]
fn checked_v3_init_measures_original_and_preserves_base_across_valid_repeats() {
    let dir = tempfile::tempdir().unwrap();
    let raw = v3_yaml();
    let scope = scope();
    #[cfg(target_os = "linux")]
    crate::test_utils::write_fake_apk(dir.path().join("base.apk").to_str().unwrap(), b"base");
    for weaker in [0, 1, 2] {
        reset();
        assert!(!init_admitted(
            dir.path(),
            weaker,
            raw.as_ptr(),
            scope.as_ptr()
        ));
        assert_eq!(status(), "configuration_refused");
        assert_eq!(BASE_OPENS.load(Ordering::SeqCst), 0);
        assert!(
            init_admitted(dir.path(), 4, raw.as_ptr(), scope.as_ptr()),
            "{}",
            status()
        );
        assert!(shorebird_dynamic_operation_allowed());
        assert_eq!(
            crate::config::with_config(|config| {
                assert!(config.patch_public_key.is_none());
                assert!(config.selection_package.is_some());
                Ok(config.selection_protocol)
            })
            .unwrap(),
            3
        );
        let selected = crate::native_boot::prepare().unwrap();
        assert!(selected.patch.is_none());
        assert!(shorebird_next_boot_patch_path().is_null());
        assert!(init_admitted(dir.path(), 4, raw.as_ptr(), scope.as_ptr()));
        assert_eq!(crate::native_boot::prepare().unwrap().id, selected.id);
        assert!(!init_admitted(
            dir.path(),
            weaker,
            raw.as_ptr(),
            scope.as_ptr()
        ));
        assert_eq!(KEYS.load(Ordering::SeqCst), 0);
    }
    crate::testing_reset_config();
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
#[serial]
fn signed_service_ca_cannot_be_replaced_or_reused_after_p3_refusal() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let directory = tempfile::tempdir().unwrap();
    #[cfg(target_os = "linux")]
    crate::test_utils::write_fake_apk(directory.path().join("base.apk").to_str().unwrap(), b"base");
    reset();
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let base = format!("https://{}/app", listener.local_addr().unwrap());
    let ca = STANDARD.encode(include_bytes!(
        "../../testdata/first-party-tls/certificates/update-ca.der"
    ));
    let raw = v3_yaml_for_service(&base, Some(&ca));
    let modified = CString::new(raw.to_str().unwrap().replace(
        &ca,
        &STANDARD.encode(include_bytes!(
            "../../testdata/first-party-tls/certificates/provider-ca.der"
        )),
    ))
    .unwrap();
    let installed_scope = scope();
    assert!(
        init_admitted(directory.path(), 4, raw.as_ptr(), installed_scope.as_ptr()),
        "{}",
        status()
    );
    assert_eq!(
        crate::config::with_config(|c| Ok(c.selection_package.as_ref().unwrap().service.origin()))
            .unwrap(),
        base.strip_suffix("/app").unwrap()
    );
    assert!(!init_admitted(
        directory.path(),
        4,
        modified.as_ptr(),
        installed_scope.as_ptr()
    ));
    assert!(!shorebird_admission_open());
    assert!(shorebird_begin_installation_enrollment_v3().is_null());
    assert!(crate::updater::check_for_downloadable_update(None).is_err());
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    crate::testing_reset_config();
}
