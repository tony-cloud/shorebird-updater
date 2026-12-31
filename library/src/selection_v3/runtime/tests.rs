use super::*;
use crate::{
    c_api::{
        admission::shorebird_resolve_interpreter_key_v3,
        dart,
        engine::{shorebird_set_installation_key_provider_v3, ShorebirdInstallationKeyProviderV3},
    },
    integrity, native_boot,
    network::{v3_testing, DownloadResult, NetworkHooks, V3Control},
    selection_v3::{self, installed::Package},
    yaml::{PatchResponseVerificationMode, PatchVerificationMode, YamlConfig},
    ExternalFileProvider, ReadSeek,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use p256::elliptic_curve::PrimeField;
use serial_test::serial;
use std::{
    cell::{Cell, RefCell},
    ffi::{c_char, c_void, CStr},
    rc::Rc,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

const NOW: u64 = 1893456000;
const CLIENT: &str = "fixture installation A";

type PublicationHook = Box<dyn FnOnce() -> Result<()>>;
thread_local! {
    static BEFORE_INSTALL_PUBLICATION: std::cell::RefCell<Option<PublicationHook>> =
        const { std::cell::RefCell::new(None) };
}

pub(super) fn before_install_publication() -> Result<()> {
    let hook = BEFORE_INSTALL_PUBLICATION.with(|hook| hook.borrow_mut().take());
    hook.map_or(Ok(()), |run| run())
}

fn bytes(path: &str) -> Vec<u8> {
    fs::read(
        crate::test_manifest_dir()
            .join("testdata/selection-v3")
            .join(path),
    )
    .unwrap()
}

fn doc(path: &str) -> Value {
    selection_v3::parse(&bytes(path), 256 * 1024, false).unwrap()
}

#[derive(Clone, Debug)]
struct Baseline(&'static str);
impl ExternalFileProvider for Baseline {
    fn open(&self) -> Result<Box<dyn ReadSeek>> {
        Ok(Box::new(Cursor::new(bytes(self.0))))
    }
}

#[derive(Default)]
struct Provider {
    operations: AtomicUsize,
    key_reads: AtomicUsize,
    key_creates: AtomicUsize,
    allow_provisioning: AtomicBool,
    point_unavailable: AtomicBool,
    cached: Mutex<Option<(String, [u8; 32])>>,
    during_read: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

fn provider_context<'a>(context: *mut c_void) -> &'a Provider {
    // The fixture owns the boxed provider until after resetting registration.
    unsafe { &*context.cast::<Provider>() }
}
unsafe extern "C" fn point(context: *mut c_void, create: bool, output: *mut u8) -> bool {
    let provider = provider_context(context);
    provider.operations.fetch_add(1, Ordering::SeqCst);
    if create {
        provider.key_creates.fetch_add(1, Ordering::SeqCst);
    }
    if provider.point_unavailable.load(Ordering::SeqCst) {
        return false;
    }
    let public = STANDARD
        .decode(
            doc("manifest.json")["known_values"]["p256_public_point_base64"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    unsafe { std::ptr::copy_nonoverlapping(public.as_ptr(), output, 65) };
    true
}
fn fixture_proof(message: &[u8]) -> Option<[u8; 64]> {
    // The public P-256 private scalar from selection_v3_fixtures.py.
    let mut scalar = [0; 32];
    scalar[16..].copy_from_slice(&0x4101D29BC2054731594EC4CA053842_u128.to_be_bytes());
    let point = STANDARD
        .decode(doc("keys/installation-point.json").as_str()?)
        .ok()?;
    let rng = ring::rand::SystemRandom::new();
    let key = ring::signature::EcdsaKeyPair::from_private_key_and_public_key(
        &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        &scalar,
        &point,
        &rng,
    )
    .ok()?;
    let mut signature: [u8; 64] = key.sign(&rng, message).ok()?.as_ref().try_into().ok()?;
    let s: [u8; 32] = signature[32..].try_into().ok()?;
    let s_scalar = Option::<p256::Scalar>::from(p256::Scalar::from_repr(s.into()))?;
    let negated: [u8; 32] = (-s_scalar).to_bytes().into();
    signature[32..].copy_from_slice(&s.min(negated));
    Some(signature)
}

unsafe extern "C" fn sign(
    context: *mut c_void,
    message: *const u8,
    length: usize,
    output: *mut u8,
) -> bool {
    let provider = provider_context(context);
    provider.operations.fetch_add(1, Ordering::SeqCst);
    if !provider.allow_provisioning.load(Ordering::SeqCst) {
        return false;
    }
    let Some(signature) = fixture_proof(unsafe { std::slice::from_raw_parts(message, length) })
    else {
        return false;
    };
    unsafe { std::ptr::copy_nonoverlapping(signature.as_ptr(), output, signature.len()) };
    true
}
unsafe extern "C" fn read(context: *mut c_void, name: *const c_char, output: *mut u8) -> bool {
    let provider = provider_context(context);
    provider.operations.fetch_add(1, Ordering::SeqCst);
    provider.key_reads.fetch_add(1, Ordering::SeqCst);
    let changed = provider.during_read.lock().unwrap().take();
    if let Some(changed) = changed {
        changed();
    }
    let cached = provider.cached.lock().unwrap();
    let Some((handle, key)) = cached.as_ref() else {
        return false;
    };
    if unsafe { CStr::from_ptr(name) }.to_bytes() != handle.as_bytes() {
        return false;
    }
    unsafe { std::ptr::copy_nonoverlapping(key.as_ptr(), output, 32) };
    true
}
unsafe extern "C" fn write(context: *mut c_void, name: *const c_char, input: *const u8) -> bool {
    let provider = provider_context(context);
    provider.operations.fetch_add(1, Ordering::SeqCst);
    if !provider.allow_provisioning.load(Ordering::SeqCst) {
        return false;
    }
    let Ok(handle) = unsafe { CStr::from_ptr(name) }.to_str() else {
        return false;
    };
    let key = unsafe { *input.cast::<[u8; 32]>() };
    *provider.cached.lock().unwrap() = Some((handle.to_owned(), key));
    true
}
unsafe extern "C" fn delete(context: *mut c_void, _: *const c_char) -> bool {
    provider_context(context)
        .operations
        .fetch_add(1, Ordering::SeqCst);
    false
}

fn fixture_download(content: &str, path: &Path) -> Result<DownloadResult> {
    let downloaded = bytes(content);
    let size = downloaded.len() as u64;
    fs::write(path, downloaded)?;
    Ok(DownloadResult {
        total_bytes: size,
        content_length: Some(size),
    })
}

struct Fixture {
    _temp: tempfile::TempDir,
    provider: Box<Provider>,
    config: UpdateConfig,
}
impl Fixture {
    fn new(native: bool) -> Result<(Self, Selection)> {
        Self::with_initial_selection(native, false)
    }

    fn with_initial_selection(native: bool, base: bool) -> Result<(Self, Selection)> {
        Self::with_profile(if native { "native" } else { "interpreter" }, base)
    }

    fn with_profile(stem: &str, base: bool) -> Result<(Self, Selection)> {
        crate::testing_reset_config();
        mock_instant::global::MockClock::set_system_time(Duration::from_secs(NOW));
        let tmp = tempfile::tempdir()?;
        let (os, request_name, generation) = match stem {
            "native" => ("linux", "approved-native-delivery", 1),
            selection_v3::IOS_AOT_LINK => ("ios-aot-link", "approved-ios-aot-link-delivery", 1),
            "interpreter" => (
                "ios",
                "approved-interpreter-envelope-wire-equals-transport",
                3,
            ),
            _ => unreachable!(),
        };
        let mixed = stem == selection_v3::IOS_AOT_LINK;
        let native = stem != "interpreter";
        let budget = if mixed { 32768 } else { 4096 };
        let baseline = Baseline(if mixed {
            "content/ios-aot-link-base.bin"
        } else {
            "content/native-base.bin"
        });
        let delegation = if mixed {
            "certificates/generation-ios-aot-link.json".to_owned()
        } else {
            format!("certificates/generation-{generation}.json")
        };
        let yaml = String::from_utf8(bytes(&format!("package/{os}/shorebird.yaml")))?;
        let parsed = YamlConfig::from_yaml(&yaml).map_err(anyhow::Error::msg)?;
        let source = integrity::split_source(&yaml);
        let root = String::from_utf8(bytes("trust/pin.json"))?;
        let mut policy = integrity::tests::policy_with_root(&root, 1);
        policy.development_exceptions = true;
        let manifest = integrity::verify_token(&policy, source.token.as_ref().unwrap())?;
        let package = Arc::new(Package::admitted(
            &policy,
            &manifest,
            &source,
            &parsed,
            selection_v3::verify_installed_policy(&parsed, &yaml)?,
            &yaml,
        )?);
        let request = doc(&format!("requests/{request_name}.json"))["request"].clone();
        let text = |k: &str| request[k].as_str().unwrap().to_owned();
        let scope = crate::selection_v2::ReleaseScope {
            app_id: text("app_id"),
            release_version: text("release_version"),
            platform: text("platform"),
            arch: text("arch"),
            runtime_profile: text("runtime_profile"),
            base_artifact_hash: text("base_artifact_hash"),
            host_abi_hash: request["host_abi_hash"].as_str().map(str::to_owned),
        };
        package.check_scope(&scope, &parsed, budget)?;
        let config = UpdateConfig {
            selection_protocol: 3,
            selection_package: Some(package.clone()),
            selection_scope: Some(scope.clone()),
            selection_baseline: Some(Box::new(baseline.clone())),
            native_options: native_boot::NativeOptions {
                capability: u32::from(native) * 2,
                max_image_bytes: budget,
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
            network_hooks: NetworkHooks {
                download_to_path_fn: Some(if mixed {
                    |_, path, _| fixture_download("content/ios-aot-link-delivery.bin", path)
                } else if native {
                    |_, path, _| fixture_download("content/native-delivery.bin", path)
                } else {
                    |_, path, _| fixture_download("content/interpreter-transport.zst", path)
                }),
                ..NetworkHooks::default()
            },
            file_provider: Box::new(baseline),
            patch_public_key: None,
            patch_decryption_key_provider: None,
            patch_decryption_key_provider_v2: None,
            patch_verification: PatchVerificationMode::Strict,
            patch_response_verification: PatchResponseVerificationMode::Required,
        };
        let provider = Box::<Provider>::default();
        let fixture = Self {
            _temp: tmp,
            provider,
            config,
        };
        fixture.init()?;
        updater::load_state_unselected(&fixture.config)?.set_client_id_override(CLIENT)?;

        // The corpus provides signed captures with a fixed outstanding Q.
        // This fixture uses that Q to exercise the installed verification, not
        // a network signer or a replacement for production enrollment.
        package.learn(
            &fixture.config.storage_dir,
            &scope,
            &doc(&format!("trust/current-generation-{generation}.json")),
            &doc(&delegation),
            || NOW,
        )?;
        let envelope = doc(&format!("certificates/selection-{stem}.json"));
        let patch = selection_v3::Signed::open("online-selection", &envelope)?.payload;
        let (statement, selection) = if base {
            let mut payload = selection_v3::Signed::open(
                "online-selection",
                &doc("certificates/selection-base.json"),
            )?
            .payload;
            payload["request"] = request.clone();
            for field in ["target_id", "generation", "delegation_sha256"] {
                payload["grant"][field] = patch["grant"][field].clone();
            }
            payload["grant"]["descriptor"]["scope"] = patch["grant"]["descriptor"]["scope"].clone();
            payload["grant_sha256"] = json!(selection_v3::stable_digest(&payload["grant"])?);
            (
                Value::Null,
                sign_online(&payload, &format!("online-{generation}"))?,
            )
        } else {
            (doc(&format!("certificates/artifact-{stem}.json")), envelope)
        };
        package.accept(
            &fixture.config.storage_dir,
            &scope,
            CLIENT,
            &request,
            &statement,
            &selection,
            budget,
            || NOW,
        )?;
        let selected = current(&fixture.config)?
            .0
            .context("Fixture grant not accepted")?;
        let (initial, _) = package.enrollment(&fixture.config.storage_dir, &scope, CLIENT, None)?;
        package.enrollment(
            &fixture.config.storage_dir,
            &scope,
            CLIENT,
            Some((
                &initial,
                &json!({
                    "binding_revision": "7",
                    "installation_key_id": patch["grant"]["installation_key_id"],
                }),
            )),
        )?;
        if !base {
            fixture.cache_key(&selected)?;
        }
        Ok((fixture, selected))
    }

    fn init(&self) -> Result<()> {
        let provider = ShorebirdInstallationKeyProviderV3 {
            abi_version: 3,
            struct_size: std::mem::size_of::<ShorebirdInstallationKeyProviderV3>(),
            user_data: std::ptr::from_ref(self.provider.as_ref()).cast_mut().cast(),
            public_point: Some(point),
            sign_proof: Some(sign),
            read_key: Some(read),
            write_key: Some(write),
            delete_key: Some(delete),
        };
        assert!(unsafe { shorebird_set_installation_key_provider_v3(&provider) });
        crate::admission::publish_config(None, || {
            config::with_config_mut(|config| *config = Some(self.config.clone()));
            Ok(())
        })
    }

    fn cache_key(&self, selected: &Selection) -> Result<()> {
        let known = &doc("manifest.json")["known_values"];
        let payload = &selected.online.payload;
        let grant = &payload["grant"];
        let statement = &selected.statement.as_ref().unwrap().payload;
        let (action, requested, key) = if selected.native() {
            let encryption = &payload["delivery"]["encryption"];
            let master = STANDARD.decode(
                known["native_test_delivery_master_base64"]
                    .as_str()
                    .unwrap(),
            )?;
            let mut message = b"key\0".to_vec();
            message.extend(selection_v3::unb64(&encryption["aad"], 1536, true)?);
            let key = ring::hmac::sign(
                &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &master),
                &message,
            );
            (
                "native-key",
                &encryption["key_id"],
                key.as_ref().try_into()?,
            )
        } else {
            (
                "interpreter-key",
                &statement["artifact_key_id"],
                STANDARD
                    .decode(
                        known["interpreter_test_content_key_base64"]
                            .as_str()
                            .unwrap(),
                    )?
                    .try_into()
                    .unwrap(),
            )
        };
        let handle = digest(&encode(&json!({
            "target_id": grant["target_id"],
            "client_id_hash": grant["descriptor"]["scope"]["client_id_hash"],
            "installation_key_id": grant["installation_key_id"],
            "generation": grant["generation"],
            "epoch": grant["descriptor"]["epoch"],
            "grant_sha256": payload["grant_sha256"],
            "statement_sha256": grant["statement_sha256"],
            "action": action,
            "requested_key_id": requested,
        }))?);
        if selected.native() {
            let expected = if statement["runtime_profile"] == selection_v3::IOS_AOT_LINK {
                "ios_aot_link_delivery_cache_handle"
            } else {
                "native_delivery_cache_handle"
            };
            assert_eq!(handle, known[expected]);
        }
        *self.provider.cached.lock().unwrap() = Some((handle, key));
        Ok(())
    }

    fn install(&self, selected: &Selection) -> Result<PathBuf> {
        let installed = Installed::new(&self.config)?;
        let state = updater::load_state_unselected(&self.config)?;
        let n = selected.patch_number().unwrap();
        install(&installed, selected, &state, n)?;
        Ok(state.lifecycle().installed_artifact_path(n))
    }

    fn cold_restart(&self) -> Result<()> {
        crate::testing_reset_config();
        self.init()
    }

    fn learn_revocation(&self) -> Result<()> {
        learn_revocation(&self.config)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        crate::testing_reset_config();
        mock_instant::global::MockClock::set_system_time(Duration::ZERO);
    }
}

fn learn_revocation(config: &UpdateConfig) -> Result<()> {
    config.selection_package.as_ref().unwrap().learn(
        &config.storage_dir,
        config.selection_scope.as_ref().unwrap(),
        &doc("trust/current-generation-3.json"),
        &doc("certificates/generation-3.json"),
        || NOW,
    )
}

fn resolve(token: u64, sha: &[u8; 32], key: &str) -> (bool, [u8; 32]) {
    let mut output = [99; 32];
    let ok = unsafe {
        shorebird_resolve_interpreter_key_v3(
            token,
            sha.as_ptr(),
            sha.len(),
            key.as_ptr(),
            key.len(),
            output.as_mut_ptr(),
            output.len(),
        )
    };
    (ok, output)
}

fn sign_online_generation_three(response: &Value) -> Result<Value> {
    sign_online(response, "online-3")
}

fn sign_online(response: &Value, label: &str) -> Result<Value> {
    use ring::signature::KeyPair;
    let seed = Sha256::digest(format!("public selection-v3 fixture: {label}"));
    let signer = ring::signature::Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
    let mut response = response.clone();
    response["signer_key_id"] = json!(crate::release_trust::key_id(signer.public_key().as_ref()));
    let raw = encode(&response)?;
    let signature = signer.sign(
        format!(
            "open-shorebird.online-selection-signature.v3:{}",
            digest(&raw)
        )
        .as_bytes(),
    );
    Ok(json!({
        "payload": STANDARD.encode(raw),
        "signatures": [{
            "key_id": response["signer_key_id"],
            "signature": STANDARD.encode(signature.as_ref()),
        }],
    }))
}

fn public_update_status() -> i32 {
    let result = dart::shorebird_update_with_result(std::ptr::null());
    let status = unsafe { (*result).status };
    unsafe { dart::shorebird_free_update_result(result.cast_mut()) };
    status
}

#[test]
#[serial]
fn refused_selection_preserves_signed_base_without_provider_access() -> Result<()> {
    thread_local! {
        static DOWNLOADS: Cell<usize> = const { Cell::new(0) };
    }
    for native in [true, false] {
        let (fixture, base) = Fixture::with_initial_selection(native, true)?;
        assert_eq!(base.status(NOW)?, "base");
        assert!(fixture.provider.cached.lock().unwrap().is_none());
        let (generation, selection, artifact) = if native {
            // The epoch-two capture includes native delivery AAD bound to this grant.
            (
                1,
                "greater-epoch-can-authorize-lower-content-number",
                "authorized-lower-number",
            )
        } else {
            (3, "selection-interpreter", "interpreter")
        };
        let mut patch = selection_v3::Signed::open(
            "online-selection",
            &doc(&format!("certificates/{selection}.json")),
        )?
        .payload;
        if !native {
            patch["grant"]["descriptor"]["epoch"] = json!("2");
            patch["grant_sha256"] = json!(selection_v3::stable_digest(&patch["grant"])?);
        }
        let operations = fixture.provider.operations.load(Ordering::SeqCst);
        for fault in ["wrong-signer", "downgrade", "authorized"] {
            fixture.cold_restart()?;
            DOWNLOADS.set(0);
            config::with_config_mut(|config| {
                config.as_mut().unwrap().network_hooks.download_to_path_fn = Some(|_, _, _| {
                    DOWNLOADS.set(DOWNLOADS.get() + 1);
                    anyhow::bail!("Stop the authorized update at the download boundary")
                });
            });
            let provisioning = Rc::new(Cell::new(0));
            let attempts = provisioning.clone();
            let checks = Rc::new(Cell::new(0));
            let observed = checks.clone();
            let candidate = patch.clone();
            let authority = json!({
                "trust": doc(&format!("trust/current-generation-{generation}.json")),
                "delegation": doc(&format!("certificates/generation-{generation}.json")),
            });
            let server = move |operation, request: &Value| {
                let response = match operation {
                    V3Control::Authority => authority.clone(),
                    V3Control::Check => {
                        observed.set(observed.get() + 1);
                        if fault == "downgrade" {
                            return Ok(br#"{"patch_available":false}"#.to_vec());
                        }
                        let mut payload = candidate.clone();
                        payload["request"] = request["request"].clone();
                        let label = if fault == "wrong-signer" {
                            "unauthorized"
                        } else if native {
                            "online-1"
                        } else {
                            "online-3"
                        };
                        json!({
                            "version": 3,
                            "trust": authority["trust"],
                            "delegation": authority["delegation"],
                            "statement": doc(&format!("certificates/artifact-{artifact}.json")),
                            "selection": sign_online(&payload, label)?,
                        })
                    }
                    _ => {
                        attempts.set(attempts.get() + 1);
                        anyhow::bail!("Unexpected provisioning request")
                    }
                };
                Ok(serde_json::to_vec(&response)?)
            };
            v3_testing::with_control(server, || {
                if fault == "authorized" {
                    assert!(dart::shorebird_check_for_downloadable_update(
                        std::ptr::null()
                    ));
                }
                assert_eq!(public_update_status(), dart::SHOREBIRD_UPDATE_ERROR);
            });
            assert_eq!(provisioning.get(), 0);
            assert_eq!(checks.get(), if fault == "authorized" { 2 } else { 1 });
            assert_eq!(DOWNLOADS.get(), usize::from(fault == "authorized"));
            if fault == "authorized" {
                assert_eq!(
                    current(&fixture.config)?.0.unwrap().online.payload["grant"],
                    patch["grant"]
                );
                continue;
            }
            assert!(updater::next_boot_patch()?.is_none());
            assert_eq!(
                current(&fixture.config)?.0.unwrap().online.digest,
                base.online.digest
            );
            fixture.cold_restart()?;
            assert!(native_boot::prepare()?.patch.is_none());
            assert_eq!(
                current(&fixture.config)?.0.unwrap().online.digest,
                base.online.digest
            );
            // All five provider callbacks increment this counter on entry, even on failure.
            assert_eq!(
                fixture.provider.operations.load(Ordering::SeqCst),
                operations
            );
        }
    }
    Ok(())
}

#[test]
#[serial]
fn live_https_provisions_and_caches_native_grant_key() -> Result<()> {
    let (mut fixture, selected) = Fixture::new(true)?;
    let expected = fixture.provider.cached.lock().unwrap().take().unwrap();
    fixture
        .provider
        .allow_provisioning
        .store(true, Ordering::SeqCst);

    // Drop the registered config's Arc before redirecting the fixture to the local TLS peer.
    crate::testing_reset_config();
    selection_v3::service_tls::tests::with_native_key_peer(&expected.1, |service| {
        fixture
            .config
            .selection_package
            .as_mut()
            .and_then(Arc::get_mut)
            .context("Expected a unique fixture package")?
            .service = service;
        fixture.init()?;
        let installed = Installed::new(&fixture.config)?;
        let key = provisioning::grant_key(&installed, &selected, true, true, || Ok(None))?;
        assert!(key.provisioned);
        assert_eq!(key.secret.0, expected.1);
        Ok(())
    })?;
    assert_eq!(*fixture.provider.cached.lock().unwrap(), Some(expected));
    let installed = Installed::new(&fixture.config)?;
    let cached = provisioning::grant_key(&installed, &selected, true, false, || Ok(None))?;
    assert!(!cached.provisioned);
    Ok(())
}

#[test]
#[serial]
fn manual_update_provisions_renewed_grant_for_cached_interpreter_bytes() -> Result<()> {
    let (fixture, selected) = Fixture::new(false)?;
    let path = fixture.install(&selected)?;
    let encrypted = fs::read(&path)?;
    let original = selected.online.payload;
    let mut renewed = original.clone();
    let epoch = number(&original["grant"]["descriptor"]["epoch"])? + 1;
    renewed["grant"]["descriptor"]["epoch"] = json!(epoch.to_string());
    renewed["grant_sha256"] = json!(selection_v3::stable_digest(&renewed["grant"])?);

    let expected = renewed["grant_sha256"].clone();
    let original_key = fixture.provider.cached.lock().unwrap().clone().unwrap();
    let statement = doc("certificates/artifact-interpreter.json");
    let artifact_key_id = selected.statement.unwrap().payload["artifact_key_id"].clone();
    let server_key_id = artifact_key_id.clone();
    let audience = Installed::new(&fixture.config)?.package.service.origin();
    let authority = json!({
        "trust": doc("trust/current-generation-3.json"),
        "delegation": doc("certificates/generation-3.json"),
    });
    let online = Rc::new(Cell::new(true));
    let renewal = Rc::new(Cell::new(false));
    let challenge = Rc::new(RefCell::new(None::<Value>));
    let redemptions = Rc::new(Cell::new(0));
    fixture
        .provider
        .allow_provisioning
        .store(true, Ordering::SeqCst);
    config::with_config_mut(|config| {
        config.as_mut().unwrap().network_hooks.download_to_path_fn =
            Some(|_, _, _| anyhow::bail!("Cached artifact must not be downloaded again"));
    });

    let server = {
        let (online, renewal, challenge, redemptions) = (
            online.clone(),
            renewal.clone(),
            challenge.clone(),
            redemptions.clone(),
        );
        move |operation, request: &Value| {
            ensure!(online.get(), "Fixture is offline");
            let response = match operation {
                V3Control::Authority => authority.clone(),
                V3Control::Check => {
                    let mut payload = if renewal.get() {
                        renewed.clone()
                    } else {
                        original.clone()
                    };
                    payload["request"] = request["request"].clone();
                    json!({
                        "version": 3,
                        "trust": authority["trust"],
                        "delegation": authority["delegation"],
                        "statement": statement,
                        "selection": sign_online_generation_three(&payload)?,
                    })
                }
                V3Control::Challenge => {
                    assert_eq!(request["action"], "interpreter-key");
                    assert_eq!(request["generation"], renewed["grant"]["generation"]);
                    assert_eq!(request["epoch"], renewed["grant"]["descriptor"]["epoch"]);
                    assert_eq!(request["grant_sha256"], renewed["grant_sha256"]);
                    assert_eq!(request["requested_key_id"], server_key_id);
                    let mut issued = request.clone();
                    issued.as_object_mut().unwrap().remove("version");
                    issued["audience"] = json!(audience);
                    issued["binding_revision"] = json!("7");
                    issued["nonce"] = json!(STANDARD.encode([0x93; 32]));
                    issued["expires_at"] = json!((NOW + 60).to_string());
                    assert!(challenge.replace(Some(issued.clone())).is_none());
                    json!({"version": 3, "challenge": issued})
                }
                V3Control::RedeemKey => {
                    assert_eq!(challenge.borrow().as_ref(), Some(&request["challenge"]));
                    redemptions.set(redemptions.get() + 1);
                    let issued = &request["challenge"];
                    json!({
                        "version": 3,
                        "installation_key_id": issued["installation_key_id"],
                        "generation": issued["generation"],
                        "epoch": issued["epoch"],
                        "grant_sha256": issued["grant_sha256"],
                        "requested_key_id": issued["requested_key_id"],
                        "statement_sha256": renewed["grant"]["statement_sha256"],
                        "key": STANDARD.encode(original_key.1),
                    })
                }
                V3Control::RedeemEnrollment => anyhow::bail!("Unexpected enrollment"),
            };
            Ok(serde_json::to_vec(&response)?)
        }
    };
    let check = || dart::shorebird_check_for_downloadable_update(std::ptr::null());
    v3_testing::with_control(server, || -> Result<()> {
        assert!(!check());
        renewal.set(true);
        assert!(check());
        assert!(check());
        assert_eq!(
            current(&fixture.config)?.0.unwrap().online.payload["grant_sha256"],
            expected
        );
        assert!(challenge.borrow().is_none());
        assert_eq!(
            *fixture.provider.cached.lock().unwrap(),
            Some(original_key.clone())
        );

        fixture
            .provider
            .point_unavailable
            .store(true, Ordering::SeqCst);
        let reads = fixture.provider.key_reads.load(Ordering::SeqCst);
        assert!(!check());
        assert_eq!(public_update_status(), dart::SHOREBIRD_UPDATE_ERROR);
        assert_eq!(fixture.provider.key_reads.load(Ordering::SeqCst), reads);
        assert!(challenge.borrow().is_none());
        fixture
            .provider
            .point_unavailable
            .store(false, Ordering::SeqCst);

        online.set(false);
        let operations = fixture.provider.operations.load(Ordering::SeqCst);
        assert!(!check());
        assert_eq!(public_update_status(), dart::SHOREBIRD_UPDATE_ERROR);
        assert_eq!(
            fixture.provider.operations.load(Ordering::SeqCst),
            operations
        );
        online.set(true);

        assert_eq!(public_update_status(), dart::SHOREBIRD_UPDATE_INSTALLED);
        assert_eq!(redemptions.get(), 1);
        assert_ne!(
            *fixture.provider.cached.lock().unwrap(),
            Some(original_key.clone())
        );
        assert_eq!(fs::read(&path)?, encrypted);
        assert!(!check());
        assert_eq!(public_update_status(), dart::SHOREBIRD_NO_UPDATE);
        assert_eq!(redemptions.get(), 1);

        renewal.set(false);
        let operations = fixture.provider.operations.load(Ordering::SeqCst);
        assert!(!check());
        assert_eq!(
            fixture.provider.operations.load(Ordering::SeqCst),
            operations
        );

        online.set(false);
        fixture.cold_restart()?;
        let prepared = native_boot::prepare()?;
        assert!(prepared.patch.is_some());
        let context: Value =
            serde_json::from_str(&native_boot::selection_context_json(prepared.id)?.unwrap())?;
        assert_eq!(context["grant_sha256"], expected);
        assert!(native_boot::begin(prepared.id)?);
        let hash: [u8; 32] = Sha256::digest(&encrypted).into();
        let key_id = artifact_key_id.as_str().unwrap();
        assert_eq!(resolve(prepared.id, &hash, key_id), (true, original_key.1));
        let mut identity = vec![b'S'];
        identity.extend(prepared.id.to_be_bytes());
        identity.extend(hash);
        assert!(native_boot::commit_patch_source(&identity)?);
        assert_eq!(redemptions.get(), 1);
        assert_eq!(fixture.provider.key_creates.load(Ordering::SeqCst), 0);
        Ok(())
    })
}

#[test]
#[serial]
fn ios_aot_link_requires_v3_signed_mode_and_bounded_memory() -> Result<()> {
    let (fixture, selected) = Fixture::with_profile(selection_v3::IOS_AOT_LINK, false)?;
    let config = &fixture.config;
    let package = config.selection_package.as_ref().unwrap();
    let scope = config.selection_scope.as_ref().unwrap();
    let raw = serde_json::to_vec(scope)?;
    assert!(crate::selection_v2::ReleaseScope::from_json(&raw).is_err());
    assert_eq!(
        crate::selection_v2::ReleaseScope::from_json_for_protocol(&raw, 3)?,
        *scope
    );
    let descriptor: crate::selection_v2::Descriptor =
        serde_json::from_value(selected.online.payload["grant"]["descriptor"].clone())?;
    assert!(descriptor.validate().is_err());
    assert!(config.native_options.encrypted(config));
    assert_eq!(
        config.native_options.validate(3, Some(scope)).is_ok(),
        cfg!(all(target_os = "ios", target_arch = "aarch64"))
    );
    for (capability, max_image_bytes) in [(0, 32768), (1, 32768), (2, 0)] {
        assert!(native_boot::NativeOptions {
            capability,
            max_image_bytes
        }
        .validate(3, Some(scope))
        .is_err());
    }
    let yaml = |name| -> Result<_> {
        let text = String::from_utf8(bytes(&format!("package/ios-aot-link/{name}.yaml")))?;
        let parsed = YamlConfig::from_yaml(&text).map_err(anyhow::Error::msg)?;
        selection_v3::verify_installed_policy(&parsed, &text)?;
        Ok(parsed)
    };
    assert!(yaml("protocol-2").is_err());
    for mode in ["native-mode", "snapshot-hash", "structural", "replacement"] {
        assert!(
            package.check_scope(scope, &yaml(mode)?, 32768).is_err(),
            "{mode}"
        );
    }
    let parsed = yaml("shorebird")?;
    for budget in [0, 32769] {
        assert!(package.check_scope(scope, &parsed, budget).is_err());
    }
    Ok(())
}

#[test]
#[serial]
fn ios_aot_link_public_update_requires_enrollment_and_redeems_native_key() -> Result<()> {
    use crate::c_api::engine::*;
    let (mut fixture, selected) = Fixture::with_profile(selection_v3::IOS_AOT_LINK, false)?;
    let delivery_key = fixture.provider.cached.lock().unwrap().take().unwrap();
    // Start with an independent, unenrolled journal and no device key cache.
    fixture.config.storage_dir = fixture._temp.path().join("fresh");
    fixture.cold_restart()?;
    updater::load_state_unselected(&fixture.config)?.set_client_id_override(CLIENT)?;
    fixture
        .provider
        .allow_provisioning
        .store(true, Ordering::SeqCst);
    let audience = Installed::new(&fixture.config)?.package.service.origin();
    let authority = json!({
        "trust": doc("trust/current-generation-1.json"),
        "delegation": doc("certificates/generation-ios-aot-link.json"),
    });
    let payload = selected.online.payload;
    let server = move |operation, request: &Value| {
        let result = match operation {
            V3Control::Authority => authority.clone(),
            V3Control::Check => {
                let mut response = doc("responses/ios-aot-link-patch.json");
                let mut online = payload.clone();
                online["request"] = request["request"].clone();
                response["selection"] = sign_online(&online, "online-1")?;
                response
            }
            V3Control::Challenge => {
                let mut issued = request.clone();
                issued.as_object_mut().unwrap().remove("version");
                let enroll = request["action"] == "enroll";
                if !enroll {
                    assert_eq!(request["action"], "native-key");
                    assert_eq!(request["grant_sha256"], payload["grant_sha256"]);
                    assert_eq!(
                        request["requested_key_id"],
                        payload["delivery"]["encryption"]["key_id"]
                    );
                }
                issued["nonce"] = json!(STANDARD.encode([u8::from(enroll); 32]));
                issued["audience"] = json!(audience);
                issued["binding_revision"] = json!("7");
                issued["expires_at"] = json!((NOW + 60).to_string());
                json!({"version": 3, "challenge": issued})
            }
            V3Control::RedeemEnrollment => json!({
                "version": 3,
                "installation_key_id": request["challenge"]["installation_key_id"],
                "binding_revision": "7",
            }),
            V3Control::RedeemKey => {
                let challenge = &request["challenge"];
                json!({
                    "version": 3,
                    "installation_key_id": challenge["installation_key_id"],
                    "generation": challenge["generation"],
                    "epoch": challenge["epoch"],
                    "grant_sha256": challenge["grant_sha256"],
                    "statement_sha256": payload["grant"]["statement_sha256"],
                    "requested_key_id": challenge["requested_key_id"],
                    "key": STANDARD.encode(delivery_key.1),
                })
            }
        };
        Ok(serde_json::to_vec(&result)?)
    };
    v3_testing::with_control(server, || -> Result<()> {
        assert_eq!(public_update_status(), dart::SHOREBIRD_UPDATE_ERROR);
        assert!(fixture.provider.cached.lock().unwrap().is_none());
        assert_eq!(fixture.provider.operations.load(Ordering::SeqCst), 0);
        let raw = shorebird_begin_installation_enrollment_v3();
        assert!(!raw.is_null());
        let context: Value = serde_json::from_slice(unsafe { CStr::from_ptr(raw) }.to_bytes())?;
        unsafe { shorebird_free_string(raw) };
        let receipt = serde_json::to_vec(&json!({
            "version": 3,
            "generation": context["generation"],
            "delegation_sha256": context["delegation_sha256"],
            "request_id": "11111111-1111-4111-8111-111111111111",
            "binding_revision": "7",
            "installation_key_id": context["installation_key_id"],
        }))?;
        assert!(unsafe {
            shorebird_complete_installation_enrollment_v3(receipt.as_ptr(), receipt.len())
        });
        assert_eq!(public_update_status(), dart::SHOREBIRD_UPDATE_INSTALLED);
        assert_eq!(
            *fixture.provider.cached.lock().unwrap(),
            Some(delivery_key.clone())
        );
        let check = || dart::shorebird_check_for_downloadable_update(std::ptr::null());
        let status = || -> Result<Value> {
            Ok(serde_json::from_str(
                &native_boot::selection_status_json()?.unwrap(),
            )?)
        };
        assert!(!check());
        fixture.provider.cached.lock().unwrap().take();
        fixture.cold_restart()?;
        let reads = fixture.provider.key_reads.load(Ordering::SeqCst);
        // Durable ciphertext is ready until a provider read observes a missing key.
        assert_eq!(status()?["next_boot"]["reason"], "ready");
        assert_eq!(fixture.provider.key_reads.load(Ordering::SeqCst), reads);
        assert!(native_boot::prepare()?.patch.is_none());
        assert_eq!(status()?["next_boot"]["reason"], "key_unavailable");
        assert!(updater::next_boot_patch()?.is_none());
        config::with_config_mut(|config| {
            config.as_mut().unwrap().network_hooks.download_to_path_fn =
                Some(|_, _, _| anyhow::bail!("Must reuse cached iOS delivery"));
        });
        assert!(check());
        assert!(fixture.provider.cached.lock().unwrap().is_none());
        assert_eq!(public_update_status(), dart::SHOREBIRD_UPDATE_INSTALLED);
        assert_eq!(*fixture.provider.cached.lock().unwrap(), Some(delivery_key));
        assert_eq!(status()?["next_boot"]["reason"], "ready");
        assert!(!check());
        assert!(native_boot::prepare()?.patch.is_none());
        Ok(())
    })?;
    fixture.cold_restart()?;
    let source = native_boot::prepare()?;
    assert_eq!(
        source.memory.unwrap().bytes(),
        bytes("content/ios-aot-link-artifact.bin")
    );
    Ok(())
}

#[test]
#[serial]
fn ios_aot_link_v3_leases_verified_vmcode_and_quarantines_failed_boot() -> Result<()> {
    use crate::c_api::{admission::shorebird_commit_load_source, engine::*};
    let (fixture, selected) = Fixture::with_profile(selection_v3::IOS_AOT_LINK, false)?;
    let path = fixture.install(&selected)?;
    let artifact = bytes("content/ios-aot-link-artifact.bin");
    assert_eq!(fs::read(path)?, bytes("content/ios-aot-link-delivery.bin"));
    fixture.cold_restart()?;
    assert!(shorebird_next_boot_patch_path().is_null());
    let mut source: ShorebirdBootSource = unsafe { std::mem::zeroed() };
    source.struct_size = std::mem::size_of_val(&source);
    assert!(unsafe { shorebird_prepare_boot_source(&mut source) });
    assert_eq!(source.kind, 3);
    assert!(source.path.is_null() && source.fd == -1);
    let id = source.selection_id;
    let number = selected.patch_number().unwrap();
    assert_eq!(source.patch_number, number as u64);
    assert_eq!(source.image_size, artifact.len() as u64);
    let mut lease: ShorebirdBootMemory = unsafe { std::mem::zeroed() };
    lease.struct_size = std::mem::size_of_val(&lease);
    assert!(unsafe { shorebird_acquire_boot_source_memory(id, &mut lease) });
    unsafe { shorebird_release_boot_source(&mut source) };
    assert_eq!(lease.length, artifact.len() as u64);
    assert_eq!(
        unsafe { std::slice::from_raw_parts(lease.data, lease.length as usize) },
        artifact
    );
    assert!(shorebird_begin_boot_source(id));
    assert_eq!(
        resolve(id, &Sha256::digest(&artifact).into(), "invalid"),
        (false, [0; 32])
    );
    let mut identity = vec![b'S'];
    identity.extend(id.to_be_bytes());
    assert!(unsafe {
        shorebird_commit_load_source(false, identity.as_ptr(), identity.len(), false)
    });
    unsafe { shorebird_release_boot_source_memory(&mut lease) };
    assert_eq!(updater::running_patch()?.unwrap().number, number);
    let status = || -> Result<Value> {
        Ok(serde_json::from_str(
            &native_boot::selection_status_json()?.unwrap(),
        )?)
    };
    assert_eq!(status()?["current"]["patch_number"], number.to_string());
    updater::report_launch_failure()?;
    fixture.cold_restart()?;
    assert!(native_boot::prepare()?.patch.is_none());
    assert_eq!(status()?["next_boot"]["reason"], "quarantined");
    Ok(())
}

#[test]
#[serial]
fn ios_aot_link_refuses_tampered_transport_and_changed_release_text() -> Result<()> {
    let (mut fixture, selected) = Fixture::with_profile(selection_v3::IOS_AOT_LINK, false)?;
    let path = fixture.install(&selected)?;
    let mut wire = fs::read(&path)?;
    wire[0] ^= 1;
    fs::write(&path, &wire)?;
    fixture.cold_restart()?;
    assert!(native_boot::prepare()?.patch.is_none());
    wire[0] ^= 1;
    fs::write(&path, wire)?;
    fixture.config.selection_baseline = Some(Box::new(Baseline("content/native-base.bin")));
    fixture.cold_restart()?;
    assert!(native_boot::prepare()?.patch.is_none());
    Ok(())
}

#[test]
#[serial]
fn native_v3_persists_ciphertext_and_shares_a_verified_cold_image() -> Result<()> {
    let (fixture, selected) = Fixture::new(true)?;
    let path = fixture.install(&selected)?;
    assert_eq!(fs::read(&path)?, bytes("content/native-delivery.bin"));
    fixture.cold_restart()?;
    let prepared = native_boot::prepare()?;
    let number = selected.patch_number().unwrap();
    assert_eq!(prepared.patch, Some(number));
    let memory = native_boot::acquire_memory(prepared.id).unwrap();
    assert_eq!(memory.bytes(), bytes("content/native-artifact.bin"));
    assert!(native_boot::begin(prepared.id)?);
    let mut identity = vec![b'S'];
    identity.extend(prepared.id.to_be_bytes());
    assert!(native_boot::commit_patch_source(&identity)?);
    assert_eq!(updater::running_patch()?.unwrap().number, number);
    let before = fixture.provider.key_reads.load(Ordering::SeqCst);
    fixture.learn_revocation()?;
    assert!(updater::next_boot_patch()?.is_none());
    assert_eq!(updater::running_patch()?.unwrap().number, number);
    assert!(Arc::ptr_eq(
        &native_boot::acquire_memory(prepared.id).unwrap(),
        &memory
    ));
    assert_eq!(fixture.provider.key_reads.load(Ordering::SeqCst), before);
    assert_eq!(memory.bytes(), bytes("content/native-artifact.bin"));
    assert_eq!(fixture.provider.key_creates.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
#[serial]
fn authority_change_inside_native_key_callback_freezes_base() -> Result<()> {
    let (fixture, selected) = Fixture::new(true)?;
    let path = fixture.install(&selected)?;
    fixture.cold_restart()?;
    let config = fixture.config.clone();
    *fixture.provider.during_read.lock().unwrap() = Some(Box::new(move || {
        learn_revocation(&config).unwrap();
    }));
    let reads = fixture.provider.key_reads.load(Ordering::SeqCst);
    let prepared = native_boot::prepare()?;
    assert!(prepared.patch.is_none());
    assert!(prepared.memory.is_none());
    assert_eq!(native_boot::prepare()?.id, prepared.id);
    assert_eq!(fixture.provider.key_reads.load(Ordering::SeqCst), reads + 1);
    assert_eq!(fs::read(path)?, bytes("content/native-delivery.bin"));
    Ok(())
}

#[test]
#[serial]
fn interpreter_v3_resolves_only_the_exact_prepared_ciphertext_and_current_interval() -> Result<()> {
    let (fixture, selected) = Fixture::new(false)?;
    let path = fixture.install(&selected)?;
    let encrypted = bytes("content/interpreter-artifact.json");
    assert_eq!(fs::read(path)?, encrypted);
    fixture.cold_restart()?;
    let prepared = native_boot::prepare()?;
    assert_eq!(prepared.patch, selected.patch_number());
    let context: Value =
        serde_json::from_str(&native_boot::selection_context_json(prepared.id)?.unwrap())?;
    assert_eq!(context["version"], 3);
    assert_eq!(
        context["statement"],
        selected.statement.as_ref().unwrap().payload
    );
    let hash: [u8; 32] = Sha256::digest(&encrypted).into();
    let key = context["statement"]["artifact_key_id"].as_str().unwrap();
    let before = fixture.provider.key_reads.load(Ordering::SeqCst);
    let before_operations = fixture.provider.operations.load(Ordering::SeqCst);
    assert_eq!(resolve(prepared.id, &hash, key), (false, [0; 32]));
    assert_eq!(
        fixture.provider.operations.load(Ordering::SeqCst),
        before_operations
    );
    assert!(native_boot::begin(prepared.id)?);
    assert_eq!(resolve(prepared.id + 1, &hash, key), (false, [0; 32]));
    assert_eq!(resolve(prepared.id, &[1; 32], key), (false, [0; 32]));
    assert_eq!(resolve(prepared.id, &hash, "wrong-key"), (false, [0; 32]));
    assert_eq!(fixture.provider.key_reads.load(Ordering::SeqCst), before);
    assert_eq!(
        fixture.provider.operations.load(Ordering::SeqCst),
        before_operations
    );
    let (available, actual) = resolve(prepared.id, &hash, key);
    assert!(available);
    assert_eq!(
        Some(actual),
        fixture
            .provider
            .cached
            .lock()
            .unwrap()
            .as_ref()
            .map(|c| c.1)
    );
    let mut identity = vec![b'S'];
    identity.extend(prepared.id.to_be_bytes());
    identity.extend(hash);
    assert!(native_boot::commit_patch_source(&identity)?);
    mock_instant::global::MockClock::set_system_time(Duration::from_secs(1893456600));
    assert_eq!(resolve(prepared.id, &hash, key), (false, [0; 32]));
    mock_instant::global::MockClock::set_system_time(Duration::from_secs(NOW));
    assert_eq!(resolve(prepared.id, &hash, key), (false, [0; 32]));
    assert_eq!(
        updater::running_patch()?.map(|p| p.number),
        selected.patch_number()
    );
    assert_eq!(
        fixture.provider.key_reads.load(Ordering::SeqCst),
        before + 1
    );
    assert_eq!(fixture.provider.key_creates.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
#[serial]
fn interpreter_stage_refuses_abort_expiry_and_cache_change_during_key_read() -> Result<()> {
    for invalidate in 0..3 {
        let (fixture, selected) = Fixture::new(false)?;
        fixture.install(&selected)?;
        fixture.cold_restart()?;
        let prepared = native_boot::prepare()?;
        let token = prepared.id;
        let number = prepared.patch.unwrap();
        let hash = Sha256::digest(bytes("content/interpreter-artifact.json")).into();
        let key = selected.statement.as_ref().unwrap().payload["artifact_key_id"]
            .as_str()
            .unwrap();
        assert!(native_boot::begin(token)?);
        let config = fixture.config.clone();
        *fixture.provider.during_read.lock().unwrap() = Some(Box::new(move || match invalidate {
            0 => assert!(native_boot::abort(token, 0).unwrap()),
            1 => mock_instant::global::MockClock::set_system_time(Duration::from_secs(1893456600)),
            _ => updater::load_state_unselected(&config)
                .unwrap()
                .lifecycle()
                .write_state(
                    number,
                    &PatchState::Installed {
                        size: 1,
                        signature: None,
                    },
                )
                .unwrap(),
        }));
        assert_eq!(resolve(token, &hash, key), (false, [0; 32]));
        let after = fixture.provider.operations.load(Ordering::SeqCst);
        assert_eq!(resolve(token, &hash, key), (false, [0; 32]));
        assert_eq!(fixture.provider.operations.load(Ordering::SeqCst), after);
    }
    Ok(())
}

#[test]
#[serial]
fn lower_patch_and_signed_base_keep_the_running_source_pinned() -> Result<()> {
    let (fixture, selected) = Fixture::new(true)?;
    let installed = Installed::new(&fixture.config)?;
    fixture.install(&selected)?;
    let prepared = native_boot::prepare()?;
    let lease = native_boot::acquire_memory(prepared.id).unwrap();
    assert!(native_boot::begin(prepared.id)?);
    let mut identity = vec![b'S'];
    identity.extend(prepared.id.to_be_bytes());
    assert!(native_boot::commit_patch_source(&identity)?);
    let package = installed.package;
    let storage = &installed.config.storage_dir;
    let scope = installed.scope;

    let lower = "greater-epoch-can-authorize-lower-content-number";
    let request = doc(&format!("requests/{lower}.json"));
    assert_eq!(
        package.accept(
            storage,
            scope,
            CLIENT,
            &request["request"],
            &doc("certificates/artifact-authorized-lower-number.json"),
            &doc(&format!("certificates/{lower}.json")),
            4096,
            || NOW,
        )?,
        "patch"
    );
    let status: Value = serde_json::from_str(&native_boot::selection_status_json()?.unwrap())?;
    assert_eq!(
        status["current"]["patch_number"],
        selected.patch_number().unwrap().to_string()
    );
    assert_eq!(status["accepted"]["patch_number"], "1");
    assert_eq!(status["accepted"]["epoch"], "2");
    assert_eq!(status["next_boot"]["reason"], "content_unavailable");
    assert_eq!(status["restart_required"], true);

    fixture.learn_revocation()?;
    let base = "higher-root-generation-recovers-from-maximum-epoch";
    let stale_request = doc(&format!("requests/{base}.json"));
    let prior_response = doc(&format!("certificates/{base}.json"));
    assert!(package
        .accept(
            storage,
            scope,
            CLIENT,
            &stale_request["request"],
            &Value::Null,
            &prior_response,
            4096,
            || NOW,
        )
        .is_err());
    // This installation accepted epoch 2, not the captured fixture's
    // maximum epoch. The check retries with the newly learned prior.
    let request = package.request(storage, scope, CLIENT, "stable", || NOW)?;
    let mut response = selection_v3::Signed::open("online-selection", &prior_response)?.payload;
    response["request"] = request.clone();
    let signed_base = sign_online_generation_three(&response)?;
    assert_eq!(
        package.accept(
            storage,
            scope,
            CLIENT,
            &request,
            &Value::Null,
            &signed_base,
            4096,
            || NOW,
        )?,
        "base"
    );
    let status: Value = serde_json::from_str(&native_boot::selection_status_json()?.unwrap())?;
    assert_eq!(status["current"]["generation"], "1");
    assert_eq!(status["accepted"]["generation"], "3");
    assert_eq!(status["accepted"]["epoch"], "1");
    assert_eq!(status["next_boot"]["reason"], "selected_base");
    assert!(updater::next_boot_patch()?.is_none());
    assert_eq!(
        updater::running_patch()?.map(|p| p.number),
        selected.patch_number()
    );
    mock_instant::global::MockClock::set_system_time(Duration::from_secs(1893456600));
    let operations = fixture.provider.operations.load(Ordering::SeqCst);
    let repeat = native_boot::prepare()?;
    assert_eq!(repeat.id, prepared.id);
    assert!(native_boot::begin(prepared.id)?);
    assert!(!native_boot::begin(prepared.id + 1)?);
    assert!(Arc::ptr_eq(
        &native_boot::acquire_memory(prepared.id).unwrap(),
        &lease
    ));
    assert_eq!(
        fixture.provider.operations.load(Ordering::SeqCst),
        operations
    );
    crate::admission::refuse("config_digest_mismatch");
    assert!(native_boot::begin(prepared.id).is_err());
    assert!(native_boot::acquire_memory(prepared.id).is_none());
    fixture.cold_restart()?;
    assert!(native_boot::prepare()?.patch.is_none());
    assert_eq!(
        fixture.provider.operations.load(Ordering::SeqCst),
        operations
    );
    Ok(())
}

#[test]
#[serial]
fn response_retires_old_cached_keys_before_reading_isolated_content() -> Result<()> {
    let trust = doc("trust/build-revoked.json");
    let delegation = doc("certificates/build-revoked.json");
    let head = format!(r#"{{"version":3,"trust":{trust},"delegation":{delegation}"#);
    let trust_with_duplicate = format!(r#"{{"schema":"duplicate",{}"#, &trust.to_string()[1..]);
    for (wire, learned) in [
        (
            format!(r#"{head},"statement":null,"selection":{{"payload":"a","payload":"b"}}}}"#),
            true,
        ),
        (
            format!(r#"{head},"statement":1.25,"selection":null}}"#),
            true,
        ),
        (
            format!(r#"{head},"statement":null,"selection":{{"payload":"\u0000"}}}}"#),
            true,
        ),
        (
            format!(r#"{head},"statement":null,"selection":[true,]}}"#),
            false,
        ),
        (
            format!(r#"{head},"tr\u0075st":{trust},"statement":null,"selection":null}}"#),
            false,
        ),
        (
            format!(
                r#"{{"version":3,"trust":{trust_with_duplicate},"delegation":{delegation},"statement":null,"selection":null}}"#
            ),
            false,
        ),
    ] {
        let (fixture, selected) = Fixture::new(true)?;
        let path = fixture.install(&selected)?;
        let before = fixture.provider.operations.load(Ordering::SeqCst);
        let installed = Installed::new(&fixture.config)?;
        let request = installed.package.request(
            &fixture.config.storage_dir,
            installed.scope,
            CLIENT,
            "stable",
            || NOW,
        )?;
        assert!(
            installed
                .package
                .accept_response(
                    &fixture.config.storage_dir,
                    installed.scope,
                    CLIENT,
                    &request,
                    wire.as_bytes(),
                    4096,
                    || NOW,
                )
                .is_err(),
            "{wire}"
        );
        fixture.cold_restart()?;
        assert!(path.is_file());
        let next = native_boot::prepare()?;
        if learned {
            assert!(next.patch.is_none());
            assert_eq!(fixture.provider.operations.load(Ordering::SeqCst), before);
            let status: Value =
                serde_json::from_str(&native_boot::selection_status_json()?.unwrap())?;
            assert_eq!(status["accepted"]["generation"], "3");
        } else {
            assert_eq!(next.patch, selected.patch_number());
            assert!(fixture.provider.operations.load(Ordering::SeqCst) > before);
        }
    }
    Ok(())
}

#[test]
#[serial]
fn staged_key_waiting_for_journal_lock_observes_expiry_before_provider_access() -> Result<()> {
    let (fixture, selected) = Fixture::new(false)?;
    fixture.install(&selected)?;
    fixture.cold_restart()?;
    let prepared = native_boot::prepare()?;
    assert!(native_boot::begin(prepared.id)?);
    let key = selected.statement.as_ref().unwrap().payload["artifact_key_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let digest = Sha256::digest(bytes("content/interpreter-artifact.json")).into();
    let package = fixture.config.selection_package.as_ref().unwrap();
    let authority_guard = package.lock_journal_for_test(&fixture.config.storage_dir)?;
    let operations = fixture.provider.operations.load(Ordering::SeqCst);
    let (about_to_lock, waiting) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        super::super::journal::BEFORE_LOCK.with(|hook| *hook.borrow_mut() = Some(about_to_lock));
        resolve(prepared.id, &digest, &key)
    });
    let reached_lock = waiting.recv_timeout(Duration::from_secs(10));
    mock_instant::global::MockClock::set_system_time(Duration::from_secs(1893456600));
    drop(authority_guard);
    let resolved = worker.join().unwrap();
    reached_lock?;
    assert_eq!(resolved, (false, [0; 32]));
    assert_eq!(
        fixture.provider.operations.load(Ordering::SeqCst),
        operations
    );
    mock_instant::global::MockClock::set_system_time(Duration::from_secs(NOW));
    fixture.cold_restart()?;
    assert!(native_boot::prepare()?.patch.is_none());
    assert_eq!(current(&fixture.config)?.1, 1893456600);
    Ok(())
}

#[test]
#[serial]
fn concurrent_install_preserves_boot_breadcrumb_for_same_patch() -> Result<()> {
    let (fixture, selected) = Fixture::new(true)?;
    let number = selected.patch_number().unwrap();
    let config = fixture.config.clone();
    let marker = selected.cache_marker()?;
    let boot_started_at = NOW + 5;
    BEFORE_INSTALL_PUBLICATION.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            // Model a separate process, which shares the journal and disk
            // state while holding its own process-local configuration lock.
            let package = config.selection_package.as_ref().unwrap();
            let _journal = package.lock_journal_for_test(&config.storage_dir)?;
            let mut state = updater::load_state_unselected(&config)?;
            assert_eq!(state.lifecycle().pointers().next_boot_patch, None);
            let dest = state.lifecycle().installed_artifact_path(number);
            fs::write(dest, bytes("content/native-delivery.bin"))?;
            state.lifecycle().write_state(number, &marker)?;
            state
                .lifecycle_mut()
                .select_authorized_target(Some(number))?;
            mock_instant::global::MockClock::set_system_time(Duration::from_secs(boot_started_at));
            state.record_boot_start_for_patch(number)
        }));
    });
    let publication = fixture.install(&selected);
    let unused_hook = BEFORE_INSTALL_PUBLICATION.with(|hook| hook.borrow_mut().take());
    publication?;
    assert!(unused_hook.is_none());
    let state = updater::load_state_unselected(&fixture.config)?;
    let pointers = state.lifecycle().pointers();
    assert_eq!(pointers.next_boot_patch, Some(number));
    assert_eq!(pointers.currently_booting_patch, Some(number));
    assert_eq!(pointers.boot_started_at, Some(boot_started_at));
    Ok(())
}

#[test]
#[serial]
fn expiry_at_final_key_release_or_after_boot_breadcrumb_refuses_the_effect() -> Result<()> {
    for native in [false, true] {
        let (fixture, selected) = Fixture::new(native)?;
        fixture.install(&selected)?;
        fixture.cold_restart()?;
        let prepared = native_boot::prepare()?;
        assert!(native_boot::begin(prepared.id)?);
        native_boot::BEFORE_V3_FINAL_USE.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(|| {
                mock_instant::global::MockClock::set_system_time(Duration::from_secs(1893456600));
            }));
        });
        if native {
            let mut identity = vec![b'S'];
            identity.extend(prepared.id.to_be_bytes());
            assert!(native_boot::commit_patch_source(&identity).is_err());
            assert!(!crate::admission::source_committed());
            assert!(updater::load_state_unselected(&fixture.config)?
                .currently_booting_patch()
                .is_none());
            assert!(updater::running_patch()?.is_none());
        } else {
            let digest = Sha256::digest(bytes("content/interpreter-artifact.json")).into();
            let key = selected.statement.as_ref().unwrap().payload["artifact_key_id"]
                .as_str()
                .unwrap();
            assert_eq!(resolve(prepared.id, &digest, key), (false, [0; 32]));
        }
        assert!(native_boot::BEFORE_V3_FINAL_USE.with(|hook| hook.borrow().is_none()));
        mock_instant::global::MockClock::set_system_time(Duration::from_secs(NOW));
        fixture.cold_restart()?;
        assert!(native_boot::prepare()?.patch.is_none());
        assert_eq!(current(&fixture.config)?.1, 1893456600);
    }
    Ok(())
}

#[test]
#[serial]
fn newer_authenticated_build_revocation_wins_with_missing_selection_and_content() -> Result<()> {
    let (fixture, selected) = Fixture::new(true)?;
    let path = fixture.install(&selected)?;
    let reads = fixture.provider.key_reads.load(Ordering::SeqCst);
    fs::remove_file(path)?;
    let installed = Installed::new(&fixture.config)?;
    let q = installed.package.request(
        &fixture.config.storage_dir,
        installed.scope,
        CLIENT,
        "stable",
        || NOW,
    )?;
    let result = installed.package.accept_response(
        &fixture.config.storage_dir,
        installed.scope,
        CLIENT,
        &q,
        &serde_json::to_vec(&json!({
            "version": 3,
            "trust": doc("trust/build-revoked.json"),
            "delegation": doc("certificates/build-revoked.json"),
        }))?,
        4096,
        || NOW,
    );
    assert!(result.is_err());
    fixture.cold_restart()?;
    let base = native_boot::prepare()?;
    assert!(base.patch.is_none());
    assert_eq!(fixture.provider.key_reads.load(Ordering::SeqCst), reads);
    let status: Value = serde_json::from_str(&native_boot::selection_status_json()?.unwrap())?;
    assert_eq!(status["accepted"]["generation"], "3");
    assert_eq!(status["accepted"]["epoch"], "0");
    Ok(())
}

#[test]
#[serial]
fn native_image_enforces_max_image_bytes_before_key_lookup_and_download_v3_caps_limit() -> Result<()> {
    let (mut fixture, selected) = Fixture::new(true)?;
    let path = fixture.install(&selected)?;
    let reads_before = fixture.provider.key_reads.load(Ordering::SeqCst);

    // Lowering the engine's ResolveNativePatchMaxBytes budget below the signed
    // artifact size must fail with ResourceLimit BEFORE reading ciphertext or
    // invoking the key provider.
    let signed_artifact_size =
        number(&selected.statement.as_ref().unwrap().payload["artifact"]["size"])?;
    fixture.config.native_options.max_image_bytes = signed_artifact_size - 1;
    let err = materialize_native(&fixture.config, &selected, &path)
        .err()
        .expect("oversized artifact must fail");
    assert!(err.is::<native_cache::ResourceLimit>(), "{err:#}");
    assert_eq!(
        fixture.provider.key_reads.load(Ordering::SeqCst),
        reads_before,
        "key provider must not be called when artifact exceeds max_image_bytes"
    );

    // download_v3 must enforce the hard 128 MiB (+ 16B tag) ceiling before calling hooks.
    let tmp_dl = fixture.config.download_dir.join("too-big");
    let dl_err = crate::network::download_v3(
        &fixture.config,
        &selected,
        &tmp_dl,
        crate::encrypted_patch::MAX_CIPHERTEXT_BYTES + 1,
    )
    .unwrap_err();
    assert_eq!(
        dl_err.downcast_ref::<UpdateError>(),
        Some(&UpdateError::BadServerResponse)
    );
    Ok(())
}
