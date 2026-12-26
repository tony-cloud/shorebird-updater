//! Engine-internal C API surface.
//!
//! These symbols are consumed by Shorebird's Flutter engine
//! (`flutter::shorebird::Updater` in `shell/common/shorebird/updater.cc`) and
//! by no other public consumer. Both sides ship together as part of the
//! engine, so this surface has no stability guarantee — change freely as the
//! engine integration evolves.
//!
//! cbindgen reads this file directly (see `build.rs`) and emits exactly the
//! `pub extern "C"` items found here plus the types they reference. Adding
//! a function to this file automatically adds it to the engine header — no
//! cbindgen-config update required. Conversely, anything declared in
//! `c_api::dart` cannot leak into this header.
//!
//! For the stable Dart surface consumed by `package:shorebird_code_push`,
//! see `c_api::dart`.
use std::os::raw::c_char;
use std::path::PathBuf;

use super::{allocate_c_string, free_c_string, log_on_error, to_rust};
use crate::updater;

/// Application-owned resolver for a 32-byte per-patch AES key. `key_id` and
/// validated UTF-8 `aad` are borrowed NUL-terminated strings. Write exactly
/// 32 bytes and set `written`, or return false. May run on an updater worker;
/// must be thread-safe and remain callable for the process lifetime. Never
/// return the server master secret or derive keys from public device IDs.
pub type PatchDecryptionKeyProvider = unsafe extern "C" fn(
    key_id: *const c_char,
    aad: *const c_char,
    key_out: *mut u8,
    capacity: usize,
    written: *mut usize,
) -> bool;

/// Selection-aware application resolver. All strings are borrowed for this
/// callback only; context is updater-verified JSON {version,selection,
/// selection_digest}. Write exactly 32 key bytes and set written, or return
/// false. The authenticated provisioning service must independently authorize
/// the installation/grant; this nonsecret context is not a credential.
pub type PatchDecryptionKeyProviderV2 = unsafe extern "C" fn(
    key_id: *const c_char,
    aad: *const c_char,
    verified_selection_context_json: *const c_char,
    key_out: *mut u8,
    capacity: usize,
    written: *mut usize,
) -> bool;

/// Process-lifetime installation key store. Callbacks may run on any updater
/// thread. All input and output buffers are borrowed for the call only.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ShorebirdInstallationKeyProviderV3 {
    pub abi_version: u32,
    pub struct_size: libc::size_t,
    pub user_data: *mut libc::c_void,
    pub public_point: Option<unsafe extern "C" fn(*mut libc::c_void, bool, *mut u8) -> bool>,
    pub sign_proof:
        Option<unsafe extern "C" fn(*mut libc::c_void, *const u8, libc::size_t, *mut u8) -> bool>,
    pub read_key: Option<unsafe extern "C" fn(*mut libc::c_void, *const c_char, *mut u8) -> bool>,
    pub write_key:
        Option<unsafe extern "C" fn(*mut libc::c_void, *const c_char, *const u8) -> bool>,
    pub delete_key: Option<unsafe extern "C" fn(*mut libc::c_void, *const c_char) -> bool>,
}

/// Copies the provider table. The callback functions and user_data must
/// remain available and thread-safe for the entire process lifetime.
///
/// # Safety
/// The pointer must be null or reference an aligned provider header and
/// readable storage of the specified size.
#[no_mangle]
pub unsafe extern "C" fn shorebird_set_installation_key_provider_v3(
    provider: *const ShorebirdInstallationKeyProviderV3,
) -> bool {
    if provider.is_null()
        || unsafe { (*provider).abi_version } != 3
        || unsafe { (*provider).struct_size }
            != std::mem::size_of::<ShorebirdInstallationKeyProviderV3>()
    {
        return false;
    }
    crate::installation_provider::register(unsafe { provider.read() })
}

/// Begin deliberate installation enrollment. Returns an owned public JSON
/// context freed by shorebird_free_string. This may perform network and disk
/// I/O and should be called on a worker thread after successful v3 admission.
#[no_mangle]
pub extern "C" fn shorebird_begin_installation_enrollment_v3() -> *mut c_char {
    log_on_error(
        || {
            let context = crate::selection_v3::provisioning::begin_enrollment()?;
            crate::admission::guarded(|| allocate_c_string(&context))?
        },
        "beginning installation enrollment",
        std::ptr::null_mut(),
    )
}

/// Complete installation enrollment with a receipt from the app's authenticated
/// backend. This may perform network and disk I/O on the caller's thread.
///
/// # Safety
/// The pointer must be null or reference length readable bytes for this call.
#[no_mangle]
pub unsafe extern "C" fn shorebird_complete_installation_enrollment_v3(
    binding_receipt_json: *const u8,
    length: usize,
) -> bool {
    if binding_receipt_json.is_null() || !(1..=8192).contains(&length) {
        return false;
    }
    let receipt = unsafe { std::slice::from_raw_parts(binding_receipt_json, length) };
    log_on_error(
        || {
            crate::selection_v3::provisioning::complete_enrollment(receipt)?;
            Ok(true)
        },
        "completing installation enrollment",
        false,
    )
}

/// Register before initialization, mutually exclusive with the v1 provider.
/// Used only for explicitly compiled native-aot protocol-2 releases. Callback
/// may run on an updater worker and must remain valid for the process lifetime.
/// No config, process-selection or authorization mutex spans the callback.
#[no_mangle]
pub extern "C" fn shorebird_set_patch_decryption_key_provider_v2(
    provider: Option<
        unsafe extern "C" fn(
            key_id: *const c_char,
            aad: *const c_char,
            verified_selection_context_json: *const c_char,
            key_out: *mut u8,
            capacity: usize,
            written: *mut usize,
        ) -> bool,
    >,
) -> bool {
    crate::encrypted_patch::set_provider_v2(provider)
}

/// Register before shorebird_init; returns false after initialization.
/// A non-null provider requires encrypted patch delivery and strict signed
/// response/boot policies. Null disables delivery encryption before init only.
/// Key provisioning is the application's authenticated service responsibility.
#[no_mangle]
pub extern "C" fn shorebird_set_patch_decryption_key_provider(
    provider: Option<
        unsafe extern "C" fn(
            key_id: *const c_char,
            aad: *const c_char,
            key_out: *mut u8,
            capacity: usize,
            written: *mut usize,
        ) -> bool,
    >,
) -> bool {
    crate::encrypted_patch::set_provider(provider)
}

/// Struct containing configuration parameters for the updater.
/// Passed to `shorebird_init`.
/// NOTE: If this struct is changed all language bindings must be updated.
#[repr(C)]
pub struct AppParameters {
    /// release_version, required.  Named version of the app, off of which
    /// updates are based.  Can be either a version number or a hash.
    pub release_version: *const libc::c_char,

    /// Array of paths to the original aot library, required.  For Flutter apps
    /// these are the paths to the bundled libapp.so.  May be used for
    /// compression downloaded artifacts.
    pub original_libapp_paths: *const *const libc::c_char,

    /// Length of the original_libapp_paths array.
    pub original_libapp_paths_size: libc::c_int,

    /// Path to app storage directory where the updater will store serialized
    /// state and other data that persists between releases.
    pub app_storage_dir: *const libc::c_char,

    /// Path to cache directory where the updater will store downloaded
    /// artifacts and data that can be deleted when a new release is detected.
    pub code_cache_dir: *const libc::c_char,
}

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct FileCallbacks {
    /// Opens the "file" (actually an in-memory buffer) and returns a handle.
    pub open: extern "C" fn() -> *mut libc::c_void,

    /// Reads count bytes from the file into buffer.  Returns the number of
    /// bytes read.
    pub read: extern "C" fn(file_handle: *mut libc::c_void, buffer: *mut u8, count: usize) -> usize,

    /// Moves the file pointer to the given offset relative from whence (one of
    /// libc::SEEK_SET, libc::SEEK_CUR, or libc::SEEK_END). Returns the new
    /// offset relative to the start of the file.
    pub seek: extern "C" fn(file_handle: *mut libc::c_void, offset: i64, whence: i32) -> i64,

    /// Closes and frees the file handle.
    pub close: extern "C" fn(file_handle: *mut libc::c_void),
}

fn to_rust_vector(
    c_array: *const *const libc::c_char,
    size: libc::c_int,
) -> anyhow::Result<Vec<String>> {
    anyhow::ensure!(
        (0..=1024).contains(&size) && (size == 0 || !c_array.is_null()),
        "Invalid original path list"
    );
    let mut result = Vec::new();
    for i in 0..size {
        let c_string = unsafe { *c_array.offset(i as isize) };
        result.push(to_rust(c_string)?);
    }
    Ok(result)
}

fn app_config_from_c(c_params: *const AppParameters) -> anyhow::Result<updater::AppConfig> {
    anyhow::ensure!(
        !c_params.is_null(),
        "Null parameters passed to app_config_from_c"
    );
    let c_params_ref = unsafe { &*c_params };

    Ok(updater::AppConfig {
        app_storage_dir: to_rust(c_params_ref.app_storage_dir)?,
        code_cache_dir: to_rust(c_params_ref.code_cache_dir)?,
        release_version: to_rust(c_params_ref.release_version)?,
        original_libapp_paths: to_rust_vector(
            c_params_ref.original_libapp_paths,
            c_params_ref.original_libapp_paths_size,
        )?,
    })
}

fn path_to_c_string(path: Option<PathBuf>) -> anyhow::Result<*mut c_char> {
    Ok(match path {
        Some(v) => allocate_c_string(v.to_str().unwrap())?,
        None => std::ptr::null_mut(),
    })
}

/// Free a string returned by the updater library.
///
/// # Safety
///
/// If this function is called with a non-null pointer, it must be a pointer
/// returned by the updater library.
#[no_mangle]
pub unsafe extern "C" fn shorebird_free_string(c_string: *const c_char) {
    unsafe { free_c_string(c_string) }
}

/// Configures the updater. First parameter is a struct containing
/// configuration from the running app. Second parameter is a YAML string
/// containing configuration compiled into the app. Returns true on success
/// and false on failure. If false is returned, the updater library will not
/// be usable.
#[no_mangle]
pub extern "C" fn shorebird_init(
    c_params: *const AppParameters,
    c_file_callbacks: FileCallbacks,
    c_yaml: *const libc::c_char,
) -> bool {
    initialize_call(c_yaml, 1, None, |yaml, installed| {
        crate::native_boot::initialize_admitted(
            app_config_from_c(c_params)?,
            c_file_callbacks,
            yaml,
            installed,
            crate::native_boot::NativeOptions::default(),
            1,
            None,
            None,
            false,
            None,
        )
    })
}

/// The security profile compiled into this updater ("legacy", "hardened" or
/// "hardened-diversified"), as a static NUL-terminated string the caller must
/// not free. The engine
/// compares it with its own compiled `shorebird_security_profile` GN arg and
/// refuses to initialize on a mismatch (a stale or wrong updater library).
#[no_mangle]
pub extern "C" fn shorebird_compiled_security_profile() -> *const c_char {
    security_profile_cstr(crate::security::compiled_profile_name()).as_ptr()
}

fn security_profile_cstr(name: &str) -> &'static std::ffi::CStr {
    match name {
        "hardened" => c"hardened",
        "hardened-diversified" => c"hardened-diversified",
        _ => c"legacy",
    }
}

/// The startup integrity gate's result in this process, as a static
/// NUL-terminated string the caller must not free: `not_checked` (legacy
/// builds, or before initialization), `ok`, or a stable failure code such as
/// `config_digest_mismatch` or `module_mismatch` (hardening P3,
/// `IntegrityFailure::code`). The engine logs it when initialization fails.
#[no_mangle]
pub extern "C" fn shorebird_integrity_status() -> *const c_char {
    integrity_status_cstr(crate::admission::status()).as_ptr()
}

pub(super) fn integrity_status_cstr(code: &str) -> &'static std::ffi::CStr {
    match code {
        "ok" => c"ok",
        "manifest_missing" => c"manifest_missing",
        "manifest_malformed" => c"manifest_malformed",
        "manifest_untrusted_signer" => c"manifest_untrusted_signer",
        "manifest_bad_signature" => c"manifest_bad_signature",
        "manifest_policy_mismatch" => c"manifest_policy_mismatch",
        "config_digest_mismatch" => c"config_digest_mismatch",
        "module_unbound" => c"module_unbound",
        "module_unmeasurable" => c"module_unmeasurable",
        "module_mismatch" => c"module_mismatch",
        "package_identity_unavailable" => c"package_identity_unavailable",
        "package_identity_mismatch" => c"package_identity_mismatch",
        "package_identity_unsupported" => c"package_identity_unsupported",
        "manifest_signer_revoked" => c"manifest_signer_revoked",
        "manifest_signer_role" => c"manifest_signer_role",
        "trust_root_missing" => c"trust_root_missing",
        "trust_malformed" => c"trust_malformed",
        "trust_unverified" => c"trust_unverified",
        "trust_development" => c"trust_development",
        "trust_rollback" => c"trust_rollback",
        "deployment_trust_missing" => c"deployment_trust_missing",
        "deployment_trust_invalid" => c"deployment_trust_invalid",
        "deployment_enrollment_missing" => c"deployment_enrollment_missing",
        "deployment_enrollment_invalid" => c"deployment_enrollment_invalid",
        "profile_mismatch" => c"profile_mismatch",
        "policy_refused" => c"policy_refused",
        "invalid_yaml" => c"invalid_yaml",
        "configuration_refused" => c"configuration_refused",
        "incompatible_init" => c"incompatible_init",
        "not_checked" => c"not_checked",
        _ => c"internal_error",
    }
}

/// Returns if the app should run the updater automatically on launch.
#[no_mangle]
pub extern "C" fn shorebird_should_auto_update() -> bool {
    if crate::admission::grant().is_err() {
        return false;
    }
    log_on_error(
        updater::should_auto_update,
        "fetching update behavior",
        false,
    )
}

/// Performs integrity checks on the next boot patch. If the patch fails
/// these checks, the patch will be deleted and the next boot patch will be
/// set to the last successfully booted patch or the base release if there is
/// no last successfully booted patch.
#[no_mangle]
pub extern "C" fn shorebird_validate_next_boot_patch() {
    log_on_error(
        updater::validate_next_boot_patch,
        "validating next_boot_patch",
        (),
    );
}

/// The path to the patch that will boot on the next run of the app, or NULL
/// if there is no next patch. The caller must free the returned string with
/// `shorebird_free_string`.
#[no_mangle]
pub extern "C" fn shorebird_next_boot_patch_path() -> *mut c_char {
    log_on_error(
        || {
            if crate::config::with_config(|c| {
                Ok(c.selection_scope.is_some() || crate::native_boot::needs_immutable_native(c))
            })? {
                return Ok(std::ptr::null_mut());
            }
            let maybe_path = updater::with_state(|state| {
                Ok(state
                    .next_boot_patch()
                    .filter(|patch| {
                        matches!(
                            state.lifecycle().read_state(patch.number),
                            Some(crate::cache::lifecycle::PatchState::Installed { .. })
                        )
                    })
                    .map(|p| p.path))
            })?;
            crate::admission::guarded(|| path_to_c_string(maybe_path))?
        },
        "fetching next_boot_patch_path",
        std::ptr::null_mut(),
    )
}

/// Start a thread to download an update if one is available.
#[no_mangle]
pub extern "C" fn shorebird_start_update_thread() {
    // The thread runs detached; nothing waits for it.
    if crate::admission::grant().is_ok() {
        drop(updater::start_update_thread());
    }
}

/// Tell the updater that we're launching from what it told us was the
/// next patch to boot from. This will copy the next boot patch to be the
/// `current_boot` patch.
///
/// It is required to call this function before calling
/// `shorebird_report_launch_success` or `shorebird_report_launch_failure`.
#[no_mangle]
pub extern "C" fn shorebird_report_launch_start() {
    log_on_error(updater::report_launch_start, "reporting launch start", ());
}

/// Report that the app failed to launch. This will cause the updater to
/// attempt to roll back to the previous version if this version has not been
/// launched successfully before.
#[no_mangle]
pub extern "C" fn shorebird_report_launch_failure() {
    log_on_error(
        updater::report_launch_failure,
        "reporting launch failure",
        (),
    );
}

/// Retain a key-refused interpreter patch for the next process and run BASE
/// now. Only key-resolution/authentication refusal qualifies; corrupt payloads
/// and execution failures must use shorebird_report_launch_failure instead.
/// False means bookkeeping failed: do not report patch success or start updates.
///
/// # Safety
/// expected_patch_path must point to a valid NUL-terminated UTF-8 string for
/// the duration of this call, or be null (which is rejected).
#[no_mangle]
pub unsafe extern "C" fn shorebird_report_launch_deferred(
    expected_patch_path: *const c_char,
) -> bool {
    log_on_error(
        || {
            let path = to_rust(expected_patch_path)?;
            updater::report_launch_deferred(std::path::Path::new(&path))?;
            Ok(true)
        },
        "deferring interpreter launch",
        false,
    )
}

/// Report that the app launched successfully. The Shell constructor calls
/// this once per process when the VM has finished booting; it pairs with
/// `shorebird_report_launch_start` to mark a patch as having booted cleanly.
#[no_mangle]
pub extern "C" fn shorebird_report_launch_success() {
    log_on_error(
        updater::report_launch_success,
        "reporting launch success",
        (),
    );
}

/// Loader capability; this is independent of application key authorization.
#[repr(u32)]
#[allow(non_camel_case_types)]
pub enum ShorebirdNativeSourceCapability {
    SHOREBIRD_NATIVE_SOURCE_LEGACY = 0,
    SHOREBIRD_NATIVE_SOURCE_SEALED_FD_V1 = 1,
    SHOREBIRD_NATIVE_SOURCE_VERIFIED_MEMORY_V1 = 2,
}

/// Additive engine options. Active encrypted mode requires a release-owned,
/// nonzero expanded-image budget. Unsupported capabilities fail explicitly.
#[repr(C)]
pub struct ShorebirdEngineOptions {
    pub struct_size: libc::size_t,
    pub native_source_capability: u32,
    pub max_native_image_bytes: u64,
}

unsafe fn bounded_c_bytes<'a>(ptr: *const c_char, limit: usize) -> Option<&'a [u8]> {
    if ptr.is_null() {
        return None;
    }
    for length in 0..=limit {
        if unsafe { *ptr.add(length) } == 0 {
            return Some(unsafe { std::slice::from_raw_parts(ptr.cast(), length) });
        }
    }
    None
}

// The public C initializers accept NUL-terminated strings. Copy at most the
// raw-gate limit and never consult options, scope or previous identity first.
fn initialize_call(
    compiled_yaml: *const c_char,
    protocol: u32,
    resource: crate::admission::MacResourceInput,
    run: impl FnOnce(String, crate::admission::InstalledYaml) -> anyhow::Result<()>,
) -> bool {
    let result = (|| {
        let bytes = if compiled_yaml.is_null() {
            Vec::new()
        } else {
            unsafe { bounded_c_bytes(compiled_yaml, crate::admission::MAX_YAML_BYTES) }
                .unwrap_or(&[0])
                .to_vec()
        };
        let installed = crate::admission::admit_with_resource(&bytes, None, resource)?;
        installed.require_protocol(protocol)?;
        let yaml = String::from_utf8(bytes)?;
        run(yaml, installed)
    })();
    let code = match result {
        Ok(()) => {
            if crate::security::compiled().is_hardened() {
                "ok"
            } else {
                "not_checked"
            }
        }
        Err(ref error)
            if matches!(
                error.downcast_ref::<crate::InitError>(),
                Some(crate::InitError::Incompatible)
            ) =>
        {
            "incompatible_init"
        }
        Err(_) => "configuration_refused",
    };
    let recorded = crate::admission::record(code);
    if result.is_err() || recorded != code {
        shorebird_error!("Updater initialization refused ({})", recorded);
        return false;
    }
    true
}

unsafe fn native_options(
    options: *const ShorebirdEngineOptions,
) -> anyhow::Result<crate::native_boot::NativeOptions> {
    anyhow::ensure!(!options.is_null(), "Missing engine options");
    anyhow::ensure!(
        unsafe { (*options).struct_size } >= std::mem::size_of::<ShorebirdEngineOptions>(),
        "Truncated engine options"
    );
    let options = unsafe { &*options };
    Ok(crate::native_boot::NativeOptions {
        capability: options.native_source_capability,
        max_image_bytes: options.max_native_image_bytes,
    })
}

/// Initialize atomically with source capability and cache migration. Identical
/// successful repeated initialization preserves the immutable process selection.
///
/// # Safety
/// Input pointers must reference readable C structs/strings for the call.
#[no_mangle]
pub unsafe extern "C" fn shorebird_init_with_options(
    parameters: *const AppParameters,
    base_callbacks: FileCallbacks,
    compiled_yaml: *const c_char,
    options: *const ShorebirdEngineOptions,
) -> bool {
    initialize_call(compiled_yaml, 1, None, |yaml, installed| {
        crate::native_boot::initialize_admitted(
            app_config_from_c(parameters)?,
            base_callbacks,
            yaml,
            installed,
            unsafe { native_options(options)? },
            1,
            None,
            None,
            true,
            None,
        )
    })
}

/// Opt into protocol 2 using a strict JSON ReleaseScope compiled into the host.
/// The scope includes app_id, release_version, platform, arch,
/// base_artifact_hash, required nullable host_abi_hash, and runtime_profile.
/// release_baseline_callbacks opens the bundled original BYTECODE baseline,
/// independently of native base_callbacks. It is measured before publication
/// and retained for interpreter diff reconstruction. Both callback sets must
/// remain valid for the process lifetime; every open returns a fresh stream.
/// Requires strict artifact verification, required response signatures and a
/// pinned public key in compiled_yaml. Native AOT v2 instead measures the
/// original native AOT stream through the platform APK/snapshot base resolver;
/// it ignores release_baseline_callbacks and requires a preregistered v2 key
/// provider plus supported sealed FD or Windows verified-memory capability.
/// Existing init APIs stay v1.
///
/// # Safety
/// Pointers must reference readable C structs and NUL-terminated UTF-8 strings.
#[no_mangle]
pub unsafe extern "C" fn shorebird_init_selection_v2(
    parameters: *const AppParameters,
    base_callbacks: FileCallbacks,
    compiled_yaml: *const c_char,
    options: *const ShorebirdEngineOptions,
    compiled_release_scope_json: *const c_char,
    release_baseline_callbacks: FileCallbacks,
) -> bool {
    unsafe {
        initialize_checked(
            parameters,
            base_callbacks,
            compiled_yaml,
            options,
            2,
            compiled_release_scope_json,
            release_baseline_callbacks,
            None,
            None,
        )
    }
}

/// Selects the protocol-3 route using the admitted package and original baseline.
///
/// # Safety
/// Arguments have the same lifetime and buffer contracts as shorebird_init_selection_v2.
#[no_mangle]
pub unsafe extern "C" fn shorebird_init_selection_v3(
    parameters: *const AppParameters,
    base_callbacks: FileCallbacks,
    compiled_yaml: *const c_char,
    options: *const ShorebirdEngineOptions,
    compiled_release_scope_json: *const c_char,
    release_baseline_callbacks: FileCallbacks,
) -> bool {
    unsafe {
        initialize_checked(
            parameters,
            base_callbacks,
            compiled_yaml,
            options,
            3,
            compiled_release_scope_json,
            release_baseline_callbacks,
            None,
            None,
        )
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) unsafe fn initialize_checked(
    parameters: *const AppParameters,
    base_callbacks: FileCallbacks,
    compiled_yaml: *const c_char,
    options: *const ShorebirdEngineOptions,
    protocol: u32,
    compiled_release_scope_json: *const c_char,
    release_baseline_callbacks: FileCallbacks,
    host_probe: Option<&dyn Fn() -> Option<[u8; 32]>>,
    resource: crate::admission::MacResourceInput,
) -> bool {
    initialize_call(compiled_yaml, protocol, resource, |yaml, installed| {
        let options = unsafe { native_options(options)? };
        let scope = if protocol >= 2 {
            let scope_bytes = unsafe {
                bounded_c_bytes(compiled_release_scope_json, crate::selection_v2::MAX_JSON)
            };
            #[cfg(target_os = "macos")]
            if let Some(locator) = &installed.mac_resource {
                let exact = crate::package_identity::verify_macos_scope_resource(
                    &crate::security::compiled(),
                    locator,
                    scope_bytes,
                )
                .map_err(|failure| crate::admission::refuse(failure.code()))?;
                anyhow::ensure!(
                    exact,
                    "Supplied scope does not match packaged release scope"
                );
            }
            let scope_bytes =
                scope_bytes.ok_or_else(|| anyhow::anyhow!("Missing or oversized release scope"))?;
            let scope = crate::selection_v2::ReleaseScope::from_json_for_protocol(
                scope_bytes,
                protocol as u8,
            )?;
            #[cfg(target_os = "linux")]
            if installed.parsed.deployment_trust.as_deref() == Some("linux-protected-deployment") {
                crate::integrity::check_linux_scope(&crate::security::compiled(), scope_bytes)?;
            }
            Some(scope)
        } else {
            None
        };
        let app = app_config_from_c(parameters)?;
        if let Some(package) = &installed.package {
            anyhow::ensure!(
                protocol == 3 && package.release["release_version"] == app.release_version,
                "Installed release does not match the signed build ID"
            );
            package.check_scope(
                scope
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("Missing v3 release scope"))?,
                &installed.parsed,
                options.max_image_bytes,
            )?;
        }
        crate::native_boot::initialize_admitted(
            app,
            base_callbacks,
            yaml,
            installed,
            options,
            protocol as u8,
            scope,
            (protocol >= 2).then_some(release_baseline_callbacks),
            true,
            host_probe,
        )
    })
}

/// Copy verified selection context for the prepared source token. NULL for
/// BASE/v1 or error. The engine must validate interpreter envelope flavor,
/// license, key ID, expiry and original-baseline/runtime constraints against
/// this context before executing it or releasing a key. Free with
/// shorebird_free_string. Never obtain licensing context from caller strings.
#[no_mangle]
pub extern "C" fn shorebird_boot_selection_context_json(token: u64) -> *mut c_char {
    log_on_error(
        || match crate::native_boot::selection_context_json(token)? {
            Some(json) => crate::admission::guarded(|| allocate_c_string(&json))?,
            None => Ok(std::ptr::null_mut()),
        },
        "copying verified boot selection context",
        std::ptr::null_mut(),
    )
}

#[repr(u32)]
#[allow(non_camel_case_types)]
pub enum ShorebirdBootSourceKind {
    SHOREBIRD_BOOT_BASE = 0,
    SHOREBIRD_BOOT_PATH = 1,
    SHOREBIRD_BOOT_FD = 2,
    SHOREBIRD_BOOT_MEMORY = 3,
}

/// Caller owns fd/path until release or explicit detach (fd = -1/path = NULL).
/// Set struct_size before prepare. Every successful result has a nonzero token.
#[repr(C)]
pub struct ShorebirdBootSource {
    pub struct_size: libc::size_t,
    pub kind: u32,
    pub selection_id: u64,
    pub patch_number: u64,
    pub image_size: u64,
    pub fd: i32,
    pub path: *mut c_char,
}
impl ShorebirdBootSource {
    fn empty() -> Self {
        Self {
            struct_size: std::mem::size_of::<Self>(),
            kind: 0,
            selection_id: 0,
            patch_number: 0,
            image_size: 0,
            fd: -1,
            path: std::ptr::null_mut(),
        }
    }
}

/// Prepare exactly one immutable process source. Key/source unavailability
/// selects BASE and retains the authenticated candidate for a fresh process.
/// Do not pass an already-owned output without releasing it first.
///
/// # Safety
/// `out` must be null or reference writable storage of its advertised size.
#[no_mangle]
pub unsafe extern "C" fn shorebird_prepare_boot_source(out: *mut ShorebirdBootSource) -> bool {
    log_on_error(
        || {
            anyhow::ensure!(!out.is_null(), "Missing source output");
            anyhow::ensure!(
                unsafe { (*out).struct_size } >= std::mem::size_of::<ShorebirdBootSource>(),
                "Truncated source output"
            );
            unsafe {
                out.write(ShorebirdBootSource::empty());
            }
            let source = crate::native_boot::prepare()?;
            crate::admission::guarded(|| {
                let path = source
                    .path
                    .map(|path| {
                        path.into_os_string()
                            .into_string()
                            .map_err(|_| anyhow::anyhow!("Native source path is not UTF-8"))
                    })
                    .transpose()?;
                let path = path
                    .map(|path| allocate_c_string(&path))
                    .transpose()?
                    .unwrap_or(std::ptr::null_mut());
                #[cfg(unix)]
                let fd = {
                    use std::os::fd::IntoRawFd;
                    source.file.map(|file| file.into_raw_fd()).unwrap_or(-1)
                };
                #[cfg(not(unix))]
                let fd = {
                    anyhow::ensure!(source.file.is_none(), "Native FD export unsupported");
                    -1
                };
                unsafe {
                    out.write(ShorebirdBootSource {
                        struct_size: std::mem::size_of::<ShorebirdBootSource>(),
                        kind: if source.memory.is_some() {
                            3
                        } else if fd >= 0 {
                            2
                        } else if !path.is_null() {
                            1
                        } else {
                            0
                        },
                        selection_id: source.id,
                        patch_number: source.patch.unwrap_or(0) as u64,
                        image_size: source.size,
                        fd,
                        path,
                    });
                }
                Ok(true)
            })?
        },
        "preparing native boot source",
        false,
    )
}

/// Release still-owned fields. Does not undo the process selection or report
/// any boot outcome. A detached FD must be set to -1 before calling this.
///
/// # Safety
/// `source` must be null or a valid output whose still-owned fields came from
/// prepare and have not already been freed/closed outside this ownership rule.
#[no_mangle]
pub unsafe extern "C" fn shorebird_release_boot_source(source: *mut ShorebirdBootSource) {
    if source.is_null() {
        return;
    }
    if unsafe { (*source).struct_size } < std::mem::size_of::<ShorebirdBootSource>() {
        return;
    }
    let source = unsafe { &mut *source };
    #[cfg(unix)]
    if source.fd >= 0 {
        unsafe {
            libc::close(source.fd);
        }
    }
    unsafe {
        free_c_string(source.path);
    }
    *source = ShorebirdBootSource::empty();
}

/// Owned lease of immutable anonymous bytes. Set struct_size before acquire.
/// Never copy an owned lease or dereference private_owner. Bytes remain valid
/// until release, including after selection abort; acquisition does not begin boot.
#[repr(C)]
pub struct ShorebirdBootMemory {
    pub struct_size: libc::size_t,
    pub data: *const u8,
    pub length: u64,
    pub private_owner: *mut libc::c_void,
}
impl ShorebirdBootMemory {
    fn empty() -> Self {
        Self {
            struct_size: std::mem::size_of::<Self>(),
            data: std::ptr::null(),
            length: 0,
            private_owner: std::ptr::null_mut(),
        }
    }
}

/// Acquire an existing memory selection without reconstructing or copying it.
/// Stale and non-memory tokens fail with an empty output. Release any existing
/// lease before reusing its output storage.
///
/// # Safety
/// `out` must be null or reference writable storage of its advertised size.
#[no_mangle]
pub unsafe extern "C" fn shorebird_acquire_boot_source_memory(
    selection_id: u64,
    out: *mut ShorebirdBootMemory,
) -> bool {
    log_on_error(
        || {
            anyhow::ensure!(!out.is_null(), "Missing memory output");
            anyhow::ensure!(
                unsafe { (*out).struct_size } >= std::mem::size_of::<ShorebirdBootMemory>(),
                "Truncated memory output"
            );
            unsafe { out.write(ShorebirdBootMemory::empty()) };
            let Some(memory) = crate::native_boot::acquire_memory(selection_id) else {
                return Ok(false);
            };
            crate::admission::guarded(|| {
                let lease = ShorebirdBootMemory {
                    struct_size: std::mem::size_of::<ShorebirdBootMemory>(),
                    data: memory.bytes().as_ptr(),
                    length: memory.bytes().len() as u64,
                    private_owner: std::sync::Arc::into_raw(memory).cast_mut().cast(),
                };
                unsafe { out.write(lease) };
                true
            })
        },
        "acquiring native boot memory",
        false,
    )
}

/// Release a lease; an already emptied result is harmless. Does not change
/// selection or boot state.
///
/// # Safety
/// `memory` must be null or a valid output whose owner came from acquire and
/// has not been copied, freed or otherwise changed outside this ownership rule.
#[no_mangle]
pub unsafe extern "C" fn shorebird_release_boot_source_memory(memory: *mut ShorebirdBootMemory) {
    if memory.is_null() {
        return;
    }
    if unsafe { (*memory).struct_size } < std::mem::size_of::<ShorebirdBootMemory>() {
        return;
    }
    let memory = unsafe { &mut *memory };
    if !memory.private_owner.is_null() {
        unsafe {
            drop(std::sync::Arc::from_raw(
                memory
                    .private_owner
                    .cast::<crate::native_cache::VerifiedMemory>(),
            ));
        }
    }
    *memory = ShorebirdBootMemory::empty();
}

/// Record a breadcrumb immediately before a loader can execute instructions.
/// A stale token returns false and must never be loaded.
#[no_mangle]
pub extern "C" fn shorebird_begin_boot_source(selection_id: u64) -> bool {
    log_on_error(
        || crate::native_boot::begin(selection_id),
        "beginning native boot source",
        false,
    )
}

#[repr(u32)]
#[allow(non_camel_case_types)]
pub enum ShorebirdBootSourceFailure {
    SHOREBIRD_BOOT_SOURCE_RETRYABLE = 0,
    SHOREBIRD_BOOT_SOURCE_INVALID_IMAGE = 1,
}

/// Refuse a selected source and freeze BASE. Only concrete invalid-image
/// evidence justifies INVALID_IMAGE; ambiguous platform loader errors retry.
#[no_mangle]
pub extern "C" fn shorebird_abort_boot_source(selection_id: u64, failure: u32) -> bool {
    log_on_error(
        || crate::native_boot::abort(selection_id, failure),
        "aborting native boot source",
        false,
    )
}

#[cfg(test)]
mod native_source_tests {
    use super::*;
    use serial_test::serial;

    #[test]
    #[serial]
    fn rejects_truncated_options_and_output_without_touching_adjacent_memory() {
        crate::testing_reset_config();
        let size_only = std::mem::size_of::<usize>();
        assert!(!unsafe {
            shorebird_init_with_options(
                std::ptr::null(),
                FileCallbacks::new(),
                std::ptr::null(),
                (&size_only as *const usize).cast(),
            )
        });
        assert!(!unsafe {
            shorebird_prepare_boot_source((&size_only as *const usize).cast_mut().cast())
        });
        assert!(!unsafe {
            shorebird_acquire_boot_source_memory(1, (&size_only as *const usize).cast_mut().cast())
        });
        unsafe {
            shorebird_release_boot_source_memory((&size_only as *const usize).cast_mut().cast());
            shorebird_release_boot_source((&size_only as *const usize).cast_mut().cast());
        }
        assert_eq!(size_only, std::mem::size_of::<usize>());
        assert!(crate::config::with_config(|_| Ok(())).is_err());
        crate::testing_reset_config();
    }

    #[test]
    #[serial]
    fn failed_prepare_resets_valid_outputs_and_release_is_idempotent() {
        crate::testing_reset_config();
        let mut output = ShorebirdBootSource::empty();
        output.kind = 999;
        output.selection_id = 42;
        output.image_size = 30;
        assert!(!unsafe { shorebird_prepare_boot_source(&mut output) });
        assert_eq!(output.kind, 0);
        assert_eq!(output.selection_id, 0);
        assert_eq!(output.fd, -1);
        assert!(output.path.is_null());
        unsafe {
            shorebird_release_boot_source(&mut output);
            shorebird_release_boot_source(&mut output);
        }
        crate::testing_reset_config();
    }

    #[test]
    #[serial]
    fn missing_memory_selection_empties_output_and_null_release_is_harmless() {
        crate::testing_reset_config();
        let mut output = ShorebirdBootMemory::empty();
        output.length = 99;
        output.data = std::ptr::dangling();
        assert!(!unsafe { shorebird_acquire_boot_source_memory(42, &mut output) });
        assert!(output.data.is_null());
        assert!(output.private_owner.is_null());
        assert_eq!(output.length, 0);
        assert!(!unsafe { shorebird_acquire_boot_source_memory(42, std::ptr::null_mut()) });
        unsafe {
            shorebird_release_boot_source_memory(&mut output);
            shorebird_release_boot_source_memory(&mut output);
            shorebird_release_boot_source_memory(std::ptr::null_mut());
        }
        crate::testing_reset_config();
    }

    #[test]
    #[serial]
    fn repeated_base_prepare_reuses_identity_and_release_does_not_begin_boot() {
        crate::testing_reset_config();
        let directory = tempfile::tempdir().unwrap();
        crate::native_boot::initialize(
            crate::AppConfig {
                app_storage_dir: directory.path().to_str().unwrap().to_owned(),
                code_cache_dir: directory.path().to_str().unwrap().to_owned(),
                release_version: "test".to_owned(),
                original_libapp_paths: vec![directory
                    .path()
                    .join("lib/arch/libapp.so")
                    .to_str()
                    .unwrap()
                    .to_owned()],
            },
            FileCallbacks::new(),
            "app_id: test".to_owned(),
            crate::native_boot::NativeOptions::default(),
        )
        .unwrap();
        let mut first = ShorebirdBootSource::empty();
        let mut second = ShorebirdBootSource::empty();
        assert!(unsafe { shorebird_prepare_boot_source(&mut first) });
        assert!(unsafe { shorebird_prepare_boot_source(&mut second) });
        assert_ne!(first.selection_id, 0);
        assert_eq!(first.selection_id, second.selection_id);
        assert_eq!(first.kind, 0);
        assert_eq!(first.patch_number, 0);
        assert_eq!(first.fd, -1);
        unsafe {
            shorebird_release_boot_source(&mut first);
            shorebird_release_boot_source(&mut second);
        }
        assert!(crate::with_state(|s| Ok(s.currently_booting_patch().is_none())).unwrap());
        crate::testing_reset_config();
    }

    #[test]
    fn compiled_security_profile_names_each_contract_profile() {
        for name in ["legacy", "hardened", "hardened-diversified"] {
            assert_eq!(super::security_profile_cstr(name).to_str().unwrap(), name);
        }
        let compiled =
            unsafe { std::ffi::CStr::from_ptr(super::shorebird_compiled_security_profile()) };
        assert_eq!(
            compiled.to_str().unwrap(),
            crate::security::compiled_profile_name()
        );
    }

    #[test]
    fn integrity_status_exposes_every_typed_code() {
        use crate::integrity::IntegrityFailure as F;
        let failures = [
            F::ManifestMissing,
            F::ManifestMalformed(String::new()),
            F::UntrustedSigner,
            F::SignerRevoked,
            F::SignerRole,
            F::TrustRootMissing,
            F::TrustMalformed(String::new()),
            F::TrustUnverified("x"),
            F::TrustRollback,
            F::TrustDevelopment,
            F::DeploymentTrustMissing,
            F::DeploymentTrustInvalid,
            F::DeploymentEnrollmentMissing,
            F::DeploymentEnrollmentInvalid,
            F::BadSignature,
            F::PolicyMismatch("x"),
            F::ConfigDigestMismatch,
            F::ModuleUnbound,
            F::ModuleUnmeasurable(String::new()),
            F::ModuleMismatch,
            F::PackageIdentityUnavailable(String::new()),
            F::PackageIdentityMismatch,
            F::PackageIdentityUnsupported,
        ];
        for failure in failures {
            assert_eq!(
                super::integrity_status_cstr(failure.code())
                    .to_str()
                    .unwrap(),
                failure.code()
            );
        }
        assert_eq!(super::integrity_status_cstr("ok").to_str().unwrap(), "ok");
        assert_eq!(
            super::integrity_status_cstr("anything else")
                .to_str()
                .unwrap(),
            "internal_error"
        );
        assert!(!super::shorebird_integrity_status().is_null());
    }
}
