//! Private bridge linked into the engine. No symbol in this module is a Dart export.
use super::engine::{integrity_status_cstr, AppParameters, FileCallbacks, ShorebirdEngineOptions};
use crate::admission;
use std::ffi::{c_char, CStr};
#[cfg(target_os = "linux")]
use std::path::PathBuf;

/// Inspect accepted provider registration without invoking the host.
#[no_mangle]
pub extern "C" fn shorebird_has_installation_key_provider_v3() -> bool {
    crate::installation_provider::registered()
}

/// Resolve an interpreter key for the exact mapped artifact of a prepared token.
///
/// # Safety
/// Non-null inputs must point to the indicated readable bytes. A non-null
/// output with capacity 32 must point to a separate writable 32-byte buffer.
#[no_mangle]
pub unsafe extern "C" fn shorebird_resolve_interpreter_key_v3(
    selection_id: u64,
    artifact_sha256: *const u8,
    digest_length: usize,
    key_id: *const u8,
    key_id_length: usize,
    out: *mut u8,
    capacity: usize,
) -> bool {
    if out.is_null() || capacity != 32 {
        return false;
    }
    let out: &mut [u8; 32] = unsafe { &mut *out.cast() };
    crate::encrypted_patch::wipe(out);
    if selection_id == 0
        || artifact_sha256.is_null()
        || digest_length != 32
        || key_id.is_null()
        || !(1..=128).contains(&key_id_length)
    {
        return false;
    }
    let digest: &[u8; 32] = unsafe { &*artifact_sha256.cast() };
    let id = unsafe { std::slice::from_raw_parts(key_id, key_id_length) };
    let Ok(id) = std::str::from_utf8(id) else {
        return false;
    };
    super::log_on_error(
        || {
            crate::native_boot::resolve_interpreter_key_v3(selection_id, digest, id, out)?;
            Ok(true)
        },
        "resolving authorized interpreter key",
        false,
    )
}

#[repr(C)]
pub struct ShorebirdPathBytes {
    pub bytes: *const u8,
    pub length: usize,
}

#[repr(C)]
pub struct ShorebirdMacOSResourceLocator {
    pub owner_bundle: ShorebirdPathBytes,
    pub selected_executable: ShorebirdPathBytes,
    pub yaml_path: ShorebirdPathBytes,
}

unsafe fn copy_mac_locator(
    locator: *const ShorebirdMacOSResourceLocator,
) -> admission::MacResourceInput {
    let locator = unsafe { locator.as_ref() }?;
    let path = |element: &ShorebirdPathBytes| -> Result<std::path::PathBuf, crate::integrity::IntegrityFailure> {
        let path = if (1..=4096).contains(&element.length) && !element.bytes.is_null() {
            let bytes = unsafe { std::slice::from_raw_parts(element.bytes, element.length) };
            std::str::from_utf8(bytes).ok().filter(|s| !s.contains('\0')).map(std::path::PathBuf::from).filter(|p| p.is_absolute())
        } else { None };
        path.ok_or_else(|| crate::integrity::IntegrityFailure::PackageIdentityUnavailable("Malformed native resource locator".to_owned()))
    };
    Some((|| {
        Ok(admission::MacPolicyResource {
            owner_bundle: path(&locator.owner_bundle)?,
            selected_executable: path(&locator.selected_executable)?,
            yaml_path: path(&locator.yaml_path)?,
        })
    })())
}

#[repr(C)]
pub enum ShorebirdAdmissionResult {
    ShorebirdAdmissionAdmitted,
    ShorebirdAdmissionIntegrityRefused,
    ShorebirdAdmissionConfigurationRefused,
    ShorebirdAdmissionIncompatible,
}

pub(crate) fn result() -> ShorebirdAdmissionResult {
    use ShorebirdAdmissionResult::*;
    match admission::last_status() {
        "ok" | "not_checked" => ShorebirdAdmissionAdmitted,
        "configuration_refused" => ShorebirdAdmissionConfigurationRefused,
        "incompatible_init" => ShorebirdAdmissionIncompatible,
        _ => ShorebirdAdmissionIntegrityRefused,
    }
}

#[no_mangle]
pub extern "C" fn shorebird_last_admission_result() -> ShorebirdAdmissionResult {
    result()
}

#[no_mangle]
pub extern "C" fn shorebird_last_admission_status() -> *const c_char {
    integrity_status_cstr(admission::last_status()).as_ptr()
}

#[no_mangle]
pub unsafe extern "C" fn shorebird_admit_installed_yaml(
    bytes: *const u8,
    length: usize,
    engine_profile: *const c_char,
    locator: *const ShorebirdMacOSResourceLocator,
) -> ShorebirdAdmissionResult {
    let profile = if engine_profile.is_null() {
        None
    } else {
        unsafe { CStr::from_ptr(engine_profile) }.to_str().ok()
    };
    if let Some(profile) = profile {
        let yaml = if length > admission::MAX_YAML_BYTES || (length != 0 && bytes.is_null()) {
            &[0u8][..]
        } else if length == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(bytes, length) }
        };
        let _ = admission::admit_with_resource(yaml, Some(profile), unsafe {
            copy_mac_locator(locator)
        });
    } else {
        admission::refuse("profile_mismatch");
    }
    result()
}

#[no_mangle]
pub extern "C" fn shorebird_dynamic_operation_allowed() -> bool {
    admission::dynamic_grant()
}

/// Allows staging a packaged baseline during initialization. It grants no patch or key operation.
#[no_mangle]
pub extern "C" fn shorebird_admission_open() -> bool {
    admission::grant().is_ok()
}

#[no_mangle]
pub extern "C" fn shorebird_record_configuration_refusal() {
    admission::record("configuration_refused");
}

#[no_mangle]
pub unsafe extern "C" fn shorebird_commit_load_source(
    bundled_base: bool,
    identity: *const u8,
    length: usize,
    independently_proven_base: bool,
) -> bool {
    if identity.is_null() || !(2..=4096).contains(&length) {
        return false;
    }
    admission::commit_source(
        bundled_base,
        unsafe { std::slice::from_raw_parts(identity, length) },
        independently_proven_base,
    )
}

unsafe fn staged_legacy_patch(
    identity: *const u8,
    length: usize,
    action: crate::native_boot::PatchSourceAction,
) -> bool {
    if identity.is_null() || length != 33 {
        return false;
    }
    let bytes = unsafe { std::slice::from_raw_parts(identity, length) };
    bytes[0] == b'P'
        && crate::native_boot::authenticated_patch_source(bytes, action).unwrap_or(false)
}

/// Revalidate the engine's immutable interpreter payload before opening its key.
#[no_mangle]
pub unsafe extern "C" fn shorebird_validate_patch_source(
    identity: *const u8,
    length: usize,
) -> bool {
    unsafe {
        staged_legacy_patch(
            identity,
            length,
            crate::native_boot::PatchSourceAction::Validate,
        )
    }
}

/// Retire a staged v1 payload rejected by the interpreter before commitment.
#[no_mangle]
pub unsafe extern "C" fn shorebird_reject_staged_patch(identity: *const u8, length: usize) -> bool {
    unsafe {
        staged_legacy_patch(
            identity,
            length,
            crate::native_boot::PatchSourceAction::Reject,
        )
    }
}

#[no_mangle]
pub unsafe extern "C" fn shorebird_bind_bundled_base(identity: *const u8, length: usize) -> bool {
    if identity.is_null() || !(2..=4096).contains(&length) {
        return false;
    }
    admission::bind_base(unsafe { std::slice::from_raw_parts(identity, length) })
}

#[no_mangle]
pub unsafe extern "C" fn shorebird_bind_android_signers(digests: *const u8, count: usize) -> bool {
    #[cfg(target_os = "android")]
    {
        let signers =
            if count > crate::integrity::MAX_ANDROID_SIGNERS || digests.is_null() || count == 0 {
                &[]
            } else {
                unsafe { std::slice::from_raw_parts(digests.cast::<[u8; 32]>(), count) }
            };
        admission::bind_observation(
            || crate::integrity::bind_android_signers(signers),
            "package_identity_unavailable",
        )
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (count, digests);
        false
    }
}

#[no_mangle]
pub unsafe extern "C" fn shorebird_bind_linux_install_paths(
    packaged_yaml: *const c_char,
    original_aot: *const c_char,
    scope: *const c_char,
    interpreter_base: *const c_char,
) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStrExt;
        let paths = [packaged_yaml, original_aot, scope, interpreter_base].map(|p| {
            (!p.is_null()).then(|| {
                PathBuf::from(std::ffi::OsStr::from_bytes(
                    unsafe { CStr::from_ptr(p) }.to_bytes(),
                ))
            })
        });
        admission::bind_observation(
            || crate::integrity::bind_linux_install_paths(paths),
            "deployment_enrollment_invalid",
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (packaged_yaml, original_aot, scope, interpreter_base);
        false
    }
}

#[no_mangle]
pub extern "C" fn shorebird_open_linux_bundled_base() -> i32 {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::IntoRawFd;
        crate::integrity::open_linux_original_aot().map_or(-1, |file| file.into_raw_fd())
    }
    #[cfg(not(target_os = "linux"))]
    {
        -1
    }
}

/// Return a new reader on the exact protected original held by this configuration.
#[no_mangle]
pub extern "C" fn shorebird_open_admitted_linux_base() -> i32 {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::IntoRawFd;
        crate::config::with_config(|c| {
            let Some(file) = &c.protected_original else {
                return Ok(-1);
            };
            let reader = crate::integrity::reopen_linux_file(file)?;
            admission::guarded(|| reader.into_raw_fd())
        })
        .unwrap_or(-1)
    }
    #[cfg(not(target_os = "linux"))]
    {
        -1
    }
}

/// Initializes a signed packaged application host with an attempt-local readiness probe.
/// A ready probe writes the host/baseline fingerprint and returns 1. Ordinary
/// unavailability returns 0. A package identity mismatch returns -1 and an
/// unavailable signing authority returns -2. Both integrity failures latch.
#[no_mangle]
pub unsafe extern "C" fn shorebird_init_with_host(
    parameters: *const AppParameters,
    base_callbacks: FileCallbacks,
    compiled_yaml: *const c_char,
    options: *const ShorebirdEngineOptions,
    scope: *const c_char,
    release_baseline_callbacks: FileCallbacks,
    establish: Option<unsafe extern "C" fn(*mut libc::c_void, *mut u8) -> i32>,
    context: *mut libc::c_void,
    locator: *const ShorebirdMacOSResourceLocator,
) -> bool {
    unsafe {
        initialize_host(
            parameters,
            base_callbacks,
            compiled_yaml,
            options,
            scope,
            release_baseline_callbacks,
            establish,
            context,
            locator,
            if scope.is_null() { 1 } else { 2 },
        )
    }
}

/// Uses the protocol-3 signed package and the attempt-local host probe.
#[no_mangle]
pub unsafe extern "C" fn shorebird_init_selection_v3_with_host(
    parameters: *const AppParameters,
    base_callbacks: FileCallbacks,
    compiled_yaml: *const c_char,
    options: *const ShorebirdEngineOptions,
    scope: *const c_char,
    release_baseline_callbacks: FileCallbacks,
    establish: Option<unsafe extern "C" fn(*mut libc::c_void, *mut u8) -> i32>,
    context: *mut libc::c_void,
    locator: *const ShorebirdMacOSResourceLocator,
) -> bool {
    unsafe {
        initialize_host(
            parameters,
            base_callbacks,
            compiled_yaml,
            options,
            scope,
            release_baseline_callbacks,
            establish,
            context,
            locator,
            3,
        )
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn initialize_host(
    parameters: *const AppParameters,
    base_callbacks: FileCallbacks,
    compiled_yaml: *const c_char,
    options: *const ShorebirdEngineOptions,
    scope: *const c_char,
    release_baseline_callbacks: FileCallbacks,
    establish: Option<unsafe extern "C" fn(*mut libc::c_void, *mut u8) -> i32>,
    context: *mut libc::c_void,
    locator: *const ShorebirdMacOSResourceLocator,
    protocol: u32,
) -> bool {
    let probe = || {
        let mut identity = [0u8; 32];
        match unsafe { establish?(context, identity.as_mut_ptr()) } {
            1 => Some(identity),
            0 => None,
            code => {
                admission::refuse(if code == -1 {
                    "package_identity_mismatch"
                } else {
                    "package_identity_unavailable"
                });
                None
            }
        }
    };
    unsafe {
        super::engine::initialize_checked(
            parameters,
            base_callbacks,
            compiled_yaml,
            options,
            protocol,
            scope,
            release_baseline_callbacks,
            Some(&probe),
            copy_mac_locator(locator),
        )
    }
}
