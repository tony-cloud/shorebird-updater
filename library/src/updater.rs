// This file's job is to be the Rust API for the updater.

use std::fmt::{Debug, Display, Formatter};
use std::fs::{self};
use std::io::{Cursor, Read, Seek};
use std::path::Path;
use std::sync::Mutex;
// PathBuf is only used by `libapp_path_from_settings`, which is itself
// gated to non-android, non-test builds.
#[cfg(not(any(target_os = "android", test)))]
use std::path::PathBuf;

use crate::file_errors::{FileOperation, IoResultExt};
use anyhow::{Context, Result};
use dyn_clone::DynClone;

use crate::cache::lifecycle::{self, BadReason, DownloadAction, SkipReason};
use crate::cache::{PatchInfo, UpdaterState};
use crate::config::{with_config, UpdateConfig};
use crate::events::{EventType, PatchEvent};
use crate::network::{download_to_path, patches_check_url, NetworkHooks, PatchCheckRequest};
use crate::updater_lock::{with_updater_thread_lock, UpdaterLockState};

// Expose testing_reset_config for in-crate unit tests (under #[cfg(test)])
// and for the `library_test_hooks` sibling crate (under feature = "test-hooks").
#[cfg(any(test, feature = "test-hooks"))]
pub use crate::config::testing_reset_config;
#[cfg(test)]
pub use crate::network::{DownloadToPathFn, Patch, PatchCheckRequestFn};

#[derive(Debug, PartialEq)]
pub enum UpdateStatus {
    NoUpdate,
    UpdateInstalled,
    UpdateHadError,
    UpdateIsBadPatch,
    // Another update was already in progress when this call was made. The
    // already-running update will continue; the caller did not start a new
    // one. This is a benign outcome, not an error.
    UpdateInProgress,
}

impl Display for UpdateStatus {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            UpdateStatus::NoUpdate => write!(f, "No update"),
            UpdateStatus::UpdateInstalled => write!(f, "Update installed"),
            UpdateStatus::UpdateHadError => write!(f, "Update had error"),
            UpdateStatus::UpdateIsBadPatch => write!(
                f,
                "Update available but previously failed to install. Not installing."
            ),
            UpdateStatus::UpdateInProgress => write!(f, "Update already in progress"),
        }
    }
}

/// Whether a patch is OK to install, and if not, why.
pub enum ShouldInstallPatchCheckResult {
    PatchOkToInstall,
    PatchKnownBad,
    PatchAlreadyInstalled,
}

/// Returned when a call to `init` is not successful. These indicate that the specific call to
/// `init` was not successful, but the library may still be in a valid state (e.g., if
/// `AlreadyInitialized` is returned, the library is still initialized). Callers can safely ignore
/// these errors if they are not interested in the specific reason why `init` failed.
#[derive(Debug, PartialEq)]
pub enum InitError {
    InvalidArgument(String, String),
    AlreadyInitialized,
    Incompatible,
    FailedToCleanUpFailedPatch,
    /// The bundled configuration does not satisfy the compiled security
    /// policy. The updater stays unusable; the app runs its bundled base.
    SecurityPolicy(String),
    /// The hardened startup integrity gate refused this installation
    /// (repacked, replaced engine/updater, or tampered configuration). The
    /// value is the stable `IntegrityFailure::code()`. No key is requested,
    /// no patch is activated and no data is deleted; the bundled base runs.
    Integrity(&'static str),
}

impl std::error::Error for InitError {}

impl Display for InitError {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        match self {
            InitError::InvalidArgument(name, value) => {
                write!(f, "Invalid Argument: {name} -> {value}")
            }
            InitError::Incompatible => write!(f, "Incompatible repeated updater initialization"),
            InitError::AlreadyInitialized => write!(f, "Shorebird has already been initialized."),
            InitError::FailedToCleanUpFailedPatch => {
                write!(f, "Failed to clean up after a failed patch.")
            }
            InitError::SecurityPolicy(reason) => {
                write!(f, "Security policy refused this configuration: {reason}")
            }
            InitError::Integrity(code) => {
                write!(f, "Integrity check refused this installation: {code}")
            }
        }
    }
}

/// Returned when a function that is part of the update lifecycle fails.
#[derive(Debug, PartialEq)]
pub enum UpdateError {
    InvalidState(String),
    BadServerResponse,
    FailedToSaveState,
    ConfigNotInitialized,
    UpdateAlreadyInProgress,
    /// A patch was downloaded but could not be turned into a usable artifact:
    /// its bytes failed to decompress, or the installed result did not match
    /// the expected hash. Distinct from a transient download failure — this is
    /// deterministic for the given patch on this device.
    CorruptPatch,
    /// The offered patch's signature was missing or did not verify against
    /// the app's configured `patch_public_key`.
    InvalidSignature,
}

impl std::error::Error for UpdateError {}

impl Display for UpdateError {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        match self {
            UpdateError::InvalidState(msg) => write!(f, "Invalid State: {msg}"),
            UpdateError::FailedToSaveState => write!(f, "Failed to save state"),
            UpdateError::BadServerResponse => write!(f, "Bad server response"),
            UpdateError::ConfigNotInitialized => write!(f, "Config not initialized"),
            UpdateError::UpdateAlreadyInProgress => {
                write!(f, "Update already in progress")
            }
            UpdateError::CorruptPatch => write!(f, "Downloaded patch was invalid"),
            UpdateError::InvalidSignature => write!(f, "Patch signature could not be verified"),
        }
    }
}

/// A coarse, stable classification of an update failure.
///
/// This is internal enabling work for the categorized-failure surface planned
/// in the `shorebird_code_push` v3 PRD (Change #7: a sealed
/// `Failed{category, code, retryable}` with telemetry-stable `code` strings).
/// It is deliberately kept *off* the C ABI for now: the FFI already flattens
/// every failure to `SHOREBIRD_UPDATE_ERROR`, and v3 will expose categories via
/// a new structured-result symbol rather than by overloading the existing one
/// (which the PRD rules out as a transitional shape). Today this is consumed
/// only to enrich the server-bound failure diagnostic event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureCategory {
    /// Never reached the server (offline, DNS, connection, transport IO).
    Network,
    /// The server was reached but responded with an error, or the response was
    /// unusable.
    Server,
    /// The device is out of storage.
    OutOfSpace,
    /// The updater lacks a filesystem permission it needs.
    PermissionDenied,
    /// A filesystem error that is neither out-of-space nor permission-related.
    Filesystem,
    /// A downloaded patch failed to decompress or did not match its hash.
    CorruptPatch,
    /// The offered patch's signature was missing or did not verify.
    InvalidSignature,
    /// Not yet classified.
    Unknown,
}

impl FailureCategory {
    /// A short, stable identifier safe to use as a telemetry key. These strings
    /// are a contract with our dashboards — treat them as append-only.
    pub fn code(self) -> &'static str {
        match self {
            FailureCategory::Network => "network",
            FailureCategory::Server => "server",
            FailureCategory::OutOfSpace => "out_of_space",
            FailureCategory::PermissionDenied => "permission_denied",
            FailureCategory::Filesystem => "filesystem",
            FailureCategory::CorruptPatch => "corrupt_patch",
            FailureCategory::InvalidSignature => "invalid_signature",
            FailureCategory::Unknown => "unknown",
        }
    }

    /// Whether retrying the update later is likely to succeed without any user
    /// or developer intervention. Transient (network/server) failures are
    /// retryable and auto-retried on the next launch; local-state failures are
    /// not. This is the signal behind v3's customer-facing `retryable` axis.
    pub fn retryable(self) -> bool {
        match self {
            FailureCategory::Network | FailureCategory::Server => true,
            FailureCategory::OutOfSpace
            | FailureCategory::PermissionDenied
            | FailureCategory::Filesystem
            | FailureCategory::CorruptPatch
            | FailureCategory::InvalidSignature => false,
            // Be conservative: an unclassified failure might be transient. A
            // genuinely permanent one will simply fail again and re-report.
            FailureCategory::Unknown => true,
        }
    }
}

/// Classifies an update failure by walking the `anyhow` error chain for the
/// typed errors our origins attach. A failed request is always `Network` or
/// `Server`. Otherwise unambiguous OS error kinds win regardless of which
/// layer raised them, so e.g. a disk-full while inflating a patch is reported
/// as `OutOfSpace` rather than `CorruptPatch`.
pub fn classify_failure(err: &anyhow::Error) -> FailureCategory {
    // A failed request is a network failure, even when its cause is an OS
    // error such as PermissionDenied (Android without the INTERNET
    // permission), which step 1 would otherwise claim.
    if let Some(net) = err.downcast_ref::<crate::network::NetworkError>() {
        return match net {
            crate::network::NetworkError::Server { .. } => FailureCategory::Server,
            crate::network::NetworkError::Transport => FailureCategory::Network,
        };
    }
    // 1. Unambiguous OS error kinds, wherever in the chain they occurred.
    if let Some(io) = err.downcast_ref::<std::io::Error>() {
        match io.kind() {
            std::io::ErrorKind::StorageFull => return FailureCategory::OutOfSpace,
            std::io::ErrorKind::PermissionDenied => return FailureCategory::PermissionDenied,
            _ => {}
        }
    }
    // 2. Our own typed errors.
    if let Some(update_err) = err.downcast_ref::<UpdateError>() {
        return match update_err {
            UpdateError::BadServerResponse => FailureCategory::Server,
            UpdateError::CorruptPatch => FailureCategory::CorruptPatch,
            UpdateError::InvalidSignature => FailureCategory::InvalidSignature,
            _ => FailureCategory::Unknown,
        };
    }
    // 3. Any remaining IO error is a generic filesystem problem.
    if err.downcast_ref::<std::io::Error>().is_some() {
        return FailureCategory::Filesystem;
    }
    FailureCategory::Unknown
}

// `AppConfig` is the rust API.
// However rusty api would probably used `&str` instead of `String`,
// but making `&str` from `CStr*` is a bit of a pain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppConfig {
    pub app_storage_dir: String,
    pub code_cache_dir: String,
    pub release_version: String,
    pub original_libapp_paths: Vec<String>,
}

pub trait ReadSeek: Read + Seek {}

/// Provides an interface to get an opaque ReadSeek object for a given path.
/// This is used to provide a way to read the patch base file on iOS and macOS.
pub trait ExternalFileProvider: Debug + Send + DynClone {
    fn open(&self) -> anyhow::Result<Box<dyn ReadSeek>>;
}

// This is required for ExternalFileProvider to be used as a field in the Clone-able
// UpdateConfig struct.
dyn_clone::clone_trait_object!(ExternalFileProvider);

// On Android we don't use a direct path to libapp.so, but rather a data dir
// and a hard-coded name for the libapp file which we look up in the
// split APKs in that datadir. On other platforms we just use a path.
#[cfg(not(any(target_os = "android", test)))]
pub(crate) fn libapp_path_from_settings(
    original_libapp_paths: &[String],
) -> Result<PathBuf, InitError> {
    let first = original_libapp_paths
        .first()
        .ok_or(InitError::InvalidArgument(
            "original_libapp_paths".to_string(),
            "empty".to_string(),
        ));
    first.map(PathBuf::from)
}

/// All runtime state access shares this policy, including native-source APIs.
/// Call with the config lock held so a deferral cannot race a destructive reset.
pub(crate) fn load_state(config: &UpdateConfig) -> anyhow::Result<UpdaterState> {
    let mut state = load_state_unselected(config)?;
    match config.selection_protocol {
        2 => crate::selection_v2::recover_target(config, &mut state)?,
        3 => crate::selection_v3::runtime::recover_target(config, &mut state)?,
        _ => (),
    }
    Ok(state)
}

pub(crate) fn load_state_unselected(config: &UpdateConfig) -> anyhow::Result<UpdaterState> {
    let mut state = if crate::config::launch_deferred() {
        UpdaterState::load_existing(
            &config.storage_dir,
            &config.download_dir,
            &config.release_version,
            config.patch_public_key.as_deref(),
            config.patch_verification,
        )?
    } else {
        UpdaterState::load_or_new_on_error(
            &config.storage_dir,
            &config.download_dir,
            &config.release_version,
            config.patch_public_key.as_deref(),
            config.patch_verification,
        )
    };
    match config.selection_protocol {
        2 => state.lifecycle_mut().enable_explicit_selection(),
        3 => crate::selection_v3::runtime::setup_state(config, &mut state)?,
        _ => (),
    }
    Ok(state)
}

pub fn with_state<F, R>(f: F) -> anyhow::Result<R>
where
    F: FnOnce(&UpdaterState) -> anyhow::Result<R>,
{
    with_config(|config| {
        let state = load_state(config)?;
        f(&state)
    })
}

pub fn with_mut_state<F, R>(f: F) -> anyhow::Result<R>
where
    F: FnOnce(&mut UpdaterState) -> anyhow::Result<R>,
{
    with_config(|config| {
        crate::config::ensure_launch_deferral_resolved()?;
        let mut state = load_state(config)?;
        f(&mut state)
    })
}

/// Initialize the updater library.
/// Takes a `AppConfig` struct and a yaml string.
/// The yaml string is the contents of the `shorebird.yaml` file.
/// The `AppConfig` struct is information about the running app and where
/// the updater should keep its cache.
pub fn init(
    app_config: AppConfig,
    file_provider: Box<dyn ExternalFileProvider>,
    yaml: &str,
) -> Result<(), InitError> {
    #[cfg(any(target_os = "android", test))]
    use crate::android::libapp_path_from_settings;

    let result = (|| {
        let installed = crate::admission::admit(yaml.as_bytes(), None).map_err(|error| {
            if error.is::<InitError>() {
                error
                    .downcast::<InitError>()
                    .expect("Checked initialization failure")
            } else if crate::security::compiled().is_hardened() {
                InitError::Integrity(crate::admission::last_status())
            } else if let Some(policy) = error.downcast_ref::<crate::security::SecurityError>() {
                InitError::SecurityPolicy(policy.to_string())
            } else {
                InitError::InvalidArgument("yaml".into(), error.to_string())
            }
        })?;
        installed.require_route(false).map_err(|_| {
            InitError::InvalidArgument(
                "selection_protocol".into(),
                "Checked v2 initialization required".into(),
            )
        })?;
        let libapp_path = libapp_path_from_settings(&app_config.original_libapp_paths)?;
        crate::config::set_config_with_binding(
            app_config,
            file_provider,
            libapp_path,
            &installed,
            NetworkHooks::default(),
            crate::native_boot::NativeOptions::default(),
            true,
            1,
            None,
            None,
            None,
            None,
        )
        .map_err(|error| {
            error
                .downcast::<InitError>()
                .unwrap_or(InitError::FailedToCleanUpFailedPatch)
        })
    })();
    let requested = match &result {
        Ok(()) if crate::security::compiled().is_hardened() => "ok",
        Ok(()) => "not_checked",
        Err(InitError::Integrity(code)) => code,
        Err(InitError::Incompatible | InitError::AlreadyInitialized) => "incompatible_init",
        Err(_) => "configuration_refused",
    };
    let actual = crate::admission::record(requested);
    if actual != requested {
        return Err(InitError::Integrity(actual));
    }
    result
}

/// If, at initialization time, we detect that we were in the process of booting a patch, report a
/// failure to boot for that patch and queue an event to report the failure.
pub fn handle_prior_boot_failure_if_necessary() -> Result<(), InitError> {
    with_config(handle_prior_boot_failure_for_config).map_err(|e| {
        shorebird_error!("Failed to clean up after a failed patch: {:?}", e);
        InitError::FailedToCleanUpFailedPatch
    })
}

pub(crate) fn handle_prior_boot_failure_for_config(config: &UpdateConfig) -> anyhow::Result<()> {
    if crate::config::launch_deferred() {
        return Ok(());
    }
    let mut state = if config.selection_protocol == 3 {
        load_state_unselected(config)?
    } else {
        load_state(config)?
    };
    if let Some(patch) = state.currently_booting_patch() {
        let boot_time_info = state
            .boot_started_at()
            .map(|ts| format!(",boot_started_at={ts}"))
            .unwrap_or_default();

        let file_info = match std::fs::metadata(&patch.path) {
            Ok(meta) => format!("file_ok=true,file_size={}", meta.len()),
            Err(_) => "file_ok=false,file_missing".to_string(),
        };

        let now = crate::time::unix_timestamp();
        let message = format!(
                "crash_recovery: patch {} failed to boot (detected_at={now}{boot_time_info},{file_info})",
                patch.number
            );

        state.record_boot_failure_for_patch(patch.number)?;
        state.queue_event(PatchEvent::new(
            config,
            EventType::PatchInstallFailure,
            patch.number,
            state.client_id(),
            Some(&message),
        ))?;
    }

    Ok(())
}

/// Whether the auto-update flag is set to true in the config.
pub fn should_auto_update() -> anyhow::Result<bool> {
    with_config(|config| {
        Ok(config.auto_update && crate::config::ensure_launch_deferral_resolved().is_ok())
    })
}

/// Read the existing nonsecret installation routing identifier without creating
/// or resetting state. It is not a credential or proof of entitlement.
pub fn installation_id() -> anyhow::Result<String> {
    with_config(|config| UpdaterState::read_client_id(&config.storage_dir, &config.release_version))
}

/// Overrides the generated per-install device/client id used for patch checks
/// and server-side device targeting. The value is persisted in updater state
/// and survives release-version cache resets.
pub fn set_client_id_override(client_id: &str) -> anyhow::Result<()> {
    with_config(|config| {
        anyhow::ensure!(
            config.selection_scope.is_none(),
            "V2 installation identity is immutable"
        );
        Ok(())
    })?;
    with_mut_state(|state| state.set_client_id_override(client_id))
}

/// Synchronously checks for an update on the first non-null channel of:
///   1. `c_channel`
///   2. The channel specified in shorebird.yaml
///   3. The default "stable" channel
///
/// Returns true if an update is available for download. Will return false if the update is already
/// downloaded and ready to install.
pub fn check_for_downloadable_update(channel: Option<&str>) -> anyhow::Result<bool> {
    let selection_config = with_config(|c| Ok(c.selection_scope.as_ref().map(|_| c.clone())))?;
    if let Some(mut config) = selection_config {
        if let Some(channel) = channel {
            config.channel = channel.to_owned();
        }
        return crate::updater_lock::with_updater_thread_lock(|_| {
            match config.selection_protocol {
                2 => crate::selection_v2::check(&config),
                3 => crate::selection_v3::runtime::check(&config),
                _ => anyhow::bail!("Invalid installed selection protocol"),
            }
        });
    }
    let (client_id, current_patch_number) = with_state(|state| {
        crate::config::ensure_launch_deferral_resolved()?;
        Ok((
            state.client_id().to_string(),
            state.running_patch().map(|p| p.number),
        ))
    })?;

    let (request, url, request_fn, response_config) = with_config(|config| {
        let mut config = config.clone();

        if let Some(channel) = channel {
            config.channel = channel.to_string()
        }

        Ok((
            PatchCheckRequest::new(&config, &client_id, current_patch_number),
            patches_check_url(&config.base_url),
            config.network_hooks.patch_check_request_fn,
            config.clone(),
        ))
    })?;

    crate::admission::grant()?;
    let response = request_fn(&url, request.clone())?;
    crate::admission::grant()?;
    crate::response_auth::verify_response(&request, &response, &response_config)?;
    shorebird_debug!("Patch check response: {:?}", response);

    if let Some(rolled_back_patches) = response.rolled_back_patch_numbers {
        roll_back_patches_if_needed(rolled_back_patches)?;
    }

    if let Some(patch) = response.patch {
        let action = with_state(|state| {
            Ok(state.lifecycle().decide_start(
                patch.number,
                &patch.download_identity(),
                &patch.hash,
                patch.hash_signature.as_deref(),
            ))
        })?;
        Ok(matches!(
            action,
            DownloadAction::Fresh | DownloadAction::Resume { .. } | DownloadAction::Complete
        ))
    } else {
        Ok(false)
    }
}

/// If the installed artifact is an iOS linked AOT patch (`vmcode`), checks its
/// header against the installed release (see `vmcode.rs`). Other artifacts pass.
fn verify_linked_aot_patch(config: &UpdateConfig, installed_path: &Path) -> anyhow::Result<()> {
    if !crate::vmcode::is_vmcode(installed_path)? {
        return Ok(());
    }
    let mut base = patch_base(config)?;
    crate::vmcode::verify_against_base(installed_path, &mut *base)
        .context(UpdateError::CorruptPatch)
        .context("Update rejected: the linked patch does not match the installed release.")
}

fn check_hash(path: &Path, expected_string: &str) -> anyhow::Result<()> {
    // Validate the expected string is a hex-encoded hash.
    hex::decode(expected_string).context("Invalid hash string from server.")?;
    let hash = crate::cache::hash_file(path)
        .with_context(|| format!("Failed to hash file: {:?}", path))?;
    let hash_matches = hash == expected_string;
    // This is a common error for developers.  We could avoid it entirely
    // by sending the hash of `libapp.so` to the server and having the
    // server only send updates when the hash matches.
    // A hash mismatch usually means the same version number was reused with a
    // different app binary.
    if !hash_matches {
        // Tag as `CorruptPatch` (via context) so the failure classifier can
        // categorize it; the detailed, developer-facing message is preserved.
        return Err(UpdateError::CorruptPatch).context(format!(
            "Update rejected: hash mismatch. Update was downloaded but \
            contents did not match the expected hash. This is most often \
            caused by using the same version number with a different app \
            binary. Path: {path:?}, expected: {expected_string}, got: {hash}"
        ));
    }
    shorebird_debug!("Hash match: {:?}", path);
    Ok(())
}

impl ReadSeek for Cursor<Vec<u8>> {}
impl ReadSeek for fs::File {}

// FIXME: these patch_base functions should move to platform-specific modules where they can all be tested.
#[cfg(any(target_os = "android", test))]
pub(crate) fn patch_base(config: &UpdateConfig) -> anyhow::Result<Box<dyn ReadSeek>> {
    #[cfg(target_os = "linux")]
    if let Some(file) = &config.protected_original {
        return Ok(Box::new(crate::integrity::reopen_linux_file(file)?));
    }
    if let Some(baseline) = &config.selection_baseline {
        return baseline.open();
    }
    crate::android::open_base_lib(&config.libapp_path, "libapp.so")
}

// On Apple platforms the engine supplies the base: just the Dart snapshot
// regions of the app binary, which patches are diffed against. The rest of the
// binary (Mach-O headers, code signature) can change after release, e.g. when
// the app is re-signed for notarization or the Mac App Store.
#[cfg(all(not(test), target_os = "ios"))]
pub(crate) fn patch_base(config: &UpdateConfig) -> anyhow::Result<Box<dyn ReadSeek>> {
    if let Some(baseline) = &config.selection_baseline {
        return baseline.open();
    }
    config.file_provider.open()
}

#[cfg(all(not(test), target_os = "macos"))]
pub(crate) fn patch_base(config: &UpdateConfig) -> anyhow::Result<Box<dyn ReadSeek>> {
    if let Some(baseline) = &config.selection_baseline {
        return baseline.open();
    }
    macos_patch_base(config.file_provider.open(), &config.libapp_path)
}

/// macOS engines from before they served the Dart snapshot base fail to open
/// one, and the CLI diffs their patches against the whole App.framework/App,
/// so fall back to that file. Remove once every engine with this updater
/// serves the base.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn macos_patch_base(
    engine_base: anyhow::Result<Box<dyn ReadSeek>>,
    libapp_path: &Path,
) -> anyhow::Result<Box<dyn ReadSeek>> {
    if let Ok(base) = engine_base {
        return Ok(base);
    }
    let file =
        fs::File::open(libapp_path).with_file_context(FileOperation::ReadFile, libapp_path)?;
    Ok(Box::new(file))
}

#[cfg(all(
    not(test),
    not(target_os = "ios"),
    not(target_os = "macos"),
    not(target_os = "android")
))]
pub(crate) fn patch_base(config: &UpdateConfig) -> anyhow::Result<Box<dyn ReadSeek>> {
    #[cfg(target_os = "linux")]
    if let Some(file) = &config.protected_original {
        return Ok(Box::new(crate::integrity::reopen_linux_file(file)?));
    }
    if let Some(baseline) = &config.selection_baseline {
        return baseline.open();
    }
    let file = fs::File::open(&config.libapp_path)
        .with_file_context(FileOperation::ReadFile, &config.libapp_path)?;
    Ok(Box::new(file))
}

fn copy_update_config() -> anyhow::Result<UpdateConfig> {
    with_config(|config: &UpdateConfig| Ok(config.clone()))
}

// Callers must possess the Updater lock, but we don't care about the contents
// since they're empty.
fn update_internal(_: &UpdaterLockState, channel: Option<&str>) -> anyhow::Result<UpdateStatus> {
    // Only one copy of Update can be running at a time.
    // Update will take the global Updater lock.
    // Update will need to take the Config lock at times, but will only
    // do so as long as is needed to read from the config and will not
    // hold the config lock across network requests.
    // Steps:
    // Checks Update lock, if held, return error, otherwise takes lock for
    // entire duration of update.
    // Loads state from disk (holds Config lock while reading).
    // Uses current update information to build request and send to server.
    // If update is not available, returns.
    // Update is available, so uses returned information to download update.
    // Downloads update to a temporary location.
    // Checks hash of downloaded file.
    // Takes Config lock and installs patch.
    // Saves state to disk (holds Config lock while writing).

    let mut config = with_config(|config| {
        crate::config::ensure_launch_deferral_resolved()?;
        Ok(config.clone())
    })?;
    if let Some(channel) = channel {
        config.channel = channel.to_string();
    }

    match config.selection_protocol {
        2 => return crate::selection_v2::update(&config),
        3 => return crate::selection_v3::runtime::update(&config),
        _ => (),
    }

    // A flush already running (one started at launch) covers the queue;
    // don't hold up the patch check behind its network request.
    if let Ok(flush) = EVENT_FLUSH_LOCK.try_lock() {
        send_queued_events(&flush);
    }
    let request = with_state(|state| {
        crate::config::ensure_launch_deferral_resolved()?;
        Ok(PatchCheckRequest::new(
            &config,
            &state.client_id(),
            state.running_patch().map(|p| p.number),
        ))
    })?;

    // Check for update.
    let patch_check_request_fn = &(config.network_hooks.patch_check_request_fn);
    crate::admission::grant()?;
    let response = patch_check_request_fn(&patches_check_url(&config.base_url), request.clone())?;
    crate::admission::grant()?;
    crate::response_auth::verify_response(&request, &response, &config)?;
    shorebird_info!("Patch check response: {:?}", response);

    if let Some(rolled_back_patches) = response.rolled_back_patch_numbers {
        roll_back_patches_if_needed(rolled_back_patches)?;
    }

    if !response.patch_available {
        return Ok(UpdateStatus::NoUpdate);
    }

    let patch = response.patch.ok_or(UpdateError::BadServerResponse)?;

    let action = with_state(|state| {
        crate::config::ensure_launch_deferral_resolved()?;
        Ok(state.lifecycle().decide_start(
            patch.number,
            &patch.download_identity(),
            &patch.hash,
            patch.hash_signature.as_deref(),
        ))
    })?;
    match action {
        DownloadAction::Skip(SkipReason::KnownBad) => {
            shorebird_info!("Patch {} is known bad, skipping.", patch.number);
            return Ok(UpdateStatus::UpdateIsBadPatch);
        }
        DownloadAction::Skip(SkipReason::AlreadyInstalled) => {
            shorebird_info!("Patch {} is already installed, skipping.", patch.number);
            return Ok(UpdateStatus::NoUpdate);
        }
        _ => {}
    }

    let patch_number = patch.number;
    let result =
        download_and_install_patch(&config, &patch, action, response.authentication.as_ref());

    if let Err(ref err) = result {
        // Queue a diagnostic event for the failed update attempt.
        // This captures download failures, inflate errors, hash mismatches,
        // and install failures — all of which are otherwise invisible.
        // The category is sent as a structured field (not baked into the
        // message string) so the server can consume it directly; it is derived
        // here rather than over the FFI, so we get categorized failure
        // reporting with no C ABI change.
        let queue_result = with_mut_state(|state| {
            state.queue_event(update_failure_event(
                &config,
                state.client_id(),
                "update_failure",
                patch_number,
                err,
            ))
        });
        if let Err(queue_err) = queue_result {
            shorebird_error!("Failed to queue update failure event: {:?}", queue_err);
        }
    }

    result
}

/// The most queued events one flush sends, so a backlog doesn't hold up the
/// patch check that follows it in `update()`; the rest go on later flushes.
const MAX_EVENTS_PER_FLUSH: usize = 3;

/// Held while a flush runs, so two flushes (the update thread and one after
/// a launch) don't send the same queued event twice.
static EVENT_FLUSH_LOCK: Mutex<()> = Mutex::new(());

/// Flushes started by [`spawn_event_flush`] that may still be running. Tests
/// wait on them so a flush can't reach into the next test's state.
#[cfg(any(test, feature = "test-hooks"))]
static EVENT_FLUSH_THREADS: Mutex<Vec<std::thread::JoinHandle<()>>> = Mutex::new(Vec::new());

/// Sends queued events, oldest first, removing each once the server answers
/// 2xx. Stops at the first event the server couldn't take (offline, 5xx,
/// most 4xx), leaving it and the rest queued for the next flush. An event the
/// server refuses (see [`is_refused_event`]) is dropped: sending it again
/// gets the same answer, and keeping it would block every event behind it.
///
/// Must not be called with the config lock held: it takes it to read and
/// write the queue, and releases it while sending.
fn flush_queued_events() {
    let flush = EVENT_FLUSH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    send_queued_events(&flush);
}

/// The body of [`flush_queued_events`], for a caller already holding
/// [`EVENT_FLUSH_LOCK`].
fn send_queued_events(_flush: &std::sync::MutexGuard<'_, ()>) {
    let Ok(config) = copy_update_config() else {
        return;
    };
    let events = match with_state(|state| {
        crate::config::ensure_launch_deferral_resolved()?;
        Ok(state.copy_events(MAX_EVENTS_PER_FLUSH))
    }) {
        Ok(events) => events,
        Err(err) => {
            shorebird_error!("Failed to read queued events: {:?}", err);
            return;
        }
    };
    for event in events {
        match crate::network::send_patch_event(event.clone(), &config) {
            Ok(()) => {}
            Err(err) if is_refused_event(&err) => {
                shorebird_error!("Server refused event, dropping it: {:?}", err);
            }
            Err(err) => {
                shorebird_error!("Failed to report event, will retry: {:?}", err);
                return;
            }
        }
        if let Err(err) = with_mut_state(|state| state.remove_event(&event)) {
            shorebird_error!("Failed to remove sent event: {:?}", err);
            return;
        }
    }
}

/// True when the server refused the event itself (400, 413, 422), so sending
/// it again gets the same answer. Other 4xx (401, 403, 404, 407) usually come
/// from a proxy or a server deployed wrong rather than the event, so the event
/// is kept.
fn is_refused_event(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<crate::network::NetworkError>(),
            Some(crate::network::NetworkError::Server {
                status: 400 | 413 | 422
            })
        )
    })
}

/// Runs [`flush_queued_events`] on its own thread, so the caller doesn't wait
/// on the network. Unit tests run it inline instead, so what a test reads
/// from the queue never depends on how far a flush thread has got.
pub(crate) fn spawn_event_flush() {
    if cfg!(test) {
        flush_queued_events();
        return;
    }
    // Builder rather than thread::spawn, which panics (aborting the app)
    // when the OS won't make a thread.
    let handle = match std::thread::Builder::new().spawn(flush_queued_events) {
        Ok(handle) => handle,
        Err(err) => {
            shorebird_error!("Failed to start event flush: {:?}", err);
            return;
        }
    };
    #[cfg(not(any(test, feature = "test-hooks")))]
    drop(handle);
    #[cfg(any(test, feature = "test-hooks"))]
    {
        let mut threads = EVENT_FLUSH_THREADS
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        threads.retain(|thread| !thread.is_finished());
        threads.push(handle);
    }
}

/// Queues `event` for the next flush. If the queue can't be saved (a full
/// disk), sends `event` once on its own thread instead, as the updater did
/// before it queued installs and downloads, rather than losing it.
pub(crate) fn queue_or_send_event(
    state: &mut UpdaterState,
    config: &UpdateConfig,
    event: PatchEvent,
) {
    if let Err(err) = state.queue_event(event.clone()) {
        shorebird_error!("Failed to queue event, sending it once: {:?}", err);
        let config = config.clone();
        let spawned = std::thread::Builder::new().spawn(move || {
            if let Err(err) = crate::network::send_patch_event(event, &config) {
                shorebird_error!("Failed to report event: {:?}", err);
            }
        });
        if let Err(err) = spawned {
            shorebird_error!("Failed to start event send: {:?}", err);
        }
    }
}

/// Waits for every flush [`spawn_event_flush`] started.
#[cfg(any(test, feature = "test-hooks"))]
pub(crate) fn testing_wait_for_event_flushes() {
    let threads: Vec<_> = EVENT_FLUSH_THREADS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .drain(..)
        .collect();
    for thread in threads {
        let _ = thread.join();
    }
}

/// A `PatchUpdateFailure` event for `err`, its message prefixed with
/// `context` (`update_failure`, `boot_validation`) and its category from
/// [`classify_failure`].
pub(crate) fn update_failure_event(
    config: &UpdateConfig,
    client_id: String,
    context: &str,
    patch_number: usize,
    err: &anyhow::Error,
) -> PatchEvent {
    let message = format!(
        "{context}: patch {patch_number} failed ({})",
        event_error_message(err, config)
    );
    let mut event = PatchEvent::new(
        config,
        EventType::PatchUpdateFailure,
        patch_number,
        client_id,
        Some(&message),
    );
    event.failure_category = Some(classify_failure(err).code().to_string());
    event
}

/// Formats an error for an event's message: paths under the updater's own
/// directories are made relative to them, then the result is truncated.
fn event_error_message(err: &anyhow::Error, config: &UpdateConfig) -> String {
    truncate_error_message(&relativize_paths(&format!("{:#}", err), config))
}

/// Replaces the absolute directories the updater works in with placeholders,
/// so `/var/mobile/Containers/Data/Application/<uuid>/Library/.../patches/1`
/// is reported as `<storage>/patches/1`. Those prefixes carry the Windows
/// user name and the iOS container id, which are identifying and say nothing
/// about why the update failed.
fn relativize_paths(msg: &str, config: &UpdateConfig) -> String {
    let mut roots: Vec<(&Path, &str)> = vec![(config.storage_dir.as_path(), "<storage>")];
    if let Some(code_cache_dir) = config.download_dir.parent() {
        roots.push((code_cache_dir, "<code_cache>"));
    }
    // On Android `libapp_path` is already the APK directory (see
    // `libapp_path_from_settings`); elsewhere it is the libapp file.
    let app_dir = if cfg!(target_os = "android") {
        Some(config.libapp_path.as_path())
    } else {
        config.libapp_path.parent()
    };
    if let Some(app_dir) = app_dir {
        roots.push((app_dir, "<app>"));
    }
    // Longest first, so a directory nested in another is replaced whole.
    roots.sort_by_key(|(root, _)| std::cmp::Reverse(root.as_os_str().len()));

    let mut msg = msg.to_string();
    for (root, placeholder) in roots {
        // A filesystem root prefixes everything, and a relative path (".")
        // can match text that isn't a path at all.
        if !root.is_absolute() || root.parent().is_none() {
            continue;
        }
        // Paths reach messages both through Display and through Debug, which
        // escapes (e.g. Windows backslashes become `\\`).
        let displayed = root.display().to_string();
        let debugged = format!("{:?}", root);
        let debugged = debugged
            .strip_prefix('"')
            .and_then(|d| d.strip_suffix('"'))
            .unwrap_or(&debugged);
        msg = msg.replace(&displayed, placeholder);
        if debugged != displayed {
            msg = msg.replace(debugged, placeholder);
        }
    }
    msg
}

/// Truncates an error message to a reasonable length for the event payload.
/// Avoids sending excessively long messages while preserving the root cause.
fn truncate_error_message(msg: &str) -> String {
    const MAX_LEN: usize = 256;
    if msg.len() <= MAX_LEN {
        return msg.to_string();
    }
    // Cut on a char boundary: slicing inside a multi-byte character panics.
    let mut end = MAX_LEN - 3;
    while !msg.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &msg[..end])
}

pub(crate) fn download_and_install_patch(
    config: &UpdateConfig,
    patch: &crate::network::Patch,
    action: DownloadAction,
    authentication: Option<&crate::response_auth::ResponseAuthentication>,
) -> anyhow::Result<UpdateStatus> {
    // Verify the signature before anything is fetched, in every mode: it
    // covers `patch.hash`, and the post-inflate hash check ties the
    // installed bytes to that hash, so an unverifiable offer never reaches
    // the network, the inflater or the lifecycle's install path. Strict
    // mode re-verifies the installed artifact on every boot as well. The
    // refused pair is tombstoned so later checks skip it quietly rather
    // than re-reporting it on every launch.
    if let Err(e) = crate::cache::check_patch_signature(
        &patch.hash,
        patch.hash_signature.as_deref(),
        config.patch_public_key.as_deref(),
    ) {
        if let Err(state_err) = with_mut_state(|state| {
            state.lifecycle_mut().record_signature_refused(
                patch.number,
                &patch.hash,
                patch.hash_signature.as_deref(),
            )
        }) {
            shorebird_error!(
                "Failed to record signature refusal for patch {}: {:?}",
                patch.number,
                state_err
            );
        }
        return Err(e.context(UpdateError::InvalidSignature));
    }

    shorebird_info!(
        "Downloading patch {} for app {} (version {})",
        patch.number,
        config.app_id,
        config.release_version
    );

    let download_path =
        lifecycle::download_artifact_path(Path::new(&config.download_dir), patch.number);
    let download_limit = if patch.encryption.is_some() {
        crate::encrypted_patch::MAX_CIPHERTEXT_BYTES
    } else {
        crate::network::MAX_DIFF_DOWNLOAD_BYTES
    };
    let discard_delivery = || -> anyhow::Result<()> {
        crate::network::discard_download_file(&download_path)?;
        with_mut_state(|state| {
            // Never damage an already-installed patch directory when discarding
            // a failed download transfer.
            if state
                .lifecycle()
                .read_state(patch.number)
                .is_some_and(|s| s.is_installed())
            {
                return Ok(());
            }
            state.lifecycle().cleanup(patch.number)
        })
    };

    if matches!(action, DownloadAction::Complete) {
        let metadata = fs::symlink_metadata(&download_path)
            .with_file_context(FileOperation::GetMetadata, &download_path)?;
        if !metadata.is_file() || metadata.len() > download_limit {
            discard_delivery()?;
            return Err(UpdateError::BadServerResponse)
                .context("Cached artifact exceeds its size limit or is not a regular file");
        }
        shorebird_info!("Prior download already complete; skipping fetch.");
    } else {
        let resume_from = match action {
            DownloadAction::Resume { offset }
                if (1..download_limit).contains(&offset)
                    && fs::symlink_metadata(&download_path)
                        .is_ok_and(|meta| meta.is_file() && meta.len() == offset) =>
            {
                shorebird_info!("Resuming download from byte {}", offset);
                offset
            }
            _ => {
                // Delete stale bytes before committing the new offer identity.
                crate::network::discard_download_file(&download_path)?;
                0
            }
        };

        // Record `Downloading` *before* the network call so we can detect
        // partial files on the next attempt and resume.
        with_mut_state(|state| {
            state.lifecycle_mut().record_download_started(
                patch.number,
                &patch.download_identity(),
                &patch.hash,
                patch.hash_signature.as_deref(),
            )
        })?;

        let dl_result = download_to_path(
            &config.network_hooks,
            &patch.download_url,
            &download_path,
            resume_from,
            download_limit,
        );
        let dl_result = match dl_result {
            Err(error)
                if error.downcast_ref::<UpdateError>() == Some(&UpdateError::BadServerResponse) =>
            {
                discard_delivery()?;
                return Err(error);
            }
            result => result?,
        };

        // Server-side bug check: when the server told us Content-Length
        // ahead of time but delivered a different number of bytes,
        // surface the contract violation directly instead of letting it
        // surface obliquely through inflate failure.
        if let Some(expected) = dl_result.content_length {
            if dl_result.total_bytes != expected {
                discard_delivery()?;
                // Server declared a Content-Length it did not deliver: a server
                // contract violation, tagged so the classifier reports `Server`.
                return Err(UpdateError::BadServerResponse).context(format!(
                    "Download size mismatch: expected {expected} bytes, got {}",
                    dl_result.total_bytes
                ));
            }
        }

        let metadata = fs::symlink_metadata(&download_path)
            .with_file_context(FileOperation::GetMetadata, &download_path)?;
        if !metadata.is_file()
            || metadata.len() != dl_result.total_bytes
            || metadata.len() > download_limit
        {
            discard_delivery()?;
            return Err(UpdateError::BadServerResponse)
                .context("Downloaded artifact exceeds its size limit or changed during transfer");
        }

        // Transition to `Downloaded`. The recorded size is the actual
        // on-disk byte count, not the server's Content-Length — chunked
        // responses don't send the latter and the lifecycle relies on
        // the state itself (not size comparisons) to distinguish
        // complete from partial.
        with_mut_state(|state| {
            state
                .lifecycle_mut()
                .record_download_complete(patch.number, dl_result.total_bytes)
        })?;
    }

    crate::response_auth::persist_patch_authentication(config, patch.number, authentication)?;
    install_downloaded_patch(config, patch, &download_path, InflateLimits::FILE)
}

/// Inflates the compressed bytes at `download_path` into the lifecycle's
/// installed location, hash-checks the result, and transitions the patch
/// from `Downloaded` to `Installed`. Deterministic reconstruction and hash
/// failures mark the patch `Bad`. A reconstruction timeout leaves it `Downloaded`.
fn install_downloaded_patch(
    config: &UpdateConfig,
    patch: &crate::network::Patch,
    download_path: &Path,
    file_limits: InflateLimits,
) -> anyhow::Result<UpdateStatus> {
    if config.native_options.encrypted(config) {
        return crate::native_cache::install(config, patch, download_path);
    }
    let installed_path =
        lifecycle::installed_artifact_path(Path::new(&config.storage_dir), patch.number);

    let patch_base_rs = patch_base(config)?;
    let inflation = if patch.encryption.is_some() {
        let client_id = with_state(|state| Ok(state.client_id()))?;
        match crate::encrypted_patch::decrypt(config, patch, &client_id, download_path) {
            Ok(plaintext) => {
                let size = plaintext.len();
                inflate_reader(plaintext, size, patch_base_rs, &installed_path, file_limits)
            }
            // A key may become available after authenticated provisioning. Keep
            // the ciphertext resumable, but never promote an unauthenticated patch.
            Err(error)
                if error.is::<crate::encrypted_patch::KeyResolutionFailed>()
                    || crate::native_cache::is_resource_error(&error) =>
            {
                return Err(error)
            }
            Err(error) => Err(error.context(UpdateError::CorruptPatch)),
        }
    } else {
        inflate(download_path, patch_base_rs, &installed_path, file_limits)
    };
    if let Err(e) = inflation {
        if is_reconstruction_timeout(&e) {
            let cleanup = fs::remove_file(&installed_path);
            if !cleanup
                .as_ref()
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
            {
                cleanup.with_file_context(FileOperation::DeleteFile, &installed_path)?;
            }
        } else {
            mark_patch_bad(patch.number, BadReason::InvalidPatchBytes);
        }
        return Err(e);
    }

    if let Err(e) = check_hash(&installed_path, &patch.hash).with_context(|| {
        format!(
            "The downloaded patch for release {} does not match the signed hash \
        the server published for it (the patch data was altered or corrupted \
        in transit or on disk).",
            config.release_version
        )
    }) {
        // Hash mismatch — bytes decompressed but produced the wrong
        // result. Most often a customer build/release mismatch on their
        // side; deterministic on this device.
        mark_patch_bad(patch.number, BadReason::InstallHashMismatch);
        return Err(e);
    }

    // iOS linked AOT patches (`vmcode`) name the release text they were linked
    // to; refuse one that does not belong to the release installed here.
    if let Err(e) = verify_linked_aot_patch(config, &installed_path) {
        mark_patch_bad(patch.number, BadReason::InstallHashMismatch);
        return Err(e);
    }

    let installed_meta = std::fs::symlink_metadata(&installed_path)
        .with_file_context(FileOperation::GetMetadata, &installed_path)?;
    anyhow::ensure!(
        installed_meta.is_file(),
        UpdateError::CorruptPatch
    );
    let installed_size = installed_meta.len();

    with_mut_state(|state| {
        state
            .lifecycle_mut()
            .record_install_complete(patch.number, installed_size)?;
        state.lifecycle_mut().promote_to_next_boot(patch.number)?;
        shorebird_info!(
            "Patch {} successfully downloaded. It will be launched when the app next restarts.",
            patch.number
        );

        let event = PatchEvent::new(
            config,
            EventType::PatchDownload,
            patch.number,
            state.client_id(),
            None,
        );
        queue_or_send_event(state, config, event);
        Ok(())
    })?;
    spawn_event_flush();
    Ok(UpdateStatus::UpdateInstalled)
}

/// Marks `patch_number` Bad{reason} and recomputes `next_boot_patch`.
/// Errors are logged but not propagated — the caller is already
/// returning the underlying install error and the state-machine
/// bookkeeping is best-effort relative to that.
fn mark_patch_bad(patch_number: usize, reason: BadReason) {
    let result = with_mut_state(|state| {
        state.lifecycle_mut().mark_bad(patch_number, reason)?;
        state.lifecycle_mut().recompute_next_boot()
    });
    if let Err(e) = result {
        shorebird_error!(
            "Failed to mark patch {} bad after install failure: {:?}",
            patch_number,
            e
        );
    }
}

fn roll_back_patches_if_needed(patch_numbers: Vec<usize>) -> anyhow::Result<()> {
    with_mut_state(|state| {
        for patch_number in patch_numbers {
            state.uninstall_patch(patch_number)?;
        }
        Ok(())
    })
}

/// Synchronously checks for an update and downloads and installs it if available.
pub fn update(channel: Option<&str>) -> anyhow::Result<UpdateStatus> {
    match with_updater_thread_lock(|lock_state| update_internal(lock_state, channel)) {
        Ok(status) => Ok(status),
        Err(e) => {
            // "Another update is already running" is a benign outcome — the
            // in-progress update (typically the automatic updater thread) will
            // continue on its own. Surface it as a non-error status so callers
            // that monitor `update()` exceptions do not see it as a failure.
            if matches!(
                e.downcast_ref::<UpdateError>(),
                Some(UpdateError::UpdateAlreadyInProgress)
            ) {
                Ok(UpdateStatus::UpdateInProgress)
            } else {
                Err(e)
            }
        }
    }
}

/// The first 4 bytes of any zstd compressed frame.
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];

/// Opens a compressed patch file without following symlinks or blocking on
/// special files, validates its size and zstd magic bytes, and rewinds to 0 so
/// callers consume the exact validated handle (avoiding TOCTOU).
fn open_compressed_patch(patch_path: &Path) -> anyhow::Result<(fs::File, u64)> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = options
        .open(patch_path)
        .with_file_context(FileOperation::ReadFile, patch_path)?;
    let metadata = file
        .metadata()
        .with_file_context(FileOperation::GetMetadata, patch_path)?;
    if !metadata.is_file() {
        return Err(UpdateError::CorruptPatch)
            .context(format!("Downloaded patch is not a regular file: {patch_path:?}"));
    }
    let size = metadata.len();
    // These are content-corruption failures: the bytes we received are not a
    // usable patch. Tag each as `CorruptPatch` (as an inner marker, via
    // `.context`) so the failure classifier can categorize it while the
    // detailed, developer-facing message stays the top-level `Display`.
    if size == 0 {
        return Err(UpdateError::CorruptPatch)
            .context(format!("Downloaded patch file is empty: {patch_path:?}"));
    }
    // A valid zstd frame is at least 4 bytes (magic number).
    if size < 4 {
        return Err(UpdateError::CorruptPatch).context(format!(
            "Downloaded patch file is too small ({size} bytes) to be a valid zstd archive: {patch_path:?}"
        ));
    }
    if size > crate::network::MAX_DIFF_DOWNLOAD_BYTES {
        return Err(UpdateError::CorruptPatch).context(format!(
            "Downloaded patch file ({size} bytes) exceeds maximum size: {patch_path:?}"
        ));
    }
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic)
        .with_file_context(FileOperation::ReadFile, patch_path)?;
    if magic != ZSTD_MAGIC {
        return Err(UpdateError::CorruptPatch).context(format!(
            "Downloaded patch file does not have valid zstd magic bytes \
            (expected {ZSTD_MAGIC:02x?}, got {magic:02x?}). The download may be corrupt: {patch_path:?}"
        ));
    }
    file.seek(std::io::SeekFrom::Start(0))
        .with_file_context(FileOperation::ReadFile, patch_path)?;
    Ok((file, size))
}

/// Validates that a downloaded patch file is a non-empty, valid zstd archive.
#[cfg_attr(not(test), allow(dead_code))]
fn validate_compressed_patch(patch_path: &Path) -> anyhow::Result<()> {
    open_compressed_patch(patch_path).map(|_| ())
}

/// Read wrapper that counts bytes read into a shared `AtomicU64`.
struct CountingReader<R> {
    inner: R,
    bytes_read: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.bytes_read
            .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
        Ok(n)
    }
}

/// Read+Seek wrapper that counts bytes read, seek calls, and tracks the last
/// seek-target position. Used to wrap the base reader inside `inflate` so we
/// can report exactly where bipatch's interaction with the base reader was
/// when an error occurred.
struct CountingReadSeek<RS> {
    inner: RS,
    bytes_read: std::sync::Arc<std::sync::atomic::AtomicU64>,
    seek_count: std::sync::Arc<std::sync::atomic::AtomicU64>,
    last_seek_pos: std::sync::Arc<std::sync::atomic::AtomicU64>,
    limits: InflateLimits,
    deadline: std::time::Instant,
}

impl<RS: Read> Read for CountingReadSeek<RS> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        check_inflate_deadline(self.deadline)?;
        let n = self.inner.read(buf)?;
        self.bytes_read
            .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
        Ok(n)
    }
}

impl<RS: Seek> Seek for CountingReadSeek<RS> {
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        check_inflate_deadline(self.deadline)?;
        if self.seek_count.load(std::sync::atomic::Ordering::Relaxed) >= self.limits.controls {
            return Err(self.limits.control_error());
        }
        let new_pos = self.inner.seek(pos)?;
        self.last_seek_pos
            .store(new_pos, std::sync::atomic::Ordering::Relaxed);
        self.seek_count
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(new_pos)
    }
}

#[derive(Debug)]
enum InflateLimit {
    Deadline,
    Size(&'static str),
}

impl Display for InflateLimit {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        match self {
            Self::Deadline => f.write_str("Patch reconstruction exceeded its time limit"),
            Self::Size(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for InflateLimit {}

fn check_inflate_deadline(deadline: std::time::Instant) -> std::io::Result<()> {
    if std::time::Instant::now() >= deadline {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            InflateLimit::Deadline,
        ));
    }
    Ok(())
}

fn is_inflate_limit(error: &std::io::Error) -> bool {
    get_inflate_limit(error).is_some()
}

fn get_inflate_limit(error: &std::io::Error) -> Option<&InflateLimit> {
    error.get_ref()?.downcast_ref()
}

fn is_reconstruction_timeout(error: &anyhow::Error) -> bool {
    matches!(
        error
            .downcast_ref::<std::io::Error>()
            .and_then(get_inflate_limit),
        Some(InflateLimit::Deadline)
    )
}

fn inflate_limit_error(
    error: std::io::Error,
    diagnostics: impl Display + Send + Sync + 'static,
) -> anyhow::Error {
    let corrupt = error.kind() == std::io::ErrorKind::InvalidData;
    let error = anyhow::Error::new(error).context(diagnostics);
    if corrupt {
        error.context(UpdateError::CorruptPatch)
    } else {
        error
    }
}

/// Count bytes for diagnostics and enforce the limit before each write.
struct CountingWriter<W> {
    inner: W,
    bytes_written: std::sync::Arc<std::sync::atomic::AtomicU64>,
    limit: Option<u64>,
    limit_message: &'static str,
    limit_error: std::io::ErrorKind,
    deadline: std::time::Instant,
}

impl<W: std::io::Write> std::io::Write for CountingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        check_inflate_deadline(self.deadline)?;
        let written = self
            .bytes_written
            .load(std::sync::atomic::Ordering::Relaxed);
        if self
            .limit
            .is_some_and(|limit| buf.len() as u64 > limit.saturating_sub(written))
        {
            return Err(std::io::Error::new(
                self.limit_error,
                InflateLimit::Size(self.limit_message),
            ));
        }
        let n = self.inner.write(buf)?;
        self.bytes_written
            .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        check_inflate_deadline(self.deadline)?;
        self.inner.flush()
    }
}

/// Snapshot of all the byte counters that `inflate` keeps, used to format a
/// single-line diagnostic string for every error path. Field order in the
/// formatted output mirrors the data-flow direction: compressed input on disk
/// → decompression thread → pipe → bipatch consumer → output file. The base
/// reader counters live to the side because bipatch interleaves reads from
/// the pipe and the base.
struct InflateDiagnostics {
    patch_file_size: u64,
    base_total_size: u64,
    decompressed_into_pipe: u64,
    decompressed_out_of_pipe: u64,
    base_bytes_read: u64,
    base_seek_count: u64,
    base_last_seek_pos: u64,
    output_bytes_written: u64,
}

impl Display for InflateDiagnostics {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "patch_file={}b base_size={}b \
             decompressed_into_pipe={}b decompressed_out_of_pipe={}b \
             base_read={}b base_last_seek_pos={} base_seeks={} \
             output_written={}b",
            self.patch_file_size,
            self.base_total_size,
            self.decompressed_into_pipe,
            self.decompressed_out_of_pipe,
            self.base_bytes_read,
            self.base_last_seek_pos,
            self.base_seek_count,
            self.output_bytes_written,
        )
    }
}

/// Given a path to a patch file, and a base file, apply the patch to the base
/// and write the result to the output path.
///
/// On any error, the returned `anyhow::Result` carries a diagnostic context
/// line containing byte counters for every stream involved in the inflate
/// pipeline. This lets in-the-wild failures (where we don't have a debugger)
/// report exactly where in the pipeline a failure happened — was bipatch
/// truncated mid-stream, did the base reader return short, did the output
/// write fail, etc.
///
/// Error attribution: when both the patching side and the decompression
/// thread report errors, the patching side is reported as the primary cause.
/// The decompression error in that case is almost always a downstream
/// BrokenPipe-style write failure caused by `fresh_r` being dropped after
/// the bipatch reader/output writer errored — reporting it as primary (as
/// older versions of this function did) hides the real root cause behind
/// the misleading "Decompression of patch failed" message. The decompression
/// error is still surfaced via `.with_context(...)` so a genuine zstd
/// corruption error remains visible in the chain.
fn inflate<RS>(
    patch_path: &Path,
    base_r: RS,
    output_path: &Path,
    limits: InflateLimits,
) -> anyhow::Result<()>
where
    RS: Read + Seek,
{
    let (file, size) = open_compressed_patch(patch_path)?;
    let reader = std::io::BufReader::new(file);
    inflate_reader(reader, size, base_r, output_path, limits)
}

// A compressed transport can expand into a much larger instruction stream.
// Cap what zstd can send into bipatch, separately from the reconstructed output.
// The interpreter profile permits 32 bytes of bipatch framing over the image.
const MAX_DECOMPRESSED_DIFF_BYTES: u64 = 128 * 1024 * 1024 + 32;
const MAX_FILE_OUTPUT_BYTES: u64 = 128 * 1024 * 1024;
pub(crate) const RECONSTRUCTION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

#[derive(Clone, Copy)]
pub(crate) struct InflateLimits {
    pub diff_bytes: u64,
    pub output_bytes: Option<u64>,
    pub controls: u64,
    pub timeout: std::time::Duration,
}

impl InflateLimits {
    pub(crate) const FILE: Self = Self {
        diff_bytes: MAX_DECOMPRESSED_DIFF_BYTES,
        output_bytes: Some(MAX_FILE_OUTPUT_BYTES),
        controls: MAX_FILE_OUTPUT_BYTES,
        timeout: RECONSTRUCTION_TIMEOUT,
    };

    fn limit_error_kind(self) -> std::io::ErrorKind {
        // Native limits depend on the configured image budget. Keep its
        // ciphertext available if the app can provide a higher budget later.
        if self.output_bytes.is_none() {
            std::io::ErrorKind::Other
        } else {
            std::io::ErrorKind::InvalidData
        }
    }

    fn control_error(self) -> std::io::Error {
        std::io::Error::new(
            self.limit_error_kind(),
            InflateLimit::Size("Patch reconstruction exceeds its control limit"),
        )
    }
}

pub(crate) fn inflate_reader<R, RS>(
    compressed_patch_r: R,
    patch_file_size: u64,
    base_r: RS,
    output_path: &Path,
    limits: InflateLimits,
) -> anyhow::Result<()>
where
    R: Read + Send + 'static,
    RS: Read + Seek,
{
    let file_name = output_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("patch");
    let temp_path = output_path.with_file_name(format!(".{file_name}.{}.tmp", uuid::Uuid::new_v4()));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let output = options
        .open(&temp_path)
        .with_file_context(FileOperation::CreateFile, &temp_path)?;
    let result = inflate_reader_to_writer(
        compressed_patch_r,
        patch_file_size,
        base_r,
        std::io::BufWriter::new(output),
        limits,
    )
    .and_then(|()| {
        fs::rename(&temp_path, output_path)
            .with_file_context(FileOperation::RenameFile, &temp_path)
    });
    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    result.map_err(|e| {
        if classify_failure(&e) == FailureCategory::CorruptPatch {
            e.context(format!(
                "Patch data corruption detected while inflating patch into {}",
                output_path.display()
            ))
        } else {
            e.context(format!(
                "Writing reconstructed patch to {}",
                output_path.display()
            ))
        }
    })
}

/// True when a bipatch-side IO error means the patch stream itself is
/// malformed or truncated, as opposed to a genuine filesystem failure.
fn is_malformed_patch_stream(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::InvalidData | std::io::ErrorKind::UnexpectedEof
    )
}

/// True when the zstd decompression thread failed for a reason of its own
/// ("Data corruption detected", "Destination buffer is too small", ...). A
/// BrokenPipe is just the downstream consumer going away, so it is not.
fn is_decompression_failure(e: &std::io::Error) -> bool {
    e.kind() != std::io::ErrorKind::BrokenPipe
}

pub(crate) fn inflate_reader_to_writer<R, RS, W>(
    compressed_patch_r: R,
    patch_file_size: u64,
    base_r: RS,
    output: W,
    limits: InflateLimits,
) -> anyhow::Result<()>
where
    R: Read + Send + 'static,
    RS: Read + Seek,
    W: std::io::Write,
{
    use comde::de::Decompressor;
    use comde::zstd::ZstdDecompressor;
    use std::io::{SeekFrom, Write};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    let deadline = std::time::Instant::now()
        .checked_add(limits.timeout)
        .unwrap_or_else(std::time::Instant::now);

    // Probe the base size by seeking to end, then reset. This also gives us
    // the first chance to discover problems with the base reader (e.g. an iOS
    // CFileProvider returning a bad handle) before we hand it off to bipatch
    // where any error would surface obliquely through a downstream BrokenPipe.
    let mut base_r = base_r;
    let base_total_size = base_r.seek(SeekFrom::End(0)).with_context(|| {
        format!(
            "Probing base reader size failed (seek to end). patch_file={}b",
            patch_file_size
        )
    })?;
    base_r.seek(SeekFrom::Start(0)).with_context(|| {
        format!(
            "Resetting base reader to start failed. patch_file={}b base_size={}b",
            patch_file_size, base_total_size
        )
    })?;

    shorebird_debug!("Base file size: {} bytes", base_total_size);

    // Atomic counters shared across the decompression thread and this thread.
    let decompressed_into_pipe = Arc::new(AtomicU64::new(0));
    let decompressed_out_of_pipe = Arc::new(AtomicU64::new(0));
    let base_bytes_read = Arc::new(AtomicU64::new(0));
    let base_seek_count = Arc::new(AtomicU64::new(0));
    let base_last_seek_pos = Arc::new(AtomicU64::new(0));
    let output_bytes_written = Arc::new(AtomicU64::new(0));

    // Set up a pipe to connect the writing from the decompression thread
    // to the reading of the decompressed patch data on this thread.
    let (patch_r, patch_w) = pipe::pipe();

    // Wrap each end of the pipe and the base/output with counting wrappers.
    let patch_w_counted = CountingWriter {
        inner: patch_w,
        bytes_written: Arc::clone(&decompressed_into_pipe),
        limit: Some(limits.diff_bytes),
        limit_message: "Decompressed patch instructions exceed their size limit",
        limit_error: limits.limit_error_kind(),
        deadline,
    };
    let patch_r_counted = CountingReader {
        inner: patch_r,
        bytes_read: Arc::clone(&decompressed_out_of_pipe),
    };
    let base_r_counted = CountingReadSeek {
        inner: base_r,
        bytes_read: Arc::clone(&base_bytes_read),
        seek_count: Arc::clone(&base_seek_count),
        last_seek_pos: Arc::clone(&base_last_seek_pos),
        limits,
        deadline,
    };

    let decompress = ZstdDecompressor::new();
    // Spawn a thread to run the decompression in parallel to the patching.
    // decompress.copy will block when the pipe buffer is full and resume
    // when the bipatch consumer drains data; when it returns the thread exits.
    let decompress_handle = std::thread::Builder::new()
        .spawn(move || decompress.copy(compressed_patch_r, patch_w_counted))?;

    // Closure to assemble the current counter snapshot. Captured by reference
    // so we can format on demand from any error path.
    let snapshot = || InflateDiagnostics {
        patch_file_size,
        base_total_size,
        decompressed_into_pipe: decompressed_into_pipe.load(Ordering::Relaxed),
        decompressed_out_of_pipe: decompressed_out_of_pipe.load(Ordering::Relaxed),
        base_bytes_read: base_bytes_read.load(Ordering::Relaxed),
        base_seek_count: base_seek_count.load(Ordering::Relaxed),
        base_last_seek_pos: base_last_seek_pos.load(Ordering::Relaxed),
        output_bytes_written: output_bytes_written.load(Ordering::Relaxed),
    };

    // Helper: join the decompression thread, returning the inner error (if
    // any). The thread's body is `decompress.copy(...) -> std::io::Result<u64>`.
    // Used from error paths that have already decided to surface a different
    // upstream cause but still need to reap the thread.
    fn drain_decompress(
        handle: std::thread::JoinHandle<std::io::Result<u64>>,
    ) -> Option<std::io::Error> {
        match handle.join() {
            Ok(Ok(_)) => None,
            Ok(Err(e)) => Some(e),
            Err(_) => None,
        }
    }

    // Reader::new takes both readers and consumes the eight-byte diff header.
    let mut fresh_r = match bipatch::Reader::new(patch_r_counted, base_r_counted) {
        Ok(r) => r,
        Err(e) => {
            // The pipe's reader side was consumed by the failing Reader::new
            // call (and dropped), so the decompression thread's next write
            // gets BrokenPipe and the thread exits quickly. Reap the join
            // handle so we don't leak it.
            let dec_err = drain_decompress(decompress_handle);
            let diag = snapshot();
            let dec_err = match dec_err {
                Some(error) if is_inflate_limit(&error) => {
                    return Err(inflate_limit_error(error, diag));
                }
                result => result,
            };
            let corrupt = dec_err.as_ref().is_some_and(is_decompression_failure);
            let err: anyhow::Result<()> = Err(e).with_context(|| {
                let mut msg = format!("Failed to initialize bipatch reader. {}", diag);
                if let Some(d) = dec_err {
                    msg.push_str(&format!(" Decompression thread also errored: {:#}", d));
                }
                msg
            });
            return if corrupt {
                err.context(UpdateError::CorruptPatch)
            } else {
                err
            };
        }
    };

    let mut output_w_counted = CountingWriter {
        inner: output,
        bytes_written: Arc::clone(&output_bytes_written),
        limit: limits.output_bytes,
        limit_message: "Reconstructed patch exceeds its size limit",
        limit_error: limits.limit_error_kind(),
        deadline,
    };
    let patch_result = std::io::copy(&mut fresh_r, &mut output_w_counted)
        .and_then(|count| {
            output_w_counted.flush()?;
            Ok(count)
        })
        .map_err(anyhow::Error::from);

    // IMPORTANT: Drop the reader side of the pipe before joining the
    // decompression thread. The pipe has a bounded buffer — if patching
    // failed, the decompression thread may be blocked on a write waiting
    // for the reader to drain data. Without this drop, join() below would
    // wait for the decompression thread forever (deadlock). Dropping the
    // reader causes the decompression thread's write to fail with a
    // broken-pipe error, allowing it to exit so join() can return.
    drop(fresh_r);

    // Always join the decompression thread to get its result.
    let decompress_result = decompress_handle
        .join()
        .map_err(|_| anyhow::anyhow!("Decompression thread panicked. {}", snapshot()))?;

    let diag = snapshot();
    let decompress_result = match decompress_result {
        Err(error) if is_inflate_limit(&error) => return Err(inflate_limit_error(error, diag)),
        result => result,
    };

    // Error attribution: when both errored, prefer patch_result. The
    // decompression side's error is overwhelmingly likely to be a downstream
    // BrokenPipe caused by `fresh_r` being dropped after bipatch already
    // failed; reporting it as the primary cause hides the real failure
    // behind a misleading "Decompression of patch failed" message. A genuine
    // zstd corruption error is still surfaced via `with_context` so it
    // doesn't disappear entirely.
    match (patch_result, decompress_result) {
        (Ok(_), Ok(_)) => {
            // One info-level line per inflate, with the diagnostic blob
            // appended. This is the same line count as before this change;
            // the blob makes the line longer but enables cross-run forensic
            // comparison (e.g. "did base_size change between this user's
            // last working patch and the broken one?").
            shorebird_info!("Patch successfully applied. {}", diag);
            Ok(())
        }
        (Err(patch_err), Ok(_)) => {
            shorebird_error!("Patch application failed; decompression OK. {}", diag);
            let corrupt = patch_err
                .downcast_ref::<std::io::Error>()
                .is_some_and(is_malformed_patch_stream);
            let err: anyhow::Result<()> =
                Err(patch_err).with_context(|| format!("Patch application failed. {}", diag));
            if corrupt {
                err.context(UpdateError::CorruptPatch)
            } else {
                err
            }
        }
        (Ok(_), Err(decompress_err)) => {
            // Patch succeeded but decompression reported an error. This can
            // happen if there are trailing bytes after the data bipatch
            // consumed, or if the decompressor sees an error closing its
            // stream after the consumer already finished. Treat as success
            // with a warning — the output file is already written and will
            // be hash-checked by the caller.
            shorebird_info!(
                "Patch applied OK; decompression thread reported a trailing error \
                 (likely benign, output already produced): {:#}. {}",
                decompress_err,
                diag
            );
            Ok(())
        }
        (Err(patch_err), Err(decompress_err)) => {
            // Both errored — the common in-the-wild failure shape. Report
            // patch_err as the primary cause (the upstream one) and fold
            // the decompression error into the context chain so a genuine
            // zstd corruption error remains visible.
            shorebird_error!(
                "Patch application failed; decompression thread also errored downstream: {:#}. {}",
                decompress_err,
                diag
            );
            let corrupt = is_decompression_failure(&decompress_err)
                || patch_err
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(is_malformed_patch_stream);
            let err: anyhow::Result<()> = Err(patch_err).with_context(|| {
                format!(
                    "Patch application failed (decompression thread also errored \
                     downstream, almost always BrokenPipe caused by the upstream \
                     patch-side failure: {:#}). {}",
                    decompress_err, diag
                )
            });
            if corrupt {
                err.context(UpdateError::CorruptPatch)
            } else {
                err
            }
        }
    }
}

/// Performs integrity checks on the next boot patch. If the patch fails these checks, the patch
/// will be deleted and the next boot patch will be set to the last successfully booted patch or
/// the base release if there is no last successfully booted patch.
///
/// Returns an error if the patch fails integrity checks, after queueing a
/// `PatchUpdateFailure` event for it (`invalid_signature` when Strict mode's
/// signature check refused it), since the engine then boots without it and
/// nothing else would report why.
pub fn validate_next_boot_patch() -> anyhow::Result<()> {
    if with_config(|_| Ok(crate::config::launch_deferred()))? {
        return Ok(());
    }
    // Encrypted state must never enter the legacy path validator.
    if with_config(crate::native_boot::needs_prepared_route)? {
        return crate::native_boot::prepare().map(|_| ());
    }
    let result = with_config(|config| {
        if crate::config::launch_deferred() {
            return Ok(());
        }
        let mut state = load_state(config)?;
        let mut first_error = None;
        while let Some(patch) = state.next_boot_patch() {
            if matches!(
                state.lifecycle().read_state(patch.number),
                Some(lifecycle::PatchState::InstalledEncryptedTransportV1 { .. })
            ) {
                // A legacy candidate can fail into an encrypted last-good
                // entry. Preserve that entry for a capable process.
                break;
            }
            let result = crate::response_auth::verify_boot_patch(config, &patch)
                .and_then(|_| state.validate_next_boot_patch());
            let Err(err) = result else { break };
            // A failed context check must retire the patch just like a failed
            // artifact signature. Validate the fallback before exposing it.
            state
                .lifecycle_mut()
                .mark_bad(patch.number, BadReason::ValidationFailed)?;
            state.lifecycle_mut().recompute_next_boot()?;
            let event = update_failure_event(
                config,
                state.client_id(),
                "boot_validation",
                patch.number,
                &err,
            );
            if let Err(queue_err) = state.queue_event(event) {
                shorebird_error!("Failed to queue boot validation event: {:?}", queue_err);
            }
            if first_error.is_none() {
                first_error = Some(err);
            }
        }
        match first_error {
            Some(err) => Err(err),
            None => Ok(()),
        }
    });
    if with_config(crate::native_boot::needs_prepared_route)? {
        crate::native_boot::prepare()?;
    }
    result
}

/// The patch which will be run on next boot (which may still be the same
/// as the current boot).
/// This may be changed any time by:
///  1. `update()`
///  2. `start_update_thread()`
///  3. `report_launch_failure()`
pub fn next_boot_patch() -> anyhow::Result<Option<PatchInfo>> {
    with_state(|state| Ok(state.next_boot_patch()))
}

/// The patch this process is using, set at `report_launch_start` and
/// surfaced over FFI as `shorebird_current_boot_patch_number`. `None`
/// means the process is running the base release. Survives server-driven
/// rollbacks of the running patch — the process is still using it.
pub fn running_patch() -> anyhow::Result<Option<PatchInfo>> {
    with_state(|state| Ok(state.running_patch()))
}

pub fn report_launch_start() -> anyhow::Result<()> {
    shorebird_info!("Reporting launch start.");
    if crate::security::compiled().is_hardened() {
        // Final engine source commitment records the authenticated patch.
        return crate::admission::grant();
    }
    if crate::config::launch_deferred() {
        return Ok(());
    }
    if let Some(id) = crate::native_boot::selection_id() {
        anyhow::ensure!(
            crate::native_boot::begin(id)?,
            "Prepared boot source became stale"
        );
        return Ok(());
    }
    // A capable integration must freeze BASE explicitly before reporting it.
    if with_config(crate::native_boot::needs_prepared_route)? {
        let selection = crate::native_boot::prepare()?;
        anyhow::ensure!(
            crate::native_boot::begin(selection.id)?,
            "Prepared boot source became stale"
        );
        return Ok(());
    }

    with_config(|config| {
        if crate::config::launch_deferred() {
            return Ok(());
        }
        let mut state = load_state(config)?;
        crate::config::begin_launch();
        let next_boot_patch = state.next_boot_patch();
        // Capture what this run is using. None means we're booting the base
        // release. Backed by a session-scoped global, not by PatchesState
        // on disk, so this is in-memory only — the record_boot_start_for_patch
        // call below is the only disk write on this path.
        state.set_running_patch(next_boot_patch.as_ref().map(|p| p.number));
        if let Some(next_boot_patch) = next_boot_patch {
            state.record_boot_start_for_patch(next_boot_patch.number)?;
        }
        Ok(())
    })
}

/// Report that the current active path failed to launch.
/// This will mark the patch as bad and activate the next best patch.
pub fn report_launch_failure() -> anyhow::Result<()> {
    shorebird_info!("Reporting failed launch.");
    if crate::security::compiled().is_hardened() {
        anyhow::ensure!(
            crate::admission::source_committed(),
            "No committed application source"
        );
    }
    if crate::config::launch_deferred() {
        return Ok(());
    }
    if let Some(id) = crate::native_boot::selection_id() {
        anyhow::ensure!(
            crate::native_boot::abort(id, 1)?,
            "Prepared boot source is not abortable"
        );
        return Ok(());
    }

    with_config(|config| {
        if crate::config::launch_deferred() {
            return Ok(());
        }
        let mut state = load_state(config)?;

        let patch = state.currently_booting_patch().ok_or(anyhow::Error::from(
            UpdateError::InvalidState("currently_booting_patch is None".to_string()),
        ))?;
        // Ignore the error here, we'll try to activate the next best patch
        // even if we fail to mark this one as bad (because it was already bad).
        let mark_result = state.record_boot_failure_for_patch(patch.number);
        if mark_result.is_err() {
            shorebird_error!("Failed to mark patch as bad: {:?}", mark_result);
        }
        // The engine boots base code after a patch fails to load, so the
        // patch check this launch sends must not name the failed patch.
        state.set_running_patch(None);
        crate::config::complete_launch();
        let client_id = state.client_id();
        let message = format!("engine_report: patch {} failed to launch", patch.number);
        let event = PatchEvent::new(
            config,
            EventType::PatchInstallFailure,
            patch.number,
            client_id,
            Some(&message),
        );
        // Queue the failure event for later sending since right after this
        // function returns the Flutter engine is likely to abort().
        state.queue_event(event)
    })
}

/// An authenticated interpreter candidate could not resolve its application
/// key. Freeze BASE for this process and retain the candidate for a fresh boot.
/// The path binds this report to the candidate actually attempted by the engine;
/// never clear another patch's breadcrumb or restore a rolled-back candidate.
pub fn report_launch_deferred(expected_patch_path: &Path) -> anyhow::Result<()> {
    with_config(|config| {
        let already_deferred = crate::config::launch_deferred();
        let running = crate::config::running_patch_number();
        // Freeze before any fallible disk access. The engine has refused this
        // source; read/parse failures must not reset the cache or allow a later
        // generic failure/BASE success to consume the unresolved breadcrumb.
        crate::config::defer_launch()?;
        let mut state = load_state(config)?;
        if already_deferred {
            crate::config::ensure_launch_deferral_resolved()?;
            anyhow::ensure!(
                state.currently_booting_patch().is_none(),
                "Deferred interpreter boot still has an unresolved breadcrumb"
            );
            return Ok(());
        }
        let patch = match state.currently_booting_patch() {
            Some(patch) if running == Some(patch.number) => patch,
            None if crate::security::compiled().is_hardened()
                && !crate::admission::source_committed() =>
            {
                state
                    .next_boot_patch()
                    .context("No staged interpreter candidate to defer")?
            }
            _ => anyhow::bail!("No matching interpreter boot to defer"),
        };
        anyhow::ensure!(
            patch.path == expected_patch_path,
            "Deferred interpreter source does not match current boot"
        );
        state.lifecycle_mut().abort_boot_retryable(patch.number)?;
        crate::config::mark_launch_deferral_persisted();
        let error = anyhow::anyhow!("Application interpreter key unavailable or refused");
        let mut event = update_failure_event(
            config,
            state.client_id(),
            "interpreter_boot",
            patch.number,
            &error,
        );
        event.failure_category = Some("key_resolution_failed".to_owned());
        if let Err(error) = state.queue_event(event) {
            shorebird_error!("Could not queue interpreter key diagnostic: {:#}", error);
        }
        Ok(())
    })
}

pub fn report_launch_success() -> anyhow::Result<()> {
    shorebird_info!("Reporting successful launch.");
    if crate::security::compiled().is_hardened() {
        anyhow::ensure!(
            crate::admission::source_committed(),
            "No committed application source"
        );
    }
    if crate::config::launch_deferred() {
        return Ok(());
    }

    let has_events = crate::native_boot::with_success_guard(|prepared_patch| {
        with_config(|config| {
            // Recheck under the config lock: deferral may have won while this
            // report waited. Do not even open/reset state after a refused key.
            if crate::config::launch_deferred() {
                return Ok(false);
            }
            if config.selection_protocol == 3 && prepared_patch.flatten().is_some() {
                crate::selection_v3::runtime::with_boot_bookkeeping(config, || {
                    record_launch_success(config, load_state_unselected(config)?, prepared_patch)
                })
            } else {
                record_launch_success(config, load_state(config)?, prepared_patch)
            }
        })
    })?;
    // Every launch sends what's queued, so events reach the server even when
    // the app never calls update() (auto_update off).
    if has_events {
        spawn_event_flush();
    }
    Ok(())
}

fn record_launch_success(
    config: &UpdateConfig,
    mut state: UpdaterState,
    prepared_patch: Option<Option<usize>>,
) -> anyhow::Result<bool> {
    if let Some(booting_patch) = state.currently_booting_patch().filter(|booting| {
        prepared_patch.is_none_or(|prepared| {
            prepared == Some(booting.number) && crate::config::running_patch_number() == prepared
        })
    }) {
        let previous_boot_patch = state.last_successfully_booted_patch();
        state.record_boot_success()?;
        // Report the first successful launch of this content.
        if previous_boot_patch.map(|p| p.number) != Some(booting_patch.number) {
            let event = PatchEvent::new(
                config,
                EventType::PatchInstallSuccess,
                booting_patch.number,
                state.client_id(),
                None,
            );
            queue_or_send_event(&mut state, config, event);
        }
    }
    crate::config::complete_launch();
    Ok(!state.copy_events(1).is_empty())
}

/// This does not return status.  The only output is the change to the saved
/// cache. The Engine calls this during boot and it will check for an update
/// and install it if available. Returns the thread's handle, which the engine
/// drops and tests join.
pub fn start_update_thread() -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let result = update(None);
        let status = match result {
            Ok(status) => status,
            Err(err) => {
                shorebird_error!("Update failed: {:?}", err);
                UpdateStatus::UpdateHadError
            }
        };
        shorebird_info!("Update thread finished with status: {}", status);
    })
}

#[cfg(test)]
mod tests {
    use serial_test::serial;
    use std::fs;
    use std::io::Cursor;
    use std::path::Path;
    use std::sync::Mutex;
    use tempfile::TempDir;

    use crate::{
        cache::UpdaterState,
        config::{testing_reset_config, with_config},
        events::EventType,
        network::{
            testing_set_network_hooks, CreatePatchEventRequest, NetworkHooks, PatchCheckResponse,
        },
        test_utils::{install_fake_patch, write_fake_apk},
        with_state, ExternalFileProvider, Patch,
    };

    #[derive(Debug, Clone)]
    pub struct FakeExternalFileProvider {}
    impl ExternalFileProvider for FakeExternalFileProvider {
        fn open(&self) -> anyhow::Result<Box<dyn crate::ReadSeek>> {
            Ok(Box::new(std::io::Cursor::new(vec![])))
        }
    }

    pub fn init_for_testing(tmp_dir: &TempDir, base_url: Option<&str>) {
        init_for_testing_with_yaml(tmp_dir, base_url, "");
    }

    /// Like [`init_for_testing`], with `extra_yaml` appended to the
    /// shorebird.yaml (e.g. `patch_public_key` / `patch_verification`).
    pub fn init_for_testing_with_yaml(tmp_dir: &TempDir, base_url: Option<&str>, extra_yaml: &str) {
        testing_reset_config();
        let cache_dir = tmp_dir.path().to_str().unwrap().to_string();
        let mut yaml = "app_id: 1234".to_string();
        if let Some(url) = base_url {
            yaml += &format!("\nbase_url: {}", url);
        }
        yaml += extra_yaml;

        let libapp_path = tmp_dir
            .path()
            .join("lib/arch/libapp.so")
            .to_str()
            .unwrap()
            .to_string();

        crate::init(
            crate::AppConfig {
                app_storage_dir: cache_dir.clone(),
                code_cache_dir: cache_dir.clone(),
                release_version: "1.0.0+1".to_string(),
                original_libapp_paths: vec![libapp_path],
            },
            Box::new(FakeExternalFileProvider {}),
            &yaml,
        )
        .unwrap();
    }

    #[serial]
    #[test]
    fn subsequent_init_calls_do_not_update_config() {
        let tmp_dir = TempDir::new().unwrap();

        testing_reset_config();
        let cache_dir = tmp_dir.path().to_str().unwrap().to_string();
        let mut yaml = "app_id: 1234".to_string();

        assert_eq!(
            crate::init(
                crate::AppConfig {
                    app_storage_dir: cache_dir.clone(),
                    code_cache_dir: cache_dir.clone(),
                    release_version: "1.0.0+1".to_string(),
                    original_libapp_paths: vec!["/dir/lib/arch/libapp.so".to_string()],
                },
                Box::new(FakeExternalFileProvider {}),
                &yaml,
            ),
            Ok(())
        );

        with_config(|config| {
            assert_eq!(config.app_id, "1234");
            Ok(())
        })
        .unwrap();

        // Attempt to init a second time with a different app_id.
        yaml = "app_id: 5678".to_string();
        assert_eq!(
            crate::init(
                crate::AppConfig {
                    app_storage_dir: cache_dir.clone(),
                    code_cache_dir: cache_dir.clone(),
                    release_version: "1.0.0+1".to_string(),
                    original_libapp_paths: vec!["/dir/lib/arch/libapp.so".to_string()],
                },
                Box::new(FakeExternalFileProvider {}),
                &yaml,
            ),
            Err(crate::InitError::AlreadyInitialized)
        );

        // Verify that the app_id is still the original value.
        with_config(|config| {
            assert_eq!(config.app_id, "1234");
            Ok(())
        })
        .unwrap();
    }

    #[serial]
    #[test]
    fn ignore_version_after_marked_bad() -> anyhow::Result<()> {
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, None);

        // Install a fake patch.
        install_fake_patch(1)?;
        assert!(crate::next_boot_patch()?.is_some());
        // pretend we booted from it
        crate::report_launch_start()?;
        crate::report_launch_success()?;
        assert!(crate::next_boot_patch()?.is_some());
        with_state(|state| {
            assert!(!state.is_known_bad_patch(1));
            Ok(())
        })?;
        // boot again, this time failing
        crate::report_launch_start()?;
        crate::report_launch_failure()?;
        // Technically might need to "reload"
        // ask for current patch (should get none).
        assert!(crate::next_boot_patch()?.is_none());
        with_state(|state| {
            assert!(state.is_known_bad_patch(1));
            Ok(())
        })?;

        Ok(())
    }

    #[serial]
    #[test]
    fn reports_patch_install_failure_if_patch_was_booting() -> anyhow::Result<()> {
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, None);

        install_fake_patch(1)?;
        with_config(|config| {
            let state = UpdaterState::load_or_new_on_error(
                &config.storage_dir,
                &config.download_dir,
                &config.release_version,
                config.patch_public_key.as_deref(),
                config.patch_verification,
            );
            assert_eq!(state.next_boot_patch().unwrap().number, 1);
            Ok(())
        })?;

        // Pretend we started to boot from it, but don't report success or failure.
        crate::report_launch_start()?;
        with_state(|state| {
            assert_eq!(state.currently_booting_patch().unwrap().number, 1);
            // We should have no queued events
            assert!(state.copy_events(1).is_empty());
            Ok(())
        })?;

        // Pretend we're starting the app a second time
        init_for_testing(&tmp_dir, None);

        with_state(|state| {
            assert!(state.currently_booting_patch().is_none());
            // We should now have a queued PatchInstallFailure event
            let events = state.copy_events(1);
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].identifier, EventType::PatchInstallFailure);
            Ok(())
        })?;

        Ok(())
    }

    #[test]
    fn macos_patch_base_prefers_engine_base() {
        let tmp_dir = TempDir::new().unwrap();
        let libapp_path = tmp_dir.path().join("App");
        std::fs::write(&libapp_path, b"whole binary").unwrap();
        let engine_base: Box<dyn crate::ReadSeek> =
            Box::new(std::io::Cursor::new(b"dart regions".to_vec()));

        let mut base = super::macos_patch_base(Ok(engine_base), &libapp_path).unwrap();
        let mut contents = Vec::new();
        base.read_to_end(&mut contents).unwrap();
        assert_eq!(contents, b"dart regions");
    }

    #[test]
    fn macos_patch_base_falls_back_to_whole_file() {
        let tmp_dir = TempDir::new().unwrap();
        let libapp_path = tmp_dir.path().join("App");
        std::fs::write(&libapp_path, b"whole binary").unwrap();

        let mut base =
            super::macos_patch_base(Err(anyhow::anyhow!("CFile open failed")), &libapp_path)
                .unwrap();
        let mut contents = Vec::new();
        base.read_to_end(&mut contents).unwrap();
        assert_eq!(contents, b"whole binary");
    }

    #[test]
    fn macos_patch_base_errors_without_engine_base_or_file() {
        let tmp_dir = TempDir::new().unwrap();
        let libapp_path = tmp_dir.path().join("missing");

        assert!(
            super::macos_patch_base(Err(anyhow::anyhow!("CFile open failed")), &libapp_path)
                .is_err()
        );
    }

    #[test]
    fn hash_matches() {
        let tmp_dir = TempDir::new().unwrap();

        let input_path = tmp_dir.path().join("input");
        fs::write(&input_path, "hello world").unwrap();

        let expected = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9";
        assert!(super::check_hash(&input_path, expected).is_ok());

        // modify hash to not match
        let expected = "a94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9";
        // We don't check the full error string because it contains a path
        // which varies on each run.
        assert!(super::check_hash(&input_path, expected)
            .unwrap_err()
            .to_string()
            .contains("Update rejected: hash mismatch. Update was downloaded"));

        // invalid hashes should not match either
        let expected = "foo";
        assert_eq!(
            super::check_hash(&input_path, expected)
                .unwrap_err()
                .to_string(),
            "Invalid hash string from server."
        );

        // Server used to send "#" and we'd allow it, but now we don't.
        let expected = "#";
        assert_eq!(
            super::check_hash(&input_path, expected)
                .unwrap_err()
                .to_string(),
            "Invalid hash string from server."
        );
    }

    #[serial]
    #[test]
    fn init_missing_yaml() {
        let tmp_dir = TempDir::new().unwrap();
        let cache_dir = tmp_dir.path().to_str().unwrap().to_string();
        assert_eq!(
            crate::init(
                crate::AppConfig {
                    app_storage_dir: cache_dir.clone(),
                    code_cache_dir: cache_dir.clone(),
                    release_version: "1.0.0+1".to_string(),
                    original_libapp_paths: vec!["original_libapp_path".to_string()],
                },
                Box::new(FakeExternalFileProvider {}),
                "",
            ),
            Err(crate::InitError::InvalidArgument(
                "yaml".to_string(),
                "missing required field: app_id".to_string()
            ))
        );
    }

    #[serial]
    #[test]
    fn init_invalid_patch_verification() {
        testing_reset_config();
        let tmp_dir = TempDir::new().unwrap();
        let cache_dir = tmp_dir.path().to_str().unwrap().to_string();
        let yaml = r#"
app_id: test_app
patch_verification: bogus_mode
"#;
        let result = crate::init(
            crate::AppConfig {
                app_storage_dir: cache_dir.clone(),
                code_cache_dir: cache_dir.clone(),
                release_version: "1.0.0+1".to_string(),
                original_libapp_paths: vec!["original_libapp_path".to_string()],
            },
            Box::new(FakeExternalFileProvider {}),
            yaml,
        );
        match result {
            Err(crate::InitError::InvalidArgument(field, msg)) => {
                assert_eq!(field, "yaml");
                assert!(
                    msg.contains("invalid value for patch_verification"),
                    "Expected 'invalid value for patch_verification' in error message, got: {}",
                    msg
                );
            }
            _ => panic!("Expected InvalidArgument error, got: {:?}", result),
        }
    }

    #[serial]
    #[test]
    fn reports_patch_download_on_update() -> anyhow::Result<()> {
        let mut server = mockito::Server::new();
        let download_url = format!("{}/patch/1", server.url());
        let check_response = PatchCheckResponse {
            authentication: None,
            patch_available: true,
            patch: Some(Patch {
                number: 1,
                download_url: download_url.to_string(),
                // Generated by `string_patch "hello world" "hello tests"`
                hash: "bb8f1d041a5cdc259055afe9617136799543e0a7a86f86db82f8c1fadbd8cc45"
                    .to_string(),
                hash_signature: None,
                encryption: None,
            }),
            rolled_back_patch_numbers: Some(vec![2]),
        };
        let check_response_body = serde_json::to_string(&check_response).unwrap();
        let _ = server
            .mock("POST", "/api/v1/patches/check")
            .with_status(200)
            .with_body(check_response_body)
            .create();
        let _ = server
            .mock("GET", "/patch/1")
            .with_status(200)
            .with_body(
                // Generated by `string_patch "hello world" "hello tests"`
                [
                    40, 181, 47, 253, 0, 128, 177, 0, 0, 223, 177, 0, 0, 0, 16, 0, 0, 6, 0, 0, 0,
                    0, 0, 0, 5, 116, 101, 115, 116, 115, 0,
                ],
            )
            .create();
        let event_mock = server
            .mock("POST", "/api/v1/patches/events")
            .with_status(201)
            .match_body(mockito::Matcher::PartialJsonString(
                r#"
                    {
                        "event": {
                            "app_id": "1234",
                            "type": "__patch_download__",
                            "patch_number": 1,
                            "release_version": "1.0.0+1"
                        }
                    }"#
                .to_string(),
            ))
            .create();
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, Some(&server.url()));

        // Install the base apk to allow the "downloaded" patch 1 to successfully inflate and install.
        let base = "hello world";
        let apk_path = tmp_dir.path().join("base.apk");
        write_fake_apk(apk_path.to_str().unwrap(), base.as_bytes());

        let result = super::update(None)?;
        assert_eq!(result, crate::UpdateStatus::UpdateInstalled);

        // Assert that the patch download event was sent and left the queue.
        event_mock.expect(1).assert();
        with_state(|state| {
            assert!(state.copy_events(10).is_empty());
            Ok(())
        })
    }

    #[serial]
    #[test]
    fn returns_update_installed_if_reporting_patch_download_fails() -> anyhow::Result<()> {
        let mut server = mockito::Server::new();
        let download_url = format!("{}/patch/1", server.url());
        let check_response = PatchCheckResponse {
            authentication: None,
            patch_available: true,
            patch: Some(Patch {
                number: 1,
                download_url: download_url.to_string(),
                // Generated by `string_patch "hello world" "hello tests"`
                hash: "bb8f1d041a5cdc259055afe9617136799543e0a7a86f86db82f8c1fadbd8cc45"
                    .to_string(),
                hash_signature: None,
                encryption: None,
            }),
            rolled_back_patch_numbers: Some(vec![2]),
        };
        let check_response_body = serde_json::to_string(&check_response).unwrap();
        let _ = server
            .mock("POST", "/api/v1/patches/check")
            .with_status(200)
            .with_body(check_response_body)
            .create();
        let _ = server
            .mock("GET", "/patch/1")
            .with_status(200)
            .with_body(
                // Generated by `string_patch "hello world" "hello tests"`
                [
                    40, 181, 47, 253, 0, 128, 177, 0, 0, 223, 177, 0, 0, 0, 16, 0, 0, 6, 0, 0, 0,
                    0, 0, 0, 5, 116, 101, 115, 116, 115, 0,
                ],
            )
            .create();
        let event_mock = server
            .mock("POST", "/api/v1/patches/events")
            .with_status(503)
            .create();
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, Some(&server.url()));

        // Install the base apk to allow the "downloaded" patch 1 to successfully inflate and install.
        let base = "hello world";
        let apk_path = tmp_dir.path().join("base.apk");
        write_fake_apk(apk_path.to_str().unwrap(), base.as_bytes());

        let result = super::update(None)?;
        assert_eq!(result, crate::UpdateStatus::UpdateInstalled);

        // The download event was tried once and stays queued for a retry.
        event_mock.expect(1).assert();
        with_state(|state| {
            let events = state.copy_events(10);
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].identifier, EventType::PatchDownload);
            Ok(())
        })
    }

    #[serial]
    #[test]
    fn report_launch_result_with_no_current_patch() {
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, None);
        assert!(crate::report_launch_start().is_ok());
        assert_eq!(
            crate::report_launch_failure()
                .unwrap_err()
                .downcast::<crate::UpdateError>()
                .unwrap(),
            crate::UpdateError::InvalidState("currently_booting_patch is None".to_string())
        );
        assert!(crate::report_launch_success().is_ok());
    }

    #[serial]
    #[test]
    fn report_launch_success_with_patch() {
        use crate::cache::UpdaterState;
        use crate::config::with_config;
        let patch_number = 1;
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, None);

        // Install a fake patch.
        install_fake_patch(1).unwrap();

        // Pretend we booted from it.
        crate::report_launch_start().unwrap();
        super::report_launch_success().unwrap();

        with_config(|config| {
            let state = UpdaterState::load_or_new_on_error(
                &config.storage_dir,
                &config.download_dir,
                &config.release_version,
                config.patch_public_key.as_deref(),
                config.patch_verification,
            );
            assert_eq!(
                state.last_successfully_booted_patch().unwrap().number,
                patch_number
            );
            Ok(())
        })
        .unwrap();
    }

    #[serial]
    #[test]
    fn report_launch_failure_with_patch() {
        use crate::cache::UpdaterState;
        use crate::config::with_config;
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, None);

        // Install a fake patch.
        install_fake_patch(1).unwrap();

        // Pretend we fail to boot from it.
        crate::report_launch_start().unwrap();
        super::report_launch_failure().unwrap();

        with_config(|config| {
            let state = UpdaterState::load_or_new_on_error(
                &config.storage_dir,
                &config.download_dir,
                &config.release_version,
                config.patch_public_key.as_deref(),
                config.patch_verification,
            );
            // It's now bad.
            assert!(state.next_boot_patch().is_none());
            // And no longer what this process is running.
            assert!(state.running_patch().is_none());
            // And we've queued an event.
            let events = state.copy_events(1);
            assert_eq!(events.len(), 1);
            assert_eq!(
                events[0].identifier,
                crate::events::EventType::PatchInstallFailure
            );
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn validate_compressed_patch_rejects_empty_file() {
        let tmp_dir = TempDir::new().unwrap();
        let patch_path = tmp_dir.path().join("empty.patch");
        fs::write(&patch_path, b"").unwrap();

        let err = super::validate_compressed_patch(&patch_path)
            .unwrap_err()
            .to_string();
        assert!(err.contains("empty"), "Expected 'empty' in error: {}", err);
    }

    #[test]
    fn validate_compressed_patch_rejects_too_small_file() {
        let tmp_dir = TempDir::new().unwrap();
        let patch_path = tmp_dir.path().join("small.patch");
        fs::write(&patch_path, b"abc").unwrap();

        let err = super::validate_compressed_patch(&patch_path)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("too small"),
            "Expected 'too small' in error: {}",
            err
        );
    }

    #[test]
    fn validate_compressed_patch_rejects_bad_magic() {
        let tmp_dir = TempDir::new().unwrap();
        let patch_path = tmp_dir.path().join("bad_magic.patch");
        fs::write(&patch_path, b"not_zstd_data_here").unwrap();

        let err = super::validate_compressed_patch(&patch_path)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("valid zstd magic bytes"),
            "Expected 'valid zstd magic bytes' in error: {}",
            err
        );
    }

    #[test]
    fn validate_compressed_patch_accepts_valid_zstd_magic() {
        let tmp_dir = TempDir::new().unwrap();
        let patch_path = tmp_dir.path().join("valid.patch");
        // Write zstd magic bytes followed by some data
        let mut data = vec![0x28, 0xB5, 0x2F, 0xFD];
        data.extend_from_slice(b"some_compressed_data");
        fs::write(&patch_path, &data).unwrap();

        assert!(super::validate_compressed_patch(&patch_path).is_ok());
    }

    #[test]
    fn inflation_limits_bound_diff_and_output_separately() {
        let mut compressed = Cursor::new(Vec::new());
        patch::make_patch(
            b"hello world".to_vec(),
            b"hello tests".to_vec(),
            &mut compressed,
        );
        let compressed = compressed.into_inner();

        for (diff_limit, output_limit, message) in [
            (
                8,
                64,
                "Decompressed patch instructions exceed their size limit",
            ),
            (64, 3, "Reconstructed patch exceeds its size limit"),
        ] {
            let mut output = Vec::new();
            let error = super::inflate_reader_to_writer(
                Cursor::new(compressed.clone()),
                compressed.len() as u64,
                Cursor::new(b"hello world"),
                &mut output,
                super::InflateLimits {
                    diff_bytes: diff_limit,
                    output_bytes: Some(output_limit),
                    ..super::InflateLimits::FILE
                },
            )
            .unwrap_err();
            assert_eq!(
                super::classify_failure(&error),
                super::FailureCategory::CorruptPatch
            );
            assert!(format!("{error:#}").contains(message));
            assert!(output.len() as u64 <= output_limit);
        }
    }

    #[test]
    fn inflate_fails_with_corrupt_zstd_data_reports_bipatch_init_failure() {
        let tmp_dir = TempDir::new().unwrap();
        let patch_path = tmp_dir.path().join("corrupt.patch");
        // Valid zstd magic but garbage content — passes validation but
        // fails during decompression. The decompression thread errors
        // immediately; the pipe closes; bipatch::Reader::new sees an
        // empty/short stream and fails to read its header.
        let mut data = vec![0x28, 0xB5, 0x2F, 0xFD];
        data.extend_from_slice(b"this is not valid zstd compressed data");
        fs::write(&patch_path, &data).unwrap();

        let output_path = tmp_dir.path().join("output");
        let base = std::io::Cursor::new(b"base content".to_vec());

        let err = super::inflate(&patch_path, base, &output_path, super::InflateLimits::FILE)
            .unwrap_err();
        let err_chain = format!("{:#}", err);
        // With the improved diagnostics, bipatch initialization is what
        // ultimately fails to read the header. The decompression error
        // is folded into the context line so it stays visible.
        assert!(
            err_chain.contains("Failed to initialize bipatch reader"),
            "Expected bipatch init failure as primary, got: {}",
            err_chain
        );
        // Diagnostic byte-counter line must be present for postmortem.
        assert!(
            err_chain.contains("patch_file=") && err_chain.contains("base_size="),
            "Expected diagnostic byte counters in error, got: {}",
            err_chain
        );
    }

    #[test]
    fn inflate_corrupt_zstd_is_classified_corrupt_patch() {
        let tmp_dir = TempDir::new().unwrap();
        let patch_path = tmp_dir.path().join("corrupt.patch");
        let mut data = vec![0x28, 0xB5, 0x2F, 0xFD];
        data.extend_from_slice(b"this is not valid zstd compressed data");
        fs::write(&patch_path, &data).unwrap();
        let output_path = tmp_dir.path().join("output");
        let base = std::io::Cursor::new(b"base content".to_vec());

        let err = super::inflate(&patch_path, base, &output_path, super::InflateLimits::FILE)
            .unwrap_err();
        assert_eq!(
            super::classify_failure(&err),
            super::FailureCategory::CorruptPatch
        );
        let msg = format!("{:#}", err);
        assert!(msg.contains("Patch data corruption detected"), "{msg}");
        assert!(!msg.contains("Writing reconstructed patch"), "{msg}");
    }

    #[test]
    fn inflate_when_both_streams_error_reports_patch_side_primary() {
        use comde::com::Compressor;
        use comde::zstd::ZstdCompressor;

        let tmp_dir = TempDir::new().unwrap();

        // Build a fake uncompressed patch that starts with a valid bipatch
        // header (magic 0xB1DF, version 0x1000 as little-endian u32s) so
        // that bipatch::Reader::new succeeds, then truncates partway through
        // the data section so std::io::copy errors mid-stream.
        let mut uncompressed = Vec::new();
        uncompressed.extend_from_slice(&0xB1DFu32.to_le_bytes()); // bipatch magic
        uncompressed.extend_from_slice(&0x1000u32.to_le_bytes()); // bipatch version
        uncompressed.extend_from_slice(&vec![0u8; 1024]); // padding the header expects

        let mut compressed = std::io::Cursor::new(Vec::new());
        let compressor = ZstdCompressor::new();
        compressor
            .compress(&mut compressed, &mut std::io::Cursor::new(&uncompressed))
            .unwrap();
        let mut compressed = compressed.into_inner();

        // Append a corrupt second zstd frame. The decompressor finishes the
        // first frame (delivering the bipatch header), then errors on the
        // garbage frame. Bipatch in turn errors when its source pipe goes
        // away with less data than its state machine wants.
        compressed.extend_from_slice(&[0x28, 0xB5, 0x2F, 0xFD]); // zstd magic
        compressed.extend_from_slice(&[0xFF; 64]); // garbage

        let patch_path = tmp_dir.path().join("corrupt_frame.patch");
        fs::write(&patch_path, &compressed).unwrap();

        let output_path = tmp_dir.path().join("output");
        let base = std::io::Cursor::new(b"base content".to_vec());

        let err = super::inflate(&patch_path, base, &output_path, super::InflateLimits::FILE)
            .unwrap_err();
        let err_chain = format!("{:#}", err);

        // Patch-side error is now reported as the primary cause; the
        // decompression error is preserved in the context chain so a
        // genuine zstd corruption stays visible to the next debugger.
        assert!(
            err_chain.contains("Patch application failed"),
            "Expected patch-side error as primary cause, got: {}",
            err_chain
        );
        assert!(
            err_chain.contains("decompression"),
            "Expected decompression error to be folded into the chain, got: {}",
            err_chain
        );
        // Diagnostic counters appear on every error path.
        assert!(
            err_chain.contains("patch_file=")
                && err_chain.contains("decompressed_into_pipe=")
                && err_chain.contains("output_written="),
            "Expected diagnostic byte counters, got: {}",
            err_chain
        );
    }

    #[test]
    fn inflate_diagnostics_include_all_counters() {
        // Verifies the InflateDiagnostics format contract: the diagnostic
        // line must include every counter we depend on for postmortem,
        // even when both streams fail very early. If a refactor accidentally
        // drops one of these fields, in-the-wild bug reports lose visibility
        // into where the failure happened.
        let tmp_dir = TempDir::new().unwrap();
        let patch_path = tmp_dir.path().join("corrupt.patch");
        let mut data = vec![0x28, 0xB5, 0x2F, 0xFD];
        data.extend_from_slice(b"junk");
        fs::write(&patch_path, &data).unwrap();

        let output_path = tmp_dir.path().join("output");
        let base = std::io::Cursor::new(b"base bytes for the counter test".to_vec());

        let err = super::inflate(&patch_path, base, &output_path, super::InflateLimits::FILE)
            .unwrap_err();
        let err_chain = format!("{:#}", err);

        for needle in [
            "patch_file=",
            "base_size=",
            "decompressed_into_pipe=",
            "decompressed_out_of_pipe=",
            "base_read=",
            "base_last_seek_pos=",
            "base_seeks=",
            "output_written=",
        ] {
            assert!(
                err_chain.contains(needle),
                "Expected '{}' in diagnostic chain, got: {}",
                needle,
                err_chain
            );
        }
    }

    /// A linked AOT (`vmcode`) patch is diffed against the release's data and
    /// text images, which is what the engine streams as the base. The updater
    /// reconstructs it byte for byte and the header names this release.
    #[test]
    fn linked_aot_patch_reconstructs_against_the_release_blobs() {
        let tmp_dir = TempDir::new().unwrap();
        let text: Vec<u8> = (0..4096u32).map(|i| (i * 7 % 251) as u8).collect();
        let data: Vec<u8> = (0..2048u32).map(|i| (i * 13 % 241) as u8).collect();
        let base_blob = [data.clone(), text.clone()].concat();
        let elf: Vec<u8> = (0..9000u32).map(|i| (i * 31 % 239) as u8).collect();
        let vmcode = crate::vmcode::test_support::vmcode(&text, &elf);

        let mut diff = std::io::Cursor::new(Vec::new());
        patch::make_patch(base_blob.clone(), vmcode.clone(), &mut diff);
        let diff_path = tmp_dir.path().join("diff.patch");
        fs::write(&diff_path, diff.into_inner()).unwrap();

        let output_path = tmp_dir.path().join("installed");
        super::inflate(
            &diff_path,
            std::io::Cursor::new(base_blob.clone()),
            &output_path,
            super::InflateLimits::FILE,
        )
        .unwrap();
        assert_eq!(fs::read(&output_path).unwrap(), vmcode);
        assert!(crate::vmcode::is_vmcode(&output_path).unwrap());
        crate::vmcode::verify_against_base(&output_path, &mut std::io::Cursor::new(base_blob))
            .unwrap();

        // The same bytes against another release's blobs: the header refuses.
        let mut other = base_blob_with_other_text(&data);
        assert!(crate::vmcode::verify_against_base(&output_path, &mut other).is_err());
    }

    fn base_blob_with_other_text(data: &[u8]) -> std::io::Cursor<Vec<u8>> {
        let text: Vec<u8> = (0..4096u32).map(|i| (i * 11 % 251) as u8).collect();
        std::io::Cursor::new([data.to_vec(), text].concat())
    }

    /// Host end-to-end hook: reconstructs a real `shorebird patch` download
    /// (`SHOREBIRD_E2E_DIFF`) against a real release blob
    /// (`SHOREBIRD_E2E_BASE`, from `ios_linker diff-base`) with the updater's
    /// own inflate, compares it with the vmcode the CLI hashed
    /// (`SHOREBIRD_E2E_EXPECTED`) and runs the header verification. Run with
    /// `cargo test -p updater --lib linked_aot_host_e2e -- --ignored`.
    #[test]
    #[ignore]
    fn linked_aot_host_e2e() {
        let var = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} not set"));
        let tmp_dir = TempDir::new().unwrap();
        let output_path = tmp_dir.path().join("installed");
        let base = fs::File::open(var("SHOREBIRD_E2E_BASE")).unwrap();
        super::inflate(
            Path::new(&var("SHOREBIRD_E2E_DIFF")),
            base,
            &output_path,
            super::InflateLimits::FILE,
        )
        .unwrap();
        let expected = fs::read(var("SHOREBIRD_E2E_EXPECTED")).unwrap();
        let actual = fs::read(&output_path).unwrap();
        assert_eq!(actual.len(), expected.len(), "reconstructed size");
        assert!(actual == expected, "reconstructed bytes differ");
        assert!(crate::vmcode::is_vmcode(&output_path).unwrap());
        let mut base = fs::File::open(var("SHOREBIRD_E2E_BASE")).unwrap();
        crate::vmcode::verify_against_base(&output_path, &mut base).unwrap();
        crate::vmcode::verify_memory(&actual, &mut base).unwrap();
        if let Ok(hash) = std::env::var("SHOREBIRD_E2E_HASH") {
            super::check_hash(&output_path, &hash).unwrap();
        }
        println!(
            "e2e: reconstructed {} bytes, byte-equal, header verified",
            actual.len()
        );
    }

    #[test]
    fn inflate_rejects_invalid_magic() {
        let tmp_dir = TempDir::new().unwrap();
        let patch_path = tmp_dir.path().join("bad.patch");
        fs::write(&patch_path, b"not zstd at all").unwrap();

        let output_path = tmp_dir.path().join("output");
        let base = std::io::Cursor::new(b"base content".to_vec());

        let err = super::inflate(&patch_path, base, &output_path, super::InflateLimits::FILE)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("valid zstd magic bytes"),
            "Expected validation error, got: {}",
            err
        );
    }

    #[serial]
    #[test]
    fn does_not_download_known_bad_patch() -> anyhow::Result<()> {
        let mut server = mockito::Server::new();
        let check_response = PatchCheckResponse {
            authentication: None,
            patch_available: true,
            patch: Some(crate::network::Patch {
                number: 1,
                download_url: "download_url".to_string(),
                hash: "hash".to_string(),
                hash_signature: None,
                encryption: None,
            }),
            rolled_back_patch_numbers: None,
        };
        let check_response_body = serde_json::to_string(&check_response).unwrap();
        let _ = server
            .mock("POST", "/api/v1/patches/check")
            .with_status(200)
            .with_body(check_response_body)
            .create();
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, Some(&server.url()));

        let updater_state = with_config(|config| {
            let mut state = UpdaterState::load_or_new_on_error(
                &config.storage_dir,
                &config.download_dir,
                &config.release_version,
                config.patch_public_key.as_deref(),
                config.patch_verification,
            );

            state.record_boot_failure_for_patch(1)?;

            Ok(state)
        })?;

        // Make sure we're starting with no next boot patch.
        assert!(updater_state.next_boot_patch().is_none());

        let result = super::update(None)?;

        // Ensure that we've skipped the known bad patch.
        assert_eq!(result, crate::UpdateStatus::UpdateIsBadPatch);
        assert!(updater_state.next_boot_patch().is_none());

        Ok(())
    }

    #[serial]
    #[test]
    fn does_not_download_already_installed_patch() -> anyhow::Result<()> {
        let patch_number = 1;
        let mut server = mockito::Server::new();
        let check_response = PatchCheckResponse {
            authentication: None,
            patch_available: true,
            patch: Some(Patch {
                number: patch_number,
                hash: "#".to_string(),
                download_url: "download_url".to_string(),
                hash_signature: None,
                encryption: None,
            }),
            rolled_back_patch_numbers: None,
        };
        let check_response_body = serde_json::to_string(&check_response).unwrap();
        let _ = server
            .mock("POST", "/api/v1/patches/check")
            .with_status(200)
            .with_body(check_response_body)
            .create();
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, Some(&server.url()));

        install_fake_patch(patch_number)?;

        let update_status = super::update(None)?;

        assert_eq!(update_status, crate::UpdateStatus::NoUpdate);

        Ok(())
    }

    /// Queues `queued` events, runs `update()` against a server that answers
    /// every event with `event_status`, asserts `expected_sends` events were
    /// posted, and returns how many are still queued.
    fn update_with_queued_events(
        event_status: usize,
        queued: usize,
        expected_sends: usize,
    ) -> usize {
        let mut server = mockito::Server::new();
        let check_response = PatchCheckResponse {
            authentication: None,
            patch_available: false,
            patch: None,
            rolled_back_patch_numbers: None,
        };
        let _ = server
            .mock("POST", "/api/v1/patches/check")
            .with_status(200)
            .with_body(serde_json::to_string(&check_response).unwrap())
            .create();
        let event_mock = server
            .mock("POST", "/api/v1/patches/events")
            .with_status(event_status)
            .create();
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, Some(&server.url()));

        let config = super::copy_update_config().unwrap();
        super::with_mut_state(|state| {
            for _ in 0..queued {
                state.queue_event(crate::events::PatchEvent::new(
                    &config,
                    EventType::PatchInstallFailure,
                    1,
                    state.client_id(),
                    Some("engine_report: patch 1 failed to launch"),
                ))?;
            }
            Ok(())
        })
        .unwrap();

        super::update(None).unwrap();
        event_mock.expect(expected_sends).assert();
        with_state(|state| Ok(state.copy_events(100).len())).unwrap()
    }

    #[serial]
    #[test]
    fn update_sends_up_to_three_queued_events_and_keeps_the_rest() {
        assert_eq!(update_with_queued_events(201, 5, 3), 2);
    }

    #[serial]
    #[test]
    fn unsent_events_stay_queued_and_stop_the_flush() {
        // A 5xx (or no network) may succeed later: keep the event, and don't
        // send the ones behind it to a server that's failing.
        assert_eq!(update_with_queued_events(503, 2, 1), 2);
    }

    #[serial]
    #[test]
    fn events_the_server_refuses_are_dropped() {
        // A 4xx gets the same answer every time, so the event is dropped
        // rather than blocking the queue.
        assert_eq!(update_with_queued_events(400, 2, 2), 0);
    }

    #[serial]
    #[test]
    fn only_refusals_of_the_event_itself_drop_it() {
        // A proxy's 403 or a rate limit's 429 isn't about the event, so the
        // event is kept for the next flush.
        assert_eq!(update_with_queued_events(403, 2, 1), 2);
        assert_eq!(update_with_queued_events(429, 2, 1), 2);
        assert_eq!(update_with_queued_events(422, 2, 2), 0);
    }

    #[serial]
    #[test]
    fn offline_events_stay_queued() {
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, None);
        testing_set_network_hooks(
            |_url, _request| {
                Ok(PatchCheckResponse {
                    authentication: None,
                    patch_available: false,
                    patch: None,
                    rolled_back_patch_numbers: None,
                })
            },
            crate::network::UNEXPECTED_DOWNLOAD,
            |_url, _event| Err(crate::network::NetworkError::Transport.into()),
        );
        install_fake_patch(1).unwrap();
        crate::report_launch_start().unwrap();
        crate::report_launch_success().unwrap();
        super::update(None).unwrap();

        let events = with_state(|state| Ok(state.copy_events(10))).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].identifier, EventType::PatchInstallSuccess);
    }

    #[serial]
    #[test]
    fn update_skips_its_flush_while_another_is_running() {
        // A launch flush stuck on the network must not hold up the patch
        // check; the running flush covers the queue. 0 sends: the mock
        // asserts update() didn't post while the lock was held.
        let _running = super::EVENT_FLUSH_LOCK.lock().unwrap();
        assert_eq!(update_with_queued_events(201, 2, 0), 2);
    }

    /// Every event the updater sent, in order. A static because network hooks
    /// are `fn` pointers, which can't capture one.
    static SENT_EVENTS: Mutex<Vec<crate::events::PatchEvent>> = Mutex::new(Vec::new());

    fn record_event(_url: &str, request: CreatePatchEventRequest) -> anyhow::Result<()> {
        SENT_EVENTS.lock().unwrap().push(request.event);
        Ok(())
    }

    #[serial]
    #[test]
    fn falling_back_to_an_installed_patch_does_not_report_it_again() -> anyhow::Result<()> {
        // shorebird#3537: patch 1 installs, patch 2 fails to boot, the app
        // falls back to patch 1. Billing counts install events, so patch 1
        // must be reported once, not again on the fallback boot.
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, None);
        SENT_EVENTS.lock().unwrap().clear();
        testing_set_network_hooks(
            |_url, _request| panic!("unexpected patch check"),
            crate::network::UNEXPECTED_DOWNLOAD,
            record_event,
        );

        install_fake_patch(1)?;
        crate::report_launch_start()?;
        crate::report_launch_success()?;

        install_fake_patch(2)?;
        crate::report_launch_start()?;
        crate::report_launch_failure()?;

        crate::report_launch_start()?;
        assert_eq!(super::running_patch()?.map(|p| p.number), Some(1));
        crate::report_launch_success()?;

        let sent: Vec<_> = SENT_EVENTS
            .lock()
            .unwrap()
            .iter()
            .map(|e| (e.identifier.clone(), e.patch_number))
            .collect();
        assert_eq!(
            sent,
            vec![
                (EventType::PatchInstallSuccess, 1),
                (EventType::PatchInstallFailure, 2),
            ]
        );
        assert!(SENT_EVENTS
            .lock()
            .unwrap()
            .iter()
            .all(|e| e.event_id.is_some()));
        with_state(|state| {
            assert!(state.copy_events(10).is_empty());
            Ok(())
        })
    }

    #[serial]
    #[test]
    fn successful_update_cleans_up_download_artifacts() -> anyhow::Result<()> {
        let mut server = mockito::Server::new();
        let download_url = format!("{}/patch/1", server.url());
        let check_response = PatchCheckResponse {
            authentication: None,
            patch_available: true,
            patch: Some(Patch {
                number: 1,
                download_url: download_url.to_string(),
                hash: "bb8f1d041a5cdc259055afe9617136799543e0a7a86f86db82f8c1fadbd8cc45"
                    .to_string(),
                hash_signature: None,
                encryption: None,
            }),
            rolled_back_patch_numbers: None,
        };
        let check_response_body = serde_json::to_string(&check_response).unwrap();
        let _ = server
            .mock("POST", "/api/v1/patches/check")
            .with_status(200)
            .with_body(check_response_body)
            .create();
        let _ = server
            .mock("GET", "/patch/1")
            .with_status(200)
            .with_body(
                // Generated by `string_patch "hello world" "hello tests"`
                [
                    40, 181, 47, 253, 0, 128, 177, 0, 0, 223, 177, 0, 0, 0, 16, 0, 0, 6, 0, 0, 0,
                    0, 0, 0, 5, 116, 101, 115, 116, 115, 0,
                ],
            )
            .create();
        let _ = server
            .mock("POST", "/api/v1/patches/events")
            .with_status(201)
            .create();
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, Some(&server.url()));

        let base = "hello world";
        let apk_path = tmp_dir.path().join("base.apk");
        write_fake_apk(apk_path.to_str().unwrap(), base.as_bytes());

        let result = super::update(None)?;
        assert_eq!(result, crate::UpdateStatus::UpdateInstalled);

        // After successful install, the compressed download bytes are
        // gone (record_install_complete deletes them) and the patch's
        // state.json reads `Installed`.
        let patch_dir = tmp_dir.path().join("patches/1");
        assert!(!tmp_dir.path().join("downloads/1").exists());
        assert!(patch_dir.join("dlc.vmcode").exists());
        let state: crate::cache::lifecycle::PatchState =
            crate::cache::disk_io::read(&patch_dir.join("state.json")).unwrap();
        assert!(matches!(
            state,
            crate::cache::lifecycle::PatchState::Installed { .. }
        ));

        Ok(())
    }

    #[serial]
    #[test]
    fn update_fails_on_download_size_mismatch() -> anyhow::Result<()> {
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, None);

        let base = "hello world";
        let apk_path = tmp_dir.path().join("base.apk");
        crate::test_utils::write_fake_apk(apk_path.to_str().unwrap(), base.as_bytes());

        testing_set_network_hooks(
            |_url, _request| {
                Ok(PatchCheckResponse {
                    authentication: None,
                    patch_available: true,
                    patch: Some(Patch {
                        number: 1,
                        hash: "abc123".to_string(),
                        download_url: "http://example.com/patch/1".to_string(),
                        hash_signature: None,
                        encryption: None,
                    }),
                    rolled_back_patch_numbers: None,
                })
            },
            |_url, dest: &Path, _resume_from: u64| {
                // Write 10 bytes but claim the server said 9999.
                let data = vec![0u8; 10];
                std::fs::write(dest, &data)?;
                Ok(crate::network::DownloadResult {
                    total_bytes: 10,
                    content_length: Some(9999),
                })
            },
            |_url, _event| Ok(()),
        );

        let result = super::update(None);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("Download size mismatch"),
            "Expected size mismatch error, got: {err}"
        );

        // Server contract violation: the in-progress download was
        // forgotten entirely (uninstall_patch). The next attempt starts
        // fresh.
        assert!(!tmp_dir.path().join("patches/1").exists());

        // Verify a PatchUpdateFailure event was queued.
        with_state(|state| {
            let events = state.copy_events(10);
            assert_eq!(events.len(), 1, "expected one queued event");
            assert_eq!(
                events[0].identifier,
                crate::events::EventType::PatchUpdateFailure
            );
            assert_eq!(events[0].patch_number, 1);
            let message = events[0].message.as_ref().unwrap();
            assert!(
                message.starts_with("update_failure: patch 1 failed"),
                "unexpected message: {message}"
            );
            assert!(
                message.contains("Download size mismatch"),
                "message should contain error detail: {message}"
            );
            // A size mismatch is a server contract violation, so the event
            // carries the structured `server` category (not baked into message).
            assert_eq!(
                events[0].failure_category.as_deref(),
                Some("server"),
                "expected server category on the failure event"
            );
            Ok(())
        })?;

        Ok(())
    }

    // cspell:ignore outform dgst
    // A throwaway RSA key pair made for these tests (only the public half is
    // kept), as `patch_public_key` expects it: base64 DER `RSAPublicKey`.
    //   openssl genrsa -out k.pem 2048
    //   openssl rsa -in k.pem -RSAPublicKey_out -outform DER | base64
    const TEST_PUBLIC_KEY: &str = "MIIBCgKCAQEArCQP+TK07V2b/Oux0AlNIQQ+A4j3dY2A8ITpjrQ+g2x0uv1vTLnX/ykLPwD8LFyS2PupJYUVtG6Djm+UCdoeNCX35+Layveax1dv0p4N/R2Xnhm9DYx/WSbI5HE6hZ4okduTWlkHZXS63WK56vQFHzXkzuQqiMQmcFFv2oDF2lQ/kwHCPqhDYPH5Oy0hILBmu88xQhZUs5DqV/vJz0T+r9PYvYaAvrS1g3v+kwTG7vKUJ1HAm6mZekrUVrdNogbBtPPBVvnhnSWFDPzCZ4mQbWyQfKQVszUOCLS84QPZFgAkAzmeouYfuJnT2sIk6syEk9eVaiYhIdds5nNNZsopYwIDAQAB";
    // Hash of "hello tests", the result of applying `HELLO_TESTS_PATCH`
    // to the base "hello world".
    const HELLO_TESTS_HASH: &str =
        "bb8f1d041a5cdc259055afe9617136799543e0a7a86f86db82f8c1fadbd8cc45";
    // `printf %s $HELLO_TESTS_HASH | openssl dgst -sha256 -sign k.pem | base64`
    const HELLO_TESTS_SIGNATURE: &str = "lzJx8h1RT9lgHU+whC15OwDVRRjPNxomt0YwNTAil69J8+SNHzrU204827GzdYy81PZMVvKLLoW6FHlHmz/fzZ+0QkXpPyg+Lln7vBn6rM2BM6F5rwacg9TPCwmQwZC0eF5g3o9of9HdIb/1M69QM8z05JcdohaV42Um7BdHNQZt9W5Td7LuYbBEfyX6q0bO8YlbXNzzyANFudD/OCJLRCiDBkSHHO6+SmQZtUlapRMf2q1/4FAVGclAtc0yfD5pdD0EURECW30UATMGRXluPn+5vf8kqn8o2whu6pvqC0PMQqBLF7MGcz3hdB+wWqERB+NLx+HqpYTpgfhlzAb/pg==";
    // The same key's signature over a different hash (64 zeros), so it fails
    // to verify for `HELLO_TESTS_HASH`.
    const WRONG_MESSAGE_SIGNATURE: &str = "iybpSSyEEpwJ7ta5Tma1R/caW1bnLcijYaVpIBUdH9I7dv75M0ekPXFMpdv3NfYcptOFRhz3Ht9+qd+nCy0+9isOGHyK6piiu9VGv5ScRuk2oP5ZiSRWZTtwzbIKOQ5LysSqFsD1/+GMkzRWCAwpSQu9bD57/uPtZgs6fy0qFp7pZ+1lkXCI/d9MX7657MhdQYlrrPImBUwCTztzyJ9nDVt23xZfSBBteseXCXXhGQ8nS9CYycQSQkLwrG6hTLixO0kOAVDGN9P5mKb1EXKaEao+lSET8nBysmEqTlt40xjOHN19ymtWw5Xr2Gw2yTNDH6AIQNs7mziMDiLX+Jg7CA==";
    // Generated by `string_patch "hello world" "hello tests"`.
    const HELLO_TESTS_PATCH: [u8; 31] = [
        40, 181, 47, 253, 0, 128, 177, 0, 0, 223, 177, 0, 0, 0, 16, 0, 0, 6, 0, 0, 0, 0, 0, 0, 5,
        116, 101, 115, 116, 115, 0,
    ];

    // Network hooks are plain `fn`s, so the tests reach them through statics
    // (these tests are `#[serial]`).
    static OFFERED_SIGNATURE: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
    static DOWNLOADS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    /// Initializes the updater with `extra_yaml` and a server offering patch
    /// 1 ("hello world" → "hello tests") signed with `hash_signature`.
    fn init_offering_signature(tmp_dir: &TempDir, extra_yaml: &str, hash_signature: Option<&str>) {
        init_for_testing_with_yaml(tmp_dir, None, extra_yaml);
        let apk_path = tmp_dir.path().join("base.apk");
        crate::test_utils::write_fake_apk(apk_path.to_str().unwrap(), b"hello world");

        *OFFERED_SIGNATURE.lock().unwrap() = hash_signature.map(String::from);
        DOWNLOADS.store(0, std::sync::atomic::Ordering::SeqCst);
        testing_set_network_hooks(
            |_url, _request| {
                Ok(PatchCheckResponse {
                    authentication: None,
                    patch_available: true,
                    patch: Some(Patch {
                        number: 1,
                        hash: HELLO_TESTS_HASH.to_string(),
                        download_url: "http://example.com/patch/1".to_string(),
                        hash_signature: OFFERED_SIGNATURE.lock().unwrap().clone(),
                        encryption: None,
                    }),
                    rolled_back_patch_numbers: None,
                })
            },
            |_url, dest: &Path, _resume_from: u64| {
                DOWNLOADS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                std::fs::write(dest, HELLO_TESTS_PATCH)?;
                Ok(crate::network::DownloadResult {
                    total_bytes: HELLO_TESTS_PATCH.len() as u64,
                    content_length: Some(HELLO_TESTS_PATCH.len() as u64),
                })
            },
            |_url, _event| Ok(()),
        );
    }

    fn signing_yaml(mode: &str) -> String {
        format!("\npatch_public_key: {TEST_PUBLIC_KEY}\npatch_verification: {mode}")
    }

    fn assert_installed_and_bootable() -> anyhow::Result<()> {
        super::validate_next_boot_patch()?;
        super::with_mut_state(|state| {
            assert_eq!(state.next_boot_patch().map(|p| p.number), Some(1));
            Ok(())
        })
    }

    /// An unverifiable offer is refused before download, the refused pair is
    /// tombstoned, one `invalid_signature` event is queued, and the next
    /// check skips the same offer quietly.
    fn assert_refused(
        tmp_dir: &TempDir,
        result: anyhow::Result<crate::UpdateStatus>,
        offered: Option<&str>,
        expected_cause: &str,
    ) -> anyhow::Result<()> {
        let err = result.expect_err("an unverifiable patch must not install");
        assert_eq!(
            super::classify_failure(&err),
            super::FailureCategory::InvalidSignature
        );
        assert!(
            format!("{err:#}").contains(expected_cause),
            "unexpected error: {err:#}"
        );
        assert_eq!(DOWNLOADS.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(!tmp_dir.path().join("patches/1/download").exists());
        assert!(!tmp_dir.path().join("patches/1/dlc.vmcode").exists());
        super::with_mut_state(|state| {
            assert_eq!(state.next_boot_patch(), None);
            assert_eq!(
                state.lifecycle_mut().read_state(1),
                Some(crate::cache::lifecycle::PatchState::Bad {
                    reason: super::BadReason::InvalidSignature,
                    hash: Some(HELLO_TESTS_HASH.to_string()),
                    signature: offered.map(String::from),
                    size: None,
                })
            );
            let events = state.copy_events(10);
            assert_eq!(events.len(), 1, "expected one queued event");
            assert_eq!(
                events[0].failure_category.as_deref(),
                Some("invalid_signature")
            );
            Ok(())
        })?;

        // The same offer again is skipped without a new failure event.
        assert_eq!(super::update(None)?, crate::UpdateStatus::UpdateIsBadPatch);
        assert_eq!(DOWNLOADS.load(std::sync::atomic::Ordering::SeqCst), 0);
        super::with_state(|state| {
            assert!(state
                .copy_events(10)
                .iter()
                .all(|e| e.failure_category.is_none()));
            Ok(())
        })
    }

    #[serial]
    #[test]
    fn signature_is_checked_at_install_in_every_mode() -> anyhow::Result<()> {
        for mode in ["install_only", "strict"] {
            // A valid signature installs, and boots (Strict re-verifies).
            let tmp_dir = TempDir::new().unwrap();
            init_offering_signature(&tmp_dir, &signing_yaml(mode), Some(HELLO_TESTS_SIGNATURE));
            assert_eq!(
                super::update(None)?,
                crate::UpdateStatus::UpdateInstalled,
                "{mode}"
            );
            assert_installed_and_bootable()?;

            for (offered, cause) in [
                (Some(WRONG_MESSAGE_SIGNATURE), "Patch signature is invalid"),
                (None, "Patch signature is missing"),
            ] {
                let tmp_dir = TempDir::new().unwrap();
                init_offering_signature(&tmp_dir, &signing_yaml(mode), offered);
                let result = super::update(None);
                assert_refused(&tmp_dir, result, offered, cause)?;
            }
        }
        Ok(())
    }

    #[serial]
    #[test]
    fn signature_is_ignored_when_signing_is_off() -> anyhow::Result<()> {
        // No `patch_public_key`: whatever the server sends is not checked.
        let tmp_dir = TempDir::new().unwrap();
        init_offering_signature(&tmp_dir, "", Some(WRONG_MESSAGE_SIGNATURE));
        assert_eq!(super::update(None)?, crate::UpdateStatus::UpdateInstalled);
        assert_installed_and_bootable()
    }

    #[serial]
    #[test]
    fn refusal_discards_an_earlier_download_of_the_patch() -> anyhow::Result<()> {
        // A partial download recorded under the genuine signature is on disk
        // when a re-offer arrives with a bad one; the refusal removes it.
        let tmp_dir = TempDir::new().unwrap();
        init_offering_signature(
            &tmp_dir,
            &signing_yaml("install_only"),
            Some(WRONG_MESSAGE_SIGNATURE),
        );
        super::with_mut_state(|state| {
            state.lifecycle_mut().record_download_started(
                1,
                "http://example.com/patch/1",
                HELLO_TESTS_HASH,
                Some(HELLO_TESTS_SIGNATURE),
            )
        })?;
        let partial = tmp_dir.path().join("patches/1/download");
        std::fs::write(&partial, &HELLO_TESTS_PATCH[..10])?;

        let result = super::update(None);
        assert_refused(
            &tmp_dir,
            result,
            Some(WRONG_MESSAGE_SIGNATURE),
            "Patch signature is invalid",
        )
    }

    #[serial]
    #[test]
    fn boot_validation_reports_a_signature_refusal() -> anyhow::Result<()> {
        // Strict mode re-verifies the installed bytes at boot. Bytes changed
        // on disk after install fail it: the patch is dropped and one
        // `invalid_signature` event says why, where before nothing did.
        let tmp_dir = TempDir::new().unwrap();
        init_offering_signature(
            &tmp_dir,
            &signing_yaml("strict"),
            Some(HELLO_TESTS_SIGNATURE),
        );
        assert_eq!(super::update(None)?, crate::UpdateStatus::UpdateInstalled);
        let artifact = tmp_dir.path().join("patches/1/dlc.vmcode");
        let mut bytes = std::fs::read(&artifact)?;
        bytes[0] ^= 0xff;
        std::fs::write(&artifact, bytes)?;
        super::with_mut_state(|state| state.clear_events())?;

        let err = super::validate_next_boot_patch().expect_err("tampered patch must not boot");
        assert_eq!(
            super::classify_failure(&err),
            super::FailureCategory::InvalidSignature
        );
        super::with_mut_state(|state| {
            assert_eq!(state.next_boot_patch(), None);
            let events = state.copy_events(10);
            assert_eq!(events.len(), 1, "expected one queued event");
            assert_eq!(events[0].identifier, EventType::PatchUpdateFailure);
            assert_eq!(events[0].patch_number, 1);
            assert_eq!(
                events[0].failure_category.as_deref(),
                Some("invalid_signature")
            );
            let message = events[0].message.as_deref().unwrap_or_default();
            assert!(
                message.starts_with("boot_validation: patch 1 failed"),
                "{message}"
            );
            Ok(())
        })?;

        // The patch is now known bad, so the next boot validates nothing
        // and reports nothing more.
        super::with_mut_state(|state| state.clear_events())?;
        super::validate_next_boot_patch()?;
        super::with_state(|state| {
            assert!(state.copy_events(10).is_empty());
            Ok(())
        })
    }

    #[serial]
    #[test]
    fn boot_validation_categorizes_other_failures_apart_from_signatures() -> anyhow::Result<()> {
        // A valid patch boots without an event; a truncated one is dropped
        // and reported, but not as a signature refusal.
        let tmp_dir = TempDir::new().unwrap();
        init_offering_signature(
            &tmp_dir,
            &signing_yaml("strict"),
            Some(HELLO_TESTS_SIGNATURE),
        );
        assert_eq!(super::update(None)?, crate::UpdateStatus::UpdateInstalled);
        super::with_mut_state(|state| state.clear_events())?;
        super::validate_next_boot_patch()?;
        super::with_state(|state| {
            assert!(state.copy_events(10).is_empty());
            Ok(())
        })?;

        let artifact = tmp_dir.path().join("patches/1/dlc.vmcode");
        let bytes = std::fs::read(&artifact)?;
        std::fs::write(&artifact, &bytes[..bytes.len() - 1])?;
        assert!(super::validate_next_boot_patch().is_err());
        super::with_state(|state| {
            let events = state.copy_events(10);
            assert_eq!(events.len(), 1, "expected one queued event");
            assert_eq!(events[0].failure_category.as_deref(), Some("unknown"));
            Ok(())
        })
    }

    #[serial]
    #[test]
    fn refused_signature_does_not_block_a_genuine_patch() -> anyhow::Result<()> {
        // Only the refused (hash, signature) pair is tombstoned: the genuine
        // patch 1 offered afterwards installs.
        let tmp_dir = TempDir::new().unwrap();
        init_offering_signature(
            &tmp_dir,
            &signing_yaml("install_only"),
            Some(WRONG_MESSAGE_SIGNATURE),
        );
        assert!(super::update(None).is_err());
        *OFFERED_SIGNATURE.lock().unwrap() = Some(HELLO_TESTS_SIGNATURE.to_string());
        assert_eq!(super::update(None)?, crate::UpdateStatus::UpdateInstalled);
        assert_installed_and_bootable()
    }

    #[test]
    fn truncate_error_message_short() {
        let msg = super::truncate_error_message("short error");
        assert_eq!(msg, "short error");
    }

    #[test]
    fn truncate_error_message_long() {
        let long = "x".repeat(300);
        let msg = super::truncate_error_message(&long);
        assert_eq!(msg.len(), 256);
        assert!(msg.ends_with("..."));
    }

    #[test]
    fn truncate_error_message_cuts_on_char_boundary() {
        // 'é' is two bytes, so byte 253 falls inside a character.
        let long = "é".repeat(200);
        assert!(!long.is_char_boundary(253));
        let msg = super::truncate_error_message(&long);
        assert_eq!(msg, format!("{}...", "é".repeat(126)));
    }

    fn config_with_dirs(
        storage: &str,
        code_cache: &str,
        libapp: &str,
    ) -> crate::config::UpdateConfig {
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, None);
        let mut config = with_config(|config| Ok(config.clone())).unwrap();
        config.storage_dir = std::path::PathBuf::from(storage);
        config.download_dir = std::path::PathBuf::from(code_cache).join("downloads");
        config.libapp_path = std::path::PathBuf::from(libapp);
        config
    }

    // Unix paths are only absolute off Windows.
    #[cfg(not(windows))]
    #[serial]
    #[test]
    fn relativize_paths_replaces_updater_directories() {
        let config = config_with_dirs(
            "/var/mobile/Containers/Data/Application/ABCD-1234/Library/Application Support/shorebird",
            "/var/mobile/Containers/Data/Application/ABCD-1234/Library/Caches",
            "/private/var/containers/Bundle/Application/EF56-7890/Runner.app/Frameworks/App.framework/App",
        );
        let msg = "Failed to read file '/var/mobile/Containers/Data/Application/ABCD-1234/Library/Application Support/shorebird/patches/1/dlc.vmcode': denied; \
            Failed to write to file '/var/mobile/Containers/Data/Application/ABCD-1234/Library/Caches/downloads/1': full; \
            Path: \"/private/var/containers/Bundle/Application/EF56-7890/Runner.app/Frameworks/App.framework/App\"";
        let relative = super::relativize_paths(msg, &config);
        let expected_app = if cfg!(target_os = "android") {
            "Path: \"<app>\""
        } else {
            "Path: \"<app>/App\""
        };
        assert_eq!(
            relative,
            format!(
                "Failed to read file '<storage>/patches/1/dlc.vmcode': denied; \
            Failed to write to file '<code_cache>/downloads/1': full; \
            {expected_app}"
            )
        );
        assert!(!relative.contains("ABCD-1234"));
        assert!(!relative.contains("EF56-7890"));
    }

    // Windows paths are only absolute on Windows, which CI runs.
    #[cfg(windows)]
    #[serial]
    #[test]
    fn relativize_paths_replaces_windows_paths() {
        let config = config_with_dirs(
            r"C:\Users\jane.doe\AppData\Roaming\com.example",
            r"C:\Users\jane.doe\AppData\Local\com.example",
            r"C:\Program Files\Example\data\app.so",
        );
        let msg = r#"failed to deserialize from "C:\\Users\\jane.doe\\AppData\\Roaming\\com.example\\state.json"; Failed to read file 'C:\Users\jane.doe\AppData\Local\com.example\downloads\1'; Failed to read file 'C:\Program Files\Example\data\app.so'"#;
        let relative = super::relativize_paths(msg, &config);
        assert_eq!(
            relative,
            r#"failed to deserialize from "<storage>\\state.json"; Failed to read file '<code_cache>\downloads\1'; Failed to read file '<app>\app.so'"#
        );
    }

    #[cfg(not(windows))]
    #[serial]
    #[test]
    fn relativize_paths_replaces_debug_escaped_paths() {
        // Debug escapes a backslash, so the Debug form differs from Display.
        let config = config_with_dirs(r"/home/jane\doe/storage", "/cache", "/app/libapp.so");
        let msg = r#"failed to deserialize from "/home/jane\\doe/storage/state.json"; Failed to read file '/home/jane\doe/storage/patches/1'"#;
        let relative = super::relativize_paths(msg, &config);
        assert_eq!(
            relative,
            r#"failed to deserialize from "<storage>/state.json"; Failed to read file '<storage>/patches/1'"#
        );
    }

    #[serial]
    #[test]
    fn relativize_paths_skips_filesystem_root() {
        let config = config_with_dirs("/", "/", "/libapp.so");
        let msg = "Failed to read file '/patches/1': denied";
        assert_eq!(super::relativize_paths(msg, &config), msg);
    }

    #[serial]
    #[test]
    fn relativize_paths_skips_relative_directories() {
        let config = config_with_dirs(".", "cache", "./libapp.so");
        let msg = "Failed to read file '/data/app.so': x.y";
        assert_eq!(super::relativize_paths(msg, &config), msg);
    }

    #[serial]
    #[test]
    fn update_succeeds_when_content_length_unknown() -> anyhow::Result<()> {
        // When the server doesn't provide Content-Length (content_length: None),
        // the size check should be skipped and the update should proceed.
        let mut server = mockito::Server::new();
        let download_url = format!("{}/patch/1", server.url());
        let check_response = PatchCheckResponse {
            authentication: None,
            patch_available: true,
            patch: Some(Patch {
                number: 1,
                download_url: download_url.to_string(),
                hash: "bb8f1d041a5cdc259055afe9617136799543e0a7a86f86db82f8c1fadbd8cc45"
                    .to_string(),
                hash_signature: None,
                encryption: None,
            }),
            rolled_back_patch_numbers: None,
        };
        let check_response_body = serde_json::to_string(&check_response).unwrap();
        let _ = server
            .mock("POST", "/api/v1/patches/check")
            .with_status(200)
            .with_body(check_response_body)
            .create();
        // Serve without Content-Length by using chunked transfer.
        let _ = server
            .mock("GET", "/patch/1")
            .with_status(200)
            .with_body(
                // Generated by `string_patch "hello world" "hello tests"`
                [
                    40, 181, 47, 253, 0, 128, 177, 0, 0, 223, 177, 0, 0, 0, 16, 0, 0, 6, 0, 0, 0,
                    0, 0, 0, 5, 116, 101, 115, 116, 115, 0,
                ],
            )
            .create();
        let _ = server
            .mock("POST", "/api/v1/patches/events")
            .with_status(201)
            .create();
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, Some(&server.url()));

        let base = "hello world";
        let apk_path = tmp_dir.path().join("base.apk");
        crate::test_utils::write_fake_apk(apk_path.to_str().unwrap(), base.as_bytes());

        let result = super::update(None)?;
        assert_eq!(result, crate::UpdateStatus::UpdateInstalled);

        Ok(())
    }

    #[serial]
    #[test]
    fn update_resumes_partial_download() -> anyhow::Result<()> {
        // This test verifies that if a partial download + sidecar exist from a
        // prior attempt, the updater sends a Range header to resume.
        let mut server = mockito::Server::new();
        let download_url = format!("{}/patch/1", server.url());
        // Generated by `string_patch "hello world" "hello tests"`
        let patch_bytes: Vec<u8> = vec![
            40, 181, 47, 253, 0, 128, 177, 0, 0, 223, 177, 0, 0, 0, 16, 0, 0, 6, 0, 0, 0, 0, 0, 0,
            5, 116, 101, 115, 116, 115, 0,
        ];
        let split_at = 10;
        let first_part = &patch_bytes[..split_at];
        let second_part = &patch_bytes[split_at..];

        let check_response = PatchCheckResponse {
            authentication: None,
            patch_available: true,
            patch: Some(Patch {
                number: 1,
                download_url: download_url.to_string(),
                hash: "bb8f1d041a5cdc259055afe9617136799543e0a7a86f86db82f8c1fadbd8cc45"
                    .to_string(),
                hash_signature: None,
                encryption: None,
            }),
            rolled_back_patch_numbers: None,
        };
        let check_response_body = serde_json::to_string(&check_response).unwrap();
        let _ = server
            .mock("POST", "/api/v1/patches/check")
            .with_status(200)
            .with_body(&check_response_body)
            .create();
        // Serve only the remaining bytes with 206 and Content-Range.
        let _ = server
            .mock("GET", "/patch/1")
            .match_header("Range", format!("bytes={split_at}-").as_str())
            .with_status(206)
            .with_header(
                "Content-Range",
                &format!(
                    "bytes {}-{}/{}",
                    split_at,
                    patch_bytes.len() - 1,
                    patch_bytes.len()
                ),
            )
            .with_body(second_part)
            .create();
        let _ = server
            .mock("POST", "/api/v1/patches/events")
            .with_status(201)
            .create();

        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, Some(&server.url()));

        let base = "hello world";
        let apk_path = tmp_dir.path().join("base.apk");
        write_fake_apk(apk_path.to_str().unwrap(), base.as_bytes());

        // Simulate a prior partial download: write the first 10 bytes
        // (in the cache-rooted download dir) and a Downloading
        // state.json (in the persistent state-rooted patch dir) that
        // points at the same URL/hash.
        let patch_dir = tmp_dir.path().join("patches/1");
        fs::create_dir_all(&patch_dir).unwrap();
        let downloads_dir = tmp_dir.path().join("downloads");
        fs::create_dir_all(&downloads_dir).unwrap();
        fs::write(downloads_dir.join("1"), first_part).unwrap();
        crate::cache::disk_io::write(
            &crate::cache::lifecycle::PatchState::Downloading {
                url: download_url.to_string(),
                hash: "bb8f1d041a5cdc259055afe9617136799543e0a7a86f86db82f8c1fadbd8cc45"
                    .to_string(),
                signature: None,
            },
            &patch_dir.join("state.json"),
        )
        .unwrap();

        // Run update — should resume from byte 10.
        let result = super::update(None)?;
        assert_eq!(result, crate::UpdateStatus::UpdateInstalled);

        // Verify the patched file was written correctly.
        crate::updater::with_mut_state(|state| {
            assert_eq!(state.next_boot_patch().unwrap().number, 1);
            Ok(())
        })?;

        Ok(())
    }

    #[serial]
    #[test]
    fn update_starts_fresh_when_url_changes() -> anyhow::Result<()> {
        let mut server = mockito::Server::new();
        let download_url = format!("{}/patch/1", server.url());
        let check_response = PatchCheckResponse {
            authentication: None,
            patch_available: true,
            patch: Some(Patch {
                number: 1,
                download_url: download_url.to_string(),
                hash: "bb8f1d041a5cdc259055afe9617136799543e0a7a86f86db82f8c1fadbd8cc45"
                    .to_string(),
                hash_signature: None,
                encryption: None,
            }),
            rolled_back_patch_numbers: None,
        };
        let check_response_body = serde_json::to_string(&check_response).unwrap();
        let _ = server
            .mock("POST", "/api/v1/patches/check")
            .with_status(200)
            .with_body(check_response_body)
            .create();
        // Full download (200), no Range header expected since URL changed.
        let _ = server
            .mock("GET", "/patch/1")
            .with_status(200)
            .with_body(
                // Generated by `string_patch "hello world" "hello tests"`
                [
                    40, 181, 47, 253, 0, 128, 177, 0, 0, 223, 177, 0, 0, 0, 16, 0, 0, 6, 0, 0, 0,
                    0, 0, 0, 5, 116, 101, 115, 116, 115, 0,
                ],
            )
            .create();
        let _ = server
            .mock("POST", "/api/v1/patches/events")
            .with_status(201)
            .create();
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, Some(&server.url()));

        let base = "hello world";
        let apk_path = tmp_dir.path().join("base.apk");
        write_fake_apk(apk_path.to_str().unwrap(), base.as_bytes());

        // Simulate prior partial download with a DIFFERENT URL.
        let patch_dir = tmp_dir.path().join("patches/1");
        fs::create_dir_all(&patch_dir).unwrap();
        let downloads_dir = tmp_dir.path().join("downloads");
        fs::create_dir_all(&downloads_dir).unwrap();
        fs::write(downloads_dir.join("1"), b"stale data from old url").unwrap();
        crate::cache::disk_io::write(
            &crate::cache::lifecycle::PatchState::Downloading {
                url: "http://old-cdn.example.com/patch/1".to_string(),
                hash: "hash_old".to_string(),
                signature: None,
            },
            &patch_dir.join("state.json"),
        )
        .unwrap();

        let result = super::update(None)?;
        assert_eq!(result, crate::UpdateStatus::UpdateInstalled);

        Ok(())
    }

    #[serial]
    #[test]
    fn no_config_lock_contention_when_waiting_for_patch_check() {
        static mut HAS_FINISHED_CONFIG: bool = false;

        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, None);

        // Set up the network hooks to sleep for 10 seconds on a patch check request
        let hooks = NetworkHooks {
            patch_check_request_fn: |_url, _request| {
                let patch_check_delay = std::time::Duration::from_secs(1);
                std::thread::sleep(patch_check_delay);

                // If we've obtained and released the config lock, this test has passed.
                if unsafe { HAS_FINISHED_CONFIG } {
                    return Ok(PatchCheckResponse {
                        authentication: None,
                        patch_available: false,
                        patch: None,
                        rolled_back_patch_numbers: None,
                    });
                }

                // If we have not yet finished with the config lock, this test has failed.
                unreachable!("If the test has not terminated before this, set_config is likely being blocked by a patch check request, which should not happen");
            },
            download_to_path_fn: Some(|_url, _dest: &Path, _resume_from: u64| {
                Ok(crate::network::DownloadResult {
                    total_bytes: 0,
                    content_length: None,
                })
            }),
            report_event_fn: |_url, _event| Ok(()),
        };

        testing_set_network_hooks(
            hooks.patch_check_request_fn,
            hooks.download_to_path_fn.unwrap(),
            hooks.report_event_fn,
        );

        // Invoke check_for_update to kick off a patch check request
        let _ = std::thread::spawn(|| crate::check_for_downloadable_update(None));

        // Call with_config to get the config lock. This should complete before the patch check request is resolved.
        let config_thread = std::thread::spawn(|| with_config(|_| Ok(())));

        assert!(config_thread.join().is_ok());

        unsafe { HAS_FINISHED_CONFIG = true };

        // Don't wait for the patch check thread. This test should finish more or less immediately
        // if with_config isn't waiting for the patch check thread. If it is waiting, this test will
        // take patch_check_delay (defined above) to complete and fail due to the unreachable!() in
        // the patch check callback.
    }
}

#[cfg(test)]
mod rollback_tests {
    use anyhow::Result;
    use serial_test::serial;
    use tempfile::TempDir;

    use crate::{
        network::PatchCheckResponse,
        test_utils::{install_fake_patch, write_fake_apk},
    };

    use super::{
        report_launch_start, report_launch_success, tests::init_for_testing, with_mut_state, Patch,
    };

    #[serial]
    #[test]
    fn check_for_update_does_not_overwrite_good_next_patch() -> Result<()> {
        // Reported in https://discord.com/channels/1030243211995791380/1446453671414992977

        // Scenario:
        // - Patch 1 is installed
        // - Patches 2 and 3 are rolled back
        // - Patch 4 is live and available to download

        // Checking for a downloadable update sets the next boot patch to the latest booted, even
        // though the next boot patch is not rolled back.

        let mut server = mockito::Server::new();
        let download_url = format!("{}/patch/4", server.url());
        let check_response = PatchCheckResponse {
            authentication: None,
            patch_available: true,
            patch: Some(Patch {
                number: 4,
                hash: "bb8f1d041a5cdc259055afe9617136799543e0a7a86f86db82f8c1fadbd8cc45"
                    .to_string(),
                download_url: download_url.to_string(),
                hash_signature: None,
                encryption: None,
            }),
            rolled_back_patch_numbers: Some(vec![3, 2]),
        };
        let check_response_body = serde_json::to_string(&check_response).unwrap();
        let _ = server
            .mock("POST", "/api/v1/patches/check")
            .with_status(200)
            .with_body(check_response_body)
            .create();
        let _ = server
            .mock("POST", "/api/v1/patches/events")
            .with_status(201)
            .create();
        let _ = server
            .mock("GET", "/patch/4")
            .with_status(200)
            .with_body(
                // Generated by `string_patch "hello world" "hello tests"`
                [
                    40, 181, 47, 253, 0, 128, 177, 0, 0, 223, 177, 0, 0, 0, 16, 0, 0, 6, 0, 0, 0,
                    0, 0, 0, 5, 116, 101, 115, 116, 115, 0,
                ],
            )
            .create();
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, Some(&server.url()));

        let base = "hello world";
        let apk_path = tmp_dir.path().join("base.apk");
        write_fake_apk(apk_path.to_str().unwrap(), base.as_bytes());

        install_fake_patch(1)?;

        report_launch_start()?;
        report_launch_success()?;

        let mut staging_update_check_result = crate::check_for_downloadable_update(None)?;
        assert!(staging_update_check_result);

        let stable_update_result: crate::UpdateStatus = crate::update(None)?;
        assert_eq!(stable_update_result, crate::UpdateStatus::UpdateInstalled);

        with_mut_state(|state| {
            let next_boot_patch = state.next_boot_patch();
            println!("next_boot_patch after update: {:?}", next_boot_patch);
            assert_eq!(state.next_boot_patch().map(|p| p.number), Some(4));
            Ok(())
        })?;

        staging_update_check_result = crate::check_for_downloadable_update(None)?;
        assert!(!staging_update_check_result);

        with_mut_state(|state| {
            assert_eq!(state.next_boot_patch().map(|p| p.number), Some(4));
            Ok(())
        })?;

        Ok(())
    }

    #[serial]
    #[test]
    fn does_not_roll_back_when_rolled_back_patches_is_empty() -> Result<()> {
        let mut server = mockito::Server::new();
        let check_response = PatchCheckResponse {
            authentication: None,
            patch_available: false,
            patch: None,
            rolled_back_patch_numbers: Some(vec![]),
        };
        let check_response_body = serde_json::to_string(&check_response).unwrap();
        let _ = server
            .mock("POST", "/api/v1/patches/check")
            .with_status(200)
            .with_body(check_response_body)
            .create();
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, Some(&server.url()));

        install_fake_patch(1)?;
        report_launch_start()?;
        report_launch_success()?;

        with_mut_state(|state| {
            assert_eq!(
                state.last_successfully_booted_patch().map(|p| p.number),
                Some(1)
            );
            assert_eq!(state.next_boot_patch().map(|p| p.number), Some(1));
            Ok(())
        })?;

        let update_result = crate::update(None);
        assert_eq!(update_result.unwrap(), crate::UpdateStatus::NoUpdate);

        Ok(())
    }

    /// If the next_boot_patch is rolled back, the updater should roll back to the release version
    /// if no other patches are available on disk.
    #[serial]
    #[test]
    fn rolls_back_from_current_patch_to_release() -> Result<()> {
        let mut server = mockito::Server::new();
        let check_response = PatchCheckResponse {
            authentication: None,
            patch_available: false,
            patch: None,
            rolled_back_patch_numbers: Some(vec![1]),
        };
        let check_response_body = serde_json::to_string(&check_response).unwrap();
        let _ = server
            .mock("POST", "/api/v1/patches/check")
            .with_status(200)
            .with_body(check_response_body)
            .create();
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, Some(&server.url()));

        install_fake_patch(1)?;
        report_launch_start()?;
        report_launch_success()?;

        with_mut_state(|state| {
            assert_eq!(state.next_boot_patch().map(|p| p.number), Some(1));
            Ok(())
        })?;

        crate::update(None)?;

        with_mut_state(|state| {
            assert!(state.next_boot_patch().is_none());
            Ok(())
        })?;

        Ok(())
    }

    /// If an older patch is provided by the patch check response, verify that we uninstall the
    /// rolled back patch and install the older patch specified by the patch check response.
    #[serial]
    #[test]
    fn rolls_back_to_previous_patch() -> Result<()> {
        let mut server = mockito::Server::new();
        let download_url = format!("{}/patch/1", server.url());
        let check_response = PatchCheckResponse {
            authentication: None,
            patch_available: true,
            patch: Some(Patch {
                number: 1,
                download_url: download_url.to_string(),
                // Generated by `string_patch "hello world" "hello tests"`
                hash: "bb8f1d041a5cdc259055afe9617136799543e0a7a86f86db82f8c1fadbd8cc45"
                    .to_string(),
                hash_signature: None,
                encryption: None,
            }),
            rolled_back_patch_numbers: Some(vec![2]),
        };
        let check_response_body = serde_json::to_string(&check_response).unwrap();
        let _ = server
            .mock("POST", "/api/v1/patches/check")
            .with_status(200)
            .with_body(check_response_body)
            .create();
        let _ = server
            .mock("GET", "/patch/1")
            .with_status(200)
            .with_body(
                // Generated by `string_patch "hello world" "hello tests"`
                [
                    40, 181, 47, 253, 0, 128, 177, 0, 0, 223, 177, 0, 0, 0, 16, 0, 0, 6, 0, 0, 0,
                    0, 0, 0, 5, 116, 101, 115, 116, 115, 0,
                ],
            )
            .create();
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, Some(&server.url()));

        // Install the base apk to allow the "downloaded" patch 1 to successfully inflate and install.
        let base = "hello world";
        let apk_path = tmp_dir.path().join("base.apk");
        write_fake_apk(apk_path.to_str().unwrap(), base.as_bytes());

        // Install patch 2, pretend we're starting to boot from it, but don't report success or failure
        // to ensure we still have patch 1 on disk.
        install_fake_patch(2)?;
        report_launch_start()?;
        report_launch_success()?;

        with_mut_state(|state| {
            assert_eq!(
                state.last_successfully_booted_patch().map(|p| p.number),
                Some(2)
            );
            assert_eq!(state.next_boot_patch().map(|p| p.number), Some(2));
            Ok(())
        })?;

        let update_result = crate::update(None);
        assert_eq!(update_result.unwrap(), crate::UpdateStatus::UpdateInstalled);

        with_mut_state(|state| {
            assert_eq!(state.next_boot_patch().map(|p| p.number), Some(1));
            Ok(())
        })?;

        Ok(())
    }
}

#[cfg(test)]
mod check_for_downloadable_update_tests {
    use std::vec;

    use anyhow::Result;
    use serial_test::serial;
    use tempfile::TempDir;

    use crate::{
        network::PatchCheckResponse, report_launch_failure, report_launch_start,
        report_launch_success, test_utils::install_fake_patch, updater::tests::init_for_testing,
        with_mut_state,
    };

    use super::Patch;

    fn mock_server(
        available_patch_number: Option<usize>,
        rolled_back_patch_numbers: Option<Vec<usize>>,
    ) -> mockito::ServerGuard {
        let mut server = mockito::Server::new();
        let check_response = PatchCheckResponse {
            authentication: None,
            patch_available: available_patch_number.is_some(),
            patch: available_patch_number.map(|number| Patch {
                number,
                hash: "#".to_string(),
                download_url: "download_url".to_string(),
                hash_signature: None,
                encryption: None,
            }),
            rolled_back_patch_numbers,
        };
        let check_response_body = serde_json::to_string(&check_response).unwrap();
        let _ = server
            .mock("POST", "/api/v1/patches/check")
            .with_status(200)
            .with_body(check_response_body)
            .create();
        server
    }

    #[serial]
    #[test]
    fn returns_false_if_no_patch_is_available() -> Result<()> {
        let server = mock_server(None, None);
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, Some(&server.url()));

        let is_update_available = crate::check_for_downloadable_update(None)?;
        assert!(!is_update_available);

        Ok(())
    }

    #[serial]
    #[test]
    fn returns_false_if_patch_is_already_installed() -> Result<()> {
        let patch_number = 1;
        let server = mock_server(Some(patch_number), None);
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, Some(&server.url()));

        install_fake_patch(patch_number)?;

        let is_update_available = crate::check_for_downloadable_update(None)?;
        assert!(!is_update_available);

        Ok(())
    }

    #[serial]
    #[test]
    fn returns_false_if_patch_is_known_bad() -> Result<()> {
        let patch_number = 1;
        let server = mock_server(Some(patch_number), None);
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, Some(&server.url()));

        install_fake_patch(patch_number)?;
        report_launch_start()?;
        report_launch_failure()?;

        let is_update_available = crate::check_for_downloadable_update(None)?;
        assert!(!is_update_available);

        Ok(())
    }

    #[serial]
    #[test]
    fn returns_true_if_patch_has_no_issues() -> Result<()> {
        let patch_number = 1;
        let server = mock_server(Some(patch_number), None);
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, Some(&server.url()));

        let is_update_available = crate::check_for_downloadable_update(None)?;
        assert!(is_update_available);

        Ok(())
    }

    #[serial]
    #[test]
    fn rolls_back_patches_if_needed() -> Result<()> {
        let patch_number = 1;
        let server = mock_server(None, Some(vec![patch_number]));
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, Some(&server.url()));

        install_fake_patch(patch_number)?;
        report_launch_start()?;
        report_launch_success()?;

        with_mut_state(|state| {
            assert_eq!(
                state.next_boot_patch().map(|p| p.number),
                Some(patch_number)
            );
            Ok(())
        })?;

        let is_update_available = crate::check_for_downloadable_update(None)?;
        assert!(!is_update_available);

        with_mut_state(|state| {
            assert!(state.next_boot_patch().map(|p| p.number).is_none());
            Ok(())
        })?;

        Ok(())
    }
}

/// Tests for state corruption and crash recovery scenarios.
///
/// These test what happens when the updater encounters corrupt or missing
/// state files — the most important "fail-open" safety net.
#[cfg(test)]
mod state_recovery_tests {
    use anyhow::Result;
    use serial_test::serial;
    use tempfile::TempDir;

    use crate::{
        report_launch_start, report_launch_success, test_utils::install_fake_patch,
        updater::tests::init_for_testing, with_mut_state, with_state,
    };

    /// When patches_state.json is corrupt, PatchManager should fall back to
    /// default (empty) state. The updater should still function — no panic,
    /// no boot from stale patch.
    #[serial]
    #[test]
    fn corrupt_patches_state_resets_to_empty() -> Result<()> {
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, None);

        // Install a patch and successfully boot it.
        install_fake_patch(1)?;
        report_launch_start()?;
        report_launch_success()?;

        with_mut_state(|state| {
            assert_eq!(state.next_boot_patch().map(|p| p.number), Some(1));
            Ok(())
        })?;

        // Corrupt the pointers.json file.
        let pointers_path = tmp_dir.path().join("pointers.json");
        assert!(
            pointers_path.exists(),
            "pointers.json should exist before we corrupt it"
        );
        std::fs::write(&pointers_path, "{{{{not json at all")?;

        // Reinitialize — should recover gracefully.
        init_for_testing(&tmp_dir, None);

        with_mut_state(|state| {
            // Corrupt pointers means we lose knowledge of which patch
            // to boot.
            assert!(
                state.next_boot_patch().is_none(),
                "Expected no next_boot_patch after state corruption"
            );
            Ok(())
        })?;

        Ok(())
    }

    /// When pointers.json is deleted but patch artifacts remain on disk,
    /// the updater should not try to boot from orphaned artifacts.
    #[serial]
    #[test]
    fn missing_patches_state_with_artifacts_on_disk() -> Result<()> {
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, None);

        install_fake_patch(1)?;
        report_launch_start()?;
        report_launch_success()?;

        // Delete pointers.json but leave per-patch artifacts.
        let pointers_path = tmp_dir.path().join("pointers.json");
        std::fs::remove_file(&pointers_path)?;

        // Reinitialize.
        init_for_testing(&tmp_dir, None);

        with_mut_state(|state| {
            // Without pointers, we shouldn't boot from any patch.
            assert!(state.next_boot_patch().is_none());
            assert!(state.last_successfully_booted_patch().is_none());
            Ok(())
        })?;

        Ok(())
    }

    /// When state.json (updater state) is truncated/empty, the updater should
    /// create fresh state with a new client_id rather than crash.
    #[serial]
    #[test]
    fn truncated_state_json_creates_fresh_state() -> Result<()> {
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, None);

        let original_client_id = with_state(|state| Ok(state.client_id()))?;
        assert!(!original_client_id.is_empty());

        // Truncate state.json to empty.
        let state_path = tmp_dir.path().join("state.json");
        assert!(
            state_path.exists(),
            "state.json should exist before we truncate it"
        );
        std::fs::write(&state_path, "")?;

        // Reinitialize.
        init_for_testing(&tmp_dir, None);

        let new_client_id = with_state(|state| Ok(state.client_id()))?;
        // A fresh state should have a new client_id (the old one was lost
        // along with the truncated file).
        assert!(!new_client_id.is_empty());
        assert_ne!(
            original_client_id, new_client_id,
            "Truncated state.json should generate a new client_id"
        );

        Ok(())
    }

    /// Simulates a crash during boot: currently_booting_patch is set in state
    /// but the patch artifact has been deleted from disk. The updater should
    /// mark it as bad and not try to boot from it.
    #[serial]
    #[test]
    fn crash_during_boot_with_missing_artifact() -> Result<()> {
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, None);

        install_fake_patch(1)?;
        // Start booting — sets currently_booting_patch.
        report_launch_start()?;

        with_state(|state| {
            assert_eq!(state.currently_booting_patch().map(|p| p.number), Some(1));
            Ok(())
        })?;

        // Simulate crash: delete the patch artifact but leave state intact.
        let patches_dir = tmp_dir.path().join("patches");
        assert!(
            patches_dir.exists(),
            "patches directory should exist before we delete it"
        );
        std::fs::remove_dir_all(&patches_dir)?;

        // Reinitialize — simulates process restart after crash.
        // Crash recovery happens during init.
        init_for_testing(&tmp_dir, None);

        with_mut_state(|state| {
            // The patch should be marked as bad (crash recovery detected it).
            assert!(state.is_known_bad_patch(1));
            // And there should be no next boot patch.
            assert!(state.next_boot_patch().is_none());
            Ok(())
        })?;

        Ok(())
    }

    /// After a crash during boot, the updater should queue a PatchInstallFailure
    /// event to report to the server on next update.
    #[serial]
    #[test]
    fn crash_during_boot_queues_failure_event() -> Result<()> {
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, None);

        install_fake_patch(1)?;
        report_launch_start()?;
        // Don't call report_launch_success — simulate crash.

        // Reinitialize.
        init_for_testing(&tmp_dir, None);

        with_state(|state| {
            let events = state.copy_events(10);
            assert_eq!(events.len(), 1);
            assert_eq!(
                events[0].identifier,
                crate::events::EventType::PatchInstallFailure
            );
            assert_eq!(events[0].patch_number, 1);
            let message = events[0].message.as_ref().unwrap();
            assert!(
                message.starts_with("crash_recovery: patch 1 failed to boot"),
                "unexpected message: {message}"
            );
            assert!(
                message.contains("detected_at="),
                "message should include detection time: {message}"
            );
            assert!(
                message.contains("boot_started_at="),
                "message should include boot start time: {message}"
            );
            assert!(
                message.contains("file_ok="),
                "message should include file status: {message}"
            );
            Ok(())
        })?;

        Ok(())
    }

    /// Crash recovery when the patch file was deleted before recovery runs.
    /// The message should report file_ok=false,file_missing.
    #[serial]
    #[test]
    fn crash_recovery_with_missing_file() -> Result<()> {
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, None);

        install_fake_patch(1)?;
        report_launch_start()?;

        // Delete the patch artifact to simulate file going missing.
        let patches_dir = tmp_dir.path().join("patches");
        std::fs::remove_dir_all(&patches_dir)?;

        // Reinitialize — triggers crash recovery.
        init_for_testing(&tmp_dir, None);

        with_state(|state| {
            let events = state.copy_events(10);
            assert_eq!(events.len(), 1);
            let message = events[0].message.as_ref().unwrap();
            assert!(
                message.contains("file_ok=false,file_missing"),
                "expected file_missing in message: {message}"
            );
            Ok(())
        })?;

        Ok(())
    }

    /// Crash recovery when boot_started_at is not set (old state file format).
    /// The boot_started_at field should be omitted from the message entirely.
    #[serial]
    #[test]
    fn crash_recovery_without_boot_timestamp() -> Result<()> {
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, None);

        install_fake_patch(1)?;
        report_launch_start()?;

        // Manually clear boot_started_at from the pointers file to
        // simulate an old state format that doesn't have this field.
        let pointers_path = tmp_dir.path().join("pointers.json");
        let json = std::fs::read_to_string(&pointers_path)?;
        let mut value: serde_json::Value = serde_json::from_str(&json)?;
        value.as_object_mut().unwrap().remove("boot_started_at");
        std::fs::write(&pointers_path, serde_json::to_string(&value)?)?;

        // Reinitialize — triggers crash recovery.
        init_for_testing(&tmp_dir, None);

        with_state(|state| {
            let events = state.copy_events(10);
            assert_eq!(events.len(), 1);
            let message = events[0].message.as_ref().unwrap();
            assert!(
                !message.contains("boot_started_at"),
                "expected boot_started_at to be omitted from message: {message}"
            );
            Ok(())
        })?;

        Ok(())
    }

    /// When a newer patch crashes during boot, it should be marked bad.
    /// The previously-good patch (patch 1) was booted successfully before
    /// patch 2 was installed, so crash recovery should mark only patch 2 bad.
    #[serial]
    #[test]
    fn crash_on_newer_patch_marks_it_bad() -> Result<()> {
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, None);

        // Install patch 1, boot it successfully.
        install_fake_patch(1)?;
        report_launch_start()?;
        report_launch_success()?;

        // Install patch 2 (newer), start booting it.
        install_fake_patch(2)?;
        report_launch_start()?;
        // Crash — don't report success.

        // Reinitialize: crash recovery marks patch 2 as bad.
        init_for_testing(&tmp_dir, None);

        with_mut_state(|state| {
            assert!(
                state.is_known_bad_patch(2),
                "Patch 2 should be marked bad after crash"
            );
            assert!(
                !state.is_known_bad_patch(1),
                "Patch 1 should not be marked bad — it booted successfully"
            );
            Ok(())
        })?;

        Ok(())
    }

    /// Verify that load_or_new_on_error preserves client_id even when
    /// patches_state.json is corrupt. The client_id lives in state.json,
    /// not patches_state.json.
    #[serial]
    #[test]
    fn corrupt_patches_state_preserves_client_id() -> Result<()> {
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, None);

        let original_client_id = with_state(|state| Ok(state.client_id()))?;

        // Install a patch so pointers.json gets written (it's lazy
        // otherwise — load_or_default doesn't write a file until a
        // pointer is set).
        install_fake_patch(1)?;

        // Corrupt pointers.json only.
        let pointers_path = tmp_dir.path().join("pointers.json");
        assert!(
            pointers_path.exists(),
            "pointers.json should exist before we corrupt it"
        );
        std::fs::write(&pointers_path, "corrupt")?;

        // Reinitialize — state.json is fine, so client_id should survive.
        init_for_testing(&tmp_dir, None);

        let preserved_client_id = with_state(|state| Ok(state.client_id()))?;
        assert_eq!(original_client_id, preserved_client_id);

        Ok(())
    }
}

/// Tests for download validation and error handling during the update flow.
#[cfg(test)]
mod download_validation_tests {
    use anyhow::Result;
    use serial_test::serial;
    use std::path::Path;
    use tempfile::TempDir;

    use crate::{
        network::{testing_set_network_hooks, DownloadResult, PatchCheckResponse},
        test_utils::write_fake_apk,
        updater::tests::init_for_testing,
        with_mut_state, Patch,
    };

    /// When the download hook returns an error, update() should propagate
    /// the error and not leave the updater in a broken state.
    #[serial]
    #[test]
    fn download_failure_propagates_error() -> Result<()> {
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, None);

        let base = "hello world";
        let apk_path = tmp_dir.path().join("base.apk");
        write_fake_apk(apk_path.to_str().unwrap(), base.as_bytes());

        testing_set_network_hooks(
            |_url, _request| {
                Ok(PatchCheckResponse {
                    authentication: None,
                    patch_available: true,
                    patch: Some(Patch {
                        number: 1,
                        hash: "abc123".to_string(),
                        download_url: "http://example.com/patch/1".to_string(),
                        hash_signature: None,
                        encryption: None,
                    }),
                    rolled_back_patch_numbers: None,
                })
            },
            |_url, _dest: &Path, _resume_from: u64| {
                anyhow::bail!("Network connection lost");
            },
            |_url, _event| Ok(()),
        );

        let result = crate::update(None);
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("Network connection lost"),);

        // Updater should still be functional — can try again.
        with_mut_state(|state| {
            assert!(state.next_boot_patch().is_none());
            Ok(())
        })?;

        Ok(())
    }

    /// When the download reports 0 bytes written (empty file), the inflate
    /// step should fail and the update should not succeed.
    #[serial]
    #[test]
    fn empty_download_fails_gracefully() -> Result<()> {
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, None);

        let base = "hello world";
        let apk_path = tmp_dir.path().join("base.apk");
        write_fake_apk(apk_path.to_str().unwrap(), base.as_bytes());

        testing_set_network_hooks(
            |_url, _request| {
                Ok(PatchCheckResponse {
                    authentication: None,
                    patch_available: true,
                    patch: Some(Patch {
                        number: 1,
                        hash: "abc123".to_string(),
                        download_url: "http://example.com/patch/1".to_string(),
                        hash_signature: None,
                        encryption: None,
                    }),
                    rolled_back_patch_numbers: None,
                })
            },
            |_url, dest: &Path, _resume_from: u64| {
                // Write an empty file.
                std::fs::write(dest, b"")?;
                Ok(DownloadResult {
                    total_bytes: 0,
                    content_length: Some(0),
                })
            },
            |_url, _event| Ok(()),
        );

        let result = crate::update(None);
        // Should fail during validation (empty file check), not panic.
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("empty"),
            "Expected 'empty' in error, got: {err}"
        );

        Ok(())
    }

    /// When the download writes garbage (not zstd), inflate should fail
    /// with a clear error rather than panicking.
    #[serial]
    #[test]
    fn non_zstd_download_fails_with_clear_error() -> Result<()> {
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, None);

        let base = "hello world";
        let apk_path = tmp_dir.path().join("base.apk");
        write_fake_apk(apk_path.to_str().unwrap(), base.as_bytes());

        testing_set_network_hooks(
            |_url, _request| {
                Ok(PatchCheckResponse {
                    authentication: None,
                    patch_available: true,
                    patch: Some(Patch {
                        number: 1,
                        hash: "abc123".to_string(),
                        download_url: "http://example.com/patch/1".to_string(),
                        hash_signature: None,
                        encryption: None,
                    }),
                    rolled_back_patch_numbers: None,
                })
            },
            |_url, dest: &Path, _resume_from: u64| {
                // Write non-zstd data.
                std::fs::write(dest, b"this is definitely not zstd compressed data!!")?;
                Ok(DownloadResult {
                    total_bytes: 45,
                    content_length: Some(45),
                })
            },
            |_url, _event| Ok(()),
        );

        let result = crate::update(None);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("valid zstd magic bytes"),
            "Expected zstd validation error, got: {err}"
        );

        Ok(())
    }

    /// When the server says patch_available=true but patch is None,
    /// update() should return BadServerResponse error.
    #[serial]
    #[test]
    fn patch_available_but_no_patch_object() -> Result<()> {
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, None);

        testing_set_network_hooks(
            |_url, _request| {
                Ok(PatchCheckResponse {
                    authentication: None,
                    patch_available: true,
                    patch: None, // Server says available but doesn't provide patch.
                    rolled_back_patch_numbers: None,
                })
            },
            |_url, _dest: &Path, _resume_from: u64| {
                panic!("Should not attempt download");
            },
            |_url, _event| Ok(()),
        );

        let result = crate::update(None);
        assert!(result.is_err());
        let err = result
            .unwrap_err()
            .downcast::<crate::UpdateError>()
            .unwrap();
        assert_eq!(err, crate::UpdateError::BadServerResponse);

        Ok(())
    }

    /// When the patch check request itself fails, update() should return
    /// an error without touching any state.
    #[serial]
    #[test]
    fn patch_check_network_failure() -> Result<()> {
        use crate::test_utils::install_fake_patch;

        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, None);

        install_fake_patch(1)?;

        testing_set_network_hooks(
            |_url, _request| {
                anyhow::bail!("DNS resolution failed");
            },
            |_url, _dest: &Path, _resume_from: u64| {
                panic!("Should not attempt download");
            },
            |_url, _event| Ok(()),
        );

        let result = crate::update(None);
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("DNS resolution failed"),);

        // Existing patch should still be intact.
        with_mut_state(|state| {
            assert_eq!(state.next_boot_patch().map(|p| p.number), Some(1));
            Ok(())
        })?;

        Ok(())
    }
}

/// Tests for roll_back_patches_if_needed, exercising the rollback path directly.
#[cfg(test)]
mod rollback_unit_tests {
    use anyhow::Result;
    use serial_test::serial;
    use tempfile::TempDir;

    use crate::{
        network::{testing_set_network_hooks, PatchCheckResponse, UNEXPECTED_DOWNLOAD},
        report_launch_start, report_launch_success,
        test_utils::install_fake_patch,
        updater::tests::init_for_testing,
        with_mut_state,
    };

    /// Rolling back a patch that was never installed should not error.
    #[serial]
    #[test]
    fn rollback_nonexistent_patch_is_noop() -> Result<()> {
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, None);

        testing_set_network_hooks(
            |_url, _request| {
                Ok(PatchCheckResponse {
                    authentication: None,
                    patch_available: false,
                    patch: None,
                    rolled_back_patch_numbers: Some(vec![99]),
                })
            },
            UNEXPECTED_DOWNLOAD,
            |_url, _event| Ok(()),
        );

        // Should not error even though patch 99 was never installed.
        let result = crate::update(None)?;
        assert_eq!(result, crate::UpdateStatus::NoUpdate);

        Ok(())
    }

    // Note: single-patch rollback is already covered by
    // rollback_tests::rolls_back_from_current_patch_to_release.

    /// Rolling back multiple patches at once should clear all of them.
    #[serial]
    #[test]
    fn rollback_multiple_patches() -> Result<()> {
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, None);

        // Install patch 1, boot successfully.
        install_fake_patch(1)?;
        report_launch_start()?;
        report_launch_success()?;

        // Install patch 2 on top.
        install_fake_patch(2)?;

        with_mut_state(|state| {
            assert_eq!(state.next_boot_patch().map(|p| p.number), Some(2));
            Ok(())
        })?;

        testing_set_network_hooks(
            |_url, _request| {
                Ok(PatchCheckResponse {
                    authentication: None,
                    patch_available: false,
                    patch: None,
                    // Roll back both patches.
                    rolled_back_patch_numbers: Some(vec![1, 2]),
                })
            },
            UNEXPECTED_DOWNLOAD,
            |_url, _event| Ok(()),
        );

        crate::update(None)?;

        with_mut_state(|state| {
            assert!(
                state.next_boot_patch().is_none(),
                "All patches rolled back — should fall back to base"
            );
            Ok(())
        })?;

        Ok(())
    }
}

/// Tests for download resume edge cases — the interaction between sidecar
/// state, partial files, and the server's Range support.
#[cfg(test)]
mod resume_edge_case_tests {
    use anyhow::Result;
    use serial_test::serial;
    use std::fs;
    use std::path::Path;
    use tempfile::TempDir;

    use crate::{
        network::{testing_set_network_hooks, DownloadResult, PatchCheckResponse},
        test_utils::write_fake_apk,
        updater::tests::init_for_testing,
        with_mut_state, Patch,
    };

    // The known-good patch bytes: `string_patch "hello world" "hello tests"`.
    const PATCH_BYTES: [u8; 31] = [
        40, 181, 47, 253, 0, 128, 177, 0, 0, 223, 177, 0, 0, 0, 16, 0, 0, 6, 0, 0, 0, 0, 0, 0, 5,
        116, 101, 115, 116, 115, 0,
    ];
    const PATCH_HASH: &str = "bb8f1d041a5cdc259055afe9617136799543e0a7a86f86db82f8c1fadbd8cc45";

    /// Helper: set up network hooks with a patch check returning patch 1,
    /// and a custom download function.
    fn setup_hooks_with_download(download_fn: crate::network::DownloadToPathFn) {
        testing_set_network_hooks(
            |_url, _request| {
                Ok(PatchCheckResponse {
                    authentication: None,
                    patch_available: true,
                    patch: Some(Patch {
                        number: 1,
                        hash: PATCH_HASH.to_string(),
                        download_url: "http://example.com/patch/1".to_string(),
                        hash_signature: None,
                        encryption: None,
                    }),
                    rolled_back_patch_numbers: None,
                })
            },
            download_fn,
            |_url, _event| Ok(()),
        );
    }

    /// When a sidecar exists from a prior attempt but the partial file has
    /// been deleted (e.g. by OS cache cleanup), the updater should start a
    /// fresh download (resume_from=0) rather than sending a bogus Range header.
    #[serial]
    #[test]
    fn sidecar_exists_but_partial_file_deleted() -> Result<()> {
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, None);

        let base = "hello world";
        let apk_path = tmp_dir.path().join("base.apk");
        write_fake_apk(apk_path.to_str().unwrap(), base.as_bytes());

        // Create the lifecycle state.json without a corresponding
        // partial file (the bytes were deleted out from under us).
        let patch_dir = tmp_dir.path().join("patches/1");
        fs::create_dir_all(&patch_dir)?;
        crate::cache::disk_io::write(
            &crate::cache::lifecycle::PatchState::Downloaded {
                url: "http://example.com/patch/1".to_string(),
                hash: PATCH_HASH.to_string(),
                signature: None,
                size: 31,
            },
            &patch_dir.join("state.json"),
        )?;
        // Note: patches/1/download itself does NOT exist — file was deleted.

        setup_hooks_with_download(|_url, dest: &Path, resume_from: u64| {
            // Should start fresh since partial file is missing.
            assert_eq!(
                resume_from, 0,
                "Expected fresh download (resume_from=0) when partial file is missing"
            );
            fs::write(dest, PATCH_BYTES)?;
            Ok(DownloadResult {
                total_bytes: PATCH_BYTES.len() as u64,
                content_length: Some(PATCH_BYTES.len() as u64),
            })
        });

        let result = crate::update(None)?;
        assert_eq!(result, crate::UpdateStatus::UpdateInstalled);

        Ok(())
    }

    /// When the server ignores the Range header and returns 200 with the
    /// full file (instead of 206), the download_to_path_default code should
    /// handle this by starting fresh. Here we test the updater still
    /// succeeds end-to-end in this scenario.
    #[serial]
    #[test]
    fn server_ignores_range_header_full_download_succeeds() -> Result<()> {
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, None);

        let base = "hello world";
        let apk_path = tmp_dir.path().join("base.apk");
        write_fake_apk(apk_path.to_str().unwrap(), base.as_bytes());

        // Pre-create a partial download (in cache-rooted downloads/)
        // and Downloading state.json (in state-rooted patches/).
        let patch_dir = tmp_dir.path().join("patches/1");
        fs::create_dir_all(&patch_dir)?;
        let downloads_dir = tmp_dir.path().join("downloads");
        fs::create_dir_all(&downloads_dir)?;
        fs::write(downloads_dir.join("1"), &PATCH_BYTES[..10])?;
        crate::cache::disk_io::write(
            &crate::cache::lifecycle::PatchState::Downloading {
                url: "http://example.com/patch/1".to_string(),
                hash: PATCH_HASH.to_string(),
                signature: None,
            },
            &patch_dir.join("state.json"),
        )?;

        setup_hooks_with_download(|_url, dest: &Path, _resume_from: u64| {
            // Simulate server ignoring Range: write the full file
            // (as download_to_path_default would on a 200 response).
            fs::write(dest, PATCH_BYTES)?;
            Ok(DownloadResult {
                total_bytes: PATCH_BYTES.len() as u64,
                content_length: Some(PATCH_BYTES.len() as u64),
            })
        });

        let result = crate::update(None)?;
        assert_eq!(result, crate::UpdateStatus::UpdateInstalled);

        with_mut_state(|state| {
            assert_eq!(state.next_boot_patch().map(|p| p.number), Some(1));
            Ok(())
        })?;

        Ok(())
    }

    /// When a download fails mid-transfer, the sidecar should remain so
    /// the next attempt can resume. Verify the sidecar survives the error.
    #[serial]
    #[test]
    fn failed_download_preserves_sidecar_for_retry() -> Result<()> {
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, None);

        let base = "hello world";
        let apk_path = tmp_dir.path().join("base.apk");
        write_fake_apk(apk_path.to_str().unwrap(), base.as_bytes());

        setup_hooks_with_download(|_url, dest: &Path, _resume_from: u64| {
            // Write partial data then fail.
            fs::write(dest, &PATCH_BYTES[..10])?;
            anyhow::bail!("Connection reset by peer");
        });

        let result = crate::update(None);
        assert!(result.is_err());

        // The lifecycle state.json was written before the download
        // started; both it (state-rooted) and the partial file
        // (cache-rooted) survive the network error so the next attempt
        // can resume.
        let patch_dir = tmp_dir.path().join("patches/1");
        assert!(
            patch_dir.join("state.json").exists(),
            "state.json should survive a download failure for retry"
        );
        assert!(
            tmp_dir.path().join("downloads/1").exists(),
            "Partial download should survive for resume"
        );

        Ok(())
    }

    /// After a failed download, a subsequent update attempt should be able
    /// to resume from the partial file left behind.
    #[serial]
    #[test]
    fn retry_after_failure_resumes_from_partial() -> Result<()> {
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, None);

        let base = "hello world";
        let apk_path = tmp_dir.path().join("base.apk");
        write_fake_apk(apk_path.to_str().unwrap(), base.as_bytes());

        // Use a const so closures don't capture a local variable.
        const SPLIT_AT: usize = 10;

        // First attempt: write partial data then fail.
        setup_hooks_with_download(|_url, dest: &Path, _resume_from: u64| {
            fs::write(dest, &PATCH_BYTES[..SPLIT_AT])?;
            anyhow::bail!("Connection timeout");
        });
        let _ = crate::update(None); // Expected to fail.

        // Second attempt: should resume from SPLIT_AT.
        setup_hooks_with_download(|_url, dest: &Path, resume_from: u64| {
            assert_eq!(
                resume_from, SPLIT_AT as u64,
                "Expected to resume from byte {SPLIT_AT}"
            );
            // Append remaining bytes.
            use std::io::{Seek, Write};
            let mut file = fs::OpenOptions::new().write(true).open(dest)?;
            file.seek(std::io::SeekFrom::Start(resume_from))?;
            file.write_all(&PATCH_BYTES[SPLIT_AT..])?;
            Ok(DownloadResult {
                total_bytes: PATCH_BYTES.len() as u64,
                content_length: Some(PATCH_BYTES.len() as u64),
            })
        });

        let result = crate::update(None)?;
        assert_eq!(result, crate::UpdateStatus::UpdateInstalled);

        Ok(())
    }

    /// When the downloaded bytes are unusable (e.g. non-zstd garbage that
    /// fails inflate), the next attempt must not try to resume from them —
    /// otherwise we'd hit the same failure on every cycle. Verify the
    /// download artifacts are cleaned up after a post-download failure.
    #[serial]
    #[test]
    fn inflate_failure_cleans_up_download_artifacts() -> Result<()> {
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, None);

        let base = "hello world";
        let apk_path = tmp_dir.path().join("base.apk");
        write_fake_apk(apk_path.to_str().unwrap(), base.as_bytes());

        setup_hooks_with_download(|_url, dest: &Path, _resume_from: u64| {
            // Write garbage that will fail zstd magic check during inflate.
            fs::write(dest, b"this is not zstd data and never will be xx")?;
            Ok(DownloadResult {
                total_bytes: 42,
                content_length: Some(42),
            })
        });

        let result = crate::update(None);
        assert!(result.is_err());

        // Inflate failure marks the patch Bad{InvalidPatchBytes}: the
        // tombstone state.json survives, but artifact files are gone so
        // the next attempt either short-circuits (Skip(KnownBad)) or
        // can re-download from a clean slate.
        let patch_dir = tmp_dir.path().join("patches/1");
        assert!(patch_dir.join("state.json").exists(), "tombstone preserved");
        assert!(
            !tmp_dir.path().join("downloads/1").exists(),
            "download artifact removed on inflate failure"
        );
        let state: crate::cache::lifecycle::PatchState =
            crate::cache::disk_io::read(&patch_dir.join("state.json")).unwrap();
        assert!(matches!(
            state,
            crate::cache::lifecycle::PatchState::Bad {
                reason: crate::cache::lifecycle::BadReason::InvalidPatchBytes,
                ..
            }
        ));

        Ok(())
    }

    /// Covers two scenarios that look identical on disk but used to manifest
    /// as the customer-reported 416 loop:
    ///
    /// 1. The app was killed between the download finishing and install
    ///    starting. The bytes are valid; we just need to install them.
    /// 2. A post-download step (inflate / hash / install) failed previously.
    ///
    /// Both leave the sidecar with `expected_size == file_size`. Resuming
    /// from that offset would send `Range: bytes=N-` for an N-byte file and
    /// get HTTP 416. Verify we skip the network request entirely and let the
    /// install path validate the existing bytes.
    #[serial]
    #[test]
    fn full_size_partial_skips_download_and_installs() -> Result<()> {
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, None);

        let base = "hello world";
        let apk_path = tmp_dir.path().join("base.apk");
        write_fake_apk(apk_path.to_str().unwrap(), base.as_bytes());

        // Simulate the post-download / pre-install state: full-size
        // download file (cache-rooted) plus a `Downloaded` state.json
        // (state-rooted).
        let patch_dir = tmp_dir.path().join("patches/1");
        fs::create_dir_all(&patch_dir)?;
        let downloads_dir = tmp_dir.path().join("downloads");
        fs::create_dir_all(&downloads_dir)?;
        fs::write(downloads_dir.join("1"), PATCH_BYTES)?;
        crate::cache::disk_io::write(
            &crate::cache::lifecycle::PatchState::Downloaded {
                url: "http://example.com/patch/1".to_string(),
                hash: PATCH_HASH.to_string(),
                signature: None,
                size: PATCH_BYTES.len() as u64,
            },
            &patch_dir.join("state.json"),
        )?;

        // The download hook must NOT be called — bytes are already on disk.
        testing_set_network_hooks(
            |_url, _request| {
                Ok(PatchCheckResponse {
                    authentication: None,
                    patch_available: true,
                    patch: Some(crate::Patch {
                        number: 1,
                        hash: PATCH_HASH.to_string(),
                        download_url: "http://example.com/patch/1".to_string(),
                        hash_signature: None,
                        encryption: None,
                    }),
                    rolled_back_patch_numbers: None,
                })
            },
            crate::network::UNEXPECTED_DOWNLOAD,
            |_url, _event| Ok(()),
        );

        let result = crate::update(None)?;
        assert_eq!(result, crate::UpdateStatus::UpdateInstalled);

        Ok(())
    }
}

#[cfg(test)]
mod multi_engine_tests {
    use anyhow::Result;
    use serial_test::serial;
    use tempfile::TempDir;

    use crate::{
        network::{testing_set_network_hooks, PatchCheckResponse, UNEXPECTED_DOWNLOAD},
        report_launch_start, report_launch_success,
        test_utils::install_fake_patch,
        updater::tests::init_for_testing,
        with_mut_state, with_state,
    };

    /// Sets up no-op network hooks so that the fire-and-forget thread spawned
    /// by `report_launch_success` completes instantly without network I/O.
    /// This prevents leaked threads from interfering with subsequent serial
    /// tests that use mock servers.
    fn set_noop_network_hooks() {
        testing_set_network_hooks(
            |_url, _request| {
                Ok(PatchCheckResponse {
                    authentication: None,
                    patch_available: false,
                    patch: None,
                    rolled_back_patch_numbers: None,
                })
            },
            UNEXPECTED_DOWNLOAD,
            |_url, _event| Ok(()),
        );
    }

    /// This test demonstrates what would happen if report_launch_start() is called multiple times.
    ///
    /// IMPORTANT: In production, this scenario does NOT occur because:
    /// - The C++ TryLoadFromPatch() in runtime/shorebird/patch_cache.cc uses std::once_flag
    /// - This ensures shorebird_report_launch_start() is only called once per process
    /// - The call happens right before the patched snapshot is actually loaded
    ///
    /// This test documents the Rust API behavior in isolation:
    /// If report_launch_start() IS called multiple times (e.g., from tests or custom embedders):
    ///
    /// Scenario:
    /// 1. Engine A: starts boot (sets currently_booting_patch)
    /// 2. Engine A: completes boot (clears currently_booting_patch)
    /// 3. Engine B: starts boot (RE-SETS currently_booting_patch)
    /// 4. Process is killed before Engine B completes
    /// 5. On restart, crash recovery sees currently_booting_patch set and marks patch as bad
    ///
    /// This would be a FALSE POSITIVE - the patch didn't actually fail.
    #[serial]
    #[test]
    fn multi_engine_false_positive_rollback() -> Result<()> {
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, None);
        set_noop_network_hooks();

        // Install a patch
        install_fake_patch(1)?;

        // Verify patch is installed and ready to boot
        with_mut_state(|state| {
            assert_eq!(state.next_boot_patch().map(|p| p.number), Some(1));
            assert!(state.currently_booting_patch().is_none());
            assert!(!state.is_known_bad_patch(1));
            Ok(())
        })?;

        // ========================================
        // Engine A: Full successful boot cycle
        // ========================================
        report_launch_start()?;

        with_state(|state| {
            // currently_booting_patch should be set
            assert_eq!(state.currently_booting_patch().map(|p| p.number), Some(1));
            Ok(())
        })?;

        report_launch_success()?;

        with_state(|state| {
            // After success, currently_booting_patch should be cleared
            assert!(state.currently_booting_patch().is_none());
            // And last_successfully_booted_patch should be set
            assert_eq!(
                state.last_successfully_booted_patch().map(|p| p.number),
                Some(1)
            );
            Ok(())
        })?;

        // ========================================
        // Engine B: Starts boot but process is killed
        // ========================================
        // In real scenario, this is another FlutterEngine in the same process
        // calling report_launch_start() after Engine A already finished.
        report_launch_start()?;

        with_state(|state| {
            // BUG: currently_booting_patch is now set AGAIN!
            // This is the root cause - Engine B re-set the flag.
            assert_eq!(state.currently_booting_patch().map(|p| p.number), Some(1));
            Ok(())
        })?;

        // Process is killed here (Engine B never calls report_launch_success)
        // We simulate this by reinitializing without completing Engine B's boot.

        // ========================================
        // New process: Crash recovery kicks in
        // ========================================
        init_for_testing(&tmp_dir, None);
        set_noop_network_hooks();

        // The patch should NOT be marked as bad (Engine A booted successfully!)
        // But when report_launch_start() is called multiple times at the Rust level,
        // the second call re-sets currently_booting_patch, causing a false positive.
        //
        // NOTE: The C++ fix in TryLoadFromPatch() uses std::once_flag to prevent
        // multiple calls, so this scenario cannot happen in production. This test
        // documents the Rust API behavior when called directly without that guard.
        with_mut_state(|state| {
            // When report_launch_start() is called multiple times without a guard,
            // the patch is incorrectly marked as known bad.
            assert!(
                state.is_known_bad_patch(1),
                "Expected patch to be marked bad when report_launch_start() called twice"
            );

            // The next_boot_patch is None because patch was marked as bad
            assert!(
                state.next_boot_patch().is_none(),
                "Expected next_boot_patch to be None after patch marked bad"
            );

            Ok(())
        })?;

        Ok(())
    }

    /// Test that interleaved start/success calls are handled correctly when
    /// successes come after all starts.
    ///
    /// Scenario: start_A, start_B, success_A, [crash]
    /// This works correctly because success_A clears the flag before the crash.
    ///
    /// NOTE: In production, the C++ std::once_flag in TryLoadFromPatch() prevents
    /// multiple report_launch_start() calls. This test documents Rust API behavior.
    #[serial]
    #[test]
    fn interleaved_boot_calls_success_clears_flag() -> Result<()> {
        let tmp_dir = TempDir::new().unwrap();
        init_for_testing(&tmp_dir, None);
        set_noop_network_hooks();

        install_fake_patch(1)?;

        // start_A
        report_launch_start()?;
        // start_B (simulated - same call, re-sets the same flag)
        report_launch_start()?;

        with_state(|state| {
            assert_eq!(state.currently_booting_patch().map(|p| p.number), Some(1));
            Ok(())
        })?;

        // success_A
        report_launch_success()?;

        with_state(|state| {
            // Flag is cleared by success_A
            assert!(state.currently_booting_patch().is_none());
            Ok(())
        })?;

        // Process killed here - success_B never called
        init_for_testing(&tmp_dir, None);
        set_noop_network_hooks();

        with_mut_state(|state| {
            // This should work correctly because success_A already cleared the flag
            assert!(!state.is_known_bad_patch(1));
            assert_eq!(state.next_boot_patch().map(|p| p.number), Some(1));
            Ok(())
        })?;

        Ok(())
    }
}

/// Regression tests asserting the patch-check request's `current_patch_number`
/// carries the running patch, not the boot breadcrumb (`currently_booting_patch`)
/// which `report_launch_success` clears before any patch check fires. Covers
/// both construction sites: `check_for_downloadable_update` and `update`.
#[cfg(test)]
mod patch_check_current_patch_number_tests {
    use anyhow::Result;
    use serial_test::serial;
    use std::sync::atomic::{AtomicI64, Ordering};
    use tempfile::TempDir;

    use crate::{
        check_for_downloadable_update,
        network::{testing_set_network_hooks, PatchCheckResponse, UNEXPECTED_DOWNLOAD},
        report_launch_start, report_launch_success,
        test_utils::install_fake_patch,
        update,
        updater::tests::init_for_testing,
        with_state,
    };

    /// `current_patch_number` was `None` on the wire (the bug we're guarding).
    const FIELD_OMITTED: i64 = -1;
    /// The patch-check hook never ran.
    const HOOK_NOT_CALLED: i64 = i64::MIN;

    /// Last `current_patch_number` seen by the patch-check hook. Shared by
    /// both tests; safe because they are `#[serial]` (only one runs at a
    /// time) and `arrange_capturing_hooks` resets it before each check.
    static CAPTURED: AtomicI64 = AtomicI64::new(HOOK_NOT_CALLED);

    /// Installs patch 1 and completes a full boot, then asserts the steady
    /// state in which patch checks actually run: the boot breadcrumb is
    /// cleared, but the process is still running patch 1. Reading
    /// `currently_booting_patch` here yields `None` — that is precisely the
    /// regression this guards against.
    fn boot_patch_one(tmp_dir: &TempDir) -> Result<()> {
        init_for_testing(tmp_dir, None);
        install_fake_patch(1)?;
        report_launch_start()?;
        report_launch_success()?;
        with_state(|state| {
            // Steady state: the boot breadcrumb is cleared, yet patch 1 is
            // still the running patch.
            assert!(state.currently_booting_patch().is_none());
            assert_eq!(state.running_patch().map(|p| p.number), Some(1));
            Ok(())
        })
    }

    /// Installs network hooks whose patch-check leg records the request's
    /// `current_patch_number` into `CAPTURED` (`None` -> `FIELD_OMITTED`) and
    /// reports no available update.
    fn arrange_capturing_hooks() {
        CAPTURED.store(HOOK_NOT_CALLED, Ordering::SeqCst);
        testing_set_network_hooks(
            |_url, request| {
                CAPTURED.store(
                    request
                        .current_patch_number
                        .map(|n| n as i64)
                        .unwrap_or(FIELD_OMITTED),
                    Ordering::SeqCst,
                );
                Ok(PatchCheckResponse {
                    authentication: None,
                    patch_available: false,
                    patch: None,
                    rolled_back_patch_numbers: None,
                })
            },
            // No update is offered, so no download; booting patch 1
            // queued its install event, which update() sends.
            UNEXPECTED_DOWNLOAD,
            |_url, _event| Ok(()),
        );
    }

    #[serial]
    #[test]
    fn check_for_downloadable_update_sends_running_patch() -> Result<()> {
        let tmp_dir = TempDir::new().unwrap();
        boot_patch_one(&tmp_dir)?;
        arrange_capturing_hooks();

        check_for_downloadable_update(None)?;

        // 1 = running patch sent; -1 = field omitted (the bug); i64::MIN = hook never ran.
        assert_eq!(CAPTURED.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[serial]
    #[test]
    fn update_sends_running_patch() -> Result<()> {
        let tmp_dir = TempDir::new().unwrap();
        boot_patch_one(&tmp_dir)?;
        arrange_capturing_hooks();

        update(None)?;

        // 1 = running patch sent; -1 = field omitted (the bug); i64::MIN = hook never ran.
        assert_eq!(CAPTURED.load(Ordering::SeqCst), 1);
        Ok(())
    }
}

#[cfg(test)]
mod failure_classification_tests {
    use super::{classify_failure, FailureCategory, UpdateError};
    use crate::network::NetworkError;
    use std::io::{Error as IoError, ErrorKind};

    #[test]
    fn io_out_of_space_and_permission_win() {
        assert_eq!(
            classify_failure(&anyhow::Error::new(IoError::from(ErrorKind::StorageFull))),
            FailureCategory::OutOfSpace
        );
        assert_eq!(
            classify_failure(&anyhow::Error::new(IoError::from(
                ErrorKind::PermissionDenied
            ))),
            FailureCategory::PermissionDenied
        );
    }

    #[test]
    fn network_errors_classify() {
        assert_eq!(
            classify_failure(&anyhow::Error::new(NetworkError::Transport)),
            FailureCategory::Network
        );
        assert_eq!(
            classify_failure(&anyhow::Error::new(NetworkError::Server { status: 503 })),
            FailureCategory::Server
        );
    }

    #[test]
    fn transport_error_with_an_os_cause_is_network() {
        let io = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let err = anyhow::Error::new(io).context(NetworkError::Transport);
        assert_eq!(classify_failure(&err), FailureCategory::Network);
    }

    #[test]
    fn update_errors_classify() {
        assert_eq!(
            classify_failure(&anyhow::Error::new(UpdateError::BadServerResponse)),
            FailureCategory::Server
        );
        assert_eq!(
            classify_failure(&anyhow::Error::new(UpdateError::CorruptPatch)),
            FailureCategory::CorruptPatch
        );
    }

    #[test]
    fn os_error_kind_beats_corrupt_patch_tag() {
        // A disk-full while inflating is tagged CorruptPatch but must report
        // OutOfSpace — the underlying OS kind takes priority.
        let err = anyhow::Error::new(IoError::from(ErrorKind::StorageFull))
            .context(UpdateError::CorruptPatch);
        assert_eq!(classify_failure(&err), FailureCategory::OutOfSpace);
    }

    #[test]
    fn generic_io_is_filesystem() {
        assert_eq!(
            classify_failure(&anyhow::Error::new(IoError::from(ErrorKind::NotFound))),
            FailureCategory::Filesystem
        );
    }

    #[test]
    fn untyped_error_is_unknown() {
        assert_eq!(
            classify_failure(&anyhow::anyhow!("something went wrong")),
            FailureCategory::Unknown
        );
    }

    #[test]
    fn context_wrapping_preserves_classification() {
        // Extra `.context()` layers (as added at real origins) must not defeat
        // downcast-based classification.
        let err = anyhow::Error::new(NetworkError::Server { status: 500 })
            .context("while checking for a patch");
        assert_eq!(classify_failure(&err), FailureCategory::Server);
    }

    #[test]
    fn codes_and_retryability_cover_all_categories() {
        use FailureCategory::*;
        // Exhaustive: every variant's stable code string and retryable flag.
        let cases = [
            (Network, "network", true),
            (Server, "server", true),
            (OutOfSpace, "out_of_space", false),
            (PermissionDenied, "permission_denied", false),
            (Filesystem, "filesystem", false),
            (CorruptPatch, "corrupt_patch", false),
            (InvalidSignature, "invalid_signature", false),
            (Unknown, "unknown", true),
        ];
        for (category, code, retryable) in cases {
            assert_eq!(category.code(), code, "code for {category:?}");
            assert_eq!(
                category.retryable(),
                retryable,
                "retryable for {category:?}"
            );
        }
    }

    #[test]
    fn corrupt_patch_error_displays() {
        assert_eq!(
            UpdateError::CorruptPatch.to_string(),
            "Downloaded patch was invalid"
        );
    }
}

#[cfg(test)]
mod authenticated_transport_tests {
    use super::*;
    use crate::{
        network::{testing_set_network_hooks, DownloadResult, Patch, PatchCheckResponse},
        test_utils::{
            install_fake_patch, response_test_public_key, sign_test_message, write_fake_apk,
        },
    };
    use serial_test::serial;
    use tempfile::TempDir;

    const ENVELOPE: &[u8] = include_bytes!("../test_fixtures/interpreter_envelope.json");

    fn replacement_transport() -> Vec<u8> {
        let mut output = std::io::Cursor::new(Vec::new());
        patch::make_patch(Vec::new(), ENVELOPE.to_vec(), &mut output);
        output.into_inner()
    }

    #[test]
    fn cli_encrypted_envelope_reconstructs_against_nonempty_native_base() -> Result<()> {
        let tmp = TempDir::new()?;
        let compressed = tmp.path().join("download");
        let installed = tmp.path().join("dlc.vmcode");
        std::fs::write(&compressed, replacement_transport())?;
        inflate(
            &compressed,
            std::io::Cursor::new(b"nonempty native AOT snapshot".to_vec()),
            &installed,
            InflateLimits::FILE,
        )?;
        assert_eq!(std::fs::read(&installed)?, ENVELOPE);
        let hash = crate::cache::hash_file(&installed)?;
        check_hash(&installed, &hash)?;
        let signature = sign_test_message(hash.as_bytes());
        crate::cache::check_patch_signature(
            &hash,
            Some(&signature),
            Some(&response_test_public_key()),
        )?;
        let mut corrupted = signature.clone();
        corrupted.replace_range(..1, if signature.starts_with('A') { "B" } else { "A" });
        assert!(crate::cache::check_patch_signature(
            &hash,
            Some(&corrupted),
            Some(&response_test_public_key())
        )
        .is_err());
        assert!(check_hash(&installed, &"0".repeat(64)).is_err());
        Ok(())
    }

    #[serial]
    #[test]
    fn invalid_response_cannot_roll_back_or_download_in_either_entry_point() -> Result<()> {
        for check_only in [false, true] {
            let tmp = TempDir::new()?;
            tests::init_for_testing_with_yaml(
                &tmp,
                None,
                &format!(
                    "\npatch_public_key: {}\npatch_response_verification: required",
                    response_test_public_key()
                ),
            );
            crate::test_utils::install_fake_patch(1)?;
            testing_set_network_hooks(
                |_, request| {
                    let mut response = PatchCheckResponse {
                        authentication: None,
                        patch_available: true,
                        patch: Some(Patch {
                            number: 99999,
                            hash: "a".repeat(64),
                            download_url: "https://example.com/patch".to_string(),
                            hash_signature: None,
                            encryption: None,
                        }),
                        rolled_back_patch_numbers: Some(vec![1]),
                    };
                    crate::response_auth::authenticate_test_response(&request, &mut response);
                    // A network attacker changes a signed rollback instruction.
                    response.rolled_back_patch_numbers = Some(vec![1, 2]);
                    Ok(response)
                },
                |_, _, _| panic!("unauthenticated response reached download"),
                |_, _| Ok(()),
            );
            if check_only {
                assert!(check_for_downloadable_update(None).is_err());
            } else {
                assert!(update(None).is_err());
            }
            with_mut_state(|state| {
                assert_eq!(state.next_boot_patch().map(|p| p.number), Some(1));
                assert!(state.lifecycle().installed_artifact_path(1).exists());
                Ok(())
            })?;
        }
        Ok(())
    }

    #[serial]
    #[test]
    fn signed_rollback_only_response_applies_in_either_entry_point() -> Result<()> {
        for check_only in [false, true] {
            let tmp = TempDir::new()?;
            tests::init_for_testing_with_yaml(
                &tmp,
                None,
                &format!(
                    "\npatch_public_key: {}\npatch_response_verification: required",
                    response_test_public_key()
                ),
            );
            crate::test_utils::install_fake_patch(1)?;
            testing_set_network_hooks(
                |_, request| {
                    let mut response = PatchCheckResponse {
                        authentication: None,
                        patch_available: false,
                        patch: None,
                        rolled_back_patch_numbers: Some(vec![1]),
                    };
                    crate::response_auth::authenticate_test_response(&request, &mut response);
                    Ok(response)
                },
                |_, _, _| panic!("rollback-only response reached download"),
                |_, _| Ok(()),
            );
            if check_only {
                assert!(!check_for_downloadable_update(None)?);
            } else {
                assert_eq!(update(None)?, UpdateStatus::NoUpdate);
            }
            with_mut_state(|state| {
                assert_eq!(state.next_boot_patch(), None);
                Ok(())
            })?;
        }
        Ok(())
    }

    #[serial]
    #[test]
    fn replacement_hash_failure_preserves_last_good_then_boot_failure_rolls_back() -> Result<()> {
        let tmp = TempDir::new()?;
        tests::init_for_testing(&tmp, None);
        write_fake_apk(
            tmp.path().join("base.apk").to_str().unwrap(),
            b"nonempty native AOT base",
        );
        crate::test_utils::install_fake_patch(1)?;
        with_mut_state(|state| {
            state.record_boot_start_for_patch(1)?;
            state.record_boot_success()
        })?;
        testing_set_network_hooks(
            |_, _| {
                Ok(PatchCheckResponse {
                    authentication: None,
                    patch_available: true,
                    patch: Some(Patch {
                        number: 2,
                        hash: "0".repeat(64),
                        download_url: "https://example.com/patch".to_string(),
                        hash_signature: None,
                        encryption: None,
                    }),
                    rolled_back_patch_numbers: None,
                })
            },
            |_, destination, _| {
                let bytes = replacement_transport();
                std::fs::write(destination, &bytes)?;
                Ok(DownloadResult {
                    total_bytes: bytes.len() as u64,
                    content_length: Some(bytes.len() as u64),
                })
            },
            |_, _| Ok(()),
        );
        let hash_err = update(None).unwrap_err();
        assert_eq!(classify_failure(&hash_err), FailureCategory::CorruptPatch);
        let hash_msg = hash_err.to_string();
        assert!(
            hash_msg.contains("does not match the signed hash"),
            "{hash_msg}"
        );
        assert!(!hash_msg.contains("submitted to Shorebird"), "{hash_msg}");
        with_mut_state(|state| {
            assert_eq!(state.next_boot_patch().map(|p| p.number), Some(1));
            assert!(matches!(
                state.lifecycle_mut().read_state(2),
                Some(lifecycle::PatchState::Bad {
                    reason: BadReason::InstallHashMismatch,
                    ..
                })
            ));
            assert!(!state.lifecycle().installed_artifact_path(2).exists());
            Ok(())
        })?;
        assert_eq!(update(None)?, UpdateStatus::UpdateIsBadPatch);
        // A subsequent correctly installed replacement reaches the boot marker;
        // an interpreter rejection must return to the last successful patch.
        crate::test_utils::install_fake_patch(3)?;
        with_mut_state(|state| {
            state.record_boot_start_for_patch(3)?;
            state.record_boot_failure_for_patch(3)?;
            assert_eq!(state.next_boot_patch().map(|p| p.number), Some(1));
            Ok(())
        })
    }

    static BOOT_OFFER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(1);

    fn init_authenticated_boot_test(tmp: &TempDir) {
        tests::init_for_testing_with_yaml(
            tmp,
            None,
            &format!(
                "\npatch_public_key: {}\npatch_response_verification: required",
                response_test_public_key()
            ),
        );
        write_fake_apk(
            tmp.path().join("base.apk").to_str().unwrap(),
            b"nonempty native AOT base",
        );
        testing_set_network_hooks(
            |_, request| {
                use sha2::Digest;
                let number = BOOT_OFFER.load(std::sync::atomic::Ordering::SeqCst);
                let hash = hex::encode(sha2::Sha256::digest(ENVELOPE));
                let mut response = PatchCheckResponse {
                    authentication: None,
                    patch_available: number != 0,
                    patch: (number != 0).then(|| Patch {
                        number,
                        hash_signature: Some(sign_test_message(hash.as_bytes())),
                        encryption: None,
                        hash,
                        download_url: "https://example.com/patch".to_string(),
                    }),
                    rolled_back_patch_numbers: (number == 0).then_some(vec![2]),
                };
                crate::response_auth::authenticate_test_response(&request, &mut response);
                Ok(response)
            },
            |_, destination, _| {
                let bytes = replacement_transport();
                std::fs::write(destination, &bytes)?;
                Ok(DownloadResult {
                    total_bytes: bytes.len() as u64,
                    content_length: Some(bytes.len() as u64),
                })
            },
            |_, _| Ok(()),
        );
    }

    #[serial]
    #[test]
    fn reconstruction_timeout_retries_the_authenticated_download() -> Result<()> {
        let tmp = TempDir::new()?;
        init_authenticated_boot_test(&tmp);
        BOOT_OFFER.store(1, std::sync::atomic::Ordering::SeqCst);
        let config = with_config(|config| Ok(config.clone()))?;
        let client_id = with_state(|state| Ok(state.client_id()))?;
        let request = PatchCheckRequest::new(&config, &client_id, None);
        let response = (config.network_hooks.patch_check_request_fn)(
            &patches_check_url(&config.base_url),
            request.clone(),
        )?;
        crate::response_auth::verify_response(&request, &response, &config)?;
        let patch = response.patch.unwrap();
        let compressed = replacement_transport();
        let (download, installed) = with_mut_state(|state| {
            let lifecycle = state.lifecycle_mut();
            let download = lifecycle.download_artifact_path(patch.number);
            fs::create_dir_all(download.parent().unwrap())?;
            fs::write(&download, &compressed)?;
            lifecycle.record_download_started(
                patch.number,
                &patch.download_identity(),
                &patch.hash,
                patch.hash_signature.as_deref(),
            )?;
            lifecycle.record_download_complete(patch.number, compressed.len() as u64)?;
            Ok((download, lifecycle.installed_artifact_path(patch.number)))
        })?;
        let authentication_path = installed.with_file_name("authentication.json");
        crate::response_auth::persist_patch_authentication(
            &config,
            patch.number,
            response.authentication.as_ref(),
        )?;
        let authentication_before = fs::read(&authentication_path)?;

        let error = with_updater_thread_lock(|_| {
            install_downloaded_patch(
                &config,
                &patch,
                &download,
                InflateLimits {
                    timeout: std::time::Duration::ZERO,
                    ..InflateLimits::FILE
                },
            )
        })
        .unwrap_err();
        assert!(is_reconstruction_timeout(&error), "{error:#}");
        assert!(!installed.exists());
        assert_eq!(fs::read(&download)?, compressed);
        assert_eq!(fs::read(&authentication_path)?, authentication_before);
        with_state(|state| {
            assert!(state.next_boot_patch().is_none());
            assert!(matches!(
                state.lifecycle().read_state(patch.number),
                Some(lifecycle::PatchState::Downloaded { .. })
            ));
            Ok(())
        })?;

        crate::config::with_config_mut(|config| {
            config.as_mut().unwrap().network_hooks.download_to_path_fn =
                Some(crate::network::UNEXPECTED_DOWNLOAD);
        });
        assert_eq!(update(None)?, UpdateStatus::UpdateInstalled);
        assert_eq!(fs::read(installed)?, ENVELOPE);
        assert_eq!(next_boot_patch()?.unwrap().number, patch.number);
        Ok(())
    }

    fn install_authenticated(number: usize) -> Result<()> {
        BOOT_OFFER.store(number, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(update(None)?, UpdateStatus::UpdateInstalled);
        validate_next_boot_patch()
    }

    fn check_deferred_public_apis(expected_next_patch: usize) -> Result<()> {
        use crate::c_api::{dart, engine};
        // Exercise the actual Dart/engine ABI, including another engine's
        // configure/validation path and manual updates from bundled BASE.
        assert_eq!(dart::shorebird_current_boot_patch_number(), 0);
        assert_eq!(
            dart::shorebird_next_boot_patch_number(),
            expected_next_patch
        );
        engine::shorebird_validate_next_boot_patch();
        let path = engine::shorebird_next_boot_patch_path();
        assert_eq!(path.is_null(), expected_next_patch == 0);
        unsafe { engine::shorebird_free_string(path) };
        assert!(!dart::shorebird_check_for_downloadable_update(
            std::ptr::null()
        ));
        assert!(!dart::shorebird_set_device_id_override(
            c"replacement-id".as_ptr()
        ));
        let result = dart::shorebird_update_with_result(std::ptr::null());
        assert!(!result.is_null());
        unsafe {
            assert_eq!((*result).status, dart::SHOREBIRD_UPDATE_ERROR);
            dart::shorebird_free_update_result(result.cast_mut());
        }
        start_update_thread().join().unwrap();
        flush_queued_events();
        handle_prior_boot_failure_if_necessary()?;

        let mut source = engine::ShorebirdBootSource {
            struct_size: std::mem::size_of::<engine::ShorebirdBootSource>(),
            kind: 0,
            selection_id: 0,
            patch_number: 0,
            image_size: 0,
            fd: -1,
            path: std::ptr::null_mut(),
        };
        assert!(!unsafe { engine::shorebird_prepare_boot_source(&mut source) });
        assert!(source.path.is_null());
        assert_eq!(source.fd, -1);
        Ok(())
    }

    fn queue_retention_event() -> Result<()> {
        let config = copy_update_config()?;
        with_mut_state(|state| {
            state.queue_event(update_failure_event(
                &config,
                state.client_id(),
                "retention_test",
                1,
                &anyhow::anyhow!("queued before key refusal"),
            ))
        })
    }

    fn refuse_deferred_network_work() {
        testing_set_network_hooks(
            |_, _| panic!("unresolved or unreadable deferred state must not check for patches"),
            |_, _, _| panic!("unresolved or unreadable deferred state must not download"),
            |_, _| panic!("unresolved or unreadable deferred state must not flush events"),
        );
    }

    #[serial]
    #[test]
    fn interpreter_key_deferral_preserves_authenticated_candidate_across_restart() -> Result<()> {
        let tmp = TempDir::new()?;
        init_authenticated_boot_test(&tmp);
        install_authenticated(1)?;
        report_launch_start()?;
        report_launch_success()?;
        init_authenticated_boot_test(&tmp); // Successful U, then a fresh key-less boot.
        validate_next_boot_patch()?;
        report_launch_start()?;
        let patch = next_boot_patch()?.unwrap();
        let authentication = patch.path.parent().unwrap().join("authentication.json");
        let bytes = std::fs::read(&patch.path)?;
        let auth_bytes = std::fs::read(&authentication)?;
        let path = std::ffi::CString::new(patch.path.to_str().unwrap())?;
        assert!(unsafe { crate::c_api::engine::shorebird_report_launch_deferred(path.as_ptr()) });
        // RuntimeController's generic failure and BASE success cannot change
        // the key deferral, nor can another engine begin the candidate again.
        report_launch_failure()?;
        report_launch_start()?;
        report_launch_success()?;
        assert!(unsafe { crate::c_api::engine::shorebird_report_launch_deferred(path.as_ptr()) });
        assert!(running_patch()?.is_none());
        assert_eq!(next_boot_patch()?.unwrap().number, 1);
        assert_eq!(std::fs::read(&patch.path)?, bytes);
        assert_eq!(std::fs::read(&authentication)?, auth_bytes);
        with_state(|s| {
            assert!(!s.is_known_bad_patch(1));
            assert!(s.currently_booting_patch().is_none());
            assert_eq!(s.last_successfully_booted_patch().unwrap().number, 1);
            Ok(())
        })?;
        // Reopen the actual persisted state without an online offer/download.
        init_authenticated_boot_test(&tmp);
        testing_set_network_hooks(
            |_, _| panic!("offline recovery must not check for patches"),
            |_, _, _| panic!("offline recovery must not download"),
            |_, _| Ok(()),
        );
        validate_next_boot_patch()?;
        report_launch_start()?;
        report_launch_success()?;
        assert_eq!(running_patch()?.unwrap().number, 1);
        assert!(!with_state(|s| Ok(s.is_known_bad_patch(1)))?);
        testing_reset_config();
        Ok(())
    }

    #[serial]
    #[test]
    fn interpreter_key_deferral_preserves_new_next_patch_and_server_rollback() -> Result<()> {
        for rollback in [false, true] {
            let tmp = TempDir::new()?;
            init_authenticated_boot_test(&tmp);
            install_authenticated(1)?;
            report_launch_start()?;
            report_launch_success()?;
            init_authenticated_boot_test(&tmp);
            report_launch_start()?;
            let patch = running_patch()?.unwrap();
            if rollback {
                with_mut_state(|s| s.uninstall_patch(1))?;
            } else {
                install_authenticated(2)?;
            }
            report_launch_deferred(&patch.path)?;
            report_launch_start()?;
            report_launch_failure()?;
            assert!(running_patch()?.is_none());
            assert_eq!(
                next_boot_patch()?.map(|p| p.number),
                if rollback { None } else { Some(2) }
            );
            assert!(with_state(|s| Ok(s.currently_booting_patch().is_none()))?);
            if rollback {
                assert!(!patch.path.exists());
            } else {
                assert!(!with_state(|s| Ok(s.is_known_bad_patch(1)))?);
            }
        }
        testing_reset_config();
        Ok(())
    }

    #[serial]
    #[test]
    fn interpreter_persisted_deferral_allows_authenticated_update_and_rollback() -> Result<()> {
        let tmp = TempDir::new()?;
        init_authenticated_boot_test(&tmp);
        install_authenticated(1)?;
        report_launch_start()?;
        let patch = running_patch()?.unwrap();
        report_launch_deferred(&patch.path)?;
        assert!(crate::c_api::engine::shorebird_should_auto_update());
        install_authenticated(2)?;
        assert_eq!(crate::c_api::dart::shorebird_current_boot_patch_number(), 0);
        assert_eq!(crate::c_api::dart::shorebird_next_boot_patch_number(), 2);
        BOOT_OFFER.store(0, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(update(None)?, UpdateStatus::NoUpdate);
        assert!(next_boot_patch()?.is_none());
        assert!(running_patch()?.is_none());
        testing_reset_config();
        Ok(())
    }

    #[serial]
    #[test]
    fn interpreter_key_deferral_read_errors_never_reset_cached_candidate() -> Result<()> {
        // Directory reads fail independently of permissions (including when
        // tests run as root). Invalid JSON covers a successful read/failed parse.
        for file_name in ["state.json", "pointers.json"] {
            for unreadable in [false, true] {
                let tmp = TempDir::new()?;
                init_authenticated_boot_test(&tmp);
                install_authenticated(1)?;
                report_launch_start()?;
                let patch = running_patch()?.unwrap();
                queue_retention_event()?;
                let auth = patch.path.parent().unwrap().join("authentication.json");
                let patch_state = patch.path.parent().unwrap().join("state.json");
                let retained =
                    [&patch.path, &auth, &patch_state].map(|path| std::fs::read(path).unwrap());
                let state_path = tmp.path().join(file_name);
                let original = std::fs::read(&state_path)?;
                std::fs::remove_file(&state_path)?;
                if unreadable {
                    std::fs::create_dir(&state_path)?;
                } else {
                    std::fs::write(&state_path, b"invalid json")?;
                }

                assert!(report_launch_deferred(&patch.path).is_err());
                assert!(crate::config::launch_deferred());
                assert_eq!(crate::config::running_patch_number(), None);
                // These are the real duplicate/fallback reports. In particular
                // success must not call the reset-on-error loader before its
                // deferred guard, and repeats must not hide the read failure.
                report_launch_start()?;
                report_launch_failure()?;
                report_launch_success()?;
                assert!(report_launch_deferred(&patch.path).is_err());
                refuse_deferred_network_work();
                check_deferred_public_apis(0)?;
                for (path, bytes) in [&patch.path, &auth, &patch_state].into_iter().zip(retained) {
                    assert_eq!(std::fs::read(path)?, bytes);
                }
                if unreadable {
                    assert!(state_path.is_dir());
                    std::fs::remove_dir(&state_path)?;
                } else {
                    assert_eq!(std::fs::read(&state_path)?, b"invalid json");
                }
                std::fs::write(&state_path, original)?;
                with_state(|state| {
                    assert_eq!(state.currently_booting_patch().unwrap().number, 1);
                    assert_eq!(state.lifecycle().pointers().next_boot_patch, Some(1));
                    assert!(state.last_successfully_booted_patch().is_none());
                    assert!(!state.is_known_bad_patch(1));
                    assert_eq!(state.copy_events(100).len(), 1);
                    Ok(())
                })?;
            }
        }
        testing_reset_config();
        Ok(())
    }

    #[serial]
    #[test]
    fn interpreter_persisted_deferral_read_error_during_event_flush_retains_cache() -> Result<()> {
        let tmp = TempDir::new()?;
        init_authenticated_boot_test(&tmp);
        install_authenticated(1)?;
        report_launch_start()?;
        let patch = running_patch()?.unwrap();
        let bytes = std::fs::read(&patch.path)?;
        let auth = patch.path.parent().unwrap().join("authentication.json");
        let auth_bytes = std::fs::read(&auth)?;
        queue_retention_event()?;
        testing_set_network_hooks(
            |_, _| panic!("event flushing must not check for patches"),
            |_, _, _| panic!("event flushing must not download"),
            |_, _| {
                // The flush has read its queue and released the config lock.
                // Deferral and a read fault now occur before remove_event.
                let patch = running_patch()?.unwrap();
                report_launch_deferred(&patch.path)?;
                with_config(|config| {
                    let path = config.storage_dir.join("state.json");
                    std::fs::copy(&path, config.storage_dir.join("state.before_fault"))?;
                    std::fs::write(path, b"invalid json")?;
                    Ok(())
                })
            },
        );
        flush_queued_events();
        assert!(crate::config::launch_deferred());
        assert!(crate::config::ensure_launch_deferral_resolved().is_ok());
        refuse_deferred_network_work();
        check_deferred_public_apis(0)?;
        assert_eq!(std::fs::read(&patch.path)?, bytes);
        assert_eq!(std::fs::read(&auth)?, auth_bytes);
        assert_eq!(
            std::fs::read(tmp.path().join("state.json"))?,
            b"invalid json"
        );
        std::fs::rename(
            tmp.path().join("state.before_fault"),
            tmp.path().join("state.json"),
        )?;
        with_state(|state| {
            assert!(state.currently_booting_patch().is_none());
            assert_eq!(state.next_boot_patch().unwrap().number, 1);
            assert_eq!(state.copy_events(100).len(), 2);
            assert!(!state.is_known_bad_patch(1));
            Ok(())
        })?;
        testing_reset_config();
        Ok(())
    }

    #[serial]
    #[test]
    fn interpreter_key_deferral_release_mismatch_does_not_reset_cache() -> Result<()> {
        let tmp = TempDir::new()?;
        init_authenticated_boot_test(&tmp);
        install_authenticated(1)?;
        report_launch_start()?;
        let patch = running_patch()?.unwrap();
        let bytes = std::fs::read(&patch.path)?;
        let state_path = tmp.path().join("state.json");
        let original = std::fs::read(&state_path)?;
        let mut state: serde_json::Value = serde_json::from_slice(&original)?;
        state["release_version"] = "different-release".into();
        let changed = serde_json::to_vec(&state)?;
        std::fs::write(&state_path, &changed)?;
        assert!(report_launch_deferred(&patch.path).is_err());
        report_launch_success()?;
        refuse_deferred_network_work();
        check_deferred_public_apis(0)?;
        assert_eq!(std::fs::read(&state_path)?, changed);
        assert_eq!(std::fs::read(&patch.path)?, bytes);
        std::fs::write(&state_path, original)?;
        assert!(with_state(|s| Ok(s.currently_booting_patch().is_some()))?);
        testing_reset_config();
        Ok(())
    }

    #[serial]
    #[test]
    fn interpreter_key_deferral_write_failure_cannot_become_success() -> Result<()> {
        let tmp = TempDir::new()?;
        init_authenticated_boot_test(&tmp);
        install_authenticated(1)?;
        report_launch_start()?;
        let patch = running_patch()?.unwrap();
        let authentication = patch.path.parent().unwrap().join("authentication.json");
        let bytes = std::fs::read(&patch.path)?;
        let auth_bytes = std::fs::read(&authentication)?;
        queue_retention_event()?;
        std::fs::create_dir(tmp.path().join("pointers.json.tmp"))?;
        assert!(report_launch_deferred(&patch.path).is_err());
        assert!(report_launch_deferred(&patch.path).is_err());
        report_launch_start()?;
        report_launch_failure()?;
        report_launch_success()?;
        refuse_deferred_network_work();
        check_deferred_public_apis(1)?;
        assert!(!crate::c_api::engine::shorebird_should_auto_update());
        assert!(running_patch()?.is_none());
        assert_eq!(std::fs::read(&patch.path)?, bytes);
        assert_eq!(std::fs::read(&authentication)?, auth_bytes);
        with_state(|s| {
            assert_eq!(s.currently_booting_patch().unwrap().number, 1);
            assert!(s.last_successfully_booted_patch().is_none());
            assert!(!s.is_known_bad_patch(1));
            assert_eq!(s.lifecycle().pointers().next_boot_patch, Some(1));
            assert_eq!(s.copy_events(100).len(), 1);
            assert!(s
                .copy_events(100)
                .iter()
                .all(|event| event.identifier != EventType::PatchInstallSuccess));
            Ok(())
        })?;
        std::fs::remove_dir(tmp.path().join("pointers.json.tmp"))?;
        init_authenticated_boot_test(&tmp);
        assert!(with_state(|s| Ok(s.is_known_bad_patch(1)))?);
        assert!(next_boot_patch()?.is_none());
        testing_reset_config();
        Ok(())
    }

    #[serial]
    #[test]
    fn interpreter_key_deferral_rejects_mismatched_boot_identity() -> Result<()> {
        let tmp = TempDir::new()?;
        init_authenticated_boot_test(&tmp);
        install_authenticated(1)?;
        report_launch_start()?;
        assert!(report_launch_deferred(&tmp.path().join("another-patch")).is_err());
        report_launch_success()?;
        assert!(running_patch()?.is_none());
        with_state(|s| {
            assert_eq!(s.currently_booting_patch().unwrap().number, 1);
            assert!(s.last_successfully_booted_patch().is_none());
            Ok(())
        })?;
        testing_reset_config();
        Ok(())
    }

    #[serial]
    #[test]
    fn interpreter_genuine_launch_failure_still_retires_candidate() -> Result<()> {
        let tmp = TempDir::new()?;
        init_authenticated_boot_test(&tmp);
        install_authenticated(1)?;
        report_launch_start()?;
        let patch = running_patch()?.unwrap();
        report_launch_failure()?;
        assert!(with_state(|s| Ok(s.is_known_bad_patch(1)))?);
        assert!(!patch.path.exists());
        assert!(next_boot_patch()?.is_none());
        init_authenticated_boot_test(&tmp);
        assert!(next_boot_patch()?.is_none());
        testing_reset_config();
        Ok(())
    }

    #[serial]
    #[test]
    fn interpreter_key_deferral_cannot_change_successfully_running_patch() -> Result<()> {
        let tmp = TempDir::new()?;
        init_authenticated_boot_test(&tmp);
        install_authenticated(1)?;
        report_launch_start()?;
        report_launch_success()?;
        let patch = running_patch()?.unwrap();
        assert!(report_launch_deferred(&patch.path).is_err());
        assert!(!crate::config::launch_deferred());
        assert_eq!(running_patch()?.unwrap().number, 1);
        testing_reset_config();
        Ok(())
    }

    #[serial]
    #[test]
    fn boot_rejects_authenticated_context_transplanted_under_new_patch_number() -> Result<()> {
        let tmp = TempDir::new()?;
        init_authenticated_boot_test(&tmp);
        install_authenticated(1)?;
        with_mut_state(|state| {
            state.record_boot_start_for_patch(1)?;
            state.record_boot_success()
        })?;
        crate::test_utils::install_fake_patch(2)?;
        for name in ["state.json", "dlc.vmcode", "authentication.json"] {
            std::fs::copy(
                tmp.path().join("patches/1").join(name),
                tmp.path().join("patches/2").join(name),
            )?;
        }
        assert!(validate_next_boot_patch().is_err());
        with_mut_state(|state| {
            assert_eq!(state.next_boot_patch().map(|p| p.number), Some(1));
            Ok(())
        })?;
        assert!(!tmp.path().join("patches/2/authentication.json").exists());
        validate_next_boot_patch()?;
        Ok(())
    }

    #[serial]
    #[test]
    fn boot_rejects_other_signed_app_context_and_post_install_tampering() -> Result<()> {
        use base64::Engine;
        for field in [
            "app_id",
            "release_version",
            "platform",
            "arch",
            "version",
            "patch_number",
            "artifact",
            "signature",
            "missing",
        ] {
            let tmp = TempDir::new()?;
            init_authenticated_boot_test(&tmp);
            install_authenticated(1)?;
            let path = tmp.path().join("patches/1/authentication.json");
            let mut authentication: crate::response_auth::ResponseAuthentication =
                crate::cache::disk_io::read(&path)?;
            if field == "missing" {
                std::fs::remove_file(&path)?;
            } else if field == "artifact" {
                let artifact = tmp.path().join("patches/1/dlc.vmcode");
                let mut bytes = std::fs::read(&artifact)?;
                bytes[0] ^= 1;
                std::fs::write(artifact, bytes)?;
            } else if field == "signature" {
                authentication.signature.replace_range(..1, "!");
                crate::cache::disk_io::write(&authentication, &path)?;
            } else {
                // A validly signed context from another app/build/patch under
                // the same key must still fail; not just invalid signatures.
                let decoded = base64::prelude::BASE64_STANDARD.decode(&authentication.payload)?;
                let mut payload: serde_json::Value = serde_json::from_slice(&decoded)?;
                match field {
                    "version" => payload["version"] = 2.into(),
                    "patch_number" => payload["patch"]["number"] = 2.into(),
                    _ => payload[field] = "another-context".into(),
                }
                let bytes = serde_json::to_vec(&payload)?;
                authentication.signature = sign_test_message(&bytes);
                authentication.payload = base64::prelude::BASE64_STANDARD.encode(bytes);
                crate::cache::disk_io::write(&authentication, &path)?;
            }
            assert!(validate_next_boot_patch().is_err(), "{field}");
            with_mut_state(|state| {
                assert_eq!(state.next_boot_patch(), None, "{field}");
                Ok(())
            })?;
        }
        Ok(())
    }

    #[serial]
    #[test]
    fn legitimate_signed_rollback_preserves_bootable_authenticated_fallback() -> Result<()> {
        let tmp = TempDir::new()?;
        init_authenticated_boot_test(&tmp);
        install_authenticated(1)?;
        with_mut_state(|state| {
            state.record_boot_start_for_patch(1)?;
            state.record_boot_success()
        })?;
        install_authenticated(2)?;
        BOOT_OFFER.store(0, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(update(None)?, UpdateStatus::NoUpdate);
        validate_next_boot_patch()?;
        with_mut_state(|state| {
            assert_eq!(state.next_boot_patch().map(|p| p.number), Some(1));
            Ok(())
        })?;
        assert!(tmp.path().join("patches/1/authentication.json").exists());
        assert!(!tmp.path().join("patches/2/authentication.json").exists());
        Ok(())
    }
    static TRANSPORT_BYTES: Mutex<Vec<u8>> = Mutex::new(Vec::new());
    static TRANSPORT_OFFER_URLS: Mutex<Vec<String>> = Mutex::new(Vec::new());
    static TRANSPORT_URL_OVERRIDE: Mutex<Option<String>> = Mutex::new(None);
    static TRANSPORT_WRONG_KEY: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    static TRANSPORT_DOWNLOADS: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);
    static TRANSPORT_KEY_CALLS: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);

    unsafe extern "C" fn transport_key(
        _id: *const libc::c_char,
        _aad: *const libc::c_char,
        output: *mut u8,
        capacity: usize,
        written: *mut usize,
    ) -> bool {
        TRANSPORT_KEY_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if capacity < 32 {
            return false;
        }
        let byte = if TRANSPORT_WRONG_KEY.load(std::sync::atomic::Ordering::SeqCst) {
            0x43
        } else {
            0x42
        };
        unsafe {
            std::ptr::write_bytes(output, byte, 32);
            *written = 32;
        }
        true
    }

    fn native_fixture_bytes(field: &str) -> Vec<u8> {
        use base64::Engine;
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../test_fixtures/server_encrypted_native_v2.json"
        ))
        .unwrap();
        base64::prelude::BASE64_STANDARD
            .decode(fixture[field].as_str().unwrap())
            .unwrap()
    }

    fn setup_encrypted_native_update(directory: &TempDir) {
        use base64::Engine;
        use ring::aead;
        use sha2::{Digest, Sha256};
        init_authenticated_boot_test(directory);
        write_fake_apk(
            directory.path().join("base.apk").to_str().unwrap(),
            &native_fixture_bytes("base_binary_base64"),
        );
        crate::config::with_config_mut(|config| {
            config.as_mut().unwrap().patch_decryption_key_provider = Some(transport_key);
        });
        TRANSPORT_WRONG_KEY.store(true, std::sync::atomic::Ordering::SeqCst);
        TRANSPORT_DOWNLOADS.store(0, std::sync::atomic::Ordering::SeqCst);
        TRANSPORT_KEY_CALLS.store(0, std::sync::atomic::Ordering::SeqCst);
        TRANSPORT_OFFER_URLS.lock().unwrap().clear();
        *TRANSPORT_URL_OVERRIDE.lock().unwrap() = None;
        testing_set_network_hooks(
            |_, request| {
                assert!(request.accept_encrypted_patch);
                let base = native_fixture_bytes("base_binary_base64");
                let target = native_fixture_bytes("target_binary_base64");
                let hash = hex::encode(Sha256::digest(&target));
                let mut transport = Cursor::new(Vec::new());
                patch::make_patch(base, target, &mut transport);
                let transport = transport.into_inner();
                let device_hash = hex::encode(Sha256::digest(request.client_id.as_bytes()));
                let aad = format!("open-aot-patch-delivery-v2\napp_id={}\nrelease_id=1\npatch_number=1\npatch_hash={}\ntransport_hash={}\nplatform={}\narch={}\ndevice_id_hash={}", request.app_id, hash, hex::encode(Sha256::digest(&transport)), request.platform, request.arch, device_hash);
                let nonce = [7; 12];
                let key = aead::LessSafeKey::new(
                    aead::UnboundKey::new(&aead::AES_256_GCM, &[0x42; 32]).unwrap(),
                );
                let mut ciphertext = transport;
                key.seal_in_place_append_tag(
                    aead::Nonce::assume_unique_for_key(nonce),
                    aead::Aad::from(aad.as_bytes()),
                    &mut ciphertext,
                )
                .unwrap();
                let encode =
                    |data: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data);
                let encryption = crate::encrypted_patch::EncryptionMetadata {
                    algorithm: "AES-256-GCM".into(),
                    kdf: "HMAC-SHA256".into(),
                    key_id: "test-derived-key".into(),
                    nonce: encode(&nonce),
                    aad: encode(aad.as_bytes()),
                    aad_hash: hex::encode(Sha256::digest(aad.as_bytes())),
                    encrypted_hash: hex::encode(Sha256::digest(&ciphertext)),
                    device_id_hash: device_hash,
                    cache_key: "test-only".into(),
                };
                *TRANSPORT_BYTES.lock().unwrap() = ciphertext;
                let download_url = TRANSPORT_URL_OVERRIDE
                    .lock()
                    .unwrap()
                    .clone()
                    .unwrap_or_else(|| {
                        format!(
                            "http://example.invalid/private-patch?token={}",
                            request.nonce
                        )
                    });
                TRANSPORT_OFFER_URLS
                    .lock()
                    .unwrap()
                    .push(download_url.clone());
                let mut response = PatchCheckResponse {
                    authentication: None,
                    patch_available: true,
                    rolled_back_patch_numbers: None,
                    patch: Some(Patch {
                        number: 1,
                        hash_signature: Some(sign_test_message(hash.as_bytes())),
                        hash,
                        download_url,
                        encryption: Some(encryption),
                    }),
                };
                crate::response_auth::authenticate_test_response(&request, &mut response);
                Ok(response)
            },
            |_, destination, _| {
                TRANSPORT_DOWNLOADS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let ciphertext = TRANSPORT_BYTES.lock().unwrap();
                std::fs::write(destination, &*ciphertext)?;
                Ok(DownloadResult {
                    total_bytes: ciphertext.len() as u64,
                    content_length: Some(ciphertext.len() as u64),
                })
            },
            |_, _| Ok(()),
        );
    }

    #[test]
    #[serial]
    fn invalid_encrypted_http_response_is_discarded_before_key_lookup() -> Result<()> {
        let directory = TempDir::new()?;
        setup_encrypted_native_update(&directory);
        let mut server = mockito::Server::new();
        *TRANSPORT_URL_OVERRIDE.lock().unwrap() = Some(format!("{}/artifact", server.url()));
        crate::config::with_config_mut(|config| {
            config.as_mut().unwrap().network_hooks.download_to_path_fn = None;
        });
        let response = server
            .mock("GET", "/artifact")
            .match_header("range", mockito::Matcher::Missing)
            .with_status(206)
            .with_header("content-range", "bytes 0-15/16")
            .with_body([0; 16])
            .create();
        let error = update(None).unwrap_err();
        assert_eq!(
            error.downcast_ref::<UpdateError>(),
            Some(&UpdateError::BadServerResponse)
        );
        assert_eq!(
            TRANSPORT_KEY_CALLS.load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        assert!(next_boot_patch()?.is_none());
        with_state(|state| {
            assert!(state.lifecycle().read_state(1).is_none());
            assert!(!state.lifecycle().download_artifact_path(1).exists());
            Ok(())
        })?;
        response.assert();
        Ok(())
    }

    #[test]
    #[serial]
    fn encrypted_native_update_waits_for_key_then_installs_and_validates_boot() -> Result<()> {
        let directory = TempDir::new()?;
        setup_encrypted_native_update(&directory);
        let error = update(None).unwrap_err();
        assert!(error.is::<crate::encrypted_patch::KeyResolutionFailed>());
        assert!(next_boot_patch()?.is_none());
        let actual_download = with_state(|state| Ok(state.lifecycle().download_artifact_path(1)))?;
        assert_eq!(
            std::fs::read(&actual_download)?,
            *TRANSPORT_BYTES.lock().unwrap()
        );
        TRANSPORT_WRONG_KEY.store(false, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(update(None)?, UpdateStatus::UpdateInstalled);
        assert_eq!(
            TRANSPORT_DOWNLOADS.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        let urls = TRANSPORT_OFFER_URLS.lock().unwrap();
        assert_eq!(urls.len(), 2);
        assert_ne!(urls[0], urls[1], "the signed grant changes between checks");
        drop(urls);
        validate_next_boot_patch()?;
        let installed = next_boot_patch()?.unwrap();
        assert_eq!(
            std::fs::read(&installed.path)?,
            native_fixture_bytes("target_binary_base64")
        );
        assert!(directory
            .path()
            .join("patches/1/authentication.json")
            .exists());
        testing_reset_config();
        Ok(())
    }

    fn enable_native_cache_for_test(budget: u64) {
        crate::config::with_config_mut(|config| {
            config.as_mut().unwrap().native_options = crate::native_boot::NativeOptions {
                capability: 1,
                max_image_bytes: budget,
            };
        });
        TRANSPORT_WRONG_KEY.store(false, std::sync::atomic::Ordering::SeqCst);
    }

    // Shared reconstruction/lease tests deliberately bypass platform admission.
    // Production capability 2 remains Windows-only; these are not loader tests.
    fn enable_memory_cache_for_test(budget: u64) {
        enable_native_cache_for_test(budget);
        crate::config::with_config_mut(|c| c.as_mut().unwrap().native_options.capability = 2);
    }

    fn empty_memory_lease() -> crate::c_api::engine::ShorebirdBootMemory {
        crate::c_api::engine::ShorebirdBootMemory {
            struct_size: std::mem::size_of::<crate::c_api::engine::ShorebirdBootMemory>(),
            data: std::ptr::null(),
            length: 0,
            private_owner: std::ptr::null_mut(),
        }
    }

    #[test]
    #[serial]
    fn prepared_memory_leases_share_one_image_and_survive_abort_without_reconstruction(
    ) -> Result<()> {
        use crate::c_api::engine::{
            shorebird_acquire_boot_source_memory as acquire,
            shorebird_release_boot_source_memory as release,
        };
        use std::sync::Arc;
        let directory = TempDir::new()?;
        setup_encrypted_native_update(&directory);
        let target = native_fixture_bytes("target_binary_base64");
        enable_memory_cache_for_test(target.len() as u64);
        assert_eq!(update(None)?, UpdateStatus::UpdateInstalled);
        BOOT_KEY_LOOKUPS.store(0, std::sync::atomic::Ordering::SeqCst);
        crate::config::with_config_mut(|c| {
            c.as_mut().unwrap().patch_decryption_key_provider = Some(counting_transport_key)
        });
        let source = crate::native_boot::prepare()?;
        assert_eq!(source.patch, Some(1));
        assert!(source.file.is_none() && source.path.is_none());
        let memory = source.memory.as_ref().unwrap();
        assert_eq!(memory.bytes(), target);
        assert_eq!(Arc::strong_count(memory), 2); // selection + this source
        let repeated = crate::native_boot::prepare()?;
        assert_eq!(repeated.id, source.id);
        assert!(Arc::ptr_eq(memory, repeated.memory.as_ref().unwrap()));
        drop(repeated);
        let mut first = empty_memory_lease();
        let mut second = empty_memory_lease();
        assert!(unsafe { acquire(source.id, &mut first) });
        assert!(unsafe { acquire(source.id, &mut second) });
        assert_eq!(first.data, memory.bytes().as_ptr());
        assert_eq!(first.data, second.data);
        assert_eq!(first.private_owner, second.private_owner);
        assert_eq!(first.length, target.len() as u64);
        assert_eq!(Arc::strong_count(memory), 4);
        assert!(with_state(|s| Ok(s.currently_booting_patch().is_none()))?);
        assert_eq!(
            BOOT_KEY_LOOKUPS.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        let mut exported = crate::c_api::engine::ShorebirdBootSource {
            struct_size: std::mem::size_of::<crate::c_api::engine::ShorebirdBootSource>(),
            kind: 0,
            selection_id: 0,
            patch_number: 0,
            image_size: 0,
            fd: -1,
            path: std::ptr::null_mut(),
        };
        assert!(unsafe { crate::c_api::engine::shorebird_prepare_boot_source(&mut exported) });
        assert_eq!(exported.kind, 3);
        assert_eq!(exported.selection_id, source.id);
        assert_eq!(exported.image_size, target.len() as u64);
        assert_eq!(exported.fd, -1);
        assert!(exported.path.is_null());
        unsafe { crate::c_api::engine::shorebird_release_boot_source(&mut exported) };
        let config = with_config(|c| Ok(c.clone()))?;
        std::fs::write(
            crate::native_cache::transport_path(&config, 1),
            b"replaced ciphertext",
        )?;
        assert!(crate::native_boot::begin(source.id)?);
        assert!(crate::native_boot::abort(source.id, 0)?);
        assert_eq!(Arc::strong_count(memory), 3); // original source + two leases
        assert!(!crate::native_boot::begin(source.id)?);
        let base = crate::native_boot::prepare()?;
        let mut refused = empty_memory_lease();
        for token in [0, source.id, base.id] {
            assert!(!unsafe { acquire(token, &mut refused) });
            assert!(refused.data.is_null() && refused.private_owner.is_null());
            assert_eq!(refused.length, 0);
        }
        assert_eq!(
            unsafe { std::slice::from_raw_parts(first.data, first.length as usize) },
            target
        );
        unsafe {
            release(&mut first);
            release(&mut first);
        }
        assert_eq!(Arc::strong_count(memory), 2);
        let weak = Arc::downgrade(memory);
        drop(source);
        assert!(weak.upgrade().is_some());
        assert_eq!(
            unsafe { std::slice::from_raw_parts(second.data, second.length as usize) },
            target
        );
        unsafe { release(&mut second) };
        assert!(weak.upgrade().is_none());
        assert!(running_patch()?.is_none());
        assert_eq!(next_boot_patch()?.unwrap().number, 1);
        assert!(!with_state(|s| Ok(s.is_known_bad_patch(1)))?);
        assert!(!directory.path().join("patches/1/dlc.vmcode").exists());
        testing_reset_config();
        Ok(())
    }

    #[test]
    #[serial]
    fn prepared_memory_concurrent_readers_hold_leases_across_abort() -> Result<()> {
        use std::sync::{Arc, Barrier};
        let directory = TempDir::new()?;
        setup_encrypted_native_update(&directory);
        enable_memory_cache_for_test(1024 * 1024);
        assert_eq!(update(None)?, UpdateStatus::UpdateInstalled);
        let source = crate::native_boot::prepare()?;
        let barrier = Arc::new(Barrier::new(5));
        let readers = (0..4)
            .map(|_| {
                let barrier = barrier.clone();
                let id = source.id;
                std::thread::spawn(move || {
                    let mut lease = empty_memory_lease();
                    assert!(unsafe {
                        crate::c_api::engine::shorebird_acquire_boot_source_memory(id, &mut lease)
                    });
                    barrier.wait();
                    barrier.wait();
                    let expected = native_fixture_bytes("target_binary_base64");
                    for _ in 0..20 {
                        assert_eq!(
                            unsafe {
                                std::slice::from_raw_parts(lease.data, lease.length as usize)
                            },
                            expected
                        );
                    }
                    unsafe {
                        crate::c_api::engine::shorebird_release_boot_source_memory(&mut lease)
                    };
                })
            })
            .collect::<Vec<_>>();
        barrier.wait();
        assert!(crate::native_boot::abort(source.id, 0)?);
        barrier.wait();
        for reader in readers {
            reader.join().unwrap();
        }
        assert_eq!(Arc::strong_count(source.memory.as_ref().unwrap()), 1);
        testing_reset_config();
        Ok(())
    }

    #[test]
    #[serial]
    fn prepared_memory_resource_and_key_refusal_freeze_base_and_retain_ciphertext() -> Result<()> {
        for size in [0, u64::MAX, 1] {
            let directory = TempDir::new()?;
            setup_encrypted_native_update(&directory);
            enable_memory_cache_for_test(1024 * 1024);
            assert_eq!(update(None)?, UpdateStatus::UpdateInstalled);
            with_state(|state| {
                let mut installed = state.lifecycle().read_state(1).unwrap();
                if let crate::cache::lifecycle::PatchState::InstalledEncryptedTransportV1 {
                    size: hint,
                    ..
                } = &mut installed
                {
                    *hint = size;
                }
                state.lifecycle().write_state(1, &installed)
            })?;
            let base = crate::native_boot::prepare()?;
            assert!(base.patch.is_none() && base.memory.is_none());
            assert_eq!(crate::native_boot::prepare()?.id, base.id);
            assert!(crate::native_boot::acquire_memory(base.id).is_none());
            assert_eq!(next_boot_patch()?.unwrap().number, 1);
            assert!(!with_state(|s| Ok(s.is_known_bad_patch(1)))?);
            assert!(directory.path().join("patches/1/transport.aesgcm").exists());
            testing_reset_config();
        }
        let directory = TempDir::new()?;
        setup_encrypted_native_update(&directory);
        enable_memory_cache_for_test(1024 * 1024);
        assert_eq!(update(None)?, UpdateStatus::UpdateInstalled);
        TRANSPORT_WRONG_KEY.store(true, std::sync::atomic::Ordering::SeqCst);
        let base = crate::native_boot::prepare()?;
        assert!(base.patch.is_none());
        TRANSPORT_WRONG_KEY.store(false, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(crate::native_boot::prepare()?.id, base.id);
        crate::native_boot::reset();
        assert!(crate::native_boot::prepare()?.memory.is_some());
        assert_eq!(next_boot_patch()?.unwrap().number, 1);
        testing_reset_config();
        Ok(())
    }

    #[test]
    #[serial]
    fn encrypted_native_cache_persists_only_ciphertext_and_reconstructs_offline() -> Result<()> {
        let directory = TempDir::new()?;
        setup_encrypted_native_update(&directory);
        let target = native_fixture_bytes("target_binary_base64");
        enable_native_cache_for_test(target.len() as u64);
        assert_eq!(update(None)?, UpdateStatus::UpdateInstalled);
        let config = with_config(|c| Ok(c.clone()))?;
        let transport = crate::native_cache::transport_path(&config, 1);
        assert_eq!(std::fs::read(&transport)?, *TRANSPORT_BYTES.lock().unwrap());
        assert!(!directory.path().join("patches/1/dlc.vmcode").exists());
        assert!(crate::c_api::engine::shorebird_next_boot_patch_path().is_null());
        assert!(
            matches!(with_state(|s| Ok(s.lifecycle().read_state(1)))?, Some(crate::cache::lifecycle::PatchState::InstalledEncryptedTransportV1 { size, .. }) if size == target.len() as u64)
        );
        std::fs::remove_dir_all(&config.download_dir)?;
        let patch = crate::response_auth::load_authenticated_boot_patch(&config, 1)?;
        let client = with_state(|s| Ok(s.client_id()))?;
        let (actual, size) =
            crate::native_cache::reconstruct(&config, &patch, &client, &transport, Vec::new())?;
        assert_eq!(actual, target);
        assert_eq!(size, actual.len() as u64);
        let mut names = std::fs::read_dir(transport.parent().unwrap())?
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect::<Vec<_>>();
        names.sort();
        assert_eq!(
            names,
            vec!["authentication.json", "state.json", "transport.aesgcm"]
        );
        testing_reset_config();
        Ok(())
    }

    #[test]
    #[serial]
    fn encrypted_native_budget_failure_keeps_download_and_never_promotes_or_tombstones(
    ) -> Result<()> {
        let directory = TempDir::new()?;
        setup_encrypted_native_update(&directory);
        enable_native_cache_for_test(native_fixture_bytes("target_binary_base64").len() as u64 - 1);
        let error = update(None).unwrap_err();
        assert!(crate::native_cache::is_resource_error(&error), "{error:#}");
        with_mut_state(|s| {
            assert!(s.next_boot_patch().is_none());
            assert!(!s.is_known_bad_patch(1));
            assert!(s.lifecycle().download_artifact_path(1).exists());
            Ok(())
        })?;
        assert!(!directory.path().join("patches/1/dlc.vmcode").exists());
        assert!(!directory.path().join("patches/1/transport.aesgcm").exists());
        enable_native_cache_for_test(native_fixture_bytes("target_binary_base64").len() as u64);
        assert_eq!(update(None)?, UpdateStatus::UpdateInstalled);
        assert_eq!(
            TRANSPORT_DOWNLOADS.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        testing_reset_config();
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    #[serial]
    fn prepared_encrypted_key_failure_freezes_base_then_fresh_process_retries() -> Result<()> {
        let directory = TempDir::new()?;
        setup_encrypted_native_update(&directory);
        enable_native_cache_for_test(1024 * 1024);
        assert_eq!(update(None)?, UpdateStatus::UpdateInstalled);
        TRANSPORT_WRONG_KEY.store(true, std::sync::atomic::Ordering::SeqCst);
        let base = crate::native_boot::prepare()?;
        assert!(base.patch.is_none());
        assert!(crate::native_boot::begin(base.id)?);
        report_launch_start()?;
        assert!(running_patch()?.is_none());
        assert_eq!(next_boot_patch()?.unwrap().number, 1);
        assert!(!with_state(|s| Ok(s.is_known_bad_patch(1)))?);
        TRANSPORT_WRONG_KEY.store(false, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(crate::native_boot::prepare()?.id, base.id);
        assert!(crate::native_boot::prepare()?.patch.is_none());
        crate::native_boot::reset(); // A fresh-process selection; persistent state remains.
        let patch = crate::native_boot::prepare()?;
        assert_eq!(patch.patch, Some(1));
        assert!(patch.file.is_some());
        assert!(crate::native_boot::begin(patch.id)?);
        assert!(crate::native_boot::begin(patch.id)?);
        assert_eq!(running_patch()?.unwrap().number, 1);
        report_launch_success()?;
        assert!(crate::native_boot::begin(patch.id)?);
        assert!(with_state(|s| Ok(s.currently_booting_patch().is_none()))?);
        testing_reset_config();
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    #[serial]
    fn prepared_fd_survives_path_replacement_and_retryable_abort_preserves_candidate() -> Result<()>
    {
        use std::io::{Read, Seek};
        let directory = TempDir::new()?;
        setup_encrypted_native_update(&directory);
        enable_native_cache_for_test(1024 * 1024);
        assert_eq!(update(None)?, UpdateStatus::UpdateInstalled);
        let mut source = crate::native_boot::prepare()?;
        let config = with_config(|c| Ok(c.clone()))?;
        let mut exported = crate::c_api::engine::ShorebirdBootSource {
            struct_size: std::mem::size_of::<crate::c_api::engine::ShorebirdBootSource>(),
            kind: 0,
            selection_id: 0,
            patch_number: 0,
            image_size: 0,
            fd: -1,
            path: std::ptr::null_mut(),
        };
        assert!(unsafe { crate::c_api::engine::shorebird_prepare_boot_source(&mut exported) });
        let duplicate = exported.fd;
        assert!(duplicate >= 0);
        assert_eq!(exported.selection_id, source.id);
        assert_ne!(
            unsafe { libc::fcntl(duplicate, libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
        unsafe {
            crate::c_api::engine::shorebird_release_boot_source(&mut exported);
        }
        assert_eq!(unsafe { libc::fcntl(duplicate, libc::F_GETFD) }, -1);
        std::fs::write(
            crate::native_cache::transport_path(&config, 1),
            b"changed after selection",
        )?;
        let mut bytes = Vec::new();
        let file = source.file.as_mut().unwrap();
        file.rewind()?;
        file.read_to_end(&mut bytes)?;
        assert_eq!(bytes, native_fixture_bytes("target_binary_base64"));
        assert!(crate::native_boot::begin(source.id)?);
        assert!(crate::native_boot::abort(source.id, 0)?);
        assert!(!crate::native_boot::begin(source.id)?);
        assert!(running_patch()?.is_none());
        assert!(with_state(|s| Ok(
            s.currently_booting_patch().is_none() && !s.is_known_bad_patch(1)
        ))?);
        assert_eq!(next_boot_patch()?.unwrap().number, 1);
        assert!(crate::native_boot::prepare()?.patch.is_none());
        testing_reset_config();
        Ok(())
    }

    #[test]
    #[serial]
    fn prepared_legacy_selection_refuses_begin_after_rollback_and_is_immutable() -> Result<()> {
        let directory = TempDir::new()?;
        init_authenticated_boot_test(&directory);
        install_authenticated(1)?;
        let source = crate::native_boot::prepare()?;
        assert_eq!(source.patch, Some(1));
        assert!(source.path.is_some());
        with_mut_state(|s| s.uninstall_patch(1))?;
        assert!(!crate::native_boot::begin(source.id)?);
        let base = crate::native_boot::prepare()?;
        assert!(base.patch.is_none());
        assert_ne!(base.id, source.id);
        install_fake_patch(2)?;
        assert_eq!(crate::native_boot::prepare()?.id, base.id);
        assert!(crate::native_boot::begin(base.id)?);
        report_launch_start()?;
        assert!(running_patch()?.is_none());
        assert_eq!(next_boot_patch()?.unwrap().number, 2);
        testing_reset_config();
        Ok(())
    }

    static REENTERED_BASE: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);

    unsafe extern "C" fn transport_reentrant_key(
        id: *const libc::c_char,
        aad: *const libc::c_char,
        output: *mut u8,
        capacity: usize,
        written: *mut usize,
    ) -> bool {
        let mut source = crate::c_api::engine::ShorebirdBootSource {
            struct_size: std::mem::size_of::<crate::c_api::engine::ShorebirdBootSource>(),
            kind: 99,
            selection_id: 0,
            patch_number: 0,
            image_size: 0,
            fd: -1,
            path: std::ptr::null_mut(),
        };
        let prepared = unsafe { crate::c_api::engine::shorebird_prepare_boot_source(&mut source) };
        REENTERED_BASE.store(
            prepared && source.kind == 0 && source.selection_id != 0,
            std::sync::atomic::Ordering::SeqCst,
        );
        unsafe {
            crate::c_api::engine::shorebird_release_boot_source(&mut source);
        }
        crate::c_api::engine::shorebird_report_launch_start();
        unsafe { transport_key(id, aad, output, capacity, written) }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    #[serial]
    fn application_key_callback_can_reenter_source_and_launch_apis_without_deadlock() -> Result<()>
    {
        let directory = TempDir::new()?;
        setup_encrypted_native_update(&directory);
        enable_native_cache_for_test(1024 * 1024);
        assert_eq!(update(None)?, UpdateStatus::UpdateInstalled);
        REENTERED_BASE.store(false, std::sync::atomic::Ordering::SeqCst);
        crate::config::with_config_mut(|c| {
            c.as_mut().unwrap().patch_decryption_key_provider = Some(transport_reentrant_key)
        });
        let selected = crate::native_boot::prepare()?;
        assert!(REENTERED_BASE.load(std::sync::atomic::Ordering::SeqCst));
        assert!(selected.patch.is_none());
        assert!(running_patch()?.is_none());
        assert!(with_state(|s| Ok(
            s.currently_booting_patch().is_none() && !s.is_known_bad_patch(1)
        ))?);
        assert_eq!(next_boot_patch()?.unwrap().number, 1);
        testing_reset_config();
        Ok(())
    }

    #[test]
    #[serial]
    fn prepared_memory_key_callback_reentry_freezes_base_without_deadlock() -> Result<()> {
        let directory = TempDir::new()?;
        setup_encrypted_native_update(&directory);
        enable_memory_cache_for_test(1024 * 1024);
        assert_eq!(update(None)?, UpdateStatus::UpdateInstalled);
        REENTERED_BASE.store(false, std::sync::atomic::Ordering::SeqCst);
        crate::config::with_config_mut(|c| {
            c.as_mut().unwrap().patch_decryption_key_provider = Some(transport_reentrant_key)
        });
        let selected = crate::native_boot::prepare()?;
        assert!(REENTERED_BASE.load(std::sync::atomic::Ordering::SeqCst));
        assert!(selected.patch.is_none() && selected.memory.is_none());
        assert!(running_patch()?.is_none());
        assert!(with_state(|s| Ok(
            s.currently_booting_patch().is_none() && !s.is_known_bad_patch(1)
        ))?);
        assert_eq!(next_boot_patch()?.unwrap().number, 1);
        testing_reset_config();
        Ok(())
    }

    #[test]
    #[serial]
    fn prepared_memory_capability_without_provider_preserves_legacy_path_behavior() -> Result<()> {
        let directory = TempDir::new()?;
        init_authenticated_boot_test(&directory);
        install_authenticated(1)?;
        crate::config::with_config_mut(|c| {
            c.as_mut().unwrap().native_options = crate::native_boot::NativeOptions {
                capability: 2,
                max_image_bytes: 0,
            };
        });
        let selected = crate::native_boot::prepare()?;
        assert_eq!(selected.patch, Some(1));
        assert!(selected.path.is_some());
        assert!(selected.file.is_none() && selected.memory.is_none());
        assert!(crate::native_boot::acquire_memory(selected.id).is_none());
        assert!(crate::native_boot::begin(selected.id)?);
        report_launch_success()?;
        testing_reset_config();
        Ok(())
    }

    #[test]
    #[serial]
    fn legacy_reopen_preserves_encrypted_candidate_and_records_base() -> Result<()> {
        let directory = TempDir::new()?;
        setup_encrypted_native_update(&directory);
        enable_native_cache_for_test(1024 * 1024);
        assert_eq!(update(None)?, UpdateStatus::UpdateInstalled);
        crate::native_boot::reset();
        crate::config::with_config_mut(|c| {
            let c = c.as_mut().unwrap();
            c.native_options = crate::native_boot::NativeOptions::default();
            c.patch_decryption_key_provider = None;
        });
        validate_next_boot_patch()?;
        report_launch_start()?;
        assert!(running_patch()?.is_none());
        assert_eq!(next_boot_patch()?.unwrap().number, 1);
        assert!(!with_state(|s| Ok(s.is_known_bad_patch(1)))?);
        assert!(directory.path().join("patches/1/transport.aesgcm").exists());
        assert!(crate::c_api::engine::shorebird_next_boot_patch_path().is_null());
        testing_reset_config();
        Ok(())
    }

    #[test]
    #[serial]
    fn refused_source_never_succeeds_when_abort_cannot_clear_breadcrumb() -> Result<()> {
        let directory = TempDir::new()?;
        init_authenticated_boot_test(&directory);
        install_authenticated(1)?;
        let selected = crate::native_boot::prepare()?;
        assert!(crate::native_boot::begin(selected.id)?);
        // Atomic pointer-write sibling cannot be created as a file. This
        // produces a real bookkeeping I/O error without relying on chmod/root.
        std::fs::create_dir(directory.path().join("pointers.json.tmp"))?;
        assert!(crate::native_boot::abort(selected.id, 0).is_err());
        std::fs::remove_dir(directory.path().join("pointers.json.tmp"))?;
        assert!(running_patch()?.is_none());
        report_launch_success()?;
        with_state(|state| {
            assert_eq!(state.currently_booting_patch().map(|p| p.number), Some(1));
            assert!(state
                .copy_events(100)
                .iter()
                .all(|e| e.identifier != EventType::PatchInstallSuccess));
            Ok(())
        })?;
        crate::native_boot::reset();
        handle_prior_boot_failure_if_necessary()?;
        assert!(with_state(|state| Ok(state.is_known_bad_patch(1)))?);
        testing_reset_config();
        Ok(())
    }

    #[test]
    #[serial]
    fn legacy_invalid_candidate_preserves_encrypted_last_good_fallback() -> Result<()> {
        let directory = TempDir::new()?;
        setup_encrypted_native_update(&directory);
        enable_native_cache_for_test(1024 * 1024);
        assert_eq!(update(None)?, UpdateStatus::UpdateInstalled);
        with_mut_state(|state| {
            state.record_boot_start_for_patch(1)?;
            state.record_boot_success()
        })?;
        install_fake_patch(2)?;
        std::fs::remove_file(directory.path().join("patches/2/dlc.vmcode"))?;
        crate::config::with_config_mut(|c| {
            let c = c.as_mut().unwrap();
            c.native_options = crate::native_boot::NativeOptions::default();
            c.patch_decryption_key_provider = None;
        });
        assert!(validate_next_boot_patch().is_err());
        report_launch_start()?;
        assert_eq!(next_boot_patch()?.unwrap().number, 1);
        assert!(running_patch()?.is_none());
        assert!(!with_state(|state| Ok(state.is_known_bad_patch(1)))?);
        assert!(directory.path().join("patches/1/transport.aesgcm").exists());
        testing_reset_config();
        Ok(())
    }

    static BOOT_KEY_LOOKUPS: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);
    unsafe extern "C" fn counting_transport_key(
        id: *const libc::c_char,
        aad: *const libc::c_char,
        output: *mut u8,
        capacity: usize,
        written: *mut usize,
    ) -> bool {
        BOOT_KEY_LOOKUPS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        unsafe { transport_key(id, aad, output, capacity, written) }
    }

    #[test]
    #[serial]
    fn invalid_persisted_auth_or_ciphertext_retires_candidate_before_key_lookup() -> Result<()> {
        for (capability, bad_authentication) in [(1, true), (1, false), (2, true), (2, false)] {
            let directory = TempDir::new()?;
            setup_encrypted_native_update(&directory);
            enable_native_cache_for_test(1024 * 1024);
            crate::config::with_config_mut(|c| {
                c.as_mut().unwrap().native_options.capability = capability
            });
            assert_eq!(update(None)?, UpdateStatus::UpdateInstalled);
            BOOT_KEY_LOOKUPS.store(0, std::sync::atomic::Ordering::SeqCst);
            crate::config::with_config_mut(|c| {
                c.as_mut().unwrap().patch_decryption_key_provider = Some(counting_transport_key)
            });
            if bad_authentication {
                std::fs::write(
                    directory.path().join("patches/1/authentication.json"),
                    b"{}",
                )?;
            } else {
                std::fs::write(
                    directory.path().join("patches/1/transport.aesgcm"),
                    b"tampered ciphertext",
                )?;
            }
            let source = crate::native_boot::prepare()?;
            assert!(source.patch.is_none());
            assert!(next_boot_patch()?.is_none());
            assert!(with_state(|state| Ok(state.is_known_bad_patch(1)))?);
            assert_eq!(
                BOOT_KEY_LOOKUPS.load(std::sync::atomic::Ordering::SeqCst),
                0
            );
            assert!(!directory.path().join("patches/1/dlc.vmcode").exists());
            testing_reset_config();
        }
        Ok(())
    }

    #[test]
    #[serial]
    fn forged_local_native_size_is_bounded_before_allocation_without_tombstone() -> Result<()> {
        let directory = TempDir::new()?;
        setup_encrypted_native_update(&directory);
        enable_native_cache_for_test(1024 * 1024);
        assert_eq!(update(None)?, UpdateStatus::UpdateInstalled);
        with_state(|state| {
            if let Some(mut installed) = state.lifecycle().read_state(1) {
                if let crate::cache::lifecycle::PatchState::InstalledEncryptedTransportV1 {
                    size,
                    ..
                } = &mut installed
                {
                    *size = u64::MAX;
                }
                state.lifecycle().write_state(1, &installed)?;
            }
            Ok(())
        })?;
        BOOT_KEY_LOOKUPS.store(0, std::sync::atomic::Ordering::SeqCst);
        crate::config::with_config_mut(|c| {
            c.as_mut().unwrap().patch_decryption_key_provider = Some(counting_transport_key)
        });
        assert!(crate::native_boot::prepare()?.patch.is_none());
        assert_eq!(next_boot_patch()?.unwrap().number, 1);
        assert!(!with_state(|state| Ok(state.is_known_bad_patch(1)))?);
        assert_eq!(
            BOOT_KEY_LOOKUPS.load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        testing_reset_config();
        Ok(())
    }

    #[test]
    #[serial]
    fn invalid_transfer_discards_partial_without_damaging_existing_authorized_patch() -> Result<()>
    {
        let directory = TempDir::new()?;
        init_authenticated_boot_test(&directory);
        install_authenticated(1)?;
        let patch1_path = directory.path().join("patches/1/dlc.vmcode");
        let patch1_bytes = std::fs::read(&patch1_path)?;

        let mut server = mockito::Server::new();
        let bad_url = format!("{}/patch2", server.url());
        let bad_mock = server
            .mock("GET", "/patch2")
            .with_status(206)
            .with_header("content-range", "bytes 0-3/4")
            .with_body("abcd")
            .expect(1)
            .create();
        let bad_url_clone = bad_url.clone();
        *TRANSPORT_URL_OVERRIDE.lock().unwrap() = Some(bad_url_clone);
        crate::config::with_config_mut(|config| {
            let hooks = &mut config.as_mut().unwrap().network_hooks;
            hooks.download_to_path_fn = None;
            hooks.patch_check_request_fn = |_url, request| {
                use sha2::Digest;
                let hash = hex::encode(sha2::Sha256::digest(b"patch2"));
                let mut response = crate::network::PatchCheckResponse {
                    authentication: None,
                    patch_available: true,
                    patch: Some(crate::network::Patch {
                        number: 2,
                        hash_signature: Some(crate::test_utils::sign_test_message(hash.as_bytes())),
                        hash,
                        download_url: TRANSPORT_URL_OVERRIDE
                            .lock()
                            .unwrap()
                            .clone()
                            .unwrap(),
                        encryption: None,
                    }),
                    rolled_back_patch_numbers: None,
                };
                crate::response_auth::authenticate_test_response(&request, &mut response);
                Ok(response)
            };
        });

        let err = update(None).unwrap_err();
        assert_eq!(
            err.downcast_ref::<UpdateError>(),
            Some(&UpdateError::BadServerResponse)
        );
        bad_mock.assert();

        // Patch 2 partial state and download were cleaned up.
        with_state(|state| {
            assert!(state.lifecycle().read_state(2).is_none());
            assert!(std::fs::symlink_metadata(state.lifecycle().download_artifact_path(2)).is_err());
            Ok(())
        })?;
        // Existing authorized patch 1 is completely untouched.
        assert_eq!(next_boot_patch()?.map(|p| p.number), Some(1));
        assert_eq!(std::fs::read(&patch1_path)?, patch1_bytes);
        validate_next_boot_patch()?;
        testing_reset_config();
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn inflate_rejects_symlink_input_and_never_clobbers_symlink_output() -> Result<()> {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new()?;
        let base = b"hello world";
        let target = b"hello shorebird";
        let mut compressed = std::io::Cursor::new(Vec::new());
        patch::make_patch(base.to_vec(), target.to_vec(), &mut compressed);
        let real_patch = dir.path().join("real.patch");
        std::fs::write(&real_patch, compressed.get_ref())?;

        // Symlink as compressed patch input must be rejected.
        let link_patch = dir.path().join("link.patch");
        symlink(&real_patch, &link_patch)?;
        let out1 = dir.path().join("out1");
        assert!(crate::updater::inflate(
            &link_patch,
            std::io::Cursor::new(base.to_vec()),
            &out1,
            crate::updater::InflateLimits::FILE,
        )
        .is_err());
        assert!(!out1.exists());

        // Symlink as output_path must be atomically replaced, NEVER clobbering target.
        let outside = dir.path().join("outside.txt");
        std::fs::write(&outside, b"do not touch")?;
        let out_link = dir.path().join("out_link");
        symlink(&outside, &out_link)?;
        crate::updater::inflate(
            &real_patch,
            std::io::Cursor::new(base.to_vec()),
            &out_link,
            crate::updater::InflateLimits::FILE,
        )?;
        assert_eq!(std::fs::read(&outside)?, b"do not touch");
        assert!(std::fs::symlink_metadata(&out_link)?.is_file());
        assert_eq!(std::fs::read(&out_link)?, target);
        Ok(())
    }
}
