//! One immutable process selection; never persisted. Lock ordering is updater
//! operation -> selection -> config/state. No selection/config mutex spans a key
//! callback; never acquire operation under config.
use crate::{
    cache::{
        lifecycle::{BadReason, PatchState},
        UpdaterState,
    },
    config::{self, UpdateConfig},
    native_cache, selection_v3,
};
use anyhow::{ensure, Context, Result};
use std::{
    fs::File,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct NativeOptions {
    pub capability: u32,
    pub max_image_bytes: u64,
}
impl NativeOptions {
    pub(crate) fn validate(
        self,
        protocol: u8,
        scope: Option<&crate::selection_v2::ReleaseScope>,
    ) -> Result<()> {
        if protocol == 3 && scope.is_some_and(|s| s.runtime_profile == selection_v3::IOS_AOT_LINK) {
            ensure!(
                cfg!(all(target_os = "ios", target_arch = "aarch64"))
                    && self.capability == 2
                    && self.max_image_bytes > 0,
                "Linked iOS patches require a bounded verified memory source on iOS arm64"
            );
            return Ok(());
        }
        ensure!(self.capability <= 2, "Unknown native source capability");
        if self.capability == 1 {
            ensure!(
                cfg!(any(target_os = "linux", target_os = "android")),
                "Sealed FD capability unsupported on this platform"
            );
        }
        if self.capability == 2 {
            ensure!(
                cfg!(target_os = "windows"),
                "Verified memory capability unsupported on this platform"
            );
        }
        if self.capability != 0
            && (crate::encrypted_patch::has_provider() || crate::security::compiled().is_hardened())
        {
            ensure!(
                self.max_image_bytes > 0,
                "Native source requires a nonzero image budget"
            );
        }
        Ok(())
    }
    pub(crate) fn encrypted(self, config: &UpdateConfig) -> bool {
        matches!(self.capability, 1 | 2)
            && (config.patch_decryption_key_provider.is_some()
                || config.patch_decryption_key_provider_v2.is_some()
                || (config.selection_protocol == 3
                    && config
                        .selection_scope
                        .as_ref()
                        .is_some_and(|s| selection_v3::uses_native_transport(&s.runtime_profile))))
    }
}

#[derive(PartialEq, Eq)]
pub(crate) struct Initialization {
    app: crate::AppConfig,
    #[cfg(target_os = "linux")]
    pub(crate) protected_original: Option<(u64, u64)>,
    yaml: String,
    callbacks: [usize; 4],
    provider: Option<usize>,
    provider_v2: Option<usize>,
    protocol: u8,
    options: NativeOptions,
    scope: Option<crate::selection_v2::ReleaseScope>,
    baseline_callbacks: Option<[usize; 4]>,
}

#[cfg(test)]
pub(crate) fn initialize(
    app: crate::AppConfig,
    callbacks: crate::c_api::engine::FileCallbacks,
    yaml: String,
    options: NativeOptions,
) -> Result<()> {
    initialize_with_scope(app, callbacks, yaml, options, None, None)
}

#[cfg(test)]
pub(crate) fn initialize_with_scope(
    app: crate::AppConfig,
    callbacks: crate::c_api::engine::FileCallbacks,
    yaml: String,
    options: NativeOptions,
    scope: Option<crate::selection_v2::ReleaseScope>,
    baseline_callbacks: Option<crate::c_api::engine::FileCallbacks>,
) -> Result<()> {
    let installed = crate::admission::admit(yaml.as_bytes(), None)?;
    let protocol = if scope.is_some() { 2 } else { 1 };
    initialize_admitted(
        app,
        callbacks,
        yaml,
        installed,
        options,
        protocol,
        scope,
        baseline_callbacks,
        true,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn initialize_admitted(
    app: crate::AppConfig,
    callbacks: crate::c_api::engine::FileCallbacks,
    yaml: String,
    installed: crate::admission::InstalledYaml,
    options: NativeOptions,
    protocol: u8,
    scope: Option<crate::selection_v2::ReleaseScope>,
    baseline_callbacks: Option<crate::c_api::engine::FileCallbacks>,
    checked: bool,
    host_probe: Option<&dyn Fn() -> Option<[u8; 32]>>,
) -> Result<()> {
    installed.require_protocol(u32::from(protocol))?;
    crate::config::require_selection_protocol(protocol);
    options.validate(protocol, scope.as_ref())?;
    let identity = Initialization {
        app: app.clone(),
        #[cfg(target_os = "linux")]
        protected_original: None,
        yaml,
        callbacks: [
            callbacks.open as usize,
            callbacks.read as usize,
            callbacks.seek as usize,
            callbacks.close as usize,
        ],
        provider: crate::encrypted_patch::provider().map(|p| p as usize),
        provider_v2: crate::encrypted_patch::provider_v2().map(|p| p as usize),
        protocol,
        options,
        scope: scope.clone(),
        baseline_callbacks: baseline_callbacks.map(|c| {
            [
                c.open as usize,
                c.read as usize,
                c.seek as usize,
                c.close as usize,
            ]
        }),
    };
    // Resolve the same immutable base as legacy initialization. In test builds
    // Android's APK resolver is used by the existing updater tests as well.
    #[cfg(any(target_os = "android", test))]
    let path = crate::android::libapp_path_from_settings(&app.original_libapp_paths)?;
    #[cfg(not(any(target_os = "android", test)))]
    let path = crate::updater::libapp_path_from_settings(&app.original_libapp_paths)?;
    crate::config::set_config_with_binding(
        app,
        Box::new(crate::c_api::c_file::CFileProvider {
            file_callbacks: callbacks,
        }),
        path,
        &installed,
        crate::network::NetworkHooks::default(),
        options,
        checked,
        protocol,
        scope,
        baseline_callbacks.map(|c| {
            Box::new(crate::c_api::c_file::CFileProvider { file_callbacks: c })
                as Box<dyn crate::ExternalFileProvider>
        }),
        Some(identity),
        host_probe,
    )
}

fn load_state(c: &UpdateConfig) -> Result<UpdaterState> {
    ensure!(
        !config::launch_deferred(),
        "A deferred interpreter launch cannot select native boot sources"
    );
    crate::updater::load_state(c)
}

struct Selection {
    verified_selection: Option<crate::selection_v2::VerifiedSelection>,
    v3_selection: Option<Arc<selection_v3::Selection>>,
    v3_revision: Option<u64>,
    v3_staged: bool,
    id: u64,
    patch: Option<usize>,
    expected_state: Option<PatchState>,
    #[cfg(any(shorebird_engine_static, test))]
    sealed_delivery: Option<crate::network::Patch>,
    path: Option<PathBuf>,
    file: Option<File>,
    memory: Option<Arc<native_cache::VerifiedMemory>>,
    size: u64,
    begun: bool,
    completed: bool,
}
static SELECTION: Mutex<Option<Selection>> = Mutex::new(None);
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

#[cfg(test)]
thread_local! {
    pub(crate) static BEFORE_V3_FINAL_USE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
}

#[cfg(any(shorebird_engine_static, test))]
fn confirm_final_v3_use(confirm: &mut dyn FnMut() -> Result<()>) -> Result<()> {
    #[cfg(test)]
    if let Some(hook) = BEFORE_V3_FINAL_USE.with(|hook| hook.borrow_mut().take()) {
        hook();
    }
    confirm()
}

fn next_id() -> u64 {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    assert_ne!(id, 0, "Native selection ID exhausted");
    id
}
impl Selection {
    fn base() -> Self {
        Self {
            verified_selection: None,
            v3_selection: None,
            v3_revision: None,
            v3_staged: false,
            id: next_id(),
            patch: None,
            expected_state: None,
            #[cfg(any(shorebird_engine_static, test))]
            sealed_delivery: None,
            path: None,
            file: None,
            memory: None,
            size: 0,
            begun: false,
            completed: false,
        }
    }
    fn base_for_config(config: &UpdateConfig) -> Self {
        let mut base = Self::base();
        if config.selection_protocol == 3 {
            base.v3_selection = selection_v3::runtime::current(config)
                .ok()
                .and_then(|(grant, _)| grant)
                .map(Arc::new);
        } else if config.selection_protocol == 2 {
            base.verified_selection = crate::selection_v2::accepted_grant(config)
                .ok()
                .map(|(grant, _)| grant);
        }
        base
    }
    fn fallback_base(&self) -> Self {
        let mut base = Self::base();
        base.verified_selection = self.verified_selection.clone();
        base.v3_selection = self.v3_selection.clone();
        base
    }
    fn owned(&self) -> Result<OwnedSource> {
        Ok(OwnedSource {
            id: self.id,
            patch: self.patch,
            path: self.path.clone(),
            file: self.file.as_ref().map(duplicate).transpose()?,
            memory: self.memory.clone(),
            size: self.size,
        })
    }

    fn check_v3_cache_marker(&self, config: &UpdateConfig) -> Result<()> {
        let number = self.patch.context("No prepared patch")?;
        let mut state = UpdaterState::load_readonly(
            &config.storage_dir,
            &config.download_dir,
            &config.release_version,
            config.patch_public_key.as_deref(),
            config.patch_verification,
        )?;
        selection_v3::runtime::setup_state(config, &mut state)?;
        ensure!(
            self.expected_state.is_some()
                && state.lifecycle().read_state(number) == self.expected_state,
            "Cached source changed"
        );
        Ok(())
    }
}
pub(crate) struct OwnedSource {
    pub id: u64,
    pub patch: Option<usize>,
    pub path: Option<PathBuf>,
    pub file: Option<File>,
    pub memory: Option<Arc<native_cache::VerifiedMemory>>,
    pub size: u64,
}
fn duplicate(file: &File) -> Result<File> {
    #[cfg(unix)]
    {
        use std::os::fd::{AsRawFd, FromRawFd};
        let fd = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(unsafe { File::from_raw_fd(fd) })
    }
    #[cfg(not(unix))]
    {
        Ok(file.try_clone()?)
    }
}
pub(crate) fn needs_immutable_native(config: &UpdateConfig) -> bool {
    crate::security::compiled().is_hardened()
        && (cfg!(any(
            target_os = "android",
            target_os = "linux",
            target_os = "windows"
        )) || config.native_options.capability != 0)
}
pub(crate) fn needs_prepared_route(config: &UpdateConfig) -> Result<bool> {
    if config::launch_deferred() {
        return Ok(false);
    }
    if config.selection_scope.is_some()
        || config.native_options.encrypted(config)
        || needs_immutable_native(config)
    {
        return Ok(true);
    }
    let state = load_state(config)?;
    Ok(state
        .lifecycle()
        .pointers()
        .next_boot_patch
        .is_some_and(|n| {
            matches!(
                state.lifecycle().read_state(n),
                Some(PatchState::InstalledEncryptedTransportV1 { .. })
            )
        }))
}

/// Copied verified context of the immutable prepared source, never a newer
/// next-boot grant that arrived after this process selected its content.
pub(crate) fn selection_context_json(id: u64) -> Result<Option<String>> {
    crate::admission::grant()?;
    let selection = SELECTION.lock().expect("Native selection lock poisoned");
    let source = selection.as_ref().context("No prepared source")?;
    ensure!(source.id == id, "Prepared source token mismatch");
    if let Some(grant) = &source.v3_selection {
        if source.patch.is_none() {
            return Ok(None);
        }
        return config::with_config(|config| {
            selection_v3::runtime::with_authorized(config, grant, source.v3_revision, |_| {
                Ok(Some(grant.context_json()?))
            })
        });
    }
    if !source.begun {
        config::with_config(|config| {
            crate::selection_v2::with_authority_guard(config, || {
                ensure!(
                    authorization_current(config, source),
                    "Prepared authorization became stale"
                );
                Ok(())
            })
        })?;
    }
    if source.patch.is_none() {
        return Ok(None);
    }
    source
        .verified_selection
        .as_ref()
        .map(|grant| grant.context_json())
        .transpose()
}

fn authorization_current(config: &UpdateConfig, source: &Selection) -> bool {
    if config.selection_scope.is_none() || source.patch.is_none() {
        return true;
    }
    if config.selection_protocol == 3 {
        return source.v3_selection.as_ref().is_some_and(|grant| {
            selection_v3::runtime::with_authorized(config, grant, source.v3_revision, |_| Ok(()))
                .is_ok()
        });
    }
    match (
        &source.verified_selection,
        crate::selection_v2::boot_grant(config),
    ) {
        (Some(expected), Ok(Some(current))) => {
            expected.epoch() == current.epoch() && expected.digest() == current.digest()
        }
        _ => false,
    }
}

pub(crate) fn selection_id() -> Option<u64> {
    SELECTION
        .lock()
        .expect("Native selection lock poisoned")
        .as_ref()
        .map(|s| s.id)
}

/// Revalidate the immutable loader input while holding the same selection,
/// config and authorization guards used by begin(). PATH loaders supply the
/// digest of their owned bytes. Sealed FD and memory leases bind the token.
#[cfg(any(shorebird_engine_static, test))]
pub(crate) fn commit_patch_source(identity: &[u8]) -> Result<bool> {
    authenticated_patch_source(identity, PatchSourceAction::Commit)
}

#[cfg(any(shorebird_engine_static, test))]
pub(crate) enum PatchSourceAction {
    Validate,
    Reject,
    Commit,
}

#[cfg(any(shorebird_engine_static, test))]
pub(crate) fn authenticated_patch_source(
    identity: &[u8],
    action: PatchSourceAction,
) -> Result<bool> {
    if let Some(same) = crate::admission::committed_patch(identity) {
        return Ok(same && !matches!(action, PatchSourceAction::Reject));
    }
    let config = config::with_config(|config| Ok(config.clone()))?;
    if config.selection_protocol == 3 {
        return authenticated_v3_source(&config, identity, action);
    }
    let mut selection = SELECTION.lock().expect("Native selection lock poisoned");
    if let Some(same) = crate::admission::committed_patch(identity) {
        return Ok(same && !matches!(action, PatchSourceAction::Reject));
    }
    config::with_config(|config| {
        if crate::config::launch_deferred() {
            return Ok(false);
        }
        crate::selection_v2::with_authority_guard(config, || {
            let mut state = UpdaterState::load_readonly(
                &config.storage_dir,
                &config.download_dir,
                &config.release_version,
                config.patch_public_key.as_deref(),
                config.patch_verification,
            )?;
            let current = state.next_boot_patch().context("No installed patch")?;
            let digest = match identity {
                [b'P', digest @ ..]
                    if digest.len() == 32
                        && selection.is_none()
                        && config.selection_scope.is_none()
                        && !config.native_options.encrypted(config)
                        && !needs_immutable_native(config) =>
                {
                    Some(digest)
                }
                [b'S', rest @ ..] if rest.len() >= 8 => {
                    let token = u64::from_be_bytes(rest[..8].try_into()?);
                    let Some(source) = selection.as_ref() else {
                        return Ok(false);
                    };
                    if source.id != token
                        || source.patch != Some(current.number)
                        || state.lifecycle().read_state(current.number) != source.expected_state
                        || !authorization_current(config, source)
                    {
                        return Ok(false);
                    }
                    if source.path.is_some() {
                        if rest.len() != 40 {
                            return Ok(false);
                        }
                        Some(&rest[8..])
                    } else {
                        if rest.len() != 8 || (source.file.is_none() && source.memory.is_none()) {
                            return Ok(false);
                        }
                        let signed = crate::response_auth::load_authenticated_boot_patch(
                            config,
                            current.number,
                        )?;
                        if source.sealed_delivery.as_ref() != Some(&signed) {
                            return Ok(false);
                        }
                        None
                    }
                }
                _ => return Ok(false),
            };
            if let Some(digest) = digest {
                let hash = hex::encode(digest);
                let Some(PatchState::Installed { signature, .. }) =
                    state.lifecycle().read_state(current.number)
                else {
                    return Ok(false);
                };
                crate::cache::check_patch_signature(
                    &hash,
                    signature.as_deref(),
                    config.patch_public_key.as_deref(),
                )?;
                if config.selection_scope.is_some()
                    || config.patch_response_verification
                        == crate::yaml::PatchResponseVerificationMode::Required
                {
                    let signed = crate::response_auth::load_authenticated_boot_patch(
                        config,
                        current.number,
                    )?;
                    if signed.hash != hash {
                        return Ok(false);
                    }
                }
            }
            match action {
                PatchSourceAction::Validate => {
                    return crate::admission::staged_patch(identity, false, || Ok(()))
                }
                PatchSourceAction::Reject => {
                    return crate::admission::staged_patch(identity, true, || {
                        state.record_boot_failure_for_patch(current.number)?;
                        let mut event = crate::updater::update_failure_event(
                            config,
                            state.client_id(),
                            "interpreter_loader",
                            current.number,
                            &anyhow::anyhow!("Interpreter loader rejected the authenticated image"),
                        );
                        event.identifier = crate::events::EventType::PatchInstallFailure;
                        event.failure_category = Some("corrupt_patch".to_owned());
                        state.queue_event(event)
                    })
                }
                PatchSourceAction::Commit => (),
            }
            crate::admission::freeze_source(false, identity, false, || {
                state.record_boot_start_for_patch(current.number)?;
                state.set_running_patch(Some(current.number));
                config::begin_launch();
                if identity[0] == b'S' {
                    selection.as_mut().expect("Checked prepared source").begun = true;
                }
                Ok(())
            })
        })
    })
}

#[cfg(any(shorebird_engine_static, test))]
fn source_matches_v3(source: &Selection, token: u64, digest: &[u8]) -> bool {
    if source.id != token || source.patch.is_none() {
        return false;
    }
    let Some(grant) = &source.v3_selection else {
        return false;
    };
    if grant.native() {
        digest.is_empty() && (source.file.is_some() || source.memory.is_some())
    } else {
        digest.len() == 32
            && source.path.is_some()
            && grant
                .artifact_hash()
                .is_ok_and(|h| h == hex::encode(digest))
    }
}

#[cfg(any(shorebird_engine_static, test))]
fn authenticated_v3_source(
    config: &UpdateConfig,
    identity: &[u8],
    action: PatchSourceAction,
) -> Result<bool> {
    let [b'S', rest @ ..] = identity else {
        return Ok(false);
    };
    if rest.len() < 8 {
        return Ok(false);
    }
    let (token, digest) = rest.split_at(8);
    let token = u64::from_be_bytes(token.try_into()?);
    let (approved, revision) = {
        let selection = SELECTION.lock().expect("Native selection lock poisoned");
        let Some(source) = selection
            .as_ref()
            .filter(|s| source_matches_v3(s, token, digest))
        else {
            return Ok(false);
        };
        (
            source
                .v3_selection
                .as_ref()
                .expect("Verified source")
                .clone(),
            source.v3_revision,
        )
    };
    // The platform may be locked or the alias may disappear. No state
    // or authority lock spans this provider call.
    if selection_v3::runtime::authorize_point(config, &approved).ok() != revision {
        return Ok(false);
    }
    let mut selection = SELECTION.lock().expect("Native selection lock poisoned");
    if let Some(same) = crate::admission::committed_patch(identity) {
        return Ok(same && !matches!(action, PatchSourceAction::Reject));
    }
    let Some(source) = selection
        .as_mut()
        .filter(|s| source_matches_v3(s, token, digest))
    else {
        return Ok(false);
    };
    let number = source.patch.expect("Verified source number");
    config::with_config(|config| {
        if config::launch_deferred() {
            return Ok(false);
        }
        selection_v3::runtime::with_authorized(config, &approved, revision, |confirm| {
            let mut state = crate::updater::load_state_unselected(config)?;
            if state.lifecycle().read_state(number) != source.expected_state {
                return Ok(false);
            }
            match action {
                PatchSourceAction::Validate => {
                    crate::admission::staged_patch(identity, false, confirm)
                }
                PatchSourceAction::Reject => crate::admission::staged_patch(identity, true, || {
                    confirm()?;
                    state.record_boot_failure_for_patch(number)
                }),
                PatchSourceAction::Commit => {
                    crate::admission::freeze_source(false, identity, false, || {
                        state
                            .lifecycle_mut()
                            .select_authorized_target(Some(number))?;
                        state.record_boot_start_for_patch(number)?;
                        if let Err(error) = confirm_final_v3_use(confirm) {
                            state.lifecycle_mut().abort_boot_retryable(number)?;
                            return Err(error);
                        }
                        state.set_running_patch(Some(number));
                        config::begin_launch();
                        source.begun = true;
                        Ok(())
                    })
                }
            }
        })
    })
}

#[cfg(any(shorebird_engine_static, test))]
pub(crate) fn resolve_interpreter_key_v3(
    token: u64,
    digest: &[u8; 32],
    key_id: &str,
    output: &mut [u8; 32],
) -> Result<()> {
    crate::encrypted_patch::wipe(output);
    let config = config::with_config(|config| Ok(config.clone()))?;
    let staged = |source: &&Selection| {
        source.id == token && source.v3_staged && source.path.is_some() && source.patch.is_some()
    };
    let approved = {
        let selection = SELECTION.lock().expect("Native selection lock poisoned");
        selection
            .as_ref()
            .filter(staged)
            .and_then(|s| s.v3_selection.clone())
            .filter(|grant| grant.matches_artifact(digest, key_id))
            .context("Interpreter key does not match a staged source")?
    };
    let result = (|| -> Result<()> {
        let key = selection_v3::runtime::resolve_interpreter(&config, &approved, || {
            let selection = SELECTION.lock().expect("Native selection lock poisoned");
            let source = selection
                .as_ref()
                .filter(staged)
                .context("Interpreter staging changed during key resolution")?;
            config::with_config(|config| {
                ensure!(!config::launch_deferred(), "Interpreter launch is deferred");
                source.check_v3_cache_marker(config)?;
                source
                    .v3_revision
                    .context("Staged binding revision missing")
            })
        })?;
        let selection = SELECTION.lock().expect("Native selection lock poisoned");
        let source = selection
            .as_ref()
            .filter(staged)
            .context("Interpreter staging changed during key resolution")?;
        config::with_config(|config| {
            ensure!(!config::launch_deferred(), "Interpreter launch is deferred");
            selection_v3::runtime::with_authorized(
                config,
                &approved,
                source.v3_revision,
                |confirm| {
                    source.check_v3_cache_marker(config)?;
                    crate::admission::guarded(|| {
                        confirm_final_v3_use(confirm)?;
                        output.copy_from_slice(&key.0);
                        Ok(())
                    })?
                },
            )
        })
    })();
    if result.is_err() {
        crate::encrypted_patch::wipe(output);
        let mut selection = SELECTION.lock().expect("Native selection lock poisoned");
        if let Some(source) = selection.as_mut().filter(|s| s.id == token) {
            source.v3_staged = false;
        }
    }
    result
}

/// Clone an already authenticated image for a caller-owned lease.
pub(crate) fn acquire_memory(id: u64) -> Option<Arc<native_cache::VerifiedMemory>> {
    let selection = SELECTION.lock().expect("Native selection lock poisoned");
    let source = selection.as_ref().filter(|s| s.id == id)?;
    if let Some(grant) = source
        .v3_selection
        .as_ref()
        .filter(|g| !(source.begun && g.native()))
    {
        return config::with_config(|config| {
            selection_v3::runtime::with_authorized(config, grant, source.v3_revision, |confirm| {
                crate::admission::guarded(|| {
                    confirm()?;
                    Ok(source.memory.clone())
                })?
            })
        })
        .ok()
        .flatten();
    }
    crate::admission::guarded(|| source.memory.clone())
        .ok()
        .flatten()
}

fn diagnostic(
    config: &UpdateConfig,
    number: usize,
    error: &anyhow::Error,
    category: Option<&str>,
) -> Result<()> {
    let result = config::with_config(|_| {
        let mut state = load_state(config)?;
        let mut event = crate::updater::update_failure_event(
            config,
            state.client_id(),
            "native_boot",
            number,
            error,
        );
        if let Some(category) = category {
            event.failure_category = Some(category.to_owned());
        }
        state.queue_event(event)
    });
    if let Err(error) = result {
        shorebird_error!("Could not queue native boot diagnostic: {:#}", error);
    }
    Ok(())
}

/// Every recoverable failure freezes BASE with an identity. Never expose an
/// implicit next-boot selection after crypto or allocation has refused it.
pub(crate) fn prepare() -> Result<OwnedSource> {
    // Fast repeat consumers require no update operation and perform no crypto.
    {
        let mut selection = SELECTION.lock().expect("Native selection lock poisoned");
        if selection.is_some() {
            return export_current_source(&mut selection);
        }
    }
    let config = config::with_config(|c| Ok(c.clone()))?;
    let result = crate::updater_lock::with_updater_thread_lock(|_| {
        {
            let mut selection = SELECTION.lock().expect("Native selection lock poisoned");
            if selection.is_some() {
                return export_current_source(&mut selection);
            }
        }
        if config.selection_protocol == 3 {
            return prepare_v3(&config);
        }
        // Do not retain the selection/config mutex across the application key
        // callback. The operation lock serializes expensive materialization;
        // reentrant/concurrent preparation can freeze BASE without blocking.
        // Publication below then respects whichever source froze first.
        let selected = loop {
            let candidate = config::with_config(|_| {
                let state = load_state(&config)?;
                Ok(state.next_boot_patch().map(|p| {
                    let number = p.number;
                    (p, state.lifecycle().read_state(number), state.client_id())
                }))
            })?;
            let Some((patch_info, state, client_id)) = candidate else {
                break Selection::base_for_config(&config);
            };
            let number = patch_info.number;
            if matches!(
                state,
                Some(PatchState::InstalledEncryptedTransportV1 { .. })
            ) && !config.native_options.encrypted(&config)
            {
                // An older/provider-free integration cannot consume this format.
                // Retain it for a capable fresh process; never hash it as code.
                break Selection::base_for_config(&config);
            }
            let result: Result<Selection> = (|| {
                // Capture the grant before any external key callback. A newer
                // authorization must invalidate this unbegun source, rather
                // than relabel bytes/key resolution with a later descriptor.
                let verified_selection = crate::selection_v2::boot_grant(&config)?;
                if config.native_options.encrypted(&config) || needs_immutable_native(&config) {
                    ensure!(
                        config.native_options.capability != 0,
                        native_cache::TransportUnavailable
                    );
                    let patch =
                        crate::response_auth::load_authenticated_boot_patch(&config, number)
                            .context(crate::UpdateError::InvalidSignature)?;
                    let (image, actual_size) = if config.native_options.encrypted(&config) {
                        let Some(PatchState::InstalledEncryptedTransportV1 {
                            size,
                            ciphertext_size,
                            ..
                        }) = state.as_ref()
                        else {
                            anyhow::bail!("Encrypted native mode refuses legacy executable state");
                        };
                        let path = native_cache::transport_path(&config, number);
                        let actual = crate::encrypted_patch::validate_ciphertext(
                            &config, &patch, &client_id, &path,
                        )?;
                        ensure!(
                            actual == *ciphertext_size,
                            "Installed ciphertext size mismatch"
                        );
                        ensure!(
                            *size > 0 && *size <= config.native_options.max_image_bytes,
                            native_cache::ResourceLimit
                        );
                        if config.native_options.capability == 2 {
                            let memory = native_cache::reconstruct_memory(
                                &config, &patch, &client_id, &path, *size,
                            )?;
                            let count = memory.bytes().len() as u64;
                            (native_cache::NativeImage::Memory(memory), count)
                        } else {
                            let file = native_cache::create_source()?;
                            let (mut file, count) = native_cache::reconstruct_bounded(
                                &config,
                                &patch,
                                &client_id,
                                &path,
                                Some(*size),
                                file,
                            )?;
                            ensure!(count == *size, crate::UpdateError::CorruptPatch);
                            native_cache::seal_and_verify(&mut file, &patch, count, &config)?;
                            (native_cache::NativeImage::Sealed(file), count)
                        }
                    } else {
                        let Some(PatchState::Installed { size, signature }) = state.as_ref() else {
                            anyhow::bail!("Missing installed native image");
                        };
                        ensure!(
                            patch.encryption.is_none(),
                            native_cache::TransportUnavailable
                        );
                        ensure!(
                            signature.is_some() && *signature == patch.hash_signature,
                            crate::UpdateError::InvalidSignature
                        );
                        (
                            native_cache::copy_installed_image(
                                &config,
                                &patch,
                                &patch_info.path,
                                *size,
                            )?,
                            *size,
                        )
                    };
                    let (file, memory) = match image {
                        native_cache::NativeImage::Sealed(file) => (Some(file), None),
                        native_cache::NativeImage::Memory(memory) => (None, Some(Arc::new(memory))),
                    };
                    Ok(Selection {
                        verified_selection,
                        v3_selection: None,
                        v3_revision: None,
                        v3_staged: false,
                        id: next_id(),
                        patch: Some(number),
                        expected_state: state.clone(),
                        #[cfg(any(shorebird_engine_static, test))]
                        sealed_delivery: Some(patch),
                        path: None,
                        file,
                        memory,
                        size: actual_size,
                        begun: false,
                        completed: false,
                    })
                } else {
                    ensure!(
                        matches!(state, Some(PatchState::Installed { .. })),
                        "Legacy loader refuses encrypted native cache"
                    );
                    config::with_config(|_| {
                        let mut current = load_state(&config)?;
                        crate::response_auth::verify_boot_patch(&config, &patch_info)?;
                        current.validate_next_boot_patch()
                    })?;
                    Ok(Selection {
                        verified_selection,
                        v3_selection: None,
                        v3_revision: None,
                        v3_staged: false,
                        id: next_id(),
                        patch: Some(number),
                        expected_state: state.clone(),
                        #[cfg(any(shorebird_engine_static, test))]
                        sealed_delivery: None,
                        path: Some(patch_info.path),
                        file: None,
                        memory: None,
                        size: 0,
                        begun: false,
                        completed: false,
                    })
                }
            })();
            crate::admission::grant()?;
            match result {
                Ok(source) => break source,
                Err(_)
                    if config.selection_scope.is_some()
                        && crate::selection_v2::boot_grant(&config)
                            .ok()
                            .flatten()
                            .is_none() =>
                {
                    // Lease/authorization refusal cannot quarantine valid content.
                    break Selection::base_for_config(&config);
                }
                Err(error)
                    if error.is::<crate::encrypted_patch::KeyResolutionFailed>()
                        || error.is::<crate::selection_v2::AuthorizationUnavailable>()
                        || error.is::<native_cache::TransportUnavailable>()
                        || native_cache::is_resource_error(&error)
                        || error.is::<native_cache::ResourceLimit>() =>
                {
                    let category = if error.is::<crate::encrypted_patch::KeyResolutionFailed>() {
                        "key_resolution_failed"
                    } else {
                        "native_source_unavailable"
                    };
                    diagnostic(&config, number, &error, Some(category))?;
                    break Selection::base_for_config(&config);
                }
                Err(error) => {
                    config::with_config(|_| {
                        let mut current = load_state(&config)?;
                        // Rollback/replacement must not condemn another live candidate.
                        if current.lifecycle().pointers().next_boot_patch == Some(number)
                            && current.lifecycle().read_state(number) == state
                        {
                            current
                                .lifecycle_mut()
                                .mark_bad(number, BadReason::ValidationFailed)?;
                            current.lifecycle_mut().recompute_next_boot()?;
                        }
                        Ok(())
                    })?;
                    diagnostic(&config, number, &error, None)?;
                }
            }
        };
        let mut selection = SELECTION.lock().expect("Native selection lock poisoned");
        if selection.is_none() {
            config::with_config(|_| {
                crate::selection_v2::with_authority_guard(&config, || {
                    let current = load_state(&config)?;
                    let still_current = authorization_current(&config, &selected)
                        && selected.patch.is_none_or(|number| {
                            current.lifecycle().pointers().next_boot_patch == Some(number)
                                && current.lifecycle().read_state(number) == selected.expected_state
                        });
                    // Publish while still holding the state/config serialization,
                    // not in a gap after a successful candidate identity check.
                    *selection = Some(if still_current {
                        selected
                    } else {
                        Selection::base_for_config(&config)
                    });
                    Ok(())
                })
            })?;
        }
        // A concurrent/reentrant consumer may already have frozen BASE. Never
        // overwrite that process decision after the external callback returns.
        export_source(&mut selection)
    });
    match result {
        Err(error)
            if matches!(
                error.downcast_ref::<crate::UpdateError>(),
                Some(crate::UpdateError::UpdateAlreadyInProgress)
            ) =>
        {
            let mut selection = SELECTION.lock().expect("Native selection lock poisoned");
            if selection.is_none() {
                crate::admission::grant()?;
                *selection = Some(Selection::base_for_config(&config));
            }
            export_source(&mut selection)
        }
        result => result,
    }
}

fn prepare_v3(config: &UpdateConfig) -> Result<OwnedSource> {
    let candidate = (|| -> Result<Selection> {
        config::with_config(|config| {
            selection_v3::runtime::with_boot_bookkeeping(config, || {
                crate::updater::handle_prior_boot_failure_for_config(config)
            })
        })?;
        let (grant, now) = selection_v3::runtime::current(config)?;
        let grant = grant.context("No accepted v3 grant")?;
        ensure!(grant.status(now)? == "patch", "No usable v3 patch");
        let number = grant.patch_number().context("No approved patch")?;
        let state = config::with_config(crate::updater::load_state_unselected)?;
        ensure!(
            selection_v3::runtime::content_ready(&grant, &state, number)?,
            "Approved artifact unavailable"
        );
        let path = state.lifecycle().installed_artifact_path(number);
        let mut source = Selection::base();
        source.patch = Some(number);
        source.expected_state = state.lifecycle().read_state(number);
        source.v3_revision = Some(selection_v3::runtime::authorize_point(config, &grant)?);
        if grant.native() {
            let image = selection_v3::runtime::materialize_native(config, &grant, &path)?;
            match image {
                native_cache::NativeImage::Sealed(file) => {
                    source.size = file.metadata()?.len();
                    source.file = Some(file);
                }
                native_cache::NativeImage::Memory(memory) => {
                    source.size = memory.bytes().len() as u64;
                    source.memory = Some(Arc::new(memory));
                }
            }
        } else {
            selection_v3::runtime::verify_interpreter(&grant, &path)?;
            source.path = Some(path);
        }
        source.v3_selection = Some(Arc::new(grant));
        Ok(source)
    })();
    let mut selection = SELECTION.lock().expect("Native selection lock poisoned");
    if selection.is_some() {
        return export_current_source(&mut selection);
    }
    if let Ok(candidate) = candidate {
        let grant = candidate
            .v3_selection
            .as_ref()
            .expect("Verified source")
            .clone();
        let accepted = config::with_config(|config| {
            selection_v3::runtime::with_authorized(
                config,
                &grant,
                candidate.v3_revision,
                |confirm| {
                    let state = crate::updater::load_state_unselected(config)?;
                    let number = candidate.patch.expect("Verified source");
                    ensure!(
                        state.lifecycle().read_state(number) == candidate.expected_state,
                        "Cached source changed"
                    );
                    crate::admission::guarded(|| {
                        confirm()?;
                        *selection = Some(candidate);
                        Ok(())
                    })?
                },
            )
        });
        if accepted.is_ok() {
            return export_current_source(&mut selection);
        }
    }
    crate::admission::grant()?;
    *selection = Some(Selection::base_for_config(config));
    export_source(&mut selection)
}

fn export_current_source(selection: &mut Option<Selection>) -> Result<OwnedSource> {
    config::with_config(|config| {
        ensure!(!config::launch_deferred(), "Interpreter launch is deferred");
        let source = selection.as_ref().context("No prepared source")?;
        if !source.begun && source.patch.is_some() {
            if let Some(grant) = source.v3_selection.clone() {
                let revision = source.v3_revision;
                let fallback = source.fallback_base();
                match selection_v3::runtime::with_authorized(config, &grant, revision, |confirm| {
                    export_source_checked(selection, confirm)
                }) {
                    Ok(source) => return Ok(source),
                    Err(_) => *selection = Some(fallback),
                }
            }
        }
        export_source(selection)
    })
}

fn export_source(selection: &mut Option<Selection>) -> Result<OwnedSource> {
    export_source_checked(selection, &mut || Ok(()))
}

fn export_source_checked(
    selection: &mut Option<Selection>,
    confirm: &mut dyn FnMut() -> Result<()>,
) -> Result<OwnedSource> {
    crate::admission::guarded(|| {
        let source = selection.as_ref().context("Missing process selection")?;
        match source.owned() {
            Ok(owned) => {
                confirm()?;
                Ok(owned)
            }
            Err(error) if !source.begun => {
                shorebird_error!(
                    "Could not duplicate native boot source; freezing BASE: {:#}",
                    error
                );
                *selection = Some(source.fallback_base());
                selection.as_ref().unwrap().owned()
            }
            Err(error) => Err(error), // A running process cannot switch code on FD exhaustion.
        }
    })?
}

pub(crate) fn begin(id: u64) -> Result<bool> {
    let mut selection = SELECTION.lock().expect("Native selection lock poisoned");
    let source = selection.as_mut().context("No prepared source")?;
    if source.id != id {
        return Ok(false);
    }
    if source.begun
        && source
            .v3_selection
            .as_ref()
            .is_some_and(|grant| grant.native())
    {
        return crate::admission::guarded(|| true);
    }
    if let Some(grant) = source
        .v3_selection
        .clone()
        .filter(|_| source.patch.is_some())
    {
        source.v3_staged = false;
        let valid = config::with_config(|config| {
            ensure!(!config::launch_deferred(), "Interpreter launch is deferred");
            selection_v3::runtime::with_authorized(config, &grant, source.v3_revision, |confirm| {
                source.check_v3_cache_marker(config)?;
                crate::admission::guarded(|| {
                    confirm()?;
                    source.v3_staged = true;
                    Ok(())
                })?
            })
        })
        .is_ok();
        if !valid && !source.begun {
            *selection = Some(source.fallback_base());
        }
        return Ok(valid);
    }
    if source.begun {
        return config::with_config(|_| {
            ensure!(!config::launch_deferred(), "Interpreter launch is deferred");
            Ok(true)
        });
    }
    let accepted = config::with_config(|config| {
        crate::selection_v2::with_authority_guard(config, || {
            if !authorization_current(config, source) {
                return Ok(false);
            }
            let mut state = load_state(config)?;
            if let Some(number) = source.patch {
                if state.lifecycle().pointers().next_boot_patch != Some(number)
                    || state.lifecycle().read_state(number) != source.expected_state
                {
                    return Ok(false);
                }
                // A hardened engine may stage bytes and resolve keys after this
                // probe. Only the final grant for the owned source starts boot.
                if crate::security::compiled().is_hardened() {
                    return Ok(true);
                }
                state.record_boot_start_for_patch(number)?;
            }
            state.set_running_patch(source.patch);
            Ok(true)
        })
    })?;
    if !accepted {
        *selection = Some(source.fallback_base());
        return Ok(false);
    }
    if source.patch.is_none() || !crate::security::compiled().is_hardened() {
        source.begun = true;
    }
    Ok(true)
}

pub(crate) fn abort(id: u64, failure: u32) -> Result<bool> {
    crate::admission::grant()?;
    ensure!(failure <= 1, "Unknown prepared-source failure");
    let mut selection = SELECTION.lock().expect("Native selection lock poisoned");
    let source = selection.as_ref().context("No prepared source")?;
    if source.id != id || source.completed {
        return Ok(false);
    }
    let number = source.patch;
    let expected_state = source.expected_state.clone();
    let fallback = source.fallback_base();
    if let Some(grant) = source.v3_selection.clone().filter(|_| number.is_some()) {
        let number = number.expect("Prepared patch");
        if source.begun {
            if failure != 1 {
                return Ok(false);
            }
            return config::with_config(|config| {
                selection_v3::runtime::with_boot_bookkeeping(config, || {
                    let mut state = crate::updater::load_state_unselected(config)?;
                    if state.lifecycle().pointers().currently_booting_patch != Some(number)
                        || state.lifecycle().read_state(number) != expected_state
                    {
                        return Ok(false);
                    }
                    crate::admission::guarded(|| {
                        state.record_boot_failure_for_patch(number)?;
                        source_failure_event(config, &mut state, number)?;
                        Ok(true)
                    })?
                })
            });
        }
        let revision = source.v3_revision;
        // Freeze the process fallback even if the grant is stale. Keep the
        // cache when the loader deferred or the authority changed.
        crate::admission::guarded(|| *selection = Some(fallback))?;
        if failure == 1 {
            config::with_config(|config| {
                selection_v3::runtime::with_authorized(config, &grant, revision, |confirm| {
                    let mut state = crate::updater::load_state_unselected(config)?;
                    if state.lifecycle().read_state(number) == expected_state {
                        crate::admission::guarded(|| {
                            confirm()?;
                            state.record_boot_failure_for_patch(number)
                        })??;
                    }
                    Ok(())
                })
            })?;
        }
        return Ok(true);
    }
    config::with_config(|config| {
        crate::selection_v2::with_authority_guard(config, || {
            let current_authority =
                authorization_current(config, selection.as_ref().expect("Checked source"));
            crate::admission::guarded(|| {
                *selection = Some(fallback);
                let mut state = if crate::security::compiled().is_hardened() {
                    let mut state = UpdaterState::load_readonly(
                        &config.storage_dir,
                        &config.download_dir,
                        &config.release_version,
                        config.patch_public_key.as_deref(),
                        config.patch_verification,
                    )?;
                    if config.selection_scope.is_some() {
                        state.lifecycle_mut().enable_explicit_selection();
                    }
                    state
                } else {
                    load_state(config)?
                };
                state.set_running_patch(None);
                if let Some(number) = number {
                    if failure == 0 {
                        state.lifecycle_mut().abort_boot_retryable(number)?;
                    } else if current_authority
                        && state.next_boot_patch().is_some_and(|p| p.number == number)
                        && state.lifecycle().read_state(number) == expected_state
                    {
                        state.record_boot_failure_for_patch(number)?;
                    } else {
                        state.lifecycle_mut().abort_boot_retryable(number)?;
                    }
                    let error = anyhow::anyhow!(if failure == 0 {
                        "Native loader refused authenticated source"
                    } else {
                        "Native loader proved image invalid"
                    });
                    let mut event = crate::updater::update_failure_event(
                        config,
                        state.client_id(),
                        "native_loader",
                        number,
                        &error,
                    );
                    if failure == 1 {
                        event.identifier = crate::events::EventType::PatchInstallFailure;
                    }
                    event.failure_category = Some(
                        if failure == 0 {
                            "native_loader_retryable"
                        } else {
                            "corrupt_patch"
                        }
                        .to_owned(),
                    );
                    state.queue_event(event)?;
                }
                Ok(true)
            })?
        })
    })
}

fn source_failure_event(
    config: &UpdateConfig,
    state: &mut UpdaterState,
    number: usize,
) -> Result<()> {
    let mut event = crate::updater::update_failure_event(
        config,
        state.client_id(),
        "boot",
        number,
        &anyhow::anyhow!("Authenticated source failed to launch"),
    );
    event.identifier = crate::events::EventType::PatchInstallFailure;
    state.queue_event(event)
}

/// Serialize success bookkeeping against begin/abort. Some(None) is an
/// explicit BASE/unbegun selection and must never consume a stale breadcrumb.
pub(crate) fn with_success_guard<F, T>(f: F) -> Result<T>
where
    F: FnOnce(Option<Option<usize>>) -> Result<T>,
{
    let mut selection = SELECTION.lock().expect("Native selection lock poisoned");
    let expected = selection
        .as_ref()
        .map(|source| if source.begun { source.patch } else { None });
    let result = f(expected);
    if let Some(source) = selection
        .as_mut()
        .filter(|source| source.begun && result.is_ok())
    {
        source.completed = true;
    }
    result
}

#[cfg(any(test, feature = "test-hooks"))]
pub(crate) fn reset() {
    *SELECTION.lock().expect("Native selection lock poisoned") = None;
}

#[cfg(test)]
mod tests {
    use super::*;
    use serial_test::serial;
    use tempfile::TempDir;
    fn app(tmp: &TempDir) -> crate::AppConfig {
        crate::AppConfig {
            app_storage_dir: tmp.path().to_str().unwrap().to_owned(),
            code_cache_dir: tmp.path().to_str().unwrap().to_owned(),
            release_version: "1".to_owned(),
            original_libapp_paths: vec![tmp
                .path()
                .join("lib/arch/libapp.so")
                .to_str()
                .unwrap()
                .to_owned()],
        }
    }
    #[test]
    #[serial]
    fn checked_init_is_idempotent_and_rejects_incompatible_identity() {
        crate::testing_reset_config();
        let tmp = TempDir::new().unwrap();
        let callbacks = crate::c_api::engine::FileCallbacks::new();
        initialize(
            app(&tmp),
            callbacks,
            "app_id: test".into(),
            NativeOptions::default(),
        )
        .unwrap();
        let prepared = prepare().unwrap();
        initialize(
            app(&tmp),
            callbacks,
            "app_id: test".into(),
            NativeOptions::default(),
        )
        .unwrap();
        assert_eq!(prepare().unwrap().id, prepared.id);
        assert!(initialize(
            app(&tmp),
            callbacks,
            "app_id: changed".into(),
            NativeOptions::default()
        )
        .is_err());
        crate::testing_reset_config();
    }
    #[test]
    #[serial]
    fn unknown_capability_rejected_without_publishing_configuration() {
        crate::testing_reset_config();
        let tmp = TempDir::new().unwrap();
        assert!(initialize(
            app(&tmp),
            crate::c_api::engine::FileCallbacks::new(),
            "app_id: test".into(),
            NativeOptions {
                capability: 3,
                max_image_bytes: 1
            }
        )
        .is_err());
        assert!(config::with_config(|_| Ok(())).is_err());
        crate::testing_reset_config();
    }
    #[test]
    #[serial]
    fn legacy_verified_memory_capability_is_windows_only_and_provider_free_budget_is_unchanged() {
        crate::testing_reset_config();
        assert_eq!(
            NativeOptions {
                capability: 2,
                max_image_bytes: 0
            }
            .validate(1, None)
            .is_ok(),
            cfg!(target_os = "windows")
        );
        crate::testing_reset_config();
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    #[test]
    #[serial]
    fn unsupported_platform_refuses_sealed_capability_even_without_a_provider() {
        crate::testing_reset_config();
        assert!(NativeOptions {
            capability: 1,
            max_image_bytes: 1
        }
        .validate(1, None)
        .is_err());
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_os = "windows"))]
    unsafe extern "C" fn unavailable_key(
        _: *const libc::c_char,
        _: *const libc::c_char,
        _: *mut u8,
        _: usize,
        _: *mut usize,
    ) -> bool {
        false
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_os = "windows"))]
    #[test]
    #[serial]
    fn failed_secure_migration_exposes_no_config_and_requires_secure_retry() {
        crate::testing_reset_config();
        let tmp = TempDir::new().unwrap();
        UpdaterState::load_or_new_on_error(
            tmp.path(),
            &tmp.path().join("downloads"),
            "1",
            None,
            crate::yaml::PatchVerificationMode::Strict,
        );
        std::fs::write(tmp.path().join("patches"), b"not a directory").unwrap();
        assert!(crate::encrypted_patch::set_provider(Some(unavailable_key)));
        let capability = if cfg!(target_os = "windows") { 2 } else { 1 };
        assert!(NativeOptions {
            capability,
            max_image_bytes: 0
        }
        .validate(1, None)
        .is_err());
        let options = NativeOptions {
            capability,
            max_image_bytes: 1024,
        };
        let yaml = format!("app_id: test\npatch_public_key: {}\npatch_verification: strict\npatch_response_verification: required", crate::test_utils::response_test_public_key());
        let callbacks = crate::c_api::engine::FileCallbacks::new();
        assert!(initialize(app(&tmp), callbacks, yaml.clone(), options).is_err());
        assert!(config::with_config(|_| Ok(())).is_err());
        assert!(initialize(app(&tmp), callbacks, yaml.clone(), NativeOptions::default()).is_err());
        assert!(crate::init(
            app(&tmp),
            Box::new(crate::c_api::c_file::CFileProvider {
                file_callbacks: callbacks
            }),
            &yaml
        )
        .is_err());
        assert!(config::with_config(|_| Ok(())).is_err());
        std::fs::remove_file(tmp.path().join("patches")).unwrap();
        initialize(app(&tmp), callbacks, yaml, options).unwrap();
        assert!(config::with_config(|_| Ok(())).is_ok());
        crate::testing_reset_config();
    }

    #[test]
    #[serial]
    fn resolve_interpreter_key_v3_wipes_output_buffer_on_error() {
        crate::testing_reset_config();
        let tmp = TempDir::new().unwrap();
        let callbacks = crate::c_api::engine::FileCallbacks::new();
        initialize(
            app(&tmp),
            callbacks,
            "app_id: test".into(),
            NativeOptions::default(),
        )
        .unwrap();
        let mut output = [0xAAu8; 32];
        let digest = [0x11u8; 32];
        assert!(resolve_interpreter_key_v3(999, &digest, "key-1", &mut output).is_err());
        assert_eq!(output, [0u8; 32]);
        crate::testing_reset_config();
    }
}

/// Atomic process/authorization/effective-next snapshot. Taking selection first
/// matches begin/abort lock order; acceptance cannot change the journal while
/// this reads the process identity and reconstructs next-boot pointers.
pub(crate) fn selection_status_json() -> Result<Option<String>> {
    let selected = SELECTION.lock().expect("Native selection lock poisoned");
    config::with_config(|config| {
        if config.selection_scope.is_none() {
            return Ok(None);
        }
        if config.selection_protocol == 3 {
            let current = selected.as_ref().filter(|s| s.begun || s.patch.is_none());
            return Ok(Some(selection_v3::runtime::status_json(
                config,
                current.and_then(|s| s.v3_selection.as_deref()),
                current.and_then(|s| s.patch),
            )?));
        }
        crate::selection_v2::with_authority_guard(config, || {
            let state = crate::cache::UpdaterState::load_readonly(
                &config.storage_dir,
                &config.download_dir,
                &config.release_version,
                config.patch_public_key.as_deref(),
                config.patch_verification,
            )?;
            let accepted = crate::selection_v2::accepted_grant(config).ok();
            let current = selected
                .as_ref()
                .filter(|source| source.begun || source.patch.is_none());
            let current_grant = current.and_then(|source| source.verified_selection.as_ref());
            let current_patch = current.and_then(|source| source.patch);
            // One captured lease decision governs the complete snapshot,
            // including when hashing cached content crosses a clock boundary.
            let activation = accepted
                .as_ref()
                .map(|(grant, floor)| grant.activation(crate::time::unix_timestamp().max(*floor)));
            let mut next_patch = None;
            if let Some((grant, _)) = &accepted {
                if activation == Some(crate::selection_v2::Activation::Patch) {
                    if let crate::selection_v2::ContentReadiness::Ready(number) =
                        crate::selection_v2::content_readiness(config, &state, grant)?
                    {
                        next_patch = Some(number);
                    }
                }
            }
            let identity = |grant: Option<&crate::selection_v2::VerifiedSelection>,
                            patch: Option<usize>| {
                let (variant, license) = match (grant, patch) {
                    (Some(grant), Some(_)) => (
                        grant.descriptor().variant_id.as_str(),
                        grant.descriptor().license_type.as_str(),
                    ),
                    _ => ("free", "free"),
                };
                serde_json::json!({
                    "epoch": grant.map_or_else(|| "0".to_owned(), |g| g.epoch().to_string()),
                    "digest": grant.map(|g| g.digest()),
                    "variant_id": variant,
                    "license_type": license,
                    "patch_number": patch.map(|n| n.to_string())
                })
            };
            let accepted_grant = accepted.as_ref().map(|(grant, _)| grant);
            let accepted_patch = accepted_grant
                .and_then(|grant| grant.descriptor().target.patch_number.as_ref())
                .map(|n| n.parse::<usize>().expect("verified patch"));
            let current_json = identity(current_grant, current_patch);
            let mut accepted_json = identity(accepted_grant, accepted_patch);
            accepted_json["target_kind"] = serde_json::json!(if accepted_patch.is_some() {
                "patch"
            } else {
                "base"
            });
            let reason = match activation {
                None => "no_authorization",
                Some(crate::selection_v2::Activation::Expired) => "expired",
                Some(crate::selection_v2::Activation::NotYetValid) => "not_yet_valid",
                Some(crate::selection_v2::Activation::Base) => "selected_base",
                Some(crate::selection_v2::Activation::Patch) if next_patch.is_some() => "ready",
                Some(crate::selection_v2::Activation::Patch) => {
                    if accepted_patch.is_some_and(|n| {
                        matches!(
                            state.lifecycle().read_state(n),
                            Some(PatchState::Bad { .. })
                        )
                    }) {
                        "quarantined"
                    } else {
                        "content_unavailable"
                    }
                }
            };
            let next_identity = identity(accepted_grant, next_patch);
            let restart_required = current_json["epoch"] != accepted_json["epoch"]
                || current_json["digest"] != accepted_json["digest"]
                || current_patch != next_patch;
            Ok(Some(serde_json::to_string(&serde_json::json!({
                "version": 2,
                "current": current_json,
                "accepted": accepted_json,
                "next_boot": {"variant_id":next_identity["variant_id"],"license_type":next_identity["license_type"],"patch_number":next_identity["patch_number"],"reason":reason},
                "restart_required": restart_required
            }))?))
        })
    })
}
