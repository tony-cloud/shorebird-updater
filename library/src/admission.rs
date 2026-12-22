//! Process admission and the final grant for each use of an executable or key.
use crate::{integrity, security, yaml::YamlConfig};
use anyhow::{ensure, Result};
use std::cell::Cell;
use std::sync::{Mutex, MutexGuard};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MacPolicyResource {
    pub owner_bundle: std::path::PathBuf,
    pub selected_executable: std::path::PathBuf,
    pub yaml_path: std::path::PathBuf,
}
pub(crate) type MacResourceInput =
    Option<std::result::Result<MacPolicyResource, integrity::IntegrityFailure>>;

pub(crate) const MAX_YAML_BYTES: usize = 1024 * 1024;

#[cfg(any(shorebird_engine_static, test))]
#[derive(Debug, PartialEq, Eq)]
struct CommittedSource {
    base: bool,
    identity: Vec<u8>,
}

struct State {
    mac_resource: Option<MacPolicyResource>,
    initialized: bool,
    authenticated_install: bool,
    observation_conflict: Option<&'static str>,
    refusal: Option<&'static str>,
    status: &'static str,
    #[cfg(any(shorebird_engine_static, test))]
    source: Option<CommittedSource>,
    #[cfg(any(shorebird_engine_static, test))]
    independent_base: Option<Vec<u8>>,
}
impl State {
    const fn new() -> Self {
        Self {
            mac_resource: None,
            initialized: false,
            authenticated_install: false,
            observation_conflict: None,
            refusal: None,
            status: "not_checked",
            #[cfg(any(shorebird_engine_static, test))]
            source: None,
            #[cfg(any(shorebird_engine_static, test))]
            independent_base: None,
        }
    }
}

static STATE: Mutex<State> = Mutex::new(State::new());
thread_local! {
    static LAST: Cell<&'static str> = const { Cell::new("not_checked") };
}

fn state() -> MutexGuard<'static, State> {
    STATE.lock().expect("Admission state poisoned")
}

pub(crate) fn status() -> &'static str {
    let state = state();
    state
        .refusal
        .or(state.observation_conflict)
        .unwrap_or(state.status)
}
pub(crate) fn last_status() -> &'static str {
    LAST.get()
}

pub(crate) fn record(code: &'static str) -> &'static str {
    state().record(code)
}

impl State {
    fn record(&mut self, code: &'static str) -> &'static str {
        let code = self.refusal.or(self.observation_conflict).unwrap_or(code);
        self.status = code;
        LAST.set(code);
        code
    }

    fn refuse(&mut self, code: &'static str) -> crate::InitError {
        self.refusal.get_or_insert(code);
        crate::InitError::Integrity(self.record(code))
    }
}

#[cfg(any(
    shorebird_engine_static,
    test,
    target_os = "linux",
    target_os = "macos"
))]
pub(crate) fn refuse(code: &'static str) -> crate::InitError {
    state().refuse(code)
}

#[cfg(any(
    test,
    all(
        shorebird_engine_static,
        any(target_os = "android", target_os = "linux")
    )
))]
pub(crate) fn bind_observation(update: impl FnOnce() -> bool, failure: &'static str) -> bool {
    let mut state = state();
    let accepted = update();
    if !accepted && state.authenticated_install {
        // Stop grants immediately. The next installed-YAML gate diagnoses the
        // exact input before evaluating deployment evidence for that attempt.
        state.observation_conflict.get_or_insert(failure);
    }
    accepted
}

// A grant linearizes under the same mutex as refusal. External callbacks run
// after a grant and recheck before their result can be used for another operation.
pub(crate) fn grant() -> Result<()> {
    guarded(|| ())
}

pub(crate) fn guarded<T>(publish: impl FnOnce() -> T) -> Result<T> {
    let state = state();
    if let Some(code) = state.refusal.or(state.observation_conflict) {
        LAST.set(code);
        return Err(crate::InitError::Integrity(code).into());
    }
    Ok(publish())
}

pub(crate) fn publish_config(
    resource: Option<&MacPolicyResource>,
    publish: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let mut state = state();
    if let Some(code) = state.refusal.or(state.observation_conflict) {
        return Err(crate::InitError::Integrity(code).into());
    }
    ensure!(
        !state.initialized || state.mac_resource.as_ref() == resource,
        crate::InitError::Incompatible
    );
    publish()?;
    state.mac_resource = resource.cloned();
    state.initialized = true;
    Ok(())
}

#[cfg(any(shorebird_engine_static, test))]
pub(crate) fn dynamic_grant() -> bool {
    let state = state();
    state.refusal.or(state.observation_conflict).is_none()
        && (state.initialized || !security::compiled().is_hardened())
}

#[cfg(any(shorebird_engine_static, test))]
pub(crate) fn bind_base(identity: &[u8]) -> bool {
    if !(2..=4096).contains(&identity.len()) || identity[0] != b'B' {
        return false;
    }
    let mut state = state();
    state
        .independent_base
        .get_or_insert_with(|| identity.to_vec())
        == identity
}

#[cfg(any(shorebird_engine_static, test))]
pub(crate) fn staged_patch(
    identity: &[u8],
    reject: bool,
    action: impl FnOnce() -> Result<()>,
) -> Result<bool> {
    let state = state();
    if !state.initialized || state.refusal.or(state.observation_conflict).is_some() {
        return Ok(false);
    }
    if let Some(committed) = &state.source {
        return Ok(!reject && !committed.base && committed.identity == identity);
    }
    action()?;
    Ok(true)
}

#[cfg(any(shorebird_engine_static, test))]
pub(crate) fn commit_source(base: bool, identity: &[u8], independent: bool) -> bool {
    if !(2..=4096).contains(&identity.len()) {
        return false;
    }
    if base {
        return identity[0] == b'B'
            && freeze_source(true, identity, independent, || Ok(())).unwrap_or(false);
    }
    crate::native_boot::commit_patch_source(identity).unwrap_or(false)
}

#[cfg(any(shorebird_engine_static, test))]
pub(crate) fn committed_patch(identity: &[u8]) -> Option<bool> {
    let state = state();
    if state.refusal.or(state.observation_conflict).is_some() || !state.initialized {
        return Some(false);
    }
    state
        .source
        .as_ref()
        .map(|source| !source.base && source.identity == identity)
}

#[cfg(any(shorebird_engine_static, test))]
pub(crate) fn freeze_source(
    base: bool,
    identity: &[u8],
    independent: bool,
    begin: impl FnOnce() -> Result<()>,
) -> Result<bool> {
    let mut state = state();
    let refused = state.refusal.or(state.observation_conflict).is_some();
    let proven_recovery =
        refused && base && independent && state.independent_base.as_deref() == Some(identity);
    if (refused || !state.initialized) && !proven_recovery {
        return Ok(false);
    }
    if let Some(source) = &state.source {
        return Ok(source.base == base && source.identity == identity);
    }
    begin()?;
    state.source = Some(CommittedSource {
        base,
        identity: identity.to_vec(),
    });
    Ok(true)
}

pub(crate) fn source_committed() -> bool {
    #[cfg(any(shorebird_engine_static, test))]
    {
        state().source.is_some()
    }
    #[cfg(not(any(shorebird_engine_static, test)))]
    {
        false
    }
}

pub(crate) struct InstalledYaml {
    pub mac_resource: Option<MacPolicyResource>,
    pub package: Option<std::sync::Arc<crate::selection_v3::installed::Package>>,
    pub parsed: YamlConfig,
    pub options: security::Admitted,
    hardened: bool,
}

impl InstalledYaml {
    pub fn require_route(&self, v2: bool) -> Result<()> {
        self.require_protocol(if v2 { 2 } else { 1 })
    }

    pub fn require_protocol(&self, protocol: u32) -> Result<()> {
        if self.hardened || protocol == 3 || self.parsed.selection_protocol == Some(3) {
            let declared = self.parsed.selection_protocol.unwrap_or(1);
            if declared >= 2 {
                crate::config::require_selection_protocol(declared as u8);
            }
            ensure!(
                protocol == declared && (protocol != 3 || self.hardened),
                "Initializer does not match signed selection protocol"
            );
        }
        ensure!(
            protocol >= u32::from(crate::config::selection_protocol_floor()),
            "Checked selection initialization is required"
        );
        Ok(())
    }
}

pub(crate) fn admit(bytes: &[u8], engine_profile: Option<&str>) -> Result<InstalledYaml> {
    admit_with_resource(bytes, engine_profile, None)
}

pub(crate) fn admit_with_resource(
    bytes: &[u8],
    engine_profile: Option<&str>,
    resource: MacResourceInput,
) -> Result<InstalledYaml> {
    static LOGGING: std::sync::Once = std::sync::Once::new();
    LOGGING.call_once(crate::logging::init_logging);
    let policy = security::compiled();
    let start = std::time::Instant::now();
    let result = admit_observed(&policy, bytes, engine_profile, resource);
    if policy.is_hardened() {
        let micros = start.elapsed().as_micros();
        if result.is_ok() {
            shorebird_info!("Integrity check passed ({} us)", micros);
        } else if !matches!(last_status(), "configuration_refused" | "incompatible_init") {
            shorebird_error!("integrity check failed: {} ({} us)", last_status(), micros);
        }
    }
    result
}

fn admit_observed(
    policy: &security::CompiledPolicy,
    bytes: &[u8],
    engine_profile: Option<&str>,
    resource: MacResourceInput,
) -> Result<InstalledYaml> {
    let mut gate = state();
    if let Some(code) = gate.refusal {
        LAST.set(code);
        return Err(crate::InitError::Integrity(code).into());
    }
    if engine_profile.is_some_and(|name| name != policy.profile.as_str()) {
        return Err(gate.refuse("profile_mismatch").into());
    }
    let hardened = policy.is_hardened();
    #[cfg(target_os = "macos")]
    let (mut gate, result) = {
        drop(gate);
        // No updater lock spans a Security.framework call.
        let mut result = authenticate(policy, bytes);
        let mut gate = state();
        if let Ok(installed) = &mut result {
            if hardened && installed.parsed.deployment_trust.as_deref() == Some("macos-team") {
                let selected = resource
                    .transpose()
                    .map(|hint| hint.or_else(|| gate.mac_resource.clone()));
                match selected {
                    Ok(Some(locator)) => {
                        drop(gate);
                        let verified = crate::package_identity::verify_macos_policy_resource(
                            policy, &locator, bytes,
                        );
                        gate = state();
                        match verified {
                            Ok(locator) => installed.mac_resource = Some(locator),
                            Err(failure) => result = Err(failure.into()),
                        }
                    }
                    Ok(None) => {
                        result = Err(crate::InitError::InvalidArgument(
                            "macos_installation".to_owned(),
                            "Missing packaged resource context".to_owned(),
                        )
                        .into())
                    }
                    Err(failure) => result = Err(failure.into()),
                }
            }
        }
        if let Some(code) = gate.refusal {
            LAST.set(code);
            return Err(crate::InitError::Integrity(code).into());
        }
        (gate, result)
    };
    #[cfg(not(target_os = "macos"))]
    let result = {
        let _ = resource;
        authenticate(policy, bytes)
    };
    match result {
        Ok(value) => {
            let expected = if hardened { "ok" } else { "not_checked" };
            if let Some(code) = gate.observation_conflict {
                return Err(gate.refuse(code).into());
            }
            if gate.initialized && gate.mac_resource != value.mac_resource {
                gate.record("incompatible_init");
                return Err(crate::InitError::Incompatible.into());
            }
            gate.authenticated_install |=
                hardened && value.parsed.deployment_trust.as_deref() != Some("development-fixture");
            gate.record(expected);
            Ok(value)
        }
        Err(error) => {
            if matches!(
                error.downcast_ref::<crate::InitError>(),
                Some(crate::InitError::InvalidArgument(_, _))
            ) {
                gate.record("configuration_refused");
            } else if hardened {
                let code =
                    if let Some(failure) = error.downcast_ref::<integrity::IntegrityFailure>() {
                        failure.code()
                    } else if error.is::<security::SecurityError>() {
                        "policy_refused"
                    } else {
                        "invalid_yaml"
                    };
                gate.refuse(code);
            } else {
                gate.record("configuration_refused");
            }
            Err(error)
        }
    }
}

fn authenticate(policy: &security::CompiledPolicy, bytes: &[u8]) -> Result<InstalledYaml> {
    ensure!(
        bytes.len() <= MAX_YAML_BYTES && !bytes.contains(&0),
        "Invalid compiled YAML bytes"
    );
    let text = std::str::from_utf8(bytes)?;
    ensure!(
        !policy.is_hardened() || !text.starts_with('\u{feff}'),
        "Compiled YAML starts with a byte order mark"
    );
    let manifest = if policy.is_hardened() {
        let source = integrity::split_source(text);
        Some((integrity::authenticate(policy, &source)?, source))
    } else {
        None
    };
    let parsed = YamlConfig::from_yaml(text).map_err(anyhow::Error::msg)?;
    let options = security::admit(policy, &parsed)?;
    if !policy.is_hardened() || parsed.selection_protocol != Some(3) {
        crate::selection_v3::service_tls::reject_other_protocol_ca(text)?;
        crate::selection_v3::spki_pins::reject_other_protocol_spki_pins(text)?;
    }
    let mut package = None;
    if let Some((manifest, source)) = manifest {
        ensure!(
            matches!(parsed.selection_protocol, None | Some(1 | 2 | 3)),
            "Invalid signed selection protocol"
        );
        if parsed.selection_protocol == Some(3) {
            let build = crate::selection_v3::verify_installed_policy(&parsed, text)?;
            package = Some(std::sync::Arc::new(
                crate::selection_v3::installed::Package::admitted(
                    policy, &manifest, &source, &parsed, build, text,
                )?,
            ));
        }
        integrity::check_deployment(
            policy,
            &source,
            &manifest,
            parsed.deployment_trust.as_deref(),
        )?;
    }
    Ok(InstalledYaml {
        mac_resource: None,
        package,
        parsed,
        options,
        hardened: policy.is_hardened(),
    })
}

#[cfg(any(test, feature = "test-hooks"))]
pub(crate) fn reset() {
    *state() = State::new();
    LAST.set("not_checked");
}

#[cfg(all(test, target_os = "macos"))]
pub(crate) fn packaged_fixture(root: &std::path::Path, yaml: &[u8]) -> MacPolicyResource {
    let owner_bundle = root.join("Host.app");
    let selected_executable = owner_bundle.join("Contents/MacOS/Host");
    let yaml_path = owner_bundle.join("Contents/Resources/flutter_assets/shorebird.yaml");
    std::fs::create_dir_all(selected_executable.parent().unwrap()).unwrap();
    std::fs::create_dir_all(yaml_path.parent().unwrap()).unwrap();
    std::fs::write(&selected_executable, b"synthetic host").unwrap();
    std::fs::write(&yaml_path, yaml).unwrap();
    MacPolicyResource {
        owner_bundle,
        selected_executable,
        yaml_path,
    }
}
