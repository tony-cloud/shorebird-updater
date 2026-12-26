//! Installed selection, bounded content materialization, and cache bookkeeping.
use super::{
    digest, encode, number,
    provisioning::{self, Installed},
    same, string, unb64, Selection,
};
use crate::{
    cache::{lifecycle::PatchState, UpdaterState},
    config::{self, UpdateConfig},
    native_cache::{self, BoundedHashWriter, NativeImage},
    updater::{self, InflateLimits},
    UpdateError, UpdateStatus,
};
use anyhow::{ensure, Context, Result};
use ring::aead;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Cursor, Read, Write},
    path::{Path, PathBuf},
};

impl Selection {
    pub(crate) fn context_json(&self) -> Result<String> {
        Ok(serde_json::to_string(&json!({
            "version": 3,
            "grant": self.online.payload["grant"],
            "grant_sha256": self.online.payload["grant_sha256"],
            "statement": self.statement.as_ref().map(|s| &s.payload),
        }))?)
    }

    pub(crate) fn patch_number(&self) -> Option<usize> {
        self.statement
            .as_ref()
            .map(|s| number(&s.payload["patch_number"]).expect("Verified patch number") as usize)
    }

    pub(crate) fn stat(&self, patch: Option<usize>) -> Value {
        let grant = &self.online.payload["grant"];
        let desc = &grant["descriptor"];
        json!({
            "generation": grant["generation"],
            "epoch": desc["epoch"],
            "digest": self.online.payload["grant_sha256"],
            "variant_id": if patch.is_some() { desc["variant_id"].as_str() } else { Some("free") },
            "license_type": if patch.is_some() { desc["license_type"].as_str() } else { Some("free") },
            "patch_number": patch.map(|n| n.to_string()),
        })
    }

    #[cfg(any(shorebird_engine_static, test))]
    pub(crate) fn matches_artifact(&self, digest: &[u8; 32], key: &str) -> bool {
        self.statement.as_ref().is_some_and(|s| {
            !self.native()
                && s.payload["artifact"]["sha256"] == hex::encode(digest)
                && s.payload["artifact_key_id"] == key
        })
    }

    pub(crate) fn artifact_hash(&self) -> Result<&str> {
        let approved = self
            .statement
            .as_ref()
            .context("Independent artifact approval required")?;
        Ok(string(&approved.payload["artifact"]["sha256"])?)
    }

    pub(crate) fn native(&self) -> bool {
        self.statement
            .as_ref()
            .and_then(|s| s.payload["runtime_profile"].as_str())
            .is_some_and(super::uses_native_transport)
    }

    pub(super) fn linked(&self) -> bool {
        self.statement
            .as_ref()
            .is_some_and(|s| s.payload["runtime_profile"] == super::IOS_AOT_LINK)
    }

    fn installed_bytes(&self) -> Result<&Value> {
        if self.native() {
            Ok(&self.online.payload["delivery"]["wire"])
        } else {
            Ok(&self
                .statement
                .as_ref()
                .context("Missing approved content")?
                .payload["artifact"])
        }
    }

    fn cache_marker(&self) -> Result<PatchState> {
        let approved = self
            .statement
            .as_ref()
            .context("Missing approved content")?;
        // This is a cache identity. Only the separately verified current
        // statement authorizes the bytes. Native files retain ciphertext only.
        Ok(PatchState::Installed {
            signature: Some(format!("v3:{}", approved.digest)),
            size: number(&self.installed_bytes()?["size"])?,
        })
    }

    fn quarantined(&self, state: &UpdaterState, number: usize) -> bool {
        let Some(approved) = &self.statement else {
            return false;
        };
        matches!(
            state.lifecycle().read_state(number),
            Some(PatchState::Bad { signature: Some(signature), .. })
                if signature == format!("v3:{}", approved.digest)
        )
    }
}

pub(crate) fn setup_state(config: &UpdateConfig, state: &mut UpdaterState) -> Result<()> {
    let scope = config
        .selection_scope
        .as_ref()
        .context("Missing installed scope")?;
    let package = config
        .selection_package
        .as_ref()
        .context("Missing installed authority")?;
    let name = digest(&encode(&json!({
        "scope": scope,
        "manifest_sha256": package.manifest_sha256,
        "client_id_hash": digest(state.client_id().as_bytes()),
    }))?);
    state.use_selection_cache(
        config.storage_dir.join("patches-v3").join(&name),
        config.download_dir.join("patches-v3").join(name),
    );
    Ok(())
}

pub(crate) fn content_ready(
    selection: &Selection,
    state: &UpdaterState,
    number: usize,
) -> Result<bool> {
    if state.lifecycle().read_state(number) != Some(selection.cache_marker()?) {
        return Ok(false);
    }
    let path = state.lifecycle().installed_artifact_path(number);
    let signed = selection.installed_bytes()?;
    verify_blob(&path, signed)
}

pub(crate) fn recover_target(config: &UpdateConfig, state: &mut UpdaterState) -> Result<()> {
    let installed = Installed::new(config)?;
    let selected = installed.with_current(|current, time, binding, _| {
        let Some(current) = current else {
            return Ok(None);
        };
        let Some(number) = current.patch_number() else {
            return Ok(None);
        };
        if current.status(time.fresh()?)? == "patch"
            && provisioning::key_revision(&current, binding).is_ok()
            && crate::installation_provider::registered()
            && !installed.package.link_key_missing(&current)
            && content_ready(&current, state, number)?
            && current.status(time.fresh()?)? == "patch"
        {
            Ok(Some(number))
        } else {
            Ok(None)
        }
    });
    // Only verified selection drives this projection. Journal/path failure
    // falls back to BASE, while keeping all cache files for a later retry.
    state
        .lifecycle_mut()
        .project_authorized_target(selected.unwrap_or(None));
    Ok(())
}

fn accept_check(config: &UpdateConfig) -> Result<(Option<Selection>, u64)> {
    config::ensure_launch_deferral_resolved()?;
    let installed = Installed::new(config)?;
    installed.package.check(
        &config.storage_dir,
        installed.scope,
        &installed.client,
        &config.channel,
        config.native_options.max_image_bytes,
    )?;
    updater::with_mut_state(|_| Ok(()))?;
    installed.current()
}

pub(crate) fn check(config: &UpdateConfig) -> Result<bool> {
    let (Some(selected), now) = accept_check(config)? else {
        return Ok(false);
    };
    let Some(number) = selected.patch_number() else {
        return Ok(false);
    };
    if selected.status(now)? != "patch" {
        return Ok(false);
    }
    let installed = Installed::new(config)?;
    ensure!(
        crate::installation_provider::registered(),
        "key_unavailable"
    );
    installed.with_current(|current, time, binding, _| {
        provisioning::check_authorized(
            &selected,
            current.as_ref(),
            time.fresh()?,
            binding,
            selected.native(),
        )
    })?;
    let state = config::with_config(updater::load_state_unselected)?;
    if selected.quarantined(&state, number) {
        return Ok(false);
    }
    if !content_ready(&selected, &state, number)? {
        return Ok(true);
    }
    // Cached iOS content can outlive its grant-scoped Keychain item.
    Ok((!selected.native() || selected.linked())
        && !provisioning::has_cached_grant_key(&installed, &selected)?)
}

pub(crate) fn update(config: &UpdateConfig) -> Result<UpdateStatus> {
    let prior = Installed::new(config)?
        .current()
        .ok()
        .and_then(|(g, time)| {
            g.filter(|grant| grant.status(time).is_ok_and(|status| status == "patch"))
        });
    let previous = config::with_config(|config| {
        Ok(updater::load_state_unselected(config)?
            .next_boot_patch()
            .map(|p| p.number))
    })?
    .filter(|n| prior.as_ref().and_then(Selection::patch_number) == Some(*n));
    let (Some(selected), now) = accept_check(config)? else {
        return Ok(UpdateStatus::NoUpdate);
    };
    if selected.status(now)? != "patch" {
        return Ok(if previous.is_some() {
            UpdateStatus::UpdateInstalled
        } else {
            UpdateStatus::NoUpdate
        });
    }
    let number = selected
        .patch_number()
        .context("Missing selected content")?;
    let installed = Installed::new(config)?;
    let state = config::with_config(updater::load_state_unselected)?;
    if selected.quarantined(&state, number) {
        return Ok(UpdateStatus::UpdateIsBadPatch);
    }
    ensure!(
        crate::installation_provider::registered(),
        "key_unavailable"
    );
    installed.with_current(|current, time, binding, _| {
        provisioning::check_authorized(
            &selected,
            current.as_ref(),
            time.fresh()?,
            binding,
            selected.native(),
        )
    })?;
    if content_ready(&selected, &state, number)? {
        // Restore a missing grant key without downloading the same content again.
        let key =
            provisioning::grant_key(&installed, &selected, selected.native(), true, || Ok(None))?;
        return Ok(
            if previous != Some(number)
                || ((!selected.native() || selected.linked()) && key.provisioned)
                || prior.is_none_or(|p| !provisioning::matches_selection(&p, &selected, false))
            {
                UpdateStatus::UpdateInstalled
            } else {
                UpdateStatus::NoUpdate
            },
        );
    }
    install(&installed, &selected, &state, number)?;
    Ok(UpdateStatus::UpdateInstalled)
}

/// Verify the exact bytes before their use, with a regular-file check and a
/// signed limit even if the storage entry is concurrently replaced.
fn read_file(path: &Path, size: u64) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file() && metadata.len() == size,
        UpdateError::CorruptPatch
    );
    Ok(file)
}

fn verify_blob(path: &Path, approved: &Value) -> Result<bool> {
    let size = number(&approved["size"])?;
    let file = match read_file(path, size) {
        Ok(file) => file,
        Err(err)
            if err.is::<UpdateError>()
                || err
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
        {
            return Ok(false)
        }
        Err(err) => return Err(err),
    };
    let mut reader = MeasuredFile::new(file, size);
    std::io::copy(&mut reader, &mut std::io::sink())?;
    reader.matches(approved)
}

struct MeasuredFile {
    input: std::io::Take<File>,
    hash: Sha256,
    read: u64,
}

impl MeasuredFile {
    fn new(file: File, size: u64) -> Self {
        Self {
            input: file.take(size.saturating_add(1)),
            hash: Sha256::new(),
            read: 0,
        }
    }

    fn matches(self, blob: &Value) -> Result<bool> {
        Ok(self.read == blob_size(blob)? && blob["sha256"] == hex::encode(self.hash.finalize()))
    }
}

impl Read for MeasuredFile {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let count = self.input.read(buffer)?;
        self.read += count as u64;
        self.hash.update(&buffer[..count]);
        Ok(count)
    }
}

struct Staging(PathBuf);
impl Staging {
    fn new(destination: &Path) -> Result<Self> {
        fs::create_dir_all(destination.parent().context("Missing patch cache path")?)?;
        Ok(Self(
            destination.with_file_name(format!(".{}.tmp", uuid::Uuid::new_v4())),
        ))
    }
}
impl Drop for Staging {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn install(
    installed: &Installed<'_>,
    selected: &Selection,
    state: &UpdaterState,
    number: usize,
) -> Result<()> {
    let config = installed.config;
    let dest = state.lifecycle().installed_artifact_path(number);
    let wire = &selected.online.payload["delivery"]["wire"];
    let size = blob_size(wire)?;
    let downloaded = Staging::new(&dest)?;
    crate::network::download_v3(config, selected, &downloaded.0, size)?;
    let reconstructed;
    let staging = if selected.native() {
        // Reconstruct and validate the original-format image now, without
        // retaining a filesystem plaintext native image.
        let _ = native_image(installed, selected, &downloaded.0, true)?;
        &downloaded
    } else {
        reconstructed = Staging::new(&dest)?;
        reconstruct_interpreter(selected, &downloaded.0, &reconstructed.0)?;
        let _ = provisioning::grant_key(installed, selected, false, true, || Ok(None))?;
        &reconstructed
    };
    let revision = provisioning::check_point(installed, selected, selected.native())?;
    {
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(windows)]
        {
            // FlushFileBuffers (File::sync_all) requires GENERIC_WRITE on Windows.
            options.write(true);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        options.open(&staging.0)?.sync_all()?;
    }
    config::with_config(|_| {
        #[cfg(test)]
        tests::before_install_publication()?;
        installed.with_current(|current, time, binding, _| {
            // Other processes can write boot pointers while staging finishes.
            // Read them under the same journal lock used to record boot start.
            let mut state = updater::load_state_unselected(config)?;
            ensure!(
                provisioning::check_authorized(
                    selected,
                    current.as_ref(),
                    time.fresh()?,
                    binding,
                    selected.native()
                )? == revision,
                "Installation binding changed"
            );
            ensure!(
                !selected.quarantined(&state, number),
                "Selected content is quarantined"
            );
            crate::admission::guarded(|| {
                ensure!(
                    selected.status(time.fresh()?)? == "patch",
                    "Installed authority expired"
                );
                super::journal::replace(&staging.0, &dest)?;
                super::journal::sync_directory(dest.parent().context("Missing patch cache path")?)?;
                state
                    .lifecycle()
                    .write_state(number, &selected.cache_marker()?)?;
                state
                    .lifecycle_mut()
                    .select_authorized_target(Some(number))?;
                state.lifecycle().prune_selection_content(Some(number));
                Ok(())
            })?
        })
    })
}

fn blob_size(blob: &Value) -> Result<u64> {
    Ok(number(&blob["size"])?)
}

fn native_image(
    installed: &Installed<'_>,
    selected: &Selection,
    path: &Path,
    provision: bool,
) -> Result<NativeImage> {
    let config = installed.config;
    let signed = &selected
        .statement
        .as_ref()
        .context("Missing artifact approval")?
        .payload;
    let artifact_size = blob_size(&signed["artifact"])?;
    // Enforce the smaller of ResolveNativePatchMaxBytes and the signed artifact
    // size BEFORE reading ciphertext, resolving keys, or writing any output.
    ensure!(
        artifact_size > 0 && artifact_size <= config.native_options.max_image_bytes,
        native_cache::ResourceLimit
    );
    let effective_limit = artifact_size.min(config.native_options.max_image_bytes);
    let delivery = &selected.online.payload["delivery"];
    let wire = &delivery["wire"];
    let encryption = &delivery["encryption"];
    let wire_size = blob_size(wire)?;
    ensure!(
        wire_size <= crate::encrypted_patch::MAX_CIPHERTEXT_BYTES,
        native_cache::ResourceLimit
    );
    let mut input = read_file(path, wire_size)?;
    let mut buffer = Vec::new();
    let capacity = usize::try_from(wire_size).map_err(|_| native_cache::ResourceLimit)?;
    buffer
        .try_reserve_exact(capacity)
        .context(native_cache::ResourceLimit)?;
    buffer.resize(capacity, 0);
    let mut bytes = crate::encrypted_patch::Plaintext::from_buffer(buffer);
    input.read_exact(bytes.buffer())?;
    ensure!(
        input.read(&mut [0; 1])? == 0 && wire["sha256"] == digest(bytes.buffer()),
        UpdateError::CorruptPatch
    );

    let secret = provisioning::grant_key(installed, selected, true, provision, || Ok(None))?.secret;
    let nonce: [u8; 12] = unb64(&encryption["nonce"], 12, true)?
        .try_into()
        .map_err(|_| super::Error::Malformed)?;
    let aad = unb64(&encryption["aad"], 8192, true)?;
    let key = aead::UnboundKey::new(&aead::AES_256_GCM, &secret.0)
        .map_err(|_| crate::encrypted_patch::KeyResolutionFailed)?;
    drop(secret);
    let key = aead::LessSafeKey::new(key);
    let size = key
        .open_in_place(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(aad.as_slice()),
            bytes.buffer(),
        )
        .map_err(|_| crate::encrypted_patch::KeyResolutionFailed)?
        .len();
    bytes.buffer().truncate(size);
    let transport = &signed["transport"];
    ensure!(
        size as u64 == blob_size(transport)? && transport["sha256"] == digest(bytes.buffer()),
        UpdateError::CorruptPatch
    );
    let limits = native_cache::inflate_limits(effective_limit)?;
    let image = native_cache::materialize_approved(
        config,
        artifact_size,
        selected.artifact_hash()?,
        |writer| {
            let base = updater::patch_base(config)?;
            updater::inflate_reader_to_writer(bytes, size as u64, base, writer, limits)
        },
    )?;
    if selected.linked() {
        let NativeImage::Memory(memory) = &image else {
            anyhow::bail!("Linked iOS patches require verified memory");
        };
        crate::vmcode::verify_memory(memory.bytes(), &mut *updater::patch_base(config)?)
            .context(UpdateError::CorruptPatch)?;
    }
    Ok(image)
}

fn reconstruct_interpreter(selected: &Selection, transport: &Path, output: &Path) -> Result<()> {
    let statement = &selected
        .statement
        .as_ref()
        .context("Missing artifact approval")?
        .payload;
    let transport_size = blob_size(&statement["transport"])?;
    let artifact_size = blob_size(&statement["artifact"])?;
    ensure!(
        transport_size <= crate::network::MAX_DIFF_DOWNLOAD_BYTES
            && artifact_size > 0
            && artifact_size <= crate::network::MAX_DIFF_DOWNLOAD_BYTES,
        native_cache::ResourceLimit
    );
    // Open the actual transfer bytes once for both hashing and inflation.
    let input = read_file(transport, transport_size)?;
    let capacity = usize::try_from(transport_size).map_err(|_| native_cache::ResourceLimit)?;
    let mut sealed = Vec::new();
    sealed
        .try_reserve_exact(capacity)
        .context(native_cache::ResourceLimit)?;
    input
        .take(transport_size.saturating_add(1))
        .read_to_end(&mut sealed)?;
    ensure!(
        sealed.len() as u64 == transport_size
            && statement["transport"]["sha256"] == digest(&sealed),
        UpdateError::CorruptPatch
    );
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(output)?;
    let mut writer = BoundedHashWriter::new(file, artifact_size)?;
    updater::inflate_reader_to_writer(
        Cursor::new(sealed),
        transport_size,
        Cursor::new([]),
        &mut writer,
        InflateLimits {
            output_bytes: Some(artifact_size),
            ..InflateLimits::FILE
        },
    )?;
    let (mut file, size, hash) = writer.finish();
    ensure!(
        size == artifact_size && statement["artifact"]["sha256"] == hash,
        UpdateError::CorruptPatch
    );
    file.flush()?;
    drop(file);
    verify_interpreter(selected, output)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InterpreterEnvelope {
    format: String,
    metadata: Value,
    encryption: Value,
    #[serde(rename = "encrypted_payload_base64")]
    _encrypted_payload: serde::de::IgnoredAny,
    #[serde(rename = "payload_kind")]
    _payload_kind: serde::de::IgnoredAny,
    #[serde(rename = "payload_sha256")]
    _payload_sha256: serde::de::IgnoredAny,
    #[serde(rename = "reconstructed_size")]
    _reconstructed_size: serde::de::IgnoredAny,
}

pub(crate) fn verify_interpreter(selected: &Selection, path: &Path) -> Result<()> {
    let signed = &selected
        .statement
        .as_ref()
        .context("Missing artifact approval")?
        .payload;
    let blob = &signed["artifact"];
    let size = blob_size(blob)?;
    let mut measured = MeasuredFile::new(read_file(path, size)?, size);
    let envelope: InterpreterEnvelope =
        serde_json::from_reader(std::io::BufReader::new(&mut measured))
            .map_err(|_| UpdateError::CorruptPatch)?;
    ensure!(measured.matches(blob)?, UpdateError::CorruptPatch);
    let meta = &envelope.metadata;
    ensure!(
        envelope.format == "open-aot-vmcode-encrypted-v1"
            && envelope.encryption["algorithm"] == "AES-256-GCM"
            && envelope.encryption["key_id"] == signed["artifact_key_id"]
            && same(meta, signed, &["license_type"])
            && meta["flavor_id"] == signed["variant_id"]
            && meta["base_snapshot_hash"] == signed["base_artifact_hash"]
            && meta["app_id"] == signed["release"]["app_id"]
            && meta["app_build_id"] == signed["release"]["release_version"]
            && meta["runtime_mode"] == "dart-bytecode-interpreter"
            && meta["target_os"] == signed["platform"]
            && (meta["target_arch"] == signed["arch"]
                || (signed["arch"] == "aarch64" && meta["target_arch"] == "arm64")),
        UpdateError::CorruptPatch
    );
    let expiry = match &meta["offline_expires_at"] {
        Value::Null => None,
        Value::String(s) => {
            let prefix = s.get(..19).context(UpdateError::CorruptPatch)?;
            let suffix = s.get(19..).context(UpdateError::CorruptPatch)?;
            let fraction = suffix.strip_prefix('.').and_then(|s| s.strip_suffix('Z'));
            ensure!(
                suffix == "Z"
                    || fraction.is_some_and(|f| !f.is_empty()
                        && f.len() <= 9
                        && f.bytes().all(|b| b.is_ascii_digit())),
                UpdateError::CorruptPatch
            );
            Some(u64::try_from(super::timestamp(&format!("{prefix}Z"))?)?)
        }
        _ => anyhow::bail!(UpdateError::CorruptPatch),
    };
    ensure!(
        expiry
            .map(|t| t.to_string())
            .map_or(Value::Null, Value::String)
            == signed["offline_expires_at"],
        UpdateError::CorruptPatch
    );
    Ok(())
}

pub(crate) fn materialize_native(
    config: &UpdateConfig,
    selected: &Selection,
    path: &Path,
) -> Result<NativeImage> {
    native_image(&Installed::new(config)?, selected, path, false)
}

pub(crate) fn authorize_point(config: &UpdateConfig, selected: &Selection) -> Result<u64> {
    provisioning::check_point(&Installed::new(config)?, selected, selected.native())
}

#[cfg(any(shorebird_engine_static, test))]
pub(crate) fn resolve_interpreter(
    config: &UpdateConfig,
    selected: &Selection,
    staged_revision: impl Fn() -> Result<u64>,
) -> Result<crate::installation_provider::Secret> {
    let key = provisioning::grant_key(&Installed::new(config)?, selected, false, true, || {
        staged_revision().map(Some)
    })?;
    Ok(key.secret)
}

#[cfg(test)]
mod tests;

pub(crate) fn with_authorized<T>(
    config: &UpdateConfig,
    selected: &Selection,
    expected_revision: Option<u64>,
    f: impl FnOnce(&mut dyn FnMut() -> Result<()>) -> Result<T>,
) -> Result<T> {
    let expected_revision = expected_revision.context("Prepared binding revision missing")?;
    Installed::new(config)?.with_current(|current, time, binding, _| {
        let now = time.fresh()?;
        let revision = provisioning::check_authorized(
            selected,
            current.as_ref(),
            now,
            binding,
            selected.native(),
        )?;
        ensure!(
            revision == expected_revision,
            "Installation binding changed"
        );
        let current = current.as_ref().context("Missing active grant")?;
        f(&mut || {
            ensure!(
                current.status(time.fresh()?)? == "patch",
                "Installed authority expired"
            );
            Ok(())
        })
    })
}

pub(crate) fn current(config: &UpdateConfig) -> Result<(Option<Selection>, u64)> {
    Installed::new(config)?.current()
}

/// Serialize bookkeeping for a source that already committed in this process.
/// A later generation can govern the next boot without changing that source.
pub(crate) fn with_boot_bookkeeping<T>(
    config: &UpdateConfig,
    action: impl FnOnce() -> Result<T>,
) -> Result<T> {
    Installed::new(config)?.with_current(|_, _, _, _| action())
}

pub(crate) fn status_json(
    config: &UpdateConfig,
    running: Option<&Selection>,
    running_patch: Option<usize>,
) -> Result<String> {
    fn base(generation: u64) -> Value {
        json!({
            "generation": generation.to_string(), "epoch": "0", "digest": null,
            "variant_id": "free", "license_type": "free", "patch_number": null,
        })
    }

    let state = updater::load_state_unselected(config)?;
    let current = running.map_or_else(|| base(0), |grant| grant.stat(running_patch));
    let installed = Installed::new(config)?;
    let snapshot = installed.with_current(|accepted, time, binding, generation| {
        let Some(grant) = accepted else {
            return Ok((base(generation), base(generation), "no_authorization"));
        };
        let approved_patch = grant.patch_number();
        let mut next_patch = None;
        let mut reason = match grant.status(time.fresh()?)? {
            "grant_expired" => "expired",
            "future" => "not_yet_valid",
            "base" => "selected_base",
            "patch" => {
                let number = approved_patch.context("Missing approved content")?;
                if grant.quarantined(&state, number) {
                    "quarantined"
                } else if !crate::installation_provider::registered()
                    || provisioning::key_revision(&grant, binding).is_err()
                    || installed.package.link_key_missing(&grant)
                {
                    "key_unavailable"
                } else if content_ready(&grant, &state, number).unwrap_or(false) {
                    next_patch = Some(number);
                    "ready"
                } else {
                    "content_unavailable"
                }
            }
            _ => return Err(super::Error::Selection.into()),
        };
        if grant.status(time.fresh()?)? == "grant_expired" {
            next_patch = None;
            reason = "expired";
        }
        Ok((grant.stat(approved_patch), grant.stat(next_patch), reason))
    });
    let (mut accepted, mut next_boot, reason) =
        snapshot.unwrap_or_else(|_| (base(0), base(0), "no_authorization"));
    accepted["target_kind"] = json!(if accepted["patch_number"].is_null() {
        "base"
    } else {
        "patch"
    });
    next_boot["reason"] = json!(reason);
    let restart_required = !same(&current, &accepted, &["generation", "epoch", "digest"])
        || current["patch_number"] != next_boot["patch_number"];
    Ok(serde_json::to_string(&json!({
        "version": 3,
        "current": current,
        "accepted": accepted,
        "next_boot": next_boot,
        "restart_required": restart_required,
    }))?)
}
