//! Authenticated transport persistence and bounded native reconstruction.
//! No plaintext writer in this module is backed by a filesystem pathname.
use crate::{config::UpdateConfig, network::Patch};
use anyhow::{ensure, Context, Result};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

#[cfg(any(target_os = "linux", target_os = "android"))]
use std::io::{Seek, SeekFrom};

#[derive(Debug)]
pub(crate) struct ResourceLimit;
impl std::fmt::Display for ResourceLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Native image exceeds configured reconstruction budget")
    }
}
impl std::error::Error for ResourceLimit {}

#[cfg(target_os = "windows")]
mod windows_memory;
#[cfg(not(target_os = "windows"))]
use memmap2::{Mmap as ReadOnlyMapping, MmapMut as WritableMapping};
#[cfg(target_os = "windows")]
use windows_memory::{ReadOnlyMapping, WritableMapping};

fn writable_mapping(length: usize) -> std::io::Result<WritableMapping> {
    #[cfg(target_os = "windows")]
    {
        // memmap2's Windows map_anon initially creates an executable section.
        // This dedicated allocator only requests data-page permissions.
        WritableMapping::new(length)
    }
    #[cfg(not(target_os = "windows"))]
    {
        memmap2::MmapOptions::new().len(length).map_anon()
    }
}

/// Immutable anonymous data, never executable and never backed by a pathname.
/// The writable mapping is consumed before authentication of these exact bytes.
pub(crate) struct VerifiedMemory(ReadOnlyMapping);
impl VerifiedMemory {
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.0
    }
}

struct MemoryWriter {
    mapping: WritableMapping,
    written: usize,
}
impl MemoryWriter {
    fn new(size: u64, budget: u64) -> Result<Self> {
        ensure!(
            size > 0 && size <= budget && size <= isize::MAX as u64,
            ResourceLimit
        );
        let length = usize::try_from(size).map_err(|_| ResourceLimit)?;
        Ok(Self {
            mapping: writable_mapping(length)?,
            written: 0,
        })
    }
    fn verify(self, patch: &Patch, size: u64, public_key: Option<&str>) -> Result<VerifiedMemory> {
        let memory = self.verify_approved(&patch.hash, size)?;
        crate::cache::check_patch_signature(
            &patch.hash,
            patch.hash_signature.as_deref(),
            public_key,
        )
        .context(crate::UpdateError::InvalidSignature)?;
        Ok(memory)
    }

    fn verify_approved(self, expected_hash: &str, size: u64) -> Result<VerifiedMemory> {
        ensure!(
            size == self.mapping.len() as u64 && size == self.written as u64,
            crate::UpdateError::CorruptPatch
        );
        // make_read_only consumes the only writable view; no alias is retained.
        let mapping = self.mapping.make_read_only()?;
        let hash = hex::encode(Sha256::digest(&mapping[..]));
        ensure!(hash == expected_hash, crate::UpdateError::CorruptPatch);
        Ok(VerifiedMemory(mapping))
    }
}
impl Write for MemoryWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() > self.mapping.len().saturating_sub(self.written) {
            return Err(std::io::Error::other(ResourceLimit));
        }
        let end = self
            .written
            .checked_add(bytes.len())
            .ok_or_else(|| std::io::Error::other(ResourceLimit))?;
        self.mapping[self.written..end].copy_from_slice(bytes);
        self.written = end;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(crate) fn reconstruct_memory(
    config: &UpdateConfig,
    patch: &Patch,
    client_id: &str,
    ciphertext: &Path,
    size_hint: u64,
) -> Result<VerifiedMemory> {
    let output = MemoryWriter::new(size_hint, config.native_options.max_image_bytes)?;
    let (output, size) =
        reconstruct_bounded(config, patch, client_id, ciphertext, Some(size_hint), output)?;
    output.verify(patch, size, config.patch_public_key.as_deref())
}

pub(crate) enum NativeImage {
    Sealed(File),
    Memory(VerifiedMemory),
}

/// Materialize an already independently approved v3 native image. Verify the
/// signed measurement again after removing the only writable view.
pub(crate) fn materialize_approved(
    config: &UpdateConfig,
    size: u64,
    hash: &str,
    reconstruct: impl FnOnce(&mut dyn Write) -> Result<()>,
) -> Result<NativeImage> {
    ensure!(
        size > 0 && size <= config.native_options.max_image_bytes,
        ResourceLimit
    );
    match config.native_options.capability {
        1 => {
            let file = create_source()?;
            let mut writer = BoundedHashWriter::new(file, size)?;
            reconstruct(&mut writer)?;
            let (mut file, written, _) = writer.finish();
            ensure!(written == size, crate::UpdateError::CorruptPatch);
            seal_approved(&mut file, hash, size)?;
            Ok(NativeImage::Sealed(file))
        }
        2 => {
            let mut writer = MemoryWriter::new(size, config.native_options.max_image_bytes)?;
            reconstruct(&mut writer)?;
            Ok(NativeImage::Memory(writer.verify_approved(hash, size)?))
        }
        _ => anyhow::bail!(TransportUnavailable),
    }
}

/// Copy the installed plaintext into an anonymous loader source, then verify
/// the bounded, immutable bytes against the authenticated delivery.
pub(crate) fn copy_installed_image(
    config: &UpdateConfig,
    patch: &Patch,
    path: &Path,
    size: u64,
) -> Result<NativeImage> {
    ensure!(
        size > 0 && size <= config.native_options.max_image_bytes,
        ResourceLimit
    );
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut input = options.open(path)?;
    let metadata = input.metadata()?;
    ensure!(
        metadata.is_file() && metadata.len() == size,
        crate::UpdateError::CorruptPatch
    );
    let mut copy = |output: &mut dyn Write| -> Result<()> {
        let copied = std::io::copy(&mut (&mut input).take(size), output)?;
        ensure!(
            copied == size && input.read(&mut [0; 1])? == 0,
            crate::UpdateError::CorruptPatch
        );
        Ok(())
    };
    match config.native_options.capability {
        1 => {
            let mut file = create_source()?;
            copy(&mut file)?;
            seal_and_verify(&mut file, patch, size, config)?;
            Ok(NativeImage::Sealed(file))
        }
        2 => {
            let mut writer = MemoryWriter::new(size, config.native_options.max_image_bytes)?;
            copy(&mut writer)?;
            Ok(NativeImage::Memory(writer.verify(
                patch,
                size,
                config.patch_public_key.as_deref(),
            )?))
        }
        _ => anyhow::bail!(TransportUnavailable),
    }
}

pub(crate) struct BoundedHashWriter<W> {
    inner: W,
    limit: u64,
    written: u64,
    hash: Sha256,
}
impl<W: Write> BoundedHashWriter<W> {
    pub(crate) fn new(inner: W, limit: u64) -> Result<Self> {
        ensure!(limit > 0, "Native reconstruction budget must be nonzero");
        Ok(Self {
            inner,
            limit,
            written: 0,
            hash: Sha256::new(),
        })
    }
    pub(crate) fn finish(self) -> (W, u64, String) {
        (self.inner, self.written, hex::encode(self.hash.finalize()))
    }
}
impl<W: Write> Write for BoundedHashWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() as u64 > self.limit.saturating_sub(self.written) {
            return Err(std::io::Error::other(ResourceLimit));
        }
        let count = self.inner.write(bytes)?;
        let next_written = self
            .written
            .checked_add(count as u64)
            .filter(|&w| w <= self.limit)
            .ok_or_else(|| std::io::Error::other(ResourceLimit))?;
        self.hash.update(&bytes[..count]);
        self.written = next_written;
        Ok(count)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

pub(crate) fn is_resource_error(error: &anyhow::Error) -> bool {
    error.chain().any(|e| {
        e.is::<ResourceLimit>()
            || e.downcast_ref::<std::io::Error>().is_some_and(|e| {
                e.get_ref().is_some_and(|e| e.is::<ResourceLimit>())
                    || !matches!(
                        e.kind(),
                        std::io::ErrorKind::InvalidData
                            | std::io::ErrorKind::UnexpectedEof
                            | std::io::ErrorKind::BrokenPipe
                    )
            })
    })
}

pub(crate) fn transport_path(config: &UpdateConfig, number: usize) -> PathBuf {
    config
        .storage_dir
        .join("patches")
        .join(number.to_string())
        .join("transport.aesgcm")
}

#[derive(Debug)]
pub(crate) struct TransportUnavailable;
impl std::fmt::Display for TransportUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Authenticated native transport is unavailable")
    }
}
impl std::error::Error for TransportUnavailable {}

pub(crate) fn inflate_limits(image_bytes: u64) -> Result<crate::updater::InflateLimits> {
    ensure!(image_bytes > 0, ResourceLimit);
    // Stock bidiff advances by at least nine target bytes per nonterminal
    // match. Allow two additional controls for initial seek and termination.
    // Each control has three varints (at most ten bytes each), and the diff
    // has an eight-byte header and one payload byte per reconstructed byte.
    let controls = (image_bytes / 9).saturating_add(2);
    let diff_bytes = u128::from(image_bytes) + 8 + 30 * u128::from(controls);
    let diff_bytes = u64::try_from(diff_bytes).unwrap_or(u64::MAX);
    Ok(crate::updater::InflateLimits {
        diff_bytes,
        output_bytes: None,
        controls,
        timeout: crate::updater::RECONSTRUCTION_TIMEOUT,
    })
}

pub(crate) fn reconstruct<W: Write>(
    config: &UpdateConfig,
    patch: &Patch,
    client_id: &str,
    ciphertext: &Path,
    output: W,
) -> Result<(W, u64)> {
    reconstruct_bounded(config, patch, client_id, ciphertext, None, output)
}

/// Reconstructs an encrypted native patch into `output`, enforcing the smaller
/// of `config.native_options.max_image_bytes` and `expected_size` (when known)
/// BEFORE writing any byte beyond that bound, and verifying exact size on completion.
pub(crate) fn reconstruct_bounded<W: Write>(
    config: &UpdateConfig,
    patch: &Patch,
    client_id: &str,
    ciphertext: &Path,
    expected_size: Option<u64>,
    output: W,
) -> Result<(W, u64)> {
    let effective_limit = match expected_size {
        Some(expected) => {
            ensure!(
                expected > 0 && expected <= config.native_options.max_image_bytes,
                ResourceLimit
            );
            expected.min(config.native_options.max_image_bytes)
        }
        None => config.native_options.max_image_bytes,
    };
    let limits = inflate_limits(effective_limit)?;
    let plaintext =
        crate::encrypted_patch::decrypt(config, patch, client_id, ciphertext).map_err(|error| {
            if config.selection_scope.is_some()
                && !error.is::<crate::encrypted_patch::KeyResolutionFailed>()
                && !error.is::<crate::selection_v2::AuthorizationUnavailable>()
                && !is_resource_error(&error)
            {
                error.context(TransportUnavailable)
            } else {
                error
            }
        })?;
    let compressed_size = plaintext.len();
    let base = crate::updater::patch_base(config)?;
    let mut output = BoundedHashWriter::new(output, effective_limit)?;
    crate::updater::inflate_reader_to_writer(
        plaintext,
        compressed_size,
        base,
        &mut output,
        limits,
    )?;
    let (output, size, hash) = output.finish();
    ensure!(
        size > 0 && expected_size.is_none_or(|expected| size == expected),
        crate::UpdateError::CorruptPatch
    );
    ensure!(hash == patch.hash, crate::UpdateError::CorruptPatch);
    crate::cache::check_patch_signature(
        &hash,
        patch.hash_signature.as_deref(),
        config.patch_public_key.as_deref(),
    )
    .context(crate::UpdateError::InvalidSignature)?;
    Ok((output, size))
}

/// Copy across filesystems; only a synced, rehashed private sibling is renamed.
fn persist_ciphertext(config: &UpdateConfig, patch: &Patch, download: &Path) -> Result<u64> {
    let path = transport_path(config, patch.number);
    let parent = path.parent().context("Missing patch directory")?;
    std::fs::create_dir_all(parent)?;
    ensure!(
        std::fs::symlink_metadata(parent)?.is_dir(),
        "Patch directory is not a regular directory"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
    }
    let temporary = parent.join(format!("transport.{}.tmp", uuid::Uuid::new_v4()));
    let result = (|| {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let (mut source, size) = crate::encrypted_patch::open_ciphertext(download)?;
        let mut destination = options.open(&temporary)?;
        let copied = std::io::copy(&mut (&mut source).take(size), &mut destination)?;
        ensure!(
            copied == size && source.read(&mut [0; 1])? == 0,
            "Ciphertext size changed during copy"
        );
        destination.flush()?;
        destination.sync_all()?;
        let expected = &patch
            .encryption
            .as_ref()
            .context("Missing encryption metadata")?
            .encrypted_hash;
        ensure!(
            crate::cache::hash_file(&temporary)? == *expected,
            "Ciphertext copy hash mismatch"
        );
        std::fs::rename(&temporary, &path)?;
        #[cfg(unix)]
        File::open(parent)?.sync_all()?;
        Ok(size)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

pub(crate) fn install(
    config: &UpdateConfig,
    patch: &Patch,
    download: &Path,
) -> Result<crate::UpdateStatus> {
    let client_id = crate::with_state(|s| Ok(s.client_id()))?;
    let size = match reconstruct(config, patch, &client_id, download, std::io::sink()) {
        Ok((_, size)) => size,
        Err(error) => {
            if error.is::<TransportUnavailable>() {
                crate::with_mut_state(|s| {
                    s.lifecycle().cleanup(patch.number)?;
                    s.lifecycle_mut().recompute_next_boot()
                })?;
            } else if !error.is::<crate::encrypted_patch::KeyResolutionFailed>()
                && !error.is::<crate::selection_v2::AuthorizationUnavailable>()
                && !is_resource_error(&error)
            {
                crate::with_mut_state(|s| {
                    s.lifecycle_mut().mark_bad(
                        patch.number,
                        crate::cache::lifecycle::BadReason::InvalidPatchBytes,
                    )?;
                    s.lifecycle_mut().recompute_next_boot()
                })?;
            }
            return Err(error);
        }
    };
    let ciphertext_size = persist_ciphertext(config, patch, download)?;
    crate::with_mut_state(|state| {
        state.lifecycle_mut().record_encrypted_install_complete(
            patch.number,
            size,
            ciphertext_size,
        )?;
        state.lifecycle_mut().promote_to_next_boot(patch.number)?;
        let event = crate::events::PatchEvent::new(
            config,
            crate::events::EventType::PatchDownload,
            patch.number,
            state.client_id(),
            None,
        );
        crate::updater::queue_or_send_event(state, config, event);
        Ok(())
    })?;
    crate::updater::spawn_event_flush();
    Ok(crate::UpdateStatus::UpdateInstalled)
}

/// A source name is an observation/provenance label, never a loading path or
/// cryptographic authority. Do not reuse it for another memfd in this process.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn source_name(counter: &std::sync::atomic::AtomicU64) -> Result<std::ffi::CString> {
    use std::sync::atomic::Ordering;
    let number = counter
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |number| {
            number.checked_add(1)
        })
        .map_err(|_| std::io::Error::other("Native source identity counter exhausted"))?;
    std::ffi::CString::new(format!("shorebird-native-{}-{number}", std::process::id()))
        .context("Invalid native source identity")
}

/// Anonymous executable backing only. Android uses syscall to avoid linking
/// the API-30 libc memfd_create symbol on older supported Android releases.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn create_source() -> Result<File> {
    use std::os::fd::FromRawFd;
    static NEXT_SOURCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let name = source_name(&NEXT_SOURCE)?;
    let fd = unsafe {
        libc::syscall(
            libc::SYS_memfd_create,
            name.as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(unsafe { File::from_raw_fd(fd as i32) })
}
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(crate) fn create_source() -> Result<File> {
    anyhow::bail!("Sealed native FD source unsupported on this platform")
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn seal_and_verify(
    file: &mut File,
    patch: &Patch,
    size: u64,
    config: &UpdateConfig,
) -> Result<()> {
    seal_approved(file, &patch.hash, size)?;
    crate::cache::check_patch_signature(
        &patch.hash,
        patch.hash_signature.as_deref(),
        config.patch_public_key.as_deref(),
    )
    .context(crate::UpdateError::InvalidSignature)?;
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn seal_approved(file: &mut File, expected_hash: &str, size: u64) -> Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::fd::AsRawFd;
        let seals =
            libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) } < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        ensure!(
            unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) } & seals == seals,
            "Native source sealing incomplete"
        );
    }
    {
        ensure!(file.metadata()?.len() == size, "Native source size changed");
        file.seek(SeekFrom::Start(0))?;
        let mut hash = Sha256::new();
        let mut buffer = [0u8; 32768];
        loop {
            let count = file.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            hash.update(&buffer[..count]);
        }
        let hash = hex::encode(hash.finalize());
        ensure!(hash == expected_hash, crate::UpdateError::CorruptPatch);
        file.seek(SeekFrom::Start(0))?;
        Ok(())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn seal_approved(_: &mut File, _: &str, _: u64) -> Result<()> {
    anyhow::bail!(TransportUnavailable)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(crate) fn seal_and_verify(
    _file: &mut File,
    _patch: &Patch,
    _size: u64,
    _config: &UpdateConfig,
) -> Result<()> {
    anyhow::bail!("Sealed native FD source unsupported on this platform")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_diff_can_expand_past_its_wire_limit() {
        use std::io::Cursor;

        let target = vec![0x42; 1024];
        let mut compressed = Cursor::new(Vec::new());
        patch::make_patch(Vec::new(), target.clone(), &mut compressed);
        let wire_limit = 64;
        let compressed_size = compressed.get_ref().len() as u64;
        assert!(compressed_size <= wire_limit);
        assert!(target.len() as u64 > wire_limit);
        compressed.set_position(0);
        for image_limit in [target.len() as u64, i64::MAX as u64] {
            let mut output = BoundedHashWriter::new(Vec::new(), image_limit).unwrap();
            let limits = inflate_limits(image_limit).unwrap();
            if image_limit == i64::MAX as u64 {
                assert_eq!(limits.diff_bytes, u64::MAX);
            }
            crate::updater::inflate_reader_to_writer(
                compressed.clone(),
                compressed_size,
                Cursor::new([]),
                &mut output,
                limits,
            )
            .unwrap();
            let (output, size, _) = output.finish();
            assert_eq!(size, target.len() as u64);
            assert_eq!(output, target);
        }
    }

    #[test]
    fn native_reconstruction_checks_control_count_and_deadline() {
        use comde::{com::Compressor, zstd::ZstdCompressor};
        use std::io::Cursor;
        use std::time::Duration;

        // Bipatch header followed by three seek-only controls. A budget of
        // one target byte allows two controls.
        let mut raw = vec![0xdf, 0xb1, 0, 0, 0, 0x10, 0, 0];
        raw.extend([0; 9]);
        let mut compressed = Cursor::new(Vec::new());
        ZstdCompressor::new()
            .compress(&mut compressed, &mut Cursor::new(raw))
            .unwrap();
        let compressed = compressed.into_inner();
        for (timeout, message) in [
            (crate::updater::RECONSTRUCTION_TIMEOUT, "control limit"),
            (Duration::ZERO, "time limit"),
        ] {
            let error = crate::updater::inflate_reader_to_writer(
                Cursor::new(compressed.clone()),
                compressed.len() as u64,
                Cursor::new([]),
                std::io::sink(),
                crate::updater::InflateLimits {
                    timeout,
                    ..inflate_limits(1).unwrap()
                },
            )
            .unwrap_err();
            assert!(format!("{error:#}").contains(message));
            assert!(is_resource_error(&error));
        }
    }

    #[test]
    fn anonymous_writer_rejects_invalid_sizes_and_overrun_before_mutation() {
        for (size, budget) in [(0, 1), (2, 1), (u64::MAX, u64::MAX)] {
            let error = MemoryWriter::new(size, budget).err().unwrap();
            assert!(error.is::<ResourceLimit>());
        }
        let mut writer = MemoryWriter::new(4, 4).unwrap();
        writer.write_all(b"abc").unwrap();
        assert!(is_resource_error(
            &writer.write_all(b"de").unwrap_err().into()
        ));
        assert_eq!(&writer.mapping[..], b"abc\0");
        assert_eq!(writer.written, 3);
        writer.write_all(b"d").unwrap();
        assert_eq!(&writer.mapping[..], b"abcd");
    }
    #[test]
    fn immutable_final_mapping_is_rehashed_and_publisher_signature_checked() {
        let hash = hex::encode(Sha256::digest(b"verified"));
        let mut patch = Patch {
            number: 1,
            hash_signature: Some(crate::test_utils::sign_test_message(hash.as_bytes())),
            hash,
            download_url: "unused".into(),
            encryption: None,
        };
        let key = crate::test_utils::response_test_public_key();
        let writer = || {
            let mut writer = MemoryWriter::new(8, 8).unwrap();
            writer.write_all(b"verified").unwrap();
            writer
        };
        let verified = writer().verify(&patch, 8, Some(&key)).unwrap();
        assert_eq!(verified.bytes(), b"verified");
        let mut changed = writer();
        changed.mapping[0] = b'x';
        assert!(changed
            .verify(&patch, 8, Some(&key))
            .err()
            .unwrap()
            .is::<crate::UpdateError>());
        assert!(writer().verify(&patch, 7, Some(&key)).is_err());
        patch.hash_signature = Some(crate::test_utils::sign_test_message(b"other hash"));
        assert!(matches!(
            writer()
                .verify(&patch, 8, Some(&key))
                .err()
                .unwrap()
                .downcast_ref::<crate::UpdateError>(),
            Some(crate::UpdateError::InvalidSignature)
        ));
    }
    #[test]
    fn bounded_writer_checks_each_write_before_sink_and_rejects_zero_limit() {
        assert!(BoundedHashWriter::new(Vec::new(), 0).is_err());
        let mut writer = BoundedHashWriter::new(Vec::new(), 4).unwrap();
        writer.write_all(b"abcd").unwrap();
        let error = writer.write_all(b"e").unwrap_err();
        assert!(error.get_ref().unwrap().is::<ResourceLimit>());
        let (bytes, size, _) = writer.finish();
        assert_eq!(bytes, b"abcd");
        assert_eq!(size, 4);
    }
    #[test]
    fn overflowing_output_is_rejected_without_writing() {
        let mut writer = BoundedHashWriter::new(std::io::sink(), u64::MAX).unwrap();
        writer.written = u64::MAX - 1;
        assert!(writer.write(b"ab").is_err());
        assert_eq!(writer.written, u64::MAX - 1);
    }
    #[test]
    fn source_identity_counter_exhaustion_fails_without_wrapping() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let counter = AtomicU64::new(u64::MAX - 1);
        assert!(source_name(&counter).is_ok());
        assert!(source_name(&counter).is_err());
        assert_eq!(counter.load(Ordering::Relaxed), u64::MAX);
        assert!(source_name(&counter).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn real_memfd_sources_have_unique_names_and_duplicates_keep_identity() {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::MetadataExt;
        let first = create_source().unwrap();
        let second = create_source().unwrap();
        let duplicate = first.try_clone().unwrap();
        let identity = |file: &File| {
            std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).unwrap()
        };
        let first_identity = identity(&first);
        assert_ne!(first_identity, identity(&second));
        assert_eq!(first_identity, identity(&duplicate));
        assert!(first_identity
            .to_string_lossy()
            .contains(&format!("shorebird-native-{}-", std::process::id())));
        assert_eq!(
            first.metadata().unwrap().ino(),
            duplicate.metadata().unwrap().ino()
        );
        assert_ne!(
            first.metadata().unwrap().ino(),
            second.metadata().unwrap().ino()
        );
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn real_memfd_is_cloexec_and_seals_reject_mutation() {
        use std::os::fd::AsRawFd;
        let mut file = create_source().unwrap();
        file.write_all(b"verified").unwrap();
        let fd = file.as_raw_fd();
        assert_ne!(
            unsafe { libc::fcntl(fd, libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
        let seals =
            libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) }, 0);
        assert!(file.write_all(b"x").is_err());
        assert!(file.set_len(0).is_err());
        assert!(file.set_len(100).is_err());
        assert_eq!(file.metadata().unwrap().len(), 8);
    }

    #[test]
    fn bounded_writer_and_materialize_enforce_smaller_bound_and_exact_size() {
        // Writing beyond `min(expected_size, max_image_bytes)` fails BEFORE writing the overrun.
        let mut backing = Vec::new();
        {
            let mut writer = BoundedHashWriter::new(&mut backing, 4).unwrap();
            writer.write_all(b"ab").unwrap();
            let err = writer.write_all(b"cde").unwrap_err();
            assert!(is_resource_error(&err.into()));
        }
        assert_eq!(backing, b"ab");

        // `materialize_approved` refuses size == 0 or size > max_image_bytes before running reconstruct.
        #[derive(Clone, Debug)]
        struct EmptyBase;
        impl crate::ExternalFileProvider for EmptyBase {
            fn open(&self) -> Result<Box<dyn crate::ReadSeek>> {
                Ok(Box::new(std::io::Cursor::new(Vec::<u8>::new())))
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = crate::config::UpdateConfig {
            selection_protocol: 3,
            selection_package: None,
            selection_scope: None,
            selection_baseline: None,
            native_options: crate::native_boot::NativeOptions {
                capability: 2,
                max_image_bytes: 8,
            },
            storage_dir: dir.path().to_path_buf(),
            download_dir: dir.path().to_path_buf(),
            auto_update: false,
            channel: "stable".into(),
            app_id: "app".into(),
            release_version: "1.0.0".into(),
            libapp_path: dir.path().join("base"),
            #[cfg(target_os = "linux")]
            protected_original: None,
            base_url: "https://example.com".into(),
            network_hooks: crate::network::NetworkHooks::default(),
            file_provider: Box::new(EmptyBase),
            patch_public_key: None,
            patch_decryption_key_provider: None,
            patch_decryption_key_provider_v2: None,
            patch_verification: crate::yaml::PatchVerificationMode::Strict,
            patch_response_verification: crate::yaml::PatchResponseVerificationMode::Required,
        };
        let mut called = false;
        let err = materialize_approved(&cfg, 9, &"0".repeat(64), |_| {
            called = true;
            Ok(())
        })
        .err()
        .unwrap();
        assert!(err.is::<ResourceLimit>());
        assert!(!called);

        let err = materialize_approved(&cfg, 0, &"0".repeat(64), |_| {
            called = true;
            Ok(())
        })
        .err()
        .unwrap();
        assert!(err.is::<ResourceLimit>());
        assert!(!called);

        // When signed artifact size (4) < max_image_bytes (8), attempting to write 5 bytes
        // fails at byte 4 before writing beyond the signed size, and short write (3) fails as CorruptPatch.
        let hash4 = hex::encode(Sha256::digest(b"abcd"));
        let err = materialize_approved(&cfg, 4, &hash4, |w| {
            w.write_all(b"abc")?;
            w.write_all(b"de")?;
            Ok(())
        })
        .err()
        .unwrap();
        assert!(is_resource_error(&err));

        let err = materialize_approved(&cfg, 4, &hash4, |w| {
            w.write_all(b"abc")?;
            Ok(())
        })
        .err()
        .unwrap();
        assert_eq!(
            err.downcast_ref::<crate::UpdateError>(),
            Some(&crate::UpdateError::CorruptPatch)
        );

        let ok = materialize_approved(&cfg, 4, &hash4, |w| {
            w.write_all(b"abcd")?;
            Ok(())
        })
        .unwrap();
        match ok {
            NativeImage::Memory(mem) => assert_eq!(mem.bytes(), b"abcd"),
            NativeImage::Sealed(_) => panic!("expected Memory"),
        }

        // `copy_installed_image` refuses symlinks.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let real = dir.path().join("real.so");
            std::fs::write(&real, b"abcd").unwrap();
            let link = dir.path().join("link.so");
            symlink(&real, &link).unwrap();
            let patch = Patch {
                number: 1,
                hash: hash4,
                download_url: "unused".into(),
                hash_signature: None,
                encryption: None,
            };
            cfg.native_options.max_image_bytes = 8;
            assert!(copy_installed_image(&cfg, &patch, &link, 4).is_err());
        }
    }
}
