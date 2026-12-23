use crate::file_errors::{FileOperation, IoResultExt};
use anyhow::{ensure, Context};
use serde::{de::DeserializeOwned, Serialize};
use std::{
    fs::OpenOptions,
    io::{BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
};

/// Upper bound on updater JSON state/pointer/authentication files read from disk.
const MAX_STATE_FILE_BYTES: u64 = 4 * 1024 * 1024;

pub fn write<S, P>(serializable: &S, path: &P) -> anyhow::Result<()>
where
    S: ?Sized + Serialize,
    P: AsRef<Path>,
{
    shorebird_debug!("Writing to {:?}", path.as_ref());

    let path_as_ref = path.as_ref();
    let containing_dir = path_as_ref
        .parent()
        .with_context(|| format!("Failed to get parent dir for {:?}", path_as_ref))?;

    // Because File::create can sometimes fail if the full directory path doesn't exist,
    // we create the directories in its path first.
    std::fs::create_dir_all(containing_dir)
        .with_file_context(FileOperation::CreateDir, containing_dir)?;

    // Write to a sibling temp file first, then atomically rename into place.
    // Two problems with writing directly to `path`:
    //   1. `BufWriter`'s `Drop` impl silently discards flush errors, so a
    //      transient I/O failure (iOS Data Protection lock, ENOSPC) on the
    //      final flush leaves a zero-byte file on disk with no error returned.
    //   2. A crash or power loss between `File::create` (which truncates) and
    //      the final write would leave an empty/partial file where a valid
    //      state file used to be.
    // The sibling-write-then-rename pattern fixes both: the caller sees a
    // flush error (we unwrap `BufWriter` below), and on-disk `path` is only
    // replaced by a fully-written sibling via an atomic `rename`.
    let temp_path = temp_sibling_path(path_as_ref);
    // Remove a leftover regular file or symlink at the sibling temp path
    // without following it, while leaving directories untouched so fault
    // injection / unexpected directory collisions still fail closed.
    match std::fs::symlink_metadata(&temp_path) {
        Ok(meta) if !meta.is_dir() => {
            std::fs::remove_file(&temp_path)
                .with_file_context(FileOperation::DeleteFile, &temp_path)?;
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(e).with_file_context(FileOperation::GetMetadata, &temp_path);
        }
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options
        .open(&temp_path)
        .with_file_context(FileOperation::CreateFile, &temp_path)?;
    if let Err(err) = serialize_and_flush(serializable, file)
        .with_context(|| format!("failed to serialize to {temp_path:?}"))
    {
        // Best-effort cleanup so a failed write doesn't leave orphan temp files.
        let _ = std::fs::remove_file(&temp_path);
        return Err(err);
    }
    if let Err(err) = std::fs::rename(&temp_path, path_as_ref)
        .with_file_context(FileOperation::RenameFile, &temp_path)
    {
        let _ = std::fs::remove_file(&temp_path);
        return Err(err);
    }
    Ok(())
}

/// Serializes `value` as pretty JSON into `writer`, then explicitly unwraps
/// the internal `BufWriter` so any flush error surfaces to the caller instead
/// of being silently discarded by `BufWriter`'s `Drop` impl.
fn serialize_and_flush<S, W>(value: &S, writer: W) -> anyhow::Result<()>
where
    S: ?Sized + Serialize,
    W: Write,
{
    let mut buf_writer = BufWriter::new(writer);
    serde_json::to_writer_pretty(&mut buf_writer, value)?;
    // `into_inner` calls `flush_buf` internally; any I/O error from writing
    // out the buffered bytes comes back as `IntoInnerError` rather than being
    // dropped on the floor.
    buf_writer
        .into_inner()
        .map_err(|e| anyhow::Error::new(e.into_error()))?;
    Ok(())
}

/// Returns a sibling path in the same directory with a `.tmp` suffix,
/// e.g. `/a/b/state.json` -> `/a/b/state.json.tmp`.
fn temp_sibling_path(path: &Path) -> PathBuf {
    let file_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("state");
    path.with_file_name(format!("{file_name}.tmp"))
}

pub fn read<D, P>(path: &P) -> anyhow::Result<D>
where
    D: DeserializeOwned,
    P: AsRef<Path>,
{
    shorebird_debug!("Reading from {:?}", path.as_ref());

    let path_as_ref = path.as_ref();
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options
        .open(path_as_ref)
        .with_file_context(FileOperation::ReadFile, path_as_ref)?;
    let metadata = file
        .metadata()
        .with_file_context(FileOperation::GetMetadata, path_as_ref)?;
    ensure!(
        metadata.is_file() && metadata.len() <= MAX_STATE_FILE_BYTES,
        "State file {:?} is not a regular file or exceeds its size limit",
        path_as_ref
    );
    let mut bytes = Vec::new();
    BufReader::new(file)
        .take(MAX_STATE_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .with_file_context(FileOperation::ReadFile, path_as_ref)?;
    ensure!(
        bytes.len() as u64 <= MAX_STATE_FILE_BYTES,
        "State file {:?} exceeds its size limit",
        path_as_ref
    );
    serde_json::from_slice(&bytes)
        .with_context(|| format!("failed to deserialize from {path_as_ref:?}"))
}

#[cfg(test)]
mod test {
    use std::path::Path;

    use serde::{Deserialize, Serialize};
    use tempfile::TempDir;

    use anyhow::Result;

    #[derive(Serialize, Deserialize, PartialEq, Eq)]
    struct TestStruct {
        a: u32,
        b: String,
    }

    #[test]
    fn writes_and_reads_serialized_object() -> Result<()> {
        let test_struct = TestStruct {
            a: 1,
            b: "hello".to_string(),
        };
        let temp_dir = TempDir::new()?;
        let path = temp_dir.path().join("test.json");
        super::write(&test_struct, &path)?;
        let read_struct: TestStruct = super::read(&path)?;

        assert!(test_struct == read_struct);

        Ok(())
    }

    #[test]
    fn read_errs_if_file_does_not_exist() {
        assert!(super::read::<TestStruct, _>(&Path::new("nonexistent.json")).is_err());
    }

    #[test]
    fn read_errs_if_struct_cannot_be_deserialized() -> Result<()> {
        let temp_dir = TempDir::new()?;
        let path = &temp_dir.path().join("test.json");
        std::fs::write(path, "junk")?;

        assert!(super::read::<TestStruct, _>(&path).is_err());

        Ok(())
    }

    #[test]
    fn write_does_not_leave_temp_file_on_success() {
        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("state.json");
        super::write(
            &TestStruct {
                a: 1,
                b: "hi".into(),
            },
            &path,
        )
        .unwrap();
        assert!(path.exists());
        assert!(!temp_dir.path().join("state.json.tmp").exists());
    }

    #[test]
    fn write_preserves_existing_file_on_serialization_failure() {
        // Struct whose Serialize impl always fails — simulates an I/O error
        // encountered during serialization without needing filesystem tricks.
        struct FailingSerialize;
        impl serde::Serialize for FailingSerialize {
            fn serialize<S: serde::Serializer>(
                &self,
                _: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("simulated failure"))
            }
        }

        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("state.json");
        let original = TestStruct {
            a: 42,
            b: "original".into(),
        };
        super::write(&original, &path).unwrap();

        // Second write fails; the existing file at `path` must still hold the
        // original contents (the failed write goes to the sibling temp file
        // and never clobbers `path`).
        assert!(super::write(&FailingSerialize, &path).is_err());
        let reloaded: TestStruct = super::read(&path).unwrap();
        assert!(reloaded == original);
        // Temp file was cleaned up.
        assert!(!temp_dir.path().join("state.json.tmp").exists());
    }

    // Regression test for the bug where `BufWriter`'s `Drop` impl silently
    // discards flush errors, producing a spurious Ok() from `write` while
    // the on-disk file ended up empty or partial. `serialize_and_flush`
    // must surface such errors.
    #[test]
    fn serialize_and_flush_surfaces_error_from_inner_writer() {
        // A Write impl that fails on every write call. All of serde_json's
        // output for a small struct fits inside BufWriter's buffer, so the
        // inner writer's `write` only gets called when the buffer is drained
        // — either by an explicit flush/into_inner (fix) or by Drop (bug).
        struct FailingWriter;
        impl std::io::Write for FailingWriter {
            fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("simulated flush failure"))
            }
            // `BufWriter::into_inner` drains its buffer via the inner
            // writer's `write`, not its `flush`, so this path is not
            // exercised by the test. Required by the trait.
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let value = TestStruct {
            a: 1,
            b: "hi".into(),
        };
        let result = super::serialize_and_flush(&value, FailingWriter);
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("simulated flush failure"));
    }

    #[cfg(unix)]
    #[test]
    fn write_does_not_follow_symlink_at_temp_sibling_and_read_rejects_symlink_fifo_and_oversized()
    {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;

        let temp_dir = TempDir::new().unwrap();
        let outside = temp_dir.path().join("outside_secret.txt");
        std::fs::write(&outside, b"do not clobber").unwrap();

        // Symlink at `state.json.tmp` must be unlinked, never followed.
        let state_path = temp_dir.path().join("state.json");
        let tmp_link = temp_dir.path().join("state.json.tmp");
        symlink(&outside, &tmp_link).unwrap();
        super::write(
            &TestStruct {
                a: 7,
                b: "safe".into(),
            },
            &state_path,
        )
        .unwrap();
        assert_eq!(std::fs::read(&outside).unwrap(), b"do not clobber");
        assert!(std::fs::symlink_metadata(&state_path).unwrap().is_file());

        // Reading through a symlink must fail closed.
        let link_path = temp_dir.path().join("link.json");
        symlink(&state_path, &link_path).unwrap();
        assert!(super::read::<TestStruct, _>(&link_path).is_err());

        // Reading a FIFO must fail immediately without blocking.
        let fifo_path = temp_dir.path().join("fifo.json");
        let c_fifo = std::ffi::CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        assert!(super::read::<TestStruct, _>(&fifo_path).is_err());

        // Reading an oversized state file (> MAX_STATE_FILE_BYTES) must fail closed.
        let huge_path = temp_dir.path().join("huge.json");
        let huge = std::fs::File::create(&huge_path).unwrap();
        huge.set_len(super::MAX_STATE_FILE_BYTES + 1).unwrap();
        assert!(super::read::<TestStruct, _>(&huge_path).is_err());
    }
}
