//! Installer enrollment and protection of the objects used by the Linux loader.
//!
//! Requires Linux 5.8 or newer with usable `openat2`, `faccessat2`, procfs
//! and a readable kernel user-namespace identifier. The app must run in
//! the initial user namespace with nonzero UIDs and no permitted
//! capabilities. The receipt and every checked install
//! path must resolve from the root filesystem without a mount transition.
//! A separately mounted `/etc`, `/usr` or `/opt`, and a bind or nested
//! mount anywhere along these paths, can make an installation ineligible.
//! The trusted OS supplies the process root and its backing filesystem.
//! The authenticated installer owns and provisions the receipt and app tree.

use crate::integrity::IntegrityFailure;
use crate::module_measurement::measure_running_module;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::ffi::{CString, OsStr};
use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, BufRead, BufReader, Read};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const RECEIPT_DIRECTORY: &str = "/etc/shorebird/deployments.d";
const MAX_RECEIPT_BYTES: usize = 4 * 1024;
const YAML_PATH: &str = "data/flutter_assets/shorebird.yaml";
const ORIGINAL_AOT_PATH: &str = "lib/libapp.so";
const VERSION_PATH: &str = "data/flutter_assets/version.json";

type InstallPaths = [Option<PathBuf>; 4];

enum Observation {
    Missing,
    Bound(InstallPaths),
    Conflicting,
}

static OBSERVED: Mutex<Observation> = Mutex::new(Observation::Missing);

pub(crate) fn bind_linux_install_paths(paths: InstallPaths) -> bool {
    let mut observation = OBSERVED.lock().unwrap_or_else(|error| error.into_inner());
    if paths
        .iter()
        .flatten()
        .any(|path| !absolute_normalized(path))
    {
        *observation = Observation::Conflicting;
        return false;
    }
    match &*observation {
        Observation::Missing => *observation = Observation::Bound(paths),
        Observation::Bound(existing) if *existing == paths => {}
        _ => {
            *observation = Observation::Conflicting;
            return false;
        }
    }
    true
}

fn loader_paths() -> Result<InstallPaths, IntegrityFailure> {
    match &*OBSERVED.lock().unwrap_or_else(|error| error.into_inner()) {
        Observation::Missing => Err(IntegrityFailure::DeploymentEnrollmentMissing),
        Observation::Bound(paths) => Ok(paths.clone()),
        Observation::Conflicting => Err(IntegrityFailure::DeploymentEnrollmentInvalid),
    }
}

pub(crate) fn check(
    yaml_sha256: &[u8; 32],
    manifest_sha256: &[u8; 32],
) -> Result<(), IntegrityFailure> {
    let paths = loader_paths()?;
    let protected = ProtectedFs::system().map_err(invalid)?;
    let executable = running_executable().map_err(invalid)?;
    let engine = running_engine().map_err(invalid)?;
    check_installation(
        &protected,
        &paths,
        &executable,
        &engine,
        yaml_sha256,
        manifest_sha256,
    )
}

pub(crate) fn check_linux_scope(scope_bytes: &[u8]) -> Result<(), IntegrityFailure> {
    let [_, _, Some(scope), _] = loader_paths()? else {
        return Err(IntegrityFailure::DeploymentEnrollmentMissing);
    };
    let protected = ProtectedFs::system().map_err(invalid)?;
    verify_scope_bytes(&protected, &scope, scope_bytes).map_err(invalid)
}

fn verify_scope_bytes(protected: &ProtectedFs, scope: &Path, scope_bytes: &[u8]) -> io::Result<()> {
    let file = protected.open(scope, Kind::File)?;
    let packaged = read_bounded(file, scope_bytes.len())?;
    if packaged != scope_bytes {
        return Err(denied());
    }
    Ok(())
}

pub(crate) fn validate_linux_original_aot(path: &Path) -> Result<File, IntegrityFailure> {
    let protected = ProtectedFs::system().map_err(invalid)?;
    let executable = running_executable().map_err(invalid)?;
    let expected = bundle_directory(&executable)
        .map_err(invalid)?
        .join(ORIGINAL_AOT_PATH);
    require_loader_path(Some(path), &expected).map_err(invalid)?;
    verify_image(&protected, &executable).map_err(invalid)?;
    readable(protected.open(&expected, Kind::File).map_err(invalid)?).map_err(invalid)
}

/// The native Linux loader can recover with this exact open file after the
/// admission gate refuses. Its path comes from the actual host executable.
pub(crate) fn open_linux_original_aot() -> Option<File> {
    let protected = ProtectedFs::system().ok()?;
    let executable = running_executable().ok()?;
    verify_image(&protected, &executable).ok()?;
    let aot = bundle_directory(&executable).ok()?.join(ORIGINAL_AOT_PATH);
    readable(protected.open(&aot, Kind::File).ok()?).ok()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    manifest_sha256: String,
    install_root: PathBuf,
}

fn enrollment_path(manifest_sha256: &[u8; 32]) -> PathBuf {
    Path::new(RECEIPT_DIRECTORY).join(format!("{}.json", hex::encode(manifest_sha256)))
}

fn load_receipt(
    protected: &ProtectedFs,
    manifest_sha256: &[u8; 32],
) -> Result<PathBuf, IntegrityFailure> {
    let file = protected
        .open(&enrollment_path(manifest_sha256), Kind::File)
        .map_err(|error| match error.kind() {
            io::ErrorKind::NotFound => IntegrityFailure::DeploymentEnrollmentMissing,
            _ => invalid(error),
        })?;
    let bytes = read_bounded(file, MAX_RECEIPT_BYTES).map_err(invalid)?;
    let receipt = serde_json::from_slice::<Receipt>(&bytes)
        .map_err(|_| IntegrityFailure::DeploymentEnrollmentInvalid)?;
    let receipt_directory = Path::new(RECEIPT_DIRECTORY);
    let root = receipt.install_root;
    if receipt.manifest_sha256 != hex::encode(manifest_sha256)
        || !absolute_normalized(&root)
        || receipt_directory.starts_with(&root)
        || root.starts_with(receipt_directory)
    {
        return Err(IntegrityFailure::DeploymentEnrollmentInvalid);
    }
    protected.open(&root, Kind::Directory).map_err(invalid)?;
    Ok(root)
}

fn check_installation(
    protected: &ProtectedFs,
    paths: &InstallPaths,
    executable: &Image,
    engine: &Image,
    yaml_sha256: &[u8; 32],
    manifest_sha256: &[u8; 32],
) -> Result<(), IntegrityFailure> {
    let root = load_receipt(protected, manifest_sha256)?;
    let [yaml, original_aot, scope, interpreter_base] = paths;
    let bundle = bundle_directory(executable).map_err(invalid)?;
    let expected_yaml = bundle.join(YAML_PATH);
    let expected_aot = bundle.join(ORIGINAL_AOT_PATH);
    let expected_scope = scope_path(bundle);

    for path in [
        &executable.path,
        &engine.path,
        &expected_yaml,
        &expected_aot,
    ]
    .into_iter()
    .chain(scope.iter())
    .chain(interpreter_base.iter())
    {
        if path == &root || !path.starts_with(&root) {
            return Err(IntegrityFailure::DeploymentEnrollmentInvalid);
        }
    }
    verify_image(protected, executable).map_err(invalid)?;
    verify_image(protected, engine).map_err(invalid)?;
    require_loader_path(yaml.as_deref(), &expected_yaml).map_err(invalid)?;
    require_loader_path(original_aot.as_deref(), &expected_aot).map_err(invalid)?;

    let yaml = protected
        .open(&expected_yaml, Kind::File)
        .map_err(invalid)?;
    let bytes = read_bounded(yaml, crate::admission::MAX_YAML_BYTES).map_err(invalid)?;
    let actual: [u8; 32] = Sha256::digest(&bytes).into();
    if &actual != yaml_sha256 {
        return Err(IntegrityFailure::DeploymentEnrollmentInvalid);
    }
    protected.open(&expected_aot, Kind::File).map_err(invalid)?;

    require_loader_path(scope.as_deref(), &expected_scope).map_err(invalid)?;
    // The loader reports missing or malformed version and scope data.
    for path in [&expected_scope, &bundle.join(VERSION_PATH)] {
        match protected.open(path, Kind::File) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(invalid(error)),
        }
    }
    if let Some(base) = interpreter_base {
        protected.open(base, Kind::File).map_err(invalid)?;
    }
    Ok(())
}

fn require_loader_path(path: Option<&Path>, expected: &Path) -> io::Result<()> {
    if path.is_some_and(|path| path.as_os_str() == expected.as_os_str()) {
        return Ok(());
    }
    Err(denied())
}

fn bundle_directory(executable: &Image) -> io::Result<&Path> {
    executable.path.parent().ok_or_else(denied)
}

fn scope_path(bundle: &Path) -> PathBuf {
    bundle.join(format!(
        "data/flutter_assets/shorebird_release_scope_linux_{}.json",
        crate::config::current_arch()
    ))
}

fn invalid(_: io::Error) -> IntegrityFailure {
    IntegrityFailure::DeploymentEnrollmentInvalid
}

fn denied() -> io::Error {
    io::Error::from(io::ErrorKind::PermissionDenied)
}

fn read_bounded(file: File, limit: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    readable(file)?
        .take(limit.saturating_add(1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(denied());
    }
    Ok(bytes)
}

fn readable(file: File) -> io::Result<File> {
    reopen_linux_file(&file)
}

/// Opens a new read offset on the exact protected inode retained by config.
pub(crate) fn reopen_linux_file(file: &File) -> io::Result<File> {
    let thread = proc_alias(b"thread-self")?;
    let directory = open_component(&thread, b"fd", Kind::Directory)?;
    let descriptor = file.as_raw_fd().to_string();
    let _link = proc_link(&directory, descriptor.as_bytes())?;
    let reopened = open_relative(&directory, descriptor.as_bytes(), libc::O_NONBLOCK, 0)?;
    if Inode::of(&file.metadata()?) != Inode::of(&reopened.metadata()?) {
        return Err(denied());
    }
    Ok(reopened)
}

#[derive(Debug, PartialEq, Eq)]
struct Inode {
    major: u64,
    minor: u64,
    number: u64,
}

impl Inode {
    fn of(metadata: &Metadata) -> Self {
        Self {
            major: u64::from(libc::major(metadata.dev() as libc::dev_t)),
            minor: u64::from(libc::minor(metadata.dev() as libc::dev_t)),
            number: metadata.ino(),
        }
    }
}

struct Image {
    path: PathBuf,
    inode: Inode,
}

fn running_executable() -> io::Result<Image> {
    let process = proc_alias(b"self")?;
    let executable = proc_link(&process, b"exe")?;
    let path = read_proc_link(&executable)?;
    let program_headers = main_program_headers(&process)?;
    let image = mapped_process_image(&process, program_headers, false)?;
    if image.path.as_os_str() != path.as_os_str() {
        return Err(denied());
    }
    Ok(image)
}

fn main_program_headers(process: &File) -> io::Result<usize> {
    let mut auxv = read_proc_file(process, b"auxv")?;
    let mut word = [0; std::mem::size_of::<usize>()];
    loop {
        auxv.read_exact(&mut word)?;
        let tag = usize::from_ne_bytes(word);
        auxv.read_exact(&mut word)?;
        let address = usize::from_ne_bytes(word);
        if tag == libc::AT_PHDR as usize && address != 0 {
            return Ok(address);
        }
        if tag == libc::AT_NULL as usize {
            return Err(denied());
        }
    }
}

fn running_engine() -> io::Result<Image> {
    // This is the address measured by measure_running_module().
    let address = measure_running_module as *const () as usize;
    let process = proc_alias(b"self")?;
    mapped_process_image(&process, address, true)
}

fn mapped_process_image(process: &File, address: usize, executable: bool) -> io::Result<Image> {
    let maps = BufReader::new(read_proc_file(process, b"maps")?);
    for line in maps.split(b'\n') {
        if let Some(image) = mapped_image(&line?, address, executable) {
            return Ok(image);
        }
    }
    Err(denied())
}

fn mapped_image(mut line: &[u8], address: usize, executable: bool) -> Option<Image> {
    let range = std::str::from_utf8(field(&mut line)?).ok()?;
    let (start, end) = range.split_once('-')?;
    let start = usize::from_str_radix(start, 16).ok()?;
    let end = usize::from_str_radix(end, 16).ok()?;
    let permissions = field(&mut line)?;
    if !(start..end).contains(&address)
        || permissions.get(1) != Some(&b'-')
        || (executable && permissions.get(2) != Some(&b'x'))
    {
        return None;
    }
    field(&mut line)?; // Mapping offset.
    let device = std::str::from_utf8(field(&mut line)?).ok()?;
    let (major, minor) = device.split_once(':')?;
    let number = std::str::from_utf8(field(&mut line)?).ok()?.parse().ok()?;
    let path = PathBuf::from(OsStr::from_bytes(line.trim_ascii_start()));
    if number == 0 || !absolute_normalized(&path) {
        return None;
    }
    Some(Image {
        path,
        inode: Inode {
            major: u64::from_str_radix(major, 16).ok()?,
            minor: u64::from_str_radix(minor, 16).ok()?,
            number,
        },
    })
}

fn field<'a>(line: &mut &'a [u8]) -> Option<&'a [u8]> {
    let trimmed = line.trim_ascii_start();
    let length = trimmed.iter().position(u8::is_ascii_whitespace)?;
    let (value, rest) = trimmed.split_at(length);
    *line = rest;
    Some(value)
}

fn verify_image(protected: &ProtectedFs, image: &Image) -> io::Result<()> {
    let file = protected.open(&image.path, Kind::File)?;
    if image.inode != Inode::of(&file.metadata()?) {
        return Err(denied());
    }
    Ok(())
}

fn absolute_normalized(path: &Path) -> bool {
    let bytes = path.as_os_str().as_bytes();
    // procfs maps escape newlines as octal text, which can be ambiguous.
    // Restrict those names and literal backslashes throughout the deployment.
    bytes.strip_prefix(b"/").is_some_and(|rest| {
        !rest.is_empty()
            && !rest.ends_with(b" (deleted)")
            && rest.split(|byte| *byte == b'/').all(|component| {
                !matches!(component, b"" | b"." | b"..")
                    && !component
                        .iter()
                        .any(|byte| byte.is_ascii_control() || *byte == b'\\')
            })
    })
}

#[derive(Clone, Copy)]
enum Kind {
    Directory,
    File,
}

enum Authority {
    System,
    #[cfg(test)]
    Fixture(u32),
}

struct ProtectedFs {
    root: File,
    authority: Authority,
}

impl ProtectedFs {
    fn system() -> io::Result<Self> {
        require_unprivileged_process()?;
        Self::new(Path::new("/"), Authority::System)
    }

    fn new(path: &Path, authority: Authority) -> io::Result<Self> {
        let root = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(path)?;
        let fs = Self { root, authority };
        fs.require_protected(&fs.root, Kind::Directory)?;
        Ok(fs)
    }

    fn open(&self, path: &Path, kind: Kind) -> io::Result<File> {
        if !absolute_normalized(path) {
            return Err(denied());
        }
        let mut parent = self.root.try_clone()?;
        let components = path.as_os_str().as_bytes()[1..].split(|byte| *byte == b'/');
        let mut components = components.peekable();
        while let Some(component) = components.next() {
            let entry_kind = if components.peek().is_some() {
                Kind::Directory
            } else {
                kind
            };
            let entry = open_component(&parent, component, entry_kind)?;
            self.require_protected(&entry, entry_kind)?;
            parent = entry;
        }
        Ok(parent)
    }

    fn require_protected(&self, entry: &File, kind: Kind) -> io::Result<()> {
        let metadata = entry.metadata()?;
        let expected_owner = match self.authority {
            Authority::System => 0,
            #[cfg(test)]
            Authority::Fixture(owner) => owner,
        };
        let expected_kind = match kind {
            Kind::Directory => metadata.is_dir(),
            Kind::File => metadata.is_file(),
        };
        if !expected_kind || metadata.uid() != expected_owner || metadata.mode() & 0o022 != 0 {
            return Err(denied());
        }
        match self.authority {
            Authority::System => require_no_effective_write(entry),
            #[cfg(test)]
            Authority::Fixture(_) => Ok(()),
        }
    }
}

fn open_component(parent: &File, component: &[u8], kind: Kind) -> io::Result<File> {
    let mut flags = libc::O_PATH;
    if matches!(kind, Kind::Directory) {
        flags |= libc::O_DIRECTORY;
    }
    // NO_XDEV includes bind mounts. Resolving each component relative to an
    // already protected descriptor also fixes the ancestors used by checks.
    open_relative(parent, component, flags, STRICT_RESOLUTION)
}

const STRICT_RESOLUTION: u64 =
    libc::RESOLVE_NO_XDEV | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS;

fn open_relative(
    parent: &File,
    component: &[u8],
    flags: libc::c_int,
    resolve: u64,
) -> io::Result<File> {
    let name = CString::new(component).map_err(|_| denied())?;
    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }
    let how = OpenHow {
        flags: (flags | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve,
    };
    // SAFETY: The directory and NUL-terminated name outlive the call and
    // how describes an open without creation. A successful result is owned.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            parent.as_raw_fd(),
            name.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd was freshly opened and is now owned by File.
    Ok(unsafe { File::from_raw_fd(fd as libc::c_int) })
}

fn require_no_effective_write(entry: &File) -> io::Result<()> {
    // SAFETY: entry owns a live descriptor. With AT_EMPTY_PATH, the empty
    // path addresses the descriptor itself, including its permissions/ACLs.
    let result = unsafe {
        libc::syscall(
            libc::SYS_faccessat2,
            entry.as_raw_fd(),
            c"".as_ptr(),
            libc::W_OK,
            libc::AT_EMPTY_PATH | libc::AT_EACCESS,
        )
    };
    if result == 0 {
        return Err(denied());
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        Some(libc::EACCES | libc::EROFS) => Ok(()),
        _ => Err(error),
    }
}

fn require_unprivileged_process() -> io::Result<()> {
    let thread = proc_alias(b"thread-self")?;
    let namespaces = open_component(&thread, b"ns", Kind::Directory)?;
    // The initial user namespace reserves this inode in the Linux UAPI.
    const INITIAL_USER_NAMESPACE: &str = "user:[4026531837]";
    let user = proc_link(&namespaces, b"user")?;
    if read_proc_link(&user)?.as_os_str() != INITIAL_USER_NAMESPACE {
        return Err(denied());
    }

    let mut status = String::new();
    read_proc_file(&thread, b"status")?.read_to_string(&mut status)?;
    let uids = status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .ok_or_else(denied)?;
    let uids = uids
        .split_ascii_whitespace()
        .map(str::parse::<u32>)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| denied())?;
    let capabilities = status
        .lines()
        .find_map(|line| line.strip_prefix("CapPrm:"))
        .ok_or_else(denied)?;
    if uids.len() != 4 || uids.contains(&0) || u64::from_str_radix(capabilities.trim(), 16) != Ok(0)
    {
        return Err(denied());
    }
    Ok(())
}

fn proc_alias(name: &[u8]) -> io::Result<File> {
    let proc = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open("/proc")?;
    let mut stats = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the output points to storage for statfs; a successful call
    // initializes it. proc is an open directory owned by this function.
    if unsafe { libc::fstatfs(proc.as_raw_fd(), stats.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstatfs above succeeded.
    if proc.metadata()?.ino() != 1
        || unsafe { stats.assume_init() }.f_type as libc::c_ulong
            != libc::PROC_SUPER_MAGIC as libc::c_ulong
    {
        return Err(denied());
    }
    // self and thread-self are kernel-generated relative symlinks. Keep
    // resolution within the anchored procfs mount to reject overmounts.
    open_relative(
        &proc,
        name,
        libc::O_PATH | libc::O_DIRECTORY,
        libc::RESOLVE_BENEATH | libc::RESOLVE_NO_XDEV | libc::RESOLVE_NO_MAGICLINKS,
    )
}

fn read_proc_file(directory: &File, name: &[u8]) -> io::Result<File> {
    open_relative(directory, name, libc::O_RDONLY, STRICT_RESOLUTION)
}

fn proc_link(directory: &File, name: &[u8]) -> io::Result<File> {
    // Examine the procfs link itself. Kernel-generated targets may live
    // on another filesystem or denote a namespace.
    let link = open_relative(
        directory,
        name,
        libc::O_PATH | libc::O_NOFOLLOW,
        STRICT_RESOLUTION,
    )?;
    if !link.metadata()?.file_type().is_symlink() {
        return Err(denied());
    }
    Ok(link)
}

fn read_proc_link(link: &File) -> io::Result<PathBuf> {
    let mut path = [0u8; libc::PATH_MAX as usize];
    // SAFETY: `link` owns the pinned symlink descriptor. readlinkat writes
    // at most path.len() bytes to the supplied buffer.
    let count = unsafe {
        libc::readlinkat(
            link.as_raw_fd(),
            c"".as_ptr(),
            path.as_mut_ptr().cast(),
            path.len(),
        )
    };
    if count < 0 {
        return Err(io::Error::last_os_error());
    }
    if count as usize == path.len() {
        return Err(denied());
    }
    Ok(PathBuf::from(OsStr::from_bytes(&path[..count as usize])))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};

    const INSTALL: &str = "/opt/example";
    const YAML: &[u8] = b"signed policy fixture\n";

    struct Fixture {
        _directory: tempfile::TempDir,
        protected: ProtectedFs,
        paths: InstallPaths,
        executable: Image,
        engine: Image,
        manifest: [u8; 32],
    }

    impl Fixture {
        fn new() -> Self {
            let directory = tempfile::tempdir().unwrap();
            let install = directory.path().join(INSTALL.trim_start_matches('/'));
            for (path, contents) in [
                (YAML_PATH, YAML),
                (ORIGINAL_AOT_PATH, &b"aot"[..]),
                ("runner", &b"executable"[..]),
                ("lib/libflutter_linux_gtk.so", &b"engine"[..]),
            ] {
                let path = install.join(path);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, contents).unwrap();
            }
            let owner = directory.path().metadata().unwrap().uid();
            let protected = ProtectedFs::new(directory.path(), Authority::Fixture(owner)).unwrap();
            let image = |relative: &str| Image {
                path: Path::new(INSTALL).join(relative),
                inode: Inode::of(&install.join(relative).metadata().unwrap()),
            };
            let absolute = Path::new(INSTALL);
            Self {
                _directory: directory,
                protected,
                paths: [
                    Some(absolute.join(YAML_PATH)),
                    Some(absolute.join(ORIGINAL_AOT_PATH)),
                    Some(scope_path(absolute)),
                    None,
                ],
                executable: image("runner"),
                engine: image("lib/libflutter_linux_gtk.so"),
                manifest: Sha256::digest(br#"{"manifest":"exact decoded bytes"}"#).into(),
            }
        }

        fn physical_path(&self, path: impl AsRef<Path>) -> PathBuf {
            self._directory
                .path()
                .join(path.as_ref().strip_prefix("/").unwrap())
        }

        fn receipt(&self, lookup: &[u8; 32], contents: &[u8; 32], root: &str) -> PathBuf {
            let path = self.physical_path(enrollment_path(lookup));
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(
                &path,
                serde_json::to_vec(&serde_json::json!({
                    "manifest_sha256": hex::encode(contents),
                    "install_root": root,
                }))
                .unwrap(),
            )
            .unwrap();
            path
        }

        fn check(&self) -> Result<(), IntegrityFailure> {
            check_installation(
                &self.protected,
                &self.paths,
                &self.executable,
                &self.engine,
                &Sha256::digest(YAML).into(),
                &self.manifest,
            )
        }
    }

    #[test]
    fn enrollment_must_name_the_exact_manifest_and_installation() {
        let fixture = Fixture::new();
        let stale: [u8; 32] = Sha256::digest(br#"{"manifest":"old policy"}"#).into();
        assert_eq!(
            fixture.check(),
            Err(IntegrityFailure::DeploymentEnrollmentMissing)
        );
        fixture.receipt(&stale, &stale, INSTALL);
        assert_eq!(
            fixture.check(),
            Err(IntegrityFailure::DeploymentEnrollmentMissing)
        );
        fixture.receipt(&fixture.manifest, &stale, INSTALL);
        assert_eq!(
            fixture.check(),
            Err(IntegrityFailure::DeploymentEnrollmentInvalid)
        );
        fs::create_dir(fixture.physical_path("/opt/unrelated")).unwrap();
        fixture.receipt(&fixture.manifest, &fixture.manifest, "/opt/unrelated");
        assert_eq!(
            fixture.check(),
            Err(IntegrityFailure::DeploymentEnrollmentInvalid)
        );
        fixture.receipt(&fixture.manifest, &fixture.manifest, INSTALL);
        assert_eq!(fixture.check(), Ok(()));
    }

    #[test]
    fn enrollment_protects_receipt_ancestors_loader_paths_and_mapped_inodes() {
        let mut fixture = Fixture::new();
        let receipt = fixture.receipt(&fixture.manifest, &fixture.manifest, INSTALL);
        assert_eq!(fixture.check(), Ok(()));

        for path in [
            receipt,
            fixture.physical_path("/etc/shorebird"),
            fixture.physical_path("/opt"),
            fixture.physical_path(Path::new(INSTALL).join(ORIGINAL_AOT_PATH)),
        ] {
            let permissions = path.metadata().unwrap().permissions();
            fs::set_permissions(
                &path,
                fs::Permissions::from_mode(permissions.mode() | 0o020),
            )
            .unwrap();
            assert_eq!(
                fixture.check(),
                Err(IntegrityFailure::DeploymentEnrollmentInvalid),
                "{path:?}"
            );
            fs::set_permissions(path, permissions).unwrap();
        }

        let original = fixture.physical_path(Path::new(INSTALL).join(ORIGINAL_AOT_PATH));
        let alias = original.with_extension("real");
        fs::rename(&original, &alias).unwrap();
        symlink(&alias, &original).unwrap();
        assert_eq!(
            fixture.check(),
            Err(IntegrityFailure::DeploymentEnrollmentInvalid)
        );
        fs::remove_file(&original).unwrap();
        fs::rename(&alias, &original).unwrap();

        let yaml = fixture.physical_path(Path::new(INSTALL).join(YAML_PATH));
        fs::write(&yaml, b"different bytes").unwrap();
        assert_eq!(
            fixture.check(),
            Err(IntegrityFailure::DeploymentEnrollmentInvalid)
        );
        fs::write(yaml, YAML).unwrap();

        fixture.engine.inode.number ^= 1;
        assert_eq!(
            fixture.check(),
            Err(IntegrityFailure::DeploymentEnrollmentInvalid)
        );
        fixture.engine.inode.number ^= 1;
        assert_eq!(fixture.check(), Ok(()));

        fixture.paths[1] = Some(PathBuf::from("/home/app/libapp.so"));
        assert_eq!(
            fixture.check(),
            Err(IntegrityFailure::DeploymentEnrollmentInvalid)
        );
    }

    #[test]
    fn the_engine_observation_reads_the_actual_executable_mapping() {
        let engine = running_engine().unwrap();
        let executable = running_executable().unwrap();
        assert_eq!(engine.inode, Inode::of(&engine.path.metadata().unwrap()));
        assert_eq!(
            executable.inode,
            Inode::of(&executable.path.metadata().unwrap())
        );
        assert!(mapped_image(b"1234-5678 r-xp 00000000 08:02 0 /file", 0x2345, true).is_none());
        assert!(mapped_image(
            b"1234-5678 r-xp 00000000 08:02 13 /file (deleted)",
            0x2345,
            true
        )
        .is_none());
        let space = mapped_image(
            b"1234-5678 r-xp 00000000 08:02 13    /file with spaces",
            0x2345,
            true,
        )
        .unwrap();
        assert_eq!(space.path, Path::new("/file with spaces"));
        assert_eq!(
            space.inode,
            Inode {
                major: 8,
                minor: 2,
                number: 13
            }
        );
    }

    #[test]
    fn missing_scope_can_be_restored_without_changing_the_bound_context() {
        let mut fixture = Fixture::new();
        fixture.receipt(&fixture.manifest, &fixture.manifest, INSTALL);
        let scope = scope_path(Path::new(INSTALL));
        assert_eq!(fixture.check(), Ok(()));
        assert!(verify_scope_bytes(&fixture.protected, &scope, b"scope").is_err());

        fs::write(fixture.physical_path(&scope), b"scope").unwrap();
        assert_eq!(fixture.check(), Ok(()));
        assert!(verify_scope_bytes(&fixture.protected, &scope, b"scope").is_ok());
        assert!(verify_scope_bytes(&fixture.protected, &scope, b"other").is_err());

        fixture.paths[2] = Some(scope.with_extension("alternate.json"));
        assert_eq!(
            fixture.check(),
            Err(IntegrityFailure::DeploymentEnrollmentInvalid)
        );
    }

    #[test]
    fn version_is_protected_when_present_without_freezing_its_existence() {
        let fixture = Fixture::new();
        fixture.receipt(&fixture.manifest, &fixture.manifest, INSTALL);
        let path = fixture.physical_path(Path::new(INSTALL).join(VERSION_PATH));
        assert_eq!(fixture.check(), Ok(()));

        fs::write(&path, br#"{"version":"1.2.3","build_number":"4"}"#).unwrap();
        assert_eq!(fixture.check(), Ok(()));
        fs::write(&path, b"malformed version bytes").unwrap();
        assert_eq!(fixture.check(), Ok(()));

        let permissions = path.metadata().unwrap().permissions();
        fs::set_permissions(
            &path,
            fs::Permissions::from_mode(permissions.mode() | 0o020),
        )
        .unwrap();
        assert_eq!(
            fixture.check(),
            Err(IntegrityFailure::DeploymentEnrollmentInvalid)
        );
        fs::set_permissions(&path, permissions).unwrap();
        fs::remove_file(&path).unwrap();
        symlink("unavailable", &path).unwrap();
        assert_eq!(
            fixture.check(),
            Err(IntegrityFailure::DeploymentEnrollmentInvalid)
        );
    }

    #[test]
    fn retained_original_reopens_the_protected_inode_after_path_replacement() {
        let fixture = Fixture::new();
        let aot = Path::new(INSTALL).join(ORIGINAL_AOT_PATH);
        let retained = readable(fixture.protected.open(&aot, Kind::File).unwrap()).unwrap();
        let path = fixture.physical_path(&aot);
        fs::rename(&path, path.with_extension("old")).unwrap();
        fs::write(path, b"replacement").unwrap();

        let mut first = reopen_linux_file(&retained).unwrap();
        let mut second = reopen_linux_file(&retained).unwrap();
        let mut prefix = [0];
        first.read_exact(&mut prefix).unwrap();
        assert_eq!(&prefix, b"a");
        let mut full = Vec::new();
        second.read_to_end(&mut full).unwrap();
        assert_eq!(&full, b"aot");
        let mut rest = Vec::new();
        first.read_to_end(&mut rest).unwrap();
        assert_eq!(&rest, b"ot");
    }
}
