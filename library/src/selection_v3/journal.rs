//! Persistent release-wide trust and separate high-water marks for each target and installation.
use super::{digest, wire};
use anyhow::{anyhow, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
    sync::{LazyLock, Mutex},
};

const MAX_BYTES: u64 = 64 << 20;
const MAX_SCOPES: usize = 256;
const MAX_TIME: u64 = 253402300799;
static POISONED: LazyLock<Mutex<BTreeMap<PathBuf, Option<State>>>> =
    LazyLock::new(Default::default);
#[cfg(test)]
thread_local! {
    static WRITE_FAULT: std::cell::Cell<Option<WriteStage>> = const { std::cell::Cell::new(None) };
    pub(super) static BEFORE_LOCK: std::cell::RefCell<Option<std::sync::mpsc::Sender<()>>> =
        const { std::cell::RefCell::new(None) };
}
#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum WriteStage {
    SyncFile,
    Replace,
    SyncDirectory,
}
#[cfg(test)]
pub(super) fn set_write_fault_for_test(stage: Option<WriteStage>) {
    WRITE_FAULT.with(|fault| fault.set(stage));
}
#[cfg(test)]
fn inject_fault(stage: WriteStage) -> Result<()> {
    if WRITE_FAULT.with(|fault| {
        if fault.get() != Some(stage) {
            return false;
        }
        fault.set(None);
        true
    }) {
        return Err(std::io::Error::other("Injected journal write fault").into());
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    Inspect,
    OnlineRecovery,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct AuthorityRecord {
    pub generation: u64,
    pub delegation_sha256: String,
    pub trust: Value,
    pub delegation: Value,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct GrantRecord {
    pub target_id: String,
    pub client_id_hash: String,
    pub epoch: u64,
    pub grant_sha256: String,
    pub statement: Value,
    pub selection: Value,
    #[serde(default)]
    pub requires_refresh: bool,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct BindingRecord {
    pub target_id: String,
    pub client_id_hash: String,
    pub installation_key_id: String,
    pub binding_revision: u64,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct State {
    version: u32,
    pub time_floor: u64,
    pub authority: Option<AuthorityRecord>,
    grants: Vec<GrantRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    bindings: Vec<BindingRecord>,
    #[serde(skip)]
    learned: bool,
}

impl Default for State {
    fn default() -> Self {
        Self {
            version: 3,
            time_floor: 0,
            authority: None,
            grants: vec![],
            bindings: vec![],
            learned: false,
        }
    }
}
fn hash(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn counter(v: u64) -> bool {
    v > 0 && v <= i64::MAX as u64
}

impl State {
    fn recover_from(&mut self, known: Option<State>) -> Result<()> {
        if let Some(known) = known {
            let time = self.time_floor.max(known.time_floor);
            match (&self.authority, &known.authority) {
                (Some(persisted), Some(attempted))
                    if persisted.generation == attempted.generation =>
                {
                    ensure!(
                        persisted.delegation_sha256 == attempted.delegation_sha256,
                        "Authority persistence fork"
                    );
                    let generation = persisted.generation;
                    for grant in known.grants {
                        if self
                            .grant(&grant.target_id, &grant.client_id_hash)
                            .is_none_or(|old| old.epoch <= grant.epoch)
                        {
                            self.accept_grant(generation, &attempted.delegation_sha256, grant)?;
                        }
                    }
                }
                (Some(persisted), Some(attempted))
                    if persisted.generation > attempted.generation =>
                {
                    ()
                }
                (_, Some(_)) => *self = known,
                (_, None) => (),
            }
            self.time_floor = time;
        }
        // The surviving records still contribute to Q's prior. Each scope
        // needs a fresh signed decision before it may use a protected source.
        for grant in &mut self.grants {
            grant.requires_refresh = true;
        }
        Ok(())
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            self.version == 3
                && self.time_floor <= MAX_TIME
                && self.grants.len() <= MAX_SCOPES
                && self.bindings.len() <= MAX_SCOPES,
            "Malformed authority journal"
        );
        let a = self
            .authority
            .as_ref()
            .context("Missing authority record")?;
        ensure!(
            counter(a.generation) && hash(&a.delegation_sha256),
            "Malformed authority head"
        );
        wire::shape("release-trust", &a.trust)?;
        wire::shape("update-delegation-envelope", &a.delegation)?;
        let mut scopes = BTreeSet::new();
        for g in &self.grants {
            ensure!(
                hash(&g.target_id)
                    && hash(&g.client_id_hash)
                    && hash(&g.grant_sha256)
                    && counter(g.epoch)
                    && scopes.insert((&g.target_id, &g.client_id_hash)),
                "Malformed grant record"
            );
            wire::shape("online-selection-envelope", &g.selection)?;
            if !g.statement.is_null() {
                wire::shape("patch-artifact-envelope", &g.statement)?;
            }
        }
        scopes.clear();
        for b in &self.bindings {
            ensure!(
                hash(&b.target_id)
                    && hash(&b.client_id_hash)
                    && b.installation_key_id
                        .strip_prefix("p256-sha256:")
                        .is_some_and(hash)
                    && counter(b.binding_revision)
                    && scopes.insert((&b.target_id, &b.client_id_hash)),
                "Malformed binding confirmation"
            );
        }
        Ok(())
    }
    pub fn retain_verified_grants(&mut self, verify: impl Fn(&GrantRecord) -> bool) {
        self.grants.retain(verify);
    }
    pub fn forget_unverifiable_head(&mut self) {
        self.authority = None;
        self.grants.clear();
        self.bindings.clear();
    }

    pub fn advance_time(&mut self, wall: u64) -> Result<u64> {
        ensure!(wall <= MAX_TIME, "Clock outside protocol range");
        self.time_floor = self.time_floor.max(wall);
        Ok(self.time_floor)
    }
    pub fn learn_authority(&mut self, a: AuthorityRecord) -> Result<()> {
        ensure!(
            counter(a.generation) && hash(&a.delegation_sha256),
            "Malformed authority head"
        );
        if let Some(old) = &self.authority {
            ensure!(a.generation >= old.generation, "authority_rollback");
            if a.generation == old.generation {
                ensure!(
                    a.delegation_sha256 == old.delegation_sha256,
                    "authority_conflict"
                );
                self.learned = true;
                return Ok(());
            }
        }
        self.authority = Some(a);
        self.grants.clear();
        self.learned = true;
        Ok(())
    }
    pub fn grant(&self, tid: &str, client: &str) -> Option<&GrantRecord> {
        self.grants
            .iter()
            .find(|g| g.target_id == tid && g.client_id_hash == client)
    }
    pub fn binding(&self, tid: &str, client: &str) -> Option<&BindingRecord> {
        self.bindings
            .iter()
            .find(|b| b.target_id == tid && b.client_id_hash == client)
    }
    pub fn confirm_binding(&mut self, binding: BindingRecord) -> Result<()> {
        if let Some(old) = self.bindings.iter_mut().find(|b| {
            b.target_id == binding.target_id && b.client_id_hash == binding.client_id_hash
        }) {
            ensure!(
                binding.binding_revision > old.binding_revision || &binding == old,
                "Binding revision conflict"
            );
            *old = binding;
        } else {
            ensure!(
                self.bindings.len() < MAX_SCOPES,
                "Too many installation bindings"
            );
            self.bindings.push(binding);
        }
        Ok(())
    }
    pub fn accept_grant(
        &mut self,
        generation: u64,
        delegation: &str,
        g: GrantRecord,
    ) -> Result<()> {
        let a = self.authority.as_ref().context("Missing authority head")?;
        ensure!(
            a.generation == generation && a.delegation_sha256 == delegation,
            "authority_conflict"
        );
        ensure!(
            counter(g.epoch)
                && hash(&g.target_id)
                && hash(&g.client_id_hash)
                && hash(&g.grant_sha256),
            "Malformed grant record"
        );
        if let Some(old) = self
            .grants
            .iter_mut()
            .find(|old| old.target_id == g.target_id && old.client_id_hash == g.client_id_hash)
        {
            ensure!(
                g.epoch > old.epoch || (old.epoch == g.epoch && old.grant_sha256 == g.grant_sha256),
                "selection_conflict"
            );
            *old = g;
        } else {
            ensure!(self.grants.len() < MAX_SCOPES, "Too many authority scopes");
            self.grants.push(g);
        }
        Ok(())
    }
}

pub(super) struct Journal {
    directory: PathBuf,
    data: PathBuf,
    lock: PathBuf,
}

/// The caller holds the journal lock for this entire observation. Re-read
/// time after local waits or I/O before a protected action uses its result.
pub(super) struct Observation<'a> {
    journal: &'a Journal,
    state: &'a mut State,
    sample: &'a dyn Fn() -> u64,
}

impl Observation<'_> {
    pub fn floor(&self) -> u64 {
        self.state.time_floor
    }

    pub fn state(&self) -> &State {
        self.state
    }

    fn persist_sample(&mut self) -> Result<bool> {
        let floor = self.floor();
        if self.state.advance_time((self.sample)())? == floor {
            return Ok(false);
        }
        self.journal.persist(self.state)?;
        Ok(true)
    }

    pub fn fresh(&mut self) -> Result<u64> {
        // Sample again after flush/replace. A series of very slow writes
        // must fail closed instead of indefinitely holding the journal lock.
        for _ in 0..3 {
            if !self.persist_sample()? {
                return Ok(self.floor());
            }
        }
        self.persist_sample()?;
        anyhow::bail!("Clock advanced during authority persistence");
    }
}

impl Journal {
    pub fn open(storage: &Path, scope: &Value) -> Result<Self> {
        let map = scope.as_object().context("Invalid journal scope")?;
        ensure!(
            map.len() == 3
                && map.get("app_id").and_then(Value::as_str).is_some()
                && map.get("release_version").and_then(Value::as_str).is_some()
                && map
                    .get("compiled_root_sha256")
                    .and_then(Value::as_str)
                    .is_some_and(hash),
            "Invalid journal scope"
        );
        let name = digest(&wire::encode(scope)?);
        let directory = storage.join("authority-v3");
        Ok(Self {
            data: directory.join(format!("{name}.json")),
            lock: directory.join(format!("{name}.lock")),
            directory,
        })
    }

    /// The closure may verify bounded signed records. It must not call the host
    /// provider, fetch content or perform any network request while the lock is held.
    pub fn transact<T>(&self, mode: Mode, f: impl FnOnce(&mut State) -> Result<T>) -> Result<T> {
        self.finish_transaction(mode, f, |_, result| Ok(result))
    }

    fn finish_transaction<T, R>(
        &self,
        mode: Mode,
        f: impl FnOnce(&mut State) -> Result<T>,
        committed: impl FnOnce(&mut State, T) -> Result<R>,
    ) -> Result<R> {
        let mark = || {
            POISONED
                .lock()
                .expect("authority gate poisoned")
                .entry(self.data.clone())
                .or_default();
        };
        let lock = self.lock_file().inspect_err(|_| mark())?;
        let pending = POISONED
            .lock()
            .expect("authority gate poisoned")
            .get(&self.data)
            .cloned();
        let was_poisoned = pending.is_some();
        ensure!(
            !was_poisoned || mode == Mode::OnlineRecovery,
            "Authority persistence requires verified recovery"
        );
        let loaded = self.read().inspect_err(|_| mark())?;
        let reset = loaded.is_none();
        if reset {
            mark();
            ensure!(
                mode == Mode::OnlineRecovery,
                "Missing or invalid authority journal"
            );
        }
        let mut state = loaded.unwrap_or_default();
        if let Some(pending) = pending {
            state.recover_from(pending)?;
        }
        let before = state.clone();
        let result = f(&mut state)?;
        let learned = std::mem::take(&mut state.learned);
        ensure!(
            !(reset || was_poisoned) || learned,
            "Online authority verification required"
        );
        state.validate()?;
        ensure!(
            state.time_floor >= before.time_floor,
            "Authority clock rollback"
        );
        if reset || was_poisoned || state != before {
            self.persist(&state)?;
        }
        if mode == Mode::OnlineRecovery && learned {
            POISONED
                .lock()
                .expect("authority gate poisoned")
                .remove(&self.data);
        }
        let result = committed(&mut state, result);
        drop(lock);
        result
    }

    /// Keep the authority locked through a short local commitment after
    /// persisting time. This closure cannot run host callbacks or network I/O.
    pub fn after_time_commit<T>(
        &self,
        sample: impl Fn() -> u64,
        f: impl FnOnce(&mut Observation<'_>) -> Result<T>,
    ) -> Result<T> {
        self.finish_transaction(
            Mode::Inspect,
            |state| state.advance_time(sample()),
            |state, _| {
                f(&mut Observation {
                    journal: self,
                    state,
                    sample: &sample,
                })
            },
        )
    }

    /// Persist the clock observation even when a signature, lease or access
    /// check refuses. The operation can only modify the journal on success.
    pub fn inspect_at<T>(
        &self,
        sample: impl FnOnce() -> u64,
        f: impl FnOnce(&mut State, u64) -> Result<T>,
    ) -> Result<T> {
        self.transact(Mode::Inspect, |state| {
            let effective = state.advance_time(sample())?;
            let mut candidate = state.clone();
            let output = f(&mut candidate, effective);
            if output.is_ok() {
                *state = candidate;
            }
            Ok(output)
        })?
    }

    fn persist(&self, state: &State) -> Result<()> {
        self.write(state).inspect_err(|_| {
            POISONED
                .lock()
                .expect("authority gate poisoned")
                .insert(self.data.clone(), Some(state.clone()));
        })
    }

    fn lock_file(&self) -> Result<File> {
        let parent = self.directory.parent().context("Authority journal path")?;
        fs::create_dir_all(parent)?;
        match fs::create_dir(&self.directory) {
            Ok(()) => sync_directory(parent)?,
            Err(e) if e.kind() == ErrorKind::AlreadyExists => (),
            Err(e) => return Err(e.into()),
        }
        let lock = open_private(&self.lock, false)?;
        #[cfg(test)]
        if let Some(reached) = BEFORE_LOCK.with(|hook| hook.borrow_mut().take()) {
            reached.send(()).expect("Authority lock test receiver");
        }
        #[cfg(target_os = "android")]
        lock_android(&lock)?;
        #[cfg(not(target_os = "android"))]
        lock.lock()?;
        Ok(lock)
    }

    #[cfg(test)]
    pub fn lock_for_test(&self) -> Result<File> {
        self.lock_file()
    }
    #[cfg(test)]
    pub(super) const MAX_JOURNAL_BYTES: u64 = MAX_BYTES;
    #[cfg(test)]
    pub(super) fn data_path(&self) -> &Path {
        &self.data
    }
    #[cfg(test)]
    pub(super) fn directory_path(&self) -> &Path {
        &self.directory
    }
    #[cfg(test)]
    pub(super) fn read_for_test(&self) -> Result<Option<State>> {
        self.read()
    }
    fn read(&self) -> Result<Option<State>> {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let file = match opts.open(&self.data) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let metadata = file.metadata()?;
        if metadata.is_file() && metadata.len() > MAX_BYTES {
            return Ok(None);
        }
        let mut bytes = Vec::new();
        file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_BYTES {
            return Ok(None);
        }
        let value = match wire::parse(&bytes, MAX_BYTES as usize, false) {
            Ok(v) => v,
            Err(_) => return Ok(None),
        };
        let state: State = match serde_json::from_value(value) {
            Ok(s) => s,
            Err(_) => return Ok(None),
        };
        Ok(state.validate().is_ok().then_some(state))
    }
    fn write(&self, state: &State) -> Result<()> {
        let temp = self
            .directory
            .join(format!(".{}.tmp", uuid::Uuid::new_v4()));
        let file = open_private(&temp, true)?;
        let result = (|| {
            let mut writer = LimitedWriter {
                file,
                remaining: MAX_BYTES,
            };
            serde_json::to_writer(&mut writer, state)
                .map_err(|_| anyhow!("Could not serialize bounded authority journal"))?;
            #[cfg(test)]
            inject_fault(WriteStage::SyncFile)?;
            writer.file.sync_all()?;
            drop(writer);
            #[cfg(test)]
            inject_fault(WriteStage::Replace)?;
            replace(&temp, &self.data)?;
            #[cfg(test)]
            inject_fault(WriteStage::SyncDirectory)?;
            sync_directory(&self.directory)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp);
        }
        result
    }
}
struct LimitedWriter {
    file: File,
    remaining: u64,
}
impl Write for LimitedWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.len() as u64 > self.remaining {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                "Authority journal size limit",
            ));
        }
        let n = self.file.write(buf)?;
        self.remaining -= n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

// Android's std File::lock returns Unsupported. The kernel releases flock
// when the last descriptor for this open file description closes.
#[cfg(any(target_os = "android", all(test, unix)))]
fn lock_android(file: &File) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;

    loop {
        // SAFETY: The borrowed file keeps the descriptor valid for the call.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } == 0 {
            return Ok(());
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

fn open_private(path: &Path, unique: bool) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    if unique {
        opts.create_new(true);
    } else {
        opts.create(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    Ok(opts.open(path)?)
}

#[cfg(unix)]
pub(super) fn sync_directory(path: &Path) -> Result<()> {
    Ok(File::open(path)?.sync_all()?)
}
#[cfg(windows)]
pub(super) fn sync_directory(_: &Path) -> Result<()> {
    Ok(())
}
#[cfg(unix)]
pub(super) fn replace(src: &Path, dst: &Path) -> Result<()> {
    Ok(fs::rename(src, dst)?)
}
#[cfg(windows)]
pub(super) fn replace(src: &Path, dst: &Path) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };
    let wide = |path: &Path| {
        path.as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect::<Vec<_>>()
    };
    let src = wide(src);
    let dst = wide(dst);
    if unsafe {
        MoveFileExW(
            src.as_ptr(),
            dst.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[cfg(unix)]
    #[test]
    fn android_lock_excludes_other_open_files_until_drop() {
        use std::os::fd::AsRawFd;

        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("journal.lock");
        let owner = open_private(&path, false).unwrap();
        let contender = open_private(&path, false).unwrap();
        let try_lock = || {
            // SAFETY: The contender remains open throughout both calls.
            unsafe { libc::flock(contender.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) }
        };
        lock_android(&owner).unwrap();
        assert_eq!(try_lock(), -1);
        assert_eq!(
            std::io::Error::last_os_error().kind(),
            ErrorKind::WouldBlock
        );
        drop(owner);
        assert_eq!(try_lock(), 0);
    }

    fn fixture(name: &str) -> Value {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("testdata/selection-v3")
            .join(name);
        serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
    }
    fn scope() -> Value {
        json!({"app_id":"app","release_version":"1","compiled_root_sha256":"f".repeat(64)})
    }
    fn authority(generation: u64) -> AuthorityRecord {
        AuthorityRecord {
            generation,
            delegation_sha256: digest(&generation.to_be_bytes()),
            trust: fixture("trust/current-generation-1.json"),
            delegation: fixture("certificates/generation-1.json"),
        }
    }
    fn grant(client: &str, epoch: u64) -> GrantRecord {
        GrantRecord {
            target_id: "a".repeat(64),
            client_id_hash: digest(client.as_bytes()),
            epoch,
            grant_sha256: digest(&epoch.to_be_bytes()),
            statement: Value::Null,
            selection: fixture("certificates/selection-base.json"),
            requires_refresh: false,
        }
    }

    #[test]
    fn scopes_survive_restart_and_generation_retirement() {
        let tmp = tempfile::tempdir().unwrap();
        let open = || Journal::open(tmp.path(), &scope()).unwrap();
        let journal = open();
        assert!(journal.transact(Mode::Inspect, |_| Ok(())).is_err());
        let a = authority(1);
        journal
            .transact(Mode::OnlineRecovery, |s| {
                s.learn_authority(a.clone())?;
                s.advance_time(100)?;
                s.accept_grant(1, &a.delegation_sha256, grant("A", i64::MAX as u64))?;
                s.accept_grant(1, &a.delegation_sha256, grant("B", 3))
            })
            .unwrap();
        let reopened = open();
        assert!(reopened
            .transact(Mode::Inspect, |s| s.accept_grant(
                1,
                &a.delegation_sha256,
                grant("A", 4)
            ))
            .is_err());
        reopened
            .transact(Mode::Inspect, |s| {
                assert_eq!(
                    s.grant(&"a".repeat(64), &digest(b"A")).unwrap().epoch,
                    i64::MAX as u64
                );
                assert_eq!(s.grant(&"a".repeat(64), &digest(b"B")).unwrap().epoch, 3);
                assert_eq!(s.advance_time(12)?, 100);
                s.learn_authority(authority(3))
            })
            .unwrap();
        open()
            .transact(Mode::Inspect, |s| {
                assert_eq!(s.time_floor, 100);
                assert!(s.grants.is_empty());
                assert!(s.learn_authority(a).is_err());
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn failed_write_blocks_use_until_successful_verified_recovery() {
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open(tmp.path(), &scope()).unwrap();
        j.transact(Mode::OnlineRecovery, |s| s.learn_authority(authority(1)))
            .unwrap();
        let first = fs::read(&j.data).unwrap();
        // An unreadable destination must never be treated as empty state.
        fs::rename(&j.data, tmp.path().join("saved")).unwrap();
        fs::create_dir(&j.data).unwrap();
        assert!(j
            .transact(Mode::OnlineRecovery, |s| s.learn_authority(authority(2)))
            .is_err());
        fs::remove_dir(&j.data).unwrap();
        fs::rename(tmp.path().join("saved"), &j.data).unwrap();
        assert!(j.transact(Mode::Inspect, |_| Ok(())).is_err());
        assert!(j.transact(Mode::OnlineRecovery, |_| Ok(())).is_err());
        assert_eq!(fs::read(&j.data).unwrap(), first);
        j.transact(Mode::OnlineRecovery, |s| s.learn_authority(authority(2)))
            .unwrap();
        j.transact(Mode::Inspect, |s| {
            assert_eq!(s.authority.as_ref().unwrap().generation, 2);
            Ok(())
        })
        .unwrap();
        fs::write(&j.data, b"{truncated").unwrap();
        assert!(j.transact(Mode::Inspect, |_| Ok(())).is_err());
        j.transact(Mode::OnlineRecovery, |s| s.learn_authority(authority(3)))
            .unwrap();
    }

    #[test]
    fn authority_commit_faults_never_resume_older_protected_use() {
        let tmp = tempfile::tempdir().unwrap();
        for (index, stage) in [
            WriteStage::SyncFile,
            WriteStage::Replace,
            WriteStage::SyncDirectory,
        ]
        .into_iter()
        .enumerate()
        {
            let j = Journal::open(&tmp.path().join(index.to_string()), &scope()).unwrap();
            let first = authority(1);
            j.transact(Mode::OnlineRecovery, |s| {
                s.learn_authority(first.clone())?;
                s.accept_grant(1, &first.delegation_sha256, grant("A", 1))
            })
            .unwrap();
            WRITE_FAULT.with(|fault| fault.set(Some(stage)));
            assert!(j
                .transact(Mode::OnlineRecovery, |s| s.learn_authority(authority(3)))
                .is_err());
            let raw = j.read().unwrap().unwrap();
            let replaced = stage == WriteStage::SyncDirectory;
            assert_eq!(
                raw.authority.unwrap().generation,
                if replaced { 3 } else { 1 }
            );
            assert_eq!(raw.grants.is_empty(), replaced);
            assert!(j
                .after_time_commit::<()>(|| 20, |_| panic!("Poisoned state issued authorization"))
                .is_err());
            assert!(j
                .transact(Mode::OnlineRecovery, |s| s.learn_authority(authority(1)))
                .is_err());
            j.transact(Mode::OnlineRecovery, |s| s.learn_authority(authority(3)))
                .unwrap();
            j.after_time_commit(
                || 20,
                |observation| {
                    let time = observation.fresh()?;
                    let s = observation.state();
                    assert_eq!(s.authority.as_ref().unwrap().generation, 3);
                    assert_eq!(time, 20);
                    assert!(s.grants.is_empty());
                    Ok(())
                },
            )
            .unwrap();
        }
    }

    #[test]
    fn failed_grant_write_keeps_each_prior_and_requires_a_fresh_decision() {
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open(tmp.path(), &scope()).unwrap();
        let initial = authority(1);
        let digest = &initial.delegation_sha256;
        j.transact(Mode::OnlineRecovery, |s| {
            s.learn_authority(initial.clone())?;
            s.accept_grant(1, digest, grant("A", 2))?;
            s.accept_grant(1, digest, grant("B", 1))
        })
        .unwrap();
        WRITE_FAULT.with(|fault| fault.set(Some(WriteStage::Replace)));
        assert!(j
            .transact(Mode::Inspect, |s| s.accept_grant(1, digest, grant("A", 3)))
            .is_err());
        j.transact(Mode::OnlineRecovery, |s| s.learn_authority(initial.clone()))
            .unwrap();
        j.transact(Mode::Inspect, |s| {
            assert_eq!(s.grants.iter().map(|g| g.epoch).collect::<Vec<_>>(), [3, 1]);
            assert!(s.grants.iter().all(|g| g.requires_refresh));
            assert!(s.accept_grant(1, digest, grant("A", 2)).is_err());
            s.accept_grant(1, digest, grant("A", 3))?;
            assert!(!s.grants[0].requires_refresh);
            assert!(s.grants[1].requires_refresh);
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn cross_process_scope_writer() {
        let Some(dir) = std::env::var_os("SHOREBIRD_V3_JOURNAL_TEST_DIR") else {
            return;
        };
        let epoch: u64 = std::env::var("SHOREBIRD_V3_JOURNAL_TEST_EPOCH")
            .unwrap()
            .parse()
            .unwrap();
        let j = Journal::open(Path::new(&dir), &scope()).unwrap();
        let a = authority(1);
        // The other process may have already accepted the larger epoch.
        let result = j.transact(Mode::Inspect, |s| {
            s.accept_grant(1, &a.delegation_sha256, grant("A", epoch))
        });
        if let Err(error) = result {
            assert_eq!(error.to_string(), "selection_conflict");
        }
    }

    #[test]
    fn concurrent_processes_never_lower_a_previously_durable_epoch() {
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open(tmp.path(), &scope()).unwrap();
        j.transact(Mode::OnlineRecovery, |s| s.learn_authority(authority(1)))
            .unwrap();
        let mut children = Vec::new();
        for epoch in [7, 3, 9, 1] {
            children.push(
                std::process::Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "selection_v3::journal::tests::cross_process_scope_writer",
                        "--test-threads=1",
                    ])
                    .env("SHOREBIRD_V3_JOURNAL_TEST_DIR", tmp.path())
                    .env("SHOREBIRD_V3_JOURNAL_TEST_EPOCH", epoch.to_string())
                    .spawn()
                    .unwrap(),
            );
        }
        for mut child in children {
            assert!(child.wait().unwrap().success());
        }
        j.transact(Mode::Inspect, |s| {
            assert_eq!(s.grant(&"a".repeat(64), &digest(b"A")).unwrap().epoch, 9);
            Ok(())
        })
        .unwrap();
    }
}
