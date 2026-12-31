use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::atomic::AtomicU64;

use anyhow::{Context, Result};
use serde::{Serialize, de::DeserializeOwned};
use shelllist_daemon_core::{XdgRoot, resolve_xdg_root};

use super::CacheRead;
use crate::generated::{CACHE_MAX_BYTES, HISTORY_MAX_BYTES, HISTORY_ROTATIONS};

const CACHE_DIR_NAME: &str = "nm-daemon";
const LOCK_FILE_NAME: &str = ".storage.lock";

#[cfg(test)]
static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
pub(super) struct Repository {
    root: PathBuf,
}

impl Repository {
    pub(super) fn runtime() -> Self {
        Self { root: cache_dir() }
    }

    pub(super) fn state() -> Self {
        Self { root: state_dir() }
    }

    pub(super) fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    pub(super) fn read_json<T>(&self, name: &str) -> Result<CacheRead<T>>
    where
        T: DeserializeOwned,
    {
        read_json_path(&self.path(name))
    }

    pub(super) fn write_json<T>(&self, name: &str, value: &T) -> Result<()>
    where
        T: Serialize + ?Sized,
    {
        self.write_transaction(|repository| repository.write_json(name, value))
    }

    pub(super) fn write_transaction<T>(
        &self,
        operation: impl FnOnce(&LockedRepository<'_>) -> Result<T>,
    ) -> Result<T> {
        create_private_dir_all(&self.root)?;
        let lock = open_lock_file(&self.root.join(LOCK_FILE_NAME))?;
        lock_exclusive(&lock)?;
        operation(&LockedRepository { repository: self })
    }
}

pub(super) struct LockedRepository<'a> {
    repository: &'a Repository,
}

impl LockedRepository<'_> {
    pub(super) fn read_json<T>(&self, name: &str) -> Result<CacheRead<T>>
    where
        T: DeserializeOwned,
    {
        read_json_path(&self.repository.path(name))
    }

    pub(super) fn write_json<T>(&self, name: &str, value: &T) -> Result<()>
    where
        T: Serialize + ?Sized,
    {
        write_json_atomic(&self.repository.path(name), value)
    }

    pub(super) fn remove_if_exists(&self, name: &str) -> Result<()> {
        remove_file_if_exists(&self.repository.path(name))
    }

    pub(super) fn append_history<T>(&self, name: &str, value: &T) -> Result<()>
    where
        T: Serialize + ?Sized,
    {
        append_json_line_with_rotation(
            &self.repository.path(name),
            value,
            HISTORY_MAX_BYTES,
            HISTORY_ROTATIONS,
        )
    }
}

fn read_json_path<T>(path: &Path) -> Result<CacheRead<T>>
where
    T: DeserializeOwned,
{
    let Some(bytes) = shelllist_daemon_core::read_bytes_bounded(path, CACHE_MAX_BYTES)
        .with_context(|| format!("read {}", path.display()))?
    else {
        return Ok(CacheRead::Missing);
    };
    let text =
        String::from_utf8(bytes).with_context(|| format!("read UTF-8 cache {}", path.display()))?;
    match serde_json::from_str(&text) {
        Ok(value) => Ok(CacheRead::Available(value)),
        Err(error) => Ok(CacheRead::Corrupt {
            message: format!("parse {}: {error}", path.display()),
        }),
    }
}

fn write_json_atomic<T>(path: &Path, value: &T) -> Result<()>
where
    T: Serialize + ?Sized,
{
    let parent = path.parent().context("cache path has no parent")?;
    create_private_dir_all(parent)?;
    reject_symlink_file(path, "cache file")?;
    let text = serde_json::to_string_pretty(value).context("serialize cache JSON")?;
    let contents = format!("{text}\n");
    // Status observations repeat the same records; an identical rewrite would
    // only cost a sync and a rename.
    if shelllist_daemon_core::read_bytes_bounded(path, CACHE_MAX_BYTES)
        .ok()
        .flatten()
        .is_some_and(|existing| existing == contents.as_bytes())
    {
        return Ok(());
    }
    shelllist_daemon_core::write_bytes_atomic(
        path,
        contents.as_bytes(),
        shelllist_daemon_core::AtomicFilePolicy::PRIVATE,
    )
    .with_context(|| format!("write {}", path.display()))
}

fn append_json_line_with_rotation<T>(
    path: &Path,
    value: &T,
    max_bytes: u64,
    rotations: usize,
) -> Result<()>
where
    T: Serialize + ?Sized,
{
    let parent = path.parent().context("state path has no parent")?;
    create_private_dir_all(parent)?;
    reject_symlink_file(path, "history file")?;
    let mut line = serde_json::to_vec(value).context("serialize JSONL record")?;
    line.push(b'\n');
    let current_bytes = file_len_or_zero(path)?;
    if current_bytes > 0 && current_bytes.saturating_add(line.len() as u64) > max_bytes {
        rotate_files(path, rotations)?;
    }
    append_private_file(path, &line)
}

fn file_len_or_zero(path: &Path) -> Result<u64> {
    match fs::metadata(path) {
        Ok(metadata) => Ok(metadata.len()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(0),
        Err(error) => Err(error).with_context(|| format!("stat {}", path.display())),
    }
}

fn append_private_file(path: &Path, contents: &[u8]) -> Result<()> {
    let mut options = private_open_options();
    options.create(true).append(true);
    write_private_contents(path, contents, options, File::sync_data)
}

fn rotate_files(path: &Path, rotations: usize) -> Result<()> {
    if rotations == 0 {
        return remove_file_if_exists(path);
    }
    remove_file_if_exists(&rotated_path(path, rotations))?;
    for index in (1..rotations).rev() {
        rename_if_exists(&rotated_path(path, index), &rotated_path(path, index + 1))?;
    }
    rename_if_exists(path, &rotated_path(path, 1))?;
    sync_parent(path.parent().context("history path has no parent")?)
}

fn rotated_path(path: &Path, index: usize) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(format!(".{index}"));
    PathBuf::from(name)
}

fn rename_if_exists(from: &Path, to: &Path) -> Result<()> {
    match fs::rename(from, to) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => {
            Err(error).with_context(|| format!("rename {} to {}", from.display(), to.display()))
        }
    }
}

fn open_lock_file(path: &Path) -> Result<File> {
    reject_symlink_file(path, "storage lock")?;
    let mut options = private_open_options();
    options.read(true).write(true).create(true);
    let file = options
        .open(path)
        .with_context(|| format!("open storage lock {}", path.display()))?;
    set_private_file_permissions(path)?;
    Ok(file)
}

#[cfg(unix)]
fn lock_exclusive(file: &File) -> Result<()> {
    rustix::fs::flock(file, rustix::fs::FlockOperation::LockExclusive)
        .context("lock cache repository")
}

#[cfg(not(unix))]
fn lock_exclusive(_: &File) -> Result<()> {
    Ok(())
}

fn private_open_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

fn write_private_contents(
    path: &Path,
    contents: &[u8],
    options: OpenOptions,
    sync: fn(&File) -> io::Result<()>,
) -> Result<()> {
    let mut file = options
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    file.write_all(contents)
        .with_context(|| format!("write {}", path.display()))?;
    sync(&file).with_context(|| format!("sync {}", path.display()))?;
    set_private_file_permissions(path)
}

fn sync_parent(parent: &Path) -> Result<()> {
    File::open(parent)
        .with_context(|| format!("open directory {}", parent.display()))?
        .sync_all()
        .with_context(|| format!("sync directory {}", parent.display()))
}

pub(crate) fn create_private_dir_all(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        create_private_dir_all_unix(path)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(path).with_context(|| format!("create {}", path.display()))
    }
}

#[cfg(unix)]
fn create_private_dir_all_unix(path: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    if let Some(metadata) = private_dir_metadata(path)? {
        return secure_existing_private_dir(path, &metadata);
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder
        .create(path)
        .with_context(|| format!("create {}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("chmod 0700 {}", path.display()))
}

#[cfg(unix)]
fn private_dir_metadata(path: &Path) -> Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("lstat {}", path.display())),
    }
}

#[cfg(unix)]
fn secure_existing_private_dir(path: &Path, metadata: &fs::Metadata) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    if metadata.file_type().is_symlink() {
        anyhow::bail!(
            "refusing to use symlinked cache directory {}",
            path.display()
        );
    }
    if !metadata.is_dir() {
        anyhow::bail!("{} exists but is not a directory", path.display());
    }
    let current_uid = current_euid();
    if metadata.uid() != current_uid {
        anyhow::bail!(
            "refusing to use {} owned by uid {}; expected {current_uid}",
            path.display(),
            metadata.uid()
        );
    }
    if metadata.mode() & 0o077 == 0 {
        return Ok(());
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("chmod 0700 {}", path.display()))
}

#[cfg(unix)]
fn current_euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

pub(crate) fn reject_symlink_file(path: &Path, file_kind: &str) -> Result<()> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).with_context(|| format!("lstat {}", path.display())),
    };
    if metadata.file_type().is_symlink() {
        anyhow::bail!("refusing to use symlinked {file_kind} {}", path.display());
    }
    Ok(())
}

fn remove_file_if_exists(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("remove {}", path.display())),
    }
}

#[cfg(unix)]
fn set_private_file_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("chmod 0600 {}", path.display()))
}

#[cfg(not(unix))]
fn set_private_file_permissions(_: &Path) -> Result<()> {
    Ok(())
}

pub(crate) fn log_path() -> PathBuf {
    cache_dir().join("nm-daemon.log")
}

pub(crate) fn log_database_path() -> PathBuf {
    state_dir().join("logs-turso-v1.db")
}

fn cache_dir() -> PathBuf {
    match std::env::var_os("XDG_RUNTIME_DIR") {
        Some(runtime_dir) => PathBuf::from(runtime_dir).join(CACHE_DIR_NAME),
        None => std::env::temp_dir().join(format!("{CACHE_DIR_NAME}-{}", current_user_id())),
    }
}

fn state_dir() -> PathBuf {
    resolve_xdg_root(XdgRoot::State).map_or_else(cache_dir, |root| root.join(CACHE_DIR_NAME))
}

fn current_user_id() -> u32 {
    #[cfg(unix)]
    {
        current_euid()
    }
    #[cfg(not(unix))]
    {
        0
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use super::Repository;
    use crate::cache::CacheRead;

    #[test]
    fn identical_records_are_not_rewritten() {
        use std::os::unix::fs::MetadataExt;
        let directory = TestDirectory::new("identical-writes");
        let repository = Repository {
            root: directory.path.clone(),
        };
        let inode = || fs::metadata(repository.path("value.json")).unwrap().ino();
        repository
            .write_json("value.json", &serde_json::json!({"ok": true}))
            .unwrap();
        let written = inode();
        repository
            .write_json("value.json", &serde_json::json!({"ok": true}))
            .unwrap();
        assert_eq!(inode(), written);
        repository
            .write_json("value.json", &serde_json::json!({"ok": false}))
            .unwrap();
        assert_ne!(inode(), written);
        assert!(matches!(
            repository.read_json::<serde_json::Value>("value.json").unwrap(),
            CacheRead::Available(value) if value["ok"] == false
        ));
    }

    #[test]
    fn reads_distinguish_cache_states_and_reject_symlinks() {
        let directory = TestDirectory::new("read-states");
        let repository = Repository {
            root: directory.path.clone(),
        };
        assert!(matches!(
            repository
                .read_json::<serde_json::Value>("value.json")
                .unwrap(),
            CacheRead::Missing
        ));
        fs::create_dir_all(&directory.path).unwrap();
        fs::write(repository.path("value.json"), "not json").unwrap();
        assert!(matches!(
            repository
                .read_json::<serde_json::Value>("value.json")
                .unwrap(),
            CacheRead::Corrupt { .. }
        ));
        fs::write(repository.path("value.json"), "{\"ok\":true}").unwrap();
        assert!(matches!(
            repository
                .read_json::<serde_json::Value>("value.json")
                .unwrap(),
            CacheRead::Available(_)
        ));
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(repository.path("value.json"), repository.path("link.json"))
                .unwrap();
            assert!(
                repository
                    .read_json::<serde_json::Value>("link.json")
                    .is_err()
            );
        }
    }

    #[test]
    fn transactions_serialize_read_modify_write_across_threads() {
        let directory = TestDirectory::new("concurrent-writers");
        let repository = Repository {
            root: directory.path.clone(),
        };
        repository.write_json("counter.json", &0_u64).unwrap();

        let readers = (0..4)
            .map(|_| {
                let repository = repository.clone();
                std::thread::spawn(move || {
                    for _ in 0..100 {
                        assert!(matches!(
                            repository.read_json::<u64>("counter.json").unwrap(),
                            CacheRead::Available(_)
                        ));
                    }
                })
            })
            .collect::<Vec<_>>();

        let writers = (0..8)
            .map(|_| {
                let repository = repository.clone();
                std::thread::spawn(move || {
                    for _ in 0..25 {
                        repository
                            .write_transaction(|locked| {
                                let CacheRead::Available(counter) =
                                    locked.read_json::<u64>("counter.json")?
                                else {
                                    panic!("counter cache unavailable");
                                };
                                locked.write_json("counter.json", &(counter + 1))
                            })
                            .unwrap();
                    }
                })
            })
            .collect::<Vec<_>>();
        for writer in writers {
            writer.join().unwrap();
        }
        for reader in readers {
            reader.join().unwrap();
        }

        let CacheRead::Available(counter) = repository.read_json::<u64>("counter.json").unwrap()
        else {
            panic!("counter cache unavailable");
        };
        assert_eq!(counter, 200_u64);
    }

    struct TestDirectory {
        path: PathBuf,
    }

    impl TestDirectory {
        fn new(label: &str) -> Self {
            Self {
                path: std::env::temp_dir().join(format!(
                    "nm-daemon-{label}-{}-{}",
                    std::process::id(),
                    super::TEMP_FILE_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                )),
            }
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}
