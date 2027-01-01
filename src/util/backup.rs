use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::config::{state_path, State};
use crate::error::BackupError;
use zeroize::Zeroize;

pub fn load() -> Result<State, BackupError> {
    load_from(&state_path())
}

pub fn load_from(path: &Path) -> Result<State, BackupError> {
    let mut text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(State::default()),
        Err(err) => return Err(BackupError::ReadFailed(err)),
    };
    let parsed = State::from_json(&text);
    text.zeroize();
    match parsed {
        Ok(state) => Ok(state),
        Err(err) => {
            tracing::debug!("{err:?}");
            let bak = path.with_extension("json.bak");
            let _ = fs::rename(path, &bak);
            eprintln!("[!] saved state was corrupt, moved to {}", bak.display());
            Ok(State::default())
        }
    }
}

pub fn save(state: &State) -> Result<(), BackupError> {
    save_to(&state_path(), state)
}

pub fn save_to(path: &Path, state: &State) -> Result<(), BackupError> {
    let _lock = lock_store(path)?;
    save_to_unlocked(path, state)
}

fn save_to_unlocked(path: &Path, state: &State) -> Result<(), BackupError> {
    let mut json = state
        .to_json()
        .map_err(|err| BackupError::Corrupt(err.to_string()))?;
    let outcome = save_json(path, &json);
    json.zeroize();
    outcome
}

#[cfg(target_os = "linux")]
fn lock_store(path: &Path) -> Result<Option<File>, BackupError> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(dir) = path.parent() {
        ensure_dir(dir).map_err(BackupError::WriteFailed)?;
    }
    let lock_path = path.with_extension("json.lock");
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&lock_path)
        .map_err(BackupError::WriteFailed)?;
    chown_if_sudo(&lock_path);
    let locked = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
    if locked != 0 {
        return Err(BackupError::WriteFailed(io::Error::last_os_error()));
    }
    Ok(Some(file))
}

#[cfg(not(target_os = "linux"))]
fn lock_store(_path: &Path) -> Result<Option<File>, BackupError> {
    Ok(None)
}

fn chown_if_sudo(path: &Path) {
    let Some(user) = crate::config::sudo_user() else {
        return;
    };
    if !path.starts_with(&user.home) {
        return;
    }
    let _ = nix::unistd::chown(
        path,
        Some(nix::unistd::Uid::from_raw(user.uid)),
        Some(nix::unistd::Gid::from_raw(user.gid)),
    );
}

fn ensure_dir(dir: &Path) -> io::Result<()> {
    if dir.exists() {
        let user_state_dir = crate::config::sudo_user()
            .map(|user| dir == user.home.join(".local/share/privcrab"))
            .unwrap_or(false);
        if user_state_dir {
            chown_if_sudo(dir);
        }
        return Ok(());
    }
    let mut missing = Vec::new();
    let mut current = Some(dir);
    while let Some(path) = current {
        if path.as_os_str().is_empty() || path.exists() {
            break;
        }
        missing.push(path.to_path_buf());
        current = path.parent();
    }
    for path in missing.into_iter().rev() {
        fs::create_dir(&path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o700));
        }
        chown_if_sudo(&path);
    }
    Ok(())
}

fn save_json(path: &Path, json: &str) -> Result<(), BackupError> {
    if let Some(dir) = path.parent() {
        ensure_dir(dir).map_err(BackupError::WriteFailed)?;
    }
    let tmp = path.with_extension("json.tmp");
    if let Err(err) = write_tmp(&tmp, json.as_bytes()) {
        let _ = fs::remove_file(&tmp);
        return Err(BackupError::WriteFailed(err));
    }
    fs::rename(&tmp, path).map_err(|err| {
        let _ = fs::remove_file(&tmp);
        BackupError::WriteFailed(err)
    })?;
    chown_if_sudo(path);
    Ok(())
}

pub fn update<F: FnOnce(&mut State)>(change: F) -> Result<(), BackupError> {
    update_at(&state_path(), change)
}

pub fn sibling_path(ext: &str) -> PathBuf {
    state_path().with_extension(ext)
}

pub fn write_private(path: &Path, text: &str) -> Result<(), BackupError> {
    if let Some(dir) = path.parent() {
        ensure_dir(dir).map_err(BackupError::WriteFailed)?;
    }
    let tmp = path.with_extension("tmp");
    if let Err(err) = write_tmp(&tmp, text.as_bytes()) {
        let _ = fs::remove_file(&tmp);
        return Err(BackupError::WriteFailed(err));
    }
    fs::rename(&tmp, path).map_err(|err| {
        let _ = fs::remove_file(&tmp);
        BackupError::WriteFailed(err)
    })?;
    chown_if_sudo(path);
    Ok(())
}

pub fn update_at<F: FnOnce(&mut State)>(path: &Path, change: F) -> Result<(), BackupError> {
    let _lock = lock_store(path)?;
    let mut state = load_from(path)?;
    change(&mut state);
    save_to_unlocked(path, &state)
}

fn write_tmp(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = open_tmp(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

#[cfg(unix)]
fn open_tmp(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn open_tmp(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
}
