use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use rand::rngs::OsRng;
use rand::Rng;

use crate::config::{root_state_path, state_path, MacBackup};
use crate::error::MacError;
use crate::modules::dhcp;
use crate::modules::firewall;
use crate::modules::mac::{format_mac, oui, parse_mac};
use crate::style::{green, note, ok, warn};
use crate::util::backup;
use crate::util::iface::{validate_name, Link, SysLink};

const SETTLE: Duration = Duration::from_millis(150);

pub fn spoof(iface: &str, mac: &str) -> Result<(), MacError> {
    spoof_with(&SysLink, &state_path(), iface, mac, SETTLE)?;
    if std::env::var_os("PRIVCRAB_NO_HOOKS").is_none() {
        match dhcp::reset() {
            Ok(report) if report.changed() => {
                tracing::debug!(
                    "dhcp identity reset: {} duid file(s), {} lease file(s)",
                    report.removed_duid.len(),
                    report.removed_leases.len()
                );
            }
            Ok(_) => {}
            Err(err) => eprintln!("[!] dhcp identity reset failed: {err}"),
        }
    }
    Ok(())
}

pub fn rotation_delay(min: Duration, max: Duration) -> Duration {
    let low = min.as_secs();
    let high = max.as_secs().max(low);
    let mut rng = OsRng;
    Duration::from_secs(rng.gen_range(low..=high))
}

fn parse_rotation_pid(text: &str) -> Option<(i32, String)> {
    let mut lines = text.lines();
    let pid = lines.next()?.trim().parse::<i32>().ok()?;
    if pid <= 0 {
        return None;
    }
    let iface = lines.next().unwrap_or_default().trim().to_string();
    Some((pid, iface))
}

fn is_rotate_process(pid: i32) -> bool {
    fs::read(format!("/proc/{pid}/cmdline"))
        .map(|bytes| {
            let text = String::from_utf8_lossy(&bytes);
            text.contains("privcrab") && text.contains("rotate")
        })
        .unwrap_or(false)
}

fn process_alive(pid: i32) -> bool {
    let result = unsafe { libc::kill(pid, 0) };
    if result != 0 {
        return io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
    }
    match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(text) => text
            .rsplit_once(')')
            .map(|(_, rest)| !rest.trim_start().starts_with('Z'))
            .unwrap_or(true),
        Err(_) => true,
    }
}

fn wait_for_exit(pid: i32, rounds: usize) -> bool {
    for _ in 0..rounds {
        if !process_alive(pid) {
            return true;
        }
        thread::sleep(Duration::from_millis(50));
    }
    !process_alive(pid)
}

pub fn rotation_status() -> Option<(i32, String)> {
    let text = fs::read_to_string(backup::sibling_path("rotate.pid")).ok()?;
    let (pid, iface) = parse_rotation_pid(&text)?;
    if !is_rotate_process(pid) {
        return None;
    }
    Some((pid, iface))
}

pub fn stop_rotation() -> Result<bool, MacError> {
    let path = backup::sibling_path("rotate.pid");
    let Some((pid, _)) = rotation_status() else {
        let _ = fs::remove_file(&path);
        return Ok(false);
    };
    let term = unsafe { libc::kill(pid, libc::SIGTERM) };
    if term != 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ESRCH) {
            return Err(MacError::RotationStop(err));
        }
    }
    if !wait_for_exit(pid, 20) {
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
        if !wait_for_exit(pid, 20) {
            return Err(MacError::RotationStop(io::Error::new(
                io::ErrorKind::TimedOut,
                "rotation did not exit",
            )));
        }
    }
    let _ = fs::remove_file(&path);
    Ok(true)
}

struct RotationClaim(PathBuf);

impl Drop for RotationClaim {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

pub async fn rotate(iface: &str, min: Duration, max: Duration) -> Result<(), MacError> {
    if let Some((pid, _)) = rotation_status() {
        return Err(MacError::RotationActive(pid));
    }
    let pid_path = backup::sibling_path("rotate.pid");
    let _ = fs::remove_file(&pid_path);
    backup::write_private(
        &pid_path,
        &format!("{}\n{}\n", std::process::id(), iface),
    )?;
    let _claim = RotationClaim(pid_path);
    loop {
        let target = oui::random_mac();
        let guard = match firewall::arm_guard(&[]) {
            Ok(guard) => Some(guard),
            Err(err) => {
                tracing::debug!("rotation guard not armed: {err}");
                None
            }
        };
        let outcome = spoof(iface, &target);
        drop(guard);
        match outcome {
            Ok(()) => println!(
                "{}",
                ok(&format!("{iface} rotated to {}", green(&target)))
            ),
            Err(err) => println!("{}", warn(&format!("rotation failed on {iface}: {err}"))),
        }
        let wait = rotation_delay(min, max);
        println!("{}", note(&format!("next rotation in {}s", wait.as_secs())));
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                println!("{}", note("rotation stopped"));
                return Ok(());
            }
            _ = tokio::time::sleep(wait) => {}
        }
    }
}

pub fn restore(iface: &str) -> Result<bool, MacError> {
    let primary = state_path();
    if restore_with(&SysLink, &primary, iface, SETTLE)? {
        return Ok(true);
    }
    let root = root_state_path();
    if primary != root && nix::unistd::geteuid().is_root() {
        return restore_with(&SysLink, &root, iface, SETTLE);
    }
    Ok(false)
}

pub fn restore_pending() -> Result<bool, MacError> {
    let primary = state_path();
    let state = backup::load_from(&primary)?;
    if let Some(saved) = state.mac {
        return restore(&saved.iface);
    }
    let root = root_state_path();
    if primary != root && nix::unistd::geteuid().is_root() {
        let state = backup::load_from(&root)?;
        if let Some(saved) = state.mac {
            return restore_with(&SysLink, &root, &saved.iface, SETTLE);
        }
    }
    Ok(false)
}

pub fn spoof_with<L: Link>(
    link: &L,
    store: &Path,
    iface: &str,
    mac: &str,
    settle: Duration,
) -> Result<(), MacError> {
    let wanted = parse_target(mac)?;
    validate_name(iface)?;
    let original = link.read_mac(iface)?;
    let was_up = link.is_up(iface).unwrap_or(true);
    let created = reserve(store, iface, &original)?;

    let mut guard = MacGuard::new(link, iface, was_up);
    let outcome = write_mac(link, iface, wanted, settle, was_up);

    if outcome.is_ok() {
        guard.disarm();
    } else if created {
        release_if_unchanged(link, store, iface, &original);
    }

    outcome
}

pub fn restore_with<L: Link>(
    link: &L,
    store: &Path,
    iface: &str,
    settle: Duration,
) -> Result<bool, MacError> {
    validate_name(iface)?;
    let state = backup::load_from(store)?;
    let saved = match state.mac {
        Some(saved) if saved.iface == iface => saved,
        Some(saved) => return Err(MacError::BackupPending(saved.iface)),
        None => return Ok(false),
    };
    let wanted = parse_mac(&saved.original)
        .ok_or_else(|| MacError::InvalidMac(saved.original.clone()))?;
    write_mac(link, iface, wanted, settle, true)?;
    backup::update_at(store, |state| state.mac = None)?;
    Ok(true)
}

struct MacGuard<'a, L: Link> {
    link: &'a L,
    iface: &'a str,
    was_up: bool,
    armed: bool,
}

impl<'a, L: Link> MacGuard<'a, L> {
    fn new(link: &'a L, iface: &'a str, was_up: bool) -> Self {
        Self {
            link,
            iface,
            was_up,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl<'a, L: Link> Drop for MacGuard<'a, L> {
    fn drop(&mut self) {
        if self.armed {
            if !self.was_up {
                let _ = self.link.set_down(self.iface);
            } else {
                let _ = self.link.set_up(self.iface);
            }
        }
    }
}

fn parse_target(mac: &str) -> Result<[u8; 6], MacError> {
    let bytes = parse_mac(mac).ok_or_else(|| MacError::InvalidMac(mac.to_string()))?;
    if bytes[0] & 1 == 1 || bytes == [0u8; 6] {
        return Err(MacError::InvalidMac(mac.to_string()));
    }
    Ok(bytes)
}

fn reserve(store: &Path, iface: &str, original: &str) -> Result<bool, MacError> {
    let mut state = backup::load_from(store)?;
    if let Some(saved) = &state.mac {
        if saved.iface == iface {
            return Ok(false);
        }
        return Err(MacError::BackupPending(saved.iface.clone()));
    }
    state.mac = Some(MacBackup {
        iface: iface.to_string(),
        original: original.to_string(),
    });
    backup::save_to(store, &state)?;
    Ok(true)
}

fn release_if_unchanged<L: Link>(link: &L, store: &Path, iface: &str, original: &str) {
    if link.read_mac(iface).is_ok_and(|now| now == original) {
        let _ = backup::update_at(store, |state| state.mac = None);
    }
}

fn write_mac<L: Link>(
    link: &L,
    iface: &str,
    wanted: [u8; 6],
    settle: Duration,
    was_up: bool,
) -> Result<(), MacError> {
    let expected = format_mac(&wanted);
    let mut actual = String::new();
    for _ in 0..3 {
        link.set_down(iface)?;
        let wrote = link.set_hwaddr(iface, wanted);
        let raised = if was_up { link.set_up(iface) } else { Ok(()) };
        wrote?;
        raised?;
        thread::sleep(settle);
        actual = link.read_mac(iface)?;
        if actual == expected {
            return Ok(());
        }
    }
    Err(MacError::HwaddrMismatch { expected, actual })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotation_pid_file_parses_pid_and_interface() {
        assert_eq!(
            parse_rotation_pid("4321\nwlan0\n"),
            Some((4321, "wlan0".to_string()))
        );
        assert_eq!(parse_rotation_pid("0\nwlan0\n"), None);
        assert_eq!(parse_rotation_pid("nope\nwlan0\n"), None);
        assert_eq!(parse_rotation_pid(""), None);
    }
}
