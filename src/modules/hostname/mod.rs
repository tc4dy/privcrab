pub mod gen;

use std::fs;
use std::path::Path;

use nix::unistd::{gethostname, sethostname};

use crate::config::HostnameBackup;
use crate::error::HostnameError;
use crate::util::backup;

const HOSTNAME_FILE: &str = "/etc/hostname";
const HOSTS_FILE: &str = "/etc/hosts";
const AVAHI_PID: &str = "/var/run/avahi-daemon/pid";
const HOSTS_LOCAL_IP: &str = "127.0.1.1";

pub fn rewrite_hosts_line(contents: &str, hostname: &str) -> String {
    let mut found = false;
    let mut out: Vec<String> = Vec::new();
    for line in contents.lines() {
        let trimmed = line.trim_start();
        let is_local = trimmed
            .strip_prefix(HOSTS_LOCAL_IP)
            .map(|rest| rest.starts_with(char::is_whitespace))
            .unwrap_or(false);
        if is_local && !found {
            let indent = &line[..line.len() - trimmed.len()];
            out.push(format!("{indent}{HOSTS_LOCAL_IP}\t{hostname}"));
            found = true;
        } else if !is_local {
            out.push(line.to_string());
        }
    }
    if !found {
        out.push(format!("{HOSTS_LOCAL_IP}\t{hostname}"));
    }
    let mut text = out.join("\n");
    text.push('\n');
    text
}

fn write_atomic(path: &str, contents: &str) -> std::io::Result<()> {
    let tmp = format!("{path}.privcrab.tmp");
    if let Err(err) = fs::write(&tmp, contents) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    match fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(_) => {
            let _ = fs::remove_file(&tmp);
            fs::write(path, contents)
        }
    }
}

pub fn randomize() -> Result<String, HostnameError> {
    let current = gethostname()
        .map_err(HostnameError::ReadFailed)?
        .to_string_lossy()
        .into_owned();
    let hosts_before = fs::read_to_string(HOSTS_FILE).ok();
    let mut created = false;
    backup::update(|state| {
        if state.hostname.is_none() {
            state.hostname = Some(HostnameBackup {
                original: current.clone(),
            });
            created = true;
        }
        if created && state.hosts.is_none() {
            state.hosts = hosts_before.clone();
        }
    })?;
    let name = gen::generate();
    if let Err(err) = sethostname(&name) {
        if created {
            let _ = backup::update(|state| {
                state.hostname = None;
                state.hosts = None;
            });
        }
        return Err(HostnameError::SetFailed(err));
    }
    persist(&name);
    sync_hosts(&name);
    avahi_notice();
    Ok(name)
}

pub fn restore() -> Result<bool, HostnameError> {
    let state = backup::load()?;
    let saved = match state.hostname.clone() {
        Some(saved) => saved,
        None => return Ok(false),
    };
    sethostname(&saved.original).map_err(HostnameError::SetFailed)?;
    persist(&saved.original);
    match &state.hosts {
        Some(text) => {
            if let Err(err) = write_atomic(HOSTS_FILE, text) {
                tracing::debug!("{err:?}");
                eprintln!("[!] could not restore {HOSTS_FILE}: {err}");
            }
        }
        None => sync_hosts(&saved.original),
    }
    backup::update(|state| {
        state.hostname = None;
        state.hosts = None;
    })?;
    avahi_notice();
    Ok(true)
}

fn persist(name: &str) {
    if let Err(err) = write_atomic(HOSTNAME_FILE, &format!("{name}\n")) {
        tracing::debug!("{err:?}");
        eprintln!("[!] could not write {HOSTNAME_FILE}: the change will not survive a reboot");
    }
}

fn sync_hosts(name: &str) {
    match fs::read_to_string(HOSTS_FILE) {
        Ok(text) => {
            let updated = rewrite_hosts_line(&text, name);
            if let Err(err) = write_atomic(HOSTS_FILE, &updated) {
                tracing::debug!("{err:?}");
                eprintln!("[!] could not update {HOSTS_FILE}: {err}");
            }
        }
        Err(err) => {
            tracing::debug!("{err:?}");
            let fallback = format!("{HOSTS_LOCAL_IP}\t{name}\n");
            if let Err(write_err) = write_atomic(HOSTS_FILE, &fallback) {
                eprintln!("[!] could not create {HOSTS_FILE}: {write_err}");
            }
        }
    }
}

fn avahi_notice() {
    if Path::new(AVAHI_PID).exists() {
        eprintln!("[!] avahi-daemon is running — restart it to update mDNS: systemctl restart avahi-daemon");
    }
}
