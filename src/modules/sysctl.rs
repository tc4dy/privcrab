use std::fs;
use std::path::Path;

use crate::error::SysctlError;

const SYSCTL_DIR: &str = "/etc/sysctl.d";
const SYSCTL_FILE: &str = "/etc/sysctl.d/99-privcrab.conf";

pub fn key_path(key: &str) -> String {
    format!("/proc/sys/{}", key.replace('.', "/"))
}

pub fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
}

pub fn valid_value(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'-' || b == b' ')
}

pub fn read(key: &str) -> Result<String, SysctlError> {
    if !valid_key(key) {
        return Err(SysctlError::InvalidValue(key.to_string(), "bad key".to_string()));
    }
    fs::read_to_string(key_path(key))
        .map(|value| value.trim().to_string())
        .map_err(|err| SysctlError::ReadFailed(key.to_string(), err))
}

pub fn write_value(key: &str, value: &str) -> Result<(), SysctlError> {
    if !valid_key(key) {
        return Err(SysctlError::InvalidValue(key.to_string(), "bad key".to_string()));
    }
    if !valid_value(value) {
        return Err(SysctlError::InvalidValue(key.to_string(), value.to_string()));
    }
    fs::write(key_path(key), format!("{value}\n"))
        .map_err(|err| SysctlError::WriteFailed(key.to_string(), err))
}

pub fn merge_sysctl(existing: &str, updates: &[(&str, &str)]) -> String {
    let mut lines: Vec<String> = existing.lines().map(|line| line.to_string()).collect();
    for (key, value) in updates {
        let rendered = format!("{key} = {value}");
        let mut replaced = false;
        for line in lines.iter_mut() {
            let trimmed = line.trim();
            if trimmed.starts_with('#') || trimmed.is_empty() {
                continue;
            }
            let Some((left, _)) = trimmed.split_once('=') else {
                continue;
            };
            if left.trim() == *key {
                *line = rendered.clone();
                replaced = true;
                break;
            }
        }
        if !replaced {
            lines.push(rendered);
        }
    }
    let mut out = lines.join("\n");
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

pub fn persist(updates: &[(&str, &str)]) -> Result<(), SysctlError> {
    let existing = fs::read_to_string(SYSCTL_FILE).unwrap_or_default();
    let merged = merge_sysctl(&existing, updates);
    fs::create_dir_all(SYSCTL_DIR).map_err(SysctlError::PersistFailed)?;
    let tmp = Path::new(SYSCTL_FILE).with_extension("conf.tmp");
    if let Err(err) = fs::write(&tmp, merged) {
        let _ = fs::remove_file(&tmp);
        return Err(SysctlError::PersistFailed(err));
    }
    fs::rename(&tmp, SYSCTL_FILE).map_err(|err| {
        let _ = fs::remove_file(&tmp);
        SysctlError::PersistFailed(err)
    })
}

fn rollback(originals: &[(&str, String)]) {
    for (key, value) in originals.iter().rev() {
        let _ = fs::write(key_path(key), format!("{value}\n"));
    }
}

pub fn apply(updates: &[(&str, &str)]) -> Result<(), SysctlError> {
    let mut originals: Vec<(&str, String)> = Vec::with_capacity(updates.len());
    for (key, _) in updates {
        match read(key) {
            Ok(value) => originals.push((key, value)),
            Err(err) => {
                rollback(&originals);
                return Err(err);
            }
        }
    }
    let mut written = 0;
    for (key, value) in updates {
        if let Err(err) = write_value(key, value) {
            rollback(&originals[..written]);
            return Err(err);
        }
        written += 1;
    }
    if let Err(err) = persist(updates) {
        rollback(&originals[..written]);
        return Err(err);
    }
    Ok(())
}

pub fn ipv6_disable() -> Result<(), SysctlError> {
    apply(&[
        ("net.ipv6.conf.all.disable_ipv6", "1"),
        ("net.ipv6.conf.default.disable_ipv6", "1"),
    ])
}

pub fn ipv6_privacy() -> Result<(), SysctlError> {
    apply(&[
        ("net.ipv6.conf.all.use_tempaddr", "2"),
        ("net.ipv6.conf.default.use_tempaddr", "2"),
        ("net.ipv6.conf.all.temp_prefered_lft", "86400"),
        ("net.ipv6.conf.all.temp_valid_lft", "604800"),
    ])
}

pub fn ipv6_status() -> Vec<(&'static str, Option<String>)> {
    [
        "net.ipv6.conf.all.disable_ipv6",
        "net.ipv6.conf.default.disable_ipv6",
        "net.ipv6.conf.all.use_tempaddr",
        "net.ipv6.conf.default.use_tempaddr",
    ]
    .into_iter()
    .map(|key| (key, read(key).ok()))
    .collect()
}

pub fn ipv4_ttl(value: u8) -> Result<(), SysctlError> {
    if value == 0 {
        return Err(SysctlError::InvalidValue(
            "net.ipv4.ip_default_ttl".to_string(),
            "0".to_string(),
        ));
    }
    let text = value.to_string();
    apply(&[("net.ipv4.ip_default_ttl", text.as_str())])
}

pub fn current_ttl() -> Result<String, SysctlError> {
    read("net.ipv4.ip_default_ttl")
}
