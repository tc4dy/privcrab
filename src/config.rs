use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::error::ConfigError;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
pub struct MacBackup {
    pub iface: String,
    pub original: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
pub struct HostnameBackup {
    pub original: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(default)]
pub struct DnsBackup {
    pub resolv_contents: String,
    pub iface: Option<String>,
    pub kind: Option<u8>,
    pub proxy: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(default)]
pub struct State {
    pub mac: Option<MacBackup>,
    pub hostname: Option<HostnameBackup>,
    pub hosts: Option<String>,
    pub dns: Option<DnsBackup>,
}

impl State {
    pub fn from_json(text: &str) -> Result<State, ConfigError> {
        serde_json::from_str(text).map_err(ConfigError::ParseFailed)
    }

    pub fn to_json(&self) -> Result<String, ConfigError> {
        serde_json::to_string_pretty(self).map_err(ConfigError::ParseFailed)
    }

    pub fn is_empty(&self) -> bool {
        self.mac.is_none()
            && self.hostname.is_none()
            && self.hosts.is_none()
            && self.dns.is_none()
    }
}

pub struct SudoUser {
    pub uid: u32,
    pub gid: u32,
    pub home: PathBuf,
}

pub fn sudo_user() -> Option<SudoUser> {
    if !nix::unistd::geteuid().is_root() {
        return None;
    }
    let uid: u32 = std::env::var("SUDO_UID").ok()?.parse().ok()?;
    if uid == 0 {
        return None;
    }
    let user = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid)).ok()??;
    Some(SudoUser {
        uid,
        gid: user.gid.as_raw(),
        home: user.dir,
    })
}

fn user_state_path(home: &Path) -> PathBuf {
    home.join(".local/share/privcrab/state.json")
}

pub fn root_state_path() -> PathBuf {
    PathBuf::from("/var/lib/privcrab/state.json")
}

pub fn state_path() -> PathBuf {
    if let Some(path) = std::env::var_os("PRIVCRAB_STATE") {
        return PathBuf::from(path);
    }
    if nix::unistd::geteuid().is_root() {
        if let Some(user) = sudo_user() {
            return user_state_path(&user.home);
        }
        return root_state_path();
    }
    match dirs::data_local_dir() {
        Some(base) => base.join("privcrab").join("state.json"),
        None => {
            eprintln!("[!] data directory not found, using /tmp/privcrab-state.json");
            PathBuf::from("/tmp/privcrab-state.json")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sudo_state_path_lives_in_the_calling_users_home() {
        assert_eq!(
            user_state_path(Path::new("/home/tester")),
            PathBuf::from("/home/tester/.local/share/privcrab/state.json")
        );
    }
}
