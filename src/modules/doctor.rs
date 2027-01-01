use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use serde::Serialize;

use crate::modules::dns::resolv_conf_kind;
use crate::style::{bold_turquoise, green, note, ok, turquoise, warn};
use crate::util::iface::active_network_manager;
use crate::util::privilege::cap_eff;

const CAP_NET_BIND_SERVICE: u64 = 1 << 10;
const CAP_NET_ADMIN: u64 = 1 << 12;
const CAP_NET_RAW: u64 = 1 << 13;
const CAP_SYS_ADMIN: u64 = 1 << 21;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Ok,
    Warn,
    Info,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Check {
    pub level: Level,
    pub name: &'static str,
    pub detail: String,
}

fn bin_available(name: &str) -> bool {
    let Some(path) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path).any(|dir| {
        let candidate = dir.join(name);
        fs::metadata(&candidate)
            .map(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    })
}

fn cap_check(name: &'static str, mask: u64, purpose: &str, root: bool, bits: Option<u64>) -> Check {
    if root {
        return Check {
            level: Level::Ok,
            name,
            detail: format!("root has {purpose}"),
        };
    }
    match bits {
        Some(value) if value & mask == mask => Check {
            level: Level::Ok,
            name,
            detail: format!("effective capability present for {purpose}"),
        },
        _ => Check {
            level: Level::Warn,
            name,
            detail: format!("missing for {purpose}; run with sudo or grant the capability"),
        },
    }
}

fn tool_check(name: &'static str, detail: &str) -> Check {
    if bin_available(name) {
        Check {
            level: Level::Ok,
            name,
            detail: format!("{detail} available"),
        }
    } else {
        Check {
            level: Level::Warn,
            name,
            detail: format!("{detail} not found in PATH"),
        }
    }
}

pub fn checks() -> Vec<Check> {
    let root = nix::unistd::geteuid().is_root();
    let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
    let bits = cap_eff(&status);
    let mut out = vec![
        cap_check(
            "cap_net_admin",
            CAP_NET_ADMIN,
            "mac and firewall control",
            root,
            bits,
        ),
        cap_check("cap_net_raw", CAP_NET_RAW, "packet capture", root, bits),
        cap_check(
            "cap_sys_admin",
            CAP_SYS_ADMIN,
            "dns and hostname changes",
            root,
            bits,
        ),
        cap_check(
            "cap_net_bind_service",
            CAP_NET_BIND_SERVICE,
            "local dns forwarder on port 53",
            root,
            bits,
        ),
    ];
    let firewall = if bin_available("nft") {
        Some("nft")
    } else if bin_available("iptables") {
        Some("iptables")
    } else {
        None
    };
    out.push(match firewall {
        Some(backend) => Check {
            level: Level::Ok,
            name: "firewall backend",
            detail: format!("{backend} available"),
        },
        None => Check {
            level: Level::Warn,
            name: "firewall backend",
            detail: "neither nft nor iptables found in PATH".to_string(),
        },
    });
    out.push(tool_check("resolvectl", "resolvectl"));
    out.push(tool_check("chattr", "chattr"));
    out.push(tool_check("systemctl", "systemctl"));
    match active_network_manager() {
        Some(manager) => out.push(Check {
            level: Level::Warn,
            name: "network manager",
            detail: format!("{manager} is active and may overwrite mac or resolv changes"),
        }),
        None => out.push(Check {
            level: Level::Ok,
            name: "network manager",
            detail: "no conflicting manager detected".to_string(),
        }),
    }
    if Path::new("/var/run/avahi-daemon/pid").exists() {
        out.push(Check {
            level: Level::Warn,
            name: "avahi",
            detail: "avahi-daemon is running; restart it after hostname changes".to_string(),
        });
    } else {
        out.push(Check {
            level: Level::Ok,
            name: "avahi",
            detail: "not running".to_string(),
        });
    }
    out.push(Check {
        level: Level::Info,
        name: "resolv.conf",
        detail: format!("{:?}", resolv_conf_kind()),
    });
    out.push(Check {
        level: Level::Info,
        name: "state file",
        detail: crate::config::state_path().display().to_string(),
    });
    out
}

pub fn print(checks: &[Check]) {
    for check in checks {
        let label = bold_turquoise(check.name);
        let line = match check.level {
            Level::Ok => ok(&format!("{}: {}", label, green(&check.detail))),
            Level::Warn => warn(&format!("{}: {}", label, check.detail)),
            Level::Info => note(&format!("{}: {}", label, turquoise(&check.detail))),
        };
        println!("{line}");
    }
}
