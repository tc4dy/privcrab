use std::fs;
use std::path::Path;

use rand::rngs::OsRng;
use rand::RngCore;

use crate::error::DhcpError;

const DHCPCD_DIRS: [&str; 2] = ["/var/lib/dhcpcd", "/var/lib/dhcpcd5"];
const LEASE_DIRS: [&str; 3] = [
    "/var/lib/NetworkManager",
    "/var/lib/dhcp",
    "/var/lib/dhclient",
];

#[derive(Debug, Default, PartialEq, Eq)]
pub struct DhcpReset {
    pub removed_duid: Vec<String>,
    pub removed_leases: Vec<String>,
    pub new_duid: Option<String>,
}

impl DhcpReset {
    pub fn changed(&self) -> bool {
        !self.removed_duid.is_empty()
            || !self.removed_leases.is_empty()
            || self.new_duid.is_some()
    }
}

pub fn generate_duid() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    let mut out = String::with_capacity(36);
    out.push_str("0004");
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn looks_duid(name: &str) -> bool {
    name == "duid" || name.ends_with(".duid")
}

fn looks_lease(name: &str) -> bool {
    name.ends_with(".lease") || name.ends_with(".leases")
}

pub fn reset_in(dhcpcd_dirs: &[&Path], lease_dirs: &[&Path]) -> Result<DhcpReset, DhcpError> {
    let mut report = DhcpReset::default();
    let mut fresh: Option<String> = None;
    for dir in dhcpcd_dirs {
        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(DhcpError::ClearFailed(dir.display().to_string(), err)),
        };
        for entry in entries {
            let entry = entry.map_err(|err| DhcpError::ClearFailed(dir.display().to_string(), err))?;
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if path.is_file() && looks_duid(&name) {
                fs::remove_file(&path)
                    .map_err(|err| DhcpError::ClearFailed(path.display().to_string(), err))?;
                report.removed_duid.push(path.display().to_string());
            }
        }
        let duid = fresh.get_or_insert_with(generate_duid).clone();
        let target = dir.join("duid");
        fs::write(&target, format!("{duid}\n"))
            .map_err(DhcpError::DuidWriteFailed)?;
        report.new_duid = Some(duid);
    }
    for dir in lease_dirs {
        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(DhcpError::ClearFailed(dir.display().to_string(), err)),
        };
        for entry in entries {
            let entry = entry.map_err(|err| DhcpError::ClearFailed(dir.display().to_string(), err))?;
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if path.is_file() && looks_lease(&name) {
                fs::remove_file(&path)
                    .map_err(|err| DhcpError::ClearFailed(path.display().to_string(), err))?;
                report.removed_leases.push(path.display().to_string());
            }
        }
    }
    Ok(report)
}

pub fn reset() -> Result<DhcpReset, DhcpError> {
    let dhcpcd = DHCPCD_DIRS.iter().map(Path::new).collect::<Vec<_>>();
    let leases = LEASE_DIRS.iter().map(Path::new).collect::<Vec<_>>();
    reset_in(&dhcpcd, &leases)
}
