use std::fs;
use std::io::Write;
use std::net::IpAddr;
use std::process::{Command, Stdio};
use std::sync::OnceLock;

use crate::error::FirewallError;

const GUARD_TABLE: &str = "privcrab_guard";
const STRICT_TABLE: &str = "privcrab";
const GUARD_CHAIN: &str = "PRIVCRAB-GUARD";
const STRICT_CHAIN: &str = "PRIVCRAB-OUT";
const PRIVATE_V4: [&str; 3] = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"];
const PRIVATE_V6: [&str; 2] = ["fc00::/7", "fe80::/10"];

static NFT_READY: OnceLock<bool> = OnceLock::new();

pub struct TransientGuard;

impl Drop for TransientGuard {
    fn drop(&mut self) {
        if let Err(err) = clear_guard() {
            tracing::debug!("guard removal failed: {err}");
        }
    }
}

pub fn tunnel_ifaces() -> Vec<String> {
    let mut out = vec!["wg0".to_string(), "tun0".to_string()];
    if let Ok(entries) = fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let looks_tunnel = name.starts_with("wg")
                || name.starts_with("tun")
                || name.starts_with("tailscale")
                || name.starts_with("proton");
            if looks_tunnel && !out.contains(&name) {
                out.push(name);
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

pub fn strict_ifaces(extra: &[String]) -> Vec<String> {
    let mut out = tunnel_ifaces();
    for name in extra {
        if !out.contains(name) {
            out.push(name.clone());
        }
    }
    out.sort();
    out.dedup();
    out
}

pub fn nft_guard_script(allowed: &[IpAddr]) -> String {
    let mut script = format!(
        "table inet {GUARD_TABLE}\ndelete table inet {GUARD_TABLE}\ntable inet {GUARD_TABLE} {{\n  chain output {{\n    type filter hook output priority 0; policy drop;\n    oifname \"lo\" accept\n"
    );
    let v4: Vec<String> = allowed
        .iter()
        .filter(|ip| ip.is_ipv4())
        .map(|ip| ip.to_string())
        .collect();
    let v6: Vec<String> = allowed
        .iter()
        .filter(|ip| ip.is_ipv6())
        .map(|ip| ip.to_string())
        .collect();
    if !v4.is_empty() {
        script.push_str(&format!("    ip daddr {{ {} }} accept\n", v4.join(", ")));
    }
    if !v6.is_empty() {
        script.push_str(&format!("    ip6 daddr {{ {} }} accept\n", v6.join(", ")));
    }
    script.push_str("  }\n}\n");
    script
}

pub fn nft_strict_script(tunnels: &[String], allow_lan: bool) -> String {
    let list: Vec<String> = tunnels.iter().map(|name| format!("\"{name}\"")).collect();
    let mut script = format!(
        "table inet {STRICT_TABLE}\ndelete table inet {STRICT_TABLE}\ntable inet {STRICT_TABLE} {{\n  chain output {{\n    type filter hook output priority 0; policy drop;\n    oifname \"lo\" accept\n    oifname {{ {} }} accept\n",
        list.join(", ")
    );
    if allow_lan {
        script.push_str(&format!(
            "    ip daddr {{ {} }} accept\n",
            PRIVATE_V4.join(", ")
        ));
        script.push_str(&format!(
            "    ip6 daddr {{ {} }} accept\n",
            PRIVATE_V6.join(", ")
        ));
    }
    script.push_str("  }\n}\n");
    script
}

pub fn nft_clear_script(table: &str) -> String {
    format!("table inet {table}\ndelete table inet {table}\n")
}

pub fn iptables_setup(
    chain: &str,
    allowed: &[IpAddr],
    tunnels: &[String],
    allow_lan: bool,
) -> Vec<Vec<String>> {
    let mut rules: Vec<Vec<String>> = Vec::new();
    rules.push(vec!["-N".to_string(), chain.to_string()]);
    rules.push(vec!["-F".to_string(), chain.to_string()]);
    rules.push(vec![
        "-A".to_string(),
        chain.to_string(),
        "-o".to_string(),
        "lo".to_string(),
        "-j".to_string(),
        "RETURN".to_string(),
    ]);
    for ip in allowed {
        rules.push(vec![
            "-A".to_string(),
            chain.to_string(),
            "-d".to_string(),
            ip.to_string(),
            "-j".to_string(),
            "RETURN".to_string(),
        ]);
    }
    for tunnel in tunnels {
        rules.push(vec![
            "-A".to_string(),
            chain.to_string(),
            "-o".to_string(),
            tunnel.clone(),
            "-j".to_string(),
            "RETURN".to_string(),
        ]);
    }
    if allow_lan {
        for cidr in PRIVATE_V4 {
            rules.push(vec![
                "-A".to_string(),
                chain.to_string(),
                "-d".to_string(),
                cidr.to_string(),
                "-j".to_string(),
                "RETURN".to_string(),
            ]);
        }
    }
    rules.push(vec![
        "-A".to_string(),
        chain.to_string(),
        "-j".to_string(),
        "DROP".to_string(),
    ]);
    rules.push(vec![
        "-I".to_string(),
        "OUTPUT".to_string(),
        "1".to_string(),
        "-j".to_string(),
        chain.to_string(),
    ]);
    rules
}

pub fn iptables_teardown(chain: &str) -> Vec<Vec<String>> {
    vec![
        vec![
            "-D".to_string(),
            "OUTPUT".to_string(),
            "-j".to_string(),
            chain.to_string(),
        ],
        vec!["-F".to_string(), chain.to_string()],
        vec!["-X".to_string(), chain.to_string()],
    ]
}

pub fn arm_guard(allowed: &[IpAddr]) -> Result<TransientGuard, FirewallError> {
    if nft_ready() {
        run_nft(&nft_guard_script(allowed))?;
    } else if iptables_ready() {
        install_iptables(GUARD_CHAIN, allowed, &[], false)?;
    } else {
        return Err(FirewallError::Unavailable);
    }
    Ok(TransientGuard)
}

pub fn clear_guard() -> Result<(), FirewallError> {
    if nft_ready() {
        return run_nft(&nft_clear_script(GUARD_TABLE));
    }
    if iptables_ready() {
        return remove_iptables_chain(GUARD_CHAIN);
    }
    Ok(())
}

pub fn apply_strict(tunnels: &[String], allow_lan: bool) -> Result<(), FirewallError> {
    if nft_ready() {
        run_nft(&nft_strict_script(tunnels, allow_lan))?;
    } else if iptables_ready() {
        install_iptables(STRICT_CHAIN, &[], tunnels, allow_lan)?;
    } else {
        return Err(FirewallError::Unavailable);
    }
    Ok(())
}

pub fn clear_strict() -> Result<bool, FirewallError> {
    let present = strict_active();
    if nft_ready() {
        run_nft(&nft_clear_script(STRICT_TABLE))?;
    } else if iptables_ready() {
        if present {
            remove_iptables_chain(STRICT_CHAIN)?;
        }
    } else if present {
        return Err(FirewallError::Unavailable);
    }
    Ok(present)
}

pub fn guard_active() -> bool {
    if nft_ready() {
        return Command::new("nft")
            .args(["list", "table", "inet", GUARD_TABLE])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
    }
    if iptables_ready() {
        return iptables_chain_exists(GUARD_CHAIN);
    }
    false
}

pub fn strict_active() -> bool {
    if nft_ready() {
        return Command::new("nft")
            .args(["list", "table", "inet", STRICT_TABLE])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
    }
    if iptables_ready() {
        return iptables_chain_exists(STRICT_CHAIN);
    }
    false
}

fn iptables_chain_exists(chain: &str) -> bool {
    Command::new("iptables")
        .args(["-S", chain])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

fn iptables_hooked(chain: &str) -> bool {
    Command::new("iptables")
        .args(["-C", "OUTPUT", "-j", chain])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

fn remove_iptables_chain(chain: &str) -> Result<(), FirewallError> {
    if !iptables_chain_exists(chain) {
        return Ok(());
    }
    while iptables_hooked(chain) {
        let rule = vec![
            "-D".to_string(),
            "OUTPUT".to_string(),
            "-j".to_string(),
            chain.to_string(),
        ];
        run_iptables(&[rule])?;
    }
    let cleanup = vec![
        vec!["-F".to_string(), chain.to_string()],
        vec!["-X".to_string(), chain.to_string()],
    ];
    run_iptables(&cleanup)
}

fn install_iptables(
    chain: &str,
    allowed: &[IpAddr],
    tunnels: &[String],
    allow_lan: bool,
) -> Result<(), FirewallError> {
    remove_iptables_chain(chain)?;
    run_iptables(&iptables_setup(chain, allowed, tunnels, allow_lan))
}

fn nft_ready() -> bool {
    *NFT_READY.get_or_init(|| {
        Command::new("nft")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    })
}

fn iptables_ready() -> bool {
    Command::new("iptables")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn run_nft(script: &str) -> Result<(), FirewallError> {
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(FirewallError::SpawnFailed)?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(script.as_bytes())
            .map_err(FirewallError::SpawnFailed)?;
    }
    let output = child
        .wait_with_output()
        .map_err(FirewallError::SpawnFailed)?;
    if output.status.success() {
        Ok(())
    } else {
        Err(FirewallError::CommandFailed(
            String::from_utf8_lossy(&output.stderr).trim().to_string(),
        ))
    }
}

fn run_iptables(rules: &[Vec<String>]) -> Result<(), FirewallError> {
    for rule in rules {
        let output = Command::new("iptables")
            .args(rule)
            .output()
            .map_err(FirewallError::SpawnFailed)?;
        if !output.status.success() {
            return Err(FirewallError::CommandFailed(format!(
                "iptables {}: {}",
                rule.join(" "),
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
    }
    Ok(())
}
