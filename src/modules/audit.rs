use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::Serialize;

use crate::error::AuditError;
use crate::modules::sysctl;
use crate::style::{bold_purple, bold_turquoise, note, ok, turquoise, warn};
use crate::util::backup;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SocketEntry {
    pub proto: &'static str,
    pub addr: IpAddr,
    pub port: u16,
    pub listening: bool,
    pub inode: Option<u64>,
    pub process: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RouteEntry {
    pub iface: String,
    pub gateway: Option<Ipv4Addr>,
    pub metric: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditReport {
    pub listening: Vec<SocketEntry>,
    pub default_routes: Vec<RouteEntry>,
    pub default_routes_v6: Vec<String>,
    pub nameservers: Vec<String>,
    pub ipv6_disabled: bool,
    pub ttl: Option<u8>,
    pub pending: Vec<String>,
}

pub fn parse_hex_ip(text: &str, v6: bool) -> Option<(IpAddr, u16)> {
    let (ip_hex, port_hex) = text.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    if v6 {
        if ip_hex.len() != 32 {
            return None;
        }
        let mut octets = [0u8; 16];
        for chunk in 0..4 {
            let slot = &ip_hex[chunk * 8..chunk * 8 + 8];
            let value = u32::from_str_radix(slot, 16).ok()?;
            octets[chunk * 4..chunk * 4 + 4].copy_from_slice(&value.to_le_bytes());
        }
        return Some((IpAddr::V6(Ipv6Addr::from(octets)), port));
    }
    if ip_hex.len() != 8 {
        return None;
    }
    let value = u32::from_str_radix(ip_hex, 16).ok()?;
    let octets = value.to_le_bytes();
    Some((
        IpAddr::V4(Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3])),
        port,
    ))
}

pub fn parse_sockets(proto: &'static str, text: &str, tcp: bool) -> Vec<SocketEntry> {
    let v6 = proto.ends_with('6');
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }
        let Some((addr, port)) = parse_hex_ip(fields[1], v6) else {
            continue;
        };
        let listening = if tcp {
            fields[3] == "0A"
        } else {
            fields[3] == "07"
        };
        if !listening {
            continue;
        }
        let inode = fields.get(9).and_then(|value| value.parse::<u64>().ok());
        out.push(SocketEntry {
            proto,
            addr,
            port,
            listening,
            inode,
            process: None,
        });
    }
    out
}

pub fn parse_default_routes(text: &str) -> Vec<RouteEntry> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 8 {
            continue;
        }
        if fields[1] != "00000000" || fields[7] != "00000000" {
            continue;
        }
        let gateway = u32::from_str_radix(fields[2], 16)
            .ok()
            .map(u32::to_le_bytes)
            .map(|b| Ipv4Addr::new(b[0], b[1], b[2], b[3]))
            .filter(|ip| !ip.is_unspecified());
        let metric = fields[6].parse::<u32>().unwrap_or(0);
        out.push(RouteEntry {
            iface: fields[0].to_string(),
            gateway,
            metric,
        });
    }
    out
}

pub fn parse_default_routes_v6(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }
        if fields[0] == "00000000000000000000000000000000" && fields[1] == "00" {
            let iface = fields[fields.len() - 1].to_string();
            if !out.contains(&iface) {
                out.push(iface);
            }
        }
    }
    out
}

pub fn resolv_nameservers(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            let rest = trimmed.strip_prefix("nameserver")?;
            if rest.starts_with(char::is_whitespace) {
                rest.split_whitespace().next().map(str::to_string)
            } else {
                None
            }
        })
        .collect()
}

fn read_or_empty(path: &str) -> Result<String, AuditError> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(text),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(err) => Err(AuditError::ReadFailed(path.to_string(), err)),
    }
}

fn socket_lists() -> Result<Vec<SocketEntry>, AuditError> {
    let mut out = Vec::new();
    for (proto, path, tcp) in [
        ("tcp", "/proc/net/tcp", true),
        ("tcp6", "/proc/net/tcp6", true),
        ("udp", "/proc/net/udp", false),
        ("udp6", "/proc/net/udp6", false),
    ] {
        let text = read_or_empty(path)?;
        out.extend(parse_sockets(proto, &text, tcp));
    }
    Ok(out)
}

fn socket_owners() -> HashMap<u64, String> {
    let mut owners = HashMap::new();
    let Ok(procs) = fs::read_dir("/proc") else {
        return owners;
    };
    for proc_entry in procs.flatten() {
        let name = proc_entry.file_name();
        let name = name.to_string_lossy();
        if !name.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let comm = fs::read_to_string(proc_entry.path().join("comm"))
            .map(|text| text.trim().to_string())
            .unwrap_or_default();
        let Ok(fds) = fs::read_dir(proc_entry.path().join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            let Ok(target) = fs::read_link(fd.path()) else {
                continue;
            };
            let target = target.to_string_lossy();
            let Some(inode) = target
                .strip_prefix("socket:[")
                .and_then(|rest| rest.strip_suffix(']'))
                .and_then(|value| value.parse::<u64>().ok())
            else {
                continue;
            };
            owners.entry(inode).or_insert_with(|| {
                if comm.is_empty() {
                    format!("pid {name}")
                } else {
                    format!("{comm} ({name})")
                }
            });
        }
    }
    owners
}

fn pending_backups() -> Vec<String> {
    let Ok(state) = backup::load() else {
        return Vec::new();
    };
    let mut pending = Vec::new();
    if let Some(mac) = state.mac {
        pending.push(format!("mac backup pending for {}", mac.iface));
    }
    if state.hostname.is_some() {
        pending.push("hostname backup pending".to_string());
    }
    if state.hosts.is_some() {
        pending.push("/etc/hosts backup pending".to_string());
    }
    if let Some(dns) = state.dns {
        let target = dns.iface.unwrap_or_else(|| "resolv.conf".to_string());
        pending.push(format!("dns backup pending for {target}"));
    }
    pending
}

pub fn inspect() -> Result<AuditReport, AuditError> {
    let mut listening = socket_lists()?;
    let owners = socket_owners();
    for entry in &mut listening {
        entry.process = entry.inode.and_then(|inode| owners.get(&inode).cloned());
    }
    let route_text = read_or_empty("/proc/net/route")?;
    let route6_text = read_or_empty("/proc/net/ipv6_route")?;
    let resolv = read_or_empty("/etc/resolv.conf")?;
    let ipv6_disabled = sysctl::read("net.ipv6.conf.all.disable_ipv6")
        .map(|value| value == "1")
        .unwrap_or(false);
    let ttl = sysctl::read("net.ipv4.ip_default_ttl")
        .ok()
        .and_then(|value| value.parse::<u8>().ok());
    Ok(AuditReport {
        listening,
        default_routes: parse_default_routes(&route_text),
        default_routes_v6: parse_default_routes_v6(&route6_text),
        nameservers: resolv_nameservers(&resolv),
        ipv6_disabled,
        ttl,
        pending: pending_backups(),
    })
}

pub fn print(report: &AuditReport) {
    if report.default_routes.is_empty() {
        println!("{}", warn("no IPv4 default route"));
    }
    for route in &report.default_routes {
        let gateway = match route.gateway {
            Some(ip) => format!(" via {ip}"),
            None => " on-link".to_string(),
        };
        println!(
            "{}",
            note(&format!(
                "ipv4 default route: {}{} metric {}",
                bold_turquoise(&route.iface),
                gateway,
                route.metric
            ))
        );
    }
    if report.default_routes_v6.is_empty() {
        println!("{}", note("no IPv6 default route"));
    }
    for iface in &report.default_routes_v6 {
        println!(
            "{}",
            note(&format!("ipv6 default route: {}", bold_turquoise(iface)))
        );
    }
    if report.ipv6_disabled {
        println!("{}", ok("ipv6 is disabled by sysctl"));
    } else {
        println!("{}", note("ipv6 is enabled"));
    }
    match report.ttl {
        Some(ttl) => println!("{}", note(&format!("default ttl: {}", bold_purple(&ttl.to_string())))),
        None => println!("{}", warn("default ttl could not be read")),
    }
    if report.nameservers.is_empty() {
        println!("{}", warn("no nameserver configured in /etc/resolv.conf"));
    }
    for ns in &report.nameservers {
        let local = ns == "127.0.0.1"
            || ns == "::1"
            || ns.starts_with("127.0.0.53")
            || ns.starts_with("127.0.0.54");
        if local {
            println!(
                "{}",
                ok(&format!("nameserver {} (local resolver)", turquoise(ns)))
            );
        } else {
            println!(
                "{}",
                warn(&format!(
                    "nameserver {} is external, DNS leaves this host unencrypted unless a local proxy is active",
                    turquoise(ns)
                ))
            );
        }
    }
    let mut exposed = 0usize;
    for entry in &report.listening {
        if entry.addr.is_loopback() {
            continue;
        }
        exposed += 1;
        let addr = match entry.addr {
            IpAddr::V4(ip) if ip.is_unspecified() => "*".to_string(),
            IpAddr::V6(ip) if ip.is_unspecified() => "*".to_string(),
            ip => ip.to_string(),
        };
        let suffix = match &entry.process {
            Some(process) => format!(" ({process})"),
            None => String::new(),
        };
        println!(
            "{}",
            warn(&format!(
                "{} listening on {}:{}{}",
                entry.proto, addr, entry.port, suffix
            ))
        );
    }
    if exposed == 0 {
        println!("{}", ok("no socket bound to a non-loopback address"));
    }
    let loopback_bound = report
        .listening
        .iter()
        .filter(|entry| entry.addr.is_loopback())
        .count();
    if loopback_bound > 0 {
        println!(
            "{}",
            note(&format!("{} listener(s) on loopback", loopback_bound))
        );
    }
    for item in &report.pending {
        println!("{}", warn(&format!("pending state: {item}")));
    }
    if report.pending.is_empty() {
        println!("{}", ok("no pending backups"));
    }
}
