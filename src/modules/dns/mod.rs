pub mod doh;
pub mod dot;
pub mod providers;
pub mod proxy;

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use hickory_resolver::error::{ResolveError, ResolveErrorKind};
use hickory_resolver::system_conf::parse_resolv_conf;
use hickory_resolver::TokioAsyncResolver;
use zeroize::Zeroize;

use self::providers::Provider;
use crate::config::{DnsBackup, State};
use crate::error::DnsError;
use crate::util::backup;
use crate::util::iface::is_valid_name;

const RESOLV: &str = "/etc/resolv.conf";
const SETTLE: Duration = Duration::from_millis(300);

fn pid_file_for(state: &Path) -> PathBuf {
    state.with_extension("dns.pid")
}

fn proxy_pid_file() -> PathBuf {
    pid_file_for(&crate::config::state_path())
}

fn resolv_file() -> PathBuf {
    std::env::var_os("PRIVCRAB_RESOLV")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(RESOLV))
}

fn resolv_tmp(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".privcrab.tmp");
    PathBuf::from(name)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Doh,
    Dot,
}

impl Protocol {
    pub fn label(self) -> &'static str {
        match self {
            Protocol::Doh => "DoH",
            Protocol::Dot => "DoT",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvKind {
    PlainFile,
    SystemdResolved,
    NetworkManager,
    OpenResolv,
    Dhcpcd,
    OtherSymlink,
}

impl ResolvKind {
    pub fn to_u8(self) -> u8 {
        match self {
            ResolvKind::PlainFile => 0,
            ResolvKind::SystemdResolved => 1,
            ResolvKind::NetworkManager => 2,
            ResolvKind::OpenResolv => 3,
            ResolvKind::Dhcpcd => 4,
            ResolvKind::OtherSymlink => 5,
        }
    }

    pub fn from_u8(value: u8) -> ResolvKind {
        match value {
            1 => ResolvKind::SystemdResolved,
            2 => ResolvKind::NetworkManager,
            3 => ResolvKind::OpenResolv,
            4 => ResolvKind::Dhcpcd,
            5 => ResolvKind::OtherSymlink,
            _ => ResolvKind::PlainFile,
        }
    }
}

pub fn kind_of(target: &str) -> ResolvKind {
    if target.contains("systemd") {
        ResolvKind::SystemdResolved
    } else if target.contains("NetworkManager") {
        ResolvKind::NetworkManager
    } else if target.contains("resolvconf") {
        ResolvKind::OpenResolv
    } else if target.contains("dhcpcd") {
        ResolvKind::Dhcpcd
    } else {
        ResolvKind::OtherSymlink
    }
}

pub fn resolv_conf_kind() -> ResolvKind {
    match fs::read_link(RESOLV) {
        Err(_) => ResolvKind::PlainFile,
        Ok(target) => kind_of(&target.to_string_lossy()),
    }
}

pub fn render_resolv(ips: &[IpAddr]) -> String {
    let servers: String = ips.iter().map(|ip| format!("nameserver {ip}\n")).collect();
    servers + "options edns0\n"
}

pub fn parse_default_iface(text: &str) -> Option<String> {
    text.lines().skip(1).find_map(|line| {
        let mut fields = line.split_whitespace();
        let name = fields.next()?;
        let destination = fields.next()?;
        (destination == "00000000").then(|| name.to_string())
    })
}

pub fn parse_dns_key(text: &str) -> Option<String> {
    text.lines()
        .map(str::trim)
        .find_map(|line| line.strip_prefix("dns="))
        .map(|value| value.trim().to_string())
}

pub async fn set(provider: &Provider, protocol: Protocol) -> Result<(), DnsError> {
    match protocol {
        Protocol::Doh => doh::set_doh(provider).await,
        Protocol::Dot => dot::set_dot(provider).await,
    }
}

pub async fn test() -> Result<Vec<IpAddr>, DnsError> {
    system_lookup("one.one.one.one", "system resolver").await
}

pub fn restore() -> Result<bool, DnsError> {
    let state = backup::load()?;
    let mut saved = match state.dns {
        Some(saved) => saved,
        None => return Ok(false),
    };
    let mut outcome = Ok(());
    if saved.proxy == Some(true) {
        if saved.iface.is_none() {
            unlock_resolv();
        }
        stop_local_proxy();
    }
    match &saved.iface {
        Some(iface) => {
            if !is_valid_name(iface) {
                outcome = Err(DnsError::CommandFailed("resolvectl revert".to_string()));
            } else if let Err(err) = resolvectl(&["revert", iface]) {
                outcome = Err(err);
            }
        }
        None => {
            let kind = saved
                .kind
                .map(ResolvKind::from_u8)
                .unwrap_or(ResolvKind::PlainFile);
            if let Err(err) = write_resolv(kind, &saved.resolv_contents) {
                outcome = Err(err);
            }
        }
    }
    saved.zeroize();
    outcome?;
    backup::update(|state| state.dns = None)?;
    Ok(true)
}

pub(crate) async fn check_with(
    resolver: &TokioAsyncResolver,
    name: &str,
    label: &str,
) -> Result<Vec<IpAddr>, DnsError> {
    let found = resolver
        .lookup_ip(name)
        .await
        .map_err(|err| classify(&err, label))?;
    let ips: Vec<IpAddr> = found.iter().collect();
    if ips.is_empty() {
        return Err(DnsError::InvalidResponse);
    }
    Ok(ips)
}

fn merge_backup(state: &mut State, entry: DnsBackup, proxy: bool) -> bool {
    let slot = state.dns.get_or_insert(entry);
    if proxy {
        slot.proxy = Some(true);
        false
    } else {
        let had_proxy = slot.proxy == Some(true);
        slot.proxy = None;
        had_proxy
    }
}

fn remember_backup(entry: DnsBackup, proxy: bool) -> Result<bool, DnsError> {
    let mut stop_proxy = false;
    backup::update(|state| {
        stop_proxy = merge_backup(state, entry, proxy);
    })?;
    Ok(stop_proxy)
}

pub(crate) async fn apply(provider: &Provider, protocol: Protocol) -> Result<(), DnsError> {
    let kind = resolv_conf_kind();
    if protocol == Protocol::Doh || kind != ResolvKind::SystemdResolved {
        return apply_local_proxy(provider, protocol, kind).await;
    }
    let contents = fs::read_to_string(resolv_file()).map_err(DnsError::SystemResolverWrite)?;
    let iface = default_iface()?;
    let entry = DnsBackup {
        resolv_contents: contents,
        iface: Some(iface.clone()),
        kind: Some(kind.to_u8()),
        proxy: None,
    };
    if remember_backup(entry, false)? {
        stop_local_proxy();
    }
    let outcome = match push_resolved(&iface, provider, protocol) {
        Ok(()) => {
            tokio::time::sleep(SETTLE).await;
            system_lookup(&provider.dot_host, &provider.name)
                .await
                .map(|_| ())
        }
        Err(err) => Err(err),
    };
    if let Err(err) = outcome {
        if let Err(undo) = restore() {
            tracing::debug!("{undo:?}");
            eprintln!("[!] rollback failed: {undo}");
        }
        return Err(err);
    }
    Ok(())
}

async fn apply_local_proxy(
    provider: &Provider,
    protocol: Protocol,
    kind: ResolvKind,
) -> Result<(), DnsError> {
    let contents = fs::read_to_string(resolv_file()).map_err(DnsError::SystemResolverWrite)?;
    let iface = match kind {
        ResolvKind::SystemdResolved => Some(default_iface()?),
        _ => None,
    };
    let entry = DnsBackup {
        resolv_contents: contents,
        iface: iface.clone(),
        kind: Some(kind.to_u8()),
        proxy: Some(true),
    };
    remember_backup(entry, true)?;
    let outcome = async {
        start_local_proxy(provider, protocol)?;
        match &iface {
            Some(name) => point_resolved_proxy(name)?,
            None => {
                write_local_resolv()?;
                lock_resolv();
            }
        }
        tokio::time::sleep(SETTLE).await;
        system_lookup(&provider.dot_host, &provider.name)
            .await
            .map(|_| ())
    }
    .await;
    if let Err(err) = outcome {
        if let Err(undo) = restore() {
            tracing::debug!("{undo:?}");
            eprintln!("[!] rollback failed: {undo}");
        }
        return Err(err);
    }
    Ok(())
}

fn point_resolved_proxy(iface: &str) -> Result<(), DnsError> {
    resolvectl(&["dns", iface, "127.0.0.1"])?;
    resolvectl(&["domain", iface, "~."])?;
    resolvectl(&["dnsovertls", iface, "no"])
}

fn write_local_resolv() -> Result<(), DnsError> {
    let desired = "nameserver 127.0.0.1\noptions edns0\n";
    unlock_resolv();
    write_in_place(&resolv_file(), desired)
}

pub async fn serve_proxy(provider: &Provider, protocol: Protocol, port: u16) -> Result<(), DnsError> {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let udp = tokio::net::UdpSocket::bind(addr)
        .await
        .map_err(|err| DnsError::CommandFailed(format!("bind {addr}: {err}")))?;
    let tcp = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|err| DnsError::CommandFailed(format!("bind tcp {addr}: {err}")))?;
    let pid_file = proxy_pid_file();
    if let Some(dir) = pid_file.parent() {
        fs::create_dir_all(dir).map_err(DnsError::SystemResolverWrite)?;
    }
    fs::write(&pid_file, format!("{}\n", std::process::id()))
        .map_err(DnsError::SystemResolverWrite)?;
    let resolver = proxy::build_resolver(provider, protocol);
    let result = proxy::serve_with(resolver, udp, tcp).await;
    let _ = fs::remove_file(&pid_file);
    result
}

fn proxy_pid() -> Option<i32> {
    fs::read_to_string(proxy_pid_file())
        .ok()
        .and_then(|text| text.trim().parse::<i32>().ok())
}

fn start_local_proxy(provider: &Provider, protocol: Protocol) -> Result<(), DnsError> {
    stop_local_proxy();
    let exe = std::env::current_exe()
        .map_err(|err| DnsError::CommandFailed(format!("current_exe: {err}")))?;
    let proto = protocol.label().to_ascii_lowercase();
    let mut command = Command::new(exe);
    command.args([
        "dns",
        "proxy",
        "--provider",
        provider.name.as_str(),
        "--protocol",
        &proto,
    ]);
    if provider.name == "custom" {
        let ips = provider
            .ips
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        command.args(["--doh-url", provider.doh_url.as_str()]);
        command.args(["--doh-port", &provider.doh_port.to_string()]);
        command.args(["--dot-host", provider.dot_host.as_str()]);
        command.args(["--dot-port", &provider.dot_port.to_string()]);
        command.args(["--ip", &ips]);
    }
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|err| DnsError::CommandFailed(format!("spawn dns proxy: {err}")))?;
    for _ in 0..60 {
        if proxy_pid().is_some() {
            return Ok(());
        }
        if let Ok(Some(status)) = child.try_wait() {
            return Err(DnsError::CommandFailed(format!(
                "local dns proxy exited before binding ({status}); port 53 needs root or CAP_NET_BIND_SERVICE"
            )));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();
    Err(DnsError::CommandFailed(
        "local dns proxy did not start; port 53 needs root or CAP_NET_BIND_SERVICE".to_string(),
    ))
}

fn process_alive(pid: i32) -> bool {
    let result = unsafe { libc::kill(pid, 0) };
    if result != 0 {
        return std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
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
        std::thread::sleep(Duration::from_millis(50));
    }
    !process_alive(pid)
}

pub fn stop_local_proxy() {
    let outcome = proxy_pid();
    if let Some(pid) = outcome {
        if is_our_proxy(pid) {
            unsafe {
                libc::kill(pid, libc::SIGTERM);
            }
            if !wait_for_exit(pid, 20) {
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                }
                if !wait_for_exit(pid, 20) {
                    tracing::debug!("local dns proxy {pid} did not exit");
                    return;
                }
            }
        }
    }
    let _ = fs::remove_file(proxy_pid_file());
}

fn is_our_proxy(pid: i32) -> bool {
    fs::read(format!("/proc/{pid}/cmdline"))
        .map(|bytes| {
            let text = String::from_utf8_lossy(&bytes);
            text.contains("privcrab") && text.contains("proxy")
        })
        .unwrap_or(false)
}

fn resolv_lock_target() -> PathBuf {
    let path = resolv_file();
    fs::canonicalize(&path).unwrap_or(path)
}

pub fn lock_resolv() {
    let target = resolv_lock_target();
    let outcome = Command::new("chattr")
        .arg("+i")
        .arg(&target)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    if !matches!(outcome, Ok(status) if status.success()) {
        eprintln!("[!] could not lock {} with chattr +i", target.display());
    }
}

pub fn unlock_resolv() {
    let target = resolv_lock_target();
    let _ = Command::new("chattr")
        .arg("-i")
        .arg(&target)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn classify(err: &ResolveError, label: &str) -> DnsError {
    tracing::debug!("{err:?}");
    match err.kind() {
        ResolveErrorKind::Timeout | ResolveErrorKind::NoConnections => {
            DnsError::ProviderUnreachable(label.to_string())
        }
        ResolveErrorKind::NoRecordsFound { .. } => DnsError::InvalidResponse,
        _ => DnsError::TlsHandshake(label.to_string()),
    }
}

fn system_resolver() -> Result<TokioAsyncResolver, DnsError> {
    let contents = fs::read_to_string(resolv_file()).map_err(|err| {
        tracing::debug!("{err:?}");
        DnsError::CommandFailed("system resolver setup".to_string())
    })?;
    let (config, opts) = parse_resolv_conf(contents).map_err(|err| {
        tracing::debug!("{err:?}");
        DnsError::CommandFailed("system resolver setup".to_string())
    })?;
    Ok(TokioAsyncResolver::tokio(config, opts))
}

async fn system_lookup(name: &str, label: &str) -> Result<Vec<IpAddr>, DnsError> {
    let resolver = system_resolver()?;
    check_with(&resolver, name, label).await
}

fn default_iface() -> Result<String, DnsError> {
    let text = fs::read_to_string("/proc/net/route").map_err(DnsError::SystemResolverWrite)?;
    parse_default_iface(&text)
        .filter(|name| is_valid_name(name))
        .ok_or_else(|| DnsError::CommandFailed("default route lookup".to_string()))
}

fn resolvectl(args: &[&str]) -> Result<(), DnsError> {
    let output = Command::new("resolvectl").args(args).output().map_err(|err| {
        tracing::debug!("{err:?}");
        DnsError::CommandFailed("resolvectl".to_string())
    })?;
    if output.status.success() {
        return Ok(());
    }
    tracing::debug!("{}", String::from_utf8_lossy(&output.stderr));
    let verb = args.first().copied().unwrap_or("");
    Err(DnsError::CommandFailed(format!("resolvectl {verb}")))
}

fn push_resolved(iface: &str, provider: &Provider, protocol: Protocol) -> Result<(), DnsError> {
    let mut dns = vec!["dns".to_string(), iface.to_string()];
    for ip in &provider.ips {
        dns.push(match protocol {
            Protocol::Dot => format!("{ip}#{}", provider.dot_host),
            Protocol::Doh => ip.to_string(),
        });
    }
    let refs: Vec<&str> = dns.iter().map(String::as_str).collect();
    resolvectl(&refs)?;
    resolvectl(&["domain", iface, "~."])?;
    let mode = match protocol {
        Protocol::Dot => "yes",
        Protocol::Doh => "no",
    };
    resolvectl(&["dnsovertls", iface, mode])
}

fn write_resolv(kind: ResolvKind, contents: &str) -> Result<(), DnsError> {
    let path = resolv_file();
    match kind {
        ResolvKind::PlainFile => {
            let tmp = resolv_tmp(&path);
            if let Err(err) = fs::write(&tmp, contents) {
                let _ = fs::remove_file(&tmp);
                return Err(DnsError::SystemResolverWrite(err));
            }
            match fs::rename(&tmp, &path) {
                Ok(()) => Ok(()),
                Err(err)
                    if err.raw_os_error() == Some(libc::EBUSY)
                        || err.raw_os_error() == Some(libc::EXDEV) =>
                {
                    let _ = fs::remove_file(&tmp);
                    write_in_place(&path, contents)
                }
                Err(err) => {
                    let _ = fs::remove_file(&tmp);
                    Err(DnsError::SystemResolverWrite(err))
                }
            }
        }
        ResolvKind::NetworkManager | ResolvKind::OtherSymlink => write_in_place(&path, contents),
        ResolvKind::OpenResolv => {
            write_in_place(&path, contents)?;
            let output = Command::new("resolvconf")
                .arg("-u")
                .output()
                .map_err(DnsError::ResolvConfUpdateFailed)?;
            if output.status.success() {
                Ok(())
            } else {
                tracing::debug!("{}", String::from_utf8_lossy(&output.stderr));
                Err(DnsError::CommandFailed("resolvconf -u".to_string()))
            }
        }
        ResolvKind::Dhcpcd => write_in_place(&path, contents),
        ResolvKind::SystemdResolved => {
            Err(DnsError::CommandFailed("resolv.conf update".to_string()))
        }
    }
}

fn write_in_place(path: &Path, contents: &str) -> Result<(), DnsError> {
    use std::os::unix::fs::PermissionsExt;
    let mode = match fs::metadata(path) {
        Ok(meta) => meta.permissions().mode() & 0o7777,
        Err(_) => 0o644,
    };
    fs::write(path, contents).map_err(DnsError::SystemResolverWrite)?;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn backup(contents: &str, iface: Option<&str>, proxy: Option<bool>) -> DnsBackup {
        DnsBackup {
            resolv_contents: contents.to_string(),
            iface: iface.map(str::to_string),
            kind: Some(1),
            proxy,
        }
    }

    #[test]
    fn write_in_place_keeps_the_existing_file_mode() {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!(
            "privcrab-resolv-mode-{}.conf",
            std::process::id()
        ));
        fs::write(&path, "nameserver 1.1.1.1\n").expect("seed file");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).expect("seed mode");
        write_in_place(&path, "nameserver 127.0.0.1\n").expect("write");
        let mode = fs::metadata(&path).expect("metadata").permissions().mode() & 0o7777;
        let text = fs::read_to_string(&path).expect("read");
        let _ = fs::remove_file(&path);
        assert_eq!(mode, 0o640);
        assert_eq!(text, "nameserver 127.0.0.1\n");
    }

    #[test]
    fn current_process_is_seen_as_alive() {
        assert!(process_alive(std::process::id() as i32));
        assert!(!wait_for_exit(std::process::id() as i32, 1));
    }

    #[test]
    fn proxy_pid_file_sits_next_to_the_state_file() {
        assert_eq!(
            pid_file_for(Path::new("/var/lib/privcrab/state.json")),
            PathBuf::from("/var/lib/privcrab/state.dns.pid")
        );
        assert_eq!(
            pid_file_for(Path::new("/tmp/custom-state")),
            PathBuf::from("/tmp/custom-state.dns.pid")
        );
    }

    #[test]
    fn switching_to_native_stops_the_proxy_and_keeps_original_backup() {
        let mut state = State::default();
        assert!(!merge_backup(&mut state, backup("original", Some("eth0"), None), true));
        assert_eq!(state.dns.as_ref().and_then(|dns| dns.proxy), Some(true));
        assert!(merge_backup(&mut state, backup("other", Some("eth1"), None), false));
        let saved = state.dns.expect("backup kept");
        assert_eq!(saved.proxy, None);
        assert_eq!(saved.resolv_contents, "original");
        assert_eq!(saved.iface.as_deref(), Some("eth0"));
    }

    #[test]
    fn switching_from_native_to_proxy_marks_the_proxy_without_dropping_backup() {
        let mut state = State::default();
        assert!(!merge_backup(&mut state, backup("original", Some("eth0"), None), false));
        assert!(!merge_backup(&mut state, backup("other", Some("eth1"), None), true));
        let saved = state.dns.expect("backup kept");
        assert_eq!(saved.proxy, Some(true));
        assert_eq!(saved.resolv_contents, "original");
        assert_eq!(saved.iface.as_deref(), Some("eth0"));
    }
}


