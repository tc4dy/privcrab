use std::future::Future;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::Context;
use clap::{ColorChoice, Parser, Subcommand};
#[cfg(target_os = "linux")]
use clap::ValueEnum;
use inquire::Select;

use privcrab::error::{AppError, ProbeError};
#[cfg(target_os = "linux")]
use privcrab::error::MacError;
#[cfg(target_os = "linux")]
use privcrab::modules::dns::providers::{providers, Provider};
#[cfg(target_os = "linux")]
use privcrab::modules::dns::{self, Protocol};
#[cfg(target_os = "linux")]
use privcrab::modules::hostname;
use privcrab::modules::leak;
#[cfg(target_os = "linux")]
use privcrab::modules::mac::{oui, spoof};
#[cfg(target_os = "linux")]
use privcrab::modules::probe::{self, Mode};
#[cfg(target_os = "linux")]
use privcrab::modules::service;
#[cfg(target_os = "linux")]
use privcrab::modules::{audit, dhcp, doctor, firewall, sysctl};
#[cfg(target_os = "linux")]
use privcrab::util::backup;
#[cfg(target_os = "linux")]
use privcrab::util::capdrop;
#[cfg(target_os = "linux")]
use privcrab::util::iface::{
    is_valid_name, list_interfaces_with_mac, warn_about_conflicts,
};
#[cfg(target_os = "linux")]
use privcrab::util::privilege::Need;
use privcrab::style::{bold_crab, bold_purple, bold_turquoise, green, info, note, ok, turquoise, warn};

#[derive(Parser)]
#[command(
    name = "privcrab",
    version,
    about = "Network privacy hardening toolkit",
    color = ColorChoice::Always,
    long_about = "privcrab is a Linux-first CLI for network privacy hardening.\n\nSpoof or restore MAC addresses, switch the system resolver to DoH/DoT,\nrandomize hostnames, detect IPv4/IPv6/DNS leaks, and monitor probe requests.\n\nRun 'privcrab <command> --help' for details on a specific command."
)]
pub struct Cli {
    #[arg(long, global = true, help = "Print debug output")]
    pub verbose: bool,
    #[arg(long, global = true, help = "Write logs to a file")]
    pub log_file: Option<PathBuf>,
    #[command(subcommand)]
    pub command: Command,
}

impl Cli {
    pub fn emits_json(&self) -> bool {
        match &self.command {
            Command::Leak {
                action: LeakAction::Test { json, .. },
            } => *json,
            Command::Audit { json, .. } => *json,
            #[cfg(target_os = "linux")]
            Command::Status { json } | Command::Doctor { json } => *json,
            _ => false,
        }
    }
}

#[derive(Subcommand)]
pub enum Command {
    #[cfg(target_os = "linux")]
    #[command(about = "Change or restore the hardware address of an interface")]
    Mac {
        #[command(subcommand)]
        action: MacAction,
    },
    #[cfg(target_os = "linux")]
    #[command(about = "Switch the system resolver to a DoH or DoT provider")]
    Dns {
        #[command(subcommand)]
        action: DnsAction,
    },
    #[command(about = "Check which addresses are visible from outside")]
    Leak {
        #[command(subcommand)]
        action: LeakAction,
    },
    #[cfg(target_os = "linux")]
    #[command(about = "Randomize or restore the system hostname")]
    Hostname {
        #[command(subcommand)]
        action: HostnameAction,
    },
    #[cfg(target_os = "linux")]
    #[command(about = "Replace the MAC address whenever a probe request is seen")]
    Probe {
        #[command(subcommand)]
        action: ProbeAction,
    },
    #[cfg(target_os = "linux")]
    #[command(about = "Install or remove a systemd service for persistent MAC randomization")]
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
    #[cfg(target_os = "linux")]
    #[command(about = "Disable IPv6 or enable RFC 4941 privacy addresses")]
    Ipv6 {
        #[arg(long, conflicts_with_all = ["privacy", "status"], help = "Disable IPv6 on all interfaces")]
        disable: bool,
        #[arg(long, conflicts_with_all = ["disable", "status"], help = "Prefer temporary RFC 4941 addresses")]
        privacy: bool,
        #[arg(long, conflicts_with_all = ["disable", "privacy"], help = "Show current IPv6 sysctl values")]
        status: bool,
    },
    #[cfg(target_os = "linux")]
    #[command(about = "Change the default IPv4 TTL to blur passive OS fingerprinting")]
    Ttl {
        #[arg(long, value_parser = clap::value_parser!(u8).range(1..=255), help = "New net.ipv4.ip_default_ttl value")]
        set: Option<u8>,
    },
    #[cfg(target_os = "linux")]
    #[command(about = "Block outbound traffic outside VPN or Tor interfaces")]
    Killswitch {
        #[command(subcommand)]
        action: KillswitchAction,
    },
    #[command(about = "Inspect local network exposure without sending packets")]
    Audit {
        #[arg(long, help = "Read kernel tables only, no probes")]
        offline: bool,
        #[arg(long, help = "Print the report as JSON")]
        json: bool,
    },
    #[cfg(target_os = "linux")]
    #[command(about = "Show saved backups, resolver and firewall status")]
    Status {
        #[arg(long, help = "Print the status as JSON")]
        json: bool,
    },
    #[cfg(target_os = "linux")]
    #[command(about = "Check system capabilities, tools and conflicting services")]
    Doctor {
        #[arg(long, help = "Print the checks as JSON")]
        json: bool,
    },
    #[cfg(target_os = "linux")]
    #[command(about = "Reset DHCP client identifiers")]
    Dhcp {
        #[command(subcommand)]
        action: DhcpAction,
    },
}

#[cfg(target_os = "linux")]
#[derive(Subcommand)]
pub enum KillswitchAction {
    #[command(about = "Install the strict kill-switch ruleset")]
    On {
        #[arg(long = "allow-iface", help = "Additional interface to allow through the kill-switch")]
        allow_iface: Vec<String>,
        #[arg(long, help = "Allow private IPv4 and IPv6 LAN ranges through the kill-switch")]
        allow_lan: bool,
    },
    #[command(about = "Remove the strict kill-switch ruleset")]
    Off,
    #[command(about = "Show whether the kill-switch is active")]
    Status,
}

#[cfg(target_os = "linux")]
#[derive(Subcommand)]
pub enum DhcpAction {
    #[command(about = "Clear saved DUID and lease identities and generate a new DUID")]
    Reset,
}

#[cfg(target_os = "linux")]
#[derive(Subcommand)]
pub enum MacAction {
    #[command(about = "Set a new MAC address")]
    Spoof {
        #[arg(long, help = "Interface to modify (prompts if omitted)")]
        iface: Option<String>,
        #[arg(long, conflicts_with = "mac", help = "Use a prefix of this vendor")]
        vendor: Option<String>,
        #[arg(long, help = "Exact address to set, for example 02:aa:bb:cc:dd:ee")]
        mac: Option<String>,
        #[arg(long, help = "Block all outbound traffic except VPN/Tor interfaces after spoofing")]
        strict_killswitch: bool,
    },
    #[command(about = "Rotate the MAC address at randomized intervals")]
    Rotate {
        #[arg(long, help = "Interface to rotate (prompts if omitted)")]
        iface: Option<String>,
        #[arg(long, default_value_t = 600, help = "Minimum seconds between rotations")]
        min_secs: u64,
        #[arg(long, default_value_t = 1800, help = "Upper bound in seconds between rotations")]
        max_secs: u64,
        #[arg(long, help = "Detach and keep rotating after this command exits")]
        background: bool,
        #[arg(long, help = "Stop a running rotation")]
        stop: bool,
        #[arg(long, help = "Show whether rotation is running")]
        status: bool,
    },
    #[command(about = "Put the saved MAC address back")]
    Restore {
        #[arg(long, help = "Interface to modify (prompts if omitted)")]
        iface: Option<String>,
    },
    #[command(about = "List vendors available for --vendor")]
    ListVendors,
    #[command(about = "List available network interfaces and their current MAC addresses")]
    ListInterfaces,
}

#[cfg(target_os = "linux")]
#[derive(Subcommand)]
pub enum DnsAction {
    #[command(about = "Verify a provider and make it the system resolver")]
    Set {
        #[command(flatten)]
        target: DnsTargetArgs,
        #[arg(long, help = "Block all outbound traffic except VPN/Tor interfaces after applying")]
        strict_killswitch: bool,
    },
    #[command(about = "Put the saved resolver configuration back")]
    Restore,
    #[command(about = "Resolve a name through the current system resolver")]
    Test,
    #[command(hide = true)]
    Proxy {
        #[command(flatten)]
        target: DnsTargetArgs,
        #[arg(long, default_value_t = 53)]
        port: u16,
    },
}

#[cfg(target_os = "linux")]
#[derive(clap::Args)]
pub struct DnsTargetArgs {
    #[arg(long, value_enum)]
    pub provider: ProviderArg,
    #[arg(long, value_enum)]
    pub protocol: ProtocolArg,
    #[arg(long, help = "DoH endpoint URL for --provider custom")]
    pub doh_url: Option<String>,
    #[arg(long, default_value_t = 443, help = "DoH port for --provider custom")]
    pub doh_port: u16,
    #[arg(long, help = "DoT hostname for --provider custom")]
    pub dot_host: Option<String>,
    #[arg(long, default_value_t = 853, help = "DoT port for --provider custom")]
    pub dot_port: u16,
    #[arg(long = "ip", value_delimiter = ',', help = "Comma separated IPs for --provider custom")]
    pub ips: Vec<IpAddr>,
}

#[derive(Subcommand)]
pub enum LeakAction {
    #[command(
        about = "Show IPv4, IPv6 and DNS resolver addresses seen from outside",
        long_about = "Show IPv4, IPv6 and DNS resolver addresses seen from outside.\n\nThe test uses the live system resolver, so results include any change made by 'privcrab dns set'."
    )]
    Test {
        #[arg(long, help = "Wait for every endpoint and print each result")]
        full: bool,
        #[arg(long, help = "Print the result as JSON")]
        json: bool,
    },
}

#[cfg(target_os = "linux")]
#[derive(Subcommand)]
pub enum HostnameAction {
    #[command(about = "Set a random hostname")]
    Randomize,
    #[command(about = "Put the saved hostname back")]
    Restore,
}

#[cfg(target_os = "linux")]
#[derive(Subcommand)]
pub enum ProbeAction {
    #[command(about = "Enter monitor mode and replace the MAC on every probe request")]
    Start {
        #[arg(long)]
        iface: String,
    },
    #[command(about = "Leave monitor mode and restore the saved MAC")]
    Stop {
        #[arg(long)]
        iface: String,
    },
    #[command(about = "Show the current mode of an interface")]
    Status {
        #[arg(long)]
        iface: String,
    },
}

#[cfg(target_os = "linux")]
#[derive(Subcommand)]
pub enum ServiceAction {
    #[command(about = "Install a systemd service to randomize the MAC address at boot")]
    Install {
        #[arg(long)]
        iface: Option<String>,
    },
    #[command(about = "Remove the systemd service and restore the original MAC address")]
    Remove,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, ValueEnum)]
pub enum ProviderArg {
    Cloudflare,
    Quad9,
    Nextdns,
    Custom,
}

#[cfg(target_os = "linux")]
impl ProviderArg {
    fn builtin(self) -> Option<Provider> {
        match self {
            ProviderArg::Cloudflare => Some(providers()[0].clone()),
            ProviderArg::Quad9 => Some(providers()[1].clone()),
            ProviderArg::Nextdns => Some(providers()[2].clone()),
            ProviderArg::Custom => None,
        }
    }
}

#[cfg(target_os = "linux")]
impl DnsTargetArgs {
    fn resolve(&self) -> anyhow::Result<Provider> {
        if let Some(provider) = self.provider.builtin() {
            return Ok(provider);
        }
        if self.ips.is_empty() {
            anyhow::bail!("--provider custom needs at least one --ip");
        }
        let ips = self.ips.clone();
        match self.protocol.get() {
            Protocol::Doh => {
                let url = match &self.doh_url {
                    Some(url) => url.clone(),
                    None => anyhow::bail!("--provider custom with doh needs --doh-url"),
                };
                if !url.starts_with("https://") {
                    anyhow::bail!("--doh-url must start with https://");
                }
                let host = url
                    .trim_start_matches("https://")
                    .split('/')
                    .next()
                    .unwrap_or_default();
                if host.is_empty() || host.contains(char::is_whitespace) {
                    anyhow::bail!("--doh-url has no usable host");
                }
                let dot_host = self.dot_host.clone().unwrap_or_else(|| host.to_string());
                if dot_host.is_empty() || dot_host.contains(char::is_whitespace) {
                    anyhow::bail!("--dot-host is not valid");
                }
                Ok(Provider {
                    name: "custom".to_string(),
                    doh_url: url,
                    doh_port: self.doh_port,
                    dot_host,
                    dot_port: self.dot_port,
                    ips,
                })
            }
            Protocol::Dot => {
                let host = match &self.dot_host {
                    Some(host) => host.clone(),
                    None => anyhow::bail!("--provider custom with dot needs --dot-host"),
                };
                if host.is_empty()
                    || host.contains(char::is_whitespace)
                    || host.contains('/')
                {
                    anyhow::bail!("--dot-host is not valid");
                }
                let doh_url = self
                    .doh_url
                    .clone()
                    .unwrap_or_else(|| format!("https://{host}/dns-query"));
                if !doh_url.starts_with("https://") {
                    anyhow::bail!("--doh-url must start with https://");
                }
                Ok(Provider {
                    name: "custom".to_string(),
                    doh_url,
                    doh_port: self.doh_port,
                    dot_host: host,
                    dot_port: self.dot_port,
                    ips,
                })
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, ValueEnum)]
pub enum ProtocolArg {
    Doh,
    Dot,
}

#[cfg(target_os = "linux")]
impl ProtocolArg {
    fn get(self) -> Protocol {
        match self {
            ProtocolArg::Doh => Protocol::Doh,
            ProtocolArg::Dot => Protocol::Dot,
        }
    }
}

#[cfg(target_os = "linux")]
impl Command {
    pub fn need(&self) -> Need {
        match self {
            Command::Leak { .. } => Need::None,
            Command::Mac { action } => match action {
                MacAction::ListVendors | MacAction::ListInterfaces => Need::None,
                MacAction::Spoof { .. } | MacAction::Restore { .. } => Need::NetAdmin,
                MacAction::Rotate { stop, status, .. } => {
                    if *stop || *status {
                        Need::None
                    } else {
                        Need::NetAdmin
                    }
                }
            },
            Command::Dns { action } => match action {
                DnsAction::Test => Need::None,
                DnsAction::Proxy { .. } => Need::None,
                DnsAction::Set { .. } | DnsAction::Restore => Need::SysAdmin,
            },
            Command::Hostname { .. } => Need::SysAdmin,
            Command::Probe { action } => match action {
                ProbeAction::Status { .. } => Need::None,
                ProbeAction::Start { .. } => Need::NetAdminRaw,
                ProbeAction::Stop { .. } => Need::NetAdmin,
            },
            Command::Service { action } => match action {
                ServiceAction::Install { .. } | ServiceAction::Remove => Need::Root,
            },
            Command::Ipv6 { .. } | Command::Ttl { .. } | Command::Dhcp { .. } => Need::Root,
            Command::Killswitch { action } => match action {
                KillswitchAction::Status => Need::None,
                KillswitchAction::On { .. } | KillswitchAction::Off => Need::NetAdmin,
            },
            Command::Audit { .. } | Command::Status { .. } | Command::Doctor { .. } => Need::None,
        }
    }
}

#[cfg(target_os = "linux")]
pub fn ensure_privilege(command: &Command) {
    command.need().require();
}

#[cfg(not(target_os = "linux"))]
pub fn ensure_privilege(_command: &Command) {}

pub fn run(cli: Cli) -> anyhow::Result<()> {
    match cli.command {
        #[cfg(target_os = "linux")]
        Command::Mac { action } => run_mac(action),
        #[cfg(target_os = "linux")]
        Command::Dns { action } => run_dns(action),
        Command::Leak { action } => run_leak(action),
        #[cfg(target_os = "linux")]
        Command::Hostname { action } => run_hostname(action),
        #[cfg(target_os = "linux")]
        Command::Probe { action } => run_probe(action),
        #[cfg(target_os = "linux")]
        Command::Service { action } => run_service(action),
        #[cfg(target_os = "linux")]
        Command::Ipv6 {
            disable,
            privacy,
            status,
        } => run_ipv6(disable, privacy, status),
        #[cfg(target_os = "linux")]
        Command::Ttl { set } => run_ttl(set),
        #[cfg(target_os = "linux")]
        Command::Killswitch { action } => run_killswitch(action),
        Command::Audit { offline, json } => run_audit(offline, json),
        #[cfg(target_os = "linux")]
        Command::Status { json } => run_status(json),
        #[cfg(target_os = "linux")]
        Command::Doctor { json } => run_doctor(json),
        #[cfg(target_os = "linux")]
        Command::Dhcp { action } => run_dhcp(action),
    }
}

pub fn report(err: &anyhow::Error) {
    let mut chain = err.chain();
    let verb = chain.next().map(|part| part.to_string()).unwrap_or_default();
    let reason = chain.next().map(|part| part.to_string()).unwrap_or_default();
    match err.downcast_ref::<AppError>() {
        Some(AppError::Probe(ProbeError::MonitorModeFailed(iface))) => {
            eprintln!(
                "{}",
                warn(&format!(
                    "monitor mode failed on {} — adapter may not support it",
                    bold_turquoise(iface)
                ))
            );
            eprintln!(
                "{}",
                info("check: iw list | grep -A 10 \"Supported interface modes\"")
            );
        }
        _ => eprintln!(
            "{}",
            warn(&format!("{} failed: {}", bold_crab(&verb), reason))
        ),
    }
    tracing::debug!("{err:#}");
}

fn wrap<T, E: Into<AppError>>(verb: &'static str, result: Result<T, E>) -> anyhow::Result<T> {
    result.map_err(|err| anyhow::Error::new(err.into()).context(verb))
}

fn block_on<F: Future>(future: F) -> anyhow::Result<F::Output> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("runtime")?;
    Ok(runtime.block_on(future))
}

#[cfg(target_os = "linux")]
fn block_on_multi<F: Future>(future: F) -> anyhow::Result<F::Output> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("runtime")?;
    Ok(runtime.block_on(future))
}

fn run_leak(action: LeakAction) -> anyhow::Result<()> {
    let LeakAction::Test { full, json } = action;
    let report = wrap("leak test", block_on(leak::tester::run_with(full))?)?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).context("serialize leak report")?
        );
    } else {
        leak::tester::print(&report);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn run_mac(action: MacAction) -> anyhow::Result<()> {
    match action {
        MacAction::Spoof {
            iface,
            vendor,
            mac,
            strict_killswitch,
        } => {
            let iface = resolve_iface(iface)?;
            warn_about_conflicts(&iface);
            let guard = arm_guard(&[]);
            let outcome = wrap("spoof", mac_spoof(&iface, vendor.as_deref(), mac.as_deref()));
            drop(guard);
            outcome?;
            if strict_killswitch {
                activate_strict(&[], false)?;
            }
            Ok(())
        }
        MacAction::Restore { iface } => {
            let iface = resolve_iface(iface)?;
            warn_about_conflicts(&iface);
            wrap("restore", mac_restore(&iface))
        }
        MacAction::Rotate {
            iface,
            min_secs,
            max_secs,
            background,
            stop,
            status,
        } => {
            if stop && status {
                return Err(anyhow::anyhow!("choose either --stop or --status"));
            }
            if stop {
                if wrap("rotate stop", spoof::stop_rotation())? {
                    println!("{}", ok("mac rotation stopped"));
                } else {
                    println!("{}", warn("mac rotation is not running"));
                }
                return Ok(());
            }
            if status {
                match spoof::rotation_status() {
                    Some((pid, iface)) => println!(
                        "{}",
                        note(&format!(
                            "mac rotation running for {} (pid {})",
                            bold_turquoise(&iface),
                            bold_purple(&pid.to_string())
                        ))
                    ),
                    None => println!("{}", note("mac rotation is not running")),
                }
                return Ok(());
            }
            if min_secs == 0 || max_secs < min_secs {
                return Err(anyhow::anyhow!(
                    "invalid interval: min must be >= 1 and upper bound >= min"
                ));
            }
            let iface = resolve_iface(iface)?;
            warn_about_conflicts(&iface);
            if background {
                let exe = std::env::current_exe()?;
                let mut child = std::process::Command::new(exe)
                    .args([
                        "mac",
                        "rotate",
                        "--iface",
                        &iface,
                        "--min-secs",
                        &min_secs.to_string(),
                        "--max-secs",
                        &max_secs.to_string(),
                    ])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()?;
                for _ in 0..40 {
                    if let Some((pid, _)) = spoof::rotation_status() {
                        if pid == child.id() as i32 {
                            println!(
                                "{}",
                                ok(&format!(
                                    "rotation started in background, pid {}",
                                    bold_purple(&pid.to_string())
                                ))
                            );
                            println!("{}", note("stop with: privcrab mac rotate --stop"));
                            return Ok(());
                        }
                    }
                    if let Ok(Some(exit)) = child.try_wait() {
                        return Err(anyhow::anyhow!(
                            "rotation exited before starting: {exit}"
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                let _ = child.kill();
                let _ = child.wait();
                return Err(anyhow::anyhow!("rotation did not start in background"));
            }
            let min = Duration::from_secs(min_secs);
            let max = Duration::from_secs(max_secs);
            wrap("mac rotate", block_on(spoof::rotate(&iface, min, max))?)
        }
        MacAction::ListVendors => {
            println!("{}", bold_crab("vendors available for --vendor:"));
            for name in oui::vendors() {
                println!("  {} {}", turquoise("•"), name);
            }
            Ok(())
        }
        MacAction::ListInterfaces => {
            let list = wrap("list interfaces", list_interfaces_with_mac())?;
            println!("{}", bold_crab("available network interfaces:"));
            for (name, mac) in list {
                println!("  {} {} {}", turquoise("•"), bold_turquoise(&name), green(&mac));
            }
            Ok(())
        }
    }
}

#[cfg(target_os = "linux")]
fn resolve_iface(iface: Option<String>) -> anyhow::Result<String> {
    if let Some(name) = iface {
        return Ok(name);
    }
    let list = list_interfaces_with_mac().map_err(|err| anyhow::anyhow!("{err}"))?;
    if list.is_empty() {
        return Err(anyhow::anyhow!("no network interfaces found"));
    }
    let options: Vec<String> = list
        .into_iter()
        .map(|(name, mac)| format!("{} ({})", name, mac))
        .collect();
    let choice = Select::new("Select an interface:", options)
        .prompt()
        .map_err(|err| anyhow::anyhow!("prompt failed: {err}"))?;
    let name = choice
        .split_whitespace()
        .next()
        .unwrap_or(&choice)
        .to_string();
    Ok(name)
}

#[cfg(target_os = "linux")]
fn mac_spoof(iface: &str, vendor: Option<&str>, mac: Option<&str>) -> Result<(), AppError> {
    let target = match (mac, vendor) {
        (Some(mac), _) => mac.to_string(),
        (None, Some(vendor)) => oui::random_mac_for_vendor(vendor)
            .ok_or_else(|| MacError::InvalidMac(format!("unknown vendor {vendor}")))?,
        (None, None) => oui::random_mac(),
    };
    spoof::spoof(iface, &target)?;
    println!(
        "{}",
        ok(&format!(
            "{} is now {}",
            bold_turquoise(iface),
            green(&target)
        ))
    );
    println!("{}", note("action completed"));
    Ok(())
}

#[cfg(target_os = "linux")]
fn mac_restore(iface: &str) -> Result<(), AppError> {
    if spoof::restore(iface)? {
        println!("{}", ok(&format!("{} restored", bold_turquoise(iface))));
        println!("{}", note("action completed"));
    } else {
        println!("{}", warn("no saved state for mac"));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn run_dns(action: DnsAction) -> anyhow::Result<()> {
    let outcome = run_dns_action(action);
    capdrop::drop_effective();
    outcome
}

#[cfg(target_os = "linux")]
fn run_dns_action(action: DnsAction) -> anyhow::Result<()> {
    match action {
        DnsAction::Set {
            target,
            strict_killswitch,
        } => {
            let proto = target.protocol.get();
            let target = target.resolve()?;
            let guard = arm_guard(&target.ips);
            let applied = match block_on(dns::set(&target, proto)) {
                Ok(result) => wrap("dns set", result),
                Err(err) => Err(err),
            };
            drop(guard);
            applied?;
            if strict_killswitch {
                activate_strict(&[], false)?;
            }
            println!(
                "{}",
                ok(&format!(
                    "dns set to {} over {}",
                    bold_turquoise(&target.name),
                    bold_purple(proto.label())
                ))
            );
            println!("{}", note("action completed"));
            Ok(())
        }
        DnsAction::Restore => {
            if wrap("dns restore", dns::restore())? {
                println!("{}", ok("dns restored"));
                println!("{}", note("action completed"));
            } else {
                println!("{}", warn("no saved state for dns"));
            }
            Ok(())
        }
        DnsAction::Test => {
            let found = wrap("dns test", block_on(dns::test())?)?;
            let list: Vec<String> = found
                .iter()
                .map(|ip| green(&ip.to_string()))
                .collect();
            println!(
                "{}",
                ok(&format!("system resolver answered: {}", list.join(", ")))
            );
            Ok(())
        }
        DnsAction::Proxy { target, port } => {
            let proto = target.protocol.get();
            let target = target.resolve()?;
            wrap("dns proxy", block_on(dns::serve_proxy(&target, proto, port))?)
        }
    }
}

#[cfg(target_os = "linux")]
fn run_hostname(action: HostnameAction) -> anyhow::Result<()> {
    let outcome = run_hostname_action(action);
    capdrop::drop_effective();
    outcome
}

#[cfg(target_os = "linux")]
fn run_hostname_action(action: HostnameAction) -> anyhow::Result<()> {
    match action {
        HostnameAction::Randomize => {
            let name = wrap("randomize", hostname::randomize())?;
            println!(
                "{}",
                ok(&format!("hostname is now {}", bold_purple(&name)))
            );
            println!("{}", note("action completed"));
            Ok(())
        }
        HostnameAction::Restore => {
            if wrap("hostname restore", hostname::restore())? {
                println!("{}", ok("hostname restored"));
                println!("{}", note("action completed"));
            } else {
                println!("{}", warn("no saved state for hostname"));
            }
            Ok(())
        }
    }
}

#[cfg(target_os = "linux")]
fn run_probe(action: ProbeAction) -> anyhow::Result<()> {
    match action {
        ProbeAction::Start { iface } => {
            eprintln!("{}", warn("probe blocker is experimental"));
            eprintln!(
                "{}",
                info("prefer: NetworkManager wifi.scan-rand-mac-address=yes")
            );
            eprintln!(
                "{}",
                info("       or wpa_supplicant mac_addr=1 preassoc_mac_addr=1")
            );
            wrap("probe start", block_on_multi(probe::block::start(&iface))?)?;
            Ok(())
        }
        ProbeAction::Stop { iface } => {
            if wrap("probe stop", probe::block::stop(&iface))? {
                println!(
                    "{}",
                    ok(&format!("{} is back in managed mode", bold_turquoise(&iface)))
                );
                println!("{}", note("action completed"));
            } else {
                println!(
                    "{}",
                    warn(&format!("{} is not in monitor mode", iface))
                );
            }
            Ok(())
        }
        ProbeAction::Status { iface } => {
            let current = wrap("probe status", probe::mode(&iface))?;
            match current {
                Mode::Monitor => println!(
                    "{}",
                    note(&format!("{}: {}", bold_turquoise(&iface), green("monitor")))
                ),
                Mode::Managed => println!(
                    "{}",
                    note(&format!("{}: {}", bold_turquoise(&iface), turquoise("managed")))
                ),
                Mode::Other => println!(
                    "{}",
                    warn(&format!(
                        "{}: not a wireless interface (monitor mode unavailable)",
                        iface
                    ))
                ),
            }
            Ok(())
        }
    }
}

#[cfg(target_os = "linux")]
fn run_service(action: ServiceAction) -> anyhow::Result<()> {
    match action {
        ServiceAction::Install { iface } => {
            let iface = resolve_iface(iface)?;
            wrap("service install", service::install(&iface))?;
            println!("{}", ok("systemd service installed and enabled"));
            println!("{}", note("MAC will be randomized at every boot"));
            Ok(())
        }
        ServiceAction::Remove => {
            if wrap("service remove", service::remove())? {
                println!("{}", ok("systemd service removed"));
                if wrap("mac restore", spoof::restore_pending())? {
                    println!("{}", ok("original MAC restored"));
                } else {
                    println!("{}", warn("no saved MAC state to restore"));
                }
                println!("{}", note("action completed"));
            } else {
                println!("{}", warn("service is not installed"));
            }
            Ok(())
        }
    }
}

#[cfg(target_os = "linux")]
fn arm_guard(allowed: &[std::net::IpAddr]) -> Option<firewall::TransientGuard> {
    match firewall::arm_guard(allowed) {
        Ok(guard) => Some(guard),
        Err(err) => {
            tracing::debug!("leak guard not armed: {err}");
            eprintln!("{}", note(&format!("leak guard not armed: {err}")));
            None
        }
    }
}

#[cfg(target_os = "linux")]
fn activate_strict(allow_iface: &[String], allow_lan: bool) -> anyhow::Result<()> {
    for name in allow_iface {
        if !is_valid_name(name) {
            return Err(anyhow::anyhow!("invalid interface name: {name}"));
        }
    }
    let tunnels = firewall::strict_ifaces(allow_iface);
    wrap("strict killswitch", firewall::apply_strict(&tunnels, allow_lan))?;
    let mut allowed = tunnels.join(", ");
    if allow_lan {
        allowed.push_str(", lan ranges");
    }
    println!(
        "{}",
        ok(&format!("strict killswitch active, allowed interfaces: {allowed}"))
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn run_ipv6(disable: bool, privacy: bool, status: bool) -> anyhow::Result<()> {
    if disable {
        wrap("ipv6 disable", sysctl::ipv6_disable())?;
        println!("{}", ok("ipv6 disabled on all interfaces"));
        println!("{}", note("persisted in /etc/sysctl.d/99-privcrab.conf"));
        return Ok(());
    }
    if privacy {
        wrap("ipv6 privacy", sysctl::ipv6_privacy())?;
        println!("{}", ok("ipv6 privacy addresses enabled (RFC 4941)"));
        println!("{}", note("persisted in /etc/sysctl.d/99-privcrab.conf"));
        return Ok(());
    }
    let _ = status;
    for (key, value) in sysctl::ipv6_status() {
        match value {
            Some(value) => println!("{}", note(&format!("{key} = {}", green(&value)))),
            None => println!("{}", warn(&format!("{key} = unavailable"))),
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn run_ttl(set: Option<u8>) -> anyhow::Result<()> {
    match set {
        Some(value) => {
            wrap("ttl", sysctl::ipv4_ttl(value))?;
            println!(
                "{}",
                ok(&format!(
                    "default ipv4 ttl is now {}",
                    green(&value.to_string())
                ))
            );
            println!("{}", note("persisted in /etc/sysctl.d/99-privcrab.conf"));
        }
        None => match sysctl::current_ttl() {
            Ok(value) => println!("{}", note(&format!("default ipv4 ttl: {}", green(&value)))),
            Err(err) => {
                return Err(anyhow::Error::new(AppError::Sysctl(err)).context("ttl"));
            }
        },
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn run_killswitch(action: KillswitchAction) -> anyhow::Result<()> {
    match action {
        KillswitchAction::Status => {
            if firewall::strict_active() {
                println!("{}", ok("strict killswitch is active"));
            } else {
                println!("{}", note("strict killswitch is not active"));
            }
            if firewall::guard_active() {
                println!("{}", warn("transient leak guard is active"));
            }
            Ok(())
        }
        KillswitchAction::On {
            allow_iface,
            allow_lan,
        } => activate_strict(&allow_iface, allow_lan),
        KillswitchAction::Off => {
            let had_guard = firewall::guard_active();
            let had_strict = wrap("killswitch off", firewall::clear_strict())?;
            if had_guard {
                wrap("guard clear", firewall::clear_guard())?;
            }
            if had_strict {
                println!("{}", ok("strict killswitch removed"));
            } else if had_guard {
                println!("{}", ok("transient leak guard removed"));
            } else {
                println!("{}", note("strict killswitch was not active"));
            }
            Ok(())
        }
    }
}

#[cfg(target_os = "linux")]
fn run_doctor(json: bool) -> anyhow::Result<()> {
    let checks = doctor::checks();
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&checks).context("serialize doctor report")?
        );
    } else {
        doctor::print(&checks);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn run_status(json: bool) -> anyhow::Result<()> {
    let host = nix::unistd::gethostname()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "unknown".to_string());
    let state = wrap("status", backup::load())?;
    let strict = firewall::strict_active();
    let guard = firewall::guard_active();
    let path = std::env::var_os("PRIVCRAB_RESOLV")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/etc/resolv.conf"));
    let mut resolv_error = None;
    let servers = match std::fs::read_to_string(&path) {
        Ok(text) => Some(audit::resolv_nameservers(&text)),
        Err(err) => {
            resolv_error = Some(format!("could not read {}: {err}", path.display()));
            None
        }
    };
    if json {
        let report = serde_json::json!({
            "hostname": host,
            "backups": {
                "mac": &state.mac,
                "hostname": &state.hostname,
                "hosts": state.hosts.is_some(),
                "dns": &state.dns,
            },
            "firewall": {
                "strict": strict,
                "guard": guard,
            },
            "nameservers": servers,
            "resolv_error": resolv_error,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&report).context("serialize status report")?
        );
        return Ok(());
    }
    println!(
        "{}",
        note(&format!("hostname: {}", bold_turquoise(&host)))
    );
    match &state.mac {
        Some(saved) => println!(
            "{}",
            warn(&format!(
                "mac backup pending for {} ({})",
                bold_turquoise(&saved.iface),
                saved.original
            ))
        ),
        None => println!("{}", ok("no mac backup pending")),
    }
    match &state.hostname {
        Some(saved) => println!(
            "{}",
            warn(&format!("hostname backup pending ({})", saved.original))
        ),
        None => println!("{}", ok("no hostname backup pending")),
    }
    match &state.hosts {
        Some(_) => println!("{}", warn("/etc/hosts backup pending")),
        None => println!("{}", ok("no hosts backup pending")),
    }
    match &state.dns {
        Some(saved) => {
            let target = saved
                .iface
                .clone()
                .unwrap_or_else(|| "resolv.conf".to_string());
            let mode = if saved.proxy == Some(true) {
                "local proxy"
            } else {
                "systemd-resolved"
            };
            println!(
                "{}",
                warn(&format!("dns backup pending for {target} ({mode})"))
            );
        }
        None => println!("{}", ok("no dns backup pending")),
    }
    if strict {
        println!("{}", ok("strict killswitch is active"));
    } else {
        println!("{}", note("strict killswitch is not active"));
    }
    if guard {
        println!("{}", warn("transient leak guard is active"));
    }
    match servers {
        Some(servers) if !servers.is_empty() => {
            for server in servers {
                println!("{}", note(&format!("nameserver: {}", green(&server))));
            }
        }
        Some(_) => println!("{}", warn("no nameserver configured")),
        None => println!(
            "{}",
            warn(resolv_error.as_deref().unwrap_or("resolver config unavailable"))
        ),
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn run_dhcp(action: DhcpAction) -> anyhow::Result<()> {
    let DhcpAction::Reset = action;
    let report = wrap("dhcp reset", dhcp::reset())?;
    println!(
        "{}",
        ok(&format!(
            "cleared {} duid file(s) and {} lease file(s)",
            report.removed_duid.len(),
            report.removed_leases.len()
        ))
    );
    if let Some(duid) = report.new_duid {
        println!("{}", note(&format!("new duid: {}", green(&duid))));
    } else {
        println!(
            "{}",
            note("no dhcpcd state directory found, nothing to regenerate")
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn run_audit(offline: bool, json: bool) -> anyhow::Result<()> {
    if !offline {
        return Err(anyhow::anyhow!("audit only runs offline, pass --offline"));
    }
    let report = wrap("audit", audit::inspect())?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).context("serialize audit report")?
        );
    } else {
        audit::print(&report);
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn run_audit(_offline: bool, _json: bool) -> anyhow::Result<()> {
    Err(anyhow::anyhow!("audit is only available on Linux"))
}
