#![cfg(target_os = "linux")]

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use nix::unistd::geteuid;

struct Namespace {
    name: String,
    state: PathBuf,
}

impl Namespace {
    fn try_create(tag: &str) -> Option<Namespace> {
        if !geteuid().is_root() {
            eprintln!("skipping netns test {tag}: root is required");
            return None;
        }
        let ip_ok = Command::new("ip")
            .arg("-V")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(false);
        if !ip_ok {
            eprintln!("skipping netns test {tag}: iproute2 is missing");
            return None;
        }
        let name = format!("privcrab-{}-{}", tag, std::process::id());
        let added = Command::new("ip").args(["netns", "add", &name]).output();
        if !matches!(&added, Ok(out) if out.status.success()) {
            eprintln!("skipping netns test {tag}: cannot create netns");
            return None;
        }
        let state = std::env::temp_dir().join(format!("{name}-state.json"));
        let _ = fs::remove_file(&state);
        let ns = Namespace { name, state };
        if !ns.ip(&["link", "add", "dummy0", "type", "dummy"]).status.success() {
            eprintln!("skipping netns test {tag}: dummy link unavailable");
            return None;
        }
        if !ns.ip(&["link", "set", "dummy0", "up"]).status.success() {
            eprintln!("skipping netns test {tag}: cannot bring dummy link up");
            return None;
        }
        Some(ns)
    }

    fn ip(&self, args: &[&str]) -> Output {
        Command::new("ip")
            .args(["netns", "exec", &self.name, "ip"])
            .args(args)
            .output()
            .expect("ip binary")
    }

    fn privcrab_env(&self, args: &[&str], envs: &[(&str, String)]) -> Output {
        let mut command = Command::new("ip");
        command
            .args(["netns", "exec", &self.name, "env"])
            .arg(format!("PRIVCRAB_STATE={}", self.state.display()))
            .arg("PRIVCRAB_NO_HOOKS=1");
        for (key, value) in envs {
            command.arg(format!("{key}={value}"));
        }
        command
            .arg(env!("CARGO_BIN_EXE_privcrab"))
            .args(args)
            .output()
            .expect("privcrab binary")
    }

    fn privcrab(&self, args: &[&str]) -> Output {
        self.privcrab_env(args, &[])
    }

    fn ups(&self, link: &str) -> bool {
        self.ip(&["link", "set", link, "up"]).status.success()
    }

    fn address(&self) -> Option<String> {
        let out = self.ip(&["-o", "link", "show", "dummy0"]);
        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let words: Vec<&str> = text.split_whitespace().collect();
        let index = words.iter().position(|word| *word == "ether")?;
        words.get(index + 1).map(|mac| mac.to_string())
    }
}

impl Drop for Namespace {
    fn drop(&mut self) {
        let _ = Command::new("ip").args(["netns", "del", &self.name]).output();
        let _ = fs::remove_file(&self.state);
        let bak = self.state.with_extension("json.bak");
        let _ = fs::remove_file(bak);
    }
}

#[test]
fn dummy_interface_mac_roundtrip_in_netns() {
    let Some(ns) = Namespace::try_create("mac") else {
        return;
    };
    let original = match ns.address() {
        Some(mac) => mac,
        None => panic!("dummy0 has no readable address"),
    };
    let out = ns.privcrab(&[
        "mac",
        "spoof",
        "--iface",
        "dummy0",
        "--mac",
        "02:aa:bb:cc:dd:ee",
    ]);
    assert!(
        out.status.success(),
        "spoof failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        ns.address().as_deref(),
        Some("02:aa:bb:cc:dd:ee"),
        "interface address did not change"
    );
    let saved = fs::read_to_string(&ns.state).expect("state file missing");
    assert!(saved.contains(&original));
    assert!(saved.contains("dummy0"));

    let out = ns.privcrab(&["mac", "restore", "--iface", "dummy0"]);
    assert!(
        out.status.success(),
        "restore failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(ns.address(), Some(original));
    let after = fs::read_to_string(&ns.state).unwrap_or_default();
    assert!(!after.contains("\"mac\": {"));
}

#[test]
fn corrupt_state_file_is_preserved_in_netns() {
    let Some(ns) = Namespace::try_create("corrupt") else {
        return;
    };
    fs::write(&ns.state, "{ definitely not json").unwrap();
    let out = ns.privcrab(&["mac", "restore", "--iface", "dummy0"]);
    assert!(
        out.status.success(),
        "restore aborted on corrupt state: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let bak = ns.state.with_extension("json.bak");
    assert!(bak.exists(), "corrupt state was not moved aside");
    assert_eq!(fs::read_to_string(&bak).unwrap(), "{ definitely not json");
}

#[test]
fn dns_rollback_restores_resolv_conf_in_netns() {
    let Some(ns) = Namespace::try_create("dns") else {
        return;
    };
    assert!(ns.ups("lo"), "cannot bring loopback up");
    let resolv = std::env::temp_dir().join(format!("{}-resolv.conf", ns.name));
    let original = "nameserver 192.0.2.1\nsearch example.test\n";
    fs::write(&resolv, original).unwrap();
    let out = ns.privcrab_env(
        &["dns", "set", "--provider", "cloudflare", "--protocol", "doh"],
        &[("PRIVCRAB_RESOLV", resolv.display().to_string())],
    );
    assert!(
        !out.status.success(),
        "dns set unexpectedly succeeded without an upstream route"
    );
    assert_eq!(
        fs::read_to_string(&resolv).unwrap_or_default(),
        original,
        "resolv.conf was not rolled back"
    );
    let after = fs::read_to_string(&ns.state).unwrap_or_default();
    let state = privcrab::config::State::from_json(&after).unwrap_or_default();
    assert!(state.dns.is_none(), "dns backup was not cleared after rollback");
    let _ = fs::remove_file(&resolv);
}

#[test]
fn offline_audit_runs_inside_namespace() {
    let Some(ns) = Namespace::try_create("audit") else {
        return;
    };
    let out = ns.privcrab(&["audit", "--offline"]);
    assert!(
        out.status.success(),
        "audit failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("no IPv4 default route"));
    let out = ns.privcrab(&["audit"]);
    assert!(!out.status.success());
}
