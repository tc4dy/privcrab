#![cfg(target_os = "linux")]

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::time::Duration;

use privcrab::config::{DnsBackup, State};
use privcrab::error::ServiceError;
use privcrab::modules::audit::{
    parse_default_routes, parse_default_routes_v6, parse_hex_ip, parse_sockets, resolv_nameservers,
};
use privcrab::modules::dhcp::{generate_duid, reset_in};
use privcrab::modules::firewall::{
    iptables_setup, iptables_teardown, nft_clear_script, nft_guard_script, nft_strict_script,
    strict_ifaces,
};
use privcrab::modules::hostname::rewrite_hosts_line;
use privcrab::modules::mac::spoof::rotation_delay;
use privcrab::modules::sysctl::{key_path, merge_sysctl, valid_key, valid_value};

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("privcrab-hardening-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}

#[test]
fn guard_ruleset_is_default_drop_with_loopback_and_provider() {
    let script = nft_guard_script(&[IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]);
    assert!(script.contains("table inet privcrab_guard"));
    assert!(script.contains("policy drop"));
    assert!(script.contains("oifname \"lo\" accept"));
    assert!(script.contains("ip daddr { 1.1.1.1 } accept"));
    assert!(!script.contains("ip6 daddr"));
}

#[test]
fn strict_ruleset_allows_only_loopback_and_tunnels() {
    let tunnels = vec!["tun0".to_string(), "wg0".to_string()];
    let script = nft_strict_script(&tunnels, false);
    assert!(script.contains("table inet privcrab"));
    assert!(script.contains("policy drop"));
    assert!(script.contains("oifname { \"tun0\", \"wg0\" } accept"));
    assert!(!script.contains("established"));
    assert!(!script.contains("192.168.0.0/16"));
}

#[test]
fn strict_ruleset_can_allow_private_lan_ranges() {
    let tunnels = vec!["wg0".to_string()];
    let script = nft_strict_script(&tunnels, true);
    assert!(script.contains("ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } accept"));
    assert!(script.contains("ip6 daddr { fc00::/7, fe80::/10 } accept"));
}

#[test]
fn strict_interface_list_keeps_extra_interfaces() {
    let list = strict_ifaces(&["eth9".to_string(), "wg0".to_string()]);
    assert!(list.contains(&"eth9".to_string()));
    assert!(list.contains(&"wg0".to_string()));
    assert_eq!(list.iter().filter(|name| *name == "eth9").count(), 1);
}

#[test]
fn clear_script_deletes_requested_table() {
    assert_eq!(
        nft_clear_script("privcrab_guard"),
        "table inet privcrab_guard\ndelete table inet privcrab_guard\n"
    );
}

#[test]
fn iptables_setup_returns_chain_and_drop_rule() {
    let rules = iptables_setup(
        "PRIVCRAB-OUT",
        &[IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))],
        &["wg0".to_string()],
        false,
    );
    assert_eq!(rules[0], vec!["-N", "PRIVCRAB-OUT"]);
    assert_eq!(rules[1], vec!["-F", "PRIVCRAB-OUT"]);
    assert!(rules.iter().any(|r| r.contains(&"9.9.9.9".to_string())));
    assert!(rules.iter().any(|r| r.contains(&"wg0".to_string())));
    assert!(!rules.iter().any(|r| r.contains(&"192.168.0.0/16".to_string())));
    let last = rules.last().unwrap();
    assert_eq!(&last[..3], &["-I", "OUTPUT", "1"]);
    assert_eq!(rules[rules.len() - 2], vec!["-A", "PRIVCRAB-OUT", "-j", "DROP"]);
    let lan_rules = iptables_setup("PRIVCRAB-OUT", &[], &[], true);
    assert!(lan_rules
        .iter()
        .any(|r| r.contains(&"192.168.0.0/16".to_string())));
    let teardown = iptables_teardown("PRIVCRAB-OUT");
    assert_eq!(teardown[0], vec!["-D", "OUTPUT", "-j", "PRIVCRAB-OUT"]);
    assert_eq!(teardown[2], vec!["-X", "PRIVCRAB-OUT"]);
}

#[test]
fn sysctl_merge_updates_existing_keys_and_appends_new_ones() {
    let existing = "# local settings\nnet.ipv4.ip_forward = 1\nnet.ipv6.conf.all.disable_ipv6 = 0\n";
    let merged = merge_sysctl(
        existing,
        &[
            ("net.ipv6.conf.all.disable_ipv6", "1"),
            ("net.ipv4.ip_default_ttl", "128"),
        ],
    );
    assert_eq!(
        merged,
        "# local settings\nnet.ipv4.ip_forward = 1\nnet.ipv6.conf.all.disable_ipv6 = 1\nnet.ipv4.ip_default_ttl = 128\n"
    );
}

#[test]
fn sysctl_merge_handles_missing_file_and_repeated_keys() {
    let merged = merge_sysctl("", &[("net.ipv4.ip_default_ttl", "64")]);
    assert_eq!(merged, "net.ipv4.ip_default_ttl = 64\n");
    let once = merge_sysctl(&merged, &[("net.ipv4.ip_default_ttl", "128")]);
    assert_eq!(once, "net.ipv4.ip_default_ttl = 128\n");
}

#[test]
fn sysctl_keys_and_values_are_sanitized() {
    assert_eq!(key_path("net.ipv6.conf.all.disable_ipv6"), "/proc/sys/net/ipv6/conf/all/disable_ipv6");
    assert!(valid_key("net.ipv4.ip_default_ttl"));
    assert!(!valid_key("net.ipv4.ip_default_ttl\nfoo"));
    assert!(!valid_key("net..ipv4/../../etc"));
    assert!(!valid_key("net..ipv4"));
    assert!(!valid_key(".net.ipv4"));
    assert!(!valid_key("net.ipv4."));
    assert!(!valid_key("net.ipv4.ip-forward"));
    assert!(valid_value("128"));
    assert!(valid_value("-1"));
    assert!(!valid_value("1; rm -rf /"));
    assert!(!valid_value("1\n2"));
    assert!(!valid_value(""));
}

#[test]
fn duid_is_uuid_based_and_hex_encoded() {
    let first = generate_duid();
    let second = generate_duid();
    assert_eq!(first.len(), 36);
    assert!(first.starts_with("0004"));
    assert!(first.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    assert_ne!(first, second);
}

#[test]
fn dhcp_reset_clears_duids_and_leases_and_writes_new_duid() {
    let root = scratch("dhcp");
    let dhcpcd = root.join("dhcpcd");
    let leases = root.join("NetworkManager");
    fs::create_dir_all(&dhcpcd).unwrap();
    fs::create_dir_all(&leases).unwrap();
    fs::write(dhcpcd.join("duid"), "00010001aabb").unwrap();
    fs::write(dhcpcd.join("custom.duid"), "0003000102").unwrap();
    fs::write(dhcpcd.join("keep.txt"), "keep").unwrap();
    fs::write(leases.join("internal-abc.lease"), "lease").unwrap();
    fs::write(leases.join("config.ini"), "keep").unwrap();
    let report = reset_in(&[dhcpcd.as_path()], &[leases.as_path()]).unwrap();
    assert_eq!(report.removed_duid.len(), 2);
    assert_eq!(report.removed_leases.len(), 1);
    assert!(dhcpcd.join("keep.txt").exists());
    assert!(leases.join("config.ini").exists());
    assert!(!leases.join("internal-abc.lease").exists());
    let fresh = fs::read_to_string(dhcpcd.join("duid")).unwrap();
    assert_eq!(fresh.trim(), report.new_duid.unwrap());
    assert!(fresh.trim().starts_with("0004"));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn dhcp_reset_writes_the_same_duid_to_every_dhcpcd_directory() {
    let root = scratch("dhcp-dual");
    let first = root.join("dhcpcd");
    let second = root.join("dhcpcd5");
    fs::create_dir_all(&first).unwrap();
    fs::create_dir_all(&second).unwrap();
    fs::write(first.join("duid"), "00010001aabb").unwrap();
    let report = reset_in(&[first.as_path(), second.as_path()], &[]).unwrap();
    let written_first = fs::read_to_string(first.join("duid")).unwrap();
    let written_second = fs::read_to_string(second.join("duid")).unwrap();
    assert_eq!(written_first, written_second);
    assert_eq!(written_first.trim(), report.new_duid.unwrap());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn dhcp_reset_ignores_missing_directories() {
    let root = scratch("dhcp-empty");
    let missing = root.join("absent");
    let report = reset_in(&[missing.as_path()], &[missing.as_path()]).unwrap();
    assert!(!report.changed());
}

#[test]
fn hosts_line_is_replaced_in_place_and_appended_when_absent() {
    let original = "127.0.0.1\tlocalhost\n127.0.1.1\toldbox oldbox.local\n::1\tlocalhost\n";
    let updated = rewrite_hosts_line(original, "quiet-node-a3f2");
    assert_eq!(
        updated,
        "127.0.0.1\tlocalhost\n127.0.1.1\tquiet-node-a3f2\n::1\tlocalhost\n"
    );
    let bare = "127.0.0.1 localhost\n";
    let added = rewrite_hosts_line(bare, "fresh-host");
    assert_eq!(added, "127.0.0.1 localhost\n127.0.1.1\tfresh-host\n");
    let once = rewrite_hosts_line(&updated, "second-name");
    assert_eq!(once.matches("127.0.1.1").count(), 1);
    assert!(once.contains("second-name"));
    let duplicated = "127.0.0.1 localhost\n127.0.1.1\toldbox oldbox.local\n127.0.1.1\tstale\n";
    let cleaned = rewrite_hosts_line(duplicated, "quiet-node-a3f2");
    assert_eq!(
        cleaned,
        "127.0.0.1 localhost\n127.0.1.1\tquiet-node-a3f2\n"
    );
}

#[test]
fn audit_decodes_proc_addresses() {
    assert_eq!(
        parse_hex_ip("0100007F:0050", false),
        Some((IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 80))
    );
    assert_eq!(
        parse_hex_ip("00000000000000000000000001000000:1F90", true),
        Some((IpAddr::V6(Ipv6Addr::LOCALHOST), 8080))
    );
    assert_eq!(parse_hex_ip("0100007F", false), None);
    assert_eq!(parse_hex_ip("0100007F:ZZZZ", false), None);
}

#[test]
fn audit_parses_listening_tcp_sockets_only() {
    let table = concat!(
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n",
        "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345\n",
        "   1: 0100007F:9C40 0100007F:1F90 01 00000000:00000000 00:00000000 00000000     0        0 12346\n",
        "   2: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12347\n",
    );
    let found = parse_sockets("tcp", table, true);
    assert_eq!(found.len(), 2);
    assert_eq!(found[0].port, 8080);
    assert!(found[0].addr.is_loopback());
    assert_eq!(found[0].inode, Some(12345));
    assert_eq!(found[0].process, None);
    assert_eq!(found[1].port, 22);
    assert!(found[1].addr.is_unspecified());
    let udp = concat!(
        "   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n",
        " 10: 0100007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 12348 2 0 0\n",
    );
    let bound = parse_sockets("udp", udp, false);
    assert_eq!(bound.len(), 1);
    assert_eq!(bound[0].port, 53);
}

#[test]
fn audit_parses_default_routes() {
    let table = concat!(
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n",
        "wlan0\t0002A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n",
        "wlan0\t00000000\t0102A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n",
    );
    let routes = parse_default_routes(table);
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].iface, "wlan0");
    assert_eq!(routes[0].gateway, Some(Ipv4Addr::new(192, 168, 2, 1)));
    assert_eq!(routes[0].metric, 600);
}

#[test]
fn audit_parses_ipv6_default_routes() {
    let table = concat!(
        "00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 00000400 00000001 00000000 00000003     eth0\n",
        "fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001     eth0\n",
    );
    assert_eq!(parse_default_routes_v6(table), vec!["eth0".to_string()]);
}

#[test]
fn audit_reads_nameservers_only() {
    let text = "# generated\nsearch lan\nnameserver 127.0.0.1\nnameserver 1.1.1.1\noptions edns0\n";
    assert_eq!(resolv_nameservers(text), vec!["127.0.0.1", "1.1.1.1"]);
    assert!(resolv_nameservers("nameserver\n").is_empty());
}

#[test]
fn legacy_state_without_new_fields_still_parses() {
    let legacy = r#"{"mac":null,"hostname":{"original":"box"},"dns":{"resolv_contents":"nameserver 1.1.1.1\n","iface":null,"kind":0}}"#;
    let state = State::from_json(legacy).unwrap();
    assert!(state.hosts.is_none());
    assert_eq!(state.dns.unwrap().proxy, None);
    let dns = DnsBackup::default();
    assert_eq!(dns.proxy, None);
}

#[test]
fn service_install_rejects_invalid_interface_before_touching_system() {
    let err = privcrab::modules::service::install("bad/iface").unwrap_err();
    assert!(matches!(err, ServiceError::InvalidInterface(_)));
    let err = privcrab::modules::service::install("").unwrap_err();
    assert!(matches!(err, ServiceError::InvalidInterface(_)));
}

#[test]
fn rotation_delay_stays_within_bounds_and_varies() {
    let low = Duration::from_secs(10);
    let high = Duration::from_secs(20);
    let mut seen = std::collections::HashSet::new();
    for _ in 0..200 {
        let delay = rotation_delay(low, high);
        assert!(delay >= low && delay <= high);
        seen.insert(delay.as_secs());
    }
    assert!(seen.len() > 1);
    assert_eq!(rotation_delay(Duration::from_secs(7), Duration::from_secs(7)), Duration::from_secs(7));
}
