use std::net::{IpAddr, Ipv4Addr};
use std::sync::OnceLock;

#[derive(Debug, Clone)]
pub struct Provider {
    pub name: String,
    pub doh_url: String,
    pub doh_port: u16,
    pub dot_host: String,
    pub dot_port: u16,
    pub ips: Vec<IpAddr>,
}

impl Provider {
    pub fn doh_host(&self) -> &str {
        self.doh_url
            .trim_start_matches("https://")
            .split('/')
            .next()
            .unwrap_or(&self.doh_url)
    }
}

fn ip(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

fn builtin() -> Vec<Provider> {
    vec![
        Provider {
            name: "cloudflare".to_string(),
            doh_url: "https://cloudflare-dns.com/dns-query".to_string(),
            doh_port: 443,
            dot_host: "one.one.one.one".to_string(),
            dot_port: 853,
            ips: vec![ip(1, 1, 1, 1), ip(1, 0, 0, 1)],
        },
        Provider {
            name: "quad9".to_string(),
            doh_url: "https://dns.quad9.net/dns-query".to_string(),
            doh_port: 443,
            dot_host: "dns.quad9.net".to_string(),
            dot_port: 853,
            ips: vec![ip(9, 9, 9, 9), ip(149, 112, 112, 112)],
        },
        Provider {
            name: "nextdns".to_string(),
            doh_url: "https://dns.nextdns.io/dns-query".to_string(),
            doh_port: 443,
            dot_host: "dns.nextdns.io".to_string(),
            dot_port: 853,
            ips: vec![ip(45, 90, 28, 0), ip(45, 90, 30, 0)],
        },
    ]
}

static PROVIDERS: OnceLock<Vec<Provider>> = OnceLock::new();

pub fn providers() -> &'static [Provider] {
    PROVIDERS.get_or_init(builtin)
}

pub fn find(name: &str) -> Option<&'static Provider> {
    providers()
        .iter()
        .find(|provider| provider.name.eq_ignore_ascii_case(name))
}
