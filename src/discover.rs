use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rand::Rng;

const RESOLVERS_GLOBAL: &str = include_str!("../data/resolvers/global.txt");
const RESOLVERS_CN: &str = include_str!("../data/resolvers/cn.txt");
const RESOLVERS_IR: &str = include_str!("../data/resolvers/ir.txt");
const RESOLVERS_RU: &str = include_str!("../data/resolvers/ru.txt");

const RANGES_CN: &str = include_str!("../data/ranges/cn.txt");
const RANGES_IR: &str = include_str!("../data/ranges/ir.txt");
const RANGES_RU: &str = include_str!("../data/ranges/ru.txt");

/// Persists verified resolver addresses (`ip:port`) across tunnel runs.
pub trait ResolverCache: Send + Sync + 'static {
    fn load(&self) -> Vec<String>;
    fn store(&self, resolvers: &[String]);
}

#[derive(Clone)]
pub struct Discovery {
    pub enabled: bool,
    pub country: String,
    pub candidates: Vec<String>,
    pub sample_ranges: usize,
    pub want: usize,
    pub concurrency: usize,
    pub pace: Duration,
    pub cache: Option<Arc<dyn ResolverCache>>,
    pub no_bundled: bool,
}

impl Default for Discovery {
    fn default() -> Self {
        Self {
            enabled: false,
            country: String::new(),
            candidates: Vec::new(),
            sample_ranges: 0,
            want: 16,
            concurrency: 16,
            pace: Duration::from_millis(20),
            cache: None,
            no_bundled: false,
        }
    }
}

impl Discovery {
    pub fn apply_defaults(&mut self) {
        if self.want == 0 {
            self.want = 16;
        }
        if self.concurrency == 0 {
            self.concurrency = 16;
        }
        if self.pace.is_zero() {
            self.pace = Duration::from_millis(20);
        }
        self.country = self.country.trim().to_ascii_lowercase();
    }

    pub fn candidate_list(&self) -> Vec<SocketAddr> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        let mut add = |specs: &[String]| {
            for s in specs {
                if let Ok(sa) = parse_resolver_addr(s)
                    && seen.insert(sa)
                {
                    out.push(sa);
                }
            }
        };

        if let Some(cache) = &self.cache {
            add(&cache.load());
        }
        add(&self.candidates);
        if self.no_bundled {
            return out;
        }
        add(&system_resolvers());
        if !self.country.is_empty()
            && let Some(list) = bundled_resolvers(&self.country)
        {
            add(&parse_text_list(list));
        }
        add(&parse_text_list(RESOLVERS_GLOBAL));
        if !self.country.is_empty()
            && self.sample_ranges > 0
            && let Some(ranges_txt) = bundled_ranges(&self.country)
        {
            add(&sample_ipv4_ranges(
                &parse_text_list(ranges_txt),
                self.sample_ranges,
            ));
        }
        out
    }
}

pub fn parse_resolver_addr(s: &str) -> Result<SocketAddr, String> {
    let trimmed = s.trim();
    if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        let ip = unmap_ip(sa.ip());
        return Ok(SocketAddr::new(ip, sa.port()));
    }
    let bare = trimmed.trim_matches(['[', ']']);
    let ip: IpAddr = bare
        .parse()
        .map_err(|e| format!("invalid resolver '{s}': {e}"))?;
    Ok(SocketAddr::new(unmap_ip(ip), 53))
}

fn unmap_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

fn bundled_resolvers(cc: &str) -> Option<&'static str> {
    match cc {
        "cn" => Some(RESOLVERS_CN),
        "ir" => Some(RESOLVERS_IR),
        "ru" => Some(RESOLVERS_RU),
        "global" => Some(RESOLVERS_GLOBAL),
        _ => None,
    }
}

fn bundled_ranges(cc: &str) -> Option<&'static str> {
    match cc {
        "cn" => Some(RANGES_CN),
        "ir" => Some(RANGES_IR),
        "ru" => Some(RANGES_RU),
        _ => None,
    }
}

pub fn parse_text_list(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(ToString::to_string)
        .collect()
}

pub fn system_resolvers() -> Vec<String> {
    let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        if fields.next() == Some("nameserver")
            && let Some(raw_ip) = fields.next()
            && let Ok(ip) = raw_ip.parse::<IpAddr>()
        {
            out.push(SocketAddr::new(unmap_ip(ip), 53).to_string());
        }
    }
    out
}

pub fn sample_ipv4_ranges(specs: &[String], want: usize) -> Vec<String> {
    let mut prefixes: Vec<(u32, u8)> = Vec::new();
    for s in specs {
        let Some((ip_s, bits_s)) = s.trim().split_once('/') else {
            continue;
        };
        let Ok(v4) = ip_s.parse::<Ipv4Addr>() else {
            continue;
        };
        let Ok(bits) = bits_s.parse::<u8>() else {
            continue;
        };
        if bits > 30 {
            continue;
        }
        let mask = if bits == 0 { 0 } else { !0u32 << (32 - bits) };
        prefixes.push((u32::from(v4) & mask, bits));
    }
    if prefixes.is_empty() || want == 0 {
        return Vec::new();
    }
    const RUN: u32 = 4;
    let mut rng = rand::thread_rng();
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(want);
    for _ in 0..(want.saturating_mul(4)) {
        if out.len() >= want {
            break;
        }
        let (base, bits) = prefixes[rng.gen_range(0..prefixes.len())];
        let size = 1u64 << (32 - bits);
        if size < u64::from(RUN + 2) {
            continue;
        }
        let max_off = (size - u64::from(RUN) - 1) as u32;
        let off = 1 + rng.gen_range(0..max_off);
        for k in 0..RUN {
            if out.len() >= want {
                break;
            }
            let addr = Ipv4Addr::from(base.wrapping_add(off).wrapping_add(k));
            if seen.insert(addr) {
                out.push(SocketAddr::new(IpAddr::V4(addr), 53).to_string());
            }
        }
    }
    out
}
