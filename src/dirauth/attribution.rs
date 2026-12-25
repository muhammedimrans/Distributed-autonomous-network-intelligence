//! ADR 0010 — DirAuth-side AS / hosting-provider / country attribution.
//!
//! Each Admin DA looks every relay's advertised endpoint IP up in its own
//! local snapshot dataset (never a live third-party query, ADR 0010 §3) and
//! votes the result as `network_attribution`; `consensus::aggregate` keeps a
//! tuple only when ≥ k votes agree on it (§4). Clients then enforce
//! diversity rules 4/5 and the guard/exit country rule from the consensus.
//!
//! # Dataset format
//!
//! Plain text, one network per line, `#` comments and blank lines ignored:
//!
//! ```text
//! network,as_number,provider,country
//! 192.0.2.0/24,64500,Example Hosting,DE
//! 2001:db8::/32,64501,Example v6 Net,NL
//! ```
//!
//! The provider is everything between the second and the last comma, so a
//! provider name may itself contain commas. Operators can produce this from
//! Team Cymru / GeoLite2-class data (`scripts/build_attribution_dataset.py`).
//! A row that does not validate (bad prefix, ASN 0, country not two
//! uppercase letters) is skipped: the relay is then *unknown* on this axis,
//! which is safe — an entry is never emitted partially (ADR 0010 §2).

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

use super::vote::{RelayListing, RelayNetworkInfo};

/// `(as_number, provider, country)`.
pub type Attribution = (u32, String, String);

/// A loaded snapshot, indexed for longest-prefix lookup.
#[derive(Debug, Default, Clone)]
pub struct AttributionDataset {
    /// prefix length → masked network → row
    v4: BTreeMap<u8, HashMap<u32, Attribution>>,
    v6: BTreeMap<u8, HashMap<u128, Attribution>>,
    rows: usize,
    skipped: usize,
}

fn mask_v4(ip: u32, len: u8) -> u32 {
    if len == 0 {
        0
    } else {
        ip & (u32::MAX << (32 - u32::from(len)))
    }
}

fn mask_v6(ip: u128, len: u8) -> u128 {
    if len == 0 {
        0
    } else {
        ip & (u128::MAX << (128 - u32::from(len)))
    }
}

fn valid_country(c: &str) -> bool {
    c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase())
}

impl AttributionDataset {
    /// Parse a dataset. Never fails: malformed rows are counted and skipped.
    pub fn parse(text: &str) -> Self {
        let mut ds = Self::default();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with("network,") {
                continue;
            }
            if ds.insert_row(line).is_none() {
                ds.skipped += 1;
            }
        }
        ds
    }

    /// Load a dataset file.
    pub fn load(path: &std::path::Path) -> std::io::Result<Self> {
        Ok(Self::parse(&std::fs::read_to_string(path)?))
    }

    fn insert_row(&mut self, line: &str) -> Option<()> {
        let (cidr, rest) = line.split_once(',')?;
        let (asn, rest) = rest.split_once(',')?;
        let (provider, country) = rest.rsplit_once(',')?;
        let (net, len) = cidr.trim().split_once('/')?;
        let len: u8 = len.trim().parse().ok()?;
        let asn: u32 = asn.trim().parse().ok().filter(|a| *a != 0)?;
        let country = country.trim();
        if !valid_country(country) {
            return None;
        }
        let row = (asn, provider.trim().to_string(), country.to_string());
        match net.trim().parse::<IpAddr>().ok()? {
            IpAddr::V4(a) if len <= 32 => {
                let m = mask_v4(u32::from(a), len);
                self.v4.entry(len).or_default().insert(m, row);
            }
            IpAddr::V6(a) if len <= 128 => {
                let m = mask_v6(u128::from(a), len);
                self.v6.entry(len).or_default().insert(m, row);
            }
            _ => return None,
        }
        self.rows += 1;
        Some(())
    }

    /// Longest-prefix match for `ip`.
    pub fn lookup(&self, ip: IpAddr) -> Option<&Attribution> {
        match ip {
            IpAddr::V4(a) => {
                let ip = u32::from(a);
                self.v4
                    .iter()
                    .rev()
                    .find_map(|(len, t)| t.get(&mask_v4(ip, *len)))
            }
            IpAddr::V6(a) => {
                if let Some(v4) = a.to_ipv4_mapped() {
                    return self.lookup(IpAddr::V4(v4));
                }
                let ip = u128::from(a);
                self.v6
                    .iter()
                    .rev()
                    .find_map(|(len, t)| t.get(&mask_v6(ip, *len)))
            }
        }
    }

    /// `(rows loaded, rows skipped)`.
    pub fn stats(&self) -> (usize, usize) {
        (self.rows, self.skipped)
    }
}

/// The IP a relay is attributed by: its first IPv4 endpoint, else its first
/// endpoint of any family (ADR 0010 §1 — the relay's own signed endpoint).
pub fn attribution_ip(listing: &RelayListing) -> Option<IpAddr> {
    let ips: Vec<IpAddr> = listing
        .endpoints
        .iter()
        .filter_map(|e| e.ip.parse().ok())
        .collect();
    ips.iter().find(|ip| ip.is_ipv4()).or(ips.first()).copied()
}

/// ADR 0010 §6: a relay is looked up again only when it is new or its
/// endpoint IP changed. Reloading the dataset clears the cache.
#[derive(Debug, Default)]
pub struct Attributor {
    dataset: AttributionDataset,
    cache: HashMap<String, (IpAddr, Option<Attribution>)>,
    lookups: u64,
}

impl Attributor {
    pub fn new(dataset: AttributionDataset) -> Self {
        Self {
            dataset,
            ..Self::default()
        }
    }

    /// This DA's `network_attribution` for `relays`: one entry per relay
    /// whose IP resolves, sorted by fingerprint (ADR 0010 §2).
    pub fn attribute(&mut self, relays: &[RelayListing]) -> Vec<RelayNetworkInfo> {
        let mut out = Vec::new();
        for r in relays {
            let Some(ip) = attribution_ip(r) else {
                continue;
            };
            let hit = match self.cache.get(&r.fingerprint) {
                Some((cached_ip, a)) if *cached_ip == ip => a.clone(),
                _ => {
                    self.lookups += 1;
                    let a = self.dataset.lookup(ip).cloned();
                    self.cache.insert(r.fingerprint.clone(), (ip, a.clone()));
                    a
                }
            };
            if let Some((as_number, provider, country)) = hit {
                out.push(RelayNetworkInfo {
                    fingerprint: r.fingerprint.clone(),
                    as_number,
                    provider,
                    country,
                });
            }
        }
        // Bound the cache to relays still being voted on.
        let live: std::collections::HashSet<&str> =
            relays.iter().map(|r| r.fingerprint.as_str()).collect();
        self.cache.retain(|fp, _| live.contains(fp.as_str()));
        out.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
        out
    }
}

#[cfg(any(test, feature = "internals"))]
impl Attributor {
    /// Swap in a refreshed snapshot.
    pub fn reload(&mut self, dataset: AttributionDataset) {
        self.dataset = dataset;
        self.cache.clear();
    }

    /// Fresh dataset lookups performed so far (cache misses).
    pub fn lookups(&self) -> u64 {
        self.lookups
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DATA: &str = "\
# sample
network,as_number,provider,country
192.0.2.0/24,64500,Example Hosting,DE
192.0.2.128/25,64502,More, Specific, Inc.,FR
198.51.100.0/24,64501,,NL
203.0.113.0/24,0,Zero ASN,DE
203.0.113.0/25,64503,Bad Country,de
2001:db8::/32,64510,V6 Net,SE
not a row
";

    fn listing(fp: &str, ips: &[&str]) -> RelayListing {
        let mut l: RelayListing = serde_json::from_value(serde_json::json!({
            "fingerprint": fp, "roles": [], "identity": [],
            "onion_keys": {"x25519": "", "ml_kem_768": ""},
            "endpoints": [], "capabilities": [],
            "exit_policy": {"allow": [], "deny": []},
            "bandwidth": {"advertised_mbps": 0, "measured_mbps": 0},
            "family": [], "contact": "",
            "stake": {"amount": "0", "locked_until": "", "proof": ""},
            "version": "", "published": ""
        }))
        .unwrap();
        l.endpoints = ips
            .iter()
            .map(|ip| crate::descriptor::Endpoint {
                transport: "udp".into(),
                ip: (*ip).into(),
                port: 1,
                family: if ip.contains(':') { "ipv6" } else { "ipv4" }.into(),
            })
            .collect();
        l
    }

    #[test]
    fn parse_skips_invalid_rows_and_keeps_valid_ones() {
        let d = AttributionDataset::parse(DATA);
        assert_eq!(
            d.stats(),
            (4, 3),
            "zero ASN, lowercase country, garbage skipped"
        );
    }

    #[test]
    fn longest_prefix_wins_and_provider_may_contain_commas_or_be_empty() {
        let d = AttributionDataset::parse(DATA);
        let at = |s: &str| d.lookup(s.parse().unwrap()).cloned();
        assert_eq!(
            at("192.0.2.5"),
            Some((64500, "Example Hosting".into(), "DE".into()))
        );
        assert_eq!(
            at("192.0.2.200"),
            Some((64502, "More, Specific, Inc.".into(), "FR".into()))
        );
        assert_eq!(at("198.51.100.9"), Some((64501, "".into(), "NL".into())));
        assert_eq!(at("203.0.113.1"), None, "invalid rows never match");
        assert_eq!(
            at("2001:db8::1"),
            Some((64510, "V6 Net".into(), "SE".into()))
        );
        assert_eq!(
            at("::ffff:192.0.2.5"),
            at("192.0.2.5"),
            "v4-mapped v6 uses the v4 table"
        );
        assert_eq!(at("10.0.0.1"), None, "unknown stays unknown");
    }

    #[test]
    fn attribute_prefers_ipv4_sorts_and_omits_unknown_relays() {
        let mut a = Attributor::new(AttributionDataset::parse(DATA));
        let relays = vec![
            listing("b2:bb", &["2001:db8::5", "198.51.100.7"]),
            listing("b2:aa", &["192.0.2.9"]),
            listing("b2:cc", &["10.9.9.9"]),
            listing("b2:dd", &["2001:db8::9"]),
        ];
        let out = a.attribute(&relays);
        let fps: Vec<&str> = out.iter().map(|e| e.fingerprint.as_str()).collect();
        assert_eq!(
            fps,
            ["b2:aa", "b2:bb", "b2:dd"],
            "sorted, unknown omitted entirely"
        );
        assert_eq!(out[1].as_number, 64501, "IPv4 endpoint preferred");
        assert_eq!(out[2].country, "SE", "IPv6-only relay attributed by IPv6");
    }

    #[test]
    fn lookup_happens_again_only_on_new_relay_or_ip_change() {
        let mut a = Attributor::new(AttributionDataset::parse(DATA));
        let mut relays = vec![listing("b2:aa", &["192.0.2.9"])];
        a.attribute(&relays);
        a.attribute(&relays);
        assert_eq!(a.lookups(), 1, "unchanged IP: cached");
        relays[0] = listing("b2:aa", &["198.51.100.1"]);
        let out = a.attribute(&relays);
        assert_eq!(a.lookups(), 2, "IP changed: looked up again");
        assert_eq!(out[0].country, "NL", "relocation simply updates the tuple");
        a.reload(AttributionDataset::parse(DATA));
        a.attribute(&relays);
        assert_eq!(a.lookups(), 3, "a refreshed dataset starts a fresh cache");
    }

    #[test]
    fn cache_is_bounded_to_relays_still_voted_on() {
        let mut a = Attributor::new(AttributionDataset::parse(DATA));
        a.attribute(&[
            listing("b2:aa", &["192.0.2.9"]),
            listing("b2:bb", &["192.0.2.10"]),
        ]);
        a.attribute(&[listing("b2:aa", &["192.0.2.9"])]);
        assert_eq!(a.cache.len(), 1);
    }
}
