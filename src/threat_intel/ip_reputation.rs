use std::net::IpAddr;
use std::path::Path;

use anyhow::{Context, bail};

// every tag for a listed address starts with this
pub const LISTED_TAG: &str = "listed address";

// a network and why it is on the list
struct Entry {
    network: IpAddr,
    prefix: u32,
    label: String,
}

// addresses and networks with a bad reputation
pub struct IpReputationDb {
    entries: Vec<Entry>,
}

// the ranges reserved for documentation. they never appear in real traffic, so the sample logs can
// use them as attackers without accusing anybody. real lists are loaded from a file
const DEMO_NETWORKS: &[&str] = &["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"];

impl IpReputationDb {
    pub fn new() -> Self {
        let entries = DEMO_NETWORKS
            .iter()
            .map(|network| {
                parse_entry(&format!("{network} demo range")).expect("valid built in list")
            })
            .collect();
        Self { entries }
    }

    // one address or cidr per line, optionally followed by a label. "#" starts a comment, which
    // is the format most public blocklists already use
    pub fn load(&mut self, path: &Path) -> anyhow::Result<usize> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read reputation list {}", path.display()))?;
        self.extend(&text)
    }

    fn extend(&mut self, text: &str) -> anyhow::Result<usize> {
        let before = self.entries.len();
        for (number, line) in text.lines().enumerate() {
            let line = line.split(['#', ';']).next().unwrap_or("").trim();
            if !line.is_empty() {
                self.entries
                    .push(parse_entry(line).with_context(|| format!("line {}", number + 1))?);
            }
        }
        Ok(self.entries.len() - before)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn lookup(&self, ip: &str) -> Option<String> {
        // ipv4 clients of a dual stack socket are logged as ::ffff:1.2.3.4
        let ip = ip.parse::<IpAddr>().ok()?.to_canonical();
        self.entries.iter().find(|e| contains(e, ip)).map(|e| format!("{LISTED_TAG}: {}", e.label))
    }
}

impl Default for IpReputationDb {
    fn default() -> Self {
        Self::new()
    }
}

fn parse_entry(line: &str) -> anyhow::Result<Entry> {
    let (target, label) =
        line.split_once(|c: char| c.is_whitespace() || c == ',').unwrap_or((line, ""));
    let (address, prefix) = match target.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix)),
        None => (target, None),
    };
    let network: IpAddr =
        address.parse().with_context(|| format!("\"{target}\" is not an address"))?;
    let bits = if network.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix {
        Some(p) => p.parse().with_context(|| format!("bad prefix in \"{target}\""))?,
        None => bits,
    };
    if prefix == 0 || prefix > bits {
        bail!("prefix out of range in \"{target}\"");
    }
    let label = label.trim_matches(|c: char| c.is_whitespace() || c == ',');
    Ok(Entry {
        network,
        prefix,
        label: if label.is_empty() { "reputation list".into() } else { label.into() },
    })
}

fn contains(entry: &Entry, ip: IpAddr) -> bool {
    match (entry.network, ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            (a.to_bits() ^ b.to_bits()).leading_zeros() >= entry.prefix
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            (a.to_bits() ^ b.to_bits()).leading_zeros() >= entry.prefix
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demo_ranges_are_listed_by_default() {
        let db = IpReputationDb::new();
        assert_eq!(db.lookup("203.0.113.42").as_deref(), Some("listed address: demo range"));
        assert!(db.lookup("::ffff:203.0.113.42").is_some());
        for clean in ["8.8.8.8", "10.0.0.1", "2001:db8::1", "not an ip", ""] {
            assert!(db.lookup(clean).is_none(), "{clean}");
        }
    }

    #[test]
    fn loads_addresses_and_networks() {
        let mut db = IpReputationDb::new();
        let added = db
            .extend("# my list\n5.6.7.8, botnet\n5.7.0.0/16 scanner # seen often\n\n2001:db8:bad::/48\n")
            .unwrap();
        assert_eq!(added, 3);
        assert_eq!(db.lookup("5.6.7.8").as_deref(), Some("listed address: botnet"));
        assert_eq!(db.lookup("5.7.200.1").as_deref(), Some("listed address: scanner"));
        assert!(db.lookup("2001:db8:bad::1").is_some());
        assert!(db.lookup("5.8.0.1").is_none());
    }

    #[test]
    fn says_which_line_is_wrong() {
        for bad in ["1.2.3.4\nnope", "1.2.3.4\n1.2.3.0/33", "1.2.3.4\n0.0.0.0/0"] {
            let error = IpReputationDb::new().extend(bad).unwrap_err();
            assert!(error.to_string().contains("line 2"), "{bad}");
        }
    }
}
