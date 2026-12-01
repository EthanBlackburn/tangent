//! The files a kept pipeline's enrichment tables read, fetched for it: an
//! address's country and its network's owner (GeoLite2), and the ranges
//! that say an address is a cloud's, a datacenter's, a VPN's or a Tor exit
//! (`networks.csv`). `tangent up` and `tangent watch cloud` write a config
//! that names them under `data/`, and without them a connection's owner and
//! country are left out of what the judge reads.
//!
//! They are fetched when a watch starts and again once they are a week
//! old. A file that cannot be fetched is said and the watch goes on with
//! the one it has, or without: the tables answer nothing for what is
//! missing.
//!
//! GeoLite2 is MaxMind's, from the P3TERX mirror of it on GitHub, as
//! `examples/enrich/setup.sh` takes it when no MaxMind key is set. The
//! ranges are each provider's own publication, and X4BNet's lists.

use anyhow::{Context, Result};
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::Path;
use std::time::{Duration, SystemTime};

/// A file is fetched again once it is this old.
const FRESH_FOR: Duration = Duration::from_secs(7 * 24 * 3600);
/// No one file is waited for longer than this: a watch starts either way.
const WAIT: Duration = Duration::from_secs(90);

const GEOLITE: [(&str, &str); 2] = [
    (
        "GeoLite2-Country.mmdb",
        "https://github.com/P3TERX/GeoLite.mmdb/releases/latest/download/GeoLite2-Country.mmdb",
    ),
    (
        "GeoLite2-ASN.mmdb",
        "https://github.com/P3TERX/GeoLite.mmdb/releases/latest/download/GeoLite2-ASN.mmdb",
    ),
];

/// How a published list names its ranges.
enum Shape {
    /// JSON: lists of entries under these keys, a range in each of these
    /// fields of an entry.
    Json(&'static [(&'static str, &'static [&'static str])]),
    /// A range a line.
    Lines,
}

/// The lists `networks.csv` is made of, each with the label its ranges
/// get. In this order, which is the order a lookup answers them in: a
/// provider's own ranges, then the broad datacenter list, VPN, Tor.
const RANGES: [(&str, &str, Shape); 7] = [
    (
        "aws",
        "https://ip-ranges.amazonaws.com/ip-ranges.json",
        Shape::Json(&[("prefixes", &["ip_prefix"]), ("ipv6_prefixes", &["ipv6_prefix"])]),
    ),
    (
        "gcp",
        "https://www.gstatic.com/ipranges/cloud.json",
        Shape::Json(&[("prefixes", &["ipv4Prefix", "ipv6Prefix"])]),
    ),
    ("cloudflare", "https://www.cloudflare.com/ips-v4", Shape::Lines),
    ("cloudflare", "https://www.cloudflare.com/ips-v6", Shape::Lines),
    (
        "datacenter",
        "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv4.txt",
        Shape::Lines,
    ),
    (
        "vpn",
        "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt",
        Shape::Lines,
    ),
    ("tor", "https://check.torproject.org/torbulkexitlist", Shape::Lines),
];

/// Whether `path` is there and was written within [`FRESH_FOR`].
fn fresh(path: &Path) -> bool {
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|at| SystemTime::now().duration_since(at).ok())
        .is_some_and(|age| age < FRESH_FOR)
}

/// `bytes` as the file at `path`, whole or not at all: a pipeline that
/// starts meanwhile reads the old file or the new one.
fn put(path: &Path, bytes: &[u8]) -> Result<()> {
    let part = path.with_extension(format!("{}.part", std::process::id()));
    std::fs::write(&part, bytes).with_context(|| format!("writing {}", part.display()))?;
    std::fs::rename(&part, path).with_context(|| format!("writing {}", path.display()))
}

/// A range as the runtime's `cidr` table reads one, or nothing: an address
/// with its prefix length, or an address alone.
fn range(text: &str) -> Option<&str> {
    let text = text.trim();
    let (address, length) = match text.split_once('/') {
        Some((address, length)) => (address, Some(length)),
        None => (text, None),
    };
    let address: IpAddr = address.parse().ok()?;
    let most = if address.is_ipv4() { 32 } else { 128 };
    match length.map(str::parse::<u8>) {
        Some(Ok(length)) if length <= most => Some(text),
        Some(_) => None,
        None => Some(text),
    }
}

/// The ranges in what a list published, by its shape.
fn ranges(body: &str, shape: &Shape) -> Vec<String> {
    match shape {
        Shape::Lines => body
            .lines()
            .filter(|line| !line.trim_start().starts_with('#'))
            .filter_map(range)
            .map(str::to_string)
            .collect(),
        Shape::Json(lists) => {
            let Ok(doc) = serde_json::from_str::<serde_json::Value>(body) else {
                return Vec::new();
            };
            let mut found = Vec::new();
            for (key, fields) in *lists {
                for entry in doc[*key].as_array().into_iter().flatten() {
                    for field in *fields {
                        if let Some(range) = entry[*field].as_str().and_then(range) {
                            found.push(range.to_string());
                        }
                    }
                }
            }
            found
        }
    }
}

/// `networks.csv` from each list's ranges: `prefix,label`, the labels in
/// the order given, a range once under each.
fn networks(lists: &[(&str, Vec<String>)]) -> String {
    let mut out = String::from(
        "# Built by tangent from each provider's published ranges; labels answer in this order.\nprefix,label\n",
    );
    let mut seen: BTreeSet<(&str, &str)> = BTreeSet::new();
    for (label, found) in lists {
        for range in found {
            if seen.insert((*label, range.as_str())) {
                out.push_str(&format!("{range},{label}\n"));
            }
        }
    }
    out
}

async fn body(client: &reqwest::Client, url: &str) -> Result<Vec<u8>> {
    let resp = client.get(url).send().await?.error_for_status()?;
    Ok(resp.bytes().await.with_context(|| format!("reading {url}"))?.to_vec())
}

/// Fetches into `dir` what is missing from it or a week old. Never an
/// error: what could not be fetched is logged, and the watch starts.
pub async fn fetch(dir: &Path) {
    let stale: Vec<&(&str, &str)> = GEOLITE.iter().filter(|(name, _)| !fresh(&dir.join(name))).collect();
    let csv = dir.join("networks.csv");
    if stale.is_empty() && fresh(&csv) {
        return;
    }
    if let Err(e) = std::fs::create_dir_all(dir) {
        tracing::warn!("the enrichment tables' files are not fetched: {}: {e}", dir.display());
        return;
    }
    let client = match reqwest::Client::builder()
        .user_agent(format!("tangent/{}", env!("CARGO_PKG_VERSION")))
        .timeout(WAIT)
        .build()
    {
        Ok(client) => client,
        Err(e) => {
            tracing::warn!("the enrichment tables' files are not fetched: {e}");
            return;
        }
    };
    for (name, url) in stale {
        match body(&client, url).await {
            Ok(bytes) => match put(&dir.join(name), &bytes) {
                Ok(()) => tracing::info!(file = name, bytes = bytes.len(), "fetched an enrichment table's file"),
                Err(e) => tracing::warn!("{name} is not written: {e:#}"),
            },
            Err(e) => tracing::warn!("{name} is not fetched, and its table goes on with what it has: {e:#}"),
        }
    }
    if fresh(&csv) {
        return;
    }
    let mut lists = Vec::new();
    let mut missed = Vec::new();
    for (label, url, shape) in &RANGES {
        match body(&client, url).await {
            Ok(bytes) => lists.push((*label, ranges(&String::from_utf8_lossy(&bytes), shape))),
            Err(e) => missed.push(format!("{label} ({e:#})")),
        }
    }
    // One list short, the file there is says more than a new one would.
    if !missed.is_empty() && csv.exists() {
        tracing::warn!("networks.csv is kept as it is: not fetched: {}", missed.join("; "));
        return;
    }
    if !missed.is_empty() {
        tracing::warn!("networks.csv is written without: {}", missed.join("; "));
    }
    let count: usize = lists.iter().map(|(_, found)| found.len()).sum();
    match put(&csv, networks(&lists).as_bytes()) {
        Ok(()) => tracing::info!(file = "networks.csv", ranges = count, "built an enrichment table's file"),
        Err(e) => tracing::warn!("networks.csv is not written: {e:#}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A list's ranges are read by its shape, and what is not a range is
    /// left out. The file has each range once under a label, the labels in
    /// the lists' order.
    #[test]
    fn networks_is_each_list_s_ranges_under_its_label() {
        let aws = r#"{"prefixes": [{"ip_prefix": "192.0.2.0/24"}, {"ip_prefix": "not a range"}],
            "ipv6_prefixes": [{"ipv6_prefix": "2001:db8::/32"}]}"#;
        let found = ranges(aws, &Shape::Json(&[("prefixes", &["ip_prefix"]), ("ipv6_prefixes", &["ipv6_prefix"])]));
        assert_eq!(found, ["192.0.2.0/24", "2001:db8::/32"]);
        let tor = "# exits\n198.51.100.7\n198.51.100.7\n\n203.0.113.0/33\nhello\n";
        let exits = ranges(tor, &Shape::Lines);
        assert_eq!(exits, ["198.51.100.7", "198.51.100.7"]);
        let csv = networks(&[("aws", found), ("tor", exits)]);
        assert_eq!(
            csv.lines().skip(1).collect::<Vec<_>>(),
            ["prefix,label", "192.0.2.0/24,aws", "2001:db8::/32,aws", "198.51.100.7,tor"]
        );
        assert_eq!(ranges("not json", &Shape::Json(&[("prefixes", &["ip_prefix"])])), Vec::<String>::new());
    }

    /// A file is fetched again only once it is a week old, and one that is
    /// written is written whole.
    #[test]
    fn a_file_is_fresh_for_a_week() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("networks.csv");
        assert!(!fresh(&path));
        put(&path, b"prefix,label\n").unwrap();
        assert!(fresh(&path));
        assert_eq!(std::fs::read(&path).unwrap(), b"prefix,label\n");
        let old = SystemTime::now() - FRESH_FOR - Duration::from_secs(60);
        std::fs::File::options().write(true).open(&path).unwrap().set_modified(old).unwrap();
        assert!(!fresh(&path));
        // nothing is left beside it
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
