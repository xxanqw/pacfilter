use std::{
    collections::HashSet,
    fs,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use globset::{Glob, GlobSet, GlobSetBuilder};
use reqwest::Url;
use serde::Deserialize;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub server: Server,
    #[serde(default)]
    pub sync: Sync,
    #[serde(default)]
    pub cache: Cache,
    #[serde(default)]
    pub validation: Validation,
    pub signing: Option<Signing>,
    #[serde(rename = "source")]
    pub sources: Vec<Source>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Server {
    pub listen: SocketAddr,
    pub repository: String,
    pub delivery: Delivery,
    pub max_requests: usize,
    #[serde(deserialize_with = "duration")]
    pub request_timeout: Duration,
    #[serde(deserialize_with = "size")]
    pub max_package_size: u64,
}

impl Default for Server {
    fn default() -> Self {
        Self {
            listen: (Ipv4Addr::LOCALHOST, 8080).into(),
            repository: "pacfilter".into(),
            delivery: Delivery::Proxy,
            max_requests: 16,
            request_timeout: Duration::from_secs(300),
            max_package_size: 4 * 1024 * 1024 * 1024,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Delivery {
    #[default]
    Proxy,
    Redirect,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Sync {
    #[serde(deserialize_with = "duration")]
    pub interval: Duration,
    pub state_dir: PathBuf,
    pub keep_last_good: bool,
    pub retain_snapshots: usize,
    #[serde(deserialize_with = "duration")]
    pub timeout: Duration,
    #[serde(deserialize_with = "size")]
    pub max_download: u64,
    #[serde(deserialize_with = "size")]
    pub max_unpacked: u64,
}

impl Default for Sync {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(1800),
            state_dir: "/var/lib/pacfilter".into(),
            keep_last_good: true,
            retain_snapshots: 3,
            timeout: Duration::from_secs(60),
            max_download: 64 * 1024 * 1024,
            max_unpacked: 2 * 1024 * 1024 * 1024,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Cache {
    pub enabled: bool,
    #[serde(deserialize_with = "size")]
    pub max_size: u64,
}

impl Default for Cache {
    fn default() -> Self {
        Self {
            enabled: false,
            max_size: 2 * 1024 * 1024 * 1024,
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Validation {
    pub external: Vec<String>,
    pub required: Vec<String>,
    pub include_dependencies: bool,
    pub group: Vec<Group>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    pub name: String,
    pub packages: Vec<String>,
    #[serde(default)]
    pub same_version: bool,
    #[serde(default)]
    pub ignore_pkgrel: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signing {
    pub homedir: PathBuf,
    pub key: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub name: String,
    pub url: Option<String>,
    #[serde(default)]
    pub mirrors: Vec<String>,
    #[serde(default)]
    pub priority: i32,
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
    pub keyring: Option<PathBuf>,
}

impl Source {
    pub fn urls(&self) -> Result<Vec<Url>> {
        self.url
            .iter()
            .chain(&self.mirrors)
            .map(|raw| {
                let mut url =
                    Url::parse(raw).with_context(|| format!("invalid URL for {}", self.name))?;
                ensure!(
                    matches!(url.scheme(), "http" | "https")
                        && url.host().is_some()
                        && url.username().is_empty()
                        && url.password().is_none()
                        && url.query().is_none()
                        && url.fragment().is_none(),
                    "{}: expected a plain HTTP(S) repository base URL",
                    self.name
                );
                if !url.path().ends_with('/') {
                    url.path_segments_mut()
                        .map_err(|()| anyhow::anyhow!("invalid repository base"))?
                        .push("");
                }
                Ok(url)
            })
            .collect()
    }
}

impl Config {
    pub fn read(path: &Path) -> Result<Self> {
        let contents =
            fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        let config: Self =
            toml::from_str(&contents).with_context(|| format!("parse {}", path.display()))?;
        config.check()?;
        Ok(config)
    }

    fn check(&self) -> Result<()> {
        ensure!(
            identifier(&self.server.repository),
            "invalid repository name"
        );
        ensure!(
            !self.sources.is_empty() && self.sources.len() <= 32,
            "configure 1 to 32 sources"
        );
        ensure!(
            (2..=10).contains(&self.sync.retain_snapshots)
                && self.sync.max_download > 0
                && self.sync.max_unpacked >= self.sync.max_download
                && !self.sync.interval.is_zero()
                && !self.sync.timeout.is_zero(),
            "invalid sync interval, timeout, size limits or snapshot retention (2–10)"
        );
        ensure!(
            (1..=1024).contains(&self.server.max_requests)
                && self.server.max_package_size > 0
                && !self.server.request_timeout.is_zero(),
            "invalid HTTP request limits"
        );
        ensure!(
            !self.cache.enabled
                || (self.server.delivery == Delivery::Proxy && self.cache.max_size > 0),
            "the package cache needs proxy delivery and a nonzero max_size"
        );
        if let Some(signing) = &self.signing {
            ensure!(
                signing.homedir.is_absolute() && !signing.key.trim().is_empty(),
                "signing needs an absolute GPG home and a key"
            );
        }
        let mut names = HashSet::new();
        for source in &self.sources {
            ensure!(
                identifier(&source.name) && names.insert(&source.name),
                "invalid or duplicate source {}",
                source.name
            );
            ensure!(
                (1..=16).contains(&source.urls()?.len()),
                "{}: configure 1 to 16 mirror URLs",
                source.name
            );
            if let Some(keyring) = &source.keyring {
                ensure!(
                    keyring.is_absolute(),
                    "{}: keyring path must be absolute",
                    source.name
                );
            }
            patterns(&source.allow)?;
            patterns(&source.deny)?;
        }
        patterns(&self.validation.external)?;
        patterns(&self.validation.required)?;
        let mut groups = HashSet::new();
        for group in &self.validation.group {
            ensure!(
                identifier(&group.name)
                    && groups.insert(&group.name)
                    && group.packages.len() >= 2
                    && (!group.ignore_pkgrel || group.same_version)
                    && group.packages.iter().all(|p| package_name(p))
                    && group.packages.iter().collect::<HashSet<_>>().len() == group.packages.len(),
                "invalid synchronization group {}",
                group.name
            );
        }
        Ok(())
    }
}

pub fn patterns(values: &[String]) -> Result<GlobSet> {
    let mut builder = GlobSetBuilder::new();
    for value in values {
        builder.add(Glob::new(value).with_context(|| format!("invalid glob {value}"))?);
    }
    Ok(builder.build()?)
}

pub fn identifier(name: &str) -> bool {
    name.len() <= 100
        && name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
}

pub fn package_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with(['-', '.'])
        && safe_component(name)
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"@_+.-".contains(&c))
}

pub fn safe_component(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !matches!(name, "." | "..")
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"@_+.-:~".contains(&c))
}

fn duration<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Duration, D::Error> {
    humantime::parse_duration(&String::deserialize(d)?).map_err(serde::de::Error::custom)
}

fn size<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    let value = String::deserialize(d)?;
    let value = value.trim();
    let (number, factor) = [
        ("GiB", 1 << 30),
        ("MiB", 1 << 20),
        ("KiB", 1 << 10),
        ("B", 1),
    ]
    .into_iter()
    .find_map(|(unit, factor)| {
        value
            .strip_suffix(unit)
            .map(|number| (number.trim(), factor))
    })
    .unwrap_or((value, 1));
    number
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(factor))
        .ok_or_else(|| {
            serde::de::Error::custom("expected a whole number of bytes, KiB, MiB or GiB")
        })
}
