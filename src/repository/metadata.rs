use std::collections::BTreeMap;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use crate::config::{package_name, safe_component};
use crate::validation::{dependencies::Requirement, versions::Version};

pub type Members = BTreeMap<String, Vec<u8>>;

#[derive(Debug)]
pub struct Package {
    pub directory: String,
    pub name: String,
    pub version: Version,
    pub version_text: String,
    pub arch: String,
    pub filename: String,
    pub sha256: String,
    pub size: u64,
    pub depends: Vec<Requirement>,
    pub provides: Vec<Requirement>,
    pub conflicts: Vec<Requirement>,
    pub replaces: Vec<Requirement>,
    pub members: Members,
}

impl Package {
    pub fn parse(directory: String, members: Members) -> Result<Self> {
        let mut fields = BTreeMap::new();
        for kind in ["desc", "depends"] {
            let Some(data) = members.get(kind) else {
                continue;
            };
            let data = std::str::from_utf8(data).context("invalid UTF-8 metadata")?;
            for section in data.split("\n\n").filter(|s| !s.trim().is_empty()) {
                let mut lines = section.lines();
                let key = lines.next().unwrap_or_default();
                ensure!(
                    key.len() > 2 && key.starts_with('%') && key.ends_with('%'),
                    "invalid metadata section {key:?}"
                );
                ensure!(
                    fields.insert(key, lines.collect::<Vec<_>>()).is_none(),
                    "duplicate metadata field {key}"
                );
            }
        }
        let one = |key| match fields.get(key).map(Vec::as_slice) {
            Some([value]) if !value.is_empty() => Ok(*value),
            _ => bail!("expected a single {key} value"),
        };
        let requirements = |key| {
            fields
                .get(key)
                .into_iter()
                .flatten()
                .map(|value| Requirement::parse(value))
                .collect::<Result<Vec<_>>>()
        };
        let name = one("%NAME%")?;
        let arch = one("%ARCH%")?;
        let filename = one("%FILENAME%")?;
        let version = one("%VERSION%")?;
        let checksum = one("%SHA256SUM%")?;
        let size = one("%CSIZE%")?
            .parse::<u64>()
            .context("invalid package size")?;
        ensure!(package_name(name), "invalid package name {name:?}");
        ensure!(safe_component(arch), "invalid architecture {arch:?}");
        ensure!(
            safe_component(filename) && valid_package_filename(filename),
            "invalid package filename {filename:?}"
        );
        ensure!(
            checksum.len() == 64 && checksum.bytes().all(|c| c.is_ascii_hexdigit()),
            "invalid SHA-256 for {name}"
        );
        ensure!(size > 0, "invalid size for {name}");
        Ok(Self {
            directory,
            name: name.into(),
            version: version.parse().context("invalid package version")?,
            version_text: version.into(),
            arch: arch.into(),
            filename: filename.into(),
            sha256: checksum.to_ascii_lowercase(),
            size,
            depends: requirements("%DEPENDS%")?,
            provides: requirements("%PROVIDES%")?,
            conflicts: requirements("%CONFLICTS%")?,
            replaces: requirements("%REPLACES%")?,
            members,
        })
    }

    pub fn same_binary(&self, other: &Self) -> bool {
        self.name == other.name
            && self.version_text == other.version_text
            && self.arch == other.arch
            && self.filename == other.filename
            && self.sha256 == other.sha256
            && self.size == other.size
    }
}

fn valid_package_filename(name: &str) -> bool {
    name.rsplit_once(".pkg.tar").is_some_and(|(stem, suffix)| {
        !stem.is_empty()
            && (suffix.is_empty()
                || suffix
                    .strip_prefix('.')
                    .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric())))
    })
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Route {
    pub name: String,
    pub version: String,
    pub architecture: String,
    pub filename: String,
    pub sha256: String,
    pub size: u64,
    pub source: String,
    pub mirrors: Vec<String>,
}
