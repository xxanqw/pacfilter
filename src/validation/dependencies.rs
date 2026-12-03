use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};

use anyhow::{Context, Result, bail, ensure};

use crate::{
    config::{Validation, package_name, patterns},
    repository::filter::Candidate,
};

use super::versions::{Version, compare, compare_without_release};

#[derive(Clone, Debug)]
pub struct Requirement {
    pub name: String,
    constraint: Option<(&'static str, Version)>,
    text: String,
}

impl Requirement {
    pub fn parse(text: &str) -> Result<Self> {
        let offset = text.find(['<', '=', '>']);
        let (name, constraint) = if let Some(offset) = offset {
            let (name, rest) = text.split_at(offset);
            let op = [">=", "<=", "=", ">", "<"]
                .into_iter()
                .find(|op| rest.starts_with(op))
                .context("invalid dependency operator")?;
            let version = rest[op.len()..]
                .parse()
                .with_context(|| format!("invalid dependency version in {text}"))?;
            (name, Some((op, version)))
        } else {
            (text, None)
        };
        ensure!(package_name(name), "invalid dependency name {name:?}");
        Ok(Self {
            name: name.into(),
            constraint,
            text: text.into(),
        })
    }

    fn accepts(&self, version: Option<&Version>) -> bool {
        match (&self.constraint, version) {
            (None, _) => true,
            (Some((op, required)), Some(found)) => {
                let order = compare(found, required);
                match *op {
                    "=" => order == Ordering::Equal,
                    ">" => order == Ordering::Greater,
                    ">=" => order != Ordering::Less,
                    "<" => order == Ordering::Less,
                    "<=" => order != Ordering::Greater,
                    _ => unreachable!(),
                }
            }
            (Some(_), None) => false,
        }
    }

    pub fn matches(&self, candidate: &Candidate) -> bool {
        let package = &candidate.package;
        (self.name == package.name && self.accepts(Some(&package.version)))
            || package
                .provides
                .iter()
                .any(|provided| self.matches_provide(provided))
    }

    fn matches_provide(&self, provided: &Self) -> bool {
        self.name == provided.name
            && self.accepts(
                provided
                    .constraint
                    .as_ref()
                    .and_then(|(op, version)| (*op == "=").then_some(version)),
            )
    }
}

pub fn resolve<'a>(
    selected: &mut BTreeMap<&'a str, &'a Candidate>,
    available: &[&'a Candidate],
    config: &Validation,
) -> Result<()> {
    let external = patterns(&config.external)?;
    let required = patterns(&config.required)?;
    let mut packages = selected.values().copied().collect::<Vec<_>>();
    let mut providers: HashMap<&str, Vec<&Candidate>> = HashMap::new();
    let mut candidates: HashMap<&str, Vec<&Candidate>> = HashMap::new();
    let mut declared: HashMap<&str, Vec<&Candidate>> = HashMap::new();
    for &candidate in available {
        for name in std::iter::once(candidate.package.name.as_str()).chain(
            candidate
                .package
                .provides
                .iter()
                .map(|provided| provided.name.as_str()),
        ) {
            if candidate.explicit {
                declared.entry(name).or_default().push(candidate);
            }
            if config.include_dependencies {
                candidates.entry(name).or_default().push(candidate);
            }
        }
    }
    for &candidate in &packages {
        add_providers(&mut providers, candidate);
    }
    let mut index = 0;
    while let Some(&candidate) = packages.get(index) {
        index += 1;
        for dependency in &candidate.package.depends {
            let current = providers
                .get(dependency.name.as_str())
                .map(Vec::as_slice)
                .unwrap_or_default();
            if current.iter().any(|provider| dependency.matches(provider)) {
                continue;
            }
            let managed = !current.is_empty()
                || required.is_match(&dependency.name)
                || declared.contains_key(dependency.name.as_str())
                || config
                    .group
                    .iter()
                    .any(|group| group.packages.contains(&dependency.name));
            if !managed && external.is_match(&dependency.name) {
                continue;
            }
            // Only choose a source for a new name. Never silently replace a priority winner.
            if let Some(provider) = candidates
                .get(dependency.name.as_str())
                .into_iter()
                .flatten()
                .copied()
                .find(|provider| {
                    !selected.contains_key(provider.package.name.as_str())
                        && dependency.matches(provider)
                })
            {
                selected.insert(&provider.package.name, provider);
                add_providers(&mut providers, provider);
                packages.push(provider);
                continue;
            }
            let found = current
                .iter()
                .map(|provider| {
                    format!(
                        "{} {}",
                        provider.package.name, provider.package.version_text
                    )
                })
                .collect::<Vec<_>>()
                .join(", ");
            bail!(
                "{} {} requires {}; {}",
                candidate.package.name,
                candidate.package.version_text,
                dependency.text,
                if found.is_empty() {
                    "no selected provider and dependency is not external".into()
                } else {
                    format!("selected {found}")
                }
            );
        }
    }
    for &candidate in &packages {
        for conflict in &candidate.package.conflicts {
            if let Some(other) = providers
                .get(conflict.name.as_str())
                .into_iter()
                .flatten()
                .find(|other| {
                    other.package.name != candidate.package.name && conflict.matches(other)
                })
            {
                bail!(
                    "{} conflicts with selected {} ({})",
                    candidate.package.name,
                    other.package.name,
                    conflict.text
                );
            }
        }
        for replacement in &candidate.package.replaces {
            if let Some(other) = selected.get(replacement.name.as_str()).filter(|other| {
                other.package.name != candidate.package.name
                    && replacement.accepts(Some(&other.package.version))
            }) {
                bail!(
                    "{} replaces selected {} ({})",
                    candidate.package.name,
                    other.package.name,
                    replacement.text
                );
            }
        }
    }

    for group in &config.group {
        let members = group
            .packages
            .iter()
            .map(|name| {
                selected.get(name.as_str()).with_context(|| {
                    format!("synchronization group {} is missing {name}", group.name)
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let first = &members[0].package;
        if group.same_version {
            for other in members.iter().skip(1) {
                let other = &other.package;
                let comparator = if group.ignore_pkgrel {
                    compare_without_release
                } else {
                    compare
                };
                ensure!(
                    comparator(&first.version, &other.version) == Ordering::Equal,
                    "synchronization group {} requires matching versions: {} {} vs {} {}",
                    group.name,
                    first.name,
                    first.version_text,
                    other.name,
                    other.version_text
                );
            }
        }
    }
    Ok(())
}

fn add_providers<'a>(
    providers: &mut HashMap<&'a str, Vec<&'a Candidate>>,
    candidate: &'a Candidate,
) {
    for name in std::iter::once(candidate.package.name.as_str()).chain(
        candidate
            .package
            .provides
            .iter()
            .map(|provide| provide.name.as_str()),
    ) {
        providers.entry(name).or_default().push(candidate);
    }
}
