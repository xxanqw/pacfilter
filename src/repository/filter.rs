use std::collections::{BTreeMap, HashSet};

use anyhow::{Result, ensure};

use crate::{
    config::{Config, Source, package_name, patterns},
    validation::dependencies,
};

use super::metadata::{Package, Route};

pub struct Candidate {
    pub package: Package,
    pub source: usize,
    pub explicit: bool,
}

pub fn candidates(
    source: &Source,
    index: usize,
    packages: Vec<Package>,
    include_deps: bool,
) -> Result<Vec<Candidate>> {
    let allow = patterns(&source.allow)?;
    let deny = patterns(&source.deny)?;
    let mut names = HashSet::new();
    let mut result = Vec::new();
    for package in packages {
        ensure!(
            names.insert(package.name.clone()),
            "{} contains duplicate package {}",
            source.name,
            package.name
        );
        let explicit = allow.is_match(&package.name);
        let denied = deny.is_match(&package.name);
        if !denied && (explicit || include_deps) {
            result.push(Candidate {
                package,
                source: index,
                explicit,
            });
        }
    }
    for name in source
        .allow
        .iter()
        .filter(|name| package_name(name) && !deny.is_match(name))
    {
        ensure!(
            names.contains(name),
            "{}: explicitly allowed package {name} is missing",
            source.name
        );
    }
    Ok(result)
}

pub fn select(config: &Config, candidates: Vec<Candidate>) -> Result<Vec<Candidate>> {
    let mut available = candidates.iter().collect::<Vec<_>>();
    available.sort_by(|a, b| {
        config.sources[b.source]
            .priority
            .cmp(&config.sources[a.source].priority)
            .then(a.source.cmp(&b.source))
            .then(a.package.name.cmp(&b.package.name))
    });
    let mut selected = BTreeMap::new();
    for candidate in available
        .iter()
        .copied()
        .filter(|candidate| candidate.explicit)
    {
        selected
            .entry(candidate.package.name.as_str())
            .or_insert(candidate);
    }
    dependencies::resolve(&mut selected, &available, &config.validation)?;

    let mut paths = HashSet::new();
    let mut filenames = HashSet::new();
    for choice in selected.values() {
        ensure!(
            paths.insert(&choice.package.directory),
            "conflicting archive directory {}",
            choice.package.directory
        );
        ensure!(
            filenames.insert(&choice.package.filename),
            "conflicting package filename {}",
            choice.package.filename
        );
    }
    let winners = selected
        .into_iter()
        .map(|(name, candidate)| (name.to_owned(), candidate.source))
        .collect::<BTreeMap<_, _>>();
    let mut result = candidates
        .into_iter()
        .filter(|c| winners.get(&c.package.name) == Some(&c.source))
        .collect::<Vec<_>>();
    result.sort_by(|a, b| a.package.name.cmp(&b.package.name));
    Ok(result)
}

pub fn route(candidate: &Candidate, source: &Source, mirrors: Vec<String>) -> Route {
    let package = &candidate.package;
    Route {
        name: package.name.clone(),
        version: package.version_text.clone(),
        architecture: package.arch.clone(),
        filename: package.filename.clone(),
        sha256: package.sha256.clone(),
        size: package.size,
        source: source.name.clone(),
        mirrors,
    }
}
