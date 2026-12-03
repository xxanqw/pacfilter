use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::Path,
};

use anyhow::{Context, Result, bail, ensure};
use reqwest::Url;

use crate::{
    config::Config,
    repository::{
        database,
        filter::{self, Candidate},
        metadata::Route,
        snapshot::{self, State, Store, UpstreamStatus},
    },
    signing,
    upstream::client::{Databases, Http},
};

pub async fn run(config: &Config) -> Result<State> {
    let store = Store::new(config);
    let _lock = store.lock()?;
    let mut state = store.read()?;
    let mut status = state.status.clone();
    status.last_attempt = Some(snapshot::now());
    status.upstreams.clear();
    status.error = None;
    let result = async {
        let (packages, routes) = prepare(config, &store.root, &mut status.upstreams).await?;
        for route in routes.values() {
            for old in state
                .snapshots
                .iter()
                .filter_map(|s| s.packages.get(&route.filename))
            {
                ensure!(
                    route.sha256 == old.sha256 && route.size == old.size && route.name == old.name,
                    "{} was republished with different content under the same filename",
                    route.filename
                );
            }
        }
        for route in routes.values() {
            ensure!(
                route.size <= config.server.max_package_size
                    || config.server.delivery == crate::config::Delivery::Redirect,
                "{} exceeds the configured proxy package limit",
                route.filename
            );
        }

        let (staging, snapshot) =
            tokio::task::block_in_place(|| store.stage(config, &packages, routes))?;
        let existing = store.path(&snapshot, snapshot::DATABASE).is_file();
        if !existing && let Some(signer) = &config.signing {
            for artifact in [snapshot::DATABASE, snapshot::FILES] {
                signing::sign(signer, staging.path(), artifact, config.sync.timeout).await?;
            }
        }
        let mut published = state.clone();
        let mut success = status.clone();
        success.last_success = Some(snapshot::now());
        published.status = success;
        tokio::task::block_in_place(|| {
            store.publish(
                staging,
                snapshot,
                &mut published,
                config.sync.retain_snapshots,
            )
        })?;
        Ok::<_, anyhow::Error>(published)
    }
    .await;
    match result {
        Ok(published) => Ok(published),
        Err(error) => {
            status.error = Some(format!("{error:#}"));
            state.status = status;
            store
                .save(&state)
                .context("persist failed synchronization status")?;
            Err(error)
        }
    }
}

pub async fn validate(config: &Config) -> Result<Vec<Route>> {
    let temp = tempfile::tempdir()?;
    let (_, routes) = prepare(config, temp.path(), &mut BTreeMap::new()).await?;
    Ok(routes.into_values().collect())
}

async fn prepare(
    config: &Config,
    root: &Path,
    status: &mut BTreeMap<String, UpstreamStatus>,
) -> Result<(Vec<Candidate>, BTreeMap<String, Route>)> {
    let client = Http::new(config.sync.timeout)?;
    let databases = Databases {
        http: &client,
        root,
        max: config.sync.max_download,
        timeout: config.sync.timeout,
    };
    let mut candidates = Vec::new();
    let mut mirrors_by_source = Vec::with_capacity(config.sources.len());
    for (index, source) in config.sources.iter().enumerate() {
        let upstream = status.entry(source.name.clone()).or_default();
        let mut urls = source.urls()?;
        let result = async {
            let mut failures = Vec::new();
            for (mirror_index, mirror) in urls.iter().enumerate() {
                let result = async {
                    let bytes = databases.get(source, mirror, "db").await?;
                    tokio::task::block_in_place(|| {
                        let packages = database::read(&bytes, config.sync.max_unpacked, None)?;
                        filter::candidates(
                            source,
                            index,
                            packages,
                            config.validation.include_dependencies,
                        )
                    })
                }
                .await;
                match result {
                    Ok(found) => return Ok((mirror_index, found)),
                    Err(error) => failures.push(format!("{mirror} ({error:#})")),
                }
            }
            bail!(
                "all {} database mirrors failed: {}",
                source.name,
                failures.join("; ")
            )
        }
        .await;
        let (mirror_index, found) = record_error(result, upstream)?;
        let mirror = urls.remove(mirror_index);
        upstream.mirror = Some(mirror.to_string());
        urls.insert(0, mirror);
        mirrors_by_source.push(urls);
        candidates.extend(found);
    }
    let mut choices =
        filter::select(config, candidates).context("validate repository selection")?;
    for (index, source) in config.sources.iter().enumerate() {
        let selected = choices
            .iter()
            .filter(|p| p.source == index)
            .map(|p| (p.package.directory.clone(), &p.package))
            .collect::<HashMap<_, _>>();
        let directories = selected.keys().cloned().collect::<HashSet<_>>();
        let upstream = status.entry(source.name.clone()).or_default();
        let result = async {
            let mut failures = Vec::new();
            for mirror in &mirrors_by_source[index] {
                let result = async {
                    let bytes = databases.get(source, mirror, "files").await?;
                    tokio::task::block_in_place(|| {
                        let found =
                            database::read(&bytes, config.sync.max_unpacked, Some(&directories))?;
                        ensure!(
                            found.len() == selected.len(),
                            "{} .files is missing selected packages",
                            source.name
                        );
                        let mut lists = HashMap::new();
                        for mut package in found {
                            let original = selected[&package.directory];
                            ensure!(
                                original.same_binary(&package),
                                "{} .db and .files differ for {}",
                                source.name,
                                package.name
                            );
                            let files = package
                                .members
                                .remove("files")
                                .with_context(|| format!("{} has no file list", package.name))?;
                            lists.insert(package.directory, files);
                        }
                        Ok::<_, anyhow::Error>(lists)
                    })
                }
                .await;
                match result {
                    Ok(found) => return Ok((mirror, found)),
                    Err(error) => failures.push(format!("{mirror} ({error:#})")),
                }
            }
            bail!(
                "all {} files mirrors failed: {}",
                source.name,
                failures.join("; ")
            )
        }
        .await;
        let (mirror, mut files) = record_error(result, upstream)?;
        upstream.files_mirror = Some(mirror.to_string());
        for selected in choices.iter_mut().filter(|p| p.source == index) {
            let list = files
                .remove(&selected.package.directory)
                .context("missing validated file list")?;
            selected.package.members.insert("files".into(), list);
        }
    }
    let routes = choices
        .iter()
        .map(|candidate| {
            let route = filter::route(
                candidate,
                &config.sources[candidate.source],
                mirrors_by_source[candidate.source]
                    .iter()
                    .map(Url::to_string)
                    .collect(),
            );
            (route.filename.clone(), route)
        })
        .collect();
    Ok((choices, routes))
}

fn record_error<T>(result: Result<T>, upstream: &mut UpstreamStatus) -> Result<T> {
    if let Err(error) = &result {
        upstream.error = Some(format!("{error:#}"));
    }
    result
}
