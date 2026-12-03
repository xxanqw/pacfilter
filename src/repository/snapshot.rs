use std::{
    collections::{BTreeMap, HashSet},
    fs::{self, File, OpenOptions},
    io,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tempfile::{NamedTempFile, TempDir};

use crate::config::{Config, safe_component};

use super::{database, filter::Candidate, metadata::Route};

pub const DATABASE: &str = "repository.db";
pub const FILES: &str = "repository.files";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Status {
    pub last_attempt: Option<u64>,
    pub last_success: Option<u64>,
    pub error: Option<String>,
    pub upstreams: BTreeMap<String, UpstreamStatus>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct UpstreamStatus {
    pub mirror: Option<String>,
    pub files_mirror: Option<String>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Snapshot {
    pub id: String,
    pub published: u64,
    pub signed: bool,
    pub packages: BTreeMap<String, Route>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct State {
    pub repository: String,
    pub status: Status,
    pub snapshots: Vec<Snapshot>,
}

impl State {
    pub fn empty(repository: String) -> Self {
        Self {
            repository,
            status: Status::default(),
            snapshots: Vec::new(),
        }
    }

    pub fn current(&self, config: &Config) -> Option<&Snapshot> {
        if self.status.error.is_some() && !config.sync.keep_last_good {
            return None;
        }
        self.snapshots
            .first()
            .filter(|snapshot| snapshot.signed == config.signing.is_some())
    }

    pub fn route(&self, filename: &str, config: &Config) -> Option<&Route> {
        let current = self.current(config)?;
        if let Some(route) = current.packages.get(filename) {
            return Some(route);
        }
        let older = self
            .snapshots
            .iter()
            .skip(1)
            .find_map(|s| s.packages.get(filename))?;
        current
            .packages
            .values()
            .any(|route| route.name == older.name)
            .then_some(older)
    }
}

pub struct Store {
    pub root: PathBuf,
    repository: String,
}

impl Store {
    pub fn new(config: &Config) -> Self {
        Self {
            root: config.sync.state_dir.clone(),
            repository: config.server.repository.clone(),
        }
    }

    pub fn lock(&self) -> Result<File> {
        fs::create_dir_all(&self.root)?;
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.root.join("sync.lock"))?;
        file.try_lock()
            .context("acquire synchronization lock (another sync may be running)")?;
        Ok(file)
    }

    pub fn read(&self) -> Result<State> {
        let path = self.root.join("state.json");
        let file = match File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(State::empty(self.repository.clone()));
            }
            Err(error) => return Err(error).with_context(|| format!("open {}", path.display())),
        };
        let state: State = serde_json::from_reader(io::BufReader::new(file))
            .context("read persisted snapshot manifest")?;
        ensure!(
            state.repository == self.repository,
            "state directory belongs to another repository ({})",
            state.repository
        );
        ensure!(
            state
                .snapshots
                .iter()
                .all(|snapshot| snapshot.id.len() == 64
                    && snapshot.id.bytes().all(|b| b.is_ascii_hexdigit())
                    && snapshot.packages.keys().all(|name| safe_component(name))),
            "invalid snapshot identifier or package path in persistent state"
        );
        if let Some(snapshot) = state.snapshots.first() {
            ensure!(
                [DATABASE, FILES].iter().all(|artifact| {
                    let path = self.path(snapshot, artifact);
                    path.is_file()
                        && (!snapshot.signed
                            || path
                                .with_extension(format!(
                                    "{}.sig",
                                    path.extension().unwrap_or_default().to_string_lossy()
                                ))
                                .is_file())
                }),
                "published snapshot {} is missing a database artifact",
                snapshot.id
            );
        }
        Ok(state)
    }

    pub fn save(&self, state: &State) -> Result<()> {
        atomic_file(&self.root, "state.json", |out| {
            serde_json::to_writer(out, state)?;
            Ok(())
        })
    }

    pub fn path(&self, snapshot: &Snapshot, artifact: &str) -> PathBuf {
        self.root
            .join("snapshots")
            .join(&snapshot.id)
            .join(artifact)
    }

    pub fn stage(
        &self,
        config: &Config,
        packages: &[Candidate],
        routes: BTreeMap<String, Route>,
    ) -> Result<(TempDir, Snapshot)> {
        let snapshots = self.root.join("snapshots");
        fs::create_dir_all(&snapshots)?;
        let temp = TempDir::with_prefix_in("staging-", &snapshots)?;
        let mut digest = Sha256::new();
        digest.update(serde_json::to_vec(&routes)?);
        if let Some(signing) = &config.signing {
            digest.update(signing.homedir.as_os_str().as_encoded_bytes());
            digest.update([0]);
            digest.update(signing.key.as_bytes());
        }
        for (artifact, with_files) in [(DATABASE, false), (FILES, true)] {
            let path = temp.path().join(artifact);
            let mut file = File::create(&path)?;
            database::write(
                &mut file,
                packages.iter().map(|candidate| &candidate.package),
                with_files,
            )
            .with_context(|| format!("generate {artifact}"))?;
            file.sync_all()?;
            let mut file = File::open(path)?;
            let mut artifact_digest = Sha256::new();
            io::copy(&mut file, &mut artifact_digest)?;
            digest.update(artifact_digest.finalize());
        }
        let snapshot = Snapshot {
            id: format!("{:x}", digest.finalize()),
            published: now(),
            signed: config.signing.is_some(),
            packages: routes,
        };
        Ok((temp, snapshot))
    }

    pub fn publish(
        &self,
        temp: TempDir,
        snapshot: Snapshot,
        state: &mut State,
        retain: usize,
    ) -> Result<()> {
        let snapshots = self.root.join("snapshots");
        let dest = snapshots.join(&snapshot.id);
        // An existing directory is complete. A crash may have left it before the manifest swap.
        if !dest.exists() {
            File::open(temp.path())?.sync_all()?;
            fs::rename(temp.path(), &dest)?;
            File::open(&snapshots)?.sync_all()?;
        }
        if state
            .snapshots
            .first()
            .is_none_or(|current| current.id != snapshot.id)
        {
            state.snapshots.retain(|old| old.id != snapshot.id);
            state.snapshots.insert(0, snapshot);
        }
        state.snapshots.truncate(retain);
        self.save(state)?;
        if let Err(error) = self.prune(state) {
            tracing::warn!(%error, "could not prune old snapshots");
        }
        Ok(())
    }

    fn prune(&self, state: &State) -> Result<()> {
        let retained = state
            .snapshots
            .iter()
            .map(|snapshot| snapshot.id.as_str())
            .collect::<HashSet<_>>();
        for entry in fs::read_dir(self.root.join("snapshots"))? {
            let entry = entry?;
            if !retained.contains(entry.file_name().to_string_lossy().as_ref())
                && entry.file_type()?.is_dir()
            {
                fs::remove_dir_all(entry.path())?;
            }
        }
        Ok(())
    }
}

pub fn atomic_file(
    dir: &Path,
    name: &str,
    write: impl FnOnce(&mut File) -> Result<()>,
) -> Result<()> {
    let mut file = NamedTempFile::new_in(dir)?;
    write(file.as_file_mut())?;
    file.as_file().sync_all()?;
    file.persist(dir.join(name))?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
