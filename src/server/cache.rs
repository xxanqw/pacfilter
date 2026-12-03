use std::{fs::OpenOptions, io, path::PathBuf, time::SystemTime};

use anyhow::{Context, Result, ensure};
use reqwest::Response;
use sha2::{Digest, Sha256};
use tokio::{fs, io::AsyncWriteExt, sync::Mutex};

use crate::repository::metadata::Route;

pub struct Cache {
    root: PathBuf,
    max: u64,
    writer: Mutex<()>,
    _process_lock: std::fs::File,
}

impl Cache {
    pub fn new(root: PathBuf, max: u64) -> Result<Self> {
        std::fs::create_dir_all(&root)?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(root.join("cache.lock"))?;
        lock.try_lock().context("acquire package cache lock")?;
        Ok(Self {
            root,
            max,
            writer: Mutex::new(()),
            _process_lock: lock,
        })
    }

    pub fn can_store(&self, route: &Route) -> bool {
        route.size <= self.max
    }

    pub async fn open(&self, route: &Route) -> Option<fs::File> {
        let path = self.root.join(&route.sha256);
        let file = fs::File::open(&path).await.ok()?;
        (file.metadata().await.ok()?.len() == route.size).then_some(file)
    }

    pub async fn store(&self, route: &Route, mut response: Response) -> Result<fs::File> {
        let _writer = self.writer.lock().await;
        if let Some(file) = self.open(route).await {
            return Ok(file);
        }
        self.make_room(route.size).await?;
        let temp = tempfile::NamedTempFile::with_prefix_in("partial-", &self.root)?;
        let mut file = fs::File::from_std(temp.reopen()?);
        let mut hash = Sha256::new();
        let mut size = 0;
        while let Some(chunk) = response.chunk().await? {
            size += chunk.len() as u64;
            ensure!(size <= route.size, "package exceeded published size");
            hash.update(&chunk);
            file.write_all(&chunk).await?;
        }
        ensure!(
            size == route.size && format!("{:x}", hash.finalize()) == route.sha256,
            "package does not match published checksum or size"
        );
        file.flush().await?;
        drop(file);
        let path = self.root.join(&route.sha256);
        temp.persist(&path)?;
        Ok(fs::File::open(path).await?)
    }

    async fn make_room(&self, needed: u64) -> Result<()> {
        let mut entries = fs::read_dir(&self.root).await?;
        let mut files = Vec::new();
        let mut total = 0u64;
        while let Some(entry) = entries.next_entry().await? {
            if entry.file_name() == "cache.lock" || !entry.file_type().await?.is_file() {
                continue;
            }
            let metadata = entry.metadata().await?;
            total = total.saturating_add(metadata.len());
            files.push((
                metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH),
                entry.path(),
                metadata.len(),
            ));
        }
        files.sort_unstable();
        for (_, path, size) in files {
            if total <= self.max.saturating_sub(needed) {
                break;
            }
            match fs::remove_file(path).await {
                Ok(()) => (),
                Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                Err(error) => return Err(error.into()),
            }
            total = total.saturating_sub(size);
        }
        Ok(())
    }
}
