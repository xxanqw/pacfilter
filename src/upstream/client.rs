use std::{
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use reqwest::{
    Client, Method, Response, StatusCode, Url,
    header::{self, HeaderMap, HeaderValue},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    config::{Source, safe_component},
    repository::snapshot::atomic_file,
    signing,
};

#[derive(Clone)]
pub struct Http {
    inner: Client,
}

impl Http {
    pub fn new(timeout: Duration) -> Result<Self> {
        Ok(Self {
            inner: Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(timeout)
                .connect_timeout(timeout.min(Duration::from_secs(10)))
                .user_agent(concat!("pacfilter/", env!("CARGO_PKG_VERSION")))
                .build()?,
        })
    }

    pub async fn request(
        &self,
        mirror: &Url,
        filename: &str,
        method: Method,
        headers: HeaderMap,
    ) -> Result<Response> {
        let mut url = endpoint(mirror, filename)?;
        for _ in 0..=4 {
            ensure!(
                url.origin() == mirror.origin()
                    && url.path().starts_with(mirror.path())
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.fragment().is_none(),
                "mirror redirected outside its configured origin or repository path"
            );
            let response = self
                .inner
                .request(method.clone(), url.clone())
                .headers(headers.clone())
                .send()
                .await?;
            match response.status() {
                StatusCode::MOVED_PERMANENTLY
                | StatusCode::FOUND
                | StatusCode::SEE_OTHER
                | StatusCode::TEMPORARY_REDIRECT
                | StatusCode::PERMANENT_REDIRECT => {
                    let location = response
                        .headers()
                        .get(header::LOCATION)
                        .context("redirect missing Location")?;
                    url = url.join(location.to_str()?)?;
                }
                _ => return Ok(response),
            }
        }
        bail!("too many mirror redirects")
    }
}

pub fn endpoint(base: &Url, name: &str) -> Result<Url> {
    ensure!(safe_component(name), "invalid repository filename");
    let mut url = base.clone();
    url.path_segments_mut()
        .map_err(|()| anyhow::anyhow!("invalid repository base URL"))?
        .pop_if_empty()
        .push(name);
    Ok(url)
}

pub async fn read_body(mut response: Response, max: u64) -> Result<Vec<u8>> {
    ensure!(
        response.content_length().is_none_or(|length| length <= max),
        "upstream response exceeds download limit"
    );
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            bytes.len() as u64 + chunk.len() as u64 <= max,
            "upstream response exceeds download limit"
        );
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

pub struct Databases<'a> {
    pub http: &'a Http,
    pub root: &'a Path,
    pub max: u64,
    pub timeout: Duration,
}

#[derive(Deserialize, Serialize)]
struct Validator {
    url: String,
    etag: Option<String>,
    modified: Option<String>,
    sha256: String,
}

impl Databases<'_> {
    pub async fn get(&self, source: &Source, mirror: &Url, extension: &str) -> Result<Vec<u8>> {
        let filename = format!("{}.{extension}", source.name);
        let url = endpoint(mirror, &filename)?;
        let slot = self.root.join(format!("{filename}.http"));
        let previous = read_validator(slot.clone(), self.max).await?;
        let mut headers = HeaderMap::new();
        if let Some((validator, _)) = previous.as_ref().filter(|(v, _)| v.url == url.as_str()) {
            for (name, value) in [
                (header::IF_NONE_MATCH, &validator.etag),
                (header::IF_MODIFIED_SINCE, &validator.modified),
            ] {
                if let Some(value) = value
                    .as_ref()
                    .and_then(|value| HeaderValue::from_str(value).ok())
                {
                    headers.insert(name, value);
                }
            }
        }
        let conditional = !headers.is_empty();
        let response = self
            .http
            .request(mirror, &filename, Method::GET, headers)
            .await?;
        let (bytes, validator) = if response.status() == StatusCode::NOT_MODIFIED && conditional {
            (
                previous.context("missing cached upstream response")?.1,
                None,
            )
        } else {
            ensure!(
                response.status() == StatusCode::OK,
                "HTTP {} for {url}",
                response.status()
            );
            let get = |name| {
                response
                    .headers()
                    .get(name)
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_owned)
            };
            let etag = get(header::ETAG);
            let modified = get(header::LAST_MODIFIED);
            let bytes = read_body(response, self.max).await?;
            let validator = (etag.is_some() || modified.is_some()).then(|| Validator {
                url: url.into(),
                etag,
                modified,
                sha256: format!("{:x}", Sha256::digest(&bytes)),
            });
            (bytes, validator)
        };
        if let Some(keyring) = &source.keyring {
            let response = self
                .http
                .request(
                    mirror,
                    &format!("{filename}.sig"),
                    Method::GET,
                    HeaderMap::new(),
                )
                .await?;
            ensure!(
                response.status() == StatusCode::OK,
                "HTTP {} for upstream signature {filename}.sig",
                response.status()
            );
            let signature = read_body(response, signing::signature_limit()).await?;
            signing::verify(keyring, &bytes, &signature, self.timeout).await?;
        }
        if let Some(validator) = validator {
            let dir = self.root.to_owned();
            let cache_name = format!("{filename}.http");
            return tokio::task::spawn_blocking(move || {
                if let Err(error) = atomic_file(&dir, &cache_name, |out| {
                    serde_json::to_writer(&mut *out, &validator)?;
                    out.write_all(b"\n")?;
                    out.write_all(&bytes)?;
                    Ok(())
                }) {
                    tracing::warn!(%error, "could not cache upstream HTTP validators");
                }
                bytes
            })
            .await
            .context("persist HTTP validators");
        }
        Ok(bytes)
    }
}

async fn read_validator(path: PathBuf, max: u64) -> Result<Option<(Validator, Vec<u8>)>> {
    tokio::task::spawn_blocking(move || {
        let read = || -> Result<(Validator, Vec<u8>)> {
            let mut reader = BufReader::new(std::fs::File::open(&path)?);
            let mut header = Vec::new();
            (&mut reader)
                .take(16 * 1024)
                .read_until(b'\n', &mut header)?;
            let validator: Validator = serde_json::from_slice(&header)?;
            let mut bytes = Vec::new();
            reader.take(max.saturating_add(1)).read_to_end(&mut bytes)?;
            ensure!(
                bytes.len() as u64 <= max
                    && validator.sha256 == format!("{:x}", Sha256::digest(&bytes)),
                "invalid cached database"
            );
            Ok((validator, bytes))
        };
        read().ok()
    })
    .await
    .context("read HTTP validators")
}
