use std::{io, sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    body::Body,
    extract::{Path, State as AxumState},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use futures_util::StreamExt;
use reqwest::Url;
use serde::Serialize;
use tokio::{
    fs,
    io::AsyncRead,
    net::TcpListener,
    sync::{OwnedSemaphorePermit, RwLock, Semaphore},
};
use tokio_util::io::ReaderStream;

use crate::{
    config::{Config, Delivery, safe_component},
    repository::{
        metadata::Route,
        snapshot::{DATABASE, FILES, State, Status, Store},
    },
    signing, sync,
    upstream::client::{Http, endpoint},
};

use super::cache::Cache;

struct App {
    config: Config,
    store: Store,
    state: RwLock<Arc<State>>,
    http: Http,
    limit: Arc<Semaphore>,
    cache: Option<Cache>,
}

pub async fn serve(config: Config) -> Result<()> {
    let store = Store::new(&config);
    // Acquire the listener before starting background work so a failed bind has no side effects.
    let listener = TcpListener::bind(config.server.listen)
        .await
        .context("bind HTTP listener")?;
    let initial = store.read()?;
    let app = Arc::new(App {
        http: Http::new(config.server.request_timeout)?,
        limit: Arc::new(Semaphore::new(config.server.max_requests)),
        cache: config
            .cache
            .enabled
            .then(|| Cache::new(store.root.join("packages"), config.cache.max_size))
            .transpose()?,
        state: RwLock::new(Arc::new(initial)),
        config,
        store,
    });
    let syncing = tokio::spawn(sync_loop(Arc::clone(&app)));
    let refreshing = tokio::spawn(refresh_loop(Arc::clone(&app)));
    let router = Router::new()
        .route("/health", get(health))
        .route("/status", get(status))
        .route("/{filename}", get(deliver))
        .with_state(app);
    tracing::info!(address = %listener.local_addr()?, "pacfilter is listening");
    let result = axum::serve(listener, router)
        .with_graceful_shutdown(shutdown())
        .await;
    syncing.abort();
    refreshing.abort();
    Ok(result?)
}

async fn shutdown() {
    use tokio::signal::unix::{SignalKind, signal};
    if let Ok(mut terminate) = signal(SignalKind::terminate()) {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = terminate.recv() => {},
        }
    } else {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn sync_loop(app: Arc<App>) {
    loop {
        if let Err(error) = sync::run(&app.config).await {
            tracing::warn!(error = %format!("{error:#}"), "repository synchronization failed");
        }
        tokio::time::sleep(app.config.sync.interval).await;
    }
}

async fn refresh_loop(app: Arc<App>) {
    let mut previous = None;
    let path = app.store.root.join("state.json");
    loop {
        let updated = fs::metadata(&path)
            .await
            .ok()
            .and_then(|metadata| metadata.modified().ok());
        if updated.is_some() && updated != previous {
            match tokio::task::block_in_place(|| app.store.read()) {
                Ok(state) => {
                    tracing::debug!(snapshot = ?state.snapshots.first().map(|s| &s.id), "loaded persisted repository state");
                    *app.state.write().await = Arc::new(state);
                    previous = updated;
                }
                Err(error) => tracing::warn!(%error, "could not load repository state"),
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

#[derive(Serialize)]
pub struct StatusView<'a> {
    pub repository: &'a str,
    pub serving: bool,
    pub snapshot_version: Option<&'a str>,
    pub published: Option<u64>,
    pub package_count: usize,
    pub signed: bool,
    #[serde(flatten)]
    pub sync: &'a Status,
}

impl<'a> StatusView<'a> {
    pub fn new(state: &'a State, config: &Config) -> Self {
        let current = state.snapshots.first();
        Self {
            repository: &state.repository,
            serving: state.current(config).is_some(),
            snapshot_version: current.map(|s| s.id.as_str()),
            published: current.map(|s| s.published),
            package_count: current.map_or(0, |s| s.packages.len()),
            signed: current.is_some_and(|s| s.signed),
            sync: &state.status,
        }
    }
}

async fn status(AxumState(app): AxumState<Arc<App>>) -> Response {
    let state = app.state.read().await;
    let mut response = Json(StatusView::new(&state, &app.config)).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn health(AxumState(app): AxumState<Arc<App>>) -> Response {
    let state = app.state.read().await;
    let (code, message) = if state.current(&app.config).is_none() {
        (StatusCode::SERVICE_UNAVAILABLE, "unavailable")
    } else if state.status.error.is_some() {
        (StatusCode::OK, "degraded")
    } else {
        (StatusCode::OK, "ok")
    };
    (code, message).into_response()
}

async fn deliver(
    AxumState(app): AxumState<Arc<App>>,
    Path(filename): Path<String>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    if !safe_component(&filename) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Ok(permit) = Arc::clone(&app.limit).try_acquire_owned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let snapshot = Arc::clone(&*app.state.read().await);
    let (base, signature) = filename
        .strip_suffix(".sig")
        .map_or((filename.as_str(), false), |name| (name, true));
    let artifact = if base == format!("{}.db", app.config.server.repository) {
        Some(DATABASE)
    } else if base == format!("{}.files", app.config.server.repository) {
        Some(FILES)
    } else {
        None
    };
    if let Some(artifact) = artifact {
        let Some(current) = snapshot.current(&app.config) else {
            if signature && app.config.signing.is_none() {
                return StatusCode::NOT_FOUND.into_response();
            }
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        if signature && !current.signed {
            return StatusCode::NOT_FOUND.into_response();
        }
        let artifact = if signature {
            format!("{artifact}.sig")
        } else {
            artifact.to_owned()
        };
        let etag = format!("\"{}-{artifact}\"", current.id);
        let unchanged = headers
            .get(header::IF_NONE_MATCH)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| {
                value
                    .split(',')
                    .map(str::trim)
                    .any(|tag| tag == "*" || tag.trim_start_matches("W/") == etag)
            });
        let path = app.store.path(current, &artifact);
        let mut response = if unchanged {
            StatusCode::NOT_MODIFIED.into_response()
        } else {
            let Ok(file) = fs::File::open(&path).await else {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            };
            let Ok(metadata) = file.metadata().await else {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            };
            binary(file, metadata.len(), method == Method::HEAD, permit)
        };
        response.headers_mut().insert(
            header::ETAG,
            HeaderValue::from_str(&etag).expect("ASCII ETag"),
        );
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        return response;
    }

    let Some(route) = snapshot.route(base, &app.config) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match package(&app, route, &filename, signature, method, headers, permit).await {
        Ok(response) => response,
        Err(error) => {
            tracing::warn!(%filename, error = %format!("{error:#}"), "package delivery failed");
            StatusCode::BAD_GATEWAY.into_response()
        }
    }
}

async fn package(
    app: &App,
    route: &Route,
    filename: &str,
    signature: bool,
    method: Method,
    headers: HeaderMap,
    permit: OwnedSemaphorePermit,
) -> Result<Response> {
    let mut mirrors = route.mirrors.iter().map(|url| Url::parse(url));
    if app.config.server.delivery == Delivery::Redirect {
        let url = endpoint(&mirrors.next().context("missing mirror")??, filename)?;
        return Ok((
            StatusCode::TEMPORARY_REDIRECT,
            [
                (header::LOCATION, HeaderValue::from_str(url.as_str())?),
                (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            ],
        )
            .into_response());
    }
    let limit = if signature {
        signing::signature_limit()
    } else {
        ensure!(
            route.size <= app.config.server.max_package_size,
            "package exceeds configured limit"
        );
        route.size
    };
    let head = method == Method::HEAD;
    let ranged = headers.contains_key(header::RANGE) && !signature;
    let cache = app
        .cache
        .as_ref()
        .filter(|cache| !signature && !ranged && cache.can_store(route));
    if let Some(cache) = cache
        && let Some(file) = cache.open(route).await
    {
        return Ok(binary(file, route.size, head, permit));
    }
    let mut request_headers = HeaderMap::new();
    if ranged {
        for name in [header::RANGE, header::IF_RANGE] {
            if let Some(value) = headers.get(&name) {
                request_headers.insert(name, value.clone());
            }
        }
    }
    let mut failures = Vec::new();
    let mut missing = 0;
    for mirror in mirrors {
        let mirror = mirror?;
        let upstream = match app
            .http
            .request(&mirror, filename, method.clone(), request_headers.clone())
            .await
        {
            Ok(response) => response,
            Err(error) => {
                failures.push(format!("{mirror} ({error:#})"));
                continue;
            }
        };
        let status = upstream.status();
        if status == StatusCode::NOT_FOUND {
            missing += 1;
            continue;
        }
        if ranged && status == StatusCode::RANGE_NOT_SATISFIABLE {
            let mut response = status.into_response();
            if let Some(value) = upstream.headers().get(header::CONTENT_RANGE) {
                response
                    .headers_mut()
                    .insert(header::CONTENT_RANGE, value.clone());
            }
            return Ok(response);
        }
        let length = upstream
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok()?.parse::<u64>().ok());
        if !(status == StatusCode::OK || ranged && status == StatusCode::PARTIAL_CONTENT)
            || length.is_some_and(|length| {
                length > limit || (!signature && status == StatusCode::OK && length != limit)
            })
            || upstream
                .headers()
                .get(header::CONTENT_ENCODING)
                .is_some_and(|value| value != "identity")
        {
            failures.push(format!(
                "{mirror} (invalid package response, HTTP {status})"
            ));
            continue;
        }
        if let Some(cache) = cache.filter(|_| !head) {
            match cache.store(route, upstream).await {
                Ok(file) => return Ok(binary(file, route.size, false, permit)),
                Err(error) => {
                    failures.push(format!("{mirror} ({error:#})"));
                    continue;
                }
            }
        }
        let mut response = Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "application/octet-stream");
        for name in [
            header::CONTENT_LENGTH,
            header::CONTENT_RANGE,
            header::ACCEPT_RANGES,
            header::ETAG,
            header::LAST_MODIFIED,
        ] {
            if let Some(value) = upstream.headers().get(&name) {
                response = response.header(name, value);
            }
        }
        if head {
            return Ok(response.body(Body::empty())?);
        }
        let body = Body::from_stream(futures_util::stream::unfold(
            Some((upstream, limit, permit)),
            move |state| async move {
                let (mut upstream, remaining, permit) = state?;
                match upstream.chunk().await {
                    Ok(Some(chunk)) if chunk.len() as u64 <= remaining => {
                        let size = chunk.len() as u64;
                        Some((Ok(chunk), Some((upstream, remaining - size, permit))))
                    }
                    Ok(None)
                        if signature || status == StatusCode::PARTIAL_CONTENT || remaining == 0 =>
                    {
                        None
                    }
                    _ => Some((
                        Err(io::Error::other(
                            "upstream package stream failed or did not match its size limit",
                        )),
                        None,
                    )),
                }
            },
        ));
        return Ok(response.body(body)?);
    }
    if failures.is_empty() && missing > 0 {
        return Ok(StatusCode::NOT_FOUND.into_response());
    }
    anyhow::bail!("all package mirrors failed: {}", failures.join("; "))
}

fn binary(
    file: impl AsyncRead + Send + Unpin + 'static,
    size: u64,
    head: bool,
    permit: OwnedSemaphorePermit,
) -> Response {
    let body = if head {
        Body::empty()
    } else {
        Body::from_stream(futures_util::stream::unfold(
            (ReaderStream::new(file), permit),
            |(mut stream, permit)| async move {
                stream.next().await.map(|item| (item, (stream, permit)))
            },
        ))
    };
    Response::builder()
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_LENGTH, size)
        .body(body)
        .expect("valid binary response")
}
