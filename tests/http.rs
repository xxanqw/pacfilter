use std::{collections::HashMap, path::Path, process::Stdio, sync::Arc, time::Duration};

use axum::{
    Router,
    extract::{Path as AxumPath, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
};
use flate2::{Compression, write::GzEncoder};
use reqwest::Client;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::{net::TcpListener, process::Command, sync::RwLock, time::sleep};

type Mirror = Arc<RwLock<HashMap<String, Vec<u8>>>>;

async fn mirror(
    State(data): State<Mirror>,
    AxumPath(name): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    let data = data.read().await;
    let Some(bytes) = data.get(&name) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let etag = format!("\"{:x}\"", Sha256::digest(bytes));
    if headers.get("if-none-match").is_some_and(|h| h == &etag) {
        return StatusCode::NOT_MODIFIED.into_response();
    }
    ([("etag", etag)], bytes.clone()).into_response()
}

fn fixture(version: u32) -> HashMap<String, Vec<u8>> {
    let mut map = HashMap::new();
    for with_files in [false, true] {
        let mut tar = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
        for name in ["visible", "excluded"] {
            let version = format!("{version}.0-1");
            let filename = format!("{name}-{version}-any.pkg.tar.zst");
            let payload = format!("fixture package {name} {version}").into_bytes();
            let checksum = format!("{:x}", Sha256::digest(&payload));
            let desc = format!(
                "%FILENAME%\n{filename}\n\n%NAME%\n{name}\n\n%VERSION%\n{version}\n\n%ARCH%\nany\n\n%SHA256SUM%\n{checksum}\n\n%CSIZE%\n{}\n\n%PGPSIG%\nc3R1Yg==\n\n",
                payload.len()
            );
            let mut members = vec![("desc", desc.as_bytes())];
            if with_files {
                members.push(("files", b"%FILES%\nusr/share/pacfilter/test.txt\n\n"));
            }
            for (file, bytes) in members {
                let mut header = tar::Header::new_gnu();
                header.set_size(bytes.len().try_into().unwrap());
                header.set_mode(0o644);
                tar.append_data(&mut header, format!("{name}-{version}/{file}"), bytes)
                    .unwrap();
            }
            map.insert(filename.clone(), payload);
            map.insert(format!("{filename}.sig"), b"detached signature".to_vec());
        }
        let tar = tar.into_inner().unwrap().finish().unwrap();
        let name = if with_files {
            "upstream.files"
        } else {
            "upstream.db"
        };
        map.insert(name.to_owned(), tar);
    }
    map
}

fn cli(config: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_pacfilter"));
    cmd.arg("--config").arg(config).kill_on_drop(true);
    cmd
}

async fn get_status(client: &Client, url: &str, test: impl Fn(&Value) -> bool) -> Value {
    for _ in 0..100 {
        if let Ok(response) = client.get(format!("{url}/status")).send().await
            && let Ok(bytes) = response.bytes().await
            && let Ok(status) = serde_json::from_slice::<Value>(&bytes)
            && test(&status)
        {
            return status;
        }
        sleep(Duration::from_millis(50)).await;
    }
    panic!("expected state never became visible");
}

#[tokio::test(flavor = "multi_thread")]
async fn proxy_filters_and_serves_retained_snapshots_after_sync_failure() {
    let mirror_data = Arc::new(RwLock::new(fixture(1)));
    let mirror_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mirror_address = mirror_listener.local_addr().unwrap();
    let router = Router::new()
        .route("/{name}", get(mirror))
        .with_state(Arc::clone(&mirror_data));
    let mock = tokio::spawn(async move { axum::serve(mirror_listener, router).await.unwrap() });

    let port_guard = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = port_guard.local_addr().unwrap();
    let url = format!("http://{address}");
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("config.toml");
    let cfg = format!(
        r#"[server]
listen = "{address}"
repository = "filtered"

[sync]
state_dir = "{}/state"
interval = "1h"

[cache]
enabled = true
max_size = "1MiB"

[[source]]
name = "upstream"
url = "http://{mirror_address}/"
allow = ["visible", "excluded"]
deny = ["excluded"]
"#,
        directory.path().display()
    );
    std::fs::write(&config, &cfg).unwrap();
    drop(port_guard);
    let mut proxy = cli(&config)
        .arg("serve")
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();
    let original = get_status(&client, &url, |s| s["serving"] == true).await;
    assert_eq!(original["package_count"], 1);
    let get = |path| client.get(format!("{url}/{path}"));
    for rejected in [
        "excluded-1.0-1-any.pkg.tar.zst",
        "excluded-1.0-1-any.pkg.tar.zst.sig",
        "%2e%2e%2fupstream.db",
        "filtered.db.sig",
    ] {
        assert_eq!(
            get(rejected).send().await.unwrap().status(),
            StatusCode::NOT_FOUND,
            "{rejected}"
        );
    }
    let db = get("filtered.db").send().await.unwrap();
    let etag = db.headers()["etag"].clone();
    assert!(db.status().is_success());
    let mut contents = Vec::new();
    std::io::copy(
        &mut flate2::read::GzDecoder::new(db.bytes().await.unwrap().as_ref()),
        &mut contents,
    )
    .unwrap();
    assert!(contents.windows(9).any(|word| word == b"%PGPSIG%\n"));
    assert!(!contents.windows(8).any(|word| word == b"excluded"));
    assert_eq!(
        get("filtered.db")
            .header("if-none-match", etag)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_MODIFIED
    );

    let package = "visible-1.0-1-any.pkg.tar.zst";
    let response = client
        .head(format!("{url}/{package}"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let payload = get(package).send().await.unwrap().bytes().await.unwrap();
    assert_eq!(payload.as_ref(), b"fixture package visible 1.0-1");
    assert_eq!(
        get("visible-1.0-1-any.pkg.tar.zst.sig")
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap()
            .as_ref(),
        b"detached signature"
    );

    {
        let mut map = mirror_data.write().await;
        map.extend(fixture(2));
        map.remove("upstream.files");
        map.remove(package);
    }
    let failed = cli(&config).arg("sync").output().await.unwrap();
    assert!(!failed.status.success());
    let preserved = get_status(&client, &url, |s| s["error"].is_string()).await;
    assert_eq!(preserved["snapshot_version"], original["snapshot_version"]);
    assert_eq!(
        get("health").send().await.unwrap().text().await.unwrap(),
        "degraded"
    );
    assert_eq!(
        get(package).send().await.unwrap().bytes().await.unwrap(),
        payload
    );

    mirror_data.write().await.extend(fixture(2));
    let success = cli(&config).arg("sync").output().await.unwrap();
    assert!(
        success.status.success(),
        "{}",
        String::from_utf8_lossy(&success.stderr)
    );
    let updated = get_status(&client, &url, |s| {
        s["snapshot_version"] != original["snapshot_version"]
    })
    .await;
    assert_eq!(updated["error"], Value::Null);
    assert_eq!(get(package).send().await.unwrap().status(), StatusCode::OK);
    assert_eq!(
        get("visible-2.0-1-any.pkg.tar.zst")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    proxy.kill().await.unwrap();
    let mut proxy = cli(&config).arg("serve").spawn().unwrap();
    let restarted = get_status(&client, &url, |s| s["serving"] == true).await;
    assert_eq!(restarted["snapshot_version"], updated["snapshot_version"]);
    proxy.kill().await.unwrap();
    mock.abort();
}
